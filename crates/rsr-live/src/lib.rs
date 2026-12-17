//! `rsr live`: pair programming in lock-step on a shared branch, `rsr/live/<change-id>`.
//!
//! The session travels through a cache that each engineer keeps by default, and through the git
//! remote when that cache cannot be used. The engineers approve the intent and take turns prompting.
//! Then each one reviews the change independently, and they co-sign it.
pub mod agent;
pub mod code;
pub mod kv;
mod repl;
pub mod session;
pub mod transport;

use anyhow::{bail, Context, Result};
use code::JoinCode;
use rsr_core::canon::sha256_hex;
use rsr_core::change::{Change, Mode};
use rsr_core::records::FORCE_FLAG;
use rsr_core::{consent, ui, Ctx, Git};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

#[derive(clap::Args, Debug, Default)]
pub struct Args {
    #[arg(
        help = "Repository: a local path, any git URL (https/ssh/file), or GitHub `owner/repo`. Default: the current directory"
    )]
    pub repo: Option<String>,
    #[arg(
        long,
        value_name = "JOIN_CODE",
        num_args = 0..=1,
        default_missing_value = "-",
        help = "Join a session with the join code that `rsr live` shows the engineer who started it. Without a value, rsr asks for the code, which keeps it out of the process list and your shell history. A change id also works inside a clone of the repository"
    )]
    pub join: Option<String>,
    #[arg(long, help = "Title for a new session")]
    pub title: Option<String>,
    #[arg(
        long,
        help = "Always start a new session instead of offering open ones"
    )]
    pub new: bool,
    #[arg(long, help = "List open sessions on the remote and exit")]
    pub list: bool,
    #[arg(
        long,
        help = "Where to clone a URL repository (default: ~/.local/share/rsr/live/<name>)"
    )]
    pub dir: Option<PathBuf>,
    #[arg(long, value_name = "ADDR", num_args = 0..=1, default_missing_value = "127.0.0.1:6379", help = "Run an in-memory key-value cache for live sessions (`live.transport = \"kv\"`) on ADDR, until stopped. Beyond this machine, set RSR_KV_PASSWORD first")]
    pub serve_kv: Option<String>,
}

fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(d).join("rsr");
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join(".local").join("share").join("rsr")
}

fn is_github_shorthand(s: &str) -> bool {
    let mut parts = s.split('/');
    let ok = |p: Option<&str>| {
        p.is_some_and(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        })
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

pub fn resolve_repo(arg: Option<&str>, dir: Option<PathBuf>) -> Result<PathBuf> {
    let Some(arg) = arg else {
        return Ok(std::env::current_dir()?);
    };
    if Path::new(arg).exists() {
        return Ok(PathBuf::from(arg));
    }
    let url = if is_github_shorthand(arg) {
        format!("https://github.com/{arg}.git")
    } else {
        arg.to_string()
    };
    let name = url
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .rsplit(['/', ':'])
        .next()
        .unwrap_or("repo")
        .to_string();
    let dest = dir.unwrap_or_else(|| {
        data_dir()
            .join("live")
            .join(format!("{name}-{}", &sha256_hex(url.as_bytes())[..8]))
    });
    if dest.join(".git").exists() {
        ui::info(&format!("using existing clone at {}", dest.display()));
        let git = Git::new(&dest);
        let _ = git.ok(&["fetch", "-q", "origin"]);
    } else {
        ui::info(&format!("cloning {url} into {}", dest.display()));
        std::fs::create_dir_all(dest.parent().context("bad clone destination")?)?;
        Git::clone(&url, &dest)?;
    }
    Ok(dest)
}

fn serve_kv(listen: &str) -> Result<()> {
    let password = std::env::var("RSR_KV_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty());
    let loopback = listen
        .parse::<std::net::SocketAddr>()
        .map(|a| a.ip().is_loopback())
        .unwrap_or_else(|_| listen.starts_with("localhost:"));
    if !loopback && password.is_none() {
        bail!(
            "set RSR_KV_PASSWORD before serving beyond this machine, so only your partners \
             can read the session (they set the same RSR_KV_PASSWORD)"
        );
    }
    let addr = kv::server::start(listen, password.clone())?;
    ui::ok(&format!(
        "live session cache listening on {addr} (in memory; Ctrl-C to stop)"
    ));
    ui::info(&format!(
        "partners set [live] transport = \"kv\" and url = \"redis://<this host>:{}\"{}",
        addr.port(),
        if password.is_some() {
            ", and the same RSR_KV_PASSWORD"
        } else {
            ""
        }
    ));
    ui::info("the cache is not encrypted: use it on a private network or through an SSH tunnel");
    loop {
        std::thread::park();
    }
}

pub fn run(args: Args) -> Result<()> {
    let result = run_args(args);
    transport::leave_caches();
    result
}

fn run_args(args: Args) -> Result<()> {
    if let Some(listen) = &args.serve_kv {
        return serve_kv(listen);
    }
    let join = match args.join.as_deref() {
        Some("-") => Some(ui::input_required("Join code:", None)?),
        other => other.map(str::to_string),
    };
    let code = match join.as_deref() {
        Some(j) if !code::is_change_id(j) => Some(JoinCode::parse(j)?),
        _ => None,
    };
    let mut repo = args.repo.clone();
    if let Some(c) = code.as_ref().filter(|_| repo.is_none()) {
        repo = clone_for(c);
        if let Some(url) = &repo {
            confirm_repo(c, url)?;
        }
    }
    let root = resolve_repo(repo.as_deref(), args.dir.clone())?;
    let mut ctx = Ctx::load(&root)?;
    if let Some(c) = &code {
        ctx.config.live.kvc.ticket = c.ticket.clone();
        if c.ticket.is_none() && ctx.config.live.transport == "kvc" {
            ctx.config.live.transport = "git".into();
        }
    }
    if let Some(r) = &ctx.records {
        let keep = rsr_core::records::live_id_of(&ctx.git);
        if let Ok(ids) = r.prune_live(keep.as_deref()) {
            for id in ids {
                ui::info(&format!(
                    "live session {id} is merged into the records: removed its worktree and branch"
                ));
            }
        }
    }
    let remote = transport::remote(&ctx);
    let channel = transport::Channel::open(&ctx)?;
    if channel.needs_git_remote() && !ctx.git.has_remote(&remote) {
        bail!("live sessions need a shared git remote named '{remote}' (set live.remote in .rsr/config.toml)");
    }
    if args.list {
        for (id, title) in channel.list_sessions(&ctx)? {
            println!("{} {title}", ui::cyan(&id));
        }
        return Ok(());
    }
    let join = match &code {
        Some(c) => Some(c.change.clone()),
        None => join.map(|j| j.trim().to_string()),
    };
    let id = match join {
        Some(id) => {
            agree_to_session(&ctx, &channel, Some(&id), None)?;
            session::join(&mut ctx, &id)?.id
        }
        None => match resume_id(&ctx)? {
            Some(id) => session::join(&mut ctx, &id)?.id,
            None => {
                let open = if args.new {
                    vec![]
                } else {
                    channel.list_sessions(&ctx)?
                };
                let mut chosen = None;
                if !open.is_empty() {
                    let labels: Vec<String> = open
                        .iter()
                        .map(|(id, t)| format!("join {id} {t}"))
                        .chain(std::iter::once("start a new session".to_string()))
                        .collect();
                    let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
                    let i = ui::select("Open live sessions:", &refs, 0)?;
                    chosen = open.get(i).map(|(id, _)| id.clone());
                }
                match chosen {
                    Some(id) => {
                        agree_to_session(&ctx, &channel, Some(&id), None)?;
                        session::join(&mut ctx, &id)?.id
                    }
                    None => {
                        let title = match args.title {
                            Some(t) => t,
                            None => ui::input_required(
                                "Title of the change you'll build together:",
                                None,
                            )?,
                        };
                        let url = consent::ask_records_url(&ctx)?;
                        agree_to_session(&ctx, &channel, None, url.as_deref())?;
                        let c = session::create(&mut ctx, &title, url.as_deref())?;
                        ui::ok(&format!(
                            "started live session {} on branch {}",
                            c.id,
                            transport::branch_name(&c.id)
                        ));
                        c.id
                    }
                }
            }
        },
    };
    repl::run(&ctx, &id)
}

fn agree_to_session(
    ctx: &Ctx,
    channel: &transport::Channel,
    join: Option<&str>,
    records_url: Option<&str>,
) -> Result<()> {
    let branch = transport::branch_name(join.unwrap_or("<change-id>"));
    let mut lines = vec![format!(
        "rsr commits the code that the agent writes on each turn to the branch {branch} in this \
         repository."
    )];
    let config = ctx.repo.rel(&ctx.repo.config_path());
    if join.is_none() && !ctx.repo.is_initialized() {
        lines.extend(consent::init_lines(ctx, None, records_url));
        lines.push("rsr commits these files on the session branch.".into());
    } else {
        lines.push(format!(
            "{} holds your public key. rsr adds it if it is not there yet, and commits it on the \
             session branch.",
            ctx.repo.rel(&ctx.key_path())
        ));
        if let Some(url) = records_url {
            lines.push(format!(
                "{config} gets a [records] table with the URL {url}. rsr commits it on the \
                 session branch."
            ));
        }
    }
    lines.extend(channel.writes(ctx));
    let what = "The session's records, which are the intent, every prompt and reply, the \
                decisions and the sign-offs,";
    let url = records_url
        .map(str::to_string)
        .or_else(|| ctx.records.as_ref().map(|r| r.display_url()));
    lines.push(match (url, join.is_some(), ctx.force_project_records) {
        (Some(url), _, _) => format!(
            "{what} go to the records repository {url}. rsr pushes them there after every update \
             and when everyone has signed off."
        ),
        (None, true, false) => format!(
            "{what} go to the records repository that the session's {config} names. rsr pushes \
             them there after every update and when everyone has signed off. rsr stops if the \
             session has no records repository."
        ),
        (None, true, true) => format!(
            "{what} go to the records repository that the session's {config} names. If it names \
             none, they are committed on the code branch in this repository, because you passed \
             {FORCE_FLAG}."
        ),
        (None, false, _) => format!(
            "{what} are committed on the code branch in this repository, because you passed \
             {FORCE_FLAG}."
        ),
    });
    let (intro, question) = match join {
        Some(_) => (
            "rsr live does the following when you join this session.",
            "Join the session?",
        ),
        None => (
            "rsr live does the following in this session.",
            "Start the session?",
        ),
    };
    consent::agree(intro, &lines, question)
}

fn clone_for(code: &JoinCode) -> Option<String> {
    if code.repo.is_empty() {
        return None;
    }
    let here = Git::new(std::env::current_dir().ok()?);
    let remotes = here.run(&["remote"]).unwrap_or_default();
    let cloned = remotes.lines().any(|r| {
        here.remote_url(r.trim())
            .is_some_and(|url| code::public_url(&url) == code.repo)
    });
    (!cloned).then(|| code.repo.clone())
}

fn confirm_repo(code: &JoinCode, url: &str) -> Result<()> {
    let question = format!(
        "This join code is for live session {} in the repository {url}. Use this repository?",
        code.change
    );
    if std::io::stdin().is_terminal() && !ui::confirm(&question, true)? {
        bail!("stopped before using the repository {url}");
    }
    Ok(())
}

fn resume_id(ctx: &Ctx) -> Result<Option<String>> {
    let Some(id) = ctx
        .git
        .current_branch()
        .and_then(|b| b.strip_prefix(transport::BRANCH_PREFIX).map(str::to_string))
    else {
        return Ok(None);
    };
    let Ok(change) = Change::load(ctx, &id) else {
        return Ok(None);
    };
    let me = ctx.me();
    Ok((change.mode == Mode::Live
        && change
            .participants(ctx)?
            .iter()
            .any(|p| p.key.fingerprint == me))
    .then_some(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorthand_detection() {
        assert!(is_github_shorthand("colwill/rsr"));
        assert!(!is_github_shorthand("https://github.com/colwill/rsr"));
        assert!(!is_github_shorthand("a/b/c"));
        assert!(!is_github_shorthand("git@github.com:colwill/rsr.git"));
    }
}
