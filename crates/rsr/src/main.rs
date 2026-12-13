//! `rsr` — RunSR: a sentient review process for code instead of old-school PRs.
//!
//! This binary is a thin dispatcher; each sub-command lives in its own crate.

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use rsr_core::branches;
use rsr_core::change::{self, Change, Mode};
use rsr_core::{ui, Check, Ctx, Records, StepStatus};
use std::sync::{Mutex, OnceLock};

#[derive(Parser, Debug)]
#[command(
    name = "rsr",
    version,
    about = "RunSR — sentient review process for code",
    long_about = "Run `rsr` for the guided flow (intent → ledger → summary → audit → decisions → sign-off),\n\
                  `rsr <step>` to resume a step, or `rsr live` to pair program."
)]
struct Cli {
    #[arg(
        long,
        global = true,
        help = "Operate on this change instead of the branch's active change"
    )]
    change: Option<String>,
    #[arg(
        long,
        global = true,
        help = "Run on or against `main` (or `master`), which rsr refuses by default: changes go to `rsr/default`. RSR_USE_MAIN=1 does the same for the hook and CI"
    )]
    use_main: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    #[command(about = "1. Create and approve the intent contract")]
    Intent(rsr_intent::Args),
    #[command(about = "2. Record the session: prompts, agent actions, notes")]
    Ledger(rsr_ledger::Args),
    #[command(about = "3. Summarise the change and acknowledge flagged risks")]
    Summary(rsr_summary::Args),
    #[command(about = "4. Audit a statistically sized random sample of the change")]
    Audit(rsr_audit::Args),
    #[command(about = "5. Record and endorse decisions; explain code with `decisions why`")]
    Decisions(rsr_decisions::Args),
    #[command(about = "Sign off and write the PR summary")]
    Pr(rsr_pr::Args),
    #[command(about = "Pair programming in lock-step over a shared git branch")]
    Live(rsr_live::Args),
    #[command(about = "Initialise .rsr/ in this repository")]
    Init {
        #[arg(
            long,
            help = "Branch that changes go to (default: rsr/default, created from the mainline)"
        )]
        base: Option<String>,
        #[arg(
            long,
            value_name = "URL",
            help = "Keep the records in this git repository instead of in .rsr/ with the code"
        )]
        records: Option<String>,
        #[arg(long, help = "Also install the Claude Code ledger hook")]
        hook: bool,
    },
    #[command(about = "Show where the records are kept, and push and fetch them now")]
    Records,
    #[command(about = "Start a new change on this branch")]
    New { title: Vec<String> },
    #[command(about = "Show the step checklist for the change")]
    Status,
    #[command(about = "List changes in this repository")]
    Changes,
    #[command(about = "Run every deterministic verifier (exit 1 on failure). Suitable for CI")]
    Verify {
        #[arg(long, help = "Verify every change in the repository")]
        all: bool,
        #[arg(long, help = "Also run the intent's test command")]
        run_tests: bool,
        #[arg(
            long,
            value_name = "REV",
            conflicts_with = "all",
            help = "Verify a merged commit instead: that its Rsr-Records trailer is the digest of the manifest everyone signed, that it brings the code the records cover, and the records of the changes its Rsr-Change trailers name"
        )]
        commit: Option<String>,
    },
    #[command(about = "Install this binary (default ~/.local/bin)")]
    Install(rsr_install::Args),
}

type StatusFn = fn(&Ctx, &Change) -> Result<StepStatus>;
type InteractiveFn = fn(&Ctx, &Change) -> Result<()>;

const STEPS: [(&str, StatusFn, InteractiveFn); 6] = [
    ("intent", rsr_intent::status, rsr_intent::interactive),
    ("ledger", rsr_ledger::status, rsr_ledger::interactive),
    ("summary", rsr_summary::status, rsr_summary::interactive),
    ("audit", rsr_audit::status, rsr_audit::interactive),
    (
        "decisions",
        rsr_decisions::status,
        rsr_decisions::interactive,
    ),
    ("pr", rsr_pr::status, rsr_pr::interactive),
];

fn main() {
    let cli = Cli::parse();
    if let Some(Cmd::Ledger(args)) = &cli.cmd {
        if args.is_hook() {
            rsr_ledger::hook_main();
            return;
        }
    }
    let _ = RUN.set(RunInfo {
        label: label(&cli.cmd),
        strict: matches!(cli.cmd, Some(Cmd::Verify { .. })),
    });
    let result = run(cli);
    finish_records();
    if let Err(e) = result {
        eprintln!("{} {e:#}", ui::red("error:"));
        std::process::exit(1);
    }
}

struct RunInfo {
    label: &'static str,
    strict: bool,
}

static RUN: OnceLock<RunInfo> = OnceLock::new();
static SYNC: Mutex<Option<Records>> = Mutex::new(None);

fn label(cmd: &Option<Cmd>) -> &'static str {
    match cmd {
        None => "rsr",
        Some(Cmd::Intent(_)) => "rsr intent",
        Some(Cmd::Ledger(_)) => "rsr ledger",
        Some(Cmd::Summary(_)) => "rsr summary",
        Some(Cmd::Audit(_)) => "rsr audit",
        Some(Cmd::Decisions(_)) => "rsr decisions",
        Some(Cmd::Pr(_)) => "rsr pr",
        Some(Cmd::Live(_)) => "rsr live",
        Some(Cmd::Init { .. }) => "rsr init",
        Some(Cmd::Records) => "rsr records",
        Some(Cmd::New { .. }) => "rsr new",
        Some(Cmd::Status) => "rsr status",
        Some(Cmd::Changes) => "rsr changes",
        Some(Cmd::Verify { .. }) => "rsr verify",
        Some(Cmd::Install(_)) => "rsr install",
    }
}

fn begin_records(ctx: &Ctx) -> Result<()> {
    let Some(r) = &ctx.records else {
        return Ok(());
    };
    let result = match r.pull() {
        Ok(()) => Ok(()),
        Err(e) if RUN.get().is_some_and(|run| run.strict) => {
            return Err(e.context("verification needs the current records"));
        }
        Err(e) => {
            ui::warn(&format!("{e:#}; using this clone's copy of the records"));
            Ok(())
        }
    };
    *SYNC.lock().unwrap_or_else(|e| e.into_inner()) = Some(r.clone());
    prune_live(ctx, r);
    result
}

fn prune_live(ctx: &Ctx, r: &Records) {
    let keep = rsr_core::records::live_id_of(&ctx.git);
    match r.prune_live(keep.as_deref()) {
        Ok(ids) => {
            for id in ids {
                ui::info(&format!(
                    "live session {id} is merged into the records: removed its worktree and branch"
                ));
            }
        }
        Err(e) => ui::warn(&format!("could not tidy up finished live sessions: {e:#}")),
    }
}

fn finish_records() {
    let Some(r) = SYNC.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return;
    };
    let label = RUN.get().map_or("rsr", |run| run.label);
    if let Err(e) = r.sync(label) {
        ui::warn(&format!(
            "{e:#}. The records are committed in {}, and rsr pushes them next time",
            r.clone.display()
        ));
    }
}

fn cwd() -> Result<std::path::PathBuf> {
    Ok(std::env::current_dir()?)
}

fn run(cli: Cli) -> Result<()> {
    branches::use_main(cli.use_main);
    let explicit = cli.change.as_deref();
    match cli.cmd {
        None => guided(explicit),
        Some(Cmd::Install(args)) => rsr_install::run(args),
        Some(Cmd::Live(args)) => rsr_live::run(args),
        Some(Cmd::Init {
            base,
            records,
            hook,
        }) => {
            let mut ctx = Ctx::load(&cwd()?)?;
            let init = ctx.init(base.as_deref())?;
            report_init(&ctx, &init);
            ui::ok(&format!(
                "initialised {} (base branch '{}')",
                ctx.repo.rel(&ctx.repo.dir()),
                ctx.config.base
            ));
            if let Some(url) = records {
                set_records(&mut ctx, &url)?;
            }
            move_off_main(&ctx);
            if hook {
                let f = rsr_ledger::install_hook(&ctx, false)?;
                ui::ok(&format!(
                    "Claude Code hook installed in {}",
                    ctx.repo.rel(&f)
                ));
            }
            print_ccc(&ctx);
            Ok(())
        }
        Some(Cmd::Records) => {
            let ctx = initialised()?;
            match &ctx.records {
                None => ui::info(&format!(
                    "records are kept in {} and committed with the code; \
                     `rsr init --records <url>` keeps them in a repository of their own",
                    ctx.repo.rel(&ctx.repo.dir())
                )),
                Some(r) => {
                    ui::info(&format!(
                        "records are kept in {} (branch '{}', folder '{}'); this clone's copy is in {}",
                        r.display_url(),
                        r.branch,
                        r.repo_id,
                        ctx.repo.rel(&r.clone)
                    ));
                    r.sync("rsr records")?;
                    ui::ok("records fetched and pushed");
                }
            }
            Ok(())
        }
        Some(Cmd::New { title }) => {
            let ctx = initialised()?;
            let title = if title.is_empty() {
                ui::input_required("Title of the change:", None)?
            } else {
                title.join(" ")
            };
            let c = new_change(&ctx, &title)?;
            print_checklist(&ctx, &c)
        }
        Some(Cmd::Status) => {
            let ctx = initialised()?;
            let c = change::resolve(&ctx, explicit)?;
            print_checklist(&ctx, &c)?;
            print_ccc(&ctx);
            Ok(())
        }
        Some(Cmd::Changes) => {
            let ctx = initialised()?;
            let active = change::active(&ctx)?.map(|c| c.id);
            for c in Change::list(&ctx)? {
                let mark = if Some(&c.id) == active.as_ref() {
                    ui::green("*")
                } else {
                    " ".into()
                };
                println!(
                    "{mark} {} {:<5} {}  {}",
                    ui::cyan(&c.id),
                    c.mode.to_string(),
                    c.title,
                    ui::dim(&c.branch.unwrap_or_default())
                );
            }
            Ok(())
        }
        Some(Cmd::Verify {
            all,
            run_tests,
            commit,
        }) => {
            let ctx = initialised()?;
            let mut failed = 0;
            let mut count = |checks: Vec<Check>| {
                for check in checks {
                    check.print();
                    if !check.ok {
                        failed += 1;
                    }
                }
            };
            if let Some(rev) = commit {
                let merged = rsr_pr::merged(&ctx, &rev)?;
                if merged.changes.is_empty() {
                    bail!(
                        "commit {} has no Rsr-Change trailer: it was not merged with the lines \
                         PR.md ends with",
                        &merged.sha[..10]
                    );
                }
                for id in &merged.changes {
                    let c = match Change::load(&ctx, id) {
                        Ok(c) => c,
                        Err(e) => {
                            ui::heading(id);
                            count(vec![Check::fail("records", format!("{e:#}"))]);
                            continue;
                        }
                    };
                    ui::heading(&format!(
                        "{} — {} (merged in {})",
                        c.id,
                        c.title,
                        &merged.sha[..10]
                    ));
                    count(verify_merged(&ctx, &c, &merged)?);
                }
            } else {
                let changes = if all {
                    Change::list(&ctx)?
                } else {
                    vec![change::resolve(&ctx, explicit)?]
                };
                for c in &changes {
                    ui::heading(&format!("{} — {}", c.id, c.title));
                    count(verify_change(&ctx, c, run_tests)?);
                }
            }
            if failed > 0 {
                bail!("{failed} check(s) failed");
            }
            ui::ok("all checks passed");
            Ok(())
        }
        Some(Cmd::Intent(args)) => {
            let ctx = initialised()?;
            let c = match explicit {
                Some(_) => change::resolve(&ctx, explicit)?,
                None => match change::active(&ctx)? {
                    Some(c) => c,
                    None => {
                        new_change(&ctx, &ui::input_required("Title of the new change:", None)?)?
                    }
                },
            };
            rsr_intent::run(&ctx, &c, args)
        }
        Some(Cmd::Ledger(args)) => with_change(explicit, |ctx, c| rsr_ledger::run(ctx, c, args)),
        Some(Cmd::Summary(args)) => with_change(explicit, |ctx, c| rsr_summary::run(ctx, c, args)),
        Some(Cmd::Audit(args)) => with_change(explicit, |ctx, c| rsr_audit::run(ctx, c, args)),
        Some(Cmd::Pr(args)) => with_change(explicit, |ctx, c| rsr_pr::run(ctx, c, args)),
        Some(Cmd::Decisions(args)) => {
            let ctx = initialised()?;
            let c = if args.needs_change() {
                Some(change::resolve(&ctx, explicit)?)
            } else {
                change::resolve(&ctx, explicit).ok()
            };
            rsr_decisions::run(&ctx, c.as_ref(), args)
        }
    }
}

fn initialised() -> Result<Ctx> {
    let mut ctx = Ctx::load(&cwd()?)?;
    branches::check(&ctx)?;
    if !ctx.repo.is_initialized() {
        let init = ctx.init(None)?;
        report_init(&ctx, &init);
        ui::info(&format!(
            "initialised .rsr/ (base branch '{}')",
            ctx.config.base
        ));
    }
    begin_records(&ctx)?;
    Ok(ctx)
}

fn set_records(ctx: &mut Ctx, url: &str) -> Result<()> {
    ctx.set_records_url(url)?;
    let r = ctx.records.as_ref().expect("records were just set");
    ui::ok(&format!(
        "records go to {} (folder '{}'); commit .rsr/config.toml so your team's go there too",
        r.display_url(),
        r.repo_id
    ));
    begin_records(ctx)
}

fn with_change(explicit: Option<&str>, f: impl FnOnce(&Ctx, &Change) -> Result<()>) -> Result<()> {
    let ctx = initialised()?;
    let c = change::resolve(&ctx, explicit)?;
    branches::check_branch(c.branch.as_deref())?;
    f(&ctx, &c)
}

fn report_init(ctx: &Ctx, init: &rsr_core::Init) {
    let base = &ctx.config.base;
    if let Some(from) = &init.created_from {
        ui::ok(&format!("created branch '{base}' from {from}"));
        if ctx.git.has_remote(&ctx.config.live.remote) {
            ui::info(&format!(
                "push it so your team works from it too: git push -u {} {base}",
                ctx.config.live.remote
            ));
        }
    }
    if let Some(prev) = &init.previous_base {
        ui::ok(&format!("base branch changed from '{prev}' to '{base}'"));
    }
}

fn move_off_main(ctx: &Ctx) {
    let Some(current) = ctx.git.current_branch() else {
        return;
    };
    if !branches::is_protected(&current) || branches::main_allowed() {
        return;
    }
    let base = &ctx.config.base;
    if ctx.git.ok(&["switch", "-q", base]) {
        ui::ok(&format!(
            "switched from '{current}' to '{base}': start changes from here"
        ));
    } else {
        ui::warn(&format!(
            "still on '{current}' (git could not switch with your local changes): \
             run `git switch {base}` before using rsr"
        ));
    }
}

fn new_change(ctx: &Ctx, title: &str) -> Result<Change> {
    let c = Change::create(ctx, title, Mode::Solo, None)?;
    change::set_active(ctx, &c.id)?;
    ui::ok(&format!("started change {} \"{}\"", c.id, c.title));
    Ok(c)
}

fn statuses(ctx: &Ctx, c: &Change) -> Result<Vec<(&'static str, StepStatus)>> {
    STEPS
        .iter()
        .map(|(name, status, _)| Ok((*name, status(ctx, c)?)))
        .collect()
}

fn print_checklist(ctx: &Ctx, c: &Change) -> Result<()> {
    ui::heading(&format!(
        "{} — {} ({}{})",
        c.id,
        c.title,
        c.mode,
        c.branch
            .as_deref()
            .map(|b| format!(", {b}"))
            .unwrap_or_default()
    ));
    for (i, (name, st)) in statuses(ctx, c)?.iter().enumerate() {
        let n = if i < 5 {
            format!("{}", i + 1)
        } else {
            " ".into()
        };
        println!("  {} {n} {:<10} {}", st.glyph(), name, ui::dim(st.detail()));
    }
    Ok(())
}

fn print_ccc(ctx: &Ctx) {
    use rsr_ccc::Detection;
    match rsr_ccc::detect(&ctx.config.ccc) {
        Detection::Found(c) => ui::info(&format!(
            "ccc {}: change briefs include its impact analysis",
            c.version
        )),
        d @ Detection::TooOld { .. } => ui::info(&format!(
            "{}: upgrade it to add its impact analysis to change briefs",
            d.describe()
        )),
        Detection::Missing { required: true } => {
            ui::warn("ccc is required ([ccc] mode = \"on\") but is not installed")
        }
        _ => {}
    }
}

fn verify_change(ctx: &Ctx, c: &Change, run_tests: bool) -> Result<Vec<Check>> {
    let mut checks = rsr_intent::verify(ctx, c, run_tests)?;
    checks.extend(rsr_ledger::verify(ctx, c)?);
    checks.extend(rsr_summary::verify(ctx, c)?);
    checks.extend(rsr_audit::verify(ctx, c)?);
    checks.extend(rsr_decisions::verify(ctx, c)?);
    checks.extend(rsr_pr::verify(ctx, c)?);
    Ok(checks)
}

fn verify_merged(ctx: &Ctx, c: &Change, merged: &rsr_pr::Merged) -> Result<Vec<Check>> {
    let mut checks = rsr_pr::verify_merge(ctx, c, merged)?;
    checks.extend(rsr_ledger::verify(ctx, c)?);
    checks.extend(rsr_audit::verify(ctx, c)?);
    checks.extend(rsr_decisions::verify(ctx, c)?);
    checks.extend(rsr_pr::verify(ctx, c)?);
    Ok(checks)
}

fn guided(explicit: Option<&str>) -> Result<()> {
    let mut ctx = Ctx::load(&cwd()?)?;
    if !ctx.repo.is_initialized() {
        ui::heading("RunSR — this repository has no .rsr/ yet");
        let base = ui::input(
            "Branch that changes go to (not main):",
            Some(branches::DEFAULT_BASE),
        )?;
        let init = ctx.init(Some(&base))?;
        report_init(&ctx, &init);
        ui::ok("initialised .rsr/");
        let url = ui::input(
            "Git repository for the records (empty: keep them in .rsr/ with the code):",
            None,
        )?;
        if !url.trim().is_empty() {
            set_records(&mut ctx, &url)?;
        }
        move_off_main(&ctx);
        print_ccc(&ctx);
        if ui::confirm(
            "Install the Claude Code hook so prompts are recorded automatically?",
            true,
        )? {
            let f = rsr_ledger::install_hook(&ctx, false)?;
            ui::ok(&format!("hook installed in {}", ctx.repo.rel(&f)));
        }
    }
    branches::check(&ctx)?;
    begin_records(&ctx)?;
    let c = match explicit {
        Some(_) => {
            let c = change::resolve(&ctx, explicit)?;
            branches::check_branch(c.branch.as_deref())?;
            c
        }
        None => match change::active(&ctx)? {
            Some(c) => c,
            None => {
                ui::heading("No active change on this branch.");
                new_change(
                    &ctx,
                    &ui::input_required("What are we changing? (title):", None)?,
                )?
            }
        },
    };
    if c.mode == Mode::Live {
        ui::info("this is a live (pair) change — continue it with `rsr live`");
    }
    loop {
        print_checklist(&ctx, &c)?;
        let sts = statuses(&ctx, &c)?;
        let Some(idx) = sts.iter().position(|(_, st)| !st.is_done()) else {
            ui::ok("every step is complete");
            let p = rsr_pr::pr_path(&ctx, &c);
            if p.exists() {
                rsr_pr::print_next_steps(&ctx, &c, &p);
            }
            return Ok(());
        };
        let (name, _, interactive) = STEPS[idx];
        if !ui::confirm(&format!("Continue with {name}?"), true)? {
            ui::info(&format!("resume any time with `rsr` or `rsr {name}`"));
            return Ok(());
        }
        let before = sts[idx].1.clone();
        interactive(&ctx, &c)?;
        let after = STEPS[idx].1(&ctx, &c)?;
        if !after.is_done() && after == before {
            ui::info(&format!(
                "{name} is not complete yet — resume with `rsr {name}`"
            ));
            return Ok(());
        }
    }
}
