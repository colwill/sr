//! How a live session travels between partners. The code is on the branch `rsr/live/<change-id>`,
//! and each update is a git bundle sent through a cache that each participant keeps (`kvc`). The
//! code branch goes to git once everyone has signed off, and the records go to the records
//! repository after every update. When the cache cannot be used, the whole session moves to git.
//! A Redis-protocol cache (`kv`) and plain git are the other choices.
use crate::code::JoinCode;
use crate::kv::{Endpoint, Kv};
use anyhow::{bail, Context, Result};
use rsr_core::change::Change;
use rsr_core::util::first_line;
use rsr_core::{ui, Ctx, Git, Records};
use rsr_kvc::portmap::{self, Scope};
use rsr_kvc::{Event, Expect, Node, Op, Outcome, Role, Router};
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const BRANCH_PREFIX: &str = "rsr/live/";

pub fn branch_name(change_id: &str) -> String {
    format!("{BRANCH_PREFIX}{change_id}")
}

fn session_id(branch: &str) -> &str {
    branch.strip_prefix(BRANCH_PREFIX).unwrap_or(branch)
}

pub fn remote(ctx: &Ctx) -> String {
    ctx.config.live.remote.clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    Never,
    End,
    Turn,
}

pub struct KvChannel {
    backend: Backend,
    prefix: String,
    push: Push,
    poll: Duration,
    seen: RefCell<BTreeMap<String, u64>>,
    remote: String,
    git_poll: Duration,
    git_checked: RefCell<BTreeMap<String, Instant>>,
    git_down: Cell<bool>,
}

pub enum Channel {
    Git,
    Kv(Box<KvChannel>),
}

enum Backend {
    Redis {
        kv: RefCell<Kv>,
        endpoint: Endpoint,
        from_env: bool,
    },
    Kvc(Box<Kvc>),
}

struct Kvc {
    root: PathBuf,
    opts: rsr_kvc::Options,
    ticket: Option<String>,
}

static NODES: Mutex<BTreeMap<PathBuf, Node>> = Mutex::new(BTreeMap::new());

fn nodes() -> std::sync::MutexGuard<'static, BTreeMap<PathBuf, Node>> {
    NODES.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn leave_caches() {
    let all: Vec<Node> = std::mem::take(&mut *nodes()).into_values().collect();
    for node in all {
        node.leave();
    }
}

fn reach_lines(addrs: &[String], router: &Router) -> (Vec<String>, Vec<String>) {
    let lines = addrs
        .iter()
        .map(|a| format!("{a} ({})", who_can_reach(a, router)))
        .collect();
    let mut notes = vec![];
    let only_here = !addrs.is_empty()
        && addrs
            .iter()
            .all(|a| a.parse::<SocketAddr>().is_ok_and(|s| s.ip().is_loopback()));
    if only_here {
        notes.push(
            "This join code works on this machine only. To pair across machines, set \
             live.kvc.listen to an address partners can reach, such as \"0.0.0.0:7420\"."
                .into(),
        );
        return (lines, notes);
    }
    let port = addrs
        .first()
        .and_then(|a| a.parse::<SocketAddr>().ok())
        .map(|s| s.port());
    match router {
        Router::Forwarded { .. } => notes.push(router.to_string()),
        Router::Private { .. } => {
            notes.push(router.to_string());
            notes.push("Partners outside this network can connect through a VPN.".into());
        }
        Router::Failed(_) => {
            notes.push(router.to_string());
            notes.push(match port {
                Some(p) => format!(
                    "Partners outside this network can connect through a VPN, or after you \
                     forward port {p} to this machine in the router's settings."
                ),
                None => "Partners outside this network can connect through a VPN.".into(),
            });
        }
        Router::NotAsked(_) | Router::Asking => {}
    }
    (lines, notes)
}

fn who_can_reach(addr: &str, router: &Router) -> &'static str {
    let Ok(sa) = addr.parse::<SocketAddr>() else {
        return "as set in live.kvc.advertise";
    };
    if let Router::Forwarded { external, .. } = router {
        if SocketAddr::V4(*external) == sa {
            return "the internet, through your router";
        }
    }
    match portmap::scope(sa.ip()) {
        Scope::Loopback => "this machine only",
        Scope::Local => "this network",
        Scope::Shared => "your internet provider's network, or a VPN",
        Scope::Global if sa.is_ipv6() => "the internet over IPv6, unless a firewall blocks it",
        Scope::Global => "the internet",
        Scope::Unusable => "no one",
    }
}

fn parse_push(value: &str, setting: &str) -> Result<Push> {
    Ok(match value {
        "never" => Push::Never,
        "end" => Push::End,
        "turn" => Push::Turn,
        other => bail!("unknown {setting} '{other}' (use never, end or turn)"),
    })
}

fn repo_id(ctx: &Ctx) -> Result<String> {
    let roots = ctx.git.run(&["rev-list", "--max-parents=0", "HEAD"])?;
    let mut roots: Vec<&str> = roots.split_whitespace().collect();
    roots.sort_unstable();
    let root = roots.first().context("the repository has no commits")?;
    Ok(root[..12.min(root.len())].to_string())
}

impl Channel {
    pub fn open(ctx: &Ctx) -> Result<Channel> {
        let live = &ctx.config.live;
        let ticket = live.kvc.ticket.clone().filter(|t| !t.trim().is_empty());
        let env_url = std::env::var("RSR_KV_URL")
            .ok()
            .filter(|u| !u.trim().is_empty());
        let transport = match (&ticket, &env_url) {
            (Some(_), _) => "kvc",
            (None, Some(_)) => "kv",
            (None, None) => live.transport.as_str(),
        };
        match transport {
            "kvc" => return Channel::open_kvc(ctx, ticket),
            "git" => return Ok(Channel::Git),
            "kv" => {}
            other => bail!("unknown live.transport '{other}' (use kvc, kv or git)"),
        }
        let mut endpoint = Endpoint::parse(env_url.as_deref().unwrap_or(&live.kv.url))?;
        if env_url.is_none() && endpoint.password.is_some() {
            bail!(
                "live.kv.url in .rsr/config.toml holds a password, and that file is committed: \
                 remove it and set RSR_KV_PASSWORD instead"
            );
        }
        if let Some(p) = std::env::var("RSR_KV_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty())
        {
            endpoint.password = Some(p);
        }
        let push = parse_push(&live.kv.push, "live.kv.push")?;
        let kv = Kv::connect(&endpoint)
            .with_context(|| format!("the live session cache at {}", endpoint.display()))?;
        Ok(Channel::Kv(Box::new(KvChannel {
            backend: Backend::Redis {
                kv: RefCell::new(kv),
                from_env: env_url.is_some(),
                endpoint,
            },
            prefix: format!("{}:{}", live.kv.namespace, repo_id(ctx)?),
            push,
            poll: Duration::from_millis(live.kv.poll_millis.max(50)),
            seen: RefCell::default(),
            remote: remote(ctx),
            git_poll: Duration::from_secs(live.poll_seconds.max(1)),
            git_checked: RefCell::default(),
            git_down: Cell::new(false),
        })))
    }

    fn open_kvc(ctx: &Ctx, ticket: Option<String>) -> Result<Channel> {
        let c = &ctx.config.live.kvc;
        let opts = rsr_kvc::Options {
            name: ctx.identity.name.clone(),
            listen: c.listen.clone(),
            advertise: c.advertise.clone(),
            port_mapping: c.router.then(portmap::Config::default),
            grace: Duration::from_secs(c.grace_seconds.max(1)),
            ..rsr_kvc::Options::default()
        };
        Ok(Channel::Kv(Box::new(KvChannel {
            backend: Backend::Kvc(Box::new(Kvc {
                root: ctx.repo.local_dir().join("kvc"),
                opts,
                ticket,
            })),
            prefix: "rsr".into(),
            push: parse_push(&c.push, "live.kvc.push")?,
            poll: Duration::from_millis(c.poll_millis.max(50)),
            seen: RefCell::default(),
            remote: remote(ctx),
            git_poll: Duration::from_secs(ctx.config.live.poll_seconds.max(1)),
            git_checked: RefCell::default(),
            git_down: Cell::new(false),
        })))
    }

    pub fn describe(&self, ctx: &Ctx) -> String {
        match self {
            Channel::Git => format!("git remote '{}'", remote(ctx)),
            Channel::Kv(k) => match &k.backend {
                Backend::Redis { endpoint, .. } => format!("cache at {}", endpoint.display()),
                Backend::Kvc(_) => "a cache each participant keeps (rsr-kvc)".into(),
            },
        }
    }

    pub fn describe_session(&self, ctx: &Ctx, id: &str) -> String {
        match self {
            Channel::Kv(k) if k.via_git(id) => format!(
                "git remote '{}', because the session cache could not be used",
                k.remote
            ),
            Channel::Kv(k) if k.push == Push::Turn && !k.git_down.get() => format!(
                "{}, with a copy on git remote '{}'",
                self.describe(ctx),
                k.remote
            ),
            _ => self.describe(ctx),
        }
    }

    pub fn uses_git(&self, id: &str) -> bool {
        match self {
            Channel::Git => true,
            Channel::Kv(k) => k.via_git(id),
        }
    }

    pub fn cache_ticket(&self, id: &str) -> Option<String> {
        let Channel::Kv(k) = self else { return None };
        let Backend::Kvc(c) = &k.backend else {
            return None;
        };
        if k.via_git(id) {
            return None;
        }
        c.node(id).ok().map(|n| n.ticket())
    }

    pub fn join_code(&self, repo: &str, id: &str) -> Option<String> {
        JoinCode::new(repo, id, self.cache_ticket(id)).encode().ok()
    }

    pub fn join_command(&self, repo: &str, id: &str) -> String {
        let command = match self.join_code(repo, id) {
            Some(code) => format!("rsr live --join {code}"),
            None => format!("rsr live {repo} --join {id}"),
        };
        match self {
            Channel::Kv(k) if !k.via_git(id) => match &k.backend {
                Backend::Redis {
                    endpoint,
                    from_env: true,
                    ..
                } => format!("RSR_KV_URL={} {command}", endpoint.display()),
                _ => command,
            },
            _ => command,
        }
    }

    pub fn reach(&self, id: &str) -> (Vec<String>, Vec<String>) {
        let Channel::Kv(k) = self else {
            return (vec![], vec![]);
        };
        let Backend::Kvc(c) = &k.backend else {
            return (vec![], vec![]);
        };
        let Some(node) = c.running(id) else {
            return (vec![], vec![]);
        };
        let status = node.status();
        reach_lines(&status.addrs, &status.router)
    }

    pub fn poll(&self, ctx: &Ctx) -> Duration {
        match self {
            Channel::Git => Duration::from_secs(ctx.config.live.poll_seconds.max(1)),
            Channel::Kv(k) => k.poll,
        }
    }

    pub fn wait(&self, id: &str, poll: Duration) {
        if let Channel::Kv(k) = self {
            if k.via_git(id) {
                std::thread::sleep(k.git_poll.max(poll));
                return;
            }
            if let Backend::Kvc(c) = &k.backend {
                if let Some(node) = c.running(id) {
                    node.wait_for_change(node.seq(), poll);
                    return;
                }
            }
        }
        std::thread::sleep(poll);
    }

    pub fn notices(&self, repo: &str, id: &str) -> Vec<String> {
        let Channel::Kv(k) = self else { return vec![] };
        let Backend::Kvc(c) = &k.backend else {
            return vec![];
        };
        let Some(node) = c.running(id) else {
            return vec![];
        };
        node.events()
            .into_iter()
            .map(|e| match e {
                Event::TookOver { .. } => format!(
                    "{e} A partner who needs to rejoin runs {}",
                    self.join_command(repo, id)
                ),
                Event::Router(_) if node.is_creator() => format!(
                    "{e} The join code has changed. A partner who has not joined yet runs {}",
                    self.join_command(repo, id)
                ),
                e => e.to_string(),
            })
            .collect()
    }

    pub fn leave(&self, id: &str) {
        if let Channel::Kv(k) = self {
            if let Backend::Kvc(c) = &k.backend {
                if let Some(node) = nodes().remove(&c.dir(id)) {
                    node.leave();
                }
            }
        }
    }

    pub fn writes(&self, ctx: &Ctx) -> Vec<String> {
        let r = remote(ctx);
        let Channel::Kv(k) = self else {
            return vec![format!(
                "Every update goes to your partners through the git remote '{r}'. rsr pushes the \
                 code branch there after every update."
            )];
        };
        let mut lines = vec![match &k.backend {
            Backend::Kvc(_) => "Every update goes to your partners through a session cache that \
                                runs inside rsr live on each computer."
                .to_string(),
            Backend::Redis { endpoint, .. } => format!(
                "Every update goes to your partners through the cache at {}.",
                endpoint.display()
            ),
        }];
        lines.push(match k.push {
            Push::Turn => {
                format!("rsr pushes the code branch to the git remote '{r}' after every update.")
            }
            Push::End => format!(
                "rsr pushes the code branch to the git remote '{r}' once, after everyone has \
                 signed off."
            ),
            Push::Never => "rsr never pushes the code branch to a git remote. You push it \
                            yourself when you open the pull request."
                .to_string(),
        });
        if matches!(k.backend, Backend::Kvc(_)) {
            match k.push {
                Push::Turn => lines.push(format!(
                    "If the session cache cannot be used, the session moves to the git remote \
                     '{r}', and rsr then pushes the code branch there after every update."
                )),
                Push::End => lines.push(format!(
                    "If the session cache cannot start, the session uses the git remote '{r}' \
                     instead, and rsr then pushes the code branch there after every update. A \
                     partner who cannot reach the cache cannot join through git, because the \
                     code branch is not on git until everyone has signed off."
                )),
                Push::Never => {}
            }
        }
        lines
    }

    pub fn needs_git_remote(&self) -> bool {
        match self {
            Channel::Git => true,
            Channel::Kv(k) => k.push != Push::Never,
        }
    }

    pub fn tracking(&self, ctx: &Ctx, branch: &str) -> String {
        match self {
            Channel::Kv(k) if !k.via_git(session_id(branch)) => format!("refs/rsr/kv/{branch}"),
            _ => git_tracking(ctx, branch),
        }
    }

    fn records_tracking(&self, r: &Records, id: &str) -> String {
        match self {
            Channel::Kv(k) if !k.via_git(id) => kv_records_tracking(r, id),
            _ => git_records_tracking(r, id),
        }
    }

    pub fn fetch(&self, ctx: &Ctx, branch: &str) -> Result<bool> {
        match self {
            Channel::Git => git_fetch(ctx, branch, false),
            Channel::Kv(k) => k.fetch(ctx, branch),
        }
    }

    pub fn sync(&self, ctx: &Ctx, branch: &str) -> Result<bool> {
        if !self.fetch(ctx, branch)? {
            return Ok(false);
        }
        let mut moved = integrate(ctx, &self.tracking(ctx, branch))?;
        if let Some(r) = &ctx.records {
            let id = session_id(branch);
            moved |= integrate_records(r, id, &self.records_tracking(r, id))?;
        }
        Ok(moved)
    }

    pub fn open_records(&self, ctx: &Ctx, id: &str) -> Result<()> {
        if let Some(r) = &ctx.records {
            if !r.has_live(id) {
                let tracking = self.records_tracking(r, id);
                if !r.git().rev_exists(&tracking) && !self.fetch(ctx, &branch_name(id))? {
                    bail!("no live session {id} on the {}", self.describe(ctx));
                }
                integrate_records(r, id, &tracking)?;
            }
        }
        Ok(())
    }

    pub fn publish(&self, ctx: &Ctx, branch: &str, message: &str) -> Result<Option<String>> {
        ctx.git.add_all()?;
        let sha = ctx.git.commit(message)?;
        let id = session_id(branch);
        if let Some(r) = &ctx.records {
            r.save_live(id, message)?;
        }
        match self {
            Channel::Git => git_publish(ctx, branch)?,
            Channel::Kv(k) if k.via_git(id) => git_publish(ctx, branch)?,
            Channel::Kv(k) => {
                k.upload(ctx, branch)?;
                if k.push == Push::Turn {
                    k.copy_to_git(ctx, branch)?;
                } else {
                    k.copy_records_to_git(ctx, branch)?;
                }
            }
        }
        Ok(sha)
    }

    pub fn announce(&self, id: &str, title: &str) -> Result<()> {
        if let Channel::Kv(k) = self {
            match &k.backend {
                Backend::Redis { kv, .. } => {
                    let mut kv = kv.borrow_mut();
                    kv.set(
                        &k.key(id, "meta"),
                        json!({"title": title}).to_string().as_bytes(),
                    )?;
                    kv.sadd(&format!("{}:sessions", k.prefix), id)?;
                }
                Backend::Kvc(c) => {
                    if let Err(e) = c.create(id, title) {
                        if k.push == Push::Never {
                            return Err(e);
                        }
                        c.use_git(id)?;
                        ui::warn(&format!(
                            "could not start the session cache ({}). Live session {id} travels \
                             through git remote '{}' instead.",
                            first_line(&format!("{e:#}"), 160),
                            k.remote
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn finish(&self, ctx: &Ctx, branch: &str) -> Result<()> {
        if let Channel::Kv(k) = self {
            if k.push != Push::Never {
                backup(ctx, branch);
            }
            if let Backend::Redis { kv, .. } = &k.backend {
                kv.borrow_mut()
                    .srem(&format!("{}:sessions", k.prefix), session_id(branch))?;
            }
        }
        Ok(())
    }

    pub fn list_sessions(&self, ctx: &Ctx) -> Result<Vec<(String, String)>> {
        match self {
            Channel::Git => git_sessions(ctx),
            Channel::Kv(k) => {
                let kv = match &k.backend {
                    Backend::Redis { kv, .. } => kv,
                    Backend::Kvc(c) => {
                        return match c.listed() {
                            Ok(Some(found)) => Ok(vec![found]),
                            Err(e) if k.push == Push::Never || mismatch(&e) || wrong_code(&e) => {
                                Err(cache_error(e))
                            }
                            _ if k.push == Push::Never => Ok(vec![]),
                            _ => git_sessions(ctx),
                        };
                    }
                };
                let mut kv = kv.borrow_mut();
                let mut ids = kv.smembers(&format!("{}:sessions", k.prefix))?;
                ids.sort();
                ids.into_iter()
                    .map(|id| {
                        let title = kv
                            .get(&k.key(&id, "meta"))?
                            .and_then(|m| serde_json::from_slice::<serde_json::Value>(&m).ok())
                            .and_then(|m| m["title"].as_str().map(str::to_string))
                            .unwrap_or_default();
                        Ok((id, title))
                    })
                    .collect()
            }
        }
    }
}

impl KvChannel {
    fn key(&self, id: &str, what: &str) -> String {
        format!("{}:live:{id}:{what}", self.prefix)
    }

    fn slot(&self, id: &str, n: u64) -> String {
        self.key(id, &format!("v:{n}"))
    }

    fn seen(&self, branch: &str) -> u64 {
        self.seen.borrow().get(branch).copied().unwrap_or(0)
    }

    fn catch_up(&self, id: &str) -> Result<()> {
        if let Backend::Kvc(c) = &self.backend {
            let _ = c.node(id)?.sync(Duration::from_secs(5));
        }
        Ok(())
    }

    fn get(&self, id: &str, key: &str) -> Result<Option<Vec<u8>>> {
        match &self.backend {
            Backend::Redis { kv, .. } => kv.borrow_mut().get(key),
            Backend::Kvc(c) => Ok(c.node(id)?.get(key)),
        }
    }

    fn exists(&self, id: &str, key: &str) -> Result<bool> {
        match &self.backend {
            Backend::Redis { kv, .. } => kv.borrow_mut().exists(key),
            Backend::Kvc(c) => Ok(c.node(id)?.get(key).is_some()),
        }
    }

    fn claim(&self, id: &str, n: u64, bundle: &[u8]) -> Result<bool> {
        let (next, latest) = (self.slot(id, n + 1), self.key(id, "latest"));
        match &self.backend {
            Backend::Redis { kv, .. } => {
                let mut kv = kv.borrow_mut();
                if !kv.set_nx(&next, bundle)? {
                    return Ok(false);
                }
                kv.set(&latest, (n + 1).to_string().as_bytes())?;
                if n > 0 {
                    kv.expire(&self.slot(id, n), 600)?;
                }
                Ok(true)
            }
            Backend::Kvc(c) => {
                let mut ops = vec![
                    Op::put(next.clone(), bundle),
                    Op::put(latest, (n + 1).to_string()),
                ];
                if n > 1 {
                    ops.push(Op::delete(self.slot(id, n - 1)));
                }
                let outcome = c.node(id)?.write(vec![Expect::absent(next)], ops)?;
                Ok(matches!(outcome, Outcome::Committed(_)))
            }
        }
    }

    fn latest(&self, id: &str) -> Result<u64> {
        let mut n = self
            .get(id, &self.key(id, "latest"))?
            .and_then(|b| String::from_utf8(b).ok()?.trim().parse().ok())
            .unwrap_or(0);
        while self.exists(id, &self.slot(id, n + 1))? {
            n += 1;
        }
        Ok(n)
    }

    fn via_git(&self, id: &str) -> bool {
        matches!(&self.backend, Backend::Kvc(c) if c.via_git(id))
    }

    fn git_due(&self, branch: &str) -> bool {
        match self.git_checked.borrow().get(branch) {
            Some(t) => t.elapsed() >= self.git_poll,
            None => true,
        }
    }

    fn checked_git(&self, branch: &str) {
        self.git_checked
            .borrow_mut()
            .insert(branch.to_string(), Instant::now());
    }

    fn fetch(&self, ctx: &Ctx, branch: &str) -> Result<bool> {
        let id = session_id(branch);
        if self.via_git(id) {
            return git_fetch(ctx, branch, true);
        }
        if let Err(e) = self.catch_up(id) {
            return self.fall_back(ctx, branch, e);
        }
        let found = self.fetch_cache(ctx, branch)?;
        if self.push != Push::Never && !self.git_down.get() && self.git_due(branch) {
            self.check_git(ctx, branch)?;
            if self.via_git(id) {
                return Ok(true);
            }
        }
        Ok(found)
    }

    fn fall_back(&self, ctx: &Ctx, branch: &str, err: anyhow::Error) -> Result<bool> {
        let Backend::Kvc(c) = &self.backend else {
            return Err(err);
        };
        if self.push == Push::Never || mismatch(&err) || wrong_code(&err) {
            return Err(cache_error(err));
        }
        let id = session_id(branch);
        if !git_fetch(ctx, branch, true)? {
            return Err(err.context(format!(
                "live session {id} is not on git remote '{}' either",
                self.remote
            )));
        }
        c.use_git(id)?;
        self.checked_git(branch);
        ui::warn(&format!(
            "could not use the session cache ({}). This computer takes part in live session {id} \
             through git remote '{}', and your partner's rsr moves the session to git when it \
             sees your next update.",
            first_line(&format!("{err:#}"), 160),
            self.remote
        ));
        Ok(true)
    }

    fn check_git(&self, ctx: &Ctx, branch: &str) -> Result<()> {
        if self.fetch_git(ctx, branch)? && self.git_has_more(ctx, branch)? {
            self.switch_to_git(ctx, branch)?;
        }
        Ok(())
    }

    fn fetch_git(&self, ctx: &Ctx, branch: &str) -> Result<bool> {
        self.checked_git(branch);
        let r = &self.remote;
        let out = ctx.git.output_quiet(&[
            "fetch",
            "-q",
            r,
            &format!("+refs/heads/{branch}:refs/remotes/{r}/{branch}"),
        ])?;
        if !out.status.success() && !missing_ref(&out.stderr) {
            self.git_unreachable(&format!("git remote '{r}'"), &out.stderr);
            return Ok(false);
        }
        let id = session_id(branch);
        if let Some(rec) = ctx.records.as_ref().filter(|rec| rec.has_live(id)) {
            let out = rec.git().output_quiet(&[
                "fetch",
                "-q",
                &rec.url,
                &format!(
                    "+refs/heads/{}:{}",
                    rec.live_branch(id),
                    git_records_tracking(rec, id)
                ),
            ])?;
            if !out.status.success() && !missing_ref(&out.stderr) {
                let place = format!("the records repository {}", rec.display_url());
                self.git_unreachable(&place, &out.stderr);
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn git_has_more(&self, ctx: &Ctx, branch: &str) -> Result<bool> {
        if !git_ahead(ctx, branch) {
            return Ok(false);
        }
        self.catch_up(session_id(branch))?;
        self.fetch_cache(ctx, branch)?;
        Ok(git_ahead(ctx, branch))
    }

    fn git_unreachable(&self, place: &str, why: &[u8]) {
        if self.git_down.replace(true) {
            return;
        }
        ui::warn(&format!(
            "could not reach {place} ({}). The session continues through the cache only, and a \
             partner who cannot reach the cache cannot join through git until you restart rsr \
             live.",
            first_line(String::from_utf8_lossy(why).trim(), 160)
        ));
    }

    fn switch_to_git(&self, ctx: &Ctx, branch: &str) -> Result<()> {
        let Backend::Kvc(c) = &self.backend else {
            return Ok(());
        };
        let id = session_id(branch);
        c.use_git(id)?;
        ui::warn(&format!(
            "a partner sent an update through git remote '{}' because they could not use the \
             session cache. Live session {id} now travels through git for everyone.",
            self.remote
        ));
        git_fetch(ctx, branch, true)?;
        git_integrate(ctx, branch)?;
        git_publish(ctx, branch)
    }

    fn copy_to_git(&self, ctx: &Ctx, branch: &str) -> Result<()> {
        if self.git_down.get() {
            return Ok(());
        }
        let id = session_id(branch);
        let records = ctx.records.as_ref().filter(|rec| rec.has_live(id));
        let mut records_copied = true;
        if let Some(rec) = records {
            let wt = rec.live_git(id);
            let to = format!("HEAD:refs/heads/{}", rec.live_branch(id));
            records_copied = wt.ok_quiet(&["push", "-q", &rec.url, &to]);
            if records_copied {
                wt.run(&["update-ref", &git_records_tracking(rec, id), "HEAD"])?;
            }
        }
        let r = &self.remote;
        let code_copied =
            ctx.git
                .ok_quiet(&["push", "-q", r, &format!("HEAD:refs/heads/{branch}")]);
        if code_copied && records_copied {
            return Ok(());
        }
        if !self.fetch_git(ctx, branch)? {
            return Ok(());
        }
        if matches!(self.backend, Backend::Kvc(_)) && self.git_has_more(ctx, branch)? {
            return self.switch_to_git(ctx, branch);
        }
        if !code_copied && !ctx.git.is_ancestor("HEAD", &git_tracking(ctx, branch)) {
            ui::warn(&format!(
                "could not push the session to git; it is safe in the cache and in your clone \
                 (push later with `git push {r} {branch}`)"
            ));
        }
        if let Some(rec) = records {
            if !records_copied
                && !rec
                    .live_git(id)
                    .is_ancestor("HEAD", &git_records_tracking(rec, id))
            {
                ui::warn(&format!(
                    "could not push the session's records to {}; they are safe in the cache and \
                     in your clone",
                    rec.display_url()
                ));
            }
        }
        Ok(())
    }

    fn copy_records_to_git(&self, ctx: &Ctx, branch: &str) -> Result<()> {
        let id = session_id(branch);
        let Some(rec) = ctx.records.as_ref().filter(|rec| rec.has_live(id)) else {
            return Ok(());
        };
        if self.git_down.get() {
            return Ok(());
        }
        let wt = rec.live_git(id);
        let live = rec.live_branch(id);
        let tracking = git_records_tracking(rec, id);
        if wt.ok_quiet(&["push", "-q", &rec.url, &format!("HEAD:refs/heads/{live}")]) {
            wt.run(&["update-ref", &tracking, "HEAD"])?;
            return Ok(());
        }
        let out = rec.git().output_quiet(&[
            "fetch",
            "-q",
            &rec.url,
            &format!("+refs/heads/{live}:{tracking}"),
        ])?;
        if !out.status.success() && !missing_ref(&out.stderr) {
            let place = format!("the records repository {}", rec.display_url());
            self.git_unreachable(&place, &out.stderr);
            return Ok(());
        }
        if !wt.is_ancestor("HEAD", &tracking) {
            ui::warn(&format!(
                "could not push the session's records to {}. They are safe in the cache and in \
                 your clone",
                rec.display_url()
            ));
        }
        Ok(())
    }

    fn fetch_cache(&self, ctx: &Ctx, branch: &str) -> Result<bool> {
        let id = session_id(branch);
        for _ in 0..3 {
            let n = self.latest(id)?;
            if n == 0 {
                return Ok(false);
            }
            let tracking = format!("refs/rsr/kv/{branch}");
            if n == self.seen(branch) && ctx.git.rev_exists(&tracking) {
                return Ok(true);
            }
            if self.download(ctx, branch, n)? {
                return Ok(true);
            }
        }
        bail!("the session's updates in the cache kept changing; try again")
    }

    fn download(&self, ctx: &Ctx, branch: &str, n: u64) -> Result<bool> {
        let id = session_id(branch);
        let Some(update) = self.get(id, &self.slot(id, n))? else {
            return Ok(false);
        };
        let local = ctx.repo.local_dir().join("kv");
        let code = Part::code(ctx, branch, &local, id);
        match decode_update(&update)? {
            None => code.apply(&update, None)?,
            Some(parts) => {
                for (name, tip, bundle) in parts {
                    match name.as_str() {
                        "code" => code.apply_tip(&tip, bundle.as_deref(), None)?,
                        "records" => {
                            let r = ctx.records.as_ref().context(
                                "this session carries its records for a records repository, but \
                                 [records] url is not set in this clone's .rsr/config.toml",
                            )?;
                            r.ensure()?;
                            Part::records(r, id, &local).apply_tip(
                                &tip,
                                bundle.as_deref(),
                                Some(r),
                            )?;
                        }
                        _ => {}
                    }
                }
            }
        }
        self.seen.borrow_mut().insert(branch.to_string(), n);
        Ok(true)
    }

    fn upload(&self, ctx: &Ctx, branch: &str) -> Result<()> {
        let id = session_id(branch);
        let base = Change::load(ctx, id)?
            .base_sha
            .context("the live session has no starting commit")?;
        let tracking = format!("refs/rsr/kv/{branch}");
        let local = ctx.repo.local_dir().join("kv");
        for _ in 0..5 {
            let n = self.latest(id)?;
            if n > self.seen(branch) {
                if self.download(ctx, branch, n)? {
                    integrate(ctx, &tracking)?;
                    if let Some(r) = &ctx.records {
                        integrate_records(r, id, &kv_records_tracking(r, id))?;
                    }
                }
                continue;
            }
            let code = Part::code(ctx, branch, &local, id);
            let update = match &ctx.records {
                None => code
                    .bundle(Some(&base))?
                    .context("the session has no commits to send")?,
                Some(r) => {
                    let records = Part::records(r, id, &local);
                    let rbase = r.live_base(id);
                    encode_update(&[
                        ("code", code.tip()?, code.bundle(Some(&base))?),
                        ("records", records.tip()?, records.bundle(rbase.as_deref())?),
                    ])
                }
            };
            if self.claim(id, n, &update)? {
                self.seen.borrow_mut().insert(branch.to_string(), n + 1);
                ctx.git.run(&["update-ref", &tracking, "HEAD"])?;
                if let Some(r) = &ctx.records {
                    r.git().run(&[
                        "update-ref",
                        &kv_records_tracking(r, id),
                        &format!("refs/heads/{}", r.live_branch(id)),
                    ])?;
                }
                return Ok(());
            }
        }
        bail!("could not send the update to the cache after several attempts")
    }
}

fn kv_records_tracking(r: &Records, id: &str) -> String {
    format!("refs/rsr/kv/{}", r.live_branch(id))
}

fn git_tracking(ctx: &Ctx, branch: &str) -> String {
    format!("{}/{branch}", remote(ctx))
}

fn git_records_tracking(r: &Records, id: &str) -> String {
    format!("refs/remotes/origin/{}", r.live_branch(id))
}

fn git_ahead(ctx: &Ctx, branch: &str) -> bool {
    let ahead = |git: &Git, theirs: &str, ours: &str| {
        git.rev_exists(theirs) && git.rev_exists(ours) && !git.is_ancestor(theirs, ours)
    };
    let kv = format!("refs/rsr/kv/{branch}");
    if ahead(&ctx.git, &git_tracking(ctx, branch), &kv) {
        return true;
    }
    let id = session_id(branch);
    ctx.records.as_ref().is_some_and(|r| {
        ahead(
            &r.git(),
            &git_records_tracking(r, id),
            &kv_records_tracking(r, id),
        )
    })
}

fn missing_ref(stderr: &[u8]) -> bool {
    let err = String::from_utf8_lossy(stderr);
    err.contains("couldn't find remote ref") || err.contains("could not find remote ref")
}

fn git_fetch(ctx: &Ctx, branch: &str, quiet: bool) -> Result<bool> {
    let r = remote(ctx);
    let refspec = format!("+refs/heads/{branch}:refs/remotes/{r}/{branch}");
    let args = ["fetch", "-q", r.as_str(), refspec.as_str()];
    let found = if quiet {
        ctx.git.ok_quiet(&args)
    } else {
        ctx.git.ok(&args)
    };
    if found {
        if let Some(rec) = &ctx.records {
            let id = session_id(branch);
            rec.ensure()?;
            let live = rec.live_branch(id);
            let tracking = git_records_tracking(rec, id);
            if !rec.fetch_ref(&live, &tracking)? && !rec.git().rev_exists(&tracking) {
                bail!(
                    "live session {id} has no records branch '{live}' in the records \
                     repository {}",
                    rec.display_url()
                );
            }
        }
    }
    Ok(found)
}

fn git_integrate(ctx: &Ctx, branch: &str) -> Result<bool> {
    let tracking = git_tracking(ctx, branch);
    let mut moved = ctx.git.rev_exists(&tracking) && integrate(ctx, &tracking)?;
    if let Some(r) = &ctx.records {
        let id = session_id(branch);
        moved |= integrate_records(r, id, &git_records_tracking(r, id))?;
    }
    Ok(moved)
}

fn git_publish(ctx: &Ctx, branch: &str) -> Result<()> {
    push(ctx, branch)?;
    if let Some(r) = &ctx.records {
        push_records(r, session_id(branch))?;
    }
    Ok(())
}

const READING_CODE: &str = "reading the join code";

fn wrong_code(e: &anyhow::Error) -> bool {
    let text = format!("{e:#}");
    [
        READING_CODE,
        "the join code is for live session",
        "does not name a live session",
    ]
    .iter()
    .any(|t| text.contains(t))
}

fn mismatch(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains("speaks protocol")
}

fn cache_error(e: anyhow::Error) -> anyhow::Error {
    if mismatch(&e) {
        e.context(
            "your partner runs a different version of rsr, and pairing through the session \
             cache needs the same version on both computers",
        )
    } else {
        e
    }
}

struct Part {
    git: Git,
    head: String,
    tracking: String,
    file: PathBuf,
    lacks: &'static str,
}

impl Part {
    fn code(ctx: &Ctx, branch: &str, local: &std::path::Path, id: &str) -> Part {
        Part {
            git: ctx.git.clone(),
            head: format!("refs/heads/{branch}"),
            tracking: format!("refs/rsr/kv/{branch}"),
            file: local.join(format!("{id}.bundle")),
            lacks: "this clone lacks the commit the session started from: fetch the base \
                    branch from the git remote, then try again",
        }
    }

    fn records(r: &Records, id: &str, local: &std::path::Path) -> Part {
        Part {
            git: r.git(),
            head: format!("refs/heads/{}", r.live_branch(id)),
            tracking: kv_records_tracking(r, id),
            file: local.join(format!("{id}.records.bundle")),
            lacks: "this clone's records lack the commit the session's records started \
                    from, even after fetching the records repository",
        }
    }

    fn tip(&self) -> Result<String> {
        self.git.rev_parse(&self.head)
    }

    fn bundle(&self, base: Option<&str>) -> Result<Option<Vec<u8>>> {
        if let Some(b) = base {
            if self.tip()? == self.git.rev_parse(b)? {
                return Ok(None);
            }
        }
        std::fs::create_dir_all(self.file.parent().context("bundle path")?)?;
        let file = self.file.with_extension("out.bundle");
        let file_s = file.to_string_lossy().to_string();
        let not_base = base.map(|b| format!("^{b}"));
        let mut args = vec!["bundle", "create", "-q", &file_s, &self.head];
        if let Some(nb) = &not_base {
            args.push(nb);
        }
        self.git.run(&args)?;
        let bytes = std::fs::read(&file)?;
        let _ = std::fs::remove_file(&file);
        Ok(Some(bytes))
    }

    fn apply_tip(&self, tip: &str, bundle: Option<&[u8]>, records: Option<&Records>) -> Result<()> {
        match bundle {
            Some(b) => self.apply(b, records),
            None if self.git.rev_exists(tip) => {
                self.git.run(&["update-ref", &self.tracking, tip])?;
                Ok(())
            }
            None => match records {
                Some(r) => {
                    r.fetch()?;
                    if !self.git.rev_exists(tip) {
                        bail!("{}", self.lacks);
                    }
                    self.git.run(&["update-ref", &self.tracking, tip])?;
                    Ok(())
                }
                None => bail!("{}", self.lacks),
            },
        }
    }

    fn apply(&self, bundle: &[u8], records: Option<&Records>) -> Result<()> {
        std::fs::create_dir_all(self.file.parent().context("bundle path")?)?;
        std::fs::write(&self.file, bundle)?;
        let fetch = || {
            self.git.output(&[
                "fetch",
                "-q",
                &self.file.to_string_lossy(),
                &format!("+{}:{}", self.head, self.tracking),
            ])
        };
        let mut out = fetch()?;
        if !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("prerequisite") {
            if let Some(r) = records {
                r.fetch()?;
                out = fetch()?;
            }
        }
        let _ = std::fs::remove_file(&self.file);
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if err.contains("prerequisite") {
                bail!("{}", self.lacks);
            }
            bail!("could not read the session update: {}", err.trim());
        }
        Ok(())
    }
}

const UPDATE_MAGIC: &[u8; 8] = b"RSRLIVE2";

fn encode_update(parts: &[(&str, String, Option<Vec<u8>>)]) -> Vec<u8> {
    let mut out = UPDATE_MAGIC.to_vec();
    out.push(parts.len() as u8);
    for (name, tip, bundle) in parts {
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.push(tip.len() as u8);
        out.extend_from_slice(tip.as_bytes());
        let b = bundle.as_deref().unwrap_or_default();
        out.extend_from_slice(&(b.len() as u64).to_be_bytes());
        out.extend_from_slice(b);
    }
    out
}

type UpdatePart = (String, String, Option<Vec<u8>>);

fn decode_update(bytes: &[u8]) -> Result<Option<Vec<UpdatePart>>> {
    let Some(mut rest) = bytes.strip_prefix(UPDATE_MAGIC.as_slice()) else {
        return Ok(None);
    };
    let mut take = |n: usize| -> Result<&[u8]> {
        if rest.len() < n {
            bail!("the session update is cut short");
        }
        let (head, tail) = rest.split_at(n);
        rest = tail;
        Ok(head)
    };
    let count = take(1)?[0];
    let mut parts = vec![];
    for _ in 0..count {
        let n = take(1)?[0] as usize;
        let name = String::from_utf8(take(n)?.to_vec())?;
        let n = take(1)?[0] as usize;
        let tip = String::from_utf8(take(n)?.to_vec())?;
        let len = u64::from_be_bytes(take(8)?.try_into().expect("8 bytes")) as usize;
        let bundle = (len > 0)
            .then(|| take(len).map(<[u8]>::to_vec))
            .transpose()?;
        parts.push((name, tip, bundle));
    }
    Ok(Some(parts))
}

impl Kvc {
    fn dir(&self, id: &str) -> PathBuf {
        self.root.join(id)
    }

    fn git_marker(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.git"))
    }

    fn via_git(&self, id: &str) -> bool {
        self.git_marker(id).exists()
    }

    fn use_git(&self, id: &str) -> Result<()> {
        std::fs::create_dir_all(&self.root)?;
        std::fs::write(
            self.git_marker(id),
            "This clone takes part in the live session through git.\n",
        )?;
        Ok(())
    }

    fn running(&self, id: &str) -> Option<Node> {
        nodes()
            .get(&self.dir(id))
            .filter(|n| n.status().role != Role::Stopped)
            .cloned()
    }

    fn create(&self, id: &str, title: &str) -> Result<()> {
        let opts = rsr_kvc::Options {
            label: json!({"change": id, "title": title}).to_string(),
            ..self.opts.clone()
        };
        let dir = self.dir(id);
        let node = Node::create(&dir, opts).context("starting the session cache")?;
        nodes().insert(dir, node);
        Ok(())
    }

    fn node(&self, id: &str) -> Result<Node> {
        if let Some(n) = self.running(id) {
            return Ok(n);
        }
        let dir = self.dir(id);
        let node = if Node::exists(&dir) {
            Node::resume(&dir, self.opts.clone())
                .context("starting this clone's copy of the session cache")?
        } else if let Some(ticket) = &self.ticket {
            match self.listed()? {
                Some((change, _)) if change == id => {}
                Some((change, _)) => bail!(
                    "the join code is for live session {change}, not {id}. Ask the partner \
                     who hosts {id} for its join code."
                ),
                None => bail!("the join code does not name a live session"),
            }
            Node::join(&dir, ticket, self.opts.clone()).context("joining the session cache")?
        } else {
            bail!(
                "this clone has no copy of live session {id}'s cache. Ask the partner who hosts \
                 the session for its join code, and run `rsr live --join <join code>`."
            );
        };
        nodes().insert(dir, node.clone());
        Ok(node)
    }

    fn listed(&self) -> Result<Option<(String, String)>> {
        let Some(ticket) = &self.ticket else {
            return Ok(None);
        };
        ticket
            .parse::<rsr_kvc::ticket::Ticket>()
            .context(READING_CODE)?;
        let (session, _) = Node::probe(ticket, &self.opts).context("reaching the host")?;
        let label: serde_json::Value = serde_json::from_str(&session.label).unwrap_or_default();
        Ok(label["change"].as_str().map(|change| {
            (
                change.to_string(),
                label["title"].as_str().unwrap_or_default().to_string(),
            )
        }))
    }
}

fn integrate(ctx: &Ctx, remote_ref: &str) -> Result<bool> {
    integrate_in(&ctx.git, remote_ref)
}

fn integrate_in(git: &Git, remote_ref: &str) -> Result<bool> {
    let (local, remote) = (git.head()?, git.rev_parse(remote_ref)?);
    if local == remote || git.is_ancestor(&remote, &local) {
        return Ok(false);
    }
    if git.is_ancestor(&local, &remote) {
        git.run(&["merge", "-q", "--ff-only", remote_ref])?;
    } else {
        rebase_in(git, remote_ref)?;
    }
    Ok(true)
}

fn rebase(ctx: &Ctx, onto: &str) -> Result<()> {
    rebase_in(&ctx.git, onto)
}

fn rebase_in(git: &Git, onto: &str) -> Result<()> {
    if git.output(&["rebase", "-q", onto])?.status.success() {
        return Ok(());
    }
    let _ = git.output(&["rebase", "--abort"]);
    bail!("could not rebase onto {onto}: the session has conflicting edits; resolve them with git, then re-run `rsr live`")
}

fn integrate_records(r: &Records, id: &str, tracking: &str) -> Result<bool> {
    if !r.git().rev_exists(tracking) {
        return Ok(false);
    }
    let created = !r.has_live(id);
    if created {
        r.open_live(id, Some(tracking))?;
    }
    r.save_live(id, "rsr(live): records")?;
    Ok(integrate_in(&r.live_git(id), tracking)? || created)
}

fn push_records(r: &Records, id: &str) -> Result<()> {
    let wt = r.live_git(id);
    let branch = r.live_branch(id);
    let tracking = format!("refs/remotes/origin/{branch}");
    for _ in 0..5 {
        if wt.ok(&["push", "-q", &r.url, &format!("HEAD:refs/heads/{branch}")]) {
            wt.run(&["update-ref", &tracking, "HEAD"])?;
            return Ok(());
        }
        r.fetch_ref(&branch, &tracking)?;
        rebase_in(&wt, &tracking)?;
    }
    bail!(
        "could not push the session's records to {} after several attempts",
        r.display_url()
    )
}

pub fn push(ctx: &Ctx, branch: &str) -> Result<()> {
    let r = remote(ctx);
    let refspec = format!("HEAD:refs/heads/{branch}");
    let tracking = format!("{r}/{branch}");
    let fetch = || {
        ctx.git.ok(&[
            "fetch",
            "-q",
            &r,
            &format!("+refs/heads/{branch}:refs/remotes/{r}/{branch}"),
        ])
    };
    for _ in 0..5 {
        if ctx.git.ok(&["push", "-q", &r, &refspec]) {
            fetch();
            return Ok(());
        }
        fetch();
        rebase(ctx, &tracking)?;
    }
    bail!("could not push to {r}/{branch} after several attempts")
}

fn backup(ctx: &Ctx, branch: &str) {
    if let Some(rec) = &ctx.records {
        let id = session_id(branch);
        if rec.has_live(id) && push_records(rec, id).is_err() {
            ui::warn(&format!(
                "could not push the session's records to {}; they are safe in the cache and \
                 in your clone",
                rec.display_url()
            ));
        }
    }
    let r = remote(ctx);
    if ctx
        .git
        .ok(&["push", "-q", &r, &format!("HEAD:refs/heads/{branch}")])
    {
        return;
    }
    let tracking = format!("refs/remotes/{r}/{branch}");
    let fetched = ctx.git.ok(&[
        "fetch",
        "-q",
        &r,
        &format!("+refs/heads/{branch}:{tracking}"),
    ]);
    if !(fetched && ctx.git.is_ancestor("HEAD", &tracking)) {
        ui::warn(&format!(
            "could not push the session to git; it is safe in the cache and in your clone \
             (push later with `git push {r} {branch}`)"
        ));
    }
}

fn git_sessions(ctx: &Ctx) -> Result<Vec<(String, String)>> {
    let r = remote(ctx);
    let out = ctx.git.run(&[
        "ls-remote",
        "--heads",
        &r,
        &format!("refs/heads/{BRANCH_PREFIX}*"),
    ])?;
    let ids: Vec<String> = out
        .lines()
        .filter_map(|l| l.split('\t').nth(1))
        .filter_map(|r| r.strip_prefix(&format!("refs/heads/{BRANCH_PREFIX}")))
        .map(str::to_string)
        .collect();
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let _ = ctx.git.ok(&[
        "fetch",
        "-q",
        &r,
        &format!("+refs/heads/{BRANCH_PREFIX}*:refs/remotes/{r}/{BRANCH_PREFIX}*"),
    ]);
    if let Some(rec) = &ctx.records {
        rec.ensure()?;
        let glob = format!("live/{}/*", rec.repo_id);
        let _ = rec.git().ok(&[
            "fetch",
            "-q",
            &rec.url,
            &format!("+refs/heads/{glob}:refs/remotes/origin/{glob}"),
        ]);
    }
    Ok(ids
        .into_iter()
        .map(|id| {
            let found = match &ctx.records {
                Some(rec) => rec.git().file_at(
                    &format!("refs/remotes/origin/{}", rec.live_branch(&id)),
                    &format!("{}/changes/{id}/change.json", rec.repo_id),
                ),
                None => ctx.git.file_at(
                    &format!("{r}/{}", branch_name(&id)),
                    &format!(".rsr/changes/{id}/change.json"),
                ),
            };
            let title = found
                .ok()
                .flatten()
                .and_then(|b| serde_json::from_slice::<Change>(&b).ok())
                .map(|c| c.title)
                .unwrap_or_default();
            (id, title)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsr_kvc::portmap::Via;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn updates_pack_several_branches() {
        let update = encode_update(&[
            ("code", "a".repeat(40), None),
            ("records", "b".repeat(40), Some(vec![1, 2, 3])),
        ]);
        let parts = decode_update(&update).unwrap().unwrap();
        assert_eq!(
            parts,
            vec![
                ("code".into(), "a".repeat(40), None),
                ("records".into(), "b".repeat(40), Some(vec![1, 2, 3])),
            ]
        );
        assert!(decode_update(b"# v2 git bundle\n").unwrap().is_none());
        assert!(decode_update(&update[..update.len() - 1]).is_err());
    }

    #[test]
    fn a_version_mismatch_is_its_own_error() {
        let e = anyhow::anyhow!("127.0.0.1:7420 speaks protocol 2, but this node speaks 3")
            .context("joining the session cache");
        assert!(mismatch(&e));
        let shown = format!("{:#}", cache_error(e));
        assert!(
            shown.starts_with("your partner runs a different version of rsr"),
            "{shown}"
        );
        assert!(!mismatch(&anyhow::anyhow!("connection refused")));
        let typo = anyhow::anyhow!("the checksum does not match").context(READING_CODE);
        assert!(wrong_code(&typo) && !wrong_code(&anyhow::anyhow!("connection refused")));
    }

    #[test]
    fn the_header_says_who_can_reach_each_address() {
        let external = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 7420);
        let addrs: Vec<String> = [
            "192.168.1.20:7420",
            "[2001:db8::5]:7420",
            "203.0.113.7:7420",
        ]
        .map(String::from)
        .to_vec();
        let router = Router::Forwarded {
            via: Via::Upnp,
            external,
        };
        let (lines, notes) = reach_lines(&addrs, &router);
        assert_eq!(
            lines,
            vec![
                "192.168.1.20:7420 (this network)",
                "[2001:db8::5]:7420 (the internet over IPv6, unless a firewall blocks it)",
                "203.0.113.7:7420 (the internet, through your router)",
            ]
        );
        assert_eq!(notes, vec![router.to_string()]);

        let (_, notes) = reach_lines(&addrs[..1], &Router::Failed("no answer".into()));
        assert!(notes[1].contains("forward port 7420"), "{notes:?}");

        let (lines, notes) =
            reach_lines(&["127.0.0.1:41234".into()], &Router::NotAsked("x".into()));
        assert_eq!(lines, vec!["127.0.0.1:41234 (this machine only)"]);
        assert!(notes[0].contains("0.0.0.0:7420"), "{notes:?}");

        let (lines, _) = reach_lines(&["vpn-host:7420".into()], &Router::NotAsked("x".into()));
        assert_eq!(lines, vec!["vpn-host:7420 (as set in live.kvc.advertise)"]);
    }
}
