//! Live session state machine. The phase is *derived* from the session's records
//! (participants, intent approvals, ledger events, sign-offs), never stored. They are on
//! the session branch, or, with a records repository, on the session's records branch in
//! its worktree of the records clone.

use crate::agent::{self, Agent};
use crate::transport::{self, branch_name, Channel};
use anyhow::{bail, Context, Result};
use rsr_core::attest::kind;
use rsr_core::branches;
use rsr_core::change::{self, Change, Mode};
use rsr_core::scope::Scope;
use rsr_core::util::now;
use rsr_core::{attest, store, ui, Config, Ctx};
use rsr_intent::Intent;
use rsr_ledger::{channels, kinds};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    WaitingForPartner,
    Describe {
        author: String,
    },
    Approve {
        pending: Vec<String>,
    },
    Turn {
        holder: String,
        turn: u64,
        done_proposed_by: Option<String>,
    },
    WrapUp,
    Complete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Feedback {
    pub intent_digest: String,
    pub by: String,
    pub name: String,
    pub note: String,
    pub at: String,
}

pub struct Session<'a> {
    pub ctx: &'a Ctx,
    pub change: Change,
    pub channel: Channel,
}

fn pull_records(ctx: &mut Ctx) -> Result<()> {
    ctx.refresh_records()?;
    if let Some(r) = &ctx.records {
        if let Err(e) = r.pull() {
            ui::warn(&format!("{e:#}; using this clone's copy of the records"));
        }
    }
    Ok(())
}

pub fn create(ctx: &mut Ctx, title: &str, records_url: Option<&str>) -> Result<Change> {
    pull_records(ctx)?;
    if records_url.is_none() {
        ctx.require_records()?;
    }
    require_clean(ctx)?;
    if !ctx.repo.is_initialized() {
        ctx.init(None)?;
    }
    branches::check_base(&ctx.config.base)?;
    let remote = transport::remote(ctx);
    let _ = ctx.git.ok(&["fetch", "-q", &remote]);
    ctx.git.ensure_branch(&ctx.config.base, &remote)?;
    let base_ref = ctx
        .git
        .resolve_base(&ctx.config.base, &remote)
        .with_context(|| format!("base branch '{}' not found", ctx.config.base))?;
    let base_sha = ctx.git.rev_parse(&base_ref)?;
    ctx.git.run(&["checkout", "-q", "--detach", &base_sha])?;
    ctx.repo.init(&ctx.config, ctx.force_project_records)?;
    ctx.config = Config::load(&ctx.repo.config_path())?;
    ctx.refresh_records()?;
    if let Some(url) = records_url {
        ctx.set_records_url(url)?;
    }
    ctx.require_records()?;
    ctx.publish_key()?;
    let channel = Channel::open(ctx)?;
    let mut change = Change::new(ctx, title, Mode::Live, Some(base_sha));
    let branch = branch_name(&change.id);
    ctx.git.run(&["checkout", "-q", "-b", &branch])?;
    if let Some(r) = &ctx.records {
        r.open_live(&change.id, None)?;
        ctx.refresh_records()?;
    }
    change.branch = Some(branch.clone());
    change.persist(ctx)?;
    change::set_active(ctx, &change.id)?;
    channel.announce(&change.id, &change.title)?;
    channel.publish(
        ctx,
        &branch,
        &format!(
            "rsr(live): start {} \"{}\"\n\nRsr-Change: {}",
            change.id, change.title, change.id
        ),
    )?;
    Ok(change)
}

pub fn join(ctx: &mut Ctx, id: &str) -> Result<Change> {
    pull_records(ctx)?;
    let branch = branch_name(id);
    let channel = Channel::open(ctx)?;
    if ctx.git.current_branch().as_deref() != Some(branch.as_str()) {
        require_clean(ctx)?;
        if !channel.fetch(ctx, &branch)? {
            bail!("no live session {id} on the {}", channel.describe(ctx));
        }
        let remote_ref = channel.tracking(ctx, &branch);
        ctx.git
            .run(&["checkout", "-q", "-B", &branch, &remote_ref])?;
    } else {
        channel.sync(ctx, &branch)?;
    }
    channel.open_records(ctx, id)?;
    ctx.config = Config::load(&ctx.repo.config_path())?;
    ctx.refresh_records()?;
    ctx.require_records()?;
    let change = Change::load(ctx, id)?;
    change::set_active(ctx, &change.id)?;
    let me = ctx.me();
    if !change
        .participants(ctx)?
        .iter()
        .any(|p| p.key.fingerprint == me)
    {
        ctx.publish_key()?;
        change.add_participant(ctx, &ctx.identity)?;
        channel.publish(
            ctx,
            &branch,
            &format!("rsr(live): {} joined {id}", ctx.identity.name),
        )?;
    }
    Ok(change)
}

fn require_clean(ctx: &Ctx) -> Result<()> {
    let dirty = ctx.git.dirty_code()?;
    if !dirty.is_empty() {
        bail!(
            "working tree has uncommitted changes ({} file(s)); commit or stash them first",
            dirty.len()
        );
    }
    Ok(())
}

impl<'a> Session<'a> {
    pub fn open(ctx: &'a Ctx, id: &str) -> Result<Session<'a>> {
        Ok(Session {
            ctx,
            change: Change::load(ctx, id)?,
            channel: Channel::open(ctx)?,
        })
    }

    pub fn branch(&self) -> String {
        branch_name(&self.change.id)
    }

    pub fn me(&self) -> String {
        self.ctx.me()
    }

    pub fn sync(&mut self) -> Result<bool> {
        let moved = self.channel.sync(self.ctx, &self.branch())?;
        self.change = Change::load(self.ctx, &self.change.id)?;
        Ok(moved)
    }

    pub fn publish(&self, message: &str) -> Result<Option<String>> {
        self.channel.publish(
            self.ctx,
            &self.branch(),
            &format!("{message}\n\nRsr-Change: {}", self.change.id),
        )
    }

    pub fn participants(&self) -> Result<Vec<String>> {
        Ok(self
            .change
            .participants(self.ctx)?
            .into_iter()
            .map(|p| p.key.fingerprint)
            .collect())
    }

    pub fn name(&self, fp: &str) -> String {
        self.change.name_of(self.ctx, fp)
    }

    fn live_events(&self) -> Result<Vec<rsr_ledger::Entry>> {
        Ok(rsr_ledger::load(self.ctx, &self.change)?
            .into_iter()
            .filter(|e| e.kind() == kinds::LIVE)
            .collect())
    }

    pub fn phase(&self) -> Result<Phase> {
        let parts = self.participants()?;
        if parts.len() < self.ctx.config.live.min_participants.max(1) {
            return Ok(Phase::WaitingForPartner);
        }
        let Some(intent) = rsr_intent::load(self.ctx, &self.change)? else {
            return Ok(Phase::Describe {
                author: self.change.created_by.clone(),
            });
        };
        let st = rsr_intent::approval_state(self.ctx, &self.change, &intent)?;
        if !st.satisfied {
            return Ok(Phase::Approve {
                pending: st.missing,
            });
        }
        let events = self.live_events()?;
        let last_accept = events
            .iter()
            .rposition(|e| e.event() == Some("done.accept"));
        let last_reopen = events.iter().rposition(|e| e.event() == Some("reopen"));
        if last_accept.is_some_and(|a| last_reopen.map_or(true, |r| a > r)) {
            return Ok(
                if rsr_pr::missing_signers(self.ctx, &self.change)?.is_empty() {
                    Phase::Complete
                } else {
                    Phase::WrapUp
                },
            );
        }
        let turns: Vec<&rsr_ledger::Entry> = events
            .iter()
            .filter(|e| e.event() == Some("turn"))
            .collect();
        let holder = turns
            .last()
            .and_then(|e| e.body.data.get("next").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| parts[0].clone());
        let n = events.len();
        let done_proposed_by = (n >= 2
            && events[n - 2].event() == Some("done.propose")
            && events[n - 1].event() == Some("turn"))
        .then(|| events[n - 2].body.actor.clone());
        Ok(Phase::Turn {
            holder,
            turn: turns.len() as u64 + 1,
            done_proposed_by,
        })
    }

    fn next_holder(&self) -> Result<String> {
        let parts = self.participants()?;
        let me = self.me();
        let i = parts
            .iter()
            .position(|p| *p == me)
            .context("you are not a participant")?;
        Ok(parts[(i + 1) % parts.len()].clone())
    }

    fn require_turn(&self) -> Result<u64> {
        match self.phase()? {
            Phase::Turn { holder, turn, .. } if holder == self.me() => Ok(turn),
            Phase::Turn { holder, .. } => bail!("it is {}'s turn", self.name(&holder)),
            other => bail!("not in the turn phase ({other:?})"),
        }
    }

    fn append(&self, kind: &str, data: Value) -> Result<rsr_ledger::Entry> {
        let (e, removed) =
            rsr_ledger::append_noting(self.ctx, &self.change, channels::LIVE, kind, data)?;
        rsr_ledger::report_removed(&removed);
        Ok(e)
    }

    pub fn describe(&mut self, mut intent: Intent) -> Result<()> {
        match self.phase()? {
            Phase::Describe { author } if author == self.me() => {}
            Phase::Approve { .. }
                if rsr_intent::load(self.ctx, &self.change)?
                    .is_some_and(|i| i.author == self.me()) => {}
            other => bail!("cannot describe the problem now ({other:?})"),
        }
        intent.change_id = self.change.id.clone();
        rsr_intent::save(self.ctx, &self.change, &intent)?;
        rsr_intent::approve(self.ctx, &self.change, None)?;
        self.publish(&format!("rsr(live): intent \"{}\"", intent.title))?;
        Ok(())
    }

    pub fn approve(&mut self, note: Option<String>) -> Result<()> {
        match self.phase()? {
            Phase::Approve { pending } if pending.contains(&self.me()) => {}
            other => bail!("nothing to approve ({other:?})"),
        }
        rsr_intent::approve(self.ctx, &self.change, note)?;
        self.publish(&format!(
            "rsr(live): {} approved the intent",
            self.ctx.identity.name
        ))?;
        Ok(())
    }

    fn feedback_path(&self) -> PathBuf {
        self.change
            .dir(self.ctx)
            .join(format!("intent-feedback.{}.json", self.me()))
    }

    pub fn request_changes(&mut self, note: &str) -> Result<()> {
        let intent = rsr_intent::load(self.ctx, &self.change)?.context("no intent")?;
        let fb = Feedback {
            intent_digest: rsr_intent::intent_digest(&intent)?,
            by: self.me(),
            name: self.ctx.identity.name.clone(),
            note: note.into(),
            at: now(),
        };
        store::write_json(&self.feedback_path(), &fb)?;
        self.publish(&format!(
            "rsr(live): {} requested changes to the intent",
            fb.name
        ))?;
        Ok(())
    }

    pub fn feedback(&self) -> Result<Vec<Feedback>> {
        let Some(intent) = rsr_intent::load(self.ctx, &self.change)? else {
            return Ok(vec![]);
        };
        let d = rsr_intent::intent_digest(&intent)?;
        Ok(store::json_files(&self.change.dir(self.ctx))?
            .iter()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("intent-feedback."))
            })
            .filter_map(|p| store::read_json::<Feedback>(p).ok())
            .filter(|f| f.intent_digest == d)
            .collect())
    }

    pub fn take_turn(&mut self, prompt: &str, agent: &dyn Agent) -> Result<TurnRecord> {
        let turn = self.require_turn()?;
        let scope = Scope::for_repo(&self.ctx.repo.root);
        if scope.mentions_outside(prompt, scope.root()) {
            bail!(
                "this prompt names files outside the project, and rsr live records every \
                 turn while the ledger leaves out anything that reaches outside the project. \
                 Rephrase it, or do that part outside the session"
            );
        }
        self.append(
            kinds::PROMPT,
            json!({"text": prompt, "turn": turn, "agent": agent.name()}),
        )?;
        let context = agent::write_context(self.ctx, &self.change)?;
        let out = agent.run(self.ctx, prompt, &context)?;
        let mut response = json!({"exit": out.exit, "turn": turn});
        if scope.mentions_outside(&out.response, scope.root()) {
            rsr_ledger::report_removed(&[rsr_ledger::OUTSIDE].into());
        } else {
            response["text"] = json!(rsr_ledger::clip(&out.response, 8000));
        }
        self.append(kinds::RESPONSE, response)?;
        self.ctx.git.add_all()?;
        let files = self.ctx.git.staged_code_files()?;
        let stat = self.ctx.git.staged_code_stat()?;
        let sha = if files.is_empty() {
            None
        } else {
            let msg = format!(
                "rsr(live) turn {turn} by {}\n\nRsr-Change: {}",
                self.ctx.identity.name, self.change.id
            );
            self.ctx.git.commit(&msg)?
        };
        if let Some(sha) = &sha {
            self.append(
                kinds::COMMIT,
                json!({"sha": sha, "files": files, "stat": stat, "turn": turn}),
            )?;
        }
        let next = self.next_holder()?;
        self.append(
            kinds::LIVE,
            json!({"event": "turn", "turn": turn, "next": next}),
        )?;
        self.publish(&format!(
            "rsr(live): turn {turn} done, over to {}",
            self.name(&next)
        ))?;
        Ok(TurnRecord {
            turn,
            commit: sha,
            files,
            exit: out.exit,
        })
    }

    pub fn pass(&mut self) -> Result<()> {
        let turn = self.require_turn()?;
        let next = self.next_holder()?;
        self.append(
            kinds::LIVE,
            json!({"event": "turn", "turn": turn, "next": next, "passed": true}),
        )?;
        self.publish(&format!(
            "rsr(live): {} passed the turn",
            self.ctx.identity.name
        ))?;
        Ok(())
    }

    pub fn note(&mut self, text: &str) -> Result<()> {
        self.require_turn()?;
        self.append(kinds::NOTE, json!({"text": text}))?;
        self.publish("rsr(live): note")?;
        Ok(())
    }

    pub fn decide(&mut self, d: &rsr_decisions::Decision) -> Result<()> {
        self.require_turn()?;
        rsr_decisions::record(self.ctx, Some(&self.change), d, true)?;
        self.publish(&format!("rsr(live): decision \"{}\"", d.title))?;
        Ok(())
    }

    pub fn done(&mut self) -> Result<bool> {
        let (turn, proposed_by) = match self.phase()? {
            Phase::Turn {
                holder,
                turn,
                done_proposed_by,
            } if holder == self.me() => (turn, done_proposed_by),
            other => bail!("you can only propose or accept done on your turn ({other:?})"),
        };
        if proposed_by.is_some_and(|p| p != self.me()) {
            let head = self.ctx.git.head()?;
            self.append(
                kinds::LIVE,
                json!({"event": "done.accept", "code_head": head}),
            )?;
            self.change.code_head = Some(head);
            self.change.save(self.ctx)?;
            self.publish("rsr(live): done — wrap-up begins")?;
            Ok(true)
        } else {
            let next = self.next_holder()?;
            self.append(kinds::LIVE, json!({"event": "done.propose"}))?;
            self.append(
                kinds::LIVE,
                json!({"event": "turn", "turn": turn, "next": next}),
            )?;
            self.publish(&format!(
                "rsr(live): {} proposes the change is done",
                self.ctx.identity.name
            ))?;
            Ok(false)
        }
    }

    fn reviews_pending(&self, fp: &str) -> Result<Vec<&'static str>> {
        let (ctx, c) = (self.ctx, &self.change);
        let mut out = vec![];
        if rsr_summary::needs(ctx, c, fp)? {
            out.push("summary");
        }
        if rsr_audit::needs(ctx, c, fp)? {
            out.push("audit");
        }
        if rsr_decisions::needs(ctx, c, fp)? {
            out.push("decisions");
        }
        Ok(out)
    }

    pub fn wrapup_pending(&self) -> Result<Vec<&'static str>> {
        let mine = self.reviews_pending(&self.me())?;
        if !mine.is_empty() {
            return Ok(mine);
        }
        if !self.waiting_on_reviews()?.is_empty()
            || !rsr_audit::failures(self.ctx, &self.change)?.is_empty()
        {
            return Ok(vec![]);
        }
        Ok(if rsr_pr::needs_me(self.ctx, &self.change)? {
            vec!["sign-off"]
        } else {
            vec![]
        })
    }

    pub fn waiting_on_reviews(&self) -> Result<Vec<String>> {
        let mut out = vec![];
        for fp in self.participants()? {
            if !self.reviews_pending(&fp)?.is_empty() {
                out.push(fp);
            }
        }
        Ok(out)
    }

    pub fn waiting_on(&self) -> Result<Vec<String>> {
        let reviews = self.waiting_on_reviews()?;
        if !reviews.is_empty() {
            return Ok(reviews);
        }
        rsr_pr::missing_signers(self.ctx, &self.change)
    }

    pub fn reopen(&mut self, reason: &str) -> Result<()> {
        if self.phase()? != Phase::WrapUp {
            bail!("only a session in wrap-up can be reopened");
        }
        let me = self.me();
        self.append(kinds::LIVE, json!({"event": "reopen", "reason": reason}))?;
        self.append(kinds::LIVE, json!({"event": "turn", "next": me}))?;
        self.change.code_head = None;
        self.change.save(self.ctx)?;
        self.publish(&format!(
            "rsr(live): reopened by {}",
            self.ctx.identity.name
        ))?;
        Ok(())
    }

    pub fn finalize(&mut self) -> Result<PathBuf> {
        if self.phase()? != Phase::Complete {
            bail!("not every participant has signed off yet");
        }
        let p = rsr_pr::write(self.ctx, &self.change)?;
        self.publish("rsr(live): PR summary")?;
        self.channel.finish(self.ctx, &self.branch())?;
        if let Some(r) = &self.ctx.records {
            r.merge_live(&self.change.id)?;
        }
        Ok(p)
    }

    pub fn signed_by(&self) -> Result<Vec<String>> {
        Ok(attest::find(
            &self.change.attest_dir(self.ctx),
            kind::PR_SIGNOFF,
            &self.change.id,
        )?
        .into_iter()
        .map(|a| a.name)
        .collect())
    }
}

#[derive(Debug)]
pub struct TurnRecord {
    pub turn: u64,
    pub commit: Option<String>,
    pub files: Vec<String>,
    pub exit: Option<i32>,
}
