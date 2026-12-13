//! `rsr decisions`: the decision journal, which answers why the code is the way it is.
//!
//! Decisions are records of the whole repository, linked to code and endorsed with signatures.
//! `rsr decisions why <path>:<line>` goes from `git blame` to the decisions behind that line.
use anyhow::{bail, Context, Result};
use rsr_core::attest::{self, kind, Attestation};
use rsr_core::canon::digest;
use rsr_core::change::Change;
use rsr_core::util::{first_line, new_id, now};
use rsr_core::{store, ui, Check, Ctx, StepStatus};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

impl Link {
    pub fn parse(s: &str) -> Result<Link> {
        let s = s.trim();
        let (rest, commit) = match s.rsplit_once('@') {
            Some((r, c)) if !c.is_empty() && !c.contains('/') => (r, Some(c.to_string())),
            _ => (s, None),
        };
        let (path, lines) = match rest.rsplit_once(':') {
            Some((p, range))
                if range.chars().all(|c| c.is_ascii_digit() || c == '-') && !range.is_empty() =>
            {
                let (a, b) = range.split_once('-').unwrap_or((range, range));
                let a: u64 = a.parse().context("bad line number")?;
                let b: u64 = b.parse().context("bad line number")?;
                (p, Some((a.min(b), a.max(b))))
            }
            _ => (rest, None),
        };
        if path.is_empty() {
            bail!("link needs a path");
        }
        Ok(Link {
            path: path.trim_start_matches("./").to_string(),
            lines,
            commit,
        })
    }

    pub fn covers(&self, path: &str, line: Option<u64>) -> bool {
        let path_ok =
            self.path == path || path.starts_with(&format!("{}/", self.path.trim_end_matches('/')));
        path_ok
            && match (self.lines, line) {
                (Some((a, b)), Some(l)) => (a..=b).contains(&l),
                _ => true,
            }
    }
}

impl std::fmt::Display for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.path)?;
        if let Some((a, b)) = self.lines {
            if a == b {
                write!(f, ":{a}")?;
            } else {
                write!(f, ":{a}-{b}")?;
            }
        }
        if let Some(c) = &self.commit {
            write!(f, "@{}", &c[..c.len().min(10)])?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub context: String,
    pub decision: String,
    #[serde(default)]
    pub alternatives: Vec<String>,
    #[serde(default)]
    pub consequences: String,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    pub author: String,
    pub author_name: String,
    pub created_at: String,
}

pub fn dir(ctx: &Ctx) -> PathBuf {
    ctx.repo.decisions_dir()
}

pub fn attest_dir(ctx: &Ctx) -> PathBuf {
    dir(ctx).join("attest")
}

pub fn list(ctx: &Ctx) -> Result<Vec<Decision>> {
    let mut out: Vec<Decision> = store::json_files(&dir(ctx))?
        .iter()
        .map(|p| store::read_json(p))
        .collect::<Result<_>>()?;
    out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    Ok(out)
}

pub fn for_change(ctx: &Ctx, change_id: &str) -> Result<Vec<Decision>> {
    Ok(list(ctx)?
        .into_iter()
        .filter(|d| d.change_id.as_deref() == Some(change_id))
        .collect())
}

pub fn get(ctx: &Ctx, id: &str) -> Result<Decision> {
    let all = list(ctx)?;
    let matches: Vec<_> = all
        .into_iter()
        .filter(|d| d.id == id || d.id.starts_with(id))
        .collect();
    match matches.len() {
        0 => bail!("no decision {id}"),
        1 => Ok(matches.into_iter().next().expect("one")),
        _ => bail!("decision id {id} is ambiguous"),
    }
}

pub fn save(ctx: &Ctx, d: &Decision) -> Result<()> {
    store::write_json(&dir(ctx).join(format!("{}.json", d.id)), d)
}

pub fn new_decision(ctx: &Ctx, change: Option<&Change>, title: &str, decision: &str) -> Decision {
    Decision {
        id: new_id("dec"),
        title: title.into(),
        context: String::new(),
        decision: decision.into(),
        alternatives: vec![],
        consequences: String::new(),
        links: vec![],
        change_id: change.map(|c| c.id.clone()),
        supersedes: None,
        author: ctx.me(),
        author_name: ctx.identity.name.clone(),
        created_at: now(),
    }
}

pub fn record(ctx: &Ctx, change: Option<&Change>, d: &Decision, endorse_it: bool) -> Result<()> {
    if let Some(s) = &d.supersedes {
        get(ctx, s).with_context(|| format!("superseded decision {s} not found"))?;
    }
    save(ctx, d)?;
    let open = match change {
        Some(c) => !rsr_ledger::is_closed(c, &rsr_ledger::load(ctx, c)?),
        None => false,
    };
    if let Some(c) = change.filter(|_| open) {
        rsr_ledger::append(
            ctx,
            c,
            rsr_ledger::channels::MANUAL,
            rsr_ledger::kinds::DECISION,
            json!({"id": d.id, "title": d.title}),
        )?;
    }
    if endorse_it {
        endorse(ctx, d, None)?;
    }
    Ok(())
}

pub fn endorse(ctx: &Ctx, d: &Decision, note: Option<String>) -> Result<Attestation> {
    let a = Attestation::sign(
        &ctx.identity,
        kind::DECISION_ENDORSE,
        &d.id,
        &digest(d)?,
        note,
        Value::Null,
    )?;
    attest::save(&attest_dir(ctx), &a)?;
    Ok(a)
}

pub fn endorsements(ctx: &Ctx, d: &Decision) -> Result<Vec<Attestation>> {
    attest::current_valid(
        &ctx.repo,
        &attest_dir(ctx),
        kind::DECISION_ENDORSE,
        &d.id,
        &digest(d)?,
    )
}

pub fn attest_none(ctx: &Ctx, change: &Change, note: Option<String>) -> Result<Attestation> {
    ctx.attest(
        change,
        kind::DECISIONS_NONE,
        &change.id,
        &digest(&change.id)?,
        note,
        Value::Null,
    )
}

fn none_signers(ctx: &Ctx, change: &Change) -> Result<Vec<String>> {
    Ok(attest::current_valid(
        &ctx.repo,
        &change.attest_dir(ctx),
        kind::DECISIONS_NONE,
        &change.id,
        &digest(&change.id)?,
    )?
    .into_iter()
    .map(|a| a.signer)
    .collect())
}

pub fn status_of(ctx: &Ctx, d: &Decision, all: &[Decision]) -> Result<String> {
    if let Some(by) = all.iter().find(|x| x.supersedes.as_deref() == Some(&d.id)) {
        return Ok(format!("superseded by {}", by.id));
    }
    let e = endorsements(ctx, d)?;
    Ok(if e.is_empty() {
        "proposed".into()
    } else {
        format!(
            "endorsed by {}",
            e.iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

const DECISION_WORDS: &[&str] = &[
    "instead of",
    "rather than",
    "trade-off",
    "tradeoff",
    "decide",
    "chose",
    "choose",
    "approach",
    "should we",
    "why not",
];

pub fn candidates(ctx: &Ctx, change: &Change) -> Result<Vec<String>> {
    let decided: Vec<String> = for_change(ctx, &change.id)?
        .iter()
        .flat_map(|d| d.links.iter().map(|l| l.path.clone()))
        .collect();
    let mut out = vec![];
    if let Some(s) = rsr_summary::load(ctx, change)? {
        for f in &s.analysis.flags {
            let interesting = f.severity == rsr_summary::rules::Severity::High
                || [
                    "public-api",
                    "dependency-manifest",
                    "infra-config",
                    "deleted-file",
                ]
                .contains(&f.rule.as_str());
            if interesting && !decided.contains(&f.path) {
                out.push(format!("{} at {}: {}", f.rule, f.location(), f.message));
            }
        }
    }
    for e in rsr_ledger::load(ctx, change)? {
        if e.kind() == rsr_ledger::kinds::PROMPT {
            let t = e.text().to_lowercase();
            if DECISION_WORDS.iter().any(|w| t.contains(w)) {
                out.push(format!(
                    "prompt by {}: \"{}\"",
                    e.body.actor_name,
                    first_line(&e.text(), 100)
                ));
            }
        }
    }
    out.dedup();
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub decision: Decision,
    pub reasons: Vec<String>,
}

fn add_hit(hits: &mut Vec<Hit>, d: &Decision, reason: String) {
    match hits.iter_mut().find(|h| h.decision.id == d.id) {
        Some(h) => {
            if !h.reasons.contains(&reason) {
                h.reasons.push(reason);
            }
        }
        None => hits.push(Hit {
            decision: d.clone(),
            reasons: vec![reason],
        }),
    }
}

pub fn parse_target(s: &str) -> (String, Option<u64>) {
    match s.rsplit_once(':') {
        Some((p, l)) if l.parse::<u64>().is_ok() => (p.to_string(), l.parse().ok()),
        _ => (s.to_string(), None),
    }
}

pub fn why(ctx: &Ctx, path: &str, line: Option<u64>) -> Result<Vec<Hit>> {
    let commits: Vec<String> = match line {
        Some(l) => {
            let sha = ctx.git.blame_line(path, l)?;
            if sha.chars().all(|c| c == '0') {
                vec![]
            } else {
                vec![sha]
            }
        }
        None => ctx.git.log_path(path)?.into_iter().take(50).collect(),
    };
    let decisions = list(ctx)?;
    let mut hits: Vec<Hit> = vec![];
    let mut change_ids: Vec<(String, String)> = vec![];
    let changes: Vec<(Change, rsr_summary::Summary)> = Change::list(ctx)?
        .into_iter()
        .filter_map(|c| rsr_summary::load(ctx, &c).ok().flatten().map(|s| (c, s)))
        .collect();

    for sha in &commits {
        let short = &sha[..sha.len().min(10)];
        for id in ctx.git.trailer_values(sha, "Rsr-Decision") {
            if let Some(d) = decisions.iter().find(|d| d.id == id) {
                add_hit(
                    &mut hits,
                    d,
                    format!("commit {short} carries trailer Rsr-Decision: {id}"),
                );
            }
        }
        for id in ctx.git.trailer_values(sha, "Rsr-Change") {
            change_ids.push((id, format!("commit {short} carries trailer Rsr-Change")));
        }
        for d in &decisions {
            if d.links.iter().any(|l| {
                l.commit
                    .as_deref()
                    .is_some_and(|c| sha.starts_with(c) || c.starts_with(sha.as_str()))
            }) {
                add_hit(&mut hits, d, format!("linked to commit {short}"));
            }
        }
        for (c, s) in &changes {
            let (base, head) = (&s.analysis.base, &s.analysis.head);
            if sha != base && ctx.git.is_ancestor(base, sha) && ctx.git.is_ancestor(sha, head) {
                change_ids.push((
                    c.id.clone(),
                    format!("commit {short} is part of change {} \"{}\"", c.id, c.title),
                ));
            }
        }
    }
    for (cid, reason) in &change_ids {
        for d in decisions
            .iter()
            .filter(|d| d.change_id.as_deref() == Some(cid.as_str()))
        {
            add_hit(&mut hits, d, reason.clone());
        }
    }
    for d in &decisions {
        if let Some(l) = d.links.iter().find(|l| l.covers(path, line)) {
            add_hit(&mut hits, d, format!("linked to {l}"));
        }
    }
    hits.sort_by(|a, b| {
        let direct = |h: &Hit| {
            h.reasons
                .iter()
                .any(|r| r.contains("trailer Rsr-Decision") || r.starts_with("linked to commit"))
        };
        direct(b)
            .cmp(&direct(a))
            .then(b.decision.created_at.cmp(&a.decision.created_at))
    });
    Ok(hits)
}

pub fn chain(d: &Decision, all: &[Decision]) -> Vec<Decision> {
    let mut back = vec![d.clone()];
    let mut cur = d.clone();
    while let Some(prev) = cur
        .supersedes
        .as_ref()
        .and_then(|s| all.iter().find(|x| &x.id == s))
    {
        if back.iter().any(|x| x.id == prev.id) {
            break;
        }
        back.insert(0, prev.clone());
        cur = prev.clone();
    }
    let mut cur = d.clone();
    while let Some(next) = all
        .iter()
        .find(|x| x.supersedes.as_deref() == Some(&cur.id))
    {
        if back.iter().any(|x| x.id == next.id) {
            break;
        }
        back.push(next.clone());
        cur = next.clone();
    }
    back
}

fn signer_ok(ctx: &Ctx, fp: &str, ds: &[Decision], none: &[String]) -> Result<bool> {
    if ds.is_empty() {
        return Ok(none.iter().any(|s| s == fp));
    }
    for d in ds {
        if !endorsements(ctx, d)?.iter().any(|a| a.signer == fp) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn status(ctx: &Ctx, change: &Change) -> Result<StepStatus> {
    let ds = for_change(ctx, &change.id)?;
    let none = none_signers(ctx, change)?;
    let mut waiting = vec![];
    for fp in change.required_signers(ctx)? {
        if !signer_ok(ctx, &fp, &ds, &none)? {
            waiting.push(change.name_of(ctx, &fp));
        }
    }
    Ok(if waiting.is_empty() {
        StepStatus::Done(if ds.is_empty() {
            "no decisions needed".into()
        } else {
            format!("{} decision(s) endorsed", ds.len())
        })
    } else if ds.is_empty() && none.is_empty() {
        StepStatus::Todo
    } else {
        StepStatus::Doing(format!(
            "{} decision(s); awaiting {}",
            ds.len(),
            waiting.join(", ")
        ))
    })
}

pub fn needs_me(ctx: &Ctx, change: &Change) -> Result<bool> {
    needs(ctx, change, &ctx.me())
}

pub fn needs(ctx: &Ctx, change: &Change, fp: &str) -> Result<bool> {
    let ds = for_change(ctx, &change.id)?;
    Ok(!signer_ok(ctx, fp, &ds, &none_signers(ctx, change)?)?)
}

pub fn verify(ctx: &Ctx, change: &Change) -> Result<Vec<Check>> {
    let ds = for_change(ctx, &change.id)?;
    let none = none_signers(ctx, change)?;
    let mut checks = vec![];
    for fp in change.required_signers(ctx)? {
        let name = change.name_of(ctx, &fp);
        let ok = signer_ok(ctx, &fp, &ds, &none)?;
        let detail = match (ok, ds.is_empty()) {
            (true, true) => "attested that no decisions were needed".to_string(),
            (true, false) => format!("endorsed all {} decision(s)", ds.len()),
            (false, true) => "no decisions recorded and no 'none needed' attestation".to_string(),
            (false, false) => "has not endorsed every decision of this change".to_string(),
        };
        checks.push(Check::new(format!("decisions.{name}"), ok, detail));
    }
    Ok(checks)
}

pub fn render_markdown(d: &Decision, status: &str) -> String {
    let mut s = format!(
        "#### {} — {}\n\n_{}_ · {} · {}\n\n",
        d.id, d.title, status, d.author_name, d.created_at
    );
    if !d.context.trim().is_empty() {
        s.push_str(&format!("**Context.** {}\n\n", d.context.trim()));
    }
    s.push_str(&format!("**Decision.** {}\n\n", d.decision.trim()));
    if !d.alternatives.is_empty() {
        s.push_str("**Alternatives considered.**\n\n");
        for a in &d.alternatives {
            s.push_str(&format!("- {a}\n"));
        }
        s.push('\n');
    }
    if !d.consequences.trim().is_empty() {
        s.push_str(&format!("**Consequences.** {}\n\n", d.consequences.trim()));
    }
    if !d.links.is_empty() {
        s.push_str(&format!(
            "**Code.** {}\n\n",
            d.links
                .iter()
                .map(|l| format!("`{l}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(sup) = &d.supersedes {
        s.push_str(&format!("Supersedes {sup}.\n\n"));
    }
    s
}

fn print_decision(ctx: &Ctx, d: &Decision, all: &[Decision]) -> Result<()> {
    ui::block(&render_markdown(d, &status_of(ctx, d, all)?));
    Ok(())
}

pub fn wizard(ctx: &Ctx, change: Option<&Change>) -> Result<Decision> {
    ui::heading("Record a decision");
    let title = ui::input_required("Title (the decision in a few words):", None)?;
    let context = ui::multiline("Context — what forced a choice?")?;
    let decision = loop {
        let d = ui::multiline("Decision — what did we decide?")?;
        if !d.trim().is_empty() {
            break d;
        }
        ui::warn("the decision text is required");
    };
    let alternatives = ui::list("Alternatives considered:")?;
    let consequences = ui::multiline("Consequences — what does this make easier or harder?")?;
    let links = loop {
        let raw = ui::list("Code links (path[:start-end][@commit]):")?;
        match raw
            .iter()
            .map(|s| Link::parse(s))
            .collect::<Result<Vec<_>>>()
        {
            Ok(l) => break l,
            Err(e) => ui::warn(&e.to_string()),
        }
    };
    let supersedes = ui::input("Supersedes decision id (optional):", None)?;
    let mut d = new_decision(ctx, change, &title, &decision);
    d.context = context;
    d.alternatives = alternatives;
    d.consequences = consequences;
    d.links = links;
    d.supersedes = Some(supersedes).filter(|s| !s.trim().is_empty());
    if let Some(s) = &d.supersedes {
        d.supersedes = Some(get(ctx, s)?.id);
    }
    Ok(d)
}

pub fn interactive(ctx: &Ctx, change: &Change) -> Result<()> {
    loop {
        let all = list(ctx)?;
        let ds: Vec<&Decision> = all
            .iter()
            .filter(|d| d.change_id.as_deref() == Some(&change.id))
            .collect();
        ui::heading(&format!("Decisions — {}", change.title));
        if ds.is_empty() {
            ui::info("no decisions recorded for this change");
        }
        let mut pending_mine = vec![];
        for d in &ds {
            let st = status_of(ctx, d, &all)?;
            println!("  {} {}  {}", ui::cyan(&d.id), d.title, ui::dim(&st));
            if !endorsements(ctx, d)?.iter().any(|a| a.signer == ctx.me()) {
                pending_mine.push((*d).clone());
            }
        }
        let cands = candidates(ctx, change)?;
        if !cands.is_empty() {
            println!("\n  {}", ui::bold("Possible decision points:"));
            for c in cands.iter().take(10) {
                println!("    - {c}");
            }
        }
        let endorse_label = format!("Endorse decisions ({} awaiting you)", pending_mine.len());
        let choice = ui::select(
            "Decisions:",
            &[
                "Record a decision",
                &endorse_label,
                "No decisions needed for this change",
                "Show a decision",
                "Back",
            ],
            if pending_mine.is_empty() && !ds.is_empty() {
                4
            } else {
                0
            },
        )?;
        match choice {
            0 => {
                let d = wizard(ctx, Some(change))?;
                ui::block(&render_markdown(&d, "proposed"));
                let endorse_it = ui::confirm("Endorse it now (sign)?", true)?;
                record(ctx, Some(change), &d, endorse_it)?;
                ui::ok(&format!("recorded {}", d.id));
            }
            1 => {
                for d in &pending_mine {
                    print_decision(ctx, d, &all)?;
                    if ui::confirm(&format!("Endorse {}?", d.id), true)? {
                        let note = ui::input("Note (optional):", None)?;
                        endorse(ctx, d, Some(note))?;
                        ui::ok("endorsed");
                    }
                }
            }
            2 => {
                if !ds.is_empty() {
                    ui::warn("this change already has decisions: endorse them instead");
                    continue;
                }
                let note = ui::input("Why are no decisions needed? (optional):", None)?;
                attest_none(ctx, change, Some(note))?;
                ui::ok("recorded: no decisions needed");
                return Ok(());
            }
            3 => {
                let id = ui::input_required("Decision id:", None)?;
                let d = get(ctx, &id)?;
                for c in chain(&d, &all) {
                    print_decision(ctx, &c, &all)?;
                }
            }
            _ => return Ok(()),
        }
    }
}

#[derive(clap::Args, Debug, Default)]
pub struct Args {
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(clap::Subcommand, Debug)]
pub enum Cmd {
    #[command(about = "List decisions (of the active change, or all with --all)")]
    List {
        #[arg(long)]
        all: bool,
    },
    #[command(about = "Show a decision and its supersede chain")]
    Show { id: String },
    #[command(about = "Record a decision interactively")]
    New,
    #[command(about = "Endorse a decision (signs its digest)")]
    Endorse {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
    #[command(about = "Attest that this change needs no recorded decisions")]
    None {
        #[arg(long)]
        note: Option<String>,
    },
    #[command(about = "Explain a line of code: which decisions led to it? TARGET is path[:line]")]
    Why { target: String },
    #[command(about = "Check endorsements for this change")]
    Verify,
}

impl Args {
    pub fn needs_change(&self) -> bool {
        !matches!(
            self.cmd,
            Some(
                Cmd::List { all: true } | Cmd::Show { .. } | Cmd::Why { .. } | Cmd::Endorse { .. }
            )
        )
    }
}

pub fn run(ctx: &Ctx, change: Option<&Change>, args: Args) -> Result<()> {
    let need = || change.context("no active change on this branch: run `rsr` first");
    match args.cmd {
        None => interactive(ctx, need()?),
        Some(Cmd::List { all }) => {
            let everything = list(ctx)?;
            let shown: Vec<&Decision> = if all {
                everything.iter().collect()
            } else {
                let c = need()?;
                everything
                    .iter()
                    .filter(|d| d.change_id.as_deref() == Some(&c.id))
                    .collect()
            };
            for d in shown {
                println!(
                    "{} {}  {}",
                    ui::cyan(&d.id),
                    d.title,
                    ui::dim(&status_of(ctx, d, &everything)?)
                );
            }
            Ok(())
        }
        Some(Cmd::Show { id }) => {
            let all = list(ctx)?;
            let d = get(ctx, &id)?;
            for c in chain(&d, &all) {
                print_decision(ctx, &c, &all)?;
            }
            Ok(())
        }
        Some(Cmd::New) => {
            let c = need()?;
            let d = wizard(ctx, Some(c))?;
            let endorse_it = ui::confirm("Endorse it now (sign)?", true)?;
            record(ctx, Some(c), &d, endorse_it)?;
            ui::ok(&format!("recorded {}", d.id));
            Ok(())
        }
        Some(Cmd::Endorse { id, note }) => {
            endorse(ctx, &get(ctx, &id)?, note)?;
            ui::ok("endorsed");
            Ok(())
        }
        Some(Cmd::None { note }) => {
            let c = need()?;
            if !for_change(ctx, &c.id)?.is_empty() {
                bail!("this change has decisions: endorse them instead");
            }
            attest_none(ctx, c, note)?;
            ui::ok("recorded: no decisions needed");
            Ok(())
        }
        Some(Cmd::Why { target }) => {
            let (path, line) = parse_target(&target);
            let hits = why(ctx, &path, line)?;
            if hits.is_empty() {
                ui::info(&format!("no recorded decisions explain {target}"));
                return Ok(());
            }
            let all = list(ctx)?;
            for h in hits {
                ui::heading(&format!("{} — {}", h.decision.id, h.decision.title));
                for r in &h.reasons {
                    println!("  {} {r}", ui::dim("because"));
                }
                for c in chain(&h.decision, &all) {
                    print_decision(ctx, &c, &all)?;
                }
            }
            Ok(())
        }
        Some(Cmd::Verify) => {
            let checks = verify(ctx, need()?)?;
            checks.iter().for_each(Check::print);
            if checks.iter().any(|c| !c.ok) {
                bail!("decision verification failed");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsr_core::change::Mode;
    use rsr_core::testing::Fixture;

    #[test]
    fn link_parsing() {
        assert_eq!(
            Link::parse("src/a.rs:10-20@abc123").unwrap(),
            Link {
                path: "src/a.rs".into(),
                lines: Some((10, 20)),
                commit: Some("abc123".into())
            }
        );
        assert_eq!(Link::parse("./src/a.rs:7").unwrap().lines, Some((7, 7)));
        assert_eq!(Link::parse("src/").unwrap().lines, None);
        assert!(Link::parse("src/x.rs:5")
            .unwrap()
            .covers("src/x.rs", Some(5)));
        assert!(!Link::parse("src/x.rs:5")
            .unwrap()
            .covers("src/x.rs", Some(6)));
        assert!(Link::parse("src").unwrap().covers("src/x.rs", Some(6)));
    }

    #[test]
    fn record_endorse_status_and_why() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        fx.commit(&ctx, "rsr");
        ctx.git.run(&["checkout", "-q", "-b", "feature"]).unwrap();
        let change = Change::create(&ctx, "cache", Mode::Solo, None).unwrap();
        assert_eq!(status(&ctx, &change).unwrap(), StepStatus::Todo);

        fx.write("src/cache.rs", "pub fn get() {}\npub fn put() {}\n");
        let sha = fx.commit(&ctx, "add cache");
        fx.write("src/other.rs", "fn x() {}\n");
        fx.commit(&ctx, "other\n\nRsr-Decision: dec-trailer");
        rsr_summary::generate(&ctx, &change).unwrap();

        let mut d = new_decision(
            &ctx,
            Some(&change),
            "Use an LRU cache",
            "LRU with 1k entries",
        );
        d.links = vec![Link::parse("src/cache.rs:1").unwrap()];
        record(&ctx, Some(&change), &d, false).unwrap();
        assert!(matches!(
            status(&ctx, &change).unwrap(),
            StepStatus::Doing(_)
        ));
        endorse(&ctx, &d, None).unwrap();
        assert!(status(&ctx, &change).unwrap().is_done());
        assert!(verify(&ctx, &change).unwrap().iter().all(|c| c.ok));

        let mut t = new_decision(&ctx, None, "Trailer decision", "x");
        t.id = "dec-trailer".into();
        save(&ctx, &t).unwrap();

        let hits = why(&ctx, "src/cache.rs", Some(1)).unwrap();
        assert_eq!(hits[0].decision.id, d.id);
        assert!(hits[0].reasons.iter().any(|r| r.contains("part of change")));
        assert!(hits[0]
            .reasons
            .iter()
            .any(|r| r.contains("linked to src/cache.rs:1")));
        assert!(!sha.is_empty());
        let hits = why(&ctx, "src/other.rs", Some(1)).unwrap();
        assert_eq!(hits[0].decision.id, "dec-trailer");

        let mut d2 = new_decision(&ctx, Some(&change), "Use ARC instead", "ARC");
        d2.supersedes = Some(d.id.clone());
        record(&ctx, Some(&change), &d2, true).unwrap();
        let all = list(&ctx).unwrap();
        assert_eq!(
            chain(&d, &all)
                .iter()
                .map(|x| x.id.clone())
                .collect::<Vec<_>>(),
            vec![d.id.clone(), d2.id.clone()]
        );
        assert!(status_of(&ctx, &d, &all).unwrap().starts_with("superseded"));
    }
}
