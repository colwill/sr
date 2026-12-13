//! `rsr summary`: the change brief, which answers what actually changed.
//!
//! A reproducible analysis of the committed diff raises risk flags, which each engineer signs to
//! acknowledge. With ccc 2.0.0 or later installed, the brief also records ccc's impact analysis.
pub mod diff;
pub mod rules;

use anyhow::{bail, Context, Result};
use rsr_ccc::{AddedLines, Ccc, Impact};
use rsr_core::attest::{self, kind, Attestation};
use rsr_core::canon::digest;
use rsr_core::change::{Change, Range};
use rsr_core::{store, ui, Check, Ctx, StepStatus};
use rules::{ApiChange, Flag, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub use diff::{FileDiff, Hunk, Status};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileSummary {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub status: Status,
    pub added: u64,
    pub removed: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub binary: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HunkSummary {
    pub id: String,
    pub path: String,
    pub old_start: u64,
    pub old_lines: u64,
    pub new_start: u64,
    pub new_lines: u64,
    pub added: u64,
    pub removed: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Totals {
    pub files: usize,
    pub added: u64,
    pub removed: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Analysis {
    pub change_id: String,
    pub base: String,
    pub head: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_tree: Option<String>,
    pub totals: Totals,
    pub files: Vec<FileSummary>,
    pub hunks: Vec<HunkSummary>,
    pub flags: Vec<Flag>,
    pub api: Vec<ApiChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ccc: Option<Impact>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub digest: String,
    pub analysis: Analysis,
}

pub fn parsed_diff(ctx: &Ctx, range: &Range) -> Result<Vec<(String, FileDiff)>> {
    let files = diff::diff(&ctx.git, &range.base, &range.head)?;
    Ok(files.into_iter().map(|f| (f.path.clone(), f)).collect())
}

pub fn hunk_ids(ctx: &Ctx, base: &str, head: &str) -> Result<Vec<String>> {
    let files = diff::diff(&ctx.git, base, head)?;
    Ok(hunks_with_ids(&files)
        .into_iter()
        .map(|(id, _, _)| id)
        .collect())
}

pub fn hunks_with_ids(files: &[FileDiff]) -> Vec<(String, &FileDiff, &Hunk)> {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = vec![];
    for f in files {
        for h in &f.hunks {
            let base = h.content_id(&f.path);
            let n = seen.entry(base.clone()).or_default();
            *n += 1;
            let id = if *n == 1 { base } else { format!("{base}-{n}") };
            out.push((id, f, h));
        }
    }
    out
}

pub fn added_lines(files: &[FileDiff]) -> AddedLines {
    files
        .iter()
        .map(|f| {
            (
                f.path.clone(),
                f.added_lines().filter_map(|l| l.new_no).collect(),
            )
        })
        .filter(|(_, lines): &(String, BTreeSet<u64>)| !lines.is_empty())
        .collect()
}

pub enum CccSource<'a> {
    Run(&'a Ccc),
    Recorded(Option<&'a Impact>),
}

pub fn ccc(ctx: &Ctx) -> Result<Option<Ccc>> {
    rsr_ccc::detect(&ctx.config.ccc).usable()
}

fn covered_by_ccc(f: &Flag, impact: &Impact) -> bool {
    let same = |ccc_rule: &str| match f.rule.as_str() {
        "secret" => matches!(ccc_rule, "hardcoded-secret" | "secret-in-change"),
        "tls-verification-disabled" => ccc_rule == "tls-verification-disabled",
        "dangerous-construct" => {
            f.message.starts_with("shell command execution") && ccc_rule == "shell-injection"
        }
        _ => false,
    };
    !f.message.contains('×')
        && impact
            .findings
            .iter()
            .any(|x| x.file == f.path && Some(x.line) == f.line && same(&x.rule))
}

fn apply_ccc(flags: &mut Vec<Flag>, impact: &Impact) {
    flags.retain(|f| !covered_by_ccc(f, impact));
    for r in impact.risks() {
        flags.push(Flag::new(
            &r.rule,
            Severity::parse(r.severity),
            &r.path,
            r.line,
            r.message,
            r.evidence,
        ));
    }
}

pub fn analyze_range(ctx: &Ctx, change: &Change, range: &Range) -> Result<Analysis> {
    match ccc(ctx)? {
        Some(c) => analyze_with(ctx, change, range, CccSource::Run(&c)),
        None => analyze_with(ctx, change, range, CccSource::Recorded(None)),
    }
}

pub fn analyze_with(
    ctx: &Ctx,
    change: &Change,
    range: &Range,
    source: CccSource,
) -> Result<Analysis> {
    let files = diff::diff(&ctx.git, &range.base, &range.head)?;
    let intent = rsr_intent::load(ctx, change)?;
    let mut flags = rules::evaluate(&rules::Input {
        files: &files,
        config: &ctx.config.summary,
        intent: intent.as_ref(),
    })?;
    let impact = match source {
        CccSource::Recorded(i) => i.cloned(),
        CccSource::Run(_) if files.is_empty() => None,
        CccSource::Run(c) => {
            match c.impact(&ctx.git, &range.base, &range.head, &added_lines(&files)) {
                Ok(i) => Some(i),
                Err(e) if !c.required => {
                    ui::warn(&format!(
                        "ccc {} failed, so the brief leaves out its analysis: {e:#}",
                        c.version
                    ));
                    None
                }
                Err(e) => return Err(e.context(format!("ccc {} ([ccc] mode = \"on\")", c.version))),
            }
        }
    };
    if let Some(i) = &impact {
        apply_ccc(&mut flags, i);
    }
    let api = rules::api_changes(&files);
    let file_summaries: Vec<FileSummary> = files
        .iter()
        .map(|f| {
            let mut symbols: Vec<String> = vec![];
            for h in &f.hunks {
                let s = rsr_core::util::first_line(&h.context, 80);
                if !s.is_empty() && !symbols.contains(&s) && symbols.len() < 10 {
                    symbols.push(s);
                }
            }
            FileSummary {
                path: f.path.clone(),
                old_path: f.old_path.clone(),
                status: f.status,
                added: f.added(),
                removed: f.removed(),
                binary: f.binary,
                symbols,
            }
        })
        .collect();
    let hunks = hunks_with_ids(&files)
        .into_iter()
        .map(|(id, f, h)| HunkSummary {
            id,
            path: f.path.clone(),
            old_start: h.old_start,
            old_lines: h.old_lines,
            new_start: h.new_start,
            new_lines: h.new_lines,
            added: h.added(),
            removed: h.removed(),
        })
        .collect();
    Ok(Analysis {
        change_id: change.id.clone(),
        base: range.base.clone(),
        head: range.head.clone(),
        base_tree: Some(ctx.git.tree_of(&range.base)?),
        head_tree: Some(ctx.git.tree_of(&range.head)?),
        totals: Totals {
            files: file_summaries.len(),
            added: file_summaries.iter().map(|f| f.added).sum(),
            removed: file_summaries.iter().map(|f| f.removed).sum(),
        },
        files: file_summaries,
        hunks,
        flags,
        api,
        intent_digest: intent.as_ref().map(rsr_intent::intent_digest).transpose()?,
        ccc: impact,
    })
}

pub fn analyze(ctx: &Ctx, change: &Change) -> Result<Analysis> {
    analyze_range(ctx, change, &change.range(ctx)?)
}

pub fn path(ctx: &Ctx, change: &Change) -> PathBuf {
    change.dir(ctx).join("summary.json")
}

pub fn load(ctx: &Ctx, change: &Change) -> Result<Option<Summary>> {
    store::read_json_opt(&path(ctx, change))
}

pub fn generate(ctx: &Ctx, change: &Change) -> Result<Summary> {
    let analysis = analyze(ctx, change)?;
    let summary = Summary {
        digest: digest(&analysis)?,
        analysis,
    };
    store::write_json(&path(ctx, change), &summary)?;
    store::write_text(
        &change.dir(ctx).join("summary.md"),
        &render_markdown(&summary, &[], &change.title),
    )?;
    Ok(summary)
}

pub enum Freshness {
    Fresh,
    Stale(String),
}

pub fn freshness(ctx: &Ctx, change: &Change, s: &Summary) -> Result<Freshness> {
    let range = change.range(ctx)?;
    if range.base != s.analysis.base {
        return Ok(Freshness::Stale(
            "base moved since the brief was generated".into(),
        ));
    }
    if range.head != s.analysis.head && ctx.git.code_differs(&s.analysis.head, &range.head)? {
        return Ok(Freshness::Stale(
            "code changed since the brief was generated".into(),
        ));
    }
    let intent_digest = rsr_intent::load(ctx, change)?
        .as_ref()
        .map(rsr_intent::intent_digest)
        .transpose()?;
    if intent_digest != s.analysis.intent_digest {
        return Ok(Freshness::Stale(
            "intent changed since the brief was generated".into(),
        ));
    }
    Ok(Freshness::Fresh)
}

pub fn min_ack_severity(ctx: &Ctx) -> Severity {
    Severity::parse(&ctx.config.summary.ack_min_severity)
}

pub fn required_flags<'a>(ctx: &Ctx, s: &'a Summary) -> Vec<&'a Flag> {
    let min = min_ack_severity(ctx);
    s.analysis
        .flags
        .iter()
        .filter(|f| f.severity >= min)
        .collect()
}

pub fn acked_flags(a: &Attestation) -> BTreeMap<String, String> {
    a.payload
        .get("acks")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| {
                    Some((
                        x.get("flag")?.as_str()?.to_string(),
                        x.get("note")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn valid_acks(ctx: &Ctx, change: &Change, s: &Summary) -> Result<Vec<Attestation>> {
    attest::current_valid(
        &ctx.repo,
        &change.attest_dir(ctx),
        kind::SUMMARY_ACK,
        &change.id,
        &s.digest,
    )
}

pub fn unacked_for<'a>(
    ctx: &Ctx,
    change: &Change,
    s: &'a Summary,
    signer: &str,
) -> Result<Vec<&'a Flag>> {
    let mine = valid_acks(ctx, change, s)?
        .into_iter()
        .find(|a| a.signer == signer);
    let acked = mine.as_ref().map(acked_flags).unwrap_or_default();
    Ok(required_flags(ctx, s)
        .into_iter()
        .filter(|f| !acked.contains_key(&f.id))
        .collect())
}

pub fn ack(
    ctx: &Ctx,
    change: &Change,
    s: &Summary,
    new_acks: &[(String, String)],
) -> Result<Attestation> {
    let existing = attest::find_mine(
        &change.attest_dir(ctx),
        kind::SUMMARY_ACK,
        &change.id,
        &ctx.me(),
    )?;
    let mut acks: BTreeMap<String, String> = match &existing {
        Some(a) if a.digest == s.digest => acked_flags(a),
        _ => BTreeMap::new(),
    };
    for (id, note) in new_acks {
        acks.insert(id.clone(), note.clone());
    }
    let payload = json!({ "acks": acks.iter().map(|(f, n)| json!({"flag": f, "note": n})).collect::<Vec<_>>() });
    ctx.attest(
        change,
        kind::SUMMARY_ACK,
        &change.id,
        &s.digest,
        None,
        payload,
    )
}

fn previous_notes(ctx: &Ctx, change: &Change) -> Result<BTreeMap<String, String>> {
    Ok(attest::find_mine(
        &change.attest_dir(ctx),
        kind::SUMMARY_ACK,
        &change.id,
        &ctx.me(),
    )?
    .filter(|a| a.is_valid(&ctx.repo))
    .map(|a| acked_flags(&a))
    .unwrap_or_default())
}

pub fn status(ctx: &Ctx, change: &Change) -> Result<StepStatus> {
    let Some(s) = load(ctx, change)? else {
        return Ok(StepStatus::Todo);
    };
    if let Freshness::Stale(why) = freshness(ctx, change, &s)? {
        return Ok(StepStatus::Stale(why));
    }
    let required = required_flags(ctx, &s).len();
    let mut waiting = vec![];
    for fp in change.required_signers(ctx)? {
        if !unacked_for(ctx, change, &s, &fp)?.is_empty()
            || (required == 0 && !has_ack(ctx, change, &s, &fp)?)
        {
            waiting.push(change.name_of(ctx, &fp));
        }
    }
    let t = &s.analysis.totals;
    let what = format!(
        "{} files +{} −{}, {} flags",
        t.files,
        t.added,
        t.removed,
        s.analysis.flags.len()
    );
    Ok(if waiting.is_empty() {
        StepStatus::Done(format!("{what}, acknowledged"))
    } else {
        StepStatus::Doing(format!("{what}; awaiting review by {}", waiting.join(", ")))
    })
}

fn has_ack(ctx: &Ctx, change: &Change, s: &Summary, fp: &str) -> Result<bool> {
    Ok(valid_acks(ctx, change, s)?.iter().any(|a| a.signer == fp))
}

pub fn needs_me(ctx: &Ctx, change: &Change) -> Result<bool> {
    needs(ctx, change, &ctx.me())
}

pub fn needs(ctx: &Ctx, change: &Change, fp: &str) -> Result<bool> {
    let Some(s) = load(ctx, change)? else {
        return Ok(true);
    };
    if matches!(freshness(ctx, change, &s)?, Freshness::Stale(_)) {
        return Ok(true);
    }
    Ok(!has_ack(ctx, change, &s, fp)? || !unacked_for(ctx, change, &s, fp)?.is_empty())
}

pub fn verify(ctx: &Ctx, change: &Change) -> Result<Vec<Check>> {
    let Some(s) = load(ctx, change)? else {
        return Ok(vec![Check::fail("summary", "no change brief recorded")]);
    };
    let mut checks = vec![];
    let recomputed = analyze_with(
        ctx,
        change,
        &Range {
            base: s.analysis.base.clone(),
            head: s.analysis.head.clone(),
        },
        CccSource::Recorded(s.analysis.ccc.as_ref()),
    )?;
    let same = digest(&recomputed)? == s.digest && digest(&s.analysis)? == s.digest;
    checks.push(Check::new(
        "summary.reproducible",
        same,
        if same {
            "re-analysis yields an identical brief".to_string()
        } else {
            "re-analysis differs from the recorded brief".to_string()
        },
    ));
    if let Some(recorded) = &s.analysis.ccc {
        checks.push(verify_ccc(ctx, &s.analysis, recorded));
    }
    let range = change.range(ctx)?;
    let current = !ctx.git.code_differs(&s.analysis.head, &range.head)?;
    checks.push(Check::new(
        "summary.current",
        current,
        if current {
            "no code changes after the brief".to_string()
        } else {
            format!("code changed after {}", &s.analysis.head[..10])
        },
    ));
    let mut missing = vec![];
    for fp in change.required_signers(ctx)? {
        let n = unacked_for(ctx, change, &s, &fp)?.len();
        if n > 0 || !has_ack(ctx, change, &s, &fp)? {
            missing.push(format!("{} ({} unacked)", change.name_of(ctx, &fp), n));
        }
    }
    checks.push(Check::new(
        "summary.acks",
        missing.is_empty(),
        if missing.is_empty() {
            format!(
                "{} required flag(s) acknowledged",
                required_flags(ctx, &s).len()
            )
        } else {
            format!("missing acknowledgement from {}", missing.join(", "))
        },
    ));
    Ok(checks)
}

fn verify_ccc(ctx: &Ctx, a: &Analysis, recorded: &Impact) -> Check {
    const NAME: &str = "summary.ccc";
    let found = rsr_ccc::detect(&ctx.config.ccc);
    let Some(c) = found.found() else {
        return Check::pass(
            NAME,
            format!(
                "made with ccc {}; not re-run ({})",
                recorded.version,
                found.describe()
            ),
        );
    };
    if c.version.to_string() != recorded.version {
        return Check::pass(
            NAME,
            format!(
                "made with ccc {}; not re-run with ccc {}",
                recorded.version, c.version
            ),
        );
    }
    let rerun = diff::diff(&ctx.git, &a.base, &a.head).and_then(|files| {
        c.impact_as(
            &ctx.git,
            &a.base,
            &a.head,
            &added_lines(&files),
            recorded.sast,
        )
    });
    match rerun {
        Ok(now) if now.stable() == recorded.stable() => Check::pass(
            NAME,
            format!("ccc {} reproduces the recorded impact", c.version),
        ),
        Ok(_) => Check::fail(
            NAME,
            format!(
                "ccc {} reports a different impact than the brief records",
                c.version
            ),
        ),
        Err(e) if c.required => Check::fail(NAME, format!("could not re-run ccc: {e:#}")),
        Err(e) => Check::pass(
            NAME,
            format!(
                "made with ccc {}; re-run failed here: {e:#}",
                recorded.version
            ),
        ),
    }
}

const SHOW: usize = 12;

fn print_impact(i: &Impact) {
    ui::heading(&format!("Impact — ccc {}", i.version));
    println!("  {}", i.headline());
    for f in i.functions.iter().take(SHOW) {
        let (mark, how) = if f.tested {
            (
                ui::green("✓"),
                if f.tested_by.is_empty() {
                    f.coverage.clone()
                } else {
                    format!("← {}", f.tested_by.join(", "))
                },
            )
        } else {
            (ui::red("✗"), "no test reaches it".to_string())
        };
        println!(
            "  {mark} {:<48} {}",
            format!("{}:{} {}()", f.file, f.start, f.name),
            ui::dim(&how)
        );
    }
    if i.functions.len() > SHOW {
        println!(
            "  {}",
            ui::dim(&format!("… {} more", i.functions.len() - SHOW))
        );
    }
    for d in &i.deleted {
        println!("  {} {d}", ui::red("−"));
    }
    for cmd in &i.test_commands {
        println!("  {} {cmd}", ui::dim("run:"));
    }
    if !i.tests.is_empty() && !i.tests_exact {
        println!(
            "  {}",
            ui::dim("ccc could not tie every change to a test: run the full suite to be sure")
        );
    }
    for d in &i.dependencies {
        println!(
            "  {} {} {} {}",
            ui::dim("dependency"),
            d.kind,
            d.name,
            ui::dim(&dep_versions(d))
        );
    }
}

fn dep_versions(d: &rsr_ccc::DepChange) -> String {
    let v = match (d.from.is_empty(), d.to.is_empty()) {
        (true, false) => d.to.clone(),
        (false, true) => d.from.clone(),
        (false, false) => format!("{} → {}", d.from, d.to),
        (true, true) => String::new(),
    };
    let mut where_ = vec![d.ecosystem.clone(), d.file.clone()];
    if d.dev {
        where_.push("dev".into());
    }
    where_.retain(|x| !x.is_empty());
    format!("{v} ({})", where_.join(", "))
}

pub fn render_impact_md(i: &Impact) -> String {
    let esc = |x: &str| x.replace('|', "\\|");
    let mut out = format!("\n## Impact — ccc {}\n\n{}\n", i.version, i.headline());
    if !i.functions.is_empty() {
        out.push_str("\n| | function | where | reached by |\n|---|---|---|---|\n");
        for f in &i.functions {
            out.push_str(&format!(
                "| {} | `{}()` | `{}:{}-{}` | {} |\n",
                if f.tested { "✓" } else { "✗" },
                f.name,
                f.file,
                f.start,
                f.end,
                if f.tested {
                    esc(&f.tested_by.join(", "))
                } else {
                    "no test".into()
                }
            ));
        }
    }
    if !i.deleted.is_empty() {
        out.push_str("\n**Deleted functions:** ");
        out.push_str(
            &i.deleted
                .iter()
                .map(|d| format!("`{d}`"))
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push('\n');
    }
    if !i.test_commands.is_empty() {
        out.push_str("\n**Tests to run**\n\n```sh\n");
        for c in &i.test_commands {
            out.push_str(c);
            out.push('\n');
        }
        out.push_str("```\n");
        if !i.tests_exact {
            out.push_str(
                "\nccc could not tie every change to a test: run the full suite to be sure.\n",
            );
        }
    }
    if !i.dependencies.is_empty() {
        out.push_str("\n**Dependency changes**\n\n");
        for d in &i.dependencies {
            out.push_str(&format!("- {} `{}` {}\n", d.kind, d.name, dep_versions(d)));
        }
    }
    if !i.advisories.is_empty() {
        out.push_str("\n**Known advisories** (when the brief was made)\n\n");
        for a in &i.advisories {
            let id = match &a.url {
                Some(u) => format!("[{}]({u})", a.id),
                None => format!("`{}`", a.id),
            };
            out.push_str(&format!(
                "- {id} — `{}` {} — {}: {}{}\n",
                a.package,
                a.version,
                a.severity,
                esc(&rsr_core::util::first_line(&a.summary, 160)),
                a.fixed
                    .as_deref()
                    .map(|f| format!(" (fixed in {f})"))
                    .unwrap_or_default()
            ));
        }
    }
    out
}

fn sev_label(s: Severity) -> String {
    match s {
        Severity::High => ui::red("high"),
        Severity::Medium => ui::yellow("med "),
        Severity::Low => ui::dim("low "),
    }
}

pub fn print(s: &Summary) {
    let a = &s.analysis;
    ui::heading(&format!(
        "Change brief — {}..{} · {} files · +{} −{}",
        &a.base[..8.min(a.base.len())],
        &a.head[..8.min(a.head.len())],
        a.totals.files,
        a.totals.added,
        a.totals.removed
    ));
    for f in &a.files {
        let st = match f.status {
            Status::Added => ui::green("A"),
            Status::Deleted => ui::red("D"),
            Status::Renamed => ui::cyan("R"),
            Status::Modified => ui::yellow("M"),
        };
        let sym = if f.symbols.is_empty() {
            String::new()
        } else {
            ui::dim(&format!("  [{}]", f.symbols.join("; ")))
        };
        println!(
            "  {st} {:<50} {:>5} {:>5}{sym}",
            f.path,
            ui::green(&format!("+{}", f.added)),
            ui::red(&format!("−{}", f.removed))
        );
    }
    if !a.flags.is_empty() {
        ui::heading(&format!("Risk flags ({})", a.flags.len()));
        let width = a.flags.iter().map(|f| f.rule.len()).max().unwrap_or(0);
        for f in &a.flags {
            println!(
                "  {} {:<width$} {:<36} {}",
                sev_label(f.severity),
                f.rule,
                f.location(),
                f.message
            );
            if let Some(e) = &f.evidence {
                println!("       {}", ui::dim(e));
            }
        }
    }
    if let Some(i) = &a.ccc {
        print_impact(i);
    }
}

pub fn render_markdown(s: &Summary, acks: &[Attestation], title: &str) -> String {
    let a = &s.analysis;
    let mut out = format!(
        "# Change brief — {title}\n\n`{}`..`{}` · **{} files** · +{} −{} · digest `{}`\n\n",
        &a.base[..10.min(a.base.len())],
        &a.head[..10.min(a.head.len())],
        a.totals.files,
        a.totals.added,
        a.totals.removed,
        &s.digest[..12]
    );
    out.push_str(&render_flags_md(s, acks));
    if let Some(i) = &a.ccc {
        out.push_str(&render_impact_md(i));
    }
    out.push_str("\n## Files\n\n| | path | + | − | symbols |\n|---|---|---:|---:|---|\n");
    for f in &a.files {
        let st = match f.status {
            Status::Added => "A",
            Status::Deleted => "D",
            Status::Renamed => "R",
            Status::Modified => "M",
        };
        out.push_str(&format!(
            "| {st} | `{}` | {} | {} | {} |\n",
            f.path,
            f.added,
            f.removed,
            f.symbols.join("; ").replace('|', "\\|")
        ));
    }
    if !a.api.is_empty() {
        out.push_str("\n## Public API changes\n\n");
        for c in &a.api {
            out.push_str(&format!(
                "- {} `{}:{}` — `{}`\n",
                c.change,
                c.path,
                c.line,
                c.signature.replace('`', "'")
            ));
        }
    }
    out
}

pub fn render_flags_md(s: &Summary, acks: &[Attestation]) -> String {
    let a = &s.analysis;
    if a.flags.is_empty() {
        return "## Risk flags\n\nNone.\n".into();
    }
    let ack_map: Vec<(String, BTreeMap<String, String>)> = acks
        .iter()
        .map(|x| (x.name.clone(), acked_flags(x)))
        .collect();
    let mut out = format!("## Risk flags ({})\n\n| severity | rule | where | detail | acknowledged |\n|---|---|---|---|---|\n", a.flags.len());
    for f in &a.flags {
        let who: Vec<String> = ack_map
            .iter()
            .filter_map(|(n, m)| {
                m.get(&f.id).map(|note| {
                    if note.is_empty() {
                        n.clone()
                    } else {
                        format!("{n}: {note}")
                    }
                })
            })
            .collect();
        out.push_str(&format!(
            "| {} | {} | `{}` | {} | {} |\n",
            f.severity.label(),
            f.rule,
            f.location(),
            f.message.replace('|', "\\|"),
            if who.is_empty() {
                "—".into()
            } else {
                who.join("; ").replace('|', "\\|")
            }
        ));
    }
    out
}

pub fn interactive(ctx: &Ctx, change: &Change) -> Result<()> {
    let dirty = ctx.git.dirty_code()?;
    if !dirty.is_empty() && change.code_head.is_none() {
        ui::warn(&format!(
            "{} uncommitted file(s) are not part of the brief — commit them first to include them",
            dirty.len()
        ));
    }
    let (s, fresh) = match load(ctx, change)? {
        Some(s) if matches!(freshness(ctx, change, &s)?, Freshness::Fresh) => (s, false),
        _ => {
            ui::info("analysing the change…");
            (generate(ctx, change)?, true)
        }
    };
    if s.analysis.files.is_empty() {
        ui::warn("no committed code changes between the base and HEAD yet");
        return Ok(());
    }
    if !fresh && s.analysis.ccc.is_none() {
        if let Some(c) = rsr_ccc::detect(&ctx.config.ccc).found() {
            ui::info(&format!(
                "ccc {} is installed but this brief was made without it: \
                 `rsr summary generate` adds its analysis (flags then need acknowledging again)",
                c.version
            ));
        }
    }
    print(&s);
    let pending = unacked_for(ctx, change, &s, &ctx.me())?;
    if pending.is_empty() {
        if !has_ack(ctx, change, &s, &ctx.me())?
            && ui::confirm(
                "No flags need acknowledgement. Confirm you reviewed this brief?",
                true,
            )?
        {
            ack(ctx, change, &s, &[])?;
        }
        ui::ok("brief acknowledged");
        return Ok(());
    }
    ui::heading(&format!(
        "{} flag(s) at or above '{}' need your acknowledgement",
        pending.len(),
        min_ack_severity(ctx).label()
    ));
    let prev = previous_notes(ctx, change)?;
    let carry: Vec<(String, String)> = pending
        .iter()
        .filter_map(|f| prev.get(&f.id).map(|n| (f.id.clone(), n.clone())))
        .collect();
    let mut acks: Vec<(String, String)> = vec![];
    if !carry.is_empty()
        && ui::confirm(
            &format!(
                "Carry over your earlier acknowledgement of {} unchanged flag(s)?",
                carry.len()
            ),
            true,
        )?
    {
        acks.extend(carry);
    }
    let done: BTreeSet<String> = acks.iter().map(|(id, _)| id.clone()).collect();
    for f in pending.iter().filter(|f| !done.contains(&f.id)) {
        println!(
            "\n  {} {} {}\n  {}",
            sev_label(f.severity),
            ui::bold(&f.rule),
            f.location(),
            f.message
        );
        if let Some(e) = &f.evidence {
            println!("  {}", ui::dim(e));
        }
        let note = ui::input("  ack — note (Enter to ack, 's' to stop):", None)?;
        if note.trim() == "s" {
            break;
        }
        acks.push((f.id.clone(), note));
    }
    if !acks.is_empty() {
        ack(ctx, change, &s, &acks)?;
    }
    let left = unacked_for(ctx, change, &s, &ctx.me())?.len();
    if left == 0 {
        ui::ok("all flags acknowledged");
    } else {
        ui::warn(&format!("{left} flag(s) still need acknowledgement"));
    }
    Ok(())
}

#[derive(clap::Args, Debug, Default)]
pub struct Args {
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(clap::Subcommand, Debug)]
pub enum Cmd {
    #[command(about = "Print the brief (regenerating it if stale)")]
    Show {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        markdown: bool,
    },
    #[command(about = "Re-analyse the change and store the brief")]
    Generate,
    #[command(about = "Acknowledge flags non-interactively")]
    Ack {
        #[arg(long, help = "Acknowledge every required flag")]
        all: bool,
        #[arg(help = "Flag ids to acknowledge")]
        flags: Vec<String>,
        #[arg(long, default_value = "")]
        note: String,
    },
    #[command(about = "Re-run the analysis and check digest, freshness and acks")]
    Verify,
}

fn current(ctx: &Ctx, change: &Change) -> Result<Summary> {
    match load(ctx, change)? {
        Some(s) if matches!(freshness(ctx, change, &s)?, Freshness::Fresh) => Ok(s),
        _ => generate(ctx, change),
    }
}

pub fn run(ctx: &Ctx, change: &Change, args: Args) -> Result<()> {
    match args.cmd {
        None => interactive(ctx, change),
        Some(Cmd::Show { json, markdown }) => {
            let s = current(ctx, change)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&s)?);
            } else if markdown {
                println!(
                    "{}",
                    render_markdown(&s, &valid_acks(ctx, change, &s)?, &change.title)
                );
            } else {
                print(&s);
            }
            Ok(())
        }
        Some(Cmd::Generate) => {
            let s = generate(ctx, change)?;
            print(&s);
            Ok(())
        }
        Some(Cmd::Ack { all, flags, note }) => {
            let s = current(ctx, change)?;
            let ids: Vec<String> = if all {
                required_flags(ctx, &s)
                    .iter()
                    .map(|f| f.id.clone())
                    .collect()
            } else {
                for id in &flags {
                    s.analysis
                        .flags
                        .iter()
                        .find(|f| &f.id == id)
                        .with_context(|| format!("no flag {id} in the brief"))?;
                }
                flags
            };
            ack(
                ctx,
                change,
                &s,
                &ids.into_iter()
                    .map(|id| (id, note.clone()))
                    .collect::<Vec<_>>(),
            )?;
            ui::ok("acknowledged");
            Ok(())
        }
        Some(Cmd::Verify) => {
            let checks = verify(ctx, change)?;
            checks.iter().for_each(Check::print);
            if checks.iter().any(|c| !c.ok) {
                bail!("summary verification failed");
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
    fn generate_ack_verify_and_stale() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        fx.commit(&ctx, "rsr init");
        ctx.git.run(&["checkout", "-q", "-b", "feature"]).unwrap();
        let change = Change::create(&ctx, "demo", Mode::Solo, None).unwrap();
        assert!(
            change.base_sha.is_none(),
            "feature branches use a dynamic merge-base"
        );
        fx.write(
            "src/auth/login.rs",
            "pub fn login() -> bool {\n    true // TODO\n}\n",
        );
        fx.commit(&ctx, "code");
        let s = generate(&ctx, &change).unwrap();
        assert_eq!(s.analysis.totals.files, 1);
        assert!(!s.analysis.hunks.is_empty());
        assert!(matches!(
            status(&ctx, &change).unwrap(),
            StepStatus::Doing(_)
        ));
        let ids: Vec<(String, String)> = required_flags(&ctx, &s)
            .iter()
            .map(|f| (f.id.clone(), String::new()))
            .collect();
        assert!(!ids.is_empty());
        ack(&ctx, &change, &s, &ids).unwrap();
        assert!(
            status(&ctx, &change).unwrap().is_done(),
            "{:?}",
            status(&ctx, &change)
        );
        assert!(verify(&ctx, &change).unwrap().iter().all(|c| c.ok));

        fx.write(".rsr/changes/x.txt", "records");
        fx.commit(&ctx, "records");
        assert!(status(&ctx, &change).unwrap().is_done());

        fx.write("src/other.rs", "fn x() {}\n");
        fx.commit(&ctx, "more");
        assert!(matches!(
            status(&ctx, &change).unwrap(),
            StepStatus::Stale(_)
        ));
        assert!(verify(&ctx, &change)
            .unwrap()
            .iter()
            .any(|c| c.name == "summary.current" && !c.ok));
    }

    #[cfg(unix)]
    #[test]
    fn ccc_impact_in_the_brief() {
        use rsr_ccc::testing::FakeCcc;
        use serde_json::json;

        let fx = Fixture::new();
        let mut ctx = fx.ctx();
        let bin = rsr_core::testing::tempfile_like::TempDir::new("ccc-bin");
        let fake = FakeCcc::new(bin.path(), "2.0.0");
        ctx.config.ccc = fake.config();
        fx.commit(&ctx, "rsr init");
        ctx.git.run(&["checkout", "-q", "-b", "feature"]).unwrap();
        let change = Change::create(&ctx, "demo", Mode::Solo, None).unwrap();
        fx.write(
            "src/lib.py",
            "import requests\ndef fetch(u):\n    return requests.get(u, verify=False)\n",
        );
        fx.commit(&ctx, "code");
        let report = |tested: bool, advisory: bool| {
            let mut r = json!({
                "schema": "ccc-changes/3",
                "services_to_test": ["api"],
                "changed_functions": [{"file": "src/lib.py", "function": "fetch", "lines": [2, 3],
                                       "tested": tested,
                                       "coverage": if tested { "direct" } else { "untested" }}],
                "minimal_tests": {"tests": [], "exact": true, "commands": []}
            });
            if advisory {
                r["deps"] = json!({"introduced": [{
                    "package": {"name": "requests", "version": "2.0.0", "ecosystem": "PyPi",
                                "lockfile": "requirements.txt"},
                    "advisory": {"id": "GHSA-x", "severity": "high", "summary": "bad"}}]});
            }
            r
        };
        fake.set_changes(&report(false, true));
        fake.set_sast(&json!({"findings": [
            {"rule": "tls-verification-disabled", "severity": "High", "file": "src/lib.py",
             "line": 3, "message": "certificate verification is disabled", "cwe": "CWE-295"},
            {"rule": "weak-hash", "severity": "Low", "file": "README.md", "line": 1,
             "message": "not part of the change"}
        ]}));

        let s = generate(&ctx, &change).unwrap();
        let impact = s.analysis.ccc.as_ref().expect("brief has a ccc section");
        assert_eq!(impact.version, "2.0.0");
        assert!(impact.sast);
        let rules: Vec<&str> = s.analysis.flags.iter().map(|f| f.rule.as_str()).collect();
        for r in [
            "ccc/untested",
            "ccc/tls-verification-disabled",
            "ccc/vulnerable-dependency",
        ] {
            assert!(rules.contains(&r), "{r} missing from {rules:?}");
        }
        assert!(
            !rules.contains(&"tls-verification-disabled"),
            "RunSR's own pattern flag gives way to ccc's finding on the same line"
        );
        assert!(
            !rules.contains(&"ccc/weak-hash"),
            "only changed lines count"
        );
        let md = render_markdown(&s, &[], "demo");
        assert!(md.contains("## Impact — ccc 2.0.0"), "{md}");
        assert!(md.contains("`fetch()`"));

        let all: Vec<(String, String)> = required_flags(&ctx, &s)
            .iter()
            .map(|f| (f.id.clone(), String::new()))
            .collect();
        ack(&ctx, &change, &s, &all).unwrap();
        let check = |ctx: &Ctx| {
            verify(ctx, &change)
                .unwrap()
                .into_iter()
                .find(|c| c.name == "summary.ccc")
                .expect("summary.ccc check")
        };
        assert!(verify(&ctx, &change).unwrap().iter().all(|c| c.ok));
        assert!(check(&ctx).detail.contains("reproduces"));

        fake.set_changes(&report(false, false));
        assert!(check(&ctx).ok);

        fake.set_changes(&report(true, true));
        assert!(!check(&ctx).ok);

        ctx.config.ccc.mode = "off".into();
        let c = check(&ctx);
        assert!(c.ok && c.detail.contains("not re-run"), "{}", c.detail);
        assert!(verify(&ctx, &change).unwrap().iter().all(|c| c.ok));
        assert!(status(&ctx, &change).unwrap().is_done());
    }
}
