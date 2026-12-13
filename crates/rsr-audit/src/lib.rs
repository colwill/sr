//! `rsr audit`: sampling audits, which answer how much this kind of change can be trusted.
//!
//! The auditor judges a random sample of the change's hunks. The sample size comes from a Beta
//! model of the defect rate that earlier audits of the same flow found, and the seed comes from
//! the change, so anyone can recompute the sample and nobody can choose it.
pub mod stats;

use anyhow::{bail, Context, Result};
use rsr_core::attest::{self, kind};
use rsr_core::canon::{digest, sha256, sha256_hex};
use rsr_core::change::Change;
use rsr_core::util::now;
use rsr_core::{store, ui, Check, Ctx, StepStatus};
use rsr_summary::{Freshness, Summary};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Ok,
    Defect,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub hunk: String,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Basis {
    pub file: String,
    pub sampled: u64,
    pub defects: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub flow: String,
    pub seed: String,
    pub population: usize,
    pub confidence: f64,
    pub tolerable_rate: f64,
    pub history_weight: f64,
    pub min_sample: usize,
    pub basis: Vec<Basis>,
    pub prior_a: f64,
    pub prior_b: f64,
    pub sample_size: usize,
    pub sample: Vec<String>,
}

impl Plan {
    pub fn needed(&self) -> usize {
        stats::sample_size(
            100_000,
            self.prior_a,
            self.prior_b,
            self.tolerable_rate,
            self.confidence,
            self.min_sample,
        )
    }

    pub fn claim(&self) -> String {
        if self.sample_size >= self.population {
            format!(
                "full review (the change is smaller than the {} hunks a {:.0}%/{:.0}% statistical claim needs)",
                self.needed(),
                self.confidence * 100.0,
                self.tolerable_rate * 100.0
            )
        } else {
            format!(
                "{:.0}% confidence the defect rate is below {:.0}% if all pass",
                self.confidence * 100.0,
                self.tolerable_rate * 100.0
            )
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Audit {
    pub change_id: String,
    pub auditor: String,
    pub auditor_name: String,
    pub summary_digest: String,
    pub plan: Plan,
    pub findings: Vec<Finding>,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
}

impl Audit {
    pub fn defects(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.verdict == Verdict::Defect)
            .count()
    }

    pub fn judged(&self, hunk: &str) -> bool {
        self.findings.iter().any(|f| f.hunk == hunk)
    }

    pub fn passed(&self) -> bool {
        self.complete && self.verdict.as_deref() == Some("pass")
    }
}

pub struct Rng {
    seed: [u8; 32],
    counter: u64,
}

impl Rng {
    pub fn new(seed_hex: &str) -> Rng {
        Rng {
            seed: sha256(seed_hex.as_bytes()),
            counter: 0,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut buf = self.seed.to_vec();
        buf.extend_from_slice(&self.counter.to_le_bytes());
        self.counter += 1;
        let h = sha256(&buf);
        u64::from_le_bytes(h[..8].try_into().expect("8 bytes"))
    }

    pub fn below(&mut self, n: u64) -> u64 {
        let zone = u64::MAX - (u64::MAX % n);
        loop {
            let r = self.next_u64();
            if r < zone {
                return r % n;
            }
        }
    }
}

pub fn pick(seed: &str, population: &[String], n: usize) -> Vec<String> {
    let mut items: Vec<String> = population.to_vec();
    items.sort();
    let mut rng = Rng::new(seed);
    let n = n.min(items.len());
    for i in 0..n {
        let j = i + rng.below((items.len() - i) as u64) as usize;
        items.swap(i, j);
    }
    items.truncate(n);
    items
}

pub fn seed(change_id: &str, summary_digest: &str, auditor: &str) -> String {
    sha256_hex(format!("rsr-audit-v1\n{change_id}\n{summary_digest}\n{auditor}").as_bytes())
}

pub fn flow(ctx: &Ctx, change: &Change) -> Result<String> {
    if let Some(f) = &ctx.config.audit.flow {
        return Ok(f.clone());
    }
    let entries = rsr_ledger::load(ctx, change)?;
    let channel = rsr_ledger::stats(&entries)
        .dominant_channel()
        .unwrap_or_else(|| "unrecorded".into());
    Ok(format!("{}/{channel}", change.mode))
}

fn audit_files(ctx: &Ctx) -> Result<Vec<PathBuf>> {
    let mut out = vec![];
    for change in Change::list(ctx)? {
        for p in store::json_files(&change.dir(ctx))? {
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("audit."))
            {
                out.push(p);
            }
        }
    }
    Ok(out)
}

pub fn history(ctx: &Ctx, flow: &str, exclude_change: &str) -> Result<Vec<Basis>> {
    let mut out = vec![];
    for p in audit_files(ctx)? {
        let a: Audit = store::read_json(&p)?;
        if a.complete && a.plan.flow == flow && a.change_id != exclude_change {
            out.push(Basis {
                file: ctx.repo.record_rel(&p),
                sampled: a.findings.len() as u64,
                defects: a.defects() as u64,
            });
        }
    }
    Ok(out)
}

fn prior(basis: &[Basis], weight: f64) -> (f64, f64) {
    let sampled: u64 = basis.iter().map(|b| b.sampled).sum();
    let defects: u64 = basis.iter().map(|b| b.defects).sum();
    (
        1.0 + weight * defects as f64,
        1.0 + weight * (sampled - defects) as f64,
    )
}

fn build_plan(
    ctx: &Ctx,
    change: &Change,
    s: &Summary,
    auditor: &str,
    flow: String,
    basis: Vec<Basis>,
) -> Plan {
    let cfg = &ctx.config.audit;
    let population: Vec<String> = s.analysis.hunks.iter().map(|h| h.id.clone()).collect();
    let (a, b) = prior(&basis, cfg.history_weight);
    let n = stats::sample_size(
        population.len(),
        a,
        b,
        cfg.tolerable_defect_rate,
        cfg.confidence,
        cfg.min_sample,
    );
    let seed = seed(&change.id, &s.digest, auditor);
    Plan {
        flow,
        sample: pick(&seed, &population, n),
        seed,
        population: population.len(),
        confidence: cfg.confidence,
        tolerable_rate: cfg.tolerable_defect_rate,
        history_weight: cfg.history_weight,
        min_sample: cfg.min_sample,
        basis,
        prior_a: a,
        prior_b: b,
        sample_size: n,
    }
}

pub fn plan(ctx: &Ctx, change: &Change, s: &Summary) -> Result<Plan> {
    let flow = flow(ctx, change)?;
    let basis = history(ctx, &flow, &change.id)?;
    Ok(build_plan(ctx, change, s, &ctx.me(), flow, basis))
}

pub fn audit_path(ctx: &Ctx, change: &Change, auditor: &str, summary_digest: &str) -> PathBuf {
    change
        .dir(ctx)
        .join(format!("audit.{auditor}.{}.json", &summary_digest[..12]))
}

pub fn load_for(
    ctx: &Ctx,
    change: &Change,
    auditor: &str,
    summary_digest: &str,
) -> Result<Option<Audit>> {
    store::read_json_opt(&audit_path(ctx, change, auditor, summary_digest))
}

pub fn save(ctx: &Ctx, change: &Change, a: &Audit) -> Result<()> {
    store::write_json(&audit_path(ctx, change, &a.auditor, &a.summary_digest), a)
}

pub fn start(ctx: &Ctx, change: &Change, s: &Summary) -> Result<Audit> {
    if let Some(a) = load_for(ctx, change, &ctx.me(), &s.digest)? {
        return Ok(a);
    }
    let a = Audit {
        change_id: change.id.clone(),
        auditor: ctx.me(),
        auditor_name: ctx.identity.name.clone(),
        summary_digest: s.digest.clone(),
        plan: plan(ctx, change, s)?,
        findings: vec![],
        complete: false,
        verdict: None,
    };
    save(ctx, change, &a)?;
    Ok(a)
}

pub fn judge(
    ctx: &Ctx,
    change: &Change,
    a: &mut Audit,
    hunk: &str,
    verdict: Verdict,
    note: Option<String>,
) -> Result<()> {
    if !a.plan.sample.iter().any(|h| h == hunk) {
        bail!("hunk {hunk} is not in the sample");
    }
    if a.complete {
        bail!("audit already complete");
    }
    a.findings.retain(|f| f.hunk != hunk);
    a.findings.push(Finding {
        hunk: hunk.into(),
        verdict,
        note: note.filter(|n| !n.trim().is_empty()),
        at: now(),
    });
    if a.plan.sample.iter().all(|h| a.judged(h)) {
        a.complete = true;
        a.verdict = Some(if a.defects() == 0 { "pass" } else { "fail" }.into());
        save(ctx, change, a)?;
        ctx.attest(
            change,
            kind::AUDIT_COMPLETE,
            &change.id,
            &digest(&*a)?,
            None,
            json!({"verdict": a.verdict, "summary_digest": a.summary_digest}),
        )?;
    } else {
        save(ctx, change, a)?;
    }
    Ok(())
}

fn fresh_summary(ctx: &Ctx, change: &Change) -> Result<Option<Summary>> {
    Ok(match rsr_summary::load(ctx, change)? {
        Some(s) if matches!(rsr_summary::freshness(ctx, change, &s)?, Freshness::Fresh) => Some(s),
        _ => None,
    })
}

pub fn status(ctx: &Ctx, change: &Change) -> Result<StepStatus> {
    let Some(s) = fresh_summary(ctx, change)? else {
        return Ok(if rsr_summary::load(ctx, change)?.is_some() {
            StepStatus::Stale("the change brief is stale: re-run `rsr summary`".into())
        } else {
            StepStatus::Todo
        });
    };
    let mut pending = vec![];
    let mut failed = vec![];
    let mut sizes = vec![];
    for fp in change.required_signers(ctx)? {
        match load_for(ctx, change, &fp, &s.digest)? {
            Some(a) if a.complete => {
                sizes.push(format!("{}/{}", a.plan.sample_size, a.plan.population));
                if !a.passed() {
                    failed.push(format!("{} ({} defects)", a.auditor_name, a.defects()));
                }
            }
            Some(a) => pending.push(format!(
                "{} ({}/{})",
                a.auditor_name,
                a.findings.len(),
                a.plan.sample_size
            )),
            None => pending.push(change.name_of(ctx, &fp)),
        }
    }
    Ok(if !failed.is_empty() {
        StepStatus::Doing(format!(
            "defects found by {}: fix, commit, then re-run summary and audit",
            failed.join(", ")
        ))
    } else if pending.is_empty() {
        StepStatus::Done(format!("passed, sampled {}", sizes.join(", ")))
    } else if pending.len() == change.required_signers(ctx)?.len()
        && sizes.is_empty()
        && load_for(ctx, change, &ctx.me(), &s.digest)?.is_none()
    {
        StepStatus::Todo
    } else {
        StepStatus::Doing(format!("awaiting {}", pending.join(", ")))
    })
}

pub fn needs_me(ctx: &Ctx, change: &Change) -> Result<bool> {
    needs(ctx, change, &ctx.me())
}

pub fn needs(ctx: &Ctx, change: &Change, fp: &str) -> Result<bool> {
    let Some(s) = fresh_summary(ctx, change)? else {
        return Ok(true);
    };
    Ok(!load_for(ctx, change, fp, &s.digest)?.is_some_and(|a| a.complete))
}

pub fn failures(ctx: &Ctx, change: &Change) -> Result<Vec<Audit>> {
    let Some(s) = fresh_summary(ctx, change)? else {
        return Ok(vec![]);
    };
    let mut out = vec![];
    for fp in change.required_signers(ctx)? {
        if let Some(a) = load_for(ctx, change, &fp, &s.digest)? {
            if a.complete && !a.passed() {
                out.push(a);
            }
        }
    }
    Ok(out)
}

pub fn verify_audit(ctx: &Ctx, change: &Change, s: &Summary, a: &Audit) -> Vec<String> {
    let mut problems = vec![];
    for b in &a.plan.basis {
        match store::read_json::<Audit>(&ctx.repo.record_path(&b.file)) {
            Ok(h)
                if h.complete
                    && h.plan.flow == a.plan.flow
                    && h.findings.len() as u64 == b.sampled
                    && h.defects() as u64 == b.defects => {}
            _ => problems.push(format!("prior basis {} does not match", b.file)),
        }
    }
    let expected = build_plan(
        ctx,
        change,
        s,
        &a.auditor,
        a.plan.flow.clone(),
        a.plan.basis.clone(),
    );
    let recorded_cfg = (
        a.plan.confidence,
        a.plan.tolerable_rate,
        a.plan.history_weight,
        a.plan.min_sample,
    );
    let current_cfg = (
        expected.confidence,
        expected.tolerable_rate,
        expected.history_weight,
        expected.min_sample,
    );
    if recorded_cfg != current_cfg {
        problems.push("audit parameters differ from .rsr/config.toml".into());
    }
    if expected.seed != a.plan.seed {
        problems.push("seed does not match change/brief/auditor".into());
    }
    if expected.sample_size != a.plan.sample_size || expected.sample != a.plan.sample {
        problems.push(format!(
            "sample differs from the recomputed one ({} vs {})",
            a.plan.sample_size, expected.sample_size
        ));
    }
    if !a.plan.sample.iter().all(|h| a.judged(h)) {
        problems.push("not every sampled hunk was judged".into());
    }
    let verdict = if a.defects() == 0 { "pass" } else { "fail" };
    if a.verdict.as_deref() != Some(verdict) {
        problems.push("verdict inconsistent with findings".into());
    }
    let signed = digest(a).ok().is_some_and(|d| {
        attest::find(&change.attest_dir(ctx), kind::AUDIT_COMPLETE, &change.id)
            .unwrap_or_default()
            .iter()
            .any(|x| x.signer == a.auditor && x.digest == d && x.is_valid(&ctx.repo))
    });
    if !signed {
        problems.push("no valid signature over the completed audit".into());
    }
    problems
}

pub fn verify(ctx: &Ctx, change: &Change) -> Result<Vec<Check>> {
    let Some(s) = rsr_summary::load(ctx, change)? else {
        return Ok(vec![Check::fail("audit", "no change brief to audit")]);
    };
    let mut checks = vec![];
    for fp in change.required_signers(ctx)? {
        let name = change.name_of(ctx, &fp);
        let check_name = format!("audit.{name}");
        match load_for(ctx, change, &fp, &s.digest)? {
            None => checks.push(Check::fail(check_name, "no audit for the current brief")),
            Some(a) if !a.complete => checks.push(Check::fail(
                check_name,
                format!("incomplete ({}/{})", a.findings.len(), a.plan.sample_size),
            )),
            Some(a) => {
                let mut problems = verify_audit(ctx, change, &s, &a);
                if a.defects() > 0 {
                    problems.push(format!("{} defect(s) found", a.defects()));
                }
                checks.push(if problems.is_empty() {
                    Check::pass(
                        check_name,
                        format!(
                            "{} of {} hunks sampled, all ok (flow {})",
                            a.plan.sample_size, a.plan.population, a.plan.flow
                        ),
                    )
                } else {
                    Check::fail(check_name, problems.join("; "))
                });
            }
        }
    }
    Ok(checks)
}

fn describe_plan(p: &Plan) {
    let sampled: u64 = p.basis.iter().map(|b| b.sampled).sum();
    let defects: u64 = p.basis.iter().map(|b| b.defects).sum();
    println!("  flow          {}", ui::bold(&p.flow));
    if p.basis.is_empty() {
        println!("  track record  none yet for this flow (no prior trust)");
    } else {
        println!(
            "  track record  {} earlier audit(s), {} hunks judged, {} defect(s) → expected defect rate ≈ {:.1}%",
            p.basis.len(),
            sampled,
            defects,
            100.0 * p.prior_a / (p.prior_a + p.prior_b)
        );
    }
    println!(
        "  sample        {} of {} hunks: {}",
        ui::bold(&p.sample_size.to_string()),
        p.population,
        p.claim()
    );
    println!("  seed          {}", ui::dim(&p.seed[..16]));
}

pub fn interactive(ctx: &Ctx, change: &Change) -> Result<()> {
    let Some(s) = fresh_summary(ctx, change)? else {
        ui::warn("the change brief is missing or stale: run `rsr summary` first");
        return Ok(());
    };
    let mut a = start(ctx, change, &s)?;
    ui::heading(&format!("Sampling audit — {}", change.title));
    describe_plan(&a.plan);
    if a.complete {
        report(&a);
        return Ok(());
    }
    let range = rsr_core::Range {
        base: s.analysis.base.clone(),
        head: s.analysis.head.clone(),
    };
    let files = rsr_summary::diff::diff(&ctx.git, &range.base, &range.head)?;
    let hunks: BTreeMap<String, (&rsr_summary::FileDiff, &rsr_summary::Hunk)> =
        rsr_summary::hunks_with_ids(&files)
            .into_iter()
            .map(|(id, f, h)| (id, (f, h)))
            .collect();
    let entries = rsr_ledger::load(ctx, change)?;
    let sample = a.plan.sample.clone();
    for (i, id) in sample.iter().enumerate() {
        if a.judged(id) {
            continue;
        }
        let (f, h) = hunks
            .get(id)
            .copied()
            .with_context(|| format!("sampled hunk {id} not found in the diff"))?;
        ui::heading(&format!(
            "[{}/{}] {}  {}",
            i + 1,
            sample.len(),
            f.path,
            ui::dim(id)
        ));
        for line in h.render() {
            println!("  {}", ui::diff_line(&line));
        }
        if let Some(p) = rsr_ledger::prompt_for_path(&entries, &f.path) {
            println!(
                "  {} {} via {}: {}",
                ui::dim("prompted by"),
                p.body.actor_name,
                p.body.channel,
                rsr_core::util::first_line(&p.text(), 120)
            );
        }
        if let Some(impact) = &s.analysis.ccc {
            print_ccc_context(impact, &f.path, h);
        }
        let answer = loop {
            let v = ui::input("  [o]k / [d]efect / [q]uit:", None)?.to_ascii_lowercase();
            if ["o", "d", "q"].contains(&v.as_str()) {
                break v;
            }
            ui::warn("answer o, d or q");
        };
        match answer.as_str() {
            "q" => {
                ui::info(&format!(
                    "saved progress: {}/{} judged — resume with `rsr audit`",
                    a.findings.len(),
                    sample.len()
                ));
                return Ok(());
            }
            "d" => {
                let note = ui::input_required("  what is wrong?", None)?;
                judge(ctx, change, &mut a, id, Verdict::Defect, Some(note))?;
            }
            _ => {
                let note = ui::input("  note (optional):", None)?;
                judge(ctx, change, &mut a, id, Verdict::Ok, Some(note))?;
            }
        }
    }
    report(&a);
    Ok(())
}

fn print_ccc_context(impact: &rsr_ccc::Impact, path: &str, h: &rsr_summary::Hunk) {
    if h.new_lines == 0 {
        return;
    }
    let (start, end) = (h.new_start, h.new_start + h.new_lines - 1);
    for f in impact.functions_in(path, start, end) {
        let how = match (f.tested, f.tested_by.is_empty()) {
            (false, _) => ui::yellow("no test reaches it"),
            (true, true) => format!("tested ({})", f.coverage),
            (true, false) => format!("tested by {}", f.tested_by.join(", ")),
        };
        println!("  {} {}() — {how}", ui::dim("ccc:"), f.name);
    }
    for x in impact.findings_in(path, start, end) {
        println!(
            "  {} {} at line {}: {}",
            ui::dim("ccc:"),
            ui::red(&x.rule),
            x.line,
            x.message
        );
    }
    let mut packages: Vec<(&str, &str)> = impact
        .advisories
        .iter()
        .filter(|a| a.file == path)
        .map(|a| (a.package.as_str(), a.version.as_str()))
        .collect();
    packages.dedup();
    for (package, version) in packages {
        let ids: Vec<&str> = impact
            .advisories
            .iter()
            .filter(|a| a.file == path && a.package == package && a.version == version)
            .map(|a| a.id.as_str())
            .collect();
        println!(
            "  {} {package} {version} has known advisories: {}",
            ui::dim("ccc:"),
            ui::red(&ids.join(", "))
        );
    }
}

fn report(a: &Audit) {
    if a.passed() {
        ui::ok(&format!(
            "audit passed: {} sampled hunk(s), no defects",
            a.findings.len()
        ));
    } else if a.complete {
        ui::fail(&format!(
            "audit failed: {} defect(s) in {} sampled hunk(s)",
            a.defects(),
            a.findings.len()
        ));
        for f in a.findings.iter().filter(|f| f.verdict == Verdict::Defect) {
            println!(
                "    {} {}",
                ui::dim(&f.hunk),
                f.note.as_deref().unwrap_or("")
            );
        }
        ui::info("fix the defects, commit, then re-run `rsr summary` and `rsr audit` (a new brief means a new sample)");
    }
}

#[derive(clap::Args, Debug, Default)]
pub struct Args {
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(clap::Subcommand, Debug)]
pub enum Cmd {
    #[command(about = "Show the sampling plan for the current brief without starting")]
    Plan,
    #[command(about = "Show the trust history of a flow")]
    Trust {
        #[arg(help = "Flow label (default: this change's flow)")]
        flow: Option<String>,
    },
    #[command(about = "Recompute and check the audits of this change")]
    Verify,
}

pub fn run(ctx: &Ctx, change: &Change, args: Args) -> Result<()> {
    match args.cmd {
        None => interactive(ctx, change),
        Some(Cmd::Plan) => {
            let s = fresh_summary(ctx, change)?
                .context("the change brief is missing or stale: run `rsr summary`")?;
            describe_plan(&plan(ctx, change, &s)?);
            Ok(())
        }
        Some(Cmd::Trust { flow: f }) => {
            let f = match f {
                Some(f) => f,
                None => flow(ctx, change)?,
            };
            let basis = history(ctx, &f, "")?;
            let (a, b) = prior(&basis, 1.0);
            println!(
                "{f}: {} audits, posterior mean defect rate {:.2}%",
                basis.len(),
                100.0 * a / (a + b)
            );
            for b in basis {
                println!("  {} sampled {} defects {}", b.file, b.sampled, b.defects);
            }
            Ok(())
        }
        Some(Cmd::Verify) => {
            let checks = verify(ctx, change)?;
            checks.iter().for_each(Check::print);
            if checks.iter().any(|c| !c.ok) {
                bail!("audit verification failed");
            }
            Ok(())
        }
    }
}

pub fn audit_files_for(ctx: &Ctx, change: &Change) -> Result<Vec<PathBuf>> {
    Ok(store::json_files(&change.dir(ctx))?
        .into_iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("audit."))
        })
        .collect())
}

pub fn load_file(p: &Path) -> Result<Audit> {
    store::read_json(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsr_core::change::Mode;
    use rsr_core::testing::Fixture;

    #[test]
    fn sampling_is_deterministic_and_unbiased_enough() {
        let pop: Vec<String> = (0..100).map(|i| format!("h{i:03}")).collect();
        let a = pick("seed", &pop, 10);
        assert_eq!(a, pick("seed", &pop, 10));
        assert_ne!(a, pick("other", &pop, 10));
        let mut shuffled = pop.clone();
        shuffled.reverse();
        assert_eq!(
            a,
            pick("seed", &shuffled, 10),
            "input order does not matter"
        );
        let mut uniq = a.clone();
        uniq.dedup();
        assert_eq!(uniq.len(), 10);
    }

    #[test]
    fn audit_lifecycle_and_verification() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        let change = Change::create(&ctx, "demo", Mode::Solo, None).unwrap();
        let mut body = String::new();
        for i in 0..40 {
            body.push_str(&format!("fn f{i}() {{}}\n\n\n\n\n\n\n\n"));
        }
        fx.write("src/lib.rs", &body);
        fx.commit(&ctx, "base");
        let change = Change {
            base_sha: Some(ctx.git.head().unwrap()),
            ..change
        };
        change.save(&ctx).unwrap();
        fx.write(
            "src/lib.rs",
            &body
                .replace("fn f1()", "fn g1()")
                .replace("fn f20()", "fn g20()")
                .replace("fn f39()", "fn g39()"),
        );
        fx.commit(&ctx, "edit");
        let s = rsr_summary::generate(&ctx, &change).unwrap();
        assert_eq!(s.analysis.hunks.len(), 3);
        assert_eq!(status(&ctx, &change).unwrap(), StepStatus::Todo);
        let mut a = start(&ctx, &change, &s).unwrap();
        assert_eq!(
            a.plan.sample_size, 3,
            "new flow, small change: review everything"
        );
        for id in a.plan.sample.clone() {
            judge(&ctx, &change, &mut a, &id, Verdict::Ok, None).unwrap();
        }
        assert!(a.passed());
        assert!(status(&ctx, &change).unwrap().is_done());
        assert!(
            verify(&ctx, &change).unwrap().iter().all(|c| c.ok),
            "{:?}",
            verify(&ctx, &change).unwrap()
        );

        let mut forged = a.clone();
        forged.plan.sample.pop();
        save(&ctx, &change, &forged).unwrap();
        assert!(verify(&ctx, &change).unwrap().iter().any(|c| !c.ok));
    }
}
