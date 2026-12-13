//! `rsr pr`: sign-off, the PR summary and the review report.
//!
//! Each engineer signs the digest of a manifest of every record of the change. When everyone has
//! signed, `PR.md` is written with the `Rsr-Change` and `Rsr-Records` trailers for the merge
//! commit, and the HTML review report is written to `.rsr/local/reports/`.
pub mod report;

use anyhow::{bail, Result};
use rsr_core::attest::{self, kind, Attestation};
use rsr_core::canon::digest;
use rsr_core::change::Change;
use rsr_core::util::first_line;
use rsr_core::{store, ui, Check, Ctx, StepStatus};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub change_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_tree: Option<String>,
    pub records: BTreeMap<String, String>,
}

pub const TRAILER_CHANGE: &str = "Rsr-Change";
pub const TRAILER_RECORDS: &str = "Rsr-Records";

pub fn manifest(ctx: &Ctx, change: &Change) -> Result<Manifest> {
    let mut records = BTreeMap::new();
    let mut trees = (None, None);
    if let Some(i) = rsr_intent::load(ctx, change)? {
        records.insert(
            ctx.repo.record_rel(&rsr_intent::path(ctx, change)),
            rsr_intent::intent_digest(&i)?,
        );
    }
    if let Some(h) = rsr_ledger::head(ctx, change)? {
        records.insert(ctx.repo.record_rel(&rsr_ledger::path(ctx, change)), h);
    }
    if let Some(s) = rsr_summary::load(ctx, change)? {
        trees = (s.analysis.base_tree.clone(), s.analysis.head_tree.clone());
        records.insert(
            ctx.repo.record_rel(&rsr_summary::path(ctx, change)),
            s.digest.clone(),
        );
        for p in rsr_audit::audit_files_for(ctx, change)? {
            let a = rsr_audit::load_file(&p)?;
            if a.summary_digest == s.digest {
                records.insert(ctx.repo.record_rel(&p), digest(&a)?);
            }
        }
    }
    for a in attest::load_all(&change.attest_dir(ctx))? {
        if a.kind != kind::PR_SIGNOFF {
            records.insert(
                ctx.repo
                    .record_rel(&change.attest_dir(ctx).join(a.file_name())),
                digest(&a)?,
            );
        }
    }
    let decisions = rsr_decisions::for_change(ctx, &change.id)?;
    let endorsements = attest::load_all(&rsr_decisions::attest_dir(ctx))?;
    for d in &decisions {
        records.insert(
            ctx.repo
                .record_rel(&rsr_decisions::dir(ctx).join(format!("{}.json", d.id))),
            digest(d)?,
        );
        for e in endorsements.iter().filter(|e| e.subject == d.id) {
            records.insert(
                ctx.repo
                    .record_rel(&rsr_decisions::attest_dir(ctx).join(e.file_name())),
                digest(e)?,
            );
        }
    }
    Ok(Manifest {
        change_id: change.id.clone(),
        title: change.title.clone(),
        base_tree: trees.0,
        head_tree: trees.1,
        records,
    })
}

pub fn signoff(ctx: &Ctx, change: &Change, note: Option<String>) -> Result<Attestation> {
    let m = manifest(ctx, change)?;
    let d = digest(&m)?;
    ctx.attest(
        change,
        kind::PR_SIGNOFF,
        &change.id,
        &d,
        note,
        json!({"records": m.records.len()}),
    )
}

pub fn signoffs(ctx: &Ctx, change: &Change) -> Result<Vec<Attestation>> {
    let d = digest(&manifest(ctx, change)?)?;
    attest::current_valid(
        &ctx.repo,
        &change.attest_dir(ctx),
        kind::PR_SIGNOFF,
        &change.id,
        &d,
    )
}

pub fn missing_signers(ctx: &Ctx, change: &Change) -> Result<Vec<String>> {
    let signed: Vec<String> = signoffs(ctx, change)?
        .into_iter()
        .map(|a| a.signer)
        .collect();
    Ok(change
        .required_signers(ctx)?
        .into_iter()
        .filter(|fp| !signed.contains(fp))
        .collect())
}

pub fn status(ctx: &Ctx, change: &Change) -> Result<StepStatus> {
    let signed = signoffs(ctx, change)?;
    let missing = missing_signers(ctx, change)?;
    Ok(if missing.is_empty() {
        StepStatus::Done(format!(
            "signed off by {}",
            signed
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    } else if signed.is_empty() {
        let stale =
            !attest::find(&change.attest_dir(ctx), kind::PR_SIGNOFF, &change.id)?.is_empty();
        if stale {
            StepStatus::Stale("records changed after sign-off: sign again".into())
        } else {
            StepStatus::Todo
        }
    } else {
        let names: Vec<String> = missing.iter().map(|fp| change.name_of(ctx, fp)).collect();
        StepStatus::Doing(format!("awaiting sign-off by {}", names.join(", ")))
    })
}

pub fn needs_me(ctx: &Ctx, change: &Change) -> Result<bool> {
    needs(ctx, change, &ctx.me())
}

pub fn needs(ctx: &Ctx, change: &Change, fp: &str) -> Result<bool> {
    Ok(missing_signers(ctx, change)?.iter().any(|m| m == fp))
}

pub fn verify(ctx: &Ctx, change: &Change) -> Result<Vec<Check>> {
    let missing = missing_signers(ctx, change)?;
    let m = manifest(ctx, change)?;
    Ok(vec![Check::new(
        "pr.signoff",
        missing.is_empty(),
        if missing.is_empty() {
            format!(
                "{} record(s) signed off by every required engineer",
                m.records.len()
            )
        } else {
            let names: Vec<String> = missing.iter().map(|fp| change.name_of(ctx, fp)).collect();
            format!("missing sign-off by {}", names.join(", "))
        },
    )])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    pub sha: String,
    pub changes: Vec<String>,
    pub records: Vec<String>,
}

pub fn merged(ctx: &Ctx, rev: &str) -> Result<Merged> {
    let sha = ctx.git.rev_parse(rev)?;
    Ok(Merged {
        changes: ctx.git.trailer_values(&sha, TRAILER_CHANGE),
        records: ctx.git.trailer_values(&sha, TRAILER_RECORDS),
        sha,
    })
}

pub fn verify_merge(ctx: &Ctx, change: &Change, m: &Merged) -> Result<Vec<Check>> {
    let short = &m.sha[..10.min(m.sha.len())];
    let d = digest(&manifest(ctx, change)?)?;
    let records = if m.records.contains(&d) {
        Check::pass(
            "merge.records",
            format!("commit {short} carries the digest of the manifest everyone signed"),
        )
    } else if m.records.is_empty() {
        Check::fail(
            "merge.records",
            format!("commit {short} has no {TRAILER_RECORDS} trailer"),
        )
    } else {
        Check::fail(
            "merge.records",
            format!(
                "commit {short} carries {TRAILER_RECORDS}: {}, but the change's manifest digest \
                 is {}: the records changed after the merge, or the trailer was copied wrong",
                m.records
                    .iter()
                    .map(|r| &r[..16.min(r.len())])
                    .collect::<Vec<_>>()
                    .join(", "),
                &d[..16]
            ),
        )
    };
    Ok(vec![records, verify_merged_code(ctx, change, m)?])
}

fn verify_merged_code(ctx: &Ctx, change: &Change, m: &Merged) -> Result<Check> {
    let name = "merge.code";
    let short = &m.sha[..10.min(m.sha.len())];
    let Some(s) = rsr_summary::load(ctx, change)? else {
        return Ok(Check::fail(name, "no change brief recorded"));
    };
    let tree = ctx.git.tree_of(&m.sha)?;
    if s.analysis.head_tree.as_deref() == Some(tree.as_str()) {
        return Ok(Check::pass(
            name,
            format!("commit {short} has the tree the records cover"),
        ));
    }
    let parent = format!("{}^1", m.sha);
    if !ctx.git.rev_exists(&parent) {
        return Ok(Check::fail(
            name,
            format!(
                "commit {short} has no parent to compare with, and not the tree the records cover"
            ),
        ));
    }
    let mut brought = rsr_summary::hunk_ids(ctx, &parent, &m.sha)?;
    let mut covered: Vec<String> = s.analysis.hunks.iter().map(|h| h.id.clone()).collect();
    brought.sort();
    covered.sort();
    if brought == covered {
        return Ok(Check::pass(
            name,
            format!(
                "commit {short} brings the same {} hunk(s) as the brief",
                covered.len()
            ),
        ));
    }
    let missing = covered.iter().filter(|h| !brought.contains(h)).count();
    let extra = brought.iter().filter(|h| !covered.contains(h)).count();
    Ok(Check::fail(
        name,
        format!(
            "commit {short} doesn't bring the code the records cover: {missing} hunk(s) of the \
             brief are not in it, and {extra} of its hunk(s) are not in the brief"
        ),
    ))
}

fn github_repo(url: &str) -> Option<String> {
    let path = url
        .strip_prefix("git@github.com:")
        .or_else(|| url.strip_prefix("https://github.com/"))
        .or_else(|| url.strip_prefix("ssh://git@github.com/"))?;
    Some(
        path.trim_end_matches('/')
            .trim_end_matches(".git")
            .to_string(),
    )
}

fn github_blob_base(ctx: &Ctx, change: &Change) -> Option<String> {
    if let Some(r) = &ctx.records {
        let repo = github_repo(&r.display_url())?;
        return Some(format!(
            "https://github.com/{repo}/blob/{}/{}",
            r.branch, r.repo_id
        ));
    }
    let repo = github_repo(&ctx.git.remote_url(&ctx.config.live.remote)?)?;
    let branch = change.branch.clone().or_else(|| ctx.git.current_branch())?;
    Some(format!("https://github.com/{repo}/blob/{branch}"))
}

pub fn trailers(ctx: &Ctx, change: &Change) -> Result<String> {
    Ok(format!(
        "{TRAILER_CHANGE}: {}\n{TRAILER_RECORDS}: {}",
        change.id,
        digest(&manifest(ctx, change)?)?
    ))
}

fn link(base: &Option<String>, rel: &str) -> String {
    match base {
        Some(b) => format!("[`{rel}`]({b}/{rel})"),
        None => format!("`{rel}`"),
    }
}

pub fn render(ctx: &Ctx, change: &Change) -> Result<String> {
    let base = github_blob_base(ctx, change);
    let mut out = format!("# {}\n\n", change.title);
    let summary = rsr_summary::load(ctx, change)?;
    let range = summary
        .as_ref()
        .map(|s| {
            format!(
                " · `{}`..`{}`",
                &s.analysis.base[..10],
                &s.analysis.head[..10]
            )
        })
        .unwrap_or_default();
    out.push_str(&format!(
        "> Reviewed with RunSR · change `{}` · {} mode{range} · verify with `rsr verify --change {}`\n\n",
        change.id, change.mode, change.id
    ));

    out.push_str("| step | status |\n|---|---|\n");
    for (name, st) in [
        ("intent", rsr_intent::status(ctx, change)?),
        ("ledger", rsr_ledger::status(ctx, change)?),
        ("summary", rsr_summary::status(ctx, change)?),
        ("audit", rsr_audit::status(ctx, change)?),
        ("decisions", rsr_decisions::status(ctx, change)?),
        ("sign-off", status(ctx, change)?),
    ] {
        let mark = match st {
            StepStatus::Done(_) => "✅",
            StepStatus::Doing(_) => "🟡",
            StepStatus::Stale(_) => "❗",
            StepStatus::Todo => "⬜",
        };
        out.push_str(&format!(
            "| {name} | {mark} {} |\n",
            st.detail().replace('|', "\\|")
        ));
    }

    out.push_str("\n## Intent — is it correct?\n\n");
    match rsr_intent::load(ctx, change)? {
        Some(i) => {
            out.push_str(
                &rsr_intent::render_markdown(&i)
                    .replace("### Intent: ", "**")
                    .replacen('\n', "**\n", 1),
            );
            out.push_str(&format!(
                "\nRecord: {}\n",
                link(&base, &ctx.repo.record_rel(&rsr_intent::path(ctx, change)))
            ));
        }
        None => out.push_str("_No intent recorded._\n"),
    }

    out.push_str("\n## Ledger — who asked for this, and how?\n\n");
    let entries = rsr_ledger::load(ctx, change)?;
    out.push_str(&format!("{}\n\n", rsr_ledger::stats(&entries).describe()));
    let prompts: Vec<_> = entries
        .iter()
        .filter(|e| e.kind() == rsr_ledger::kinds::PROMPT)
        .collect();
    for e in prompts.iter().take(15) {
        out.push_str(&format!(
            "- **{}** via {}: {}\n",
            e.body.actor_name,
            e.body.channel,
            first_line(&e.text(), 140).replace('|', "\\|")
        ));
    }
    if prompts.len() > 15 {
        out.push_str(&format!("- … and {} more\n", prompts.len() - 15));
    }
    if !entries.is_empty() {
        out.push_str(&format!(
            "\nRecord: {} (head `{}`)\n",
            link(&base, &ctx.repo.record_rel(&rsr_ledger::path(ctx, change))),
            &entries.last().map(|e| e.hash.clone()).unwrap_or_default()[..12]
        ));
    }

    out.push_str("\n## Change brief — what actually changed?\n\n");
    match &summary {
        Some(s) => {
            let t = &s.analysis.totals;
            out.push_str(&format!(
                "**{} files**, +{} −{}\n\n",
                t.files, t.added, t.removed
            ));
            if let Some(i) = &s.analysis.ccc {
                out.push_str(&format!("Impact (ccc {}): {}\n\n", i.version, i.headline()));
                if !i.test_commands.is_empty() {
                    let cmds: Vec<String> =
                        i.test_commands.iter().map(|c| format!("`{c}`")).collect();
                    out.push_str(&format!("Tests to run: {}\n\n", cmds.join(" · ")));
                }
            }
            let acks = rsr_summary::valid_acks(ctx, change, s)?;
            out.push_str(
                &rsr_summary::render_flags_md(s, &acks).replace("## Risk flags", "### Risk flags"),
            );
            out.push_str(&format!(
                "\nFull brief: {}\n",
                link(
                    &base,
                    &ctx.repo.record_rel(&change.dir(ctx).join("summary.md"))
                )
            ));
        }
        None => out.push_str("_No change brief recorded._\n"),
    }

    out.push_str("\n## Sampling audit — how much should we trust this flow?\n\n");
    let mut any_audit = false;
    if let Some(s) = &summary {
        for p in rsr_audit::audit_files_for(ctx, change)? {
            let a = rsr_audit::load_file(&p)?;
            if a.summary_digest != s.digest {
                continue;
            }
            any_audit = true;
            out.push_str(&format!(
                "- **{}** audited {} of {} hunks (flow `{}`; {}): {} — {}\n",
                a.auditor_name,
                a.plan.sample_size,
                a.plan.population,
                a.plan.flow,
                a.plan.claim(),
                a.verdict.as_deref().unwrap_or("in progress"),
                link(&base, &ctx.repo.record_rel(&p))
            ));
            for f in a
                .findings
                .iter()
                .filter(|f| f.verdict == rsr_audit::Verdict::Defect)
            {
                out.push_str(&format!(
                    "  - defect in `{}`: {}\n",
                    f.hunk,
                    f.note.as_deref().unwrap_or("")
                ));
            }
        }
    }
    if !any_audit {
        out.push_str("_No audit recorded._\n");
    }

    out.push_str("\n## Decisions — why is it like this?\n\n");
    let all = rsr_decisions::list(ctx)?;
    let ds: Vec<_> = all
        .iter()
        .filter(|d| d.change_id.as_deref() == Some(&change.id))
        .collect();
    if ds.is_empty() {
        out.push_str("_No decisions recorded._\n");
    }
    for d in ds {
        out.push_str(&format!(
            "- **{}** — {} _({})_ — {}\n",
            d.title,
            first_line(&d.decision, 160),
            rsr_decisions::status_of(ctx, d, &all)?,
            link(
                &base,
                &ctx.repo
                    .record_rel(&rsr_decisions::dir(ctx).join(format!("{}.json", d.id)))
            )
        ));
    }

    out.push_str("\n## Sign-off\n\n");
    let m = manifest(ctx, change)?;
    let signed = signoffs(ctx, change)?;
    if signed.is_empty() {
        out.push_str("_Not signed off yet._\n");
    }
    for a in &signed {
        out.push_str(&format!(
            "- ✍️ **{}** (`{}`) signed {} record(s) at {}\n",
            a.name,
            a.signer,
            m.records.len(),
            a.at
        ));
    }
    for fp in missing_signers(ctx, change)? {
        out.push_str(&format!("- ⏳ awaiting **{}**\n", change.name_of(ctx, &fp)));
    }
    out.push_str(&format!("\nManifest digest `{}`.\n", &digest(&m)?[..16]));
    out.push_str(
        "\nThese lines tie the merge commit to the records. Keep them at the end of its \
         message; with a squash merge, paste them in:\n\n",
    );
    out.push_str(&trailers(ctx, change)?);
    out.push('\n');
    Ok(out)
}

pub fn pr_path(ctx: &Ctx, change: &Change) -> PathBuf {
    change.dir(ctx).join("PR.md")
}

pub fn write(ctx: &Ctx, change: &Change) -> Result<PathBuf> {
    let p = pr_path(ctx, change);
    store::write_text(&p, &render(ctx, change)?)?;
    Ok(p)
}

pub fn print_next_steps(ctx: &Ctx, change: &Change, pr: &Path) {
    let rel = ctx.repo.rel(pr);
    println!("\n  {}", ui::bold("Next:"));
    match &ctx.records {
        None => println!(
            "    git add .rsr && git commit -m \"rsr: records for {}\" && git push",
            change.id
        ),
        Some(r) => {
            println!(
                "    the records go to {} when this command ends",
                r.display_url()
            );
            let unsaved = ctx
                .git
                .run(&["status", "--porcelain", "--", ".rsr"])
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if unsaved {
                println!("    git add .rsr && git commit -m \"rsr: config and keys\" && git push");
            }
        }
    }
    println!(
        "    gh pr create --base {} --title {:?} --body-file {rel}",
        ctx.config.base, change.title
    );
    println!(
        "    keep the {TRAILER_CHANGE} and {TRAILER_RECORDS} lines at the end of the merge commit"
    );
}

pub fn interactive(ctx: &Ctx, change: &Change) -> Result<()> {
    ui::heading(&format!("Sign-off — {}", change.title));
    let steps = [
        ("intent", rsr_intent::status(ctx, change)?),
        ("ledger", rsr_ledger::status(ctx, change)?),
        ("summary", rsr_summary::status(ctx, change)?),
        ("audit", rsr_audit::status(ctx, change)?),
        ("decisions", rsr_decisions::status(ctx, change)?),
    ];
    let mut incomplete = vec![];
    for (name, st) in &steps {
        println!("  {} {:<10} {}", st.glyph(), name, ui::dim(st.detail()));
        if !st.is_done() {
            incomplete.push(*name);
        }
    }
    if !needs_me(ctx, change)? {
        ui::ok("you have signed off the current records");
    } else {
        if !incomplete.is_empty() {
            ui::warn(&format!("incomplete: {}", incomplete.join(", ")));
            if !ui::confirm("Sign off anyway? (verification will still fail)", false)? {
                return Ok(());
            }
        }
        let m = manifest(ctx, change)?;
        println!(
            "  manifest covers {} record(s), digest {}",
            m.records.len(),
            ui::dim(&digest(&m)?[..16])
        );
        if !ui::confirm("Sign off this change?", true)? {
            return Ok(());
        }
        let note = ui::input("Note (optional):", None)?;
        signoff(ctx, change, Some(note))?;
        ui::ok("signed off");
    }
    let p = write(ctx, change)?;
    ui::ok(&format!("PR summary written to {}", ctx.repo.rel(&p)));
    let missing = missing_signers(ctx, change)?;
    if missing.is_empty() {
        report::save(ctx, change);
        print_next_steps(ctx, change, &p);
    } else {
        let names: Vec<String> = missing.iter().map(|fp| change.name_of(ctx, fp)).collect();
        ui::info(&format!("waiting for sign-off by {}", names.join(", ")));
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
    #[command(about = "Print the PR summary markdown")]
    Show,
    #[command(about = "Print the manifest of records and their digests")]
    Manifest,
    #[command(about = "Sign off the current records")]
    Sign {
        #[arg(long)]
        note: Option<String>,
    },
    #[command(about = "Write PR.md")]
    Write,
    #[command(
        about = "Write the HTML review report (`rsr pr` writes it once everyone has signed off)"
    )]
    Report {
        #[arg(
            long,
            value_name = "PATH",
            help = "Write it here instead of .rsr/local/reports/<change>.html"
        )]
        out: Option<PathBuf>,
    },
    #[command(about = "Check sign-offs")]
    Verify,
}

pub fn run(ctx: &Ctx, change: &Change, args: Args) -> Result<()> {
    match args.cmd {
        None => interactive(ctx, change),
        Some(Cmd::Show) => {
            println!("{}", render(ctx, change)?);
            Ok(())
        }
        Some(Cmd::Manifest) => {
            let m = manifest(ctx, change)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"digest": digest(&m)?, "manifest": m}))?
            );
            Ok(())
        }
        Some(Cmd::Sign { note }) => {
            signoff(ctx, change, note)?;
            let p = write(ctx, change)?;
            ui::ok(&format!("signed off; PR summary at {}", ctx.repo.rel(&p)));
            if missing_signers(ctx, change)?.is_empty() {
                report::save(ctx, change);
            }
            Ok(())
        }
        Some(Cmd::Write) => {
            let p = write(ctx, change)?;
            ui::ok(&format!("PR summary at {}", ctx.repo.rel(&p)));
            Ok(())
        }
        Some(Cmd::Report { out }) => {
            let p = out.unwrap_or_else(|| report::path(ctx, change));
            report::write_to(ctx, change, &p)?;
            let url = report::file_url(&p);
            ui::ok(&format!("review report written to {url}"));
            Ok(())
        }
        Some(Cmd::Verify) => {
            let checks = verify(ctx, change)?;
            checks.iter().for_each(Check::print);
            if checks.iter().any(|c| !c.ok) {
                bail!("sign-off verification failed");
            }
            Ok(())
        }
    }
}

pub fn manifest_digest(ctx: &Ctx, change: &Change) -> Result<String> {
    digest(&manifest(ctx, change)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsr_core::change::Mode;
    use rsr_core::testing::Fixture;

    fn check<'a>(checks: &'a [Check], name: &str) -> &'a Check {
        checks.iter().find(|c| c.name == name).unwrap()
    }

    fn signed_change(fx: &Fixture, ctx: &Ctx) -> Change {
        ctx.git.run(&["switch", "-q", "-c", "feature"]).unwrap();
        fx.write("src/lib.rs", "pub fn a() {}\n\npub fn b() {}\n");
        fx.commit(ctx, "add a and b");
        let c = Change::create(ctx, "Add a and b", Mode::Solo, None).unwrap();
        rsr_summary::generate(ctx, &c).unwrap();
        signoff(ctx, &c, None).unwrap();
        ctx.git.run(&["switch", "-q", &ctx.config.base]).unwrap();
        c
    }

    fn squash(fx: &Fixture, ctx: &Ctx, c: &Change) -> Merged {
        ctx.git
            .run(&["merge", "-q", "--squash", "feature"])
            .unwrap();
        let msg = format!("Add a and b (#1)\n\n{}", trailers(ctx, c).unwrap());
        fx.commit(ctx, &msg);
        merged(ctx, "HEAD").unwrap()
    }

    #[test]
    fn a_squash_merge_on_an_unchanged_base_has_the_covered_tree() {
        let fx = Fixture::with_records();
        let ctx = fx.ctx();
        let c = signed_change(&fx, &ctx);
        let m = squash(&fx, &ctx, &c);
        assert_eq!(m.changes, vec![c.id.clone()]);
        let checks = verify_merge(&ctx, &c, &m).unwrap();
        assert!(checks.iter().all(|c| c.ok), "{checks:#?}");
        assert!(check(&checks, "merge.code").detail.contains("tree"));
    }

    #[test]
    fn a_squash_merge_checks_out_with_the_records_in_rsr() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        assert!(ctx.records.is_none());
        let c = signed_change(&fx, &ctx);
        fx.write("other.txt", "someone else's change\n");
        fx.commit(&ctx, "unrelated");
        let m = squash(&fx, &ctx, &c);
        assert!(ctx
            .git
            .file_at("HEAD", &format!(".rsr/changes/{}/change.json", c.id))
            .unwrap()
            .is_some());
        let checks = verify_merge(&ctx, &c, &m).unwrap();
        assert!(checks.iter().all(|c| c.ok), "{checks:#?}");
    }

    #[test]
    fn a_squash_merge_on_a_moved_base_brings_the_same_hunks() {
        let fx = Fixture::with_records();
        let ctx = fx.ctx();
        let c = signed_change(&fx, &ctx);
        fx.write("other.txt", "someone else's change\n");
        fx.commit(&ctx, "unrelated");
        let m = squash(&fx, &ctx, &c);
        let checks = verify_merge(&ctx, &c, &m).unwrap();
        assert!(checks.iter().all(|c| c.ok), "{checks:#?}");
        assert!(check(&checks, "merge.code").detail.contains("same 1 hunk"));
    }

    #[test]
    fn extra_code_in_the_merge_or_changed_records_fail() {
        let fx = Fixture::with_records();
        let ctx = fx.ctx();
        let c = signed_change(&fx, &ctx);
        let m = squash(&fx, &ctx, &c);
        fx.write("src/extra.rs", "pub fn sneaky() {}\n");
        ctx.git.add_all().unwrap();
        let msg = ctx.git.run(&["log", "-1", "--format=%B"]).unwrap();
        ctx.git
            .run(&["commit", "-q", "--amend", "-m", msg.trim()])
            .unwrap();
        let amended = merged(&ctx, "HEAD").unwrap();
        assert_eq!(amended.records, m.records);
        let checks = verify_merge(&ctx, &c, &amended).unwrap();
        assert!(check(&checks, "merge.records").ok);
        let code = check(&checks, "merge.code");
        assert!(
            !code.ok && code.detail.contains("1 of its hunk(s)"),
            "{code:?}"
        );

        rsr_ledger::append(
            &ctx,
            &c,
            rsr_ledger::channels::MANUAL,
            rsr_ledger::kinds::NOTE,
            json!({"text": "added later"}),
        )
        .unwrap();
        let records = check(&verify_merge(&ctx, &c, &m).unwrap(), "merge.records").clone();
        assert!(
            !records.ok && records.detail.contains("changed after the merge"),
            "{records:?}"
        );

        let none = Merged {
            records: vec![],
            ..m
        };
        let records = check(&verify_merge(&ctx, &c, &none).unwrap(), "merge.records").clone();
        assert!(!records.ok && records.detail.contains("no Rsr-Records"));
    }
}
