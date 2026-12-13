//! `rsr intent`: the intent contract, which answers whether the change is correct.
//!
//! People approve the problem, the acceptance criteria, the frozen tests and the change policy
//! before the code is written. Approval signs the contract's digest, so a later edit voids it.
use anyhow::{bail, Context, Result};
use globset::{GlobBuilder, GlobMatcher};
use rsr_core::attest::{self, kind, Attestation};
use rsr_core::canon::{digest, sha256_hex};
use rsr_core::change::{Change, Mode, Range};
use rsr_core::util::now;
use rsr_core::{store, ui, Check, Ctx, StepStatus};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Policy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_changed_lines: Option<u64>,
}

impl Policy {
    pub fn is_empty(&self) -> bool {
        self.allowed_paths.is_empty()
            && self.denied_paths.is_empty()
            && self.max_changed_lines.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FrozenTest {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Intent {
    pub change_id: String,
    pub title: String,
    pub problem: String,
    #[serde(default)]
    pub acceptance: Vec<String>,
    #[serde(default)]
    pub out_of_scope: Vec<String>,
    #[serde(default)]
    pub frozen_tests: Vec<FrozenTest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_command: Option<String>,
    #[serde(default)]
    pub policy: Policy,
    pub author: String,
    pub author_name: String,
    pub created_at: String,
}

pub fn path(ctx: &Ctx, change: &Change) -> PathBuf {
    change.dir(ctx).join("intent.json")
}

pub fn load(ctx: &Ctx, change: &Change) -> Result<Option<Intent>> {
    store::read_json_opt(&path(ctx, change))
}

pub fn save(ctx: &Ctx, change: &Change, intent: &Intent) -> Result<()> {
    store::write_json(&path(ctx, change), intent)
}

pub fn intent_digest(intent: &Intent) -> Result<String> {
    digest(intent)
}

pub fn freeze(ctx: &Ctx, paths: &[String]) -> Result<Vec<FrozenTest>> {
    paths
        .iter()
        .map(|p| {
            let p = p.trim_start_matches("./").to_string();
            let bytes = std::fs::read(ctx.repo.root.join(&p))
                .with_context(|| format!("frozen test {p} not found in the working tree"))?;
            Ok(FrozenTest {
                path: p,
                sha256: sha256_hex(&bytes),
            })
        })
        .collect()
}

pub fn approve(ctx: &Ctx, change: &Change, note: Option<String>) -> Result<Attestation> {
    let intent = load(ctx, change)?.context("no intent to approve: run `rsr intent` first")?;
    ctx.attest(
        change,
        kind::INTENT_APPROVE,
        &change.id,
        &intent_digest(&intent)?,
        note,
        serde_json::Value::Null,
    )
}

pub struct ApprovalState {
    pub approvers: Vec<String>,
    pub missing: Vec<String>,
    pub needed: usize,
    pub satisfied: bool,
}

pub fn approval_state(ctx: &Ctx, change: &Change, intent: &Intent) -> Result<ApprovalState> {
    let valid = attest::current_valid(
        &ctx.repo,
        &change.attest_dir(ctx),
        kind::INTENT_APPROVE,
        &change.id,
        &intent_digest(intent)?,
    )?;
    let signers: Vec<String> = valid.iter().map(|a| a.signer.clone()).collect();
    let approvers = valid.iter().map(|a| a.name.clone()).collect();
    Ok(match change.mode {
        Mode::Solo => {
            let needed = ctx.config.intent.required_approvals.max(1);
            ApprovalState {
                satisfied: signers.len() >= needed,
                approvers,
                missing: vec![],
                needed,
            }
        }
        Mode::Live => {
            let required = change.required_signers(ctx)?;
            let missing: Vec<String> = required
                .iter()
                .filter(|fp| !signers.contains(fp))
                .cloned()
                .collect();
            ApprovalState {
                satisfied: missing.is_empty(),
                approvers,
                needed: required.len(),
                missing,
            }
        }
    })
}

fn matcher(pattern: &str) -> Result<GlobMatcher> {
    let mut p = pattern.trim().trim_start_matches("./").to_string();
    if p.ends_with('/') {
        p.push_str("**");
    }
    Ok(GlobBuilder::new(&p)
        .literal_separator(true)
        .build()?
        .compile_matcher())
}

pub fn matches_any(patterns: &[String], path: &str) -> Result<bool> {
    for pat in patterns {
        if matcher(pat)?.is_match(path) {
            return Ok(true);
        }
        let dir = pat.trim_end_matches('/');
        if !dir.contains(['*', '?', '[']) && path.starts_with(&format!("{dir}/")) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn path_violations(policy: &Policy, paths: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = vec![];
    for p in paths {
        if !policy.allowed_paths.is_empty() && !matches_any(&policy.allowed_paths, p)? {
            out.push((p.clone(), "outside allowed paths".to_string()));
        } else if matches_any(&policy.denied_paths, p)? {
            out.push((p.clone(), "matches a denied path".to_string()));
        }
    }
    Ok(out)
}

pub fn frozen_violations(ctx: &Ctx, intent: &Intent, rev: &str) -> Result<Vec<(String, String)>> {
    let mut out = vec![];
    for t in &intent.frozen_tests {
        match ctx.git.file_at(rev, &t.path)? {
            None => out.push((t.path.clone(), "deleted or not committed".into())),
            Some(bytes) if sha256_hex(&bytes) != t.sha256 => {
                out.push((t.path.clone(), "modified".into()))
            }
            Some(_) => {}
        }
    }
    Ok(out)
}

pub fn status(ctx: &Ctx, change: &Change) -> Result<StepStatus> {
    let Some(intent) = load(ctx, change)? else {
        return Ok(StepStatus::Todo);
    };
    let st = approval_state(ctx, change, &intent)?;
    Ok(if st.satisfied {
        StepStatus::Done(format!("approved by {}", st.approvers.join(", ")))
    } else if !st.missing.is_empty() {
        let names: Vec<String> = st
            .missing
            .iter()
            .map(|fp| change.name_of(ctx, fp))
            .collect();
        StepStatus::Doing(format!("awaiting approval from {}", names.join(", ")))
    } else {
        StepStatus::Doing(format!("approvals {}/{}", st.approvers.len(), st.needed))
    })
}

pub fn verify(ctx: &Ctx, change: &Change, run_tests: bool) -> Result<Vec<Check>> {
    let Some(intent) = load(ctx, change)? else {
        return Ok(vec![Check::fail("intent", "no intent contract recorded")]);
    };
    let mut checks = vec![];
    let st = approval_state(ctx, change, &intent)?;
    checks.push(Check::new(
        "intent.approved",
        st.satisfied,
        if st.satisfied {
            format!("approved by {}", st.approvers.join(", "))
        } else {
            format!("{} of {} required approvals", st.approvers.len(), st.needed)
        },
    ));
    let range = change.range(ctx)?;
    if !intent.frozen_tests.is_empty() {
        let bad = frozen_violations(ctx, &intent, &range.head)?;
        checks.push(Check::new(
            "intent.frozen-tests",
            bad.is_empty(),
            if bad.is_empty() {
                format!(
                    "{} frozen test file(s) unchanged",
                    intent.frozen_tests.len()
                )
            } else {
                bad.iter()
                    .map(|(p, why)| format!("{p}: {why}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            },
        ));
    }
    if !intent.policy.is_empty() {
        checks.push(policy_check(ctx, &intent.policy, &range)?);
    }
    if run_tests {
        if let Some(cmd) = &intent.test_command {
            let ok = run_test_command(ctx, cmd)?;
            checks.push(Check::new(
                "intent.tests",
                ok,
                format!("`{cmd}` {}", if ok { "passed" } else { "failed" }),
            ));
        }
    }
    Ok(checks)
}

fn policy_check(ctx: &Ctx, policy: &Policy, range: &Range) -> Result<Check> {
    let stats = ctx.git.numstat(&range.base, &range.head)?;
    let paths: Vec<String> = stats.iter().map(|(p, _, _)| p.clone()).collect();
    let mut problems: Vec<String> = path_violations(policy, &paths)?
        .into_iter()
        .map(|(p, why)| format!("{p}: {why}"))
        .collect();
    let total: u64 = stats
        .iter()
        .map(|(_, a, r)| a.unwrap_or(0) + r.unwrap_or(0))
        .sum();
    if let Some(max) = policy.max_changed_lines {
        if total > max {
            problems.push(format!("{total} changed lines exceeds budget of {max}"));
        }
    }
    Ok(Check::new(
        "intent.policy",
        problems.is_empty(),
        if problems.is_empty() {
            format!("{} file(s), {total} line(s) within policy", paths.len())
        } else {
            problems.join("; ")
        },
    ))
}

fn run_test_command(ctx: &Ctx, cmd: &str) -> Result<bool> {
    let mut c = if cfg!(windows) {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", cmd]);
        c
    } else {
        let mut c = std::process::Command::new("sh");
        c.args(["-c", cmd]);
        c
    };
    Ok(c.current_dir(&ctx.repo.root).status()?.success())
}

pub fn render_markdown(intent: &Intent) -> String {
    let mut s = format!(
        "### Intent: {}\n\n{}\n",
        intent.title,
        intent.problem.trim()
    );
    if !intent.acceptance.is_empty() {
        s.push_str("\n**Acceptance criteria**\n\n");
        for a in &intent.acceptance {
            s.push_str(&format!("- [ ] {a}\n"));
        }
    }
    if !intent.out_of_scope.is_empty() {
        s.push_str("\n**Out of scope**\n\n");
        for a in &intent.out_of_scope {
            s.push_str(&format!("- {a}\n"));
        }
    }
    if !intent.frozen_tests.is_empty() {
        s.push_str("\n**Frozen tests**\n\n");
        for t in &intent.frozen_tests {
            s.push_str(&format!("- `{}` (`{}`)\n", t.path, &t.sha256[..12]));
        }
    }
    if let Some(cmd) = &intent.test_command {
        s.push_str(&format!("\n**Test command:** `{cmd}`\n"));
    }
    let p = &intent.policy;
    if !p.is_empty() {
        s.push_str("\n**Policy**\n\n");
        if !p.allowed_paths.is_empty() {
            s.push_str(&format!("- allowed: {}\n", p.allowed_paths.join(", ")));
        }
        if !p.denied_paths.is_empty() {
            s.push_str(&format!("- denied: {}\n", p.denied_paths.join(", ")));
        }
        if let Some(m) = p.max_changed_lines {
            s.push_str(&format!("- max changed lines: {m}\n"));
        }
    }
    s.push_str(&format!(
        "\n_Asked by {} at {}_\n",
        intent.author_name, intent.created_at
    ));
    s
}

pub fn print(intent: &Intent) {
    ui::heading(&format!("Intent — {}", intent.title));
    ui::block(&render_markdown(intent));
}

fn ask_list(prompt: &str, existing: &[String]) -> Result<Vec<String>> {
    if !existing.is_empty() {
        println!(
            "{} {}",
            ui::bold(prompt),
            ui::dim(&format!("currently: {}", existing.join(" | ")))
        );
        if ui::confirm("  keep these?", true)? {
            return Ok(existing.to_vec());
        }
    }
    ui::list(prompt)
}

pub fn wizard(ctx: &Ctx, change: &Change, existing: Option<&Intent>) -> Result<Intent> {
    ui::heading(
        "Describe the intent — what problem are we solving, and how will we know it is solved?",
    );
    let title = ui::input_required(
        "Title:",
        Some(existing.map(|i| i.title.as_str()).unwrap_or(&change.title)),
    )?;
    let problem = loop {
        if let Some(e) = existing {
            println!(
                "{}",
                ui::dim(&format!("current problem statement:\n{}", e.problem))
            );
            if ui::confirm("keep the problem statement?", true)? {
                break e.problem.clone();
            }
        }
        let p = ui::multiline("Problem statement (who needs what, and why):")?;
        if !p.trim().is_empty() {
            break p;
        }
        ui::warn("a problem statement is required");
    };
    let acceptance = ask_list(
        "Acceptance criteria:",
        existing.map(|e| e.acceptance.as_slice()).unwrap_or(&[]),
    )?;
    let out_of_scope = ask_list(
        "Out of scope:",
        existing.map(|e| e.out_of_scope.as_slice()).unwrap_or(&[]),
    )?;
    let frozen_paths: Vec<String> = existing
        .map(|e| e.frozen_tests.iter().map(|t| t.path.clone()).collect())
        .unwrap_or_default();
    let frozen = loop {
        let paths = ask_list(
            "Frozen test files (define correctness; must not change later):",
            &frozen_paths,
        )?;
        match freeze(ctx, &paths) {
            Ok(f) => break f,
            Err(e) => ui::warn(&e.to_string()),
        }
    };
    let test_command = ui::input(
        "Test command (optional, e.g. `cargo test`):",
        existing.and_then(|e| e.test_command.as_deref()),
    )?;
    let ep = existing.map(|e| e.policy.clone()).unwrap_or_default();
    let allowed_paths = ask_list(
        "Allowed paths (globs; empty = anywhere):",
        &ep.allowed_paths,
    )?;
    let denied_paths = ask_list("Denied paths (globs):", &ep.denied_paths)?;
    let max = ui::input(
        "Max changed lines (optional):",
        ep.max_changed_lines.map(|m| m.to_string()).as_deref(),
    )?;
    let max_changed_lines = if max.trim().is_empty() {
        None
    } else {
        Some(
            max.trim()
                .parse()
                .context("max changed lines must be a number")?,
        )
    };
    for g in allowed_paths.iter().chain(&denied_paths) {
        matcher(g).with_context(|| format!("invalid glob {g}"))?;
    }
    Ok(Intent {
        change_id: change.id.clone(),
        title,
        problem,
        acceptance,
        out_of_scope,
        frozen_tests: frozen,
        test_command: Some(test_command).filter(|c| !c.trim().is_empty()),
        policy: Policy {
            allowed_paths,
            denied_paths,
            max_changed_lines,
        },
        author: existing
            .map(|e| e.author.clone())
            .unwrap_or_else(|| ctx.me()),
        author_name: existing
            .map(|e| e.author_name.clone())
            .unwrap_or_else(|| ctx.identity.name.clone()),
        created_at: existing.map(|e| e.created_at.clone()).unwrap_or_else(now),
    })
}

pub fn create_interactive(ctx: &Ctx, change: &Change, existing: Option<&Intent>) -> Result<Intent> {
    let intent = wizard(ctx, change, existing)?;
    save(ctx, change, &intent)?;
    print(&intent);
    if ui::confirm("Approve this intent now (signs the contract)?", true)? {
        approve(ctx, change, None)?;
        ui::ok("intent approved");
    }
    Ok(intent)
}

pub fn interactive(ctx: &Ctx, change: &Change) -> Result<()> {
    let Some(intent) = load(ctx, change)? else {
        create_interactive(ctx, change, None)?;
        return Ok(());
    };
    print(&intent);
    let st = approval_state(ctx, change, &intent)?;
    let mine = attest::current_valid(
        &ctx.repo,
        &change.attest_dir(ctx),
        kind::INTENT_APPROVE,
        &change.id,
        &intent_digest(&intent)?,
    )?
    .iter()
    .any(|a| a.signer == ctx.me());
    if st.satisfied && mine {
        ui::ok(&format!("approved by {}", st.approvers.join(", ")));
        if ui::confirm("Amend the intent? (invalidates approvals)", false)? {
            create_interactive(ctx, change, Some(&intent))?;
        }
        return Ok(());
    }
    let choice = ui::select(
        "This intent is awaiting your approval:",
        &[
            "Approve it",
            "Amend it (invalidates approvals)",
            "Leave for now",
        ],
        0,
    )?;
    match choice {
        0 => {
            let note = ui::input("Note (optional):", None)?;
            approve(ctx, change, Some(note))?;
            ui::ok("intent approved");
        }
        1 => {
            create_interactive(ctx, change, Some(&intent))?;
        }
        _ => {}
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
    #[command(about = "Show the intent contract")]
    Show {
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Write (or rewrite) the intent contract interactively")]
    New,
    #[command(about = "Approve the current intent contract (signs its digest)")]
    Approve {
        #[arg(long)]
        note: Option<String>,
    },
    #[command(about = "Check approvals, frozen tests and policy")]
    Verify {
        #[arg(long, help = "Also run the contract's test command")]
        run_tests: bool,
    },
}

pub fn run(ctx: &Ctx, change: &Change, args: Args) -> Result<()> {
    match args.cmd {
        None => interactive(ctx, change),
        Some(Cmd::Show { json }) => {
            let intent = load(ctx, change)?.context("no intent recorded")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&intent)?);
            } else {
                print(&intent);
                println!(
                    "  {} {}",
                    status(ctx, change)?.glyph(),
                    status(ctx, change)?.detail()
                );
            }
            Ok(())
        }
        Some(Cmd::New) => {
            let existing = load(ctx, change)?;
            create_interactive(ctx, change, existing.as_ref()).map(|_| ())
        }
        Some(Cmd::Approve { note }) => {
            approve(ctx, change, note)?;
            ui::ok("intent approved");
            Ok(())
        }
        Some(Cmd::Verify { run_tests }) => {
            let checks = verify(ctx, change, run_tests)?;
            checks.iter().for_each(Check::print);
            if checks.iter().any(|c| !c.ok) {
                bail!("intent verification failed");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsr_core::testing::Fixture;

    fn sample(ctx: &Ctx, change: &Change) -> Intent {
        Intent {
            change_id: change.id.clone(),
            title: "t".into(),
            problem: "p".into(),
            acceptance: vec!["works".into()],
            out_of_scope: vec![],
            frozen_tests: freeze(ctx, &["tests/a_test.sh".into()]).unwrap(),
            test_command: None,
            policy: Policy {
                allowed_paths: vec!["src/".into(), "tests/**".into()],
                denied_paths: vec!["src/secret/**".into()],
                max_changed_lines: Some(100),
            },
            author: ctx.me(),
            author_name: ctx.identity.name.clone(),
            created_at: now(),
        }
    }

    #[test]
    fn approve_verify_and_invalidate() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        fx.write("tests/a_test.sh", "test\n");
        fx.commit(&ctx, "test");
        let change = Change::create(&ctx, "demo", Mode::Solo, None).unwrap();
        assert_eq!(status(&ctx, &change).unwrap(), StepStatus::Todo);
        let mut intent = sample(&ctx, &change);
        save(&ctx, &change, &intent).unwrap();
        assert!(matches!(
            status(&ctx, &change).unwrap(),
            StepStatus::Doing(_)
        ));
        approve(&ctx, &change, None).unwrap();
        assert!(status(&ctx, &change).unwrap().is_done());

        fx.write("src/lib.rs", "fn main() {}\n");
        fx.commit(&ctx, "code");
        assert!(verify(&ctx, &change, false).unwrap().iter().all(|c| c.ok));

        fx.write("tests/a_test.sh", "changed\n");
        fx.write("src/secret/x.rs", "x\n");
        fx.write("docs/x.md", "x\n");
        fx.commit(&ctx, "bad");
        let checks = verify(&ctx, &change, false).unwrap();
        let frozen = checks
            .iter()
            .find(|c| c.name == "intent.frozen-tests")
            .unwrap();
        assert!(!frozen.ok);
        let policy = checks.iter().find(|c| c.name == "intent.policy").unwrap();
        assert!(
            !policy.ok
                && policy.detail.contains("docs/x.md")
                && policy.detail.contains("src/secret/x.rs")
        );

        intent.acceptance.push("more".into());
        save(&ctx, &change, &intent).unwrap();
        assert!(
            !status(&ctx, &change).unwrap().is_done(),
            "editing invalidates approval"
        );
    }

    #[test]
    fn glob_semantics() {
        let pats = vec!["src/".to_string(), "*.md".to_string()];
        assert!(matches_any(&pats, "src/a/b.rs").unwrap());
        assert!(matches_any(&pats, "README.md").unwrap());
        assert!(!matches_any(&pats, "docs/README.md").unwrap());
        assert!(matches_any(&["src".to_string()], "src/x.rs").unwrap());
    }
}
