//! Running ccc: version probes, JSON reports, and a checkout of the exact code analysed.

use crate::{is_record, AddedLines, Ccc, Impact, Version};
use anyhow::{bail, Context, Result};
use rsr_core::util::random_hex;
use rsr_core::Git;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn capture(cmd: &mut Command, timeout: Duration) -> Result<Output> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let drain = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = vec![];
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        })
    };
    let out = drain(
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    let err = drain(
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    let start = Instant::now();
    let mut nap = Duration::from_millis(1);
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            bail!("timed out after {}s", timeout.as_secs());
        }
        std::thread::sleep(nap);
        nap = (nap * 2).min(Duration::from_millis(50));
    };
    Ok(Output {
        status,
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
    })
}

pub(crate) fn version_of(path: &Path) -> Option<Version> {
    let out = capture(Command::new(path).arg("--version"), Duration::from_secs(15)).ok()?;
    if !out.status.success() {
        return None;
    }
    Version::parse(&String::from_utf8_lossy(&out.stdout))
        .or_else(|| Version::parse(&String::from_utf8_lossy(&out.stderr)))
}

struct Checkout {
    dir: PathBuf,
    owner: Option<Git>,
}

impl Checkout {
    fn at(git: &Git, head: &str) -> Result<Checkout> {
        let head = git.rev_parse(head)?;
        let here = git.head()?;
        if (here == head || !git.code_differs(&head, &here)?) && git.dirty_code()?.is_empty() {
            return Ok(Checkout {
                dir: git.root.clone(),
                owner: None,
            });
        }
        let dir = std::env::temp_dir().join(format!("rsr-ccc-{}", random_hex(6)));
        let d = dir.to_string_lossy().to_string();
        git.run(&["worktree", "add", "--detach", "--quiet", &d, &head])
            .context("checking out the change for ccc")?;
        Ok(Checkout {
            dir,
            owner: Some(git.clone()),
        })
    }
}

impl Drop for Checkout {
    fn drop(&mut self) {
        if let Some(git) = &self.owner {
            let d = self.dir.to_string_lossy().to_string();
            let _ = git.run(&["worktree", "remove", "--force", &d]);
            let _ = std::fs::remove_dir_all(&self.dir);
            let _ = git.run(&["worktree", "prune"]);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Turn {
    pub id: String,
    pub agent: String,
    pub session: String,
    pub model: String,
    pub at: String,
    pub prompt: String,
    pub files: Vec<String>,
}

fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

pub fn turns_from(report: &Value) -> Vec<Turn> {
    let mut out: Vec<Turn> = report
        .get("turns")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|t| {
            let prompt = text(t, "prompt");
            if prompt.trim().is_empty() {
                return None;
            }
            let mut files: Vec<String> = t
                .get("edits")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .map(|e| text(e, "path"))
                .filter(|p| !p.is_empty() && !is_record(p))
                .collect();
            files.sort();
            files.dedup();
            Some(Turn {
                id: text(t, "id"),
                agent: text(t, "agent"),
                session: text(t, "session"),
                model: text(t, "model"),
                at: text(t, "ts"),
                prompt,
                files,
            })
        })
        .collect();
    out.sort_by(|a, b| (&a.at, &a.id).cmp(&(&b.at, &b.id)));
    out
}

impl Ccc {
    pub fn json(&self, dir: &Path, args: &[&str]) -> Result<Value> {
        let what = args.first().copied().unwrap_or("");
        let out = capture(
            Command::new(&self.path).args(args).current_dir(dir),
            self.timeout,
        )
        .with_context(|| format!("running ccc {what}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        match serde_json::from_str::<Value>(stdout.trim()) {
            Ok(v) if v.is_object() => Ok(v),
            _ => {
                let err = String::from_utf8_lossy(&out.stderr);
                let why = err
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("no output");
                bail!(
                    "ccc {what} gave no JSON report (exit {}): {why}",
                    out.status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".into())
                )
            }
        }
    }

    pub fn impact(&self, git: &Git, base: &str, head: &str, added: &AddedLines) -> Result<Impact> {
        self.impact_as(git, base, head, added, self.sast)
    }

    pub fn impact_as(
        &self,
        git: &Git,
        base: &str,
        head: &str,
        added: &AddedLines,
        sast: bool,
    ) -> Result<Impact> {
        let checkout = Checkout::at(git, head)?;
        let changes = self.json(
            &checkout.dir,
            &["changes", "--base", base, "--format", "json"],
        )?;
        let schema = text(&changes, "schema");
        if !schema.starts_with("ccc-changes/") {
            bail!("ccc changes gave an unknown report ({schema:?})");
        }
        let sast = if sast && !added.is_empty() {
            Some(self.json(&checkout.dir, &["sast", "--format", "json"])?)
        } else {
            None
        };
        Ok(Impact::from_reports(
            &self.version.to_string(),
            &changes,
            sast.as_ref(),
            added,
        ))
    }

    pub fn prompts(&self, git: &Git, base: &str) -> Result<Vec<Turn>> {
        let report = self.json(&git.root, &["prompts", "--base", base, "--format", "json"])?;
        Ok(turns_from(&report))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testing::FakeCcc;
    use crate::{detect_with, Detection};
    use rsr_core::config::CccConfig;
    use rsr_core::testing::{git_repo, tempfile_like::TempDir};
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};

    fn cfg(fake: &FakeCcc) -> CccConfig {
        CccConfig {
            path: Some(fake.path().to_string_lossy().into()),
            ..CccConfig::default()
        }
    }

    #[test]
    fn detects_by_version() {
        let dir = TempDir::new("ccc-detect");
        let new = FakeCcc::new(dir.path(), "2.3.1");
        match detect_with(&cfg(&new), None) {
            Detection::Found(c) => {
                assert_eq!(c.version.to_string(), "2.3.1");
                assert!(!c.required);
            }
            other => panic!("expected Found, got {other:?}"),
        }
        let old_dir = TempDir::new("ccc-old");
        let old = FakeCcc::new(old_dir.path(), "1.8.0");
        let d = detect_with(&cfg(&old), None);
        assert!(matches!(
            d,
            Detection::TooOld {
                required: false,
                ..
            }
        ));
        assert!(d.usable().unwrap().is_none());
        let on = CccConfig {
            mode: "on".into(),
            ..cfg(&old)
        };
        assert!(detect_with(&on, None).usable().is_err());
    }

    #[test]
    fn reports_and_worktree() {
        let dir = TempDir::new("ccc-run");
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let git = git_repo(&repo);
        let base = git.head().unwrap();
        std::fs::write(repo.join("lib.py"), "def f():\n    return 1\n").unwrap();
        git.add_all().unwrap();
        let head = git.commit("code").unwrap().unwrap();

        let fake = FakeCcc::new(&dir.path().join("bin"), "2.0.0");
        fake.set_changes(&json!({
            "schema": "ccc-changes/3",
            "changed_functions": [{"file": "lib.py", "function": "f", "lines": [1, 2],
                                   "tested": false, "coverage": "untested"}],
        }));
        fake.set_sast(&json!({"findings": [
            {"rule": "weak-hash", "severity": "Low", "file": "lib.py", "line": 2, "message": "m"}
        ]}));
        fake.set_prompts(&json!({"turns": [
            {"id": "t2", "agent": "copilot", "ts": "2026-12-11T02:00:00Z", "prompt": "second",
             "edits": [{"path": "lib.py"}, {"path": ".rsr/x"}]},
            {"id": "t1", "agent": "claude", "ts": "2026-12-11T01:00:00Z", "prompt": "first"},
            {"id": "t0", "agent": "claude", "ts": "2026-12-11T00:00:00Z", "prompt": "  "}
        ]}));
        let ccc = detect_with(&cfg(&fake), None).usable().unwrap().unwrap();
        let added: AddedLines = BTreeMap::from([("lib.py".to_string(), BTreeSet::from([1, 2]))]);

        let i = ccc.impact(&git, &base, &head, &added).unwrap();
        assert_eq!(i.version, "2.0.0");
        assert_eq!(i.functions.len(), 1);
        assert_eq!(i.findings.len(), 1);
        let canon = |p: &Path| p.canonicalize().unwrap();
        assert_eq!(fake.dirs().last().map(|d| canon(d)), Some(canon(&repo)));

        std::fs::write(repo.join("lib.py"), "def f():\n    return 2\n").unwrap();
        let again = ccc.impact(&git, &base, &head, &added).unwrap();
        assert_eq!(again, i);
        let used = fake.dirs().last().cloned().unwrap();
        assert_ne!(canon(&repo), used);
        assert!(!used.exists(), "temporary worktree removed");
        assert!(!git.run(&["worktree", "list"]).unwrap().contains("rsr-ccc-"));

        let turns = ccc.prompts(&git, &base).unwrap();
        let prompts: Vec<&str> = turns.iter().map(|t| t.prompt.as_str()).collect();
        assert_eq!(prompts, ["first", "second"]);
        assert_eq!(turns[1].files, ["lib.py"]);
    }

    #[test]
    fn garbage_is_an_error() {
        let dir = TempDir::new("ccc-bad");
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let git = git_repo(&repo);
        let head = git.head().unwrap();
        let fake = FakeCcc::new(&dir.path().join("bin"), "2.0.0");
        fake.set_raw("changes", "not json");
        let ccc = detect_with(&cfg(&fake), None).usable().unwrap().unwrap();
        let err = ccc
            .impact(&git, &head, &head, &AddedLines::new())
            .unwrap_err();
        assert!(err.to_string().contains("no JSON"), "{err:#}");
    }
}
