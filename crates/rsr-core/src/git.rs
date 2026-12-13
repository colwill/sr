//! Thin wrapper over the `git` CLI.
//!
//! rsr deliberately shells out instead of linking libgit2: the engineer's existing
//! credentials (ssh-agent, credential helpers, `gh auth`) then work unchanged for public
//! GitHub, private GitHub and any other git host.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub const EXCLUDE_RSR: &str = ":(exclude).rsr";

pub type NumStat = (String, Option<u64>, Option<u64>);

#[derive(Debug, Clone)]
pub struct Git {
    pub root: PathBuf,
}

impl Git {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Git { root: root.into() }
    }

    pub fn discover(cwd: &Path) -> Result<Self> {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(["rev-parse", "--show-toplevel"])
            .output()
            .context("failed to run git (is it installed and on PATH?)")?;
        if !out.status.success() {
            bail!("not inside a git repository: {}", cwd.display());
        }
        let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(Git::new(root))
    }

    fn command(&self) -> Command {
        let mut c = Command::new("git");
        c.current_dir(&self.root)
            .args(["-c", "core.quotepath=false", "-c", "color.ui=false"]);
        c
    }

    pub fn output(&self, args: &[&str]) -> Result<Output> {
        self.command()
            .args(args)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("failed to run git {}", args.join(" ")))
    }

    pub fn run(&self, args: &[&str]) -> Result<String> {
        let out = self.output(args)?;
        if !out.status.success() {
            bail!(
                "git {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn run_interactive(&self, args: &[&str]) -> Result<bool> {
        let status = self
            .command()
            .args(args)
            .stdout(Stdio::null())
            .status()
            .with_context(|| format!("failed to run git {}", args.join(" ")))?;
        Ok(status.success())
    }

    pub fn ok(&self, args: &[&str]) -> bool {
        self.output(args)
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    pub fn output_quiet(&self, args: &[&str]) -> Result<Output> {
        self.command()
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("failed to run git {}", args.join(" ")))
    }

    pub fn ok_quiet(&self, args: &[&str]) -> bool {
        self.output_quiet(args)
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    pub fn rev_parse(&self, rev: &str) -> Result<String> {
        Ok(self
            .run(&["rev-parse", "--verify", &format!("{rev}^{{commit}}")])?
            .trim()
            .to_string())
    }

    pub fn rev_exists(&self, rev: &str) -> bool {
        self.ok(&[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])
    }

    pub fn tree_of(&self, rev: &str) -> Result<String> {
        Ok(self
            .run(&["rev-parse", "--verify", &format!("{rev}^{{tree}}")])?
            .trim()
            .to_string())
    }

    pub fn head(&self) -> Result<String> {
        self.rev_parse("HEAD")
    }

    pub fn merge_base(&self, a: &str, b: &str) -> Result<String> {
        Ok(self.run(&["merge-base", a, b])?.trim().to_string())
    }

    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> bool {
        self.ok(&["merge-base", "--is-ancestor", ancestor, descendant])
    }

    pub fn current_branch(&self) -> Option<String> {
        self.run(&["symbolic-ref", "--short", "-q", "HEAD"])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn config_get(&self, key: &str) -> Option<String> {
        self.run(&["config", "--get", key])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn remote_url(&self, remote: &str) -> Option<String> {
        self.run(&["remote", "get-url", remote])
            .ok()
            .map(|s| s.trim().to_string())
    }

    pub fn has_remote(&self, remote: &str) -> bool {
        self.remote_url(remote).is_some()
    }

    pub fn remote_default_branch(&self, remote: &str) -> Option<String> {
        let full = self
            .run(&[
                "symbolic-ref",
                "--short",
                "-q",
                &format!("refs/remotes/{remote}/HEAD"),
            ])
            .ok()?;
        full.trim()
            .strip_prefix(&format!("{remote}/"))
            .map(str::to_string)
    }

    pub fn detect_base(&self, remote: &str) -> String {
        if let Some(b) = self.remote_default_branch(remote) {
            return b;
        }
        for candidate in ["main", "master", "trunk", "develop"] {
            if self.rev_exists(candidate) || self.rev_exists(&format!("{remote}/{candidate}")) {
                return candidate.to_string();
            }
        }
        self.current_branch().unwrap_or_else(|| "main".into())
    }

    pub fn mainline(&self, remote: &str) -> Option<String> {
        self.remote_default_branch(remote)
            .into_iter()
            .chain(["main", "master", "trunk", "develop"].map(String::from))
            .find_map(|b| self.resolve_base(&b, remote))
    }

    pub fn ensure_branch(&self, base: &str, remote: &str) -> Result<Option<String>> {
        if self.resolve_base(base, remote).is_some() {
            return Ok(None);
        }
        let from = self.mainline(remote).unwrap_or_else(|| "HEAD".into());
        if !self.rev_exists(&from) {
            bail!("can't create branch '{base}': the repository has no commits yet");
        }
        self.run(&["branch", "--no-track", base, &from])?;
        Ok(Some(from))
    }

    pub fn resolve_base(&self, base: &str, remote: &str) -> Option<String> {
        let tracking = format!("{remote}/{base}");
        if self.rev_exists(&tracking) {
            Some(tracking)
        } else if self.rev_exists(base) {
            Some(base.to_string())
        } else {
            None
        }
    }

    pub fn code_differs(&self, a: &str, b: &str) -> Result<bool> {
        let out = self.output(&["diff", "--quiet", a, b, "--", ".", EXCLUDE_RSR])?;
        match out.status.code() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => bail!(
                "git diff failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        }
    }

    pub fn dirty_code(&self) -> Result<Vec<String>> {
        Ok(self
            .run(&[
                "status",
                "--porcelain",
                "--untracked-files=normal",
                "--",
                ".",
                EXCLUDE_RSR,
            ])?
            .lines()
            .map(str::to_string)
            .collect())
    }

    pub fn numstat(&self, base: &str, head: &str) -> Result<Vec<NumStat>> {
        Ok(self
            .run(&[
                "diff",
                "--numstat",
                "--no-renames",
                base,
                head,
                "--",
                ".",
                EXCLUDE_RSR,
            ])?
            .lines()
            .filter_map(|l| {
                let mut parts = l.splitn(3, '\t');
                let added = parts.next()?.parse().ok();
                let removed = parts.next()?.parse().ok();
                Some((parts.next()?.to_string(), added, removed))
            })
            .collect())
    }

    pub fn blame_line(&self, path: &str, line: u64) -> Result<String> {
        let out = self.run(&[
            "blame",
            "--porcelain",
            "-L",
            &format!("{line},{line}"),
            "--",
            path,
        ])?;
        out.split_whitespace()
            .next()
            .map(str::to_string)
            .context("empty git blame output")
    }

    pub fn log_path(&self, path: &str) -> Result<Vec<String>> {
        Ok(self
            .run(&["log", "--format=%H", "--", path])?
            .lines()
            .map(str::to_string)
            .collect())
    }

    pub fn trailer_values(&self, sha: &str, key: &str) -> Vec<String> {
        self.run(&[
            "log",
            "-1",
            &format!("--format=%(trailers:key={key},valueonly,separator=%x0A)"),
            sha,
        ])
        .map(|s| {
            s.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
    }

    pub fn file_at(&self, rev: &str, path: &str) -> Result<Option<Vec<u8>>> {
        let out = self.output(&["cat-file", "blob", &format!("{rev}:{path}")])?;
        Ok(out.status.success().then_some(out.stdout))
    }

    pub fn add_all(&self) -> Result<()> {
        self.run(&["add", "-A"]).map(|_| ())
    }

    pub fn has_staged(&self, code_only: bool) -> Result<bool> {
        let mut args = vec!["diff", "--cached", "--quiet"];
        if code_only {
            args.extend(["--", ".", EXCLUDE_RSR]);
        }
        let out = self.output(&args)?;
        Ok(out.status.code() == Some(1))
    }

    pub fn commit(&self, message: &str) -> Result<Option<String>> {
        if !self.has_staged(false)? {
            return Ok(None);
        }
        self.run(&["commit", "--no-verify", "-q", "-m", message])?;
        Ok(Some(self.head()?))
    }

    pub fn staged_code_stat(&self) -> Result<String> {
        Ok(self
            .run(&["diff", "--cached", "--stat", "--", ".", EXCLUDE_RSR])?
            .trim_end()
            .to_string())
    }

    pub fn staged_code_files(&self) -> Result<Vec<String>> {
        Ok(self
            .run(&["diff", "--cached", "--name-only", "--", ".", EXCLUDE_RSR])?
            .lines()
            .map(str::to_string)
            .collect())
    }

    pub fn clone(url: &str, dest: &Path) -> Result<Git> {
        let status = Command::new("git")
            .env("GIT_ALLOW_PROTOCOL", "file:git:http:https:ssh")
            .args(["clone", "--"])
            .arg(url)
            .arg(dest)
            .status()
            .context("failed to run git clone")?;
        if !status.success() {
            bail!("git clone {url} failed");
        }
        Ok(Git::new(dest))
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::git_repo;

    #[test]
    fn basic_operations() {
        let tmp = tempfile::tempdir().unwrap();
        let git = git_repo(tmp.path());
        let base = git.head().unwrap();
        assert_eq!(git.detect_base("origin"), "main");
        std::fs::write(tmp.path().join("a.txt"), "a\n").unwrap();
        git.add_all().unwrap();
        let head = git
            .commit("add a\n\nRsr-Change: chg-12345678")
            .unwrap()
            .unwrap();
        assert!(git.is_ancestor(&base, &head));
        assert!(git.code_differs(&base, &head).unwrap());
        assert_eq!(
            git.trailer_values(&head, "Rsr-Change"),
            vec!["chg-12345678"]
        );
        assert_eq!(git.blame_line("a.txt", 1).unwrap(), head);
        assert_eq!(git.file_at(&head, "a.txt").unwrap().unwrap(), b"a\n");
        assert!(git.file_at(&base, "a.txt").unwrap().is_none());
        assert!(git.commit("nothing").unwrap().is_none());
    }
}
