//! The records repository: a separate git repository that holds `changes/` and `decisions/`.
//! rsr keeps records in the project's own repository only when --force-push-to-project-git-repo
//! is passed. Each clone keeps the records repository in `.rsr/local/records/`, with this
//! repository's records in its `<repo_id>/` folder. A live session keeps its records on its own
//! branch in a worktree, which is merged once everyone has signed off and then removed.
use crate::config::Config;
use crate::git::Git;
use crate::repo::Repo;
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

pub const LIVE_CODE_PREFIX: &str = "rsr/live/";

pub const FORCE_FLAG: &str = "--force-push-to-project-git-repo";

static FORCE_PROJECT: AtomicBool = AtomicBool::new(false);

pub fn force_project(on: bool) {
    FORCE_PROJECT.store(on, Ordering::Relaxed);
}

pub fn project_forced() -> bool {
    FORCE_PROJECT.load(Ordering::Relaxed)
}

pub fn not_configured() -> anyhow::Error {
    anyhow::anyhow!(
        "this repository has no records repository. rsr keeps the records of each change, which \
         are the intent, the prompts and replies, the decisions and the sign-offs, in a separate \
         git repository. It does not write them to the project's own repository. Set the records \
         repository with `rsr init --records <url>`. To keep the records in .rsr/ in this \
         repository anyway, pass {FORCE_FLAG}"
    )
}

#[derive(Debug, Clone)]
pub struct Records {
    pub url: String,
    pub branch: String,
    pub repo_id: String,
    pub clone: PathBuf,
    local: PathBuf,
    code: Git,
}

impl Records {
    pub fn from_config(repo: &Repo, config: &Config) -> Result<Option<Records>> {
        let Some(url) = config.records.effective_url() else {
            return Ok(None);
        };
        let repo_id = config.records.repo_id.trim();
        if repo_id.is_empty() {
            bail!(
                "[records] url is set but repo_id is not: run `rsr init --records <url>` to set both"
            );
        }
        if !repo_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            || repo_id.starts_with('.')
        {
            bail!("[records] repo_id may hold only letters, digits, '.', '_' and '-'");
        }
        let local = repo.local_dir();
        Ok(Some(Records {
            url,
            branch: config.records.branch().to_string(),
            repo_id: repo_id.to_string(),
            clone: local.join("records"),
            local,
            code: Git::new(&repo.root),
        }))
    }

    pub fn git(&self) -> Git {
        Git::new(&self.clone)
    }

    pub fn dir(&self) -> PathBuf {
        self.clone.join(&self.repo_id)
    }

    pub fn tracking(&self) -> String {
        format!("refs/remotes/origin/{}", self.branch)
    }

    pub fn display_url(&self) -> String {
        let Some((scheme, rest)) = self.url.split_once("://") else {
            return self.url.clone();
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        match authority.rsplit_once('@') {
            Some((_, host)) if scheme.starts_with("http") => format!("{scheme}://{host}/{path}"),
            _ => self.url.clone(),
        }
    }

    pub fn ensure(&self) -> Result<()> {
        if self.clone.join(".git").exists() {
            return Ok(());
        }
        std::fs::create_dir_all(&self.clone)
            .with_context(|| format!("creating {}", self.clone.display()))?;
        let git = self.git();
        let format = self
            .remote_object_format()
            .map(|f| format!("--object-format={f}"));
        let mut init = vec!["init", "-q", "-b", &self.branch];
        init.extend(format.as_deref());
        git.run(&init)?;
        for key in ["user.name", "user.email", "commit.gpgsign"] {
            if let Some(value) = self.code.config_get(key) {
                git.run(&["config", key, &value])?;
            }
        }
        Ok(())
    }

    fn remote_object_format(&self) -> Option<String> {
        let probe = self.local.join("records-probe");
        let _ = std::fs::remove_dir_all(&probe);
        let cloned = Git::new(&self.local).ok(&[
            "clone",
            "-q",
            "--bare",
            "--depth=1",
            "--filter=tree:0",
            "--no-tags",
            "--",
            &self.url,
            &probe.to_string_lossy(),
        ]);
        let format = cloned
            .then(|| {
                Git::new(&probe)
                    .run(&["rev-parse", "--show-object-format"])
                    .ok()
            })
            .flatten()
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty());
        let _ = std::fs::remove_dir_all(&probe);
        format
    }

    fn has_commits(git: &Git) -> bool {
        git.rev_exists("HEAD")
    }

    pub fn fetch(&self) -> Result<bool> {
        self.ensure()?;
        self.fetch_ref(&self.branch, &self.tracking())
    }

    pub fn fetch_ref(&self, branch: &str, dest: &str) -> Result<bool> {
        let out = self.git().output(&[
            "fetch",
            "-q",
            &self.url,
            &format!("+refs/heads/{branch}:{dest}"),
        ])?;
        if out.status.success() {
            return Ok(true);
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("couldn't find remote ref") || err.contains("could not find remote ref") {
            return Ok(false);
        }
        bail!(
            "could not fetch the records repository {}: {}",
            self.display_url(),
            first_line(&err)
        )
    }

    pub fn save(&self, label: &str) -> Result<Option<String>> {
        self.ensure()?;
        commit_all(&self.git(), &self.repo_id, label)
    }

    pub fn integrate(&self) -> Result<()> {
        let git = self.git();
        let tracking = self.tracking();
        if !git.rev_exists(&tracking) {
            return Ok(());
        }
        if !Self::has_commits(&git) {
            git.run(&["reset", "-q", &tracking])?;
            git.run(&["checkout", "-q", "--", "."])?;
            return Ok(());
        }
        let (local, remote) = (git.head()?, git.rev_parse(&tracking)?);
        if local == remote || git.is_ancestor(&remote, &local) {
            return Ok(());
        }
        if git.is_ancestor(&local, &remote) {
            git.run(&["merge", "-q", "--ff-only", &tracking])?;
            return Ok(());
        }
        if git.output(&["rebase", "-q", &tracking])?.status.success() {
            return Ok(());
        }
        let _ = git.output(&["rebase", "--abort"]);
        bail!(
            "the records in {} conflict with the records repository: resolve them with git \
             there, then run rsr again",
            self.clone.display()
        )
    }

    pub fn pull(&self) -> Result<()> {
        self.save("rsr: records written since the last sync")?;
        self.fetch()?;
        self.integrate()
    }

    pub fn push(&self) -> Result<()> {
        let git = self.git();
        for _ in 0..5 {
            if !Self::has_commits(&git) {
                return Ok(());
            }
            let tracking = self.tracking();
            if git.rev_exists(&tracking) && git.is_ancestor("HEAD", &tracking) {
                return Ok(());
            }
            let out = git.output(&[
                "push",
                "-q",
                &self.url,
                &format!("HEAD:refs/heads/{}", self.branch),
            ])?;
            if out.status.success() {
                git.run(&["update-ref", &tracking, "HEAD"])?;
                return Ok(());
            }
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            let rejected = err.contains("rejected") || err.contains("fetch first");
            if !rejected {
                bail!(
                    "could not push to the records repository {}: {}",
                    self.display_url(),
                    first_line(&err)
                );
            }
            self.fetch()?;
            self.integrate()?;
        }
        bail!(
            "could not push to the records repository {} after several attempts",
            self.display_url()
        )
    }

    pub fn sync(&self, label: &str) -> Result<()> {
        self.save(label)?;
        self.push()
    }

    pub fn live_branch(&self, change_id: &str) -> String {
        format!("live/{}/{change_id}", self.repo_id)
    }

    pub fn live_worktree(&self, change_id: &str) -> PathBuf {
        self.local.join("live").join(change_id)
    }

    pub fn live_dir(&self, change_id: &str) -> PathBuf {
        self.live_worktree(change_id).join(&self.repo_id)
    }

    pub fn live_git(&self, change_id: &str) -> Git {
        Git::new(self.live_worktree(change_id))
    }

    pub fn has_live(&self, change_id: &str) -> bool {
        self.live_worktree(change_id).join(".git").exists()
    }

    pub fn open_live(&self, change_id: &str, start: Option<&str>) -> Result<PathBuf> {
        self.ensure()?;
        let wt = self.live_worktree(change_id);
        if wt.join(".git").exists() {
            return Ok(wt);
        }
        let git = self.git();
        let _ = git.output(&["worktree", "prune"]);
        if let Some(parent) = wt.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let branch = self.live_branch(change_id);
        let wt_s = wt.to_string_lossy().to_string();
        if git.rev_exists(&format!("refs/heads/{branch}")) {
            git.run(&["worktree", "add", "-q", &wt_s, &branch])?;
        } else {
            let from = match start {
                Some(s) => git.rev_parse(s)?,
                None if git.rev_exists(&self.tracking()) => git.rev_parse(&self.tracking())?,
                None => empty_commit(&git)?,
            };
            git.run(&["worktree", "add", "-q", "-b", &branch, &wt_s, &from])?;
        }
        Ok(wt)
    }

    pub fn live_base(&self, change_id: &str) -> Option<String> {
        let git = self.live_git(change_id);
        let tracking = self.tracking();
        if !git.rev_exists(&tracking) {
            return None;
        }
        git.merge_base("HEAD", &tracking).ok()
    }

    pub fn save_live(&self, change_id: &str, message: &str) -> Result<Option<String>> {
        commit_all(&self.live_git(change_id), &self.repo_id, message)
    }

    pub fn merge_live(&self, change_id: &str) -> Result<()> {
        let wt = self.live_git(change_id);
        self.save_live(change_id, &format!("rsr: live session {change_id}"))?;
        for _ in 0..5 {
            self.fetch()?;
            let tracking = self.tracking();
            if wt.rev_exists(&tracking) && !wt.is_ancestor(&tracking, "HEAD") {
                let out = wt.output(&[
                    "merge",
                    "-q",
                    "--no-edit",
                    "-m",
                    &format!("rsr: records of live session {change_id}"),
                    &tracking,
                ])?;
                if !out.status.success() {
                    let _ = wt.output(&["merge", "--abort"]);
                    bail!(
                        "the live session's records conflict with the records repository: \
                         resolve them with git in {}",
                        self.live_worktree(change_id).display()
                    );
                }
            }
            if wt.rev_exists(&tracking) && wt.is_ancestor("HEAD", &tracking) {
                break;
            }
            let out = wt.output(&[
                "push",
                "-q",
                &self.url,
                &format!("HEAD:refs/heads/{}", self.branch),
            ])?;
            if out.status.success() {
                wt.run(&["update-ref", &tracking, "HEAD"])?;
                break;
            }
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            if !(err.contains("rejected") || err.contains("fetch first")) {
                bail!(
                    "could not push to the records repository {}: {}",
                    self.display_url(),
                    first_line(&err)
                );
            }
        }
        self.save("rsr: records written since the last sync")?;
        self.integrate()
    }
}

fn first_line(err: &str) -> &str {
    err.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
}

impl Records {
    pub fn prune_live(&self, keep: Option<&str>) -> Result<Vec<String>> {
        let dir = self.local.join("live");
        let git = self.git();
        let tracking = self.tracking();
        if !dir.is_dir() || !git.rev_exists(&tracking) {
            return Ok(vec![]);
        }
        let mut removed = vec![];
        let mut ids: Vec<String> = std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
        ids.sort();
        for id in ids {
            if Some(id.as_str()) == keep {
                continue;
            }
            let branch = self.live_branch(&id);
            let head = format!("refs/heads/{branch}");
            if !git.rev_exists(&head) || !git.is_ancestor(&head, &tracking) {
                continue;
            }
            let wt = self.live_worktree(&id);
            if wt.join(".git").exists() {
                let dirty = self
                    .live_git(&id)
                    .run(&["status", "--porcelain"])
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(true);
                if dirty {
                    continue;
                }
                git.run(&["worktree", "remove", &wt.to_string_lossy()])?;
            }
            git.run(&["branch", "-q", "-D", &branch])?;
            for r in [
                format!("refs/remotes/origin/{branch}"),
                format!("refs/rsr/kv/{branch}"),
            ] {
                let _ = git.output(&["update-ref", "-d", &r]);
            }
            let _ = git.output(&["push", "-q", &self.url, "--delete", &head]);
            removed.push(id);
        }
        let _ = git.output(&["worktree", "prune"]);
        Ok(removed)
    }
}

fn commit_all(git: &Git, repo_id: &str, label: &str) -> Result<Option<String>> {
    git.run(&["add", "-A"])?;
    if !git.has_staged(false)? {
        return Ok(None);
    }
    let names = git.run(&["diff", "--cached", "--name-only"])?;
    let message = commit_message(label, repo_id, names.lines());
    git.run(&["commit", "--no-verify", "-q", "-m", &message])?;
    Ok(Some(git.head()?))
}

fn commit_message<'a>(label: &str, repo_id: &str, paths: impl Iterator<Item = &'a str>) -> String {
    let mut ids = BTreeSet::new();
    for p in paths {
        let mut parts = p.split('/');
        if parts.next() != Some(repo_id) {
            continue;
        }
        match (parts.next(), parts.next()) {
            (Some("changes"), Some(id)) => {
                ids.insert(id.to_string());
            }
            (Some("decisions"), Some(file)) if file != "attest" => {
                ids.insert(file.trim_end_matches(".json").to_string());
            }
            (Some("decisions"), Some("attest")) => {
                if let Some(id) = parts.next().and_then(|f| f.split('.').nth(2)) {
                    ids.insert(id.to_string());
                }
            }
            _ => {}
        }
    }
    let ids: Vec<String> = ids.into_iter().collect();
    if ids.is_empty() {
        label.to_string()
    } else {
        format!("{label}: {}", ids.join(", "))
    }
}

fn empty_commit(git: &Git) -> Result<String> {
    let tree = git.run(&["hash-object", "-t", "tree", "-w", "--stdin"])?;
    let tree = tree.trim();
    Ok(git
        .run(&["commit-tree", tree, "-m", "rsr: records"])?
        .trim()
        .to_string())
}

pub fn live_id_of(code: &Git) -> Option<String> {
    code.current_branch()
        .and_then(|b| b.strip_prefix(LIVE_CODE_PREFIX).map(str::to_string))
}

pub fn records_dir_for(records: &Records, code: &Git) -> PathBuf {
    if let Some(id) = live_id_of(code) {
        if records.has_live(&id) {
            return records.live_dir(&id);
        }
    }
    records.dir()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::{Change, Mode};
    use crate::testing::Fixture;
    use crate::Ctx;

    fn remote_files(url: &str, branch: &str) -> Vec<String> {
        Git::new(url)
            .run(&["ls-tree", "-r", "--name-only", branch])
            .map(|s| s.lines().map(str::to_string).collect())
            .unwrap_or_default()
    }

    fn partner(a: &Ctx, url: &str) -> (Fixture, Ctx) {
        let fx = Fixture::new();
        let mut ctx = fx.ctx();
        Config::set_records(&ctx.repo.config_path(), url, &a.config.records.repo_id).unwrap();
        ctx.config = Config::load(&ctx.repo.config_path()).unwrap();
        ctx.refresh_records().unwrap();
        (fx, ctx)
    }

    #[test]
    fn first_sync_creates_the_records_branch() {
        let fx = Fixture::with_records();
        let ctx = fx.ctx();
        let r = ctx.records.clone().unwrap();
        assert!(ctx.repo.changes_dir().starts_with(r.dir()));
        let c = Change::create(&ctx, "first", Mode::Solo, None).unwrap();
        r.sync("rsr test").unwrap();
        let url = fx.records_url().unwrap();
        let files = remote_files(&url, "main");
        assert!(
            files.contains(&format!("{}/changes/{}/change.json", r.repo_id, c.id)),
            "{files:?}"
        );
        let log = Git::new(&url)
            .run(&["log", "-1", "--format=%s", "main"])
            .unwrap();
        assert_eq!(log.trim(), format!("rsr test: {}", c.id));
        assert!(ctx.git.dirty_code().unwrap().is_empty());
        assert!(!ctx.repo.dir().join("changes").exists());
    }

    #[test]
    fn without_a_records_repository_nothing_is_kept_in_the_project() {
        let fx = Fixture::new();
        let home = crate::testing::tempfile_like::TempDir::new("home");
        let mut ctx = Ctx::open(fx.repo_dir.path(), home.path()).unwrap();
        assert!(!ctx.force_project_records);
        ctx.init(None).unwrap();
        let err = ctx.require_records().unwrap_err();
        assert!(format!("{err:#}").contains(FORCE_FLAG), "{err:#}");
        assert!(ctx.repo.config_path().exists());
        assert!(!ctx.repo.dir().join("changes").exists());
        assert!(!ctx.repo.dir().join("decisions").exists());
    }

    #[test]
    fn opening_a_repository_does_not_add_a_key() {
        let fx = Fixture::new();
        fx.ctx();
        let home = crate::testing::tempfile_like::TempDir::new("home");
        let other = Ctx::open(fx.repo_dir.path(), home.path()).unwrap();
        assert!(!other.key_path().exists());
        assert!(!other.key_published().unwrap());
        assert!(other.publish_key().unwrap());
        assert!(other.key_published().unwrap());
    }

    #[test]
    fn a_published_key_does_not_hold_the_email() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        ctx.publish_key().unwrap();
        let text = std::fs::read_to_string(ctx.key_path()).unwrap();
        let key: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mut fields: Vec<&str> = key
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        fields.sort();
        assert_eq!(fields, ["fingerprint", "name", "public_key"]);
        assert!(!text.contains("test@example.com"));
    }

    #[test]
    fn a_sha256_records_repository_gets_a_sha256_clone() {
        let fx = Fixture::with_records();
        let url = fx.records_url().unwrap();
        std::fs::remove_dir_all(&url).unwrap();
        std::fs::create_dir_all(&url).unwrap();
        Git::new(&url)
            .run(&[
                "init",
                "-q",
                "--bare",
                "--object-format=sha256",
                "-b",
                "main",
            ])
            .unwrap();
        let ctx = fx.ctx();
        let r = ctx.records.clone().unwrap();
        let c = Change::create(&ctx, "first", Mode::Solo, None).unwrap();
        r.sync("rsr test").unwrap();
        let format = r.git().run(&["rev-parse", "--show-object-format"]).unwrap();
        assert_eq!(format.trim(), "sha256");
        let files = remote_files(&url, "main");
        assert!(
            files.contains(&format!("{}/changes/{}/change.json", r.repo_id, c.id)),
            "{files:?}"
        );
    }

    #[test]
    fn engineers_pushing_at_once_rebase_and_retry() {
        let fx = Fixture::with_records();
        let url = fx.records_url().unwrap();
        let a = fx.ctx();
        let (_fb, b) = partner(&a, &url);
        let ra = a.records.clone().unwrap();
        let rb = b.records.clone().unwrap();
        let ca = Change::create(&a, "from a", Mode::Solo, None).unwrap();
        let cb = Change::create(&b, "from b", Mode::Solo, None).unwrap();
        ra.sync("rsr a").unwrap();
        rb.sync("rsr b").unwrap();
        let files = remote_files(&url, "main");
        for id in [&ca.id, &cb.id] {
            assert!(
                files.contains(&format!("{}/changes/{id}/change.json", ra.repo_id)),
                "{files:?}"
            );
        }
        ra.pull().unwrap();
        assert!(Change::load(&a, &cb.id).is_ok());
    }

    #[test]
    fn records_written_before_the_first_fetch_are_kept() {
        let fx = Fixture::with_records();
        let url = fx.records_url().unwrap();
        let a = fx.ctx();
        let ca = Change::create(&a, "from a", Mode::Solo, None).unwrap();
        a.records.as_ref().unwrap().sync("rsr a").unwrap();
        let (_fb, b) = partner(&a, &url);
        let cb = Change::create(&b, "from b", Mode::Solo, None).unwrap();
        let rb = b.records.clone().unwrap();
        rb.pull().unwrap();
        assert!(Change::load(&b, &ca.id).is_ok());
        assert!(Change::load(&b, &cb.id).is_ok());
        rb.push().unwrap();
        assert!(remote_files(&url, "main")
            .contains(&format!("{}/changes/{}/change.json", rb.repo_id, cb.id)));
    }

    #[test]
    fn a_live_worktree_merges_into_the_records_branch() {
        let fx = Fixture::with_records();
        let url = fx.records_url().unwrap();
        let mut ctx = fx.ctx();
        let r = ctx.records.clone().unwrap();
        let c = Change::new(&ctx, "live one", Mode::Live, None);
        r.open_live(&c.id, None).unwrap();
        ctx.use_live_records(&c.id);
        c.persist(&ctx).unwrap();
        assert!(r.live_dir(&c.id).join("changes").join(&c.id).exists());
        assert!(!r.dir().join("changes").join(&c.id).exists());
        r.save_live(&c.id, "rsr(live): start").unwrap();
        r.merge_live(&c.id).unwrap();
        assert!(remote_files(&url, "main")
            .contains(&format!("{}/changes/{}/change.json", r.repo_id, c.id)));
        assert!(r
            .dir()
            .join("changes")
            .join(&c.id)
            .join("change.json")
            .exists());
        r.merge_live(&c.id).unwrap();
    }

    #[test]
    fn finished_live_sessions_are_pruned() {
        let fx = Fixture::with_records();
        let url = fx.records_url().unwrap();
        let mut ctx = fx.ctx();
        let r = ctx.records.clone().unwrap();
        let mut ids = vec![];
        for title in ["finished", "still going"] {
            let c = Change::new(&ctx, title, Mode::Live, None);
            r.open_live(&c.id, None).unwrap();
            ctx.use_live_records(&c.id);
            c.persist(&ctx).unwrap();
            r.save_live(&c.id, "rsr(live): start").unwrap();
            let refspec = format!("HEAD:refs/heads/{}", r.live_branch(&c.id));
            r.live_git(&c.id)
                .run(&["push", "-q", &url, &refspec])
                .unwrap();
            ids.push(c.id);
        }
        let (done, going) = (&ids[0], &ids[1]);
        r.merge_live(done).unwrap();
        assert!(r.prune_live(Some(done)).unwrap().is_empty());
        assert_eq!(r.prune_live(None).unwrap(), vec![done.clone()]);
        assert!(!r.has_live(done));
        assert!(!r.live_worktree(done).exists());
        assert!(!r
            .git()
            .rev_exists(&format!("refs/heads/{}", r.live_branch(done))));
        let remote = Git::new(&url).run(&["branch", "--list", "live/*"]).unwrap();
        assert!(!remote.contains(done.as_str()), "{remote}");
        assert!(remote.contains(going.as_str()), "{remote}");
        assert!(r.has_live(going));
        ctx.refresh_records().unwrap();
        assert!(Change::load(&ctx, done).is_ok());
    }

    #[test]
    fn commit_messages_name_changes_and_decisions() {
        let m = commit_message(
            "rsr pr",
            "rsr-1",
            [
                "rsr-1/changes/chg-a/ledger.jsonl",
                "rsr-1/changes/chg-a/attest/x.json",
                "rsr-1/decisions/dec-b.json",
                "rsr-1/decisions/attest/decision.endorse.dec-c.f00.json",
                "other/changes/chg-z/change.json",
            ]
            .into_iter(),
        );
        assert_eq!(m, "rsr pr: chg-a, dec-b, dec-c");
        assert_eq!(commit_message("rsr", "rsr-1", std::iter::empty()), "rsr");
    }
}
