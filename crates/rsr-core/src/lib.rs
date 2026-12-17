//! Shared core for RunSR (`rsr`): repository layout, git, canonical hashing, identities,
//! attestations, configuration, the change model and terminal UI.

pub mod attest;
pub mod branches;
pub mod canon;
pub mod change;
pub mod config;
pub mod consent;
pub mod git;
pub mod identity;
pub mod privacy;
pub mod records;
pub mod repo;
pub mod scope;
pub mod secrets;
pub mod store;
pub mod ui;
pub mod util;

pub use anyhow;
pub use attest::Attestation;
pub use change::{Change, Mode, Range};
pub use config::Config;
pub use git::Git;
pub use identity::Identity;
pub use records::Records;
pub use repo::Repo;

use anyhow::Result;
use std::path::{Path, PathBuf};

pub struct Ctx {
    pub repo: Repo,
    pub git: Git,
    pub config: Config,
    pub identity: Identity,
    pub records: Option<Records>,
    pub force_project_records: bool,
}

impl Ctx {
    pub fn load(cwd: &Path) -> Result<Ctx> {
        Self::open(cwd, &identity::home_dir())
    }

    pub fn open(cwd: &Path, identity_dir: &Path) -> Result<Ctx> {
        let git = Git::discover(cwd)?;
        let repo = Repo::new(&git.root);
        let config = Config::load(&repo.config_path())?;
        let identity = Identity::load_or_create_in(identity_dir, Some(&git))?;
        let mut ctx = Ctx {
            repo,
            git,
            config,
            identity,
            records: None,
            force_project_records: records::project_forced(),
        };
        ctx.refresh_records()?;
        Ok(ctx)
    }

    pub fn refresh_records(&mut self) -> Result<()> {
        self.records = Records::from_config(&self.repo, &self.config)?;
        let dir = self
            .records
            .as_ref()
            .map(|r| records::records_dir_for(r, &self.git));
        self.repo.set_records_dir(dir);
        Ok(())
    }

    pub fn use_live_records(&mut self, change_id: &str) {
        if let Some(r) = &self.records {
            self.repo.set_records_dir(Some(r.live_dir(change_id)));
        }
    }

    pub fn set_records_url(&mut self, url: &str) -> Result<()> {
        let url = url.trim();
        if url.is_empty() {
            anyhow::bail!("the records repository URL is empty");
        }
        if config::url_has_credentials(url) {
            anyhow::bail!(
                "the records URL holds a password or token, and .rsr/config.toml is committed: \
                 give the URL without it, and set RSR_RECORDS_URL with it where it is needed (in CI)"
            );
        }
        let repo_id = match self.config.records.repo_id.trim() {
            "" => util::new_id("rsr"),
            id => id.to_string(),
        };
        Config::set_records(&self.repo.config_path(), url, &repo_id)?;
        self.config = Config::load(&self.repo.config_path())?;
        for dir in ["changes", "decisions"] {
            let _ = std::fs::remove_dir(self.repo.dir().join(dir));
        }
        self.refresh_records()
    }

    pub fn me(&self) -> String {
        self.identity.fingerprint()
    }

    pub fn require_records(&self) -> Result<()> {
        if self.records.is_some() || self.force_project_records {
            return Ok(());
        }
        Err(records::not_configured())
    }

    pub fn key_path(&self) -> PathBuf {
        self.repo
            .keys_dir()
            .join(format!("{}.json", self.identity.fingerprint()))
    }

    pub fn key_published(&self) -> Result<bool> {
        let key: Option<identity::PublicKey> = store::read_json_opt(&self.key_path())?;
        Ok(key.as_ref() == Some(&self.identity.public_key()))
    }

    pub fn publish_key(&self) -> Result<bool> {
        identity::publish(&self.repo, &self.identity)
    }

    pub fn init(&mut self, base: Option<&str>) -> Result<Init> {
        let initialised = self.repo.is_initialized();
        let base = match base {
            Some(b) => b.to_string(),
            None if initialised
                && (!branches::is_protected(&self.config.base) || branches::main_allowed()) =>
            {
                self.config.base.clone()
            }
            None => branches::DEFAULT_BASE.to_string(),
        };
        branches::check_base(&base)?;
        let created_from = self.git.ensure_branch(&base, &self.config.live.remote)?;
        let previous_base = initialised.then(|| self.config.base.clone());
        if !initialised {
            self.config.base = base.clone();
        }
        self.repo.init(&self.config, self.force_project_records)?;
        if previous_base.as_deref().is_some_and(|p| p != base) {
            Config::set_base(&self.repo.config_path(), &base)?;
        }
        self.config = Config::load(&self.repo.config_path())?;
        self.refresh_records()?;
        identity::publish(&self.repo, &self.identity)?;
        Ok(Init {
            created_from,
            previous_base: previous_base.filter(|p| *p != base),
        })
    }

    pub fn attest(
        &self,
        change: &Change,
        kind: &str,
        subject: &str,
        digest: &str,
        note: Option<String>,
        payload: serde_json::Value,
    ) -> Result<Attestation> {
        let a = Attestation::sign(&self.identity, kind, subject, digest, note, payload)?;
        attest::save(&change.attest_dir(self), &a)?;
        Ok(a)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Init {
    pub created_from: Option<String>,
    pub previous_base: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepStatus {
    Todo,
    Doing(String),
    Done(String),
    Stale(String),
}

impl StepStatus {
    pub fn is_done(&self) -> bool {
        matches!(self, StepStatus::Done(_))
    }

    pub fn glyph(&self) -> String {
        match self {
            StepStatus::Todo => ui::dim("○"),
            StepStatus::Doing(_) => ui::yellow("●"),
            StepStatus::Done(_) => ui::green("✓"),
            StepStatus::Stale(_) => ui::red("!"),
        }
    }

    pub fn detail(&self) -> &str {
        match self {
            StepStatus::Todo => "not started",
            StepStatus::Doing(s) | StepStatus::Done(s) | StepStatus::Stale(s) => s,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

impl Check {
    pub fn pass(name: impl Into<String>, detail: impl Into<String>) -> Check {
        Check {
            name: name.into(),
            ok: true,
            detail: detail.into(),
        }
    }

    pub fn fail(name: impl Into<String>, detail: impl Into<String>) -> Check {
        Check {
            name: name.into(),
            ok: false,
            detail: detail.into(),
        }
    }

    pub fn new(name: impl Into<String>, ok: bool, detail: impl Into<String>) -> Check {
        Check {
            name: name.into(),
            ok,
            detail: detail.into(),
        }
    }

    pub fn print(&self) {
        if self.ok {
            ui::ok(&format!(
                "{} {}",
                ui::bold(&self.name),
                ui::dim(&self.detail)
            ));
        } else {
            ui::fail(&format!("{} {}", ui::bold(&self.name), self.detail));
        }
    }
}

pub mod testing {
    use super::*;

    pub struct Fixture {
        pub repo_dir: tempfile_like::TempDir,
        pub home_dir: tempfile_like::TempDir,
        pub records_remote: Option<tempfile_like::TempDir>,
    }

    pub mod tempfile_like {
        use std::path::{Path, PathBuf};

        pub struct TempDir(PathBuf);

        impl TempDir {
            pub fn new(tag: &str) -> TempDir {
                let p = std::env::temp_dir()
                    .join(format!("rsr-test-{tag}-{}", crate::util::random_hex(6)));
                std::fs::create_dir_all(&p).unwrap();
                TempDir(p)
            }
            pub fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    pub fn bare_repo(tag: &str) -> tempfile_like::TempDir {
        let dir = tempfile_like::TempDir::new(tag);
        Git::new(dir.path())
            .run(&["init", "-q", "--bare", "-b", "main"])
            .unwrap();
        dir
    }

    pub fn git_repo(dir: &Path) -> Git {
        let git = Git::new(dir);
        git.run(&["init", "-q", "-b", "main"]).unwrap();
        for (k, v) in [
            ("user.name", "Test User"),
            ("user.email", "test@example.com"),
            ("commit.gpgsign", "false"),
        ] {
            git.run(&["config", k, v]).unwrap();
        }
        std::fs::write(dir.join("README.md"), "hello\n").unwrap();
        git.add_all().unwrap();
        git.commit("init").unwrap();
        git
    }

    impl Fixture {
        pub fn new() -> Fixture {
            let repo_dir = tempfile_like::TempDir::new("repo");
            let home_dir = tempfile_like::TempDir::new("home");
            git_repo(repo_dir.path())
                .run(&["switch", "-q", "-c", branches::DEFAULT_BASE])
                .unwrap();
            Fixture {
                repo_dir,
                home_dir,
                records_remote: None,
            }
        }

        pub fn with_records() -> Fixture {
            let mut fx = Fixture::new();
            fx.records_remote = Some(bare_repo("records"));
            fx
        }

        pub fn records_url(&self) -> Option<String> {
            self.records_remote
                .as_ref()
                .map(|d| d.path().to_string_lossy().into_owned())
        }

        pub fn ctx(&self) -> Ctx {
            let mut ctx = Ctx::open(self.repo_dir.path(), self.home_dir.path()).unwrap();
            ctx.force_project_records = self.records_remote.is_none();
            ctx.init(None).unwrap();
            if let Some(url) = self.records_url() {
                ctx.set_records_url(&url).unwrap();
            }
            ctx.config.ccc.mode = "off".into();
            ctx
        }

        pub fn write(&self, rel: &str, content: &str) {
            let p = self.repo_dir.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
        }

        pub fn commit(&self, ctx: &Ctx, msg: &str) -> String {
            ctx.git.add_all().unwrap();
            ctx.git
                .commit(msg)
                .unwrap()
                .unwrap_or_else(|| ctx.git.head().unwrap())
        }
    }

    impl Default for Fixture {
        fn default() -> Self {
            Self::new()
        }
    }
}
