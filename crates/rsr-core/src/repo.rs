//! Layout of rsr's files. The code repository holds `.rsr/config.toml`, `.rsr/keys/` and the
//! uncommitted local state in `.rsr/local/`. The records (`changes/` and `decisions/`) are kept in
//! the `<repo_id>/` folder of the records repository's clone. They are kept in `.rsr/` with the
//! code only when --force-push-to-project-git-repo is passed.
use crate::config::Config;
use crate::store;
use anyhow::Result;
use std::path::{Path, PathBuf};

pub const RSR_DIR: &str = ".rsr";

#[derive(Debug, Clone)]
pub struct Repo {
    pub root: PathBuf,
    records: Option<PathBuf>,
}

impl Repo {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Repo {
            root: root.into(),
            records: None,
        }
    }

    pub fn dir(&self) -> PathBuf {
        self.root.join(RSR_DIR)
    }

    pub fn is_initialized(&self) -> bool {
        self.config_path().exists()
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir().join("config.toml")
    }

    pub fn keys_dir(&self) -> PathBuf {
        self.dir().join("keys")
    }

    pub fn set_records_dir(&mut self, dir: Option<PathBuf>) {
        self.records = dir;
    }

    pub fn records_dir(&self) -> Option<&Path> {
        self.records.as_deref()
    }

    fn records_root(&self) -> PathBuf {
        self.records.clone().unwrap_or_else(|| self.dir())
    }

    pub fn changes_dir(&self) -> PathBuf {
        self.records_root().join("changes")
    }

    pub fn change_dir(&self, id: &str) -> PathBuf {
        self.changes_dir().join(id)
    }

    pub fn decisions_dir(&self) -> PathBuf {
        self.records_root().join("decisions")
    }

    pub fn local_dir(&self) -> PathBuf {
        self.dir().join("local")
    }

    pub fn rel(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    }

    pub fn record_rel(&self, path: &Path) -> String {
        match &self.records {
            Some(dir) => path
                .strip_prefix(dir)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/"),
            None => self.rel(path),
        }
    }

    pub fn record_path(&self, rel: &str) -> PathBuf {
        match &self.records {
            Some(dir) => dir.join(rel),
            None => self.root.join(rel),
        }
    }

    pub fn init(&self, config: &Config, project_records: bool) -> Result<()> {
        if self.records.is_none() && project_records {
            std::fs::create_dir_all(self.changes_dir())?;
            std::fs::create_dir_all(self.decisions_dir())?;
        }
        std::fs::create_dir_all(self.keys_dir())?;
        if !self.config_path().exists() {
            config.save(&self.config_path())?;
        }
        let gi = self.dir().join(".gitignore");
        if !gi.exists() {
            store::write_text(&gi, "local/\n")?;
        }
        Ok(())
    }
}
