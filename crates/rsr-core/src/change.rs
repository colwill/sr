//! The change: rsr's unit of work, replacing the pull request.

use crate::identity::{Identity, PublicKey};
use crate::store;
use crate::util::{new_id, now};
use crate::Ctx;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Solo,
    Live,
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Mode::Solo => "solo",
            Mode::Live => "live",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub id: String,
    pub title: String,
    pub mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub base: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_head: Option<String>,
    pub created_by: String,
    pub created_by_name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Participant {
    #[serde(flatten)]
    pub key: PublicKey,
    pub joined_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Range {
    pub base: String,
    pub head: String,
}

impl Change {
    pub fn create(ctx: &Ctx, title: &str, mode: Mode, base_sha: Option<String>) -> Result<Change> {
        let change = Change::new(ctx, title, mode, base_sha);
        change.persist(ctx)?;
        Ok(change)
    }

    pub fn new(ctx: &Ctx, title: &str, mode: Mode, base_sha: Option<String>) -> Change {
        let branch = ctx.git.current_branch();
        let base_sha = match base_sha {
            Some(b) => Some(b),
            None if branch.is_none() || branch.as_deref() == Some(ctx.config.base.as_str()) => {
                ctx.git.head().ok()
            }
            None => None,
        };
        Change {
            id: new_id("chg"),
            title: title.trim().to_string(),
            mode,
            branch,
            base: ctx.config.base.clone(),
            base_sha,
            code_head: None,
            created_by: ctx.identity.fingerprint(),
            created_by_name: ctx.identity.name.clone(),
            created_at: now(),
        }
    }

    pub fn persist(&self, ctx: &Ctx) -> Result<()> {
        self.save(ctx)?;
        self.add_participant(ctx, &ctx.identity)
    }

    pub fn dir(&self, ctx: &Ctx) -> PathBuf {
        ctx.repo.change_dir(&self.id)
    }

    pub fn attest_dir(&self, ctx: &Ctx) -> PathBuf {
        self.dir(ctx).join("attest")
    }

    pub fn save(&self, ctx: &Ctx) -> Result<()> {
        store::write_json(&self.dir(ctx).join("change.json"), self)
    }

    pub fn load(ctx: &Ctx, id: &str) -> Result<Change> {
        let path = ctx.repo.change_dir(id).join("change.json");
        if !path.exists() {
            bail!("no change {id} in {}", ctx.repo.changes_dir().display());
        }
        store::read_json(&path)
    }

    pub fn list(ctx: &Ctx) -> Result<Vec<Change>> {
        let dir = ctx.repo.changes_dir();
        if !dir.exists() {
            return Ok(vec![]);
        }
        let mut out = vec![];
        for entry in std::fs::read_dir(&dir)? {
            let p = entry?.path().join("change.json");
            if p.exists() {
                out.push(store::read_json::<Change>(&p)?);
            }
        }
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn add_participant(&self, ctx: &Ctx, id: &Identity) -> Result<()> {
        let path = self
            .dir(ctx)
            .join("participants")
            .join(format!("{}.json", id.fingerprint()));
        if path.exists() {
            return Ok(());
        }
        store::write_json(
            &path,
            &Participant {
                key: id.public_key(),
                joined_at: now(),
            },
        )
    }

    pub fn participants(&self, ctx: &Ctx) -> Result<Vec<Participant>> {
        let mut out: Vec<Participant> = store::json_files(&self.dir(ctx).join("participants"))?
            .iter()
            .map(|p| store::read_json(p))
            .collect::<Result<_>>()?;
        out.sort_by(|a, b| {
            a.joined_at
                .cmp(&b.joined_at)
                .then_with(|| {
                    (a.key.fingerprint != self.created_by)
                        .cmp(&(b.key.fingerprint != self.created_by))
                })
                .then_with(|| a.key.fingerprint.cmp(&b.key.fingerprint))
        });
        Ok(out)
    }

    pub fn required_signers(&self, ctx: &Ctx) -> Result<Vec<String>> {
        Ok(match self.mode {
            Mode::Solo => vec![self.created_by.clone()],
            Mode::Live => self
                .participants(ctx)?
                .into_iter()
                .map(|p| p.key.fingerprint)
                .collect(),
        })
    }

    pub fn name_of(&self, ctx: &Ctx, fp: &str) -> String {
        crate::identity::lookup(&ctx.repo, fp)
            .ok()
            .flatten()
            .map(|k| k.name)
            .unwrap_or_else(|| fp.to_string())
    }

    pub fn range(&self, ctx: &Ctx) -> Result<Range> {
        let head = match &self.code_head {
            Some(h) => h.clone(),
            None => ctx.git.head()?,
        };
        let base = match &self.base_sha {
            Some(b) => b.clone(),
            None => {
                let base_ref = ctx
                    .git
                    .resolve_base(&self.base, &ctx.config.live.remote)
                    .with_context(|| {
                        format!(
                            "base branch '{}' not found (set `base` in .rsr/config.toml)",
                            self.base
                        )
                    })?;
                ctx.git.merge_base(&base_ref, &head)?
            }
        };
        Ok(Range { base, head })
    }
}

fn active_file(ctx: &Ctx) -> PathBuf {
    ctx.repo.local_dir().join("active.json")
}

fn branch_key(ctx: &Ctx) -> String {
    ctx.git
        .current_branch()
        .unwrap_or_else(|| "(detached)".into())
}

pub fn active(ctx: &Ctx) -> Result<Option<Change>> {
    let map: BTreeMap<String, String> =
        store::read_json_opt(&active_file(ctx))?.unwrap_or_default();
    match map.get(&branch_key(ctx)) {
        Some(id) if ctx.repo.change_dir(id).join("change.json").exists() => {
            Change::load(ctx, id).map(Some)
        }
        _ => Ok(None),
    }
}

pub fn set_active(ctx: &Ctx, id: &str) -> Result<()> {
    let path = active_file(ctx);
    let mut map: BTreeMap<String, String> = store::read_json_opt(&path)?.unwrap_or_default();
    map.insert(branch_key(ctx), id.to_string());
    store::write_json(&path, &map)
}

pub fn resolve(ctx: &Ctx, explicit: Option<&str>) -> Result<Change> {
    match explicit {
        Some(id) => Change::load(ctx, id),
        None => active(ctx)?
            .context("no active change on this branch: run `rsr` (or `rsr new <title>`) first"),
    }
}
