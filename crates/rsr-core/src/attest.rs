//! Attestations: every human judgement in rsr is a signed statement over a digest.

use crate::canon::digest;
use crate::identity::{self, Identity};
use crate::repo::Repo;
use crate::store;
use crate::util::now;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub mod kind {
    pub const INTENT_APPROVE: &str = "intent.approve";
    pub const SUMMARY_ACK: &str = "summary.ack";
    pub const AUDIT_COMPLETE: &str = "audit.complete";
    pub const DECISION_ENDORSE: &str = "decision.endorse";
    pub const DECISIONS_NONE: &str = "decisions.none";
    pub const PR_SIGNOFF: &str = "pr.signoff";
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Attestation {
    pub kind: String,
    pub subject: String,
    pub digest: String,
    pub signer: String,
    pub name: String,
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub payload: Value,
    #[serde(default)]
    pub sig: String,
}

impl Attestation {
    pub fn sign(
        id: &Identity,
        kind: &str,
        subject: &str,
        subject_digest: &str,
        note: Option<String>,
        payload: Value,
    ) -> Result<Attestation> {
        let mut a = Attestation {
            kind: kind.into(),
            subject: subject.into(),
            digest: subject_digest.into(),
            signer: id.fingerprint(),
            name: id.name.clone(),
            at: now(),
            note: note.filter(|n| !n.trim().is_empty()),
            payload,
            sig: String::new(),
        };
        a.sig = id.sign_hex(a.signing_digest()?.as_bytes());
        Ok(a)
    }

    pub fn signing_digest(&self) -> Result<String> {
        let mut unsigned = self.clone();
        unsigned.sig.clear();
        digest(&unsigned)
    }

    pub fn verify(&self, repo: &Repo) -> Result<()> {
        let Some(key) = identity::lookup(repo, &self.signer)? else {
            bail!("unknown signer key {} ({})", self.signer, self.name);
        };
        if !identity::verify_hex(
            &key.public_key,
            self.signing_digest()?.as_bytes(),
            &self.sig,
        ) {
            bail!(
                "bad signature on {} by {} ({})",
                self.kind,
                self.name,
                self.signer
            );
        }
        Ok(())
    }

    pub fn is_valid(&self, repo: &Repo) -> bool {
        self.verify(repo).is_ok()
    }

    pub fn file_name(&self) -> String {
        file_name(&self.kind, &self.subject, &self.signer)
    }
}

pub fn file_name(kind: &str, subject: &str, signer: &str) -> String {
    format!("{kind}.{subject}.{signer}.json")
}

pub fn save(dir: &Path, a: &Attestation) -> Result<PathBuf> {
    let path = dir.join(a.file_name());
    store::write_json(&path, a)?;
    Ok(path)
}

pub fn load_all(dir: &Path) -> Result<Vec<Attestation>> {
    store::json_files(dir)?
        .iter()
        .map(|p| store::read_json(p))
        .collect()
}

pub fn find(dir: &Path, kind: &str, subject: &str) -> Result<Vec<Attestation>> {
    Ok(load_all(dir)?
        .into_iter()
        .filter(|a| a.kind == kind && a.subject == subject)
        .collect())
}

pub fn find_mine(
    dir: &Path,
    kind: &str,
    subject: &str,
    signer: &str,
) -> Result<Option<Attestation>> {
    store::read_json_opt(&dir.join(file_name(kind, subject, signer)))
}

pub fn current_valid(
    repo: &Repo,
    dir: &Path,
    kind: &str,
    subject: &str,
    current: &str,
) -> Result<Vec<Attestation>> {
    Ok(find(dir, kind, subject)?
        .into_iter()
        .filter(|a| a.digest == current && a.is_valid(repo))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::publish;

    #[test]
    fn sign_save_verify_and_tamper() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let repo = Repo::new(root.path());
        let id = Identity::create_in(home.path(), "Ada", "").unwrap();
        publish(&repo, &id).unwrap();
        let a = Attestation::sign(&id, kind::INTENT_APPROVE, "chg-1", "abc", None, Value::Null)
            .unwrap();
        a.verify(&repo).unwrap();
        let dir = root.path().join("attest");
        save(&dir, &a).unwrap();
        let found = current_valid(&repo, &dir, kind::INTENT_APPROVE, "chg-1", "abc").unwrap();
        assert_eq!(found, vec![a.clone()]);
        let mut forged = a;
        forged.digest = "def".into();
        assert!(forged.verify(&repo).is_err());
    }
}
