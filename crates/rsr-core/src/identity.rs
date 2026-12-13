//! Engineer identity: a local ed25519 keypair plus name/email.
//!
//! User verification is out of scope: a key proves that the same person signed
//! consistently, not who they are. Public keys are published into the repo under
//! `.rsr/keys/<fingerprint>.json` so anyone can verify signatures.

use crate::canon::sha256_hex;
use crate::git::Git;
use crate::repo::Repo;
use crate::store;
use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    name: String,
    email: String,
    secret_key: String,
    public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicKey {
    pub fingerprint: String,
    pub name: String,
    pub email: String,
    pub public_key: String,
}

pub struct Identity {
    pub name: String,
    pub email: String,
    key: SigningKey,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("name", &self.name)
            .field("email", &self.email)
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

pub fn home_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("RSR_HOME") {
        return PathBuf::from(d);
    }
    if let Some(d) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(d).join("rsr");
    }
    if cfg!(windows) {
        if let Some(d) = std::env::var_os("APPDATA") {
            return PathBuf::from(d).join("rsr");
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".config").join("rsr")
}

pub fn fingerprint_of(public_hex: &str) -> String {
    let bytes = hex::decode(public_hex).unwrap_or_default();
    sha256_hex(&bytes)[..16].to_string()
}

pub fn verify_hex(public_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let Ok(pk) = hex::decode(public_hex) else {
        return false;
    };
    let Ok(pk) = <[u8; 32]>::try_from(pk.as_slice()) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let Ok(sig) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(sig) = <[u8; 64]>::try_from(sig.as_slice()) else {
        return false;
    };
    vk.verify_strict(msg, &Signature::from_bytes(&sig)).is_ok()
}

impl Identity {
    fn file(dir: &Path) -> PathBuf {
        dir.join("identity.json")
    }

    pub fn load_from(dir: &Path) -> Result<Option<Identity>> {
        let Some(f): Option<IdentityFile> = store::read_json_opt(&Self::file(dir))? else {
            return Ok(None);
        };
        let secret = hex::decode(&f.secret_key).context("identity secret key is not hex")?;
        let secret = <[u8; 32]>::try_from(secret.as_slice())
            .map_err(|_| anyhow::anyhow!("identity secret key must be 32 bytes"))?;
        let key = SigningKey::from_bytes(&secret);
        if hex::encode(key.verifying_key().to_bytes()) != f.public_key {
            bail!(
                "identity file {} is inconsistent",
                Self::file(dir).display()
            );
        }
        Ok(Some(Identity {
            name: f.name,
            email: f.email,
            key,
        }))
    }

    pub fn create_in(dir: &Path, name: &str, email: &str) -> Result<Identity> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("OS RNG unavailable: {e}"))?;
        let id = Identity {
            name: name.to_string(),
            email: email.to_string(),
            key: SigningKey::from_bytes(&secret),
        };
        id.save_to(dir)?;
        Ok(id)
    }

    fn save_to(&self, dir: &Path) -> Result<()> {
        let path = Self::file(dir);
        store::write_json(
            &path,
            &IdentityFile {
                name: self.name.clone(),
                email: self.email.clone(),
                secret_key: hex::encode(self.key.to_bytes()),
                public_key: self.public_hex(),
            },
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    pub fn load_or_create_in(dir: &Path, git: Option<&Git>) -> Result<Identity> {
        if let Some(id) = Self::load_from(dir)? {
            return Ok(id);
        }
        let name = git
            .and_then(|g| g.config_get("user.name"))
            .or_else(|| std::env::var("USER").ok())
            .or_else(|| std::env::var("USERNAME").ok())
            .unwrap_or_else(|| "engineer".into());
        let email = git
            .and_then(|g| g.config_get("user.email"))
            .unwrap_or_default();
        Self::create_in(dir, &name, &email)
    }

    pub fn load_or_create(git: Option<&Git>) -> Result<Identity> {
        Self::load_or_create_in(&home_dir(), git)
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }

    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.public_hex())
    }

    pub fn sign_hex(&self, msg: &[u8]) -> String {
        hex::encode(self.key.sign(msg).to_bytes())
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            fingerprint: self.fingerprint(),
            name: self.name.clone(),
            email: self.email.clone(),
            public_key: self.public_hex(),
        }
    }

    pub fn display(&self) -> String {
        if self.email.is_empty() {
            self.name.clone()
        } else {
            format!("{} <{}>", self.name, self.email)
        }
    }
}

pub fn publish(repo: &Repo, id: &Identity) -> Result<bool> {
    let path = repo.keys_dir().join(format!("{}.json", id.fingerprint()));
    let record = id.public_key();
    if store::read_json_opt::<PublicKey>(&path)?.as_ref() == Some(&record) {
        return Ok(false);
    }
    store::write_json(&path, &record)?;
    Ok(true)
}

pub fn lookup(repo: &Repo, fingerprint: &str) -> Result<Option<PublicKey>> {
    let path = repo.keys_dir().join(format!("{fingerprint}.json"));
    let Some(key): Option<PublicKey> = store::read_json_opt(&path)? else {
        return Ok(None);
    };
    if fingerprint_of(&key.public_key) != fingerprint || key.fingerprint != fingerprint {
        bail!("key file {} does not match its fingerprint", path.display());
    }
    Ok(Some(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let id = Identity::create_in(tmp.path(), "Ada", "ada@example.com").unwrap();
        let again = Identity::load_from(tmp.path()).unwrap().unwrap();
        assert_eq!(id.fingerprint(), again.fingerprint());
        let sig = id.sign_hex(b"hello");
        assert!(verify_hex(&id.public_hex(), b"hello", &sig));
        assert!(!verify_hex(&id.public_hex(), b"hellp", &sig));
        assert_eq!(id.fingerprint().len(), 16);
    }
}
