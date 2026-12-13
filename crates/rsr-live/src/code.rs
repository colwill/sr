//! The join code that `rsr live` shows the host. It packs the repository URL, the change id and,
//! when the session uses the cache, the cache's ticket into one line with a checksum, written as
//! URL-safe base64. The partner runs `rsr live --join <join code>`.
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

const VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinCode {
    pub repo: String,
    pub change: String,
    pub ticket: Option<String>,
}

impl JoinCode {
    pub fn new(repo: &str, change: &str, ticket: Option<String>) -> JoinCode {
        JoinCode {
            repo: public_url(repo),
            change: change.to_string(),
            ticket,
        }
    }

    pub fn encode(&self) -> Result<String> {
        let mut b = vec![VERSION];
        push(&mut b, &self.change)?;
        push(&mut b, &self.repo)?;
        if let Some(t) = &self.ticket {
            let ticket = URL_SAFE_NO_PAD
                .decode(t.as_bytes())
                .context("the session cache's ticket is not base64")?;
            b.extend_from_slice(&ticket);
        }
        let sum = Sha256::digest(&b);
        b.extend_from_slice(&sum[..4]);
        Ok(URL_SAFE_NO_PAD.encode(b))
    }

    pub fn parse(text: &str) -> Result<JoinCode> {
        let text: String = text
            .trim()
            .trim_end_matches('=')
            .chars()
            .map(|c| match c {
                '+' => '-',
                '/' => '_',
                c => c,
            })
            .collect();
        let bytes = URL_SAFE_NO_PAD.decode(text.as_bytes()).map_err(|_| {
            if !text.is_empty()
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                anyhow!("the join code is incomplete. Copy all of it.")
            } else {
                anyhow!("this is not a join code or a change id")
            }
        })?;
        if bytes.len() < 5 {
            bail!("the join code is incomplete. Copy all of it.");
        }
        let (body, sum) = bytes.split_at(bytes.len() - 4);
        if Sha256::digest(body)[..4] != *sum {
            bail!(
                "the join code was cut short or changed when it was copied. Copy all of it again."
            );
        }
        let mut rest = body;
        let version = take(&mut rest, 1)?[0];
        if version != VERSION {
            bail!(
                "this join code was made by a different version of rsr. It has format {version}, \
                 and this version reads format {VERSION}."
            );
        }
        let change = text_field(&mut rest)?;
        let repo = text_field(&mut rest)?;
        if !is_change_id(&change) {
            bail!("the join code does not name a live session");
        }
        if repo.starts_with('-') || repo.chars().any(|c| c.is_control()) {
            bail!("the join code names a repository that is not a URL or a path");
        }
        let ticket = (!rest.is_empty()).then(|| URL_SAFE_NO_PAD.encode(rest));
        Ok(JoinCode {
            repo,
            change,
            ticket,
        })
    }
}

pub fn is_change_id(text: &str) -> bool {
    text.trim().strip_prefix("chg-").is_some_and(|rest| {
        !rest.is_empty() && rest.len() <= 64 && rest.chars().all(|c| c.is_ascii_alphanumeric())
    })
}

pub fn public_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let Some((user, host)) = authority.rsplit_once('@') else {
        return url.to_string();
    };
    let user = if scheme.starts_with("http") {
        ""
    } else {
        user.split(':').next().unwrap_or_default()
    };
    let at = if user.is_empty() { "" } else { "@" };
    format!("{scheme}://{user}{at}{host}{path}")
}

fn push(b: &mut Vec<u8>, text: &str) -> Result<()> {
    let n = u16::try_from(text.len()).context("the repository URL is too long for a join code")?;
    b.extend_from_slice(&n.to_be_bytes());
    b.extend_from_slice(text.as_bytes());
    Ok(())
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if rest.len() < n {
        bail!("the join code is incomplete. Copy all of it.");
    }
    let (head, tail) = rest.split_at(n);
    *rest = tail;
    Ok(head)
}

fn text_field(rest: &mut &[u8]) -> Result<String> {
    let n = u16::from_be_bytes(take(rest, 2)?.try_into()?) as usize;
    String::from_utf8(take(rest, n)?.to_vec()).context("the join code holds text that is not UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICKET: &str =
        "AohAa68iv8Qjb4iqDusC_6kRfP43jIiWf1klyfPU7XxWNiEsFqBwt1Wlfo8LRdZJcH3uAQQKFAAF";

    #[test]
    fn a_join_code_round_trips() {
        let code = JoinCode::new(
            "git@github.com:acme/webhooks.git",
            "chg-d5a30244",
            Some(TICKET.into()),
        );
        let text = code.encode().unwrap();
        assert!(!text.contains("github"), "the code is encoded: {text}");
        assert_eq!(JoinCode::parse(&text).unwrap(), code);
        let git_only = JoinCode::new("/srv/webhooks.git", "chg-d5a30244", None);
        assert_eq!(
            JoinCode::parse(&git_only.encode().unwrap()).unwrap(),
            git_only
        );
    }

    #[test]
    fn a_damaged_join_code_is_refused() {
        let text = JoinCode::new("git@github.com:acme/webhooks.git", "chg-1", None)
            .encode()
            .unwrap();
        let short = JoinCode::parse(&text[..text.len() - 3]).unwrap_err();
        assert!(format!("{short:#}").contains("Copy all of it"), "{short:#}");
        let mut changed = text.clone().into_bytes();
        changed[6] = if changed[6] == b'A' { b'B' } else { b'A' };
        let changed = JoinCode::parse(std::str::from_utf8(&changed).unwrap()).unwrap_err();
        assert!(format!("{changed:#}").contains("changed"), "{changed:#}");
        assert!(JoinCode::parse("not a code!").is_err());
    }

    #[test]
    fn credentials_never_go_into_a_join_code() {
        assert_eq!(
            public_url("https://x-access-token:secret@github.com/acme/x.git"),
            "https://github.com/acme/x.git"
        );
        assert_eq!(
            public_url("https://secret@github.com/acme/x.git"),
            "https://github.com/acme/x.git"
        );
        assert_eq!(
            public_url("ssh://git:secret@host.example/x.git"),
            "ssh://git@host.example/x.git"
        );
        assert_eq!(
            public_url("git@github.com:acme/x.git"),
            "git@github.com:acme/x.git"
        );
        assert_eq!(public_url("/srv/x.git"), "/srv/x.git");
        let code = JoinCode::new("https://u:secret@github.com/acme/x.git", "chg-1", None);
        assert_eq!(code.repo, "https://github.com/acme/x.git");
        assert!(is_change_id("chg-d5a30244") && !is_change_id(&code.encode().unwrap()));
        assert!(!is_change_id("chg-../../etc") && !is_change_id("chg-"));
    }

    #[test]
    fn a_join_code_cannot_smuggle_options_or_paths() {
        let bad = |repo: &str, change: &str| {
            let code = JoinCode {
                repo: repo.into(),
                change: change.into(),
                ticket: None,
            };
            JoinCode::parse(&code.encode().unwrap()).is_err()
        };
        assert!(bad("--upload-pack=touch /tmp/x", "chg-1"));
        assert!(bad("git@host:x.git\nrm -rf", "chg-1"));
        assert!(bad("git@host:x.git", "chg-../../x"));
        assert!(!bad("git@host:x.git", "chg-1"));
    }
}
