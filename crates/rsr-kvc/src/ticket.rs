//! Tickets and session keys. A ticket is the join code that one user gives another. It packs the
//! host's addresses, the session id, the host node's id and the session key into a few bytes with
//! a checksum, written as URL-safe base64. Anyone who holds a ticket can read and write the
//! cache, so it should be shared the way a password is.
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use crate::codec::Hash;

pub const VERSION: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key(pub [u8; 32]);

impl Key {
    pub fn generate() -> Result<Key> {
        Ok(Key(random()?))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Key> {
        let bytes = hex::decode(s).context("the session key is not hex")?;
        Ok(Key(bytes.try_into().map_err(|_| {
            anyhow::anyhow!("the session key must be 32 bytes")
        })?))
    }

    pub fn mac(&self, parts: &[&[u8]]) -> Hash {
        let mut pad = [0u8; 64];
        pad[..32].copy_from_slice(&self.0);
        let mut inner = Sha256::new();
        inner.update(pad.map(|b| b ^ 0x36));
        for p in parts {
            inner.update(p);
        }
        let mut outer = Sha256::new();
        outer.update(pad.map(|b| b ^ 0x5c));
        outer.update(inner.finalize());
        outer.finalize().into()
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

pub fn random() -> Result<[u8; 32]> {
    let mut b = [0; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no random numbers available: {e}"))?;
    Ok(b)
}

pub fn session_id() -> Result<String> {
    Ok(hex::encode(&random()?[..8]))
}

#[derive(Clone, PartialEq, Eq)]
pub struct Ticket {
    pub addrs: Vec<String>,
    pub session: String,
    pub host: String,
    pub key: Key,
}

impl Ticket {
    fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![VERSION];
        push_id(&mut b, &self.session);
        push_id(&mut b, &self.host);
        b.extend_from_slice(&self.key.0);
        let addrs: Vec<&String> = self
            .addrs
            .iter()
            .filter(|a| a.len() <= 255)
            .take(255)
            .collect();
        b.push(addrs.len() as u8);
        for addr in addrs {
            match addr.parse::<SocketAddr>() {
                Ok(SocketAddr::V4(a)) => {
                    b.push(4);
                    b.extend_from_slice(&a.ip().octets());
                    b.extend_from_slice(&a.port().to_be_bytes());
                }
                Ok(SocketAddr::V6(a)) => {
                    b.push(6);
                    b.extend_from_slice(&a.ip().octets());
                    b.extend_from_slice(&a.port().to_be_bytes());
                }
                Err(_) => {
                    b.push(0);
                    push_text(&mut b, addr);
                }
            }
        }
        let sum = Sha256::digest(&b);
        b.extend_from_slice(&sum[..4]);
        b
    }

    fn from_bytes(bytes: &[u8]) -> Result<Ticket> {
        let incomplete = || anyhow!("the join code is incomplete: copy all of it");
        if bytes.len() < 5 {
            return Err(incomplete());
        }
        let (body, sum) = bytes.split_at(bytes.len() - 4);
        if Sha256::digest(body)[..4] != *sum {
            bail!(
                "the join code was cut short or changed when it was copied: copy all of it again"
            );
        }
        let mut r = Bytes(body);
        let version = r.take(1)?[0];
        if version != VERSION {
            bail!(
                "this join code was made by a different version of rsr (format {version}; this \
                 version reads format {VERSION})"
            );
        }
        let session = r.id()?;
        let host = r.id()?;
        let key = Key(r.take(32)?.try_into()?);
        let count = r.take(1)?[0];
        let mut addrs = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let addr = match r.take(1)?[0] {
                4 => {
                    let ip: [u8; 4] = r.take(4)?.try_into()?;
                    SocketAddr::new(IpAddr::from(ip), r.port()?).to_string()
                }
                6 => {
                    let ip: [u8; 16] = r.take(16)?.try_into()?;
                    SocketAddr::new(IpAddr::from(ip), r.port()?).to_string()
                }
                0 => r.text()?,
                kind => bail!("the join code holds an address of unknown kind {kind}"),
            };
            addrs.push(addr);
        }
        if !r.0.is_empty() {
            bail!(
                "the join code has {} unexpected byte(s) at the end",
                r.0.len()
            );
        }
        if addrs.is_empty() {
            bail!("the join code holds no address to connect to");
        }
        Ok(Ticket {
            addrs,
            session,
            host,
            key,
        })
    }
}

fn push_id(b: &mut Vec<u8>, id: &str) {
    let raw = (id.len() % 2 == 0 && id.len() <= 254)
        .then(|| hex::decode(id).ok())
        .flatten()
        .filter(|raw| hex::encode(raw) == id);
    match raw {
        Some(raw) => {
            b.push(0x80 | raw.len() as u8);
            b.extend_from_slice(&raw);
        }
        None => {
            let mut end = id.len().min(127);
            while !id.is_char_boundary(end) {
                end -= 1;
            }
            b.push(end as u8);
            b.extend_from_slice(&id.as_bytes()[..end]);
        }
    }
}

fn push_text(b: &mut Vec<u8>, text: &str) {
    let bytes = &text.as_bytes()[..text.len().min(255)];
    b.push(bytes.len() as u8);
    b.extend_from_slice(bytes);
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            bail!("the join code is incomplete: copy all of it");
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn id(&mut self) -> Result<String> {
        let n = self.take(1)?[0];
        if n & 0x80 != 0 {
            return Ok(hex::encode(self.take((n & 0x7f) as usize)?));
        }
        String::from_utf8(self.take(n as usize)?.to_vec())
            .context("the join code holds text that is not UTF-8")
    }

    fn text(&mut self) -> Result<String> {
        let n = self.take(1)?[0] as usize;
        String::from_utf8(self.take(n)?.to_vec())
            .context("the join code holds text that is not UTF-8")
    }

    fn port(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }
}

impl fmt::Display for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&URL_SAFE_NO_PAD.encode(self.to_bytes()))
    }
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("addrs", &self.addrs)
            .field("session", &self.session)
            .field("host", &self.host)
            .field("key", &self.key)
            .finish()
    }
}

impl FromStr for Ticket {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Ticket> {
        let s: String = s
            .trim()
            .trim_end_matches('=')
            .chars()
            .map(|c| match c {
                '+' => '-',
                '/' => '_',
                c => c,
            })
            .collect();
        let bytes = URL_SAFE_NO_PAD.decode(s.as_bytes()).map_err(|_| {
            if !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                anyhow!("the join code is incomplete: copy all of it")
            } else {
                anyhow!("this is not a join code: a join code is base64 text")
            }
        })?;
        Ticket::from_bytes(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Ticket {
        Ticket {
            addrs: vec![
                "192.168.1.20:7420".into(),
                "[2001:db8::5]:7420".into(),
                "pair.example.com:7420".into(),
            ],
            session: "0123456789abcdef".into(),
            host: "fedcba9876543210".into(),
            key: Key([7; 32]),
        }
    }

    #[test]
    fn tickets_round_trip_through_base64() {
        let t = sample();
        let code = t.to_string();
        assert!(code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_eq!(code.parse::<Ticket>().unwrap(), t);
        assert_eq!(format!("  {code}\n").parse::<Ticket>().unwrap(), t);
        let standard = base64::engine::general_purpose::STANDARD.encode(t.to_bytes());
        assert_eq!(standard.parse::<Ticket>().unwrap(), t);
    }

    #[test]
    fn a_ticket_with_one_ipv4_address_is_short() {
        let t = Ticket {
            addrs: vec!["203.0.113.7:7420".into()],
            ..sample()
        };
        assert_eq!(t.to_string().len(), 84);
    }

    #[test]
    fn ids_that_are_not_hex_are_kept_as_text() {
        for (session, host) in [
            ("a-session", ""),
            ("0123456789ABCDEF", "node-7"),
            ("", "abc"),
        ] {
            let t = Ticket {
                session: session.into(),
                host: host.into(),
                ..sample()
            };
            assert_eq!(t.to_string().parse::<Ticket>().unwrap(), t);
        }
    }

    #[test]
    fn a_format_1_code_is_refused_with_a_reason() {
        let mut old = vec![1u8, 16];
        old.extend_from_slice(b"0123456789abcdef");
        old.extend_from_slice(&[7; 32]);
        old.extend_from_slice(&[1, 4, 203, 0, 113, 7, 0x1d, 0x00]);
        let sum = Sha256::digest(&old);
        old.extend_from_slice(&sum[..4]);
        let err = URL_SAFE_NO_PAD.encode(old).parse::<Ticket>().unwrap_err();
        assert!(format!("{err:#}").contains("format 1"), "{err:#}");
    }

    #[test]
    fn debug_output_hides_the_key() {
        let shown = format!("{:?}", sample());
        assert!(shown.contains("192.168.1.20:7420"));
        assert!(
            !shown.contains("0707") && !shown.contains("[7, 7"),
            "{shown}"
        );
    }

    #[test]
    fn damaged_codes_are_rejected_with_a_reason() {
        let code = sample().to_string();
        let err = |s: &str| format!("{:#}", s.parse::<Ticket>().unwrap_err());
        assert!(err("not a code!").contains("not a join code"));
        for cut in 1..8 {
            assert!(
                err(&code[..code.len() - cut]).contains("copy all of it"),
                "{cut}"
            );
        }
        let mut changed: Vec<char> = code.chars().collect();
        changed[20] = if changed[20] == 'A' { 'B' } else { 'A' };
        let changed: String = changed.into_iter().collect();
        assert!(err(&changed).contains("changed when it was copied"));
        let mut newer = sample().to_bytes();
        newer[0] = 9;
        let len = newer.len();
        let sum = Sha256::digest(&newer[..len - 4]);
        newer[len - 4..].copy_from_slice(&sum[..4]);
        assert!(err(&URL_SAFE_NO_PAD.encode(newer)).contains("different version"));
        let none = Ticket {
            addrs: vec![],
            ..sample()
        };
        assert!(err(&none.to_string()).contains("no address"));
    }

    #[test]
    fn mac_is_hmac_sha256() {
        let k = Key([0x0b; 32]);
        assert_eq!(
            hex::encode(k.mac(&[b"Hi ", b"There"])),
            "198a607eb44bfbc69903a0f1cf2bbdc5ba0aa3f3d9ae3c1c7a3b1696a0b68cf7"
        );
    }
}
