//! Encrypted connections. After the route preamble, each end sends a nonce and a new X25519 key
//! in the clear. Both ends derive a key for each direction with HKDF from the session key, the
//! key exchange and the route. Every later frame is sealed with ChaCha20-Poly1305, so only
//! holders of the session key can read or write the traffic.
use crate::codec::Hash;
use crate::ticket::{self, Key};
use crate::wire::{Msg, PROTOCOL};
use anyhow::{bail, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use curve25519_dalek::montgomery::MontgomeryPoint;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{Read, Write};

const TAG: usize = 16;

pub struct Ephemeral {
    secret: [u8; 32],
    pub public: [u8; 32],
    pub nonce: Hash,
}

impl Ephemeral {
    pub fn generate() -> Result<Ephemeral> {
        Ok(Ephemeral::from_secret(ticket::random()?, ticket::random()?))
    }

    fn from_secret(secret: [u8; 32], nonce: Hash) -> Ephemeral {
        Ephemeral {
            public: MontgomeryPoint::mul_base_clamped(secret).to_bytes(),
            secret,
            nonce,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Listener,
    Dialer,
}

pub fn derive(
    psk: &Key,
    side: Side,
    mine: Ephemeral,
    their_nonce: &Hash,
    their_public: &[u8; 32],
    route: &[u8; 16],
) -> Result<(Sealer, Opener)> {
    let shared = MontgomeryPoint(*their_public)
        .mul_clamped(mine.secret)
        .to_bytes();
    if shared == [0; 32] {
        bail!("the other end sent an invalid public key");
    }
    let (listener, dialer) = match side {
        Side::Listener => ((&mine.nonce, &mine.public), (their_nonce, their_public)),
        Side::Dialer => ((their_nonce, their_public), (&mine.nonce, &mine.public)),
    };
    let mut h = Sha256::new();
    h.update(b"rsr-kvc v3 handshake\0");
    h.update(PROTOCOL.to_be_bytes());
    h.update(route);
    h.update(listener.0);
    h.update(listener.1);
    h.update(dialer.0);
    h.update(dialer.1);
    let transcript: Hash = h.finalize().into();
    let secret = Key(Key(transcript).mac(&[&psk.0, &shared]));
    let dialer_to_listener = secret.mac(&[b"rsr-kvc v3 dialer to listener", &[1]]);
    let listener_to_dialer = secret.mac(&[b"rsr-kvc v3 listener to dialer", &[1]]);
    let (send, receive) = match side {
        Side::Listener => (listener_to_dialer, dialer_to_listener),
        Side::Dialer => (dialer_to_listener, listener_to_dialer),
    };
    Ok((Sealer::new(&send), Opener::new(&receive)))
}

fn cipher(key: &Hash) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key))
}

fn nonce(counter: u64) -> chacha20poly1305::Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n.into()
}

pub struct Sealer {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

impl Sealer {
    fn new(key: &Hash) -> Sealer {
        Sealer {
            cipher: cipher(key),
            counter: 0,
        }
    }

    pub fn write(&mut self, w: &mut impl Write, msg: &Msg) -> std::io::Result<()> {
        let body = msg.encode();
        let len = u32::try_from(body.len() + TAG).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "the message is too large")
        })?;
        let header = len.to_be_bytes();
        let sealed = self
            .cipher
            .encrypt(
                &nonce(self.counter),
                Payload {
                    msg: &body,
                    aad: &header,
                },
            )
            .map_err(|_| std::io::Error::other("encryption failed"))?;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("too many messages on one connection"))?;
        w.write_all(&header)?;
        w.write_all(&sealed)
    }
}

pub struct Opener {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

impl Opener {
    fn new(key: &Hash) -> Opener {
        Opener {
            cipher: cipher(key),
            counter: 0,
        }
    }

    pub fn read(&mut self, r: &mut impl Read, max: usize) -> Result<Msg> {
        let mut header = [0; 4];
        r.read_exact(&mut header)?;
        let len = u32::from_be_bytes(header) as usize;
        if len < TAG {
            bail!("a message of {len} bytes is too short to be encrypted");
        }
        if len - TAG > max {
            bail!(
                "a message of {} bytes is larger than the limit of {max}",
                len - TAG
            );
        }
        let mut sealed = vec![0; len];
        r.read_exact(&mut sealed)?;
        let body = self
            .cipher
            .decrypt(
                &nonce(self.counter),
                Payload {
                    msg: &sealed,
                    aad: &header,
                },
            )
            .map_err(|_| anyhow::Error::new(Undecryptable))?;
        self.counter += 1;
        Msg::decode(&body)
    }
}

#[derive(Debug)]
pub struct Undecryptable;

impl fmt::Display for Undecryptable {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(
            "a message could not be decrypted: the session key does not match, or the data \
             was altered on the way",
        )
    }
}

impl std::error::Error for Undecryptable {}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(psk_l: Key, psk_d: Key) -> ((Sealer, Opener), (Sealer, Opener)) {
        let l = Ephemeral::generate().unwrap();
        let d = Ephemeral::generate().unwrap();
        let (ln, lp, dn, dp) = (l.nonce, l.public, d.nonce, d.public);
        (
            derive(&psk_l, Side::Listener, l, &dn, &dp, &[9; 16]).unwrap(),
            derive(&psk_d, Side::Dialer, d, &ln, &lp, &[9; 16]).unwrap(),
        )
    }

    fn sample() -> Msg {
        Msg::Entry {
            key: "greeting".into(),
            value: b"hello".to_vec(),
        }
    }

    #[test]
    fn both_ends_derive_matching_keys_for_each_direction() {
        let k = Key([3; 32]);
        let ((mut ls, mut lo), (mut ds, mut dopen)) = pair(k, k);
        let mut wire = vec![];
        ds.write(&mut wire, &sample()).unwrap();
        assert_eq!(lo.read(&mut wire.as_slice(), 1024).unwrap(), sample());
        let mut wire = vec![];
        ls.write(&mut wire, &Msg::Ping).unwrap();
        ls.write(&mut wire, &sample()).unwrap();
        let mut r = wire.as_slice();
        assert_eq!(dopen.read(&mut r, 1024).unwrap(), Msg::Ping);
        assert_eq!(dopen.read(&mut r, 1024).unwrap(), sample());
    }

    #[test]
    fn the_plaintext_does_not_appear_on_the_wire() {
        let k = Key([3; 32]);
        let (_, (mut ds, _)) = pair(k, k);
        let mut wire = vec![];
        ds.write(&mut wire, &sample()).unwrap();
        assert!(!wire.windows(5).any(|w| w == b"hello"));
        assert!(!wire.windows(8).any(|w| w == b"greeting"));
    }

    #[test]
    fn a_different_session_key_cannot_read_the_traffic() {
        let ((_, mut lo), (mut ds, _)) = pair(Key([3; 32]), Key([4; 32]));
        let mut wire = vec![];
        ds.write(&mut wire, &sample()).unwrap();
        let err = lo.read(&mut wire.as_slice(), 1024).unwrap_err();
        assert!(err.downcast_ref::<Undecryptable>().is_some(), "{err:#}");
    }

    #[test]
    fn altered_repeated_or_reordered_frames_are_rejected() {
        let k = Key([3; 32]);
        let fresh = || {
            let ((_, lo), (ds, _)) = pair(k, k);
            (ds, lo)
        };
        for at in [2usize, 10] {
            let (mut ds, mut lo) = fresh();
            let mut wire = vec![];
            ds.write(&mut wire, &sample()).unwrap();
            wire[at] ^= 1;
            assert!(lo.read(&mut wire.as_slice(), 1 << 20).is_err());
        }
        let (mut ds, mut lo) = fresh();
        let (mut first, mut second) = (vec![], vec![]);
        ds.write(&mut first, &Msg::Ping).unwrap();
        ds.write(&mut second, &Msg::Ping).unwrap();
        assert!(lo.read(&mut second.as_slice(), 1024).is_err());
        let (mut ds, mut lo) = fresh();
        let mut first = vec![];
        ds.write(&mut first, &Msg::Ping).unwrap();
        lo.read(&mut first.as_slice(), 1024).unwrap();
        assert!(lo.read(&mut first.as_slice(), 1024).is_err());
    }

    #[test]
    fn a_low_order_public_key_is_refused() {
        let e = Ephemeral::generate().unwrap();
        assert!(derive(
            &Key([3; 32]),
            Side::Listener,
            e,
            &[0; 32],
            &[0; 32],
            &[0; 16]
        )
        .is_err());
    }

    #[test]
    fn the_key_schedule_matches_an_independent_implementation() {
        let psk = Key([0x11; 32]);
        let listener = Ephemeral::from_secret([0x22; 32], [0x33; 32]);
        let dialer = Ephemeral::from_secret([0x44; 32], [0x55; 32]);
        let (lp, ln) = (listener.public, listener.nonce);
        let (mut seal, _) = derive(&psk, Side::Dialer, dialer, &ln, &lp, &[0x66; 16]).unwrap();
        let mut wire = vec![];
        seal.write(&mut wire, &Msg::Ping).unwrap();
        assert_eq!(hex::encode(lp), EXPECTED_LISTENER_PUBLIC);
        assert_eq!(hex::encode(wire), EXPECTED_FRAME);
    }

    const EXPECTED_LISTENER_PUBLIC: &str =
        "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20";
    const EXPECTED_FRAME: &str = "00000011c101990ad985d4724995e80ed4f7ea793d";
}
