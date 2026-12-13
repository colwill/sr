//! The messages that nodes exchange over TCP, and how they are framed. A frame is a 4-byte
//! big-endian length and one encoded `Msg`. After the route preamble, `Challenge` and `Hello` are
//! sent in the clear and every later message is encrypted. The creator then sends each new
//! `Record`, and the joiner sends its writes as `Write` and gets an `Ack`.
use crate::codec::{Dec, Enc, Hash};
use crate::store::{Op, Record};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub const PROTOCOL: u32 = 3;
pub const MAX_FRAME: usize = 1 << 30;
pub const HANDSHAKE_FRAME: usize = 64 << 10;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub ancestors: Vec<String>,
    pub start_seq: u64,
    pub creator: String,
    pub label: String,
}

impl SessionInfo {
    pub fn parent(&self) -> Option<&str> {
        self.ancestors.last().map(String::as_str)
    }

    pub fn continues(&self, id: &str) -> bool {
        self.id == id || self.ancestors.iter().any(|a| a == id)
    }

    fn encode(&self, e: &mut Enc) {
        e.str(&self.id).u32(self.ancestors.len() as u32);
        for a in &self.ancestors {
            e.str(a);
        }
        e.u64(self.start_seq).str(&self.creator).str(&self.label);
    }

    fn decode(d: &mut Dec) -> Result<SessionInfo> {
        let id = d.string()?;
        let n = d.u32()?;
        let mut ancestors = Vec::with_capacity(n.min(256) as usize);
        for _ in 0..n {
            ancestors.push(d.string()?);
        }
        Ok(SessionInfo {
            id,
            ancestors,
            start_seq: d.u64()?,
            creator: d.string()?,
            label: d.string()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub addrs: Vec<String>,
}

impl Peer {
    fn encode(&self, e: &mut Enc) {
        e.str(&self.id).str(&self.name);
        encode_addrs(e, &self.addrs);
    }

    fn decode(d: &mut Dec) -> Result<Peer> {
        Ok(Peer {
            id: d.string()?,
            name: d.string()?,
            addrs: decode_addrs(d)?,
        })
    }
}

fn encode_addrs(e: &mut Enc, addrs: &[String]) {
    e.u32(addrs.len() as u32);
    for a in addrs {
        e.str(a);
    }
}

fn decode_addrs(d: &mut Dec) -> Result<Vec<String>> {
    let n = d.u32()?;
    let mut addrs = Vec::with_capacity(n.min(16) as usize);
    for _ in 0..n {
        addrs.push(d.string()?);
    }
    Ok(addrs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expect {
    pub key: String,
    pub value: Option<Vec<u8>>,
}

impl Expect {
    pub fn absent(key: impl Into<String>) -> Expect {
        Expect {
            key: key.into(),
            value: None,
        }
    }

    pub fn equals(key: impl Into<String>, value: impl Into<Vec<u8>>) -> Expect {
        Expect {
            key: key.into(),
            value: Some(value.into()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Committed(u64),
    Conflict { key: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg {
    Challenge {
        proto: u32,
        nonce: Hash,
        public: [u8; 32],
    },
    Hello {
        proto: u32,
        nonce: Hash,
        public: [u8; 32],
    },
    Identify {
        peer: Peer,
    },
    Welcome {
        session: SessionInfo,
        creator: bool,
        host: Peer,
    },
    Refused {
        reason: String,
    },
    Follow {
        seq: u64,
        hash: Hash,
    },
    Record(Record),
    SnapshotBegin {
        seq: u64,
        hash: Hash,
        count: u64,
    },
    Entry {
        key: String,
        value: Vec<u8>,
    },
    SnapshotEnd,
    CaughtUp,
    Peers(Vec<Peer>),
    Write {
        req: u64,
        tag: Hash,
        conds: Vec<Expect>,
        ops: Vec<Op>,
    },
    Ack {
        req: u64,
        outcome: Outcome,
    },
    Ping,
    Bye {
        successor: Option<Peer>,
    },
    Successor {
        session: SessionInfo,
    },
    Addrs(Vec<String>),
}

impl Msg {
    pub fn kind(&self) -> &'static str {
        match self {
            Msg::Challenge { .. } => "Challenge",
            Msg::Hello { .. } => "Hello",
            Msg::Identify { .. } => "Identify",
            Msg::Welcome { .. } => "Welcome",
            Msg::Refused { .. } => "Refused",
            Msg::Follow { .. } => "Follow",
            Msg::Record(_) => "Record",
            Msg::SnapshotBegin { .. } => "SnapshotBegin",
            Msg::Entry { .. } => "Entry",
            Msg::SnapshotEnd => "SnapshotEnd",
            Msg::CaughtUp => "CaughtUp",
            Msg::Peers(_) => "Peers",
            Msg::Write { .. } => "Write",
            Msg::Ack { .. } => "Ack",
            Msg::Ping => "Ping",
            Msg::Bye { .. } => "Bye",
            Msg::Successor { .. } => "Successor",
            Msg::Addrs(_) => "Addrs",
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::default();
        match self {
            Msg::Challenge {
                proto,
                nonce,
                public,
            } => {
                e.u8(1).u32(*proto).hash(nonce).hash(public);
            }
            Msg::Hello {
                proto,
                nonce,
                public,
            } => {
                e.u8(2).u32(*proto).hash(nonce).hash(public);
            }
            Msg::Identify { peer } => {
                e.u8(17);
                peer.encode(&mut e);
            }
            Msg::Welcome {
                session,
                creator,
                host,
            } => {
                e.u8(3);
                session.encode(&mut e);
                e.u8(*creator as u8);
                host.encode(&mut e);
            }
            Msg::Refused { reason } => {
                e.u8(4).str(reason);
            }
            Msg::Follow { seq, hash } => {
                e.u8(5).u64(*seq).hash(hash);
            }
            Msg::Record(rec) => {
                e.u8(6);
                rec.encode(&mut e);
            }
            Msg::SnapshotBegin { seq, hash, count } => {
                e.u8(7).u64(*seq).hash(hash).u64(*count);
            }
            Msg::Entry { key, value } => {
                e.u8(8).str(key).bytes(value);
            }
            Msg::SnapshotEnd => {
                e.u8(9);
            }
            Msg::CaughtUp => {
                e.u8(10);
            }
            Msg::Peers(peers) => {
                e.u8(11).u32(peers.len() as u32);
                for p in peers {
                    p.encode(&mut e);
                }
            }
            Msg::Write {
                req,
                tag,
                conds,
                ops,
            } => {
                e.u8(12).u64(*req).hash(tag).u32(conds.len() as u32);
                for c in conds {
                    e.str(&c.key).opt_bytes(c.value.as_deref());
                }
                let rec = Record {
                    seq: 0,
                    hash: [0; 32],
                    origin: None,
                    ops: ops.clone(),
                };
                rec.encode(&mut e);
            }
            Msg::Ack { req, outcome } => {
                e.u8(13).u64(*req);
                match outcome {
                    Outcome::Committed(seq) => e.u8(1).u64(*seq),
                    Outcome::Conflict { key } => e.u8(2).str(key),
                };
            }
            Msg::Ping => {
                e.u8(14);
            }
            Msg::Bye { successor } => {
                e.u8(15);
                match successor {
                    Some(p) => {
                        e.u8(1);
                        p.encode(&mut e);
                    }
                    None => {
                        e.u8(0);
                    }
                }
            }
            Msg::Successor { session } => {
                e.u8(16);
                session.encode(&mut e);
            }
            Msg::Addrs(addrs) => {
                e.u8(18);
                encode_addrs(&mut e, addrs);
            }
        }
        e.0
    }

    pub fn decode(buf: &[u8]) -> Result<Msg> {
        let mut d = Dec::new(buf);
        let msg = match d.u8()? {
            1 => Msg::Challenge {
                proto: d.u32()?,
                nonce: d.hash()?,
                public: d.hash()?,
            },
            2 => Msg::Hello {
                proto: d.u32()?,
                nonce: d.hash()?,
                public: d.hash()?,
            },
            17 => Msg::Identify {
                peer: Peer::decode(&mut d)?,
            },
            3 => Msg::Welcome {
                session: SessionInfo::decode(&mut d)?,
                creator: d.u8()? != 0,
                host: Peer::decode(&mut d)?,
            },
            4 => Msg::Refused {
                reason: d.string()?,
            },
            5 => Msg::Follow {
                seq: d.u64()?,
                hash: d.hash()?,
            },
            6 => Msg::Record(Record::decode(&mut d)?),
            7 => Msg::SnapshotBegin {
                seq: d.u64()?,
                hash: d.hash()?,
                count: d.u64()?,
            },
            8 => Msg::Entry {
                key: d.string()?,
                value: d.bytes()?.to_vec(),
            },
            9 => Msg::SnapshotEnd,
            10 => Msg::CaughtUp,
            11 => {
                let n = d.u32()?;
                let mut peers = Vec::with_capacity(n.min(64) as usize);
                for _ in 0..n {
                    peers.push(Peer::decode(&mut d)?);
                }
                Msg::Peers(peers)
            }
            12 => {
                let req = d.u64()?;
                let tag = d.hash()?;
                let n = d.u32()?;
                let mut conds = Vec::with_capacity(n.min(64) as usize);
                for _ in 0..n {
                    conds.push(Expect {
                        key: d.string()?,
                        value: d.opt_bytes()?,
                    });
                }
                let ops = Record::decode(&mut d)?.ops;
                Msg::Write {
                    req,
                    tag,
                    conds,
                    ops,
                }
            }
            13 => {
                let req = d.u64()?;
                let outcome = match d.u8()? {
                    1 => Outcome::Committed(d.u64()?),
                    2 => Outcome::Conflict { key: d.string()? },
                    t => bail!("unknown outcome {t}"),
                };
                Msg::Ack { req, outcome }
            }
            14 => Msg::Ping,
            15 => Msg::Bye {
                successor: match d.u8()? {
                    0 => None,
                    _ => Some(Peer::decode(&mut d)?),
                },
            },
            16 => Msg::Successor {
                session: SessionInfo::decode(&mut d)?,
            },
            18 => Msg::Addrs(decode_addrs(&mut d)?),
            t => bail!("unknown message type {t}"),
        };
        d.end()?;
        Ok(msg)
    }
}

pub fn write_msg(w: &mut impl Write, msg: &Msg) -> std::io::Result<()> {
    let body = msg.encode();
    w.write_all(&(body.len() as u32).to_be_bytes())?;
    w.write_all(&body)
}

pub fn read_msg(r: &mut impl Read, max: usize) -> Result<Msg> {
    let mut len = [0; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        bail!("a message of {len} bytes is larger than the limit of {max}");
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    Msg::decode(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_round_trips() {
        let session = SessionInfo {
            id: "s2".into(),
            ancestors: vec!["s1".into()],
            start_seq: 4,
            creator: "kai".into(),
            label: "{}".into(),
        };
        let peer = Peer {
            id: "a1".into(),
            name: "ana".into(),
            addrs: vec!["192.168.1.20:7420".into(), "[2001:db8::5]:7420".into()],
        };
        let msgs = vec![
            Msg::Challenge {
                proto: 2,
                nonce: [1; 32],
                public: [2; 32],
            },
            Msg::Hello {
                proto: 2,
                nonce: [3; 32],
                public: [4; 32],
            },
            Msg::Identify { peer: peer.clone() },
            Msg::Welcome {
                session: session.clone(),
                creator: true,
                host: peer.clone(),
            },
            Msg::Addrs(vec!["203.0.113.7:40000".into()]),
            Msg::Addrs(vec![]),
            Msg::Successor { session },
            Msg::Refused {
                reason: "no".into(),
            },
            Msg::Follow {
                seq: 3,
                hash: [5; 32],
            },
            Msg::Record(Record {
                seq: 9,
                hash: [6; 32],
                origin: Some([7; 32]),
                ops: vec![Op::put("k", "v"), Op::delete("d")],
            }),
            Msg::SnapshotBegin {
                seq: 1,
                hash: [8; 32],
                count: 2,
            },
            Msg::Entry {
                key: "k".into(),
                value: vec![0, 255],
            },
            Msg::SnapshotEnd,
            Msg::CaughtUp,
            Msg::Peers(vec![peer.clone()]),
            Msg::Write {
                req: 7,
                tag: [9; 32],
                conds: vec![Expect::absent("a"), Expect::equals("b", "1")],
                ops: vec![Op::put("a", "2")],
            },
            Msg::Ack {
                req: 7,
                outcome: Outcome::Committed(10),
            },
            Msg::Ack {
                req: 8,
                outcome: Outcome::Conflict { key: "a".into() },
            },
            Msg::Ping,
            Msg::Bye {
                successor: Some(peer),
            },
            Msg::Bye { successor: None },
        ];
        for m in msgs {
            let mut buf = vec![];
            write_msg(&mut buf, &m).unwrap();
            let back = read_msg(&mut buf.as_slice(), MAX_FRAME).unwrap();
            assert_eq!(back, m);
        }
    }

    #[test]
    fn oversized_frames_are_refused_before_reading_them() {
        let mut buf = vec![];
        write_msg(
            &mut buf,
            &Msg::Entry {
                key: "k".into(),
                value: vec![0; 100],
            },
        )
        .unwrap();
        assert!(read_msg(&mut buf.as_slice(), 50).is_err());
    }
}
