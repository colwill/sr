//! One engineer's copy of the cache. The whole map is kept in memory and persisted as a
//! hash-chained log of records, which is synced before a write counts, plus a snapshot once the
//! log grows. A record that is cut short or does not chain ends the log there. Only the user who
//! owns the files can read them.
use crate::codec::{Dec, Enc, Hash};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const GENESIS: Hash = [0; 32];

const LOG: &str = "log";
const SNAPSHOT: &str = "snapshot";
const LOG_MAGIC: &[u8; 8] = b"RSRKVCL1";
const SNAPSHOT_MAGIC: &[u8; 8] = b"RSRKVCS1";
const DEFAULT_COMPACT_BYTES: u64 = 8 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Put { key: String, value: Vec<u8> },
    Delete { key: String },
}

impl Op {
    pub fn put(key: impl Into<String>, value: impl Into<Vec<u8>>) -> Op {
        Op::Put {
            key: key.into(),
            value: value.into(),
        }
    }

    pub fn delete(key: impl Into<String>) -> Op {
        Op::Delete { key: key.into() }
    }

    fn encode(&self, e: &mut Enc) {
        match self {
            Op::Put { key, value } => e.u8(1).str(key).bytes(value),
            Op::Delete { key } => e.u8(2).str(key),
        };
    }

    fn decode(d: &mut Dec) -> Result<Op> {
        Ok(match d.u8()? {
            1 => Op::Put {
                key: d.string()?,
                value: d.bytes()?.to_vec(),
            },
            2 => Op::Delete { key: d.string()? },
            t => bail!("unknown op tag {t}"),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub hash: Hash,
    pub origin: Option<Hash>,
    pub ops: Vec<Op>,
}

impl Record {
    pub(crate) fn encode(&self, e: &mut Enc) {
        e.u64(self.seq).hash(&self.hash);
        encode_body(e, self.origin.as_ref(), &self.ops);
    }

    pub(crate) fn decode(d: &mut Dec) -> Result<Record> {
        let seq = d.u64()?;
        let hash = d.hash()?;
        let origin = match d.u8()? {
            0 => None,
            1 => Some(d.hash()?),
            t => bail!("bad origin tag {t}"),
        };
        let n = d.u32()?;
        let mut ops = Vec::with_capacity(n.min(1024) as usize);
        for _ in 0..n {
            ops.push(Op::decode(d)?);
        }
        Ok(Record {
            seq,
            hash,
            origin,
            ops,
        })
    }
}

fn encode_body(e: &mut Enc, origin: Option<&Hash>, ops: &[Op]) {
    match origin {
        Some(h) => e.u8(1).hash(h),
        None => e.u8(0),
    };
    e.u32(ops.len() as u32);
    for op in ops {
        op.encode(e);
    }
}

pub fn chain(prev: &Hash, seq: u64, origin: Option<&Hash>, ops: &[Op]) -> Hash {
    let mut e = Enc::default();
    e.u64(seq);
    encode_body(&mut e, origin, ops);
    let mut h = Sha256::new();
    h.update(b"rsr-kvc chain v1\0");
    h.update(prev);
    h.update(&e.0);
    h.finalize().into()
}

#[derive(Debug)]
pub enum CatchUp {
    Tail(Vec<Record>),
    Snapshot,
}

pub struct Store {
    dir: PathBuf,
    map: BTreeMap<String, Vec<u8>>,
    seq: u64,
    hash: Hash,
    base_seq: u64,
    base_hash: Hash,
    recent: VecDeque<Record>,
    log: File,
    log_bytes: u64,
    compact_bytes: u64,
    recovered: Option<String>,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        private_dir(dir)?;
        let (map, base_seq, base_hash) = read_snapshot(&dir.join(SNAPSHOT))?;
        let path = dir.join(LOG);
        let mut log = private(OpenOptions::new().read(true).append(true).create(true))
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        private_file(&path)?;
        let mut data = vec![];
        log.read_to_end(&mut data)?;
        let mut store = Store {
            dir: dir.to_path_buf(),
            map,
            seq: base_seq,
            hash: base_hash,
            base_seq,
            base_hash,
            recent: VecDeque::new(),
            log_bytes: data.len() as u64,
            log,
            compact_bytes: DEFAULT_COMPACT_BYTES,
            recovered: None,
        };
        if data.is_empty() {
            store.log.write_all(LOG_MAGIC)?;
            store.log.sync_data()?;
            store.log_bytes = LOG_MAGIC.len() as u64;
            return Ok(store);
        }
        if data.len() < LOG_MAGIC.len() || &data[..LOG_MAGIC.len()] != LOG_MAGIC {
            bail!("{} is not an rsr-kvc log", path.display());
        }
        let mut pos = LOG_MAGIC.len();
        let mut problem = None;
        while pos < data.len() {
            match store.replay_frame(&data[pos..]) {
                Ok(used) => pos += used,
                Err(e) => {
                    problem = Some(e.to_string());
                    break;
                }
            }
        }
        if let Some(why) = problem {
            store.log.set_len(pos as u64)?;
            store.log.sync_data()?;
            store.log_bytes = pos as u64;
            store.recovered = Some(format!(
                "dropped {} damaged byte(s) at the end of {} ({why})",
                data.len() - pos,
                path.display()
            ));
        }
        Ok(store)
    }

    fn replay_frame(&mut self, buf: &[u8]) -> Result<usize> {
        if buf.len() < 4 {
            bail!("a record was cut short");
        }
        let len = u32::from_be_bytes(buf[..4].try_into()?) as usize;
        if buf.len() - 4 < len {
            bail!("a record was cut short");
        }
        let mut d = Dec::new(&buf[4..4 + len]);
        let rec = Record::decode(&mut d)?;
        d.end()?;
        if rec.seq > self.base_seq {
            self.check(&rec)?;
            self.apply_unchecked(rec);
        }
        Ok(4 + len)
    }

    fn check(&self, rec: &Record) -> Result<()> {
        if rec.seq != self.seq + 1 {
            bail!("expected record {}, got {}", self.seq + 1, rec.seq);
        }
        if rec.hash != chain(&self.hash, rec.seq, rec.origin.as_ref(), &rec.ops) {
            bail!("record {} doesn't chain to the record before it", rec.seq);
        }
        Ok(())
    }

    fn apply_unchecked(&mut self, rec: Record) {
        for op in &rec.ops {
            match op {
                Op::Put { key, value } => {
                    self.map.insert(key.clone(), value.clone());
                }
                Op::Delete { key } => {
                    self.map.remove(key);
                }
            }
        }
        self.seq = rec.seq;
        self.hash = rec.hash;
        self.recent.push_back(rec);
    }

    fn append_to_log(&mut self, rec: &Record) -> Result<()> {
        let mut e = Enc::default();
        rec.encode(&mut e);
        let mut frame = Vec::with_capacity(4 + e.0.len());
        frame.extend_from_slice(&(e.0.len() as u32).to_be_bytes());
        frame.extend_from_slice(&e.0);
        self.log.write_all(&frame)?;
        self.log.sync_data()?;
        self.log_bytes += frame.len() as u64;
        Ok(())
    }

    pub fn commit(&mut self, origin: Option<Hash>, ops: Vec<Op>) -> Result<Record> {
        let seq = self.seq + 1;
        let rec = Record {
            seq,
            hash: chain(&self.hash, seq, origin.as_ref(), &ops),
            origin,
            ops,
        };
        self.append_to_log(&rec)?;
        self.apply_unchecked(rec.clone());
        self.maybe_compact()?;
        Ok(rec)
    }

    pub fn apply(&mut self, rec: Record) -> Result<()> {
        self.check(&rec)?;
        self.append_to_log(&rec)?;
        self.apply_unchecked(rec);
        self.maybe_compact()
    }

    pub fn reset(&mut self, seq: u64, hash: Hash, map: BTreeMap<String, Vec<u8>>) -> Result<()> {
        self.map = map;
        self.seq = seq;
        self.hash = hash;
        self.compact()
    }

    fn maybe_compact(&mut self) -> Result<()> {
        if self.log_bytes > self.compact_bytes {
            self.compact()?;
        }
        Ok(())
    }

    pub fn compact(&mut self) -> Result<()> {
        let mut e = Enc::default();
        e.0.extend_from_slice(SNAPSHOT_MAGIC);
        e.u64(self.seq).hash(&self.hash).u64(self.map.len() as u64);
        for (k, v) in &self.map {
            e.str(k).bytes(v);
        }
        let digest: Hash = Sha256::digest(&e.0).into();
        e.hash(&digest);
        let tmp = self.dir.join(format!("{SNAPSHOT}.tmp"));
        {
            let mut f =
                private(OpenOptions::new().write(true).create(true).truncate(true)).open(&tmp)?;
            f.write_all(&e.0)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, self.dir.join(SNAPSHOT))?;
        sync_dir(&self.dir);
        self.log.set_len(0)?;
        self.log.write_all(LOG_MAGIC)?;
        self.log.sync_data()?;
        self.log_bytes = LOG_MAGIC.len() as u64;
        self.base_seq = self.seq;
        self.base_hash = self.hash;
        self.recent.clear();
        Ok(())
    }

    pub fn catch_up(&self, seq: u64, hash: &Hash) -> CatchUp {
        if seq == self.seq && *hash == self.hash {
            return CatchUp::Tail(vec![]);
        }
        if seq == self.base_seq && *hash == self.base_hash {
            return CatchUp::Tail(self.recent.iter().cloned().collect());
        }
        if seq > self.base_seq && seq < self.seq {
            let i = (seq - self.base_seq - 1) as usize;
            if self.recent.get(i).is_some_and(|r| r.hash == *hash) {
                return CatchUp::Tail(self.recent.iter().skip(i + 1).cloned().collect());
            }
        }
        CatchUp::Snapshot
    }

    pub fn find_origin(&self, origin: &Hash) -> Option<u64> {
        self.recent
            .iter()
            .rev()
            .find(|r| r.origin.as_ref() == Some(origin))
            .map(|r| r.seq)
    }

    pub fn since(&self, seq: u64) -> Option<Vec<Record>> {
        if seq < self.base_seq || seq > self.seq {
            return None;
        }
        Some(
            self.recent
                .iter()
                .skip((seq - self.base_seq) as usize)
                .cloned()
                .collect(),
        )
    }

    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.map.get(key).map(Vec::as_slice)
    }

    pub fn scan(&self, prefix: &str) -> Vec<(String, Vec<u8>)> {
        self.map
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn map(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.map
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn recovered(&self) -> Option<&str> {
        self.recovered.as_deref()
    }

    pub fn set_compact_bytes(&mut self, bytes: u64) {
        self.compact_bytes = bytes;
    }
}

type Snapshot = (BTreeMap<String, Vec<u8>>, u64, Hash);

fn read_snapshot(path: &Path) -> Result<Snapshot> {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((BTreeMap::new(), 0, GENESIS));
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let bad = || format!("{} is damaged", path.display());
    if data.len() < SNAPSHOT_MAGIC.len() + 32 || &data[..SNAPSHOT_MAGIC.len()] != SNAPSHOT_MAGIC {
        bail!(bad());
    }
    let (body, digest) = data.split_at(data.len() - 32);
    if Sha256::digest(body).as_slice() != digest {
        bail!(bad());
    }
    let mut d = Dec::new(&body[SNAPSHOT_MAGIC.len()..]);
    let seq = d.u64().with_context(bad)?;
    let hash = d.hash().with_context(bad)?;
    let n = d.u64().with_context(bad)?;
    let mut map = BTreeMap::new();
    for _ in 0..n {
        let k = d.string().with_context(bad)?;
        let v = d.bytes().with_context(bad)?.to_vec();
        map.insert(k, v);
    }
    d.end().with_context(bad)?;
    Ok((map, seq, hash))
}

fn private(opts: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts
}

fn private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting {}", path.display()))?;
    }
    let _ = path;
    Ok(())
}

fn private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {}", dir.display()))?;
    }
    let _ = dir;
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn writes_survive_reopening() {
        let d = tmp();
        {
            let mut s = Store::open(d.path()).unwrap();
            s.commit(None, vec![Op::put("a", "1"), Op::put("b", "2")])
                .unwrap();
            s.commit(None, vec![Op::delete("a")]).unwrap();
        }
        let s = Store::open(d.path()).unwrap();
        assert_eq!(s.seq(), 2);
        assert_eq!(s.get("a"), None);
        assert_eq!(s.get("b"), Some(&b"2"[..]));
        assert!(s.recovered().is_none());
    }

    #[test]
    fn a_torn_tail_is_dropped_and_appending_continues() {
        let d = tmp();
        {
            let mut s = Store::open(d.path()).unwrap();
            s.commit(None, vec![Op::put("a", "1")]).unwrap();
            s.commit(None, vec![Op::put("b", "2")]).unwrap();
        }
        let log = d.path().join(LOG);
        let len = std::fs::metadata(&log).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&log)
            .unwrap()
            .set_len(len - 3)
            .unwrap();
        let mut s = Store::open(d.path()).unwrap();
        assert_eq!(s.seq(), 1, "the cut-short record is gone");
        assert!(s.recovered().unwrap().contains("cut short"));
        s.commit(None, vec![Op::put("c", "3")]).unwrap();
        drop(s);
        let s = Store::open(d.path()).unwrap();
        assert_eq!((s.seq(), s.get("c")), (2, Some(&b"3"[..])));
        assert!(s.recovered().is_none());
    }

    #[test]
    fn a_record_that_does_not_chain_ends_the_log() {
        let d = tmp();
        {
            let mut s = Store::open(d.path()).unwrap();
            s.commit(None, vec![Op::put("a", "1")]).unwrap();
            s.commit(None, vec![Op::put("b", "2")]).unwrap();
        }
        let log = d.path().join(LOG);
        let mut data = std::fs::read(&log).unwrap();
        let last = data.len() - 1;
        data[last] ^= 1;
        std::fs::write(&log, data).unwrap();
        let s = Store::open(d.path()).unwrap();
        assert_eq!(s.seq(), 1);
        assert_eq!(s.get("b"), None);
        assert!(s.recovered().unwrap().contains("doesn't chain"));
    }

    #[test]
    fn compaction_keeps_the_state_and_the_chain() {
        let d = tmp();
        let hash;
        {
            let mut s = Store::open(d.path()).unwrap();
            s.set_compact_bytes(200);
            for i in 0..50 {
                s.commit(None, vec![Op::put(format!("k{i}"), vec![i as u8; 20])])
                    .unwrap();
            }
            assert!(s.log_bytes < 400, "the log was compacted");
            hash = s.hash();
        }
        let s = Store::open(d.path()).unwrap();
        assert_eq!((s.seq(), s.hash(), s.len()), (50, hash, 50));
        assert_eq!(s.get("k49"), Some(&[49u8; 20][..]));
    }

    #[test]
    fn records_left_in_the_log_after_a_snapshot_are_skipped() {
        let d = tmp();
        {
            let mut s = Store::open(d.path()).unwrap();
            s.commit(None, vec![Op::put("a", "1")]).unwrap();
            s.commit(None, vec![Op::put("b", "2")]).unwrap();
        }
        let log = std::fs::read(d.path().join(LOG)).unwrap();
        {
            let mut s = Store::open(d.path()).unwrap();
            s.compact().unwrap();
        }
        std::fs::write(d.path().join(LOG), log).unwrap();
        let mut s = Store::open(d.path()).unwrap();
        assert_eq!(s.seq(), 2);
        assert!(s.recovered().is_none());
        s.commit(None, vec![Op::put("c", "3")]).unwrap();
        assert_eq!(s.seq(), 3);
    }

    #[test]
    fn catch_up_sends_only_what_a_replica_lacks() {
        let d = tmp();
        let mut s = Store::open(d.path()).unwrap();
        let r1 = s.commit(None, vec![Op::put("a", "1")]).unwrap();
        s.commit(None, vec![Op::put("b", "2")]).unwrap();
        s.commit(None, vec![Op::put("c", "3")]).unwrap();
        match s.catch_up(1, &r1.hash) {
            CatchUp::Tail(rs) => assert_eq!(rs.iter().map(|r| r.seq).collect::<Vec<_>>(), [2, 3]),
            other => panic!("{other:?}"),
        }
        match s.catch_up(0, &GENESIS) {
            CatchUp::Tail(rs) => assert_eq!(rs.len(), 3),
            other => panic!("{other:?}"),
        }
        assert!(matches!(s.catch_up(1, &[9; 32]), CatchUp::Snapshot));
        assert!(matches!(s.catch_up(7, &[9; 32]), CatchUp::Snapshot));
        s.compact().unwrap();
        assert!(matches!(s.catch_up(1, &r1.hash), CatchUp::Snapshot));
        assert!(matches!(s.catch_up(3, &s.hash()), CatchUp::Tail(ref v) if v.is_empty()));
    }

    #[test]
    fn a_replica_rejects_records_out_of_order() {
        let (a, b) = (tmp(), tmp());
        let mut leader = Store::open(a.path()).unwrap();
        let mut replica = Store::open(b.path()).unwrap();
        let r1 = leader.commit(None, vec![Op::put("a", "1")]).unwrap();
        let r2 = leader.commit(None, vec![Op::put("b", "2")]).unwrap();
        assert!(replica.apply(r2.clone()).is_err());
        replica.apply(r1).unwrap();
        replica.apply(r2).unwrap();
        assert_eq!(replica.hash(), leader.hash());
    }

    #[test]
    fn scan_returns_keys_with_the_prefix() {
        let d = tmp();
        let mut s = Store::open(d.path()).unwrap();
        s.commit(
            None,
            vec![
                Op::put("live:a", "1"),
                Op::put("live:b", "2"),
                Op::put("livex", "3"),
                Op::put("other", "4"),
            ],
        )
        .unwrap();
        let keys: Vec<String> = s.scan("live:").into_iter().map(|(k, _)| k).collect();
        assert_eq!(keys, ["live:a", "live:b"]);
    }
}
