//! A node: one user's running copy of the cache, as the session's creator or as a joiner.
//!
//! The creator orders every write. A joiner sends its writes to the creator and applies the
//! records that come back, so both copies hold the same records in the same order. Every node
//! listens for connections, so that a joiner can take over when the creator goes away.
use crate::codec::Hash;
use crate::door::{self, Door, Hub, Route, View};
use crate::portmap::{self, Router, Scope};
use crate::secure::{self, Ephemeral, Opener, Sealer, Side, Undecryptable};
use crate::store::{CatchUp, Op, Record, Store};
use crate::ticket::{self, Key, Ticket};
use crate::wire::{
    read_msg, write_msg, Expect, Msg, Outcome, Peer, SessionInfo, HANDSHAKE_FRAME, MAX_FRAME,
    PROTOCOL,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::{BufReader, BufWriter, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const NODE_FILE: &str = "node.json";
const STAGGER: Duration = Duration::from_millis(250);

#[derive(Clone, Debug)]
pub struct Options {
    pub name: String,
    pub listen: String,
    pub advertise: Option<String>,
    pub port_mapping: Option<portmap::Config>,
    pub label: String,
    pub grace: Duration,
    pub heartbeat: Duration,
    pub timeout: Duration,
    pub write_timeout: Duration,
    pub registry: Option<PathBuf>,
    pub hub: Option<Hub>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            name: std::env::var("USER").unwrap_or_else(|_| "user".into()),
            listen: "127.0.0.1:0".into(),
            advertise: None,
            port_mapping: None,
            label: String::new(),
            grace: Duration::from_secs(10),
            heartbeat: Duration::from_secs(2),
            timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(60),
            registry: None,
            hub: None,
        }
    }
}

impl Options {
    pub fn named(name: impl Into<String>) -> Options {
        Options {
            name: name.into(),
            ..Options::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    PeerJoined(Peer),
    PeerLeft(Peer),
    CreatorLost { creator: String },
    Reconnected { creator: String },
    CreatorLeft { creator: String },
    CreatorChanged { session: SessionInfo },
    TookOver { session: SessionInfo },
    Recovered { detail: String },
    Router(Router),
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Event::PeerJoined(p) => write!(f, "{} joined the cache session.", p.name),
            Event::PeerLeft(p) => write!(f, "{} left the cache session.", p.name),
            Event::CreatorLost { creator } => write!(
                f,
                "The connection to {creator}, who hosts the cache session, was lost. \
                 Trying to reconnect."
            ),
            Event::Reconnected { creator } => write!(f, "Reconnected to {creator}."),
            Event::CreatorLeft { creator } => {
                write!(f, "{creator}, who hosted the cache session, left.")
            }
            Event::CreatorChanged { session } => write!(
                f,
                "{} now hosts the cache session, which continues from record {}.",
                session.creator, session.start_seq
            ),
            Event::TookOver { session } => write!(
                f,
                "You now host the cache session, which continues from record {}.",
                session.start_seq
            ),
            Event::Recovered { detail } => write!(f, "The cache was repaired: {detail}."),
            Event::Router(r) => write!(f, "{r}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Creator,
    Joiner,
    Reconnecting,
    Stopped,
}

#[derive(Clone, Debug)]
pub struct Status {
    pub role: Role,
    pub session: SessionInfo,
    pub seq: u64,
    pub entries: usize,
    pub id: String,
    pub addrs: Vec<String>,
    pub router: Router,
    pub creator: Option<Peer>,
    pub peers: Vec<Peer>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub connections: u64,
    pub records_received: u64,
    pub snapshots_received: u64,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    #[serde(default)]
    id: String,
    name: String,
    creator: bool,
    session: SessionInfo,
    key: String,
    listen: String,
    #[serde(default)]
    front_door: bool,
    #[serde(default)]
    addrs: Vec<String>,
    creator_peer: Option<Peer>,
    peers: Vec<Peer>,
    known: Vec<Peer>,
}

struct Link {
    tx: Sender<Msg>,
    stream: TcpStream,
    writer_done: Receiver<()>,
    reader_done: Receiver<()>,
}

impl Link {
    fn close(self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    fn bye(self, msg: Msg) -> Closing {
        let _ = self.tx.send(msg);
        Closing {
            stream: self.stream,
            writer_done: self.writer_done,
            reader_done: self.reader_done,
        }
    }
}

struct Closing {
    stream: TcpStream,
    writer_done: Receiver<()>,
    reader_done: Receiver<()>,
}

impl Closing {
    fn wait(self, deadline: Instant) {
        let left = || deadline.saturating_duration_since(Instant::now());
        let _ = self.writer_done.recv_timeout(left());
        let _ = self.reader_done.recv_timeout(left());
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

struct Follower {
    id: u64,
    peer: Peer,
    link: Link,
}

struct Pending {
    tag: Hash,
    conds: Vec<Expect>,
    ops: Vec<Op>,
    done: Option<std::result::Result<Outcome, String>>,
}

struct State {
    store: Store,
    session: SessionInfo,
    role: Role,
    epoch: u64,
    creator: Option<Peer>,
    peers: Vec<Peer>,
    known: Vec<Peer>,
    followers: Vec<Follower>,
    upstream: Option<Link>,
    pending: BTreeMap<u64, Pending>,
    next_req: u64,
    next_conn: u64,
    events: VecDeque<Event>,
    stats: Stats,
    persist: bool,
    router: Router,
    public: Option<String>,
    base: Vec<String>,
}

struct Inner {
    dir: PathBuf,
    opts: Options,
    id: String,
    local: SocketAddr,
    listen: String,
    door: Option<(Arc<Door>, u64)>,
    route: Route,
    key: Key,
    state: Mutex<State>,
    cv: Condvar,
    stopped: AtomicBool,
    listeners: Mutex<Vec<JoinHandle<()>>>,
    mapper: Mutex<Option<(Sender<bool>, Receiver<()>)>>,
}

struct Init {
    session: SessionInfo,
    role: Role,
    creator: Option<Peer>,
    peers: Vec<Peer>,
    known: Vec<Peer>,
    persist: bool,
}

struct Incoming {
    reader: BufReader<TcpStream>,
    open: Opener,
}

impl Incoming {
    fn read(&mut self, max: usize) -> Result<Msg> {
        self.open.read(&mut self.reader, max)
    }
}

type Upstream = (Incoming, Sender<()>);

enum End {
    Bye(Option<Peer>),
    Lost,
    Stopped,
}

#[derive(Clone)]
pub struct Node {
    handle: Arc<Handle>,
}

struct Handle {
    inner: Arc<Inner>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.inner.shutdown(true);
    }
}

impl Node {
    pub fn create(dir: impl AsRef<Path>, opts: Options) -> Result<Node> {
        let dir = dir.as_ref();
        let store = Store::open(dir)?;
        let (key, session, known, id) = match load(dir)? {
            Some(prev) => {
                let mut ancestors = prev.session.ancestors.clone();
                ancestors.push(prev.session.id.clone());
                let label = if opts.label.is_empty() {
                    prev.session.label.clone()
                } else {
                    opts.label.clone()
                };
                let session = SessionInfo {
                    id: new_id(),
                    ancestors,
                    start_seq: store.seq(),
                    creator: opts.name.clone(),
                    label,
                };
                (Key::from_hex(&prev.key)?, session, prev.known, prev.id)
            }
            None => {
                let session = SessionInfo {
                    id: new_id(),
                    ancestors: vec![],
                    start_seq: store.seq(),
                    creator: opts.name.clone(),
                    label: opts.label.clone(),
                };
                (Key::generate()?, session, vec![], String::new())
            }
        };
        let net = Net::open(&opts.listen, &opts, door::fixed_port(&opts.listen))?;
        let init = Init {
            session,
            role: Role::Creator,
            creator: None,
            peers: vec![],
            known,
            persist: true,
        };
        Ok(Node::wrap(Inner::start(
            dir, opts, store, key, id, net, init,
        )?))
    }

    pub fn join(dir: impl AsRef<Path>, ticket: &str, opts: Options) -> Result<Node> {
        let t: Ticket = ticket.parse()?;
        let dir = dir.as_ref();
        let store = Store::open(dir)?;
        let id = load(dir).ok().flatten().map(|s| s.id).unwrap_or_default();
        let net = Net::open(&opts.listen, &opts, door::fixed_port(&opts.listen))?;
        let host = Peer {
            id: t.host.clone(),
            name: String::new(),
            addrs: t.addrs.clone(),
        };
        let init = Init {
            session: SessionInfo {
                id: t.session.clone(),
                ancestors: vec![],
                start_seq: 0,
                creator: String::new(),
                label: String::new(),
            },
            role: Role::Reconnecting,
            creator: Some(host.clone()),
            peers: vec![],
            known: vec![],
            persist: false,
        };
        let inner = Inner::start(dir, opts, store, t.key, id, net, init)?;
        let node = Node::wrap(inner.clone());
        let me = inner.me(&inner.lock());
        let (d, addr) = dial_any(&inner.key, &me, &host, &inner.opts)?;
        if !d.creator {
            bail!(
                "{addr} takes part in session {} but does not host it",
                d.session.id
            );
        }
        if !d.session.continues(&t.session) {
            bail!(
                "{addr} hosts session {}, which does not continue session {}",
                d.session.id,
                t.session
            );
        }
        let conn = inner.follow(d, 0, &addr)?;
        spawn_follow(&inner, 0, Some(conn))?;
        Ok(node)
    }

    pub fn resume(dir: impl AsRef<Path>, opts: Options) -> Result<Node> {
        let dir = dir.as_ref();
        let saved = load(dir)?
            .with_context(|| format!("no cache session was started in {}", dir.display()))?;
        let key = Key::from_hex(&saved.key)?;
        let store = Store::open(dir)?;
        let net = if door::fixed_port(&opts.listen) {
            Net::open(&opts.listen, &opts, true)?
        } else {
            let listen = resume_address(&saved.listen, &opts.listen);
            match Net::open(&listen, &opts, saved.front_door) {
                Ok(net) => net,
                Err(_) if !saved.front_door => Net::open(&opts.listen, &opts, false)?,
                Err(e) => return Err(e),
            }
        };
        let id = if saved.id.is_empty() {
            new_id()
        } else {
            saved.id.clone()
        };
        if saved.creator {
            let me = Peer {
                id: id.clone(),
                name: opts.name.clone(),
                addrs: net.addrs(&opts)?,
            };
            let mut behind = vec![];
            for p in &saved.known {
                if p.id == id {
                    continue;
                }
                let Ok((d, addr)) = dial_any(&key, &me, p, &opts) else {
                    continue;
                };
                if !d.creator || d.session.id == saved.session.id {
                    continue;
                }
                if saved.session.continues(&d.session.id) {
                    behind.push(p.clone());
                    continue;
                }
                if !d.session.continues(&saved.session.id) {
                    continue;
                }
                let init = Init {
                    session: saved.session.clone(),
                    role: Role::Reconnecting,
                    creator: None,
                    peers: vec![],
                    known: saved.known.clone(),
                    persist: true,
                };
                let inner = Inner::start(dir, opts, store, key, id, net, init)?;
                let node = Node::wrap(inner.clone());
                let session = d.session.clone();
                let conn = inner.follow(d, 0, &addr)?;
                inner.push_event(Event::CreatorChanged { session });
                spawn_follow(&inner, 0, Some(conn))?;
                return Ok(node);
            }
            let session = saved.session.clone();
            let init = Init {
                session: saved.session,
                role: Role::Creator,
                creator: None,
                peers: vec![],
                known: saved.known,
                persist: true,
            };
            let inner = Inner::start(dir, opts, store, key, id, net, init)?;
            let me = inner.me(&inner.lock());
            for target in behind {
                let Ok((mut d, _)) = dial_any(&inner.key, &me, &target, &inner.opts) else {
                    continue;
                };
                if d.creator && d.session.id != session.id && session.continues(&d.session.id) {
                    let _ = d.seal.write(
                        &mut &d.stream,
                        &Msg::Successor {
                            session: session.clone(),
                        },
                    );
                }
            }
            return Ok(Node::wrap(inner));
        }
        let mut targets: Vec<Peer> = saved.creator_peer.iter().cloned().collect();
        let creator_id = saved.creator_peer.as_ref().map(|c| c.id.clone());
        let init = Init {
            session: saved.session,
            role: Role::Reconnecting,
            creator: saved.creator_peer,
            peers: saved.peers,
            known: saved.known.clone(),
            persist: true,
        };
        let inner = Inner::start(dir, opts, store, key, id, net, init)?;
        let node = Node::wrap(inner.clone());
        for p in &saved.known {
            if p.id != inner.id && Some(&p.id) != creator_id.as_ref() {
                targets.push(p.clone());
            }
        }
        let conn = inner.reconnect(0, &targets);
        spawn_follow(&inner, 0, conn)?;
        Ok(node)
    }

    pub fn exists(dir: impl AsRef<Path>) -> bool {
        dir.as_ref().join(NODE_FILE).is_file()
    }

    pub fn probe(ticket: &str, opts: &Options) -> Result<(SessionInfo, bool)> {
        let t: Ticket = ticket.parse()?;
        let me = Peer {
            id: String::new(),
            name: opts.name.clone(),
            addrs: vec![],
        };
        let host = Peer {
            id: t.host,
            name: String::new(),
            addrs: t.addrs,
        };
        let (d, _) = dial_any(&t.key, &me, &host, opts)?;
        Ok((d.session, d.creator))
    }

    fn wrap(inner: Arc<Inner>) -> Node {
        Node {
            handle: Arc::new(Handle { inner }),
        }
    }

    fn inner(&self) -> &Arc<Inner> {
        &self.handle.inner
    }

    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner().lock().store.get(key).map(<[u8]>::to_vec)
    }

    pub fn scan(&self, prefix: &str) -> Vec<(String, Vec<u8>)> {
        self.inner().lock().store.scan(prefix)
    }

    pub fn seq(&self) -> u64 {
        self.inner().lock().store.seq()
    }

    pub fn write(&self, conds: Vec<Expect>, ops: Vec<Op>) -> Result<Outcome> {
        self.write_within(conds, ops, self.inner().opts.write_timeout)
    }

    fn write_within(&self, conds: Vec<Expect>, ops: Vec<Op>, timeout: Duration) -> Result<Outcome> {
        let inner = self.inner();
        let deadline = Instant::now() + timeout;
        let mut st = inner.lock();
        match st.role {
            Role::Stopped => bail!("the cache has been closed"),
            Role::Creator => return inner.commit_local(&mut st, None, &conds, ops),
            Role::Joiner | Role::Reconnecting => {}
        }
        let req = st.next_req;
        st.next_req += 1;
        let tag = ticket::random()?;
        if let Some(up) = &st.upstream {
            let _ = up.tx.send(Msg::Write {
                req,
                tag,
                conds: conds.clone(),
                ops: ops.clone(),
            });
        }
        st.pending.insert(
            req,
            Pending {
                tag,
                conds,
                ops,
                done: None,
            },
        );
        loop {
            if let Some(done) = st.pending.get(&req).and_then(|p| p.done.clone()) {
                st.pending.remove(&req);
                return done.map_err(anyhow::Error::msg);
            }
            let now = Instant::now();
            if now >= deadline {
                st.pending.remove(&req);
                bail!(
                    "the session's creator did not answer within {:.1}s",
                    timeout.as_secs_f64()
                );
            }
            st = inner
                .cv
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    pub fn sync(&self, timeout: Duration) -> Result<u64> {
        if self.status().role == Role::Joiner {
            self.write_within(vec![], vec![], timeout)?;
        }
        Ok(self.seq())
    }

    pub fn put(&self, key: impl Into<String>, value: impl Into<Vec<u8>>) -> Result<u64> {
        committed(self.write(vec![], vec![Op::put(key, value)])?)
    }

    pub fn delete(&self, key: impl Into<String>) -> Result<u64> {
        committed(self.write(vec![], vec![Op::delete(key)])?)
    }

    pub fn put_if_absent(&self, key: impl Into<String>, value: impl Into<Vec<u8>>) -> Result<bool> {
        let key = key.into();
        let outcome = self.write(vec![Expect::absent(key.clone())], vec![Op::put(key, value)])?;
        Ok(matches!(outcome, Outcome::Committed(_)))
    }

    pub fn compare_and_swap(
        &self,
        key: impl Into<String>,
        expected: Option<&[u8]>,
        new: Option<Vec<u8>>,
    ) -> Result<bool> {
        let key = key.into();
        let cond = Expect {
            key: key.clone(),
            value: expected.map(<[u8]>::to_vec),
        };
        let op = match new {
            Some(v) => Op::put(key, v),
            None => Op::delete(key),
        };
        Ok(matches!(
            self.write(vec![cond], vec![op])?,
            Outcome::Committed(_)
        ))
    }

    pub fn compact(&self) -> Result<()> {
        self.inner().lock().store.compact()
    }

    pub fn wait_for_change(&self, seq: u64, timeout: Duration) -> u64 {
        let inner = self.inner();
        let deadline = Instant::now() + timeout;
        let mut st = inner.lock();
        loop {
            let now = Instant::now();
            if st.store.seq() != seq
                || !st.events.is_empty()
                || st.role == Role::Stopped
                || now >= deadline
            {
                return st.store.seq();
            }
            st = inner
                .cv
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    pub fn events(&self) -> Vec<Event> {
        self.inner().lock().events.drain(..).collect()
    }

    pub fn status(&self) -> Status {
        let inner = self.inner();
        let st = inner.lock();
        Status {
            role: st.role,
            session: st.session.clone(),
            seq: st.store.seq(),
            entries: st.store.len(),
            id: inner.id.clone(),
            addrs: inner.addrs(&st),
            router: st.router.clone(),
            creator: st.creator.clone(),
            peers: st.peers.clone(),
        }
    }

    pub fn stats(&self) -> Stats {
        self.inner().lock().stats
    }

    pub fn session(&self) -> SessionInfo {
        self.inner().lock().session.clone()
    }

    pub fn is_creator(&self) -> bool {
        self.inner().lock().role == Role::Creator
    }

    pub fn addr(&self) -> String {
        self.addrs().into_iter().next().unwrap_or_default()
    }

    pub fn addrs(&self) -> Vec<String> {
        let inner = self.inner();
        inner.addrs(&inner.lock())
    }

    pub fn router(&self) -> Router {
        self.inner().lock().router.clone()
    }

    pub fn id(&self) -> &str {
        &self.inner().id
    }

    pub fn dir(&self) -> &Path {
        &self.inner().dir
    }

    pub fn ticket(&self) -> String {
        let inner = self.inner();
        let wait = inner
            .opts
            .port_mapping
            .as_ref()
            .map_or(Duration::ZERO, |c| c.timeout * 3 + Duration::from_secs(1));
        let deadline = Instant::now() + wait;
        let mut st = inner.lock();
        while st.router == Router::Asking && st.role == Role::Creator {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            st = inner
                .cv
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        let (addrs, host) = match (&st.role, &st.creator) {
            (Role::Creator, _) => (inner.addrs(&st), inner.id.clone()),
            (_, Some(c)) if !c.addrs.is_empty() => (c.addrs.clone(), c.id.clone()),
            _ => (inner.addrs(&st), inner.id.clone()),
        };
        Ticket {
            addrs,
            session: st.session.id.clone(),
            host,
            key: inner.key,
        }
        .to_string()
    }

    pub fn take_over(&self) -> Result<SessionInfo> {
        let inner = self.inner();
        let mut st = inner.lock();
        match st.role {
            Role::Creator => bail!("this node already hosts the session"),
            Role::Stopped => bail!("the cache has been closed"),
            Role::Joiner | Role::Reconnecting => Ok(inner.take_over_locked(&mut st)),
        }
    }

    pub fn leave(&self) {
        self.inner().shutdown(true);
    }

    #[doc(hidden)]
    pub fn crash(&self) {
        self.inner().shutdown(false);
    }
}

fn committed(outcome: Outcome) -> Result<u64> {
    match outcome {
        Outcome::Committed(seq) => Ok(seq),
        Outcome::Conflict { key } => bail!("the write to {key} conflicted"),
    }
}

impl Inner {
    fn start(
        dir: &Path,
        opts: Options,
        store: Store,
        key: Key,
        id: String,
        mut net: Net,
        init: Init,
    ) -> Result<Arc<Inner>> {
        let locals = net
            .listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect::<std::io::Result<Vec<_>>>()?;
        let local = locals[0];
        let (base, router, mapping, listen) = match &net.door {
            Some((d, _)) => {
                let v = d.view();
                let reason = "the shared port's holder asks it".to_string();
                (v.base, v.router, Err(reason), d.listen.clone())
            }
            None => {
                let mapping = port_mapping(&opts, local);
                let router = match &mapping {
                    Ok(_) => Router::Asking,
                    Err(reason) => Router::NotAsked(reason.clone()),
                };
                (
                    collect_addrs(&opts, &locals),
                    router,
                    mapping,
                    local.to_string(),
                )
            }
        };
        let public = forwarded(&router);
        let id = if id.is_empty() { new_id() } else { id };
        let route = door::route(&key, &id);
        let listeners = std::mem::take(&mut net.listeners);
        let door = net.door.take();
        let mut events = VecDeque::new();
        if let Some(detail) = store.recovered() {
            events.push_back(Event::Recovered {
                detail: detail.to_string(),
            });
        }
        let inner = Arc::new(Inner {
            dir: dir.to_path_buf(),
            opts,
            id,
            local,
            listen,
            door,
            route,
            key,
            state: Mutex::new(State {
                store,
                session: init.session,
                role: init.role,
                epoch: 0,
                creator: init.creator,
                peers: init.peers,
                known: init.known,
                followers: vec![],
                upstream: None,
                pending: BTreeMap::new(),
                next_req: 0,
                next_conn: 0,
                events,
                stats: Stats::default(),
                persist: init.persist,
                router,
                public,
                base,
            }),
            cv: Condvar::new(),
            stopped: AtomicBool::new(false),
            listeners: Mutex::new(vec![]),
            mapper: Mutex::new(None),
        });
        if let Err(e) = inner.serve_on(listeners, mapping) {
            inner.shutdown(true);
            return Err(e);
        }
        Ok(inner)
    }

    fn serve_on(
        self: &Arc<Self>,
        listeners: Vec<TcpListener>,
        mapping: std::result::Result<(portmap::Config, u16), String>,
    ) -> Result<()> {
        let inner = self;
        inner.save(&inner.lock())?;
        for listener in listeners {
            let l = inner.clone();
            let handle = thread::Builder::new()
                .name("rsr-kvc listen".into())
                .spawn(move || l.listen(listener))?;
            inner
                .listeners
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(handle);
        }
        if let Some((d, sub)) = &inner.door {
            d.registry.put(&inner.route, inner.local)?;
            let weak = Arc::downgrade(inner);
            d.set_subscriber(
                *sub,
                Arc::new(move |v: &View| {
                    if let Some(i) = weak.upgrade() {
                        i.on_net(Some(v.base.clone()), v.router.clone());
                    }
                }),
            );
            let v = d.view();
            inner.on_net(Some(v.base), v.router);
        }
        if let Ok((cfg, port)) = mapping {
            let (stop, stopped) = mpsc::channel();
            let (done, finished) = mpsc::channel::<()>();
            let weak: Weak<Inner> = Arc::downgrade(inner);
            thread::Builder::new()
                .name("rsr-kvc router".into())
                .spawn(move || {
                    portmap::keep(&cfg, port, &stopped, |r| {
                        if let Some(inner) = weak.upgrade() {
                            inner.on_router(r);
                        }
                    });
                    drop(done);
                })?;
            *inner.mapper.lock().unwrap_or_else(|e| e.into_inner()) = Some((stop, finished));
        }
        Ok(())
    }

    fn addrs(&self, st: &State) -> Vec<String> {
        let mut addrs = st.base.clone();
        if let Some(p) = &st.public {
            if !addrs.contains(p) {
                addrs.push(p.clone());
            }
        }
        addrs
    }

    fn me(&self, st: &State) -> Peer {
        Peer {
            id: self.id.clone(),
            name: self.opts.name.clone(),
            addrs: self.addrs(st),
        }
    }

    fn on_router(&self, r: Router) {
        self.on_net(None, r);
    }

    fn on_net(&self, base: Option<Vec<String>>, r: Router) {
        let mut st = self.lock();
        if st.role == Role::Stopped {
            return;
        }
        let public = forwarded(&r);
        let first = st.router == Router::Asking;
        let changed =
            public != st.public || std::mem::discriminant(&st.router) != std::mem::discriminant(&r);
        st.router = r.clone();
        let moved = base.as_ref().is_some_and(|b| *b != st.base);
        if let Some(b) = base {
            st.base = b;
        }
        if public != st.public || moved {
            st.public = public;
            let msg = Msg::Addrs(self.addrs(&st));
            if let Some(up) = &st.upstream {
                let _ = up.tx.send(msg.clone());
            }
            for f in &st.followers {
                let _ = f.link.tx.send(msg.clone());
            }
            let _ = self.save(&st);
        }
        if changed && !first {
            st.events.push_back(Event::Router(r));
        }
        self.cv.notify_all();
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn push_event(&self, e: Event) {
        self.lock().events.push_back(e);
        self.cv.notify_all();
    }

    fn save(&self, st: &State) -> Result<()> {
        if !st.persist {
            return Ok(());
        }
        let saved = Saved {
            id: self.id.clone(),
            name: self.opts.name.clone(),
            creator: st.role == Role::Creator,
            session: st.session.clone(),
            key: self.key.to_hex(),
            listen: self.listen.clone(),
            front_door: self.door.is_some(),
            addrs: self.addrs(st),
            creator_peer: st.creator.clone(),
            peers: st.peers.clone(),
            known: st.known.clone(),
        };
        let json = serde_json::to_vec_pretty(&saved)?;
        let tmp = self.dir.join(format!("{NODE_FILE}.tmp"));
        write_private(&tmp, &json)?;
        std::fs::rename(&tmp, self.dir.join(NODE_FILE))?;
        Ok(())
    }

    fn listen(self: Arc<Self>, listener: TcpListener) {
        if listener.set_nonblocking(true).is_err() {
            return;
        }
        while !self.stopped.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let inner = self.clone();
                    let _ = thread::Builder::new()
                        .name("rsr-kvc peer".into())
                        .spawn(move || {
                            let _ = inner.serve(stream);
                        });
                }
                Err(_) => thread::sleep(Duration::from_millis(25)),
            }
        }
    }

    fn serve(self: Arc<Self>, stream: TcpStream) -> Result<()> {
        stream.set_nonblocking(false)?;
        prepare(&stream, &self.opts)?;
        let route = door::read_preamble(&mut &stream)?;
        if route != self.route && route != door::ANY {
            door::refuse(&stream);
            return Ok(());
        }
        let mut r = BufReader::new(stream.try_clone()?);
        let mut w = &stream;
        let mine = Ephemeral::generate()?;
        write_msg(
            &mut w,
            &Msg::Challenge {
                proto: PROTOCOL,
                nonce: mine.nonce,
                public: mine.public,
            },
        )?;
        let Msg::Hello {
            proto,
            nonce: their_nonce,
            public: their_public,
        } = read_msg(&mut r, HANDSHAKE_FRAME)?
        else {
            bail!("expected Hello");
        };
        if proto != PROTOCOL {
            bail!("the dialer speaks protocol {proto}, not {PROTOCOL}");
        }
        let (mut seal, open) = secure::derive(
            &self.key,
            Side::Listener,
            mine,
            &their_nonce,
            &their_public,
            &route,
        )?;
        let mut incoming = Incoming { reader: r, open };
        let identify = match incoming.read(HANDSHAKE_FRAME) {
            Ok(msg) => msg,
            Err(e) => {
                let _ = seal.write(
                    &mut w,
                    &Msg::Refused {
                        reason: "the session key does not match".into(),
                    },
                );
                return Err(e);
            }
        };
        let Msg::Identify { peer } = identify else {
            bail!("expected Identify");
        };
        let (session, creator, host) = {
            let st = self.lock();
            (st.session.clone(), st.role == Role::Creator, self.me(&st))
        };
        seal.write(
            &mut w,
            &Msg::Welcome {
                session,
                creator,
                host,
            },
        )?;
        let (seq, hash) = match incoming.read(HANDSHAKE_FRAME)? {
            Msg::Follow { seq, hash } => (seq, hash),
            Msg::Successor { session } => {
                self.defer_to(peer, &session);
                return Ok(());
            }
            _ => return Ok(()),
        };
        let (alive, reader_done) = mpsc::channel::<()>();
        let id = {
            let mut st = self.lock();
            if st.role != Role::Creator {
                drop(st);
                let _ = seal.write(
                    &mut w,
                    &Msg::Refused {
                        reason: "this node does not host the session now".into(),
                    },
                );
                return Ok(());
            }
            let (tx, rx) = mpsc::channel();
            match st.store.catch_up(seq, &hash) {
                CatchUp::Tail(recs) => {
                    for rec in recs {
                        let _ = tx.send(Msg::Record(rec));
                    }
                }
                CatchUp::Snapshot => {
                    let _ = tx.send(Msg::SnapshotBegin {
                        seq: st.store.seq(),
                        hash: st.store.hash(),
                        count: st.store.len() as u64,
                    });
                    for (key, value) in st.store.map() {
                        let _ = tx.send(Msg::Entry {
                            key: key.clone(),
                            value: value.clone(),
                        });
                    }
                    let _ = tx.send(Msg::SnapshotEnd);
                }
            }
            let _ = tx.send(Msg::CaughtUp);
            let id = st.next_conn;
            st.next_conn += 1;
            let link = Link {
                tx,
                stream: stream.try_clone()?,
                writer_done: spawn_writer(stream.try_clone()?, seal, rx, self.opts.heartbeat),
                reader_done,
            };
            match st.followers.iter().position(|f| f.peer.id == peer.id) {
                Some(i) => st.followers.remove(i).link.close(),
                None => st.events.push_back(Event::PeerJoined(peer.clone())),
            }
            st.followers.push(Follower {
                id,
                peer: peer.clone(),
                link,
            });
            remember(&mut st.known, &peer, &self.id);
            self.publish_peers(&mut st);
            let _ = self.save(&st);
            self.cv.notify_all();
            id
        };
        while let Ok(msg) = incoming.read(MAX_FRAME) {
            let mut st = self.lock();
            if st.role != Role::Creator {
                continue;
            }
            match msg {
                Msg::Write {
                    req,
                    tag,
                    conds,
                    ops,
                } => {
                    let Ok(outcome) = self.commit_local(&mut st, Some(tag), &conds, ops) else {
                        break;
                    };
                    if let Some(f) = st.followers.iter().find(|f| f.id == id) {
                        let _ = f.link.tx.send(Msg::Ack { req, outcome });
                    }
                }
                Msg::Addrs(addrs) => {
                    let updated = st.followers.iter_mut().find(|f| f.id == id).map(|f| {
                        f.peer.addrs = addrs;
                        f.peer.clone()
                    });
                    if let Some(p) = updated {
                        remember(&mut st.known, &p, &self.id);
                        self.publish_peers(&mut st);
                        let _ = self.save(&st);
                    }
                }
                Msg::Ping => {}
                _ => break,
            }
        }
        let mut st = self.lock();
        if let Some(i) = st.followers.iter().position(|f| f.id == id) {
            let f = st.followers.remove(i);
            f.link.close();
            st.events.push_back(Event::PeerLeft(f.peer));
            self.publish_peers(&mut st);
            let _ = self.save(&st);
            self.cv.notify_all();
        }
        drop(st);
        drop(alive);
        Ok(())
    }

    fn defer_to(self: &Arc<Self>, peer: Peer, session: &SessionInfo) {
        let epoch = {
            let mut st = self.lock();
            if st.role != Role::Creator
                || session.id == st.session.id
                || !session.continues(&st.session.id)
            {
                return;
            }
            st.epoch += 1;
            let successor = Some(peer.clone());
            for f in st.followers.drain(..) {
                drop(f.link.bye(Msg::Bye {
                    successor: successor.clone(),
                }));
            }
            st.peers.clear();
            st.role = Role::Reconnecting;
            st.creator = Some(peer.clone());
            let _ = self.save(&st);
            self.cv.notify_all();
            st.epoch
        };
        let inner = self.clone();
        let _ = thread::Builder::new()
            .name("rsr-kvc follow".into())
            .spawn(move || {
                let conn = inner.reconnect(epoch, &[peer]);
                inner.follow_loop(epoch, conn);
            });
    }

    fn publish_peers(&self, st: &mut State) {
        st.peers = st.followers.iter().map(|f| f.peer.clone()).collect();
        let msg = Msg::Peers(st.peers.clone());
        for f in &st.followers {
            let _ = f.link.tx.send(msg.clone());
        }
    }

    fn commit_local(
        &self,
        st: &mut State,
        origin: Option<Hash>,
        conds: &[Expect],
        ops: Vec<Op>,
    ) -> Result<Outcome> {
        if let Some(seq) = origin.as_ref().and_then(|t| st.store.find_origin(t)) {
            return Ok(Outcome::Committed(seq));
        }
        for c in conds {
            if st.store.get(&c.key) != c.value.as_deref() {
                return Ok(Outcome::Conflict { key: c.key.clone() });
            }
        }
        if ops.is_empty() {
            return Ok(Outcome::Committed(st.store.seq()));
        }
        let rec = st.store.commit(origin, ops)?;
        let seq = rec.seq;
        let msg = Msg::Record(rec);
        for f in &st.followers {
            let _ = f.link.tx.send(msg.clone());
        }
        self.cv.notify_all();
        Ok(Outcome::Committed(seq))
    }

    fn on_record(&self, st: &mut State, rec: Record) -> Result<()> {
        let (seq, origin) = (rec.seq, rec.origin);
        st.store.apply(rec)?;
        st.stats.records_received += 1;
        if let Some(tag) = origin {
            for p in st.pending.values_mut() {
                if p.tag == tag && p.done.is_none() {
                    p.done = Some(Ok(Outcome::Committed(seq)));
                }
            }
        }
        self.cv.notify_all();
        Ok(())
    }

    fn follow(self: &Arc<Self>, mut d: Dialed, epoch: u64, target: &str) -> Result<Upstream> {
        let (seq, hash) = {
            let st = self.lock();
            if st.epoch != epoch {
                bail!("the node stopped");
            }
            (st.store.seq(), st.store.hash())
        };
        d.seal.write(&mut &d.stream, &Msg::Follow { seq, hash })?;
        let mut snapshot: Option<(u64, Hash, BTreeMap<String, Vec<u8>>)> = None;
        loop {
            match d.incoming.read(MAX_FRAME)? {
                Msg::Record(rec) => {
                    let mut st = self.lock();
                    self.on_record(&mut st, rec)?;
                }
                Msg::SnapshotBegin { seq, hash, .. } => {
                    snapshot = Some((seq, hash, BTreeMap::new()));
                }
                Msg::Entry { key, value } => {
                    snapshot
                        .as_mut()
                        .context("an entry arrived outside a snapshot")?
                        .2
                        .insert(key, value);
                }
                Msg::SnapshotEnd => {
                    let (seq, hash, map) = snapshot
                        .take()
                        .context("a snapshot ended that never began")?;
                    let mut st = self.lock();
                    st.store.reset(seq, hash, map)?;
                    st.stats.snapshots_received += 1;
                    self.cv.notify_all();
                }
                Msg::CaughtUp => break,
                Msg::Ping => {}
                Msg::Refused { reason } => bail!("{target} refused: {reason}"),
                other => bail!("{target} sent {} while this node caught up", other.kind()),
            }
        }
        let mut st = self.lock();
        if st.epoch != epoch {
            bail!("the node stopped");
        }
        let (tx, rx) = mpsc::channel();
        let (alive, reader_done) = mpsc::channel();
        st.upstream = Some(Link {
            tx,
            stream: d.stream.try_clone()?,
            writer_done: spawn_writer(d.stream, d.seal, rx, self.opts.heartbeat),
            reader_done,
        });
        let mut addrs = vec![target.to_string()];
        for a in &d.host.addrs {
            if !addrs.contains(a) {
                addrs.push(a.clone());
            }
        }
        let creator = Peer {
            id: d.host.id.clone(),
            name: d.session.creator.clone(),
            addrs,
        };
        remember(&mut st.known, &creator, &self.id);
        st.creator = Some(creator);
        st.session = d.session;
        st.role = Role::Joiner;
        st.stats.connections += 1;
        st.persist = true;
        self.resend_pending(&mut st);
        let _ = self.save(&st);
        self.cv.notify_all();
        Ok((d.incoming, alive))
    }

    fn resend_pending(&self, st: &mut State) {
        let State {
            store,
            pending,
            upstream,
            ..
        } = st;
        let Some(up) = upstream else { return };
        for (req, p) in pending.iter_mut() {
            if p.done.is_some() {
                continue;
            }
            if let Some(seq) = store.find_origin(&p.tag) {
                p.done = Some(Ok(Outcome::Committed(seq)));
                continue;
            }
            let _ = up.tx.send(Msg::Write {
                req: *req,
                tag: p.tag,
                conds: p.conds.clone(),
                ops: p.ops.clone(),
            });
        }
    }

    fn follow_loop(self: Arc<Self>, epoch: u64, mut conn: Option<Upstream>) {
        let retry =
            (self.opts.grace / 20).clamp(Duration::from_millis(50), Duration::from_millis(500));
        loop {
            let end = match conn.take() {
                Some((reader, alive)) => {
                    let end = self.read_upstream(epoch, reader);
                    drop(alive);
                    end
                }
                None => End::Lost,
            };
            let (targets, deadline) = {
                let mut st = self.lock();
                if st.epoch != epoch || st.role == Role::Stopped {
                    return;
                }
                if let Some(up) = st.upstream.take() {
                    up.close();
                }
                st.role = Role::Reconnecting;
                let creator = st.creator.clone();
                let name = creator.as_ref().map(|c| c.name.clone()).unwrap_or_default();
                let now = Instant::now();
                let plan = match end {
                    End::Stopped => return,
                    End::Bye(successor) => {
                        st.events.push_back(Event::CreatorLeft { creator: name });
                        match successor {
                            Some(p) if p.id != self.id => {
                                Some((vec![p], now + self.opts.grace * 2))
                            }
                            _ => None,
                        }
                    }
                    End::Lost => {
                        st.events.push_back(Event::CreatorLost { creator: name });
                        let me = st
                            .peers
                            .iter()
                            .position(|p| p.id == self.id)
                            .unwrap_or(st.peers.len());
                        let mut targets: Vec<Peer> = creator.into_iter().collect();
                        targets.extend(st.peers[..me].iter().cloned());
                        Some((targets, now + self.opts.grace * (me as u32 + 1)))
                    }
                };
                self.cv.notify_all();
                match plan {
                    Some(plan) => plan,
                    None => {
                        self.take_over_locked(&mut st);
                        return;
                    }
                }
            };
            conn = loop {
                if self.lock().epoch != epoch {
                    return;
                }
                if let Some(c) = self.reconnect(epoch, &targets) {
                    break Some(c);
                }
                if Instant::now() >= deadline {
                    let mut st = self.lock();
                    if st.epoch == epoch && st.role == Role::Reconnecting {
                        self.take_over_locked(&mut st);
                    }
                    return;
                }
                thread::sleep(retry);
            };
        }
    }

    fn reconnect(self: &Arc<Self>, epoch: u64, targets: &[Peer]) -> Option<Upstream> {
        let (mine, me) = {
            let st = self.lock();
            (st.session.id.clone(), self.me(&st))
        };
        for t in targets {
            let Ok((d, addr)) = dial_any(&self.key, &me, t, &self.opts) else {
                continue;
            };
            if !d.creator || !d.session.continues(&mine) {
                continue;
            }
            let session = d.session.clone();
            if let Ok(conn) = self.follow(d, epoch, &addr) {
                self.push_event(if session.id == mine {
                    Event::Reconnected {
                        creator: session.creator,
                    }
                } else {
                    Event::CreatorChanged { session }
                });
                return Some(conn);
            }
        }
        None
    }

    fn read_upstream(&self, epoch: u64, mut r: Incoming) -> End {
        while let Ok(msg) = r.read(MAX_FRAME) {
            let mut st = self.lock();
            if st.epoch != epoch {
                continue;
            }
            match msg {
                Msg::Record(rec) => {
                    if self.on_record(&mut st, rec).is_err() {
                        return End::Lost;
                    }
                }
                Msg::Ack { req, outcome } => {
                    if let Some(p) = st.pending.get_mut(&req) {
                        if p.done.is_none() {
                            p.done = Some(Ok(outcome));
                        }
                    }
                    self.cv.notify_all();
                }
                Msg::Peers(list) => {
                    for p in &list {
                        remember(&mut st.known, p, &self.id);
                    }
                    st.peers = list;
                    let _ = self.save(&st);
                }
                Msg::Addrs(addrs) => {
                    if let Some(c) = st.creator.as_mut() {
                        let mut list: Vec<String> = c.addrs.first().cloned().into_iter().collect();
                        for a in addrs {
                            if !list.contains(&a) {
                                list.push(a);
                            }
                        }
                        c.addrs = list;
                        let c = c.clone();
                        remember(&mut st.known, &c, &self.id);
                    }
                    let _ = self.save(&st);
                }
                Msg::Ping => {}
                Msg::Bye { successor } => return End::Bye(successor),
                _ => return End::Lost,
            }
        }
        if self.lock().epoch != epoch {
            End::Stopped
        } else {
            End::Lost
        }
    }

    fn take_over_locked(&self, st: &mut State) -> SessionInfo {
        st.epoch += 1;
        if let Some(up) = st.upstream.take() {
            drop(up.bye(Msg::Bye { successor: None }));
        }
        let prev = st.session.clone();
        let mut ancestors = prev.ancestors;
        ancestors.push(prev.id);
        st.session = SessionInfo {
            id: new_id(),
            ancestors,
            start_seq: st.store.seq(),
            creator: self.opts.name.clone(),
            label: prev.label,
        };
        st.role = Role::Creator;
        st.creator = None;
        st.peers.clear();
        st.persist = true;
        let waiting: Vec<u64> = st
            .pending
            .iter()
            .filter(|(_, p)| p.done.is_none())
            .map(|(req, _)| *req)
            .collect();
        for req in waiting {
            let p = &st.pending[&req];
            let (tag, conds, ops) = (p.tag, p.conds.clone(), p.ops.clone());
            let done = self
                .commit_local(st, Some(tag), &conds, ops)
                .map_err(|e| format!("{e:#}"));
            if let Some(p) = st.pending.get_mut(&req) {
                p.done = Some(done);
            }
        }
        st.events.push_back(Event::TookOver {
            session: st.session.clone(),
        });
        let _ = self.save(st);
        self.cv.notify_all();
        st.session.clone()
    }

    fn shutdown(&self, graceful: bool) {
        let mut closing = vec![];
        {
            let mut st = self.lock();
            if st.role == Role::Stopped {
                return;
            }
            let _ = self.save(&st);
            let successor = match st.role {
                Role::Creator => st.followers.first().map(|f| f.peer.clone()),
                _ => None,
            };
            st.epoch += 1;
            st.role = Role::Stopped;
            self.stopped.store(true, Ordering::SeqCst);
            let mut links: Vec<Link> = st.followers.drain(..).map(|f| f.link).collect();
            links.extend(st.upstream.take());
            for link in links {
                if graceful {
                    closing.push(link.bye(Msg::Bye {
                        successor: successor.clone(),
                    }));
                } else {
                    link.close();
                }
            }
            for p in st.pending.values_mut() {
                if p.done.is_none() {
                    p.done = Some(Err(
                        "the cache was closed before the write was confirmed".into()
                    ));
                }
            }
            self.cv.notify_all();
        }
        let mapper = self.mapper.lock().unwrap_or_else(|e| e.into_inner()).take();
        let mapper = mapper.and_then(|(stop, finished)| {
            if graceful && stop.send(true).is_ok() {
                Some(finished)
            } else {
                None
            }
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        for c in closing {
            c.wait(deadline);
        }
        if let (Some(finished), Some(cfg)) = (mapper, &self.opts.port_mapping) {
            let _ = finished.recv_timeout(cfg.timeout * 3 + Duration::from_secs(1));
        }
        let listeners: Vec<JoinHandle<()>> = self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        for h in listeners {
            if h.thread().id() != thread::current().id() {
                let _ = h.join();
            }
        }
        if let Some((d, sub)) = &self.door {
            if graceful {
                d.registry.remove_if(&self.route, self.local);
            }
            d.detach(*sub, graceful);
        }
    }
}

struct Net {
    listeners: Vec<TcpListener>,
    door: Option<(Arc<Door>, u64)>,
}

impl Net {
    fn open(listen: &str, opts: &Options, door: bool) -> Result<Net> {
        if !door {
            return Ok(Net {
                listeners: listeners(listen)?,
                door: None,
            });
        }
        let hub = opts.hub.clone().unwrap_or_else(Hub::process);
        let mut net = Net {
            listeners: vec![],
            door: Some(hub.attach(listen, opts)?),
        };
        net.listeners.push(
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .context("listening on this machine for the shared port")?,
        );
        Ok(net)
    }

    fn addrs(&self, opts: &Options) -> Result<Vec<String>> {
        if let Some((d, _)) = &self.door {
            let v = d.view();
            let mut addrs = v.base;
            if let Some(p) = forwarded(&v.router) {
                if !addrs.contains(&p) {
                    addrs.push(p);
                }
            }
            return Ok(addrs);
        }
        let locals = self
            .listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok(collect_addrs(opts, &locals))
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        if let Some((d, sub)) = self.door.take() {
            d.detach(sub, true);
        }
    }
}

fn forwarded(r: &Router) -> Option<String> {
    match r {
        Router::Forwarded { external, .. } => Some(SocketAddr::V4(*external).to_string()),
        _ => None,
    }
}

fn spawn_follow(inner: &Arc<Inner>, epoch: u64, conn: Option<Upstream>) -> Result<()> {
    let i = inner.clone();
    thread::Builder::new()
        .name("rsr-kvc follow".into())
        .spawn(move || i.follow_loop(epoch, conn))?;
    Ok(())
}

fn spawn_writer(
    stream: TcpStream,
    mut seal: Sealer,
    rx: Receiver<Msg>,
    heartbeat: Duration,
) -> Receiver<()> {
    let (done, finished) = mpsc::channel();
    let _ = thread::Builder::new()
        .name("rsr-kvc write".into())
        .spawn(move || {
            let result = (|| -> std::io::Result<()> {
                let mut w = BufWriter::new(&stream);
                loop {
                    let msg = match rx.recv_timeout(heartbeat) {
                        Ok(m) => m,
                        Err(RecvTimeoutError::Timeout) => Msg::Ping,
                        Err(RecvTimeoutError::Disconnected) => return w.flush(),
                    };
                    seal.write(&mut w, &msg)?;
                    while let Ok(m) = rx.try_recv() {
                        seal.write(&mut w, &m)?;
                    }
                    w.flush()?;
                }
            })();
            let how = if result.is_ok() {
                Shutdown::Write
            } else {
                Shutdown::Both
            };
            let _ = stream.shutdown(how);
            drop(done);
        });
    finished
}

struct Dialed {
    stream: TcpStream,
    incoming: Incoming,
    seal: Sealer,
    session: SessionInfo,
    creator: bool,
    host: Peer,
}

fn dial(key: &Key, me: &Peer, route: &Route, target: &str, opts: &Options) -> Result<Dialed> {
    let connect = opts.timeout.min(Duration::from_secs(3));
    let mut stream = None;
    let mut last = None;
    for a in target
        .to_socket_addrs()
        .with_context(|| format!("resolving {target}"))?
    {
        match TcpStream::connect_timeout(&a, connect) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let Some(stream) = stream else {
        return Err(match last {
            Some(e) => anyhow::Error::from(e).context(format!("connecting to {target}")),
            None => anyhow::anyhow!("{target} has no address"),
        });
    };
    prepare(&stream, opts)?;
    door::write_preamble(&mut &stream, route)?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut w = &stream;
    let (proto, their_nonce, their_public) = match read_msg(&mut reader, HANDSHAKE_FRAME)
        .with_context(|| format!("{target} did not answer like an rsr-kvc node"))?
    {
        Msg::Challenge {
            proto,
            nonce,
            public,
        } => (proto, nonce, public),
        Msg::Refused { reason } => bail!("{target} refused the connection: {reason}"),
        _ => bail!("{target} did not answer like an rsr-kvc node"),
    };
    if proto != PROTOCOL {
        bail!("{target} speaks protocol {proto}, but this node speaks {PROTOCOL}");
    }
    let mine = Ephemeral::generate()?;
    write_msg(
        &mut w,
        &Msg::Hello {
            proto: PROTOCOL,
            nonce: mine.nonce,
            public: mine.public,
        },
    )?;
    let (mut seal, open) =
        secure::derive(key, Side::Dialer, mine, &their_nonce, &their_public, route)?;
    seal.write(&mut w, &Msg::Identify { peer: me.clone() })?;
    let mut incoming = Incoming { reader, open };
    match incoming.read(HANDSHAKE_FRAME) {
        Ok(Msg::Welcome {
            session,
            creator,
            host,
        }) => Ok(Dialed {
            stream,
            incoming,
            seal,
            session,
            creator,
            host,
        }),
        Ok(Msg::Refused { reason }) => bail!("{target} refused the connection: {reason}"),
        Ok(other) => bail!("{target} sent {} instead of Welcome", other.kind()),
        Err(e) if e.downcast_ref::<Undecryptable>().is_some() => {
            bail!("{target} holds a different session key, so the connection is refused")
        }
        Err(e) => Err(e.context(format!(
            "{target} ended the connection during the handshake"
        ))),
    }
}

fn dial_any(key: &Key, me: &Peer, to: &Peer, opts: &Options) -> Result<(Dialed, String)> {
    let route = door::route(key, &to.id);
    let addrs = &to.addrs;
    match addrs.as_slice() {
        [] => bail!("there is no address to connect to"),
        [one] => return dial(key, me, &route, one, opts).map(|d| (d, one.clone())),
        _ => {}
    }
    let (tx, rx) = mpsc::channel();
    let won = Arc::new(AtomicBool::new(false));
    let mut go_ahead: Option<Receiver<()>> = None;
    for (i, addr) in addrs.iter().enumerate() {
        let (next, next_go) = mpsc::channel::<()>();
        let wait = go_ahead.replace(next_go);
        let (tx, won, key, me, opts, addr) = (
            tx.clone(),
            won.clone(),
            *key,
            me.clone(),
            opts.clone(),
            addr.clone(),
        );
        thread::Builder::new()
            .name("rsr-kvc dial".into())
            .spawn(move || {
                if let Some(wait) = wait {
                    let _ = wait.recv_timeout(STAGGER * i as u32);
                }
                if won.load(Ordering::SeqCst) {
                    return;
                }
                let result = dial(&key, &me, &route, &addr, &opts);
                match &result {
                    Ok(_) => won.store(true, Ordering::SeqCst),
                    Err(_) => {
                        let _ = next.send(());
                    }
                }
                let _ = tx.send((i, addr, result));
            })?;
    }
    drop(tx);
    let mut failures = vec![];
    for (i, addr, result) in rx {
        match result {
            Ok(d) => return Ok((d, addr)),
            Err(e) => failures.push((i, e)),
        }
    }
    failures.sort_by_key(|(i, _)| *i);
    let reasons: Vec<String> = failures.iter().map(|(_, e)| format!("{e:#}")).collect();
    bail!(
        "could not reach the session's host at any of its {} addresses: {}",
        addrs.len(),
        reasons.join("; ")
    )
}

fn prepare(stream: &TcpStream, opts: &Options) -> Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(opts.timeout))?;
    stream.set_write_timeout(Some(opts.timeout))?;
    Ok(())
}

fn resume_address(saved: &str, configured: &str) -> String {
    let (Ok(s), Ok(c)) = (
        saved.parse::<SocketAddr>(),
        configured.parse::<SocketAddr>(),
    ) else {
        return saved.to_string();
    };
    let port = if c.port() == 0 { s.port() } else { c.port() };
    SocketAddr::new(c.ip(), port).to_string()
}

fn listeners(listen: &str) -> Result<Vec<TcpListener>> {
    try_listeners(listen).with_context(|| format!("listening on {listen}"))
}

pub(crate) fn try_listeners(listen: &str) -> std::io::Result<Vec<TcpListener>> {
    let primary = TcpListener::bind(listen)?;
    let local = primary.local_addr()?;
    let mut all = vec![primary];
    if local.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && global_ipv6().is_some() {
        if let Ok(l) = bind_ipv6_only(local.port()).or_else(|_| bind_ipv6_only(0)) {
            all.push(l);
        }
    }
    Ok(all)
}

fn bind_ipv6_only(port: u16) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    s.set_only_v6(true)?;
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    s.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port).into())?;
    s.listen(128)?;
    Ok(s.into())
}

pub(crate) fn collect_addrs(opts: &Options, locals: &[SocketAddr]) -> Vec<String> {
    if let Some(a) = &opts.advertise {
        return a
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(String::from)
            .collect();
    }
    let mut out: Vec<String> = vec![];
    let mut push = |a: SocketAddr| {
        let a = a.to_string();
        if !out.contains(&a) {
            out.push(a);
        }
    };
    for (i, l) in locals.iter().enumerate() {
        match l.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => {
                push(SocketAddr::new(primary_ipv4(), l.port()))
            }
            IpAddr::V6(ip) if ip.is_unspecified() => {
                if i == 0 {
                    push(SocketAddr::new(primary_ipv4(), l.port()));
                }
                if let Some(v6) = global_ipv6() {
                    push(SocketAddr::new(v6.into(), l.port()));
                }
            }
            _ => push(*l),
        }
    }
    out
}

fn primary_ipv4() -> IpAddr {
    portmap::local_ip_towards(Ipv4Addr::new(192, 0, 2, 1).into())
        .unwrap_or(Ipv4Addr::LOCALHOST.into())
}

fn global_ipv6() -> Option<Ipv6Addr> {
    let probe = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    match portmap::local_ip_towards(probe.into())? {
        IpAddr::V6(v6) if portmap::scope(v6.into()) == Scope::Global => Some(v6),
        _ => None,
    }
}

pub(crate) fn port_mapping(
    opts: &Options,
    local: SocketAddr,
) -> std::result::Result<(portmap::Config, u16), String> {
    let Some(cfg) = &opts.port_mapping else {
        return Err("asking it is turned off".into());
    };
    if opts.advertise.is_some() {
        return Err("the addresses to give out are set in the configuration".into());
    }
    match local.ip() {
        ip if ip.is_loopback() && !cfg.on_loopback => {
            Err("the cache only accepts connections from this machine".into())
        }
        IpAddr::V6(ip) if !ip.is_unspecified() => {
            Err("the cache listens on an IPv6 address only, and routers forward IPv4 ports".into())
        }
        _ => Ok((cfg.clone(), local.port())),
    }
}

fn remember(known: &mut Vec<Peer>, p: &Peer, me: &str) {
    if p.addrs.is_empty() || p.id == me {
        return;
    }
    known.retain(|k| {
        if p.id.is_empty() {
            k.addrs != p.addrs
        } else {
            k.id != p.id
        }
    });
    known.push(p.clone());
}

fn new_id() -> String {
    ticket::session_id().unwrap_or_else(|_| {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{:016x}", (t as u64) ^ ((std::process::id() as u64) << 32))
    })
}

fn load(dir: &Path) -> Result<Option<Saved>> {
    let path = dir.join(NODE_FILE);
    match std::fs::read(&path) {
        Ok(data) => Ok(Some(
            serde_json::from_slice(&data).with_context(|| format!("reading {}", path.display()))?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resumed_node_listens_where_the_configuration_now_says() {
        assert_eq!(
            resume_address("127.0.0.1:4100", "127.0.0.1:0"),
            "127.0.0.1:4100"
        );
        assert_eq!(
            resume_address("127.0.0.1:4100", "0.0.0.0:0"),
            "0.0.0.0:4100"
        );
        assert_eq!(
            resume_address("127.0.0.1:4100", "0.0.0.0:7420"),
            "0.0.0.0:7420"
        );
        assert_eq!(resume_address("0.0.0.0:7420", "[::]:0"), "[::]:7420");
        assert_eq!(
            resume_address("127.0.0.1:4100", "localhost:0"),
            "127.0.0.1:4100"
        );
    }
}
