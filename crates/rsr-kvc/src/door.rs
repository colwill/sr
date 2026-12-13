//! One listening port for every session that a user takes part in on this machine.
//!
//! With a fixed `Options::listen` port, the first node to bind it holds the front door and passes
//! each connection to the node that the dialer's route names. Nodes register their routes in a
//! private directory, and another process takes over the door when the holder leaves.
use crate::node::{collect_addrs, port_mapping, try_listeners, Options};
use crate::portmap::{self, Router};
use crate::ticket::{self, Key};
use crate::wire::{write_msg, Msg};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub type Route = [u8; 16];

pub const ANY: Route = [0; 16];
const PROBE: Route = [0xff; 16];
const MAGIC: [u8; 8] = *b"rsrkvc\x00\x03";
const PROBE_REPLY: [u8; 8] = *b"rsrkvcD3";
const RETRY: Duration = Duration::from_millis(500);

pub const NO_ROUTE: &str = "no node of this session can be reached here: the join code may \
                            hold the wrong key, or the node it names may have stopped";

pub fn route(key: &Key, node_id: &str) -> Route {
    if node_id.is_empty() {
        return ANY;
    }
    let mac = key.mac(&[b"rsr-kvc route", node_id.as_bytes()]);
    let mut r = [0u8; 16];
    r.copy_from_slice(&mac[..16]);
    if r == ANY || r == PROBE {
        r[15] ^= 1;
    }
    r
}

pub fn write_preamble(w: &mut impl Write, route: &Route) -> std::io::Result<()> {
    let mut b = [0u8; 24];
    b[..8].copy_from_slice(&MAGIC);
    b[8..].copy_from_slice(route);
    w.write_all(&b)
}

pub fn read_preamble(r: &mut impl Read) -> Result<Route> {
    let mut b = [0u8; 24];
    r.read_exact(&mut b)
        .context("the dialer ended the connection before naming a node")?;
    if b[..8] != MAGIC {
        bail!("the dialer did not start like an rsr-kvc node");
    }
    let mut route = [0u8; 16];
    route.copy_from_slice(&b[8..]);
    Ok(route)
}

pub fn refuse(stream: &TcpStream) {
    let _ = write_msg(
        &mut &*stream,
        &Msg::Refused {
            reason: NO_ROUTE.into(),
        },
    );
    let _ = stream.shutdown(Shutdown::Write);
}

#[derive(Clone, Debug)]
pub(crate) struct Registry {
    dir: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct RouteEntry {
    addr: String,
    pid: u32,
}

#[derive(Serialize, Deserialize)]
struct HolderFile {
    pid: u32,
    hub: String,
    listen: String,
    #[serde(flatten)]
    view: View,
}

pub fn default_registry() -> PathBuf {
    let var = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(home) = var("RSR_HOME") {
        return home.join("kvc-routes");
    }
    if let Some(run) = var("XDG_RUNTIME_DIR") {
        return run.join("rsr-kvc");
    }
    if let Some(home) = var("HOME").or_else(|| var("USERPROFILE")) {
        return home.join(".config").join("rsr").join("kvc-routes");
    }
    std::env::temp_dir().join("rsr-kvc-routes")
}

impl Registry {
    pub fn open(dir: Option<&Path>) -> Result<Registry> {
        let dir = dir.map(Path::to_path_buf).unwrap_or_else(default_registry);
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("restricting {}", dir.display()))?;
        }
        Ok(Registry { dir })
    }

    fn route_path(&self, route: &Route) -> PathBuf {
        self.dir.join(hex::encode(route))
    }

    pub fn put(&self, route: &Route, addr: SocketAddr) -> Result<()> {
        let entry = RouteEntry {
            addr: addr.to_string(),
            pid: std::process::id(),
        };
        write_atomic(&self.route_path(route), &serde_json::to_vec(&entry)?)
    }

    fn get(&self, route: &Route) -> Option<RouteEntry> {
        serde_json::from_slice(&std::fs::read(self.route_path(route)).ok()?).ok()
    }

    fn remove(&self, route: &Route) {
        let _ = std::fs::remove_file(self.route_path(route));
    }

    pub fn remove_if(&self, route: &Route, addr: SocketAddr) {
        if self.get(route).is_some_and(|e| e.addr == addr.to_string()) {
            self.remove(route);
        }
    }

    fn holder_path(&self, listen: &str) -> PathBuf {
        let name: String = listen
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        self.dir.join(format!("door-{name}"))
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", ticket::session_id()?));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = opts
        .open(&tmp)
        .and_then(|mut f| f.write_all(data))
        .and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.with_context(|| format!("writing {}", path.display()))
}

#[cfg(target_os = "linux")]
fn pid_alive(pid: u32) -> bool {
    pid == std::process::id() || Path::new("/proc").join(pid.to_string()).exists()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn pid_alive(pid: u32) -> bool {
    pid == std::process::id()
        || std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

#[cfg(not(unix))]
fn pid_alive(_pid: u32) -> bool {
    true
}

#[derive(Clone)]
pub struct Hub(Arc<HubInner>);

struct HubInner {
    id: String,
    doors: Mutex<HashMap<(String, PathBuf), Weak<Door>>>,
}

impl Hub {
    pub fn new() -> Hub {
        Hub(Arc::new(HubInner {
            id: ticket::session_id().unwrap_or_else(|_| std::process::id().to_string()),
            doors: Mutex::default(),
        }))
    }

    pub fn process() -> Hub {
        static PROCESS: OnceLock<Hub> = OnceLock::new();
        PROCESS.get_or_init(Hub::new).clone()
    }

    pub(crate) fn attach(&self, listen: &str, opts: &Options) -> Result<(Arc<Door>, u64)> {
        let registry = Registry::open(opts.registry.as_deref())?;
        let key = (listen.to_string(), registry.dir.clone());
        let mut doors = lock(&self.0.doors);
        let existing = doors
            .get(&key)
            .and_then(Weak::upgrade)
            .filter(|d| !d.lock().released);
        let door = match existing {
            Some(d) => d,
            None => {
                let d = Door::open(self, key.clone(), registry, opts)?;
                doors.insert(key, Arc::downgrade(&d));
                d
            }
        };
        let sub = door.subscribe();
        Ok((door, sub))
    }
}

impl Default for Hub {
    fn default() -> Hub {
        Hub::new()
    }
}

impl fmt::Debug for Hub {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_tuple("Hub").field(&self.0.id).finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct View {
    pub base: Vec<String>,
    pub router: Router,
}

type Subscriber = Arc<dyn Fn(&View) + Send + Sync>;

pub(crate) struct Door {
    hub: Hub,
    key: (String, PathBuf),
    pub listen: String,
    pub registry: Registry,
    opts: Options,
    state: Mutex<DoorState>,
}

struct DoorState {
    released: bool,
    holding: Option<Holding>,
    view: View,
    subs: Vec<(u64, Option<Subscriber>)>,
    next_sub: u64,
}

struct Holding {
    stop: Arc<AtomicBool>,
    accepts: Vec<JoinHandle<()>>,
    mapper: Option<(Sender<bool>, Receiver<()>)>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Door {
    fn open(
        hub: &Hub,
        key: (String, PathBuf),
        registry: Registry,
        opts: &Options,
    ) -> Result<Arc<Door>> {
        let door = Arc::new(Door {
            hub: hub.clone(),
            listen: key.0.clone(),
            key,
            registry,
            opts: opts.clone(),
            state: Mutex::new(DoorState {
                released: false,
                holding: None,
                view: View {
                    base: vec![],
                    router: Router::NotAsked(String::new()),
                },
                subs: vec![],
                next_sub: 0,
            }),
        });
        match try_listeners(&door.listen) {
            Ok(listeners) => door.hold(listeners)?,
            Err(e) if e.kind() == ErrorKind::AddrInUse => door.visit()?,
            Err(e) => {
                return Err(anyhow::Error::from(e).context(format!("listening on {}", door.listen)))
            }
        }
        let weak = Arc::downgrade(&door);
        thread::Builder::new()
            .name("rsr-kvc door".into())
            .spawn(move || watch(weak))?;
        Ok(door)
    }

    fn lock(&self) -> MutexGuard<'_, DoorState> {
        lock(&self.state)
    }

    pub fn view(&self) -> View {
        self.lock().view.clone()
    }

    fn subscribe(&self) -> u64 {
        let mut st = self.lock();
        let id = st.next_sub;
        st.next_sub += 1;
        st.subs.push((id, None));
        id
    }

    pub fn set_subscriber(&self, id: u64, f: Subscriber) {
        if let Some(s) = self.lock().subs.iter_mut().find(|(i, _)| *i == id) {
            s.1 = Some(f);
        }
    }

    fn subscribers(st: &DoorState) -> Vec<Subscriber> {
        st.subs.iter().filter_map(|(_, f)| f.clone()).collect()
    }

    fn hold(self: &Arc<Self>, listeners: Vec<TcpListener>) -> Result<()> {
        let locals = listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect::<std::io::Result<Vec<_>>>()?;
        let mapping = port_mapping(&self.opts, locals[0]);
        let view = View {
            base: collect_addrs(&self.opts, &locals),
            router: match &mapping {
                Ok(_) => Router::Asking,
                Err(reason) => Router::NotAsked(reason.clone()),
            },
        };
        let mut st = self.lock();
        if st.released {
            return Ok(());
        }
        let _ = self.write_holder(&view);
        let stop = Arc::new(AtomicBool::new(false));
        let mut accepts = vec![];
        for l in listeners {
            let (flag, registry, timeout) =
                (stop.clone(), self.registry.clone(), self.opts.timeout);
            let spawned = thread::Builder::new()
                .name("rsr-kvc door accept".into())
                .spawn(move || accept_loop(l, &flag, &registry, timeout));
            match spawned {
                Ok(h) => accepts.push(h),
                Err(e) => {
                    stop.store(true, Ordering::SeqCst);
                    return Err(e.into());
                }
            }
        }
        let mapper = match mapping {
            Ok((cfg, port)) => {
                let (tx, rx) = mpsc::channel();
                let (done, finished) = mpsc::channel::<()>();
                let weak = Arc::downgrade(self);
                thread::Builder::new()
                    .name("rsr-kvc door router".into())
                    .spawn(move || {
                        portmap::keep(&cfg, port, &rx, |r| {
                            if let Some(door) = weak.upgrade() {
                                door.on_router(r);
                            }
                        });
                        drop(done);
                    })?;
                Some((tx, finished))
            }
            Err(_) => None,
        };
        st.holding = Some(Holding {
            stop,
            accepts,
            mapper,
        });
        st.view = view.clone();
        let subs = Self::subscribers(&st);
        drop(st);
        for f in subs {
            f(&view);
        }
        Ok(())
    }

    fn visit(&self) -> Result<()> {
        if !probe(&self.listen, self.opts.timeout) {
            bail!(
                "listening on {}: the port is in use by another program",
                self.listen
            );
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        let view = loop {
            if let Some(h) = self.read_holder() {
                break h.view;
            }
            if Instant::now() >= deadline {
                bail!(
                    "{} is held by an rsr process that does not list its routes in {}, so \
                     this node could not be reached through it: use the same registry, or \
                     another port",
                    self.listen,
                    self.registry.dir.display()
                );
            }
            thread::sleep(Duration::from_millis(25));
        };
        self.lock().view = view;
        Ok(())
    }

    fn read_holder(&self) -> Option<HolderFile> {
        let data = std::fs::read(self.registry.holder_path(&self.listen)).ok()?;
        serde_json::from_slice(&data).ok()
    }

    fn write_holder(&self, view: &View) -> Result<()> {
        let file = HolderFile {
            pid: std::process::id(),
            hub: self.hub.0.id.clone(),
            listen: self.listen.clone(),
            view: view.clone(),
        };
        write_atomic(
            &self.registry.holder_path(&self.listen),
            &serde_json::to_vec_pretty(&file)?,
        )
    }

    fn refresh(&self) {
        let Some(h) = self.read_holder() else { return };
        let subs = {
            let mut st = self.lock();
            if st.released || st.holding.is_some() || st.view == h.view {
                return;
            }
            st.view = h.view.clone();
            Self::subscribers(&st)
        };
        for f in subs {
            f(&h.view);
        }
    }

    fn on_router(&self, r: Router) {
        let (view, subs) = {
            let mut st = self.lock();
            if st.released || st.holding.is_none() {
                return;
            }
            st.view.router = r;
            (st.view.clone(), Self::subscribers(&st))
        };
        let _ = self.write_holder(&view);
        for f in subs {
            f(&view);
        }
    }

    pub fn detach(self: &Arc<Self>, sub: u64, graceful: bool) {
        let mut doors = lock(&self.hub.0.doors);
        let holding = {
            let mut st = self.lock();
            st.subs.retain(|(id, _)| *id != sub);
            if !st.subs.is_empty() || st.released {
                return;
            }
            st.released = true;
            st.holding.take()
        };
        if doors
            .get(&self.key)
            .is_some_and(|w| Weak::ptr_eq(w, &Arc::downgrade(self)))
        {
            doors.remove(&self.key);
        }
        if let Some(h) = holding {
            h.stop.store(true, Ordering::SeqCst);
            for a in h.accepts {
                let _ = a.join();
            }
            if let Some((stop, finished)) = h.mapper {
                if graceful && stop.send(true).is_ok() {
                    let wait = self
                        .opts
                        .port_mapping
                        .as_ref()
                        .map_or(Duration::from_secs(1), |c| {
                            c.timeout * 3 + Duration::from_secs(1)
                        });
                    let _ = finished.recv_timeout(wait);
                }
            }
            if graceful
                && self
                    .read_holder()
                    .is_some_and(|f| f.pid == std::process::id() && f.hub == self.hub.0.id)
            {
                let _ = std::fs::remove_file(self.registry.holder_path(&self.listen));
            }
        }
        drop(doors);
    }
}

fn watch(weak: Weak<Door>) {
    loop {
        thread::sleep(RETRY);
        let Some(door) = weak.upgrade() else { return };
        {
            let st = door.lock();
            if st.released {
                return;
            }
            if st.holding.is_some() {
                continue;
            }
        }
        match try_listeners(&door.listen) {
            Ok(listeners) => {
                let _ = door.hold(listeners);
            }
            Err(_) => door.refresh(),
        }
    }
}

fn accept_loop(listener: TcpListener, stop: &AtomicBool, registry: &Registry, timeout: Duration) {
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let registry = registry.clone();
                let _ = thread::Builder::new()
                    .name("rsr-kvc door route".into())
                    .spawn(move || {
                        let _ = forward(stream, &registry, timeout);
                    });
            }
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
}

fn forward(stream: TcpStream, registry: &Registry, timeout: Duration) -> Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let route = read_preamble(&mut &stream)?;
    if route == PROBE {
        (&stream).write_all(&PROBE_REPLY)?;
        return Ok(());
    }
    let Some(entry) = (route != ANY).then(|| registry.get(&route)).flatten() else {
        refuse(&stream);
        return Ok(());
    };
    let target = match entry.addr.parse::<SocketAddr>() {
        Ok(t) if t.ip().is_loopback() => t,
        _ => {
            registry.remove(&route);
            refuse(&stream);
            return Ok(());
        }
    };
    let backend = match TcpStream::connect_timeout(&target, Duration::from_secs(1)) {
        Ok(b) => b,
        Err(_) => {
            if !pid_alive(entry.pid) {
                registry.remove_if(&route, target);
            }
            refuse(&stream);
            return Ok(());
        }
    };
    backend.set_nodelay(true)?;
    backend.set_write_timeout(Some(timeout))?;
    write_preamble(&mut &backend, &route)?;
    let idle = Some((timeout * 3).max(Duration::from_secs(30)));
    stream.set_read_timeout(idle)?;
    backend.set_read_timeout(idle)?;
    let (s2, b2) = (stream.try_clone()?, backend.try_clone()?);
    let other = thread::Builder::new()
        .name("rsr-kvc door pump".into())
        .spawn(move || pump(&s2, &b2))?;
    pump(&backend, &stream);
    let _ = other.join();
    Ok(())
}

fn pump(from: &TcpStream, to: &TcpStream) {
    match std::io::copy(&mut &*from, &mut &*to) {
        Ok(_) => {
            let _ = to.shutdown(Shutdown::Write);
        }
        Err(_) => {
            let _ = from.shutdown(Shutdown::Both);
            let _ = to.shutdown(Shutdown::Both);
        }
    }
}

fn probe(listen: &str, timeout: Duration) -> bool {
    let Some(addr) = dialable(listen) else {
        return false;
    };
    let Ok(s) = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(1))) else {
        return false;
    };
    let wait = Some(Duration::from_secs(1));
    let _ = s.set_read_timeout(wait);
    let _ = s.set_write_timeout(wait);
    let mut reply = [0u8; 8];
    write_preamble(&mut &s, &PROBE).is_ok()
        && (&s).read_exact(&mut reply).is_ok()
        && reply == PROBE_REPLY
}

fn dialable(listen: &str) -> Option<SocketAddr> {
    let a = listen.to_socket_addrs().ok()?.next()?;
    Some(match a.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), a.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), a.port())
        }
        _ => a,
    })
}

pub fn fixed_port(listen: &str) -> bool {
    listen
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .is_some_and(|p| p != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_differ_by_node_and_by_key() {
        let (k1, k2) = (Key([1; 32]), Key([2; 32]));
        assert_ne!(route(&k1, "aaaa"), route(&k1, "bbbb"));
        assert_ne!(route(&k1, "aaaa"), route(&k2, "aaaa"));
        assert_eq!(route(&k1, "aaaa"), route(&k1, "aaaa"));
        assert_eq!(route(&k1, ""), ANY);
    }

    #[test]
    fn the_preamble_round_trips_and_other_bytes_are_refused() {
        let mut b = vec![];
        write_preamble(&mut b, &[7; 16]).unwrap();
        assert_eq!(b.len(), 24);
        assert_eq!(read_preamble(&mut b.as_slice()).unwrap(), [7; 16]);
        b[0] ^= 1;
        assert!(read_preamble(&mut b.as_slice()).is_err());
        assert!(read_preamble(&mut &b[..10]).is_err());
    }

    #[test]
    fn only_fixed_ports_are_front_doors() {
        assert!(fixed_port("0.0.0.0:7420"));
        assert!(fixed_port("[::]:7420"));
        assert!(fixed_port("localhost:7420"));
        assert!(!fixed_port("127.0.0.1:0"));
        assert!(!fixed_port("nonsense"));
    }

    #[test]
    fn the_registry_is_private_and_removes_only_its_own_entry() {
        let d = tempfile::tempdir().unwrap();
        let reg = Registry::open(Some(&d.path().join("routes"))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&reg.dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        let (a, b): (SocketAddr, SocketAddr) = (
            "127.0.0.1:1000".parse().unwrap(),
            "127.0.0.1:2000".parse().unwrap(),
        );
        reg.put(&[3; 16], a).unwrap();
        reg.put(&[3; 16], b).unwrap();
        reg.remove_if(&[3; 16], a);
        assert_eq!(reg.get(&[3; 16]).unwrap().addr, b.to_string());
        reg.remove_if(&[3; 16], b);
        assert!(reg.get(&[3; 16]).is_none());
    }
}
