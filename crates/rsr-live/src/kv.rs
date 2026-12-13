//! A key-value cache for live sessions over the Redis protocol (RESP2). It has a small client
//! that works with Redis, Valkey, KeyDB, Dragonfly and similar servers, and a small in-memory
//! server (`rsr live --serve-kv`) for teams without one.
use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
    pub db: Option<u32>,
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (
            b[i],
            b.get(i + 1).copied().and_then(hex),
            b.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, _, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Endpoint> {
        let url = url.trim();
        let rest = match url.split_once("://") {
            Some(("redis", rest)) => rest,
            Some(("rediss", _)) => bail!(
                "TLS (rediss://) is not supported yet: reach the cache over a private network \
                 or an SSH tunnel, with a redis:// URL"
            ),
            _ => bail!("the cache URL must start with redis://"),
        };
        let (auth, hostpart) = match rest.rsplit_once('@') {
            Some((a, h)) => (Some(a), h),
            None => (None, rest),
        };
        let (hostport, db) = match hostpart.split_once('/') {
            Some((hp, "")) => (hp, None),
            Some((hp, d)) => (hp, Some(d.parse::<u32>().context("bad database number")?)),
            None => (hostpart, None),
        };
        let (host, port) = match hostport.strip_prefix('[') {
            Some(v6) => {
                let (h, after) = v6.split_once(']').context("bad IPv6 address")?;
                (h, after.strip_prefix(':'))
            }
            None => match hostport.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (hostport, None),
            },
        };
        if host.is_empty() {
            bail!("the cache URL has no host");
        }
        let port = match port {
            Some(p) => p.parse::<u16>().context("bad port in the cache URL")?,
            None => 6379,
        };
        let (user, password) = match auth {
            Some(a) => match a.split_once(':') {
                Some((u, p)) => (Some(u), Some(p)),
                None => (Some(a), None),
            },
            None => (None, None),
        };
        let some = |s: Option<&str>| s.filter(|s| !s.is_empty()).map(percent_decode);
        Ok(Endpoint {
            host: host.to_string(),
            port,
            user: some(user),
            password: some(password),
            db,
        })
    }

    pub fn display(&self) -> String {
        let user = self
            .user
            .as_ref()
            .map(|u| format!("{u}@"))
            .unwrap_or_default();
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let db = self.db.map(|d| format!("/{d}")).unwrap_or_default();
        format!("redis://{user}{host}:{}{db}", self.port)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Status(String),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<Reply>>),
}

const MAX_BULK: usize = 256 << 20;
const MAX_ARRAY: usize = 1 << 20;

fn read_line(r: &mut impl BufRead) -> Result<Vec<u8>> {
    let mut line = vec![];
    if r.read_until(b'\n', &mut line)? == 0 {
        bail!("the cache closed the connection");
    }
    if !line.ends_with(b"\r\n") {
        bail!("malformed reply from the cache");
    }
    line.truncate(line.len() - 2);
    Ok(line)
}

fn number(bytes: &[u8]) -> Result<i64> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.parse().ok())
        .context("malformed number in the cache protocol")
}

fn read_bulk(r: &mut impl BufRead, len: i64) -> Result<Option<Vec<u8>>> {
    if len < 0 {
        return Ok(None);
    }
    let len = usize::try_from(len)?;
    if len > MAX_BULK {
        bail!("value too large ({len} bytes)");
    }
    let mut buf = vec![0; len + 2];
    r.read_exact(&mut buf)?;
    buf.truncate(len);
    Ok(Some(buf))
}

fn read_reply(r: &mut impl BufRead) -> Result<Reply> {
    let line = read_line(r)?;
    let (kind, rest) = line.split_first().context("empty reply from the cache")?;
    Ok(match kind {
        b'+' => Reply::Status(String::from_utf8_lossy(rest).into_owned()),
        b'-' => bail!("the cache said: {}", String::from_utf8_lossy(rest)),
        b':' => Reply::Int(number(rest)?),
        b'$' => Reply::Bulk(read_bulk(r, number(rest)?)?),
        b'*' => {
            let n = number(rest)?;
            if n < 0 {
                Reply::Array(None)
            } else {
                let n = usize::try_from(n)?;
                if n > MAX_ARRAY {
                    bail!("reply too large");
                }
                Reply::Array(Some((0..n).map(|_| read_reply(r)).collect::<Result<_>>()?))
            }
        }
        _ => bail!("unexpected reply from the cache (is this a Redis-protocol server?)"),
    })
}

fn encode(args: &[&[u8]]) -> Vec<u8> {
    let mut buf = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        buf.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        buf.extend_from_slice(a);
        buf.extend_from_slice(b"\r\n");
    }
    buf
}

pub struct Kv {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl Kv {
    pub fn connect(ep: &Endpoint) -> Result<Kv> {
        let addrs: Vec<_> = (ep.host.as_str(), ep.port)
            .to_socket_addrs()
            .with_context(|| format!("resolving {}", ep.host))?
            .collect();
        let mut last = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
                    stream.set_nodelay(true)?;
                    let mut kv = Kv {
                        reader: BufReader::new(stream.try_clone()?),
                        writer: stream,
                    };
                    kv.handshake(ep)?;
                    return Ok(kv);
                }
                Err(e) => last = Some(e),
            }
        }
        match last {
            Some(e) => Err(e).with_context(|| format!("connecting to {}", ep.display())),
            None => bail!("{} resolves to no address", ep.host),
        }
    }

    fn handshake(&mut self, ep: &Endpoint) -> Result<()> {
        if let Some(p) = &ep.password {
            let r = match &ep.user {
                Some(u) => self.call(&[b"AUTH", u.as_bytes(), p.as_bytes()]),
                None => self.call(&[b"AUTH", p.as_bytes()]),
            };
            r.context("the cache refused the credentials")?;
        }
        if let Some(db) = ep.db {
            self.call(&[b"SELECT", db.to_string().as_bytes()])?;
        }
        self.call(&[b"PING"])?;
        Ok(())
    }

    pub fn call(&mut self, args: &[&[u8]]) -> Result<Reply> {
        self.writer.write_all(&encode(args))?;
        read_reply(&mut self.reader)
    }

    fn int(&mut self, args: &[&[u8]]) -> Result<i64> {
        match self.call(args)? {
            Reply::Int(n) => Ok(n),
            r => bail!("unexpected reply {r:?}"),
        }
    }

    pub fn get(&mut self, key: &str) -> Result<Option<Vec<u8>>> {
        match self.call(&[b"GET", key.as_bytes()])? {
            Reply::Bulk(v) => Ok(v),
            r => bail!("unexpected reply {r:?}"),
        }
    }

    pub fn set(&mut self, key: &str, value: &[u8]) -> Result<()> {
        self.call(&[b"SET", key.as_bytes(), value]).map(|_| ())
    }

    pub fn set_nx(&mut self, key: &str, value: &[u8]) -> Result<bool> {
        Ok(matches!(
            self.call(&[b"SET", key.as_bytes(), value, b"NX"])?,
            Reply::Status(_)
        ))
    }

    pub fn exists(&mut self, key: &str) -> Result<bool> {
        Ok(self.int(&[b"EXISTS", key.as_bytes()])? > 0)
    }

    pub fn expire(&mut self, key: &str, seconds: u64) -> Result<()> {
        self.int(&[b"EXPIRE", key.as_bytes(), seconds.to_string().as_bytes()])
            .map(|_| ())
    }

    pub fn sadd(&mut self, key: &str, member: &str) -> Result<()> {
        self.int(&[b"SADD", key.as_bytes(), member.as_bytes()])
            .map(|_| ())
    }

    pub fn srem(&mut self, key: &str, member: &str) -> Result<()> {
        self.int(&[b"SREM", key.as_bytes(), member.as_bytes()])
            .map(|_| ())
    }

    pub fn smembers(&mut self, key: &str) -> Result<Vec<String>> {
        match self.call(&[b"SMEMBERS", key.as_bytes()])? {
            Reply::Array(items) => Ok(items
                .unwrap_or_default()
                .into_iter()
                .filter_map(|r| match r {
                    Reply::Bulk(Some(b)) => String::from_utf8(b).ok(),
                    _ => None,
                })
                .collect()),
            r => bail!("unexpected reply {r:?}"),
        }
    }
}

pub mod server {
    use super::{encode, number, read_bulk, read_line, MAX_ARRAY};
    use anyhow::{bail, Context, Result};
    use std::collections::{BTreeSet, HashMap};
    use std::io::{BufReader, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    enum Val {
        Str(Vec<u8>),
        Set(BTreeSet<Vec<u8>>),
    }

    struct Item {
        val: Val,
        expires: Option<Instant>,
    }

    #[derive(Default)]
    struct Store(HashMap<Vec<u8>, Item>);

    impl Store {
        fn live(&mut self, key: &[u8]) -> Option<&mut Item> {
            if self
                .0
                .get(key)
                .is_some_and(|i| i.expires.is_some_and(|t| t <= Instant::now()))
            {
                self.0.remove(key);
            }
            self.0.get_mut(key)
        }
    }

    type Shared = Arc<Mutex<Store>>;

    fn status(s: &str) -> Vec<u8> {
        format!("+{s}\r\n").into_bytes()
    }
    fn error(s: &str) -> Vec<u8> {
        format!("-{s}\r\n").into_bytes()
    }
    fn int(n: usize) -> Vec<u8> {
        format!(":{n}\r\n").into_bytes()
    }
    fn bulk(v: Option<&[u8]>) -> Vec<u8> {
        match v {
            Some(v) => encode(&[v])[4..].to_vec(),
            None => b"$-1\r\n".to_vec(),
        }
    }
    const WRONG_TYPE: &str = "WRONGTYPE Operation against a key holding the wrong kind of value";

    fn command(
        store: &Shared,
        args: &[Vec<u8>],
        authed: &mut bool,
        password: Option<&str>,
    ) -> Vec<u8> {
        let name = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
        let a = &args[1..];
        if !*authed && !matches!(name.as_str(), "AUTH" | "QUIT") {
            return error("NOAUTH Authentication required.");
        }
        let mut st = store.lock().unwrap_or_else(|e| e.into_inner());
        match (name.as_str(), a.len()) {
            ("PING", _) => status("PONG"),
            ("QUIT", _) => status("OK"),
            ("AUTH", 1 | 2) => {
                let given = a.last().map(|p| p.as_slice());
                match password {
                    Some(p) if given == Some(p.as_bytes()) => {
                        *authed = true;
                        status("OK")
                    }
                    Some(_) => error("WRONGPASS invalid username-password pair"),
                    None => error("ERR AUTH called without a password configured"),
                }
            }
            ("SELECT", 1) => status("OK"),
            ("GET", 1) => match st.live(&a[0]) {
                Some(Item {
                    val: Val::Str(v), ..
                }) => bulk(Some(v)),
                Some(_) => error(WRONG_TYPE),
                None => bulk(None),
            },
            ("SET", n) if n >= 2 => {
                let opts: Vec<String> = a[2..]
                    .iter()
                    .map(|o| String::from_utf8_lossy(o).to_ascii_uppercase())
                    .collect();
                let mut expires = None;
                let mut nx = false;
                let mut i = 0;
                while i < opts.len() {
                    match opts[i].as_str() {
                        "NX" => nx = true,
                        "EX" => {
                            let Some(secs) = a.get(3 + i).and_then(|s| number(s).ok()) else {
                                return error("ERR syntax error");
                            };
                            expires =
                                Some(Instant::now() + Duration::from_secs(secs.max(0) as u64));
                            i += 1;
                        }
                        _ => return error("ERR syntax error"),
                    }
                    i += 1;
                }
                if nx && st.live(&a[0]).is_some() {
                    return bulk(None);
                }
                st.0.insert(
                    a[0].clone(),
                    Item {
                        val: Val::Str(a[1].clone()),
                        expires,
                    },
                );
                status("OK")
            }
            ("EXISTS", n) if n >= 1 => int(a.iter().filter(|k| st.live(k).is_some()).count()),
            ("DEL", n) if n >= 1 => int(a.iter().filter(|k| st.0.remove(*k).is_some()).count()),
            ("EXPIRE", 2) => {
                let Ok(secs) = number(&a[1]) else {
                    return error("ERR value is not an integer or out of range");
                };
                match st.live(&a[0]) {
                    Some(item) => {
                        item.expires =
                            Some(Instant::now() + Duration::from_secs(secs.max(0) as u64));
                        int(1)
                    }
                    None => int(0),
                }
            }
            ("SADD", n) if n >= 2 => {
                if st.live(&a[0]).is_none() {
                    st.0.insert(
                        a[0].clone(),
                        Item {
                            val: Val::Set(BTreeSet::new()),
                            expires: None,
                        },
                    );
                }
                match st.live(&a[0]) {
                    Some(Item {
                        val: Val::Set(s), ..
                    }) => int(a[1..].iter().filter(|m| s.insert(m.to_vec())).count()),
                    _ => error(WRONG_TYPE),
                }
            }
            ("SREM", n) if n >= 2 => match st.live(&a[0]) {
                Some(Item {
                    val: Val::Set(s), ..
                }) => int(a[1..].iter().filter(|m| s.remove(m.as_slice())).count()),
                Some(_) => error(WRONG_TYPE),
                None => int(0),
            },
            ("SMEMBERS", 1) => match st.live(&a[0]) {
                Some(Item {
                    val: Val::Set(s), ..
                }) => {
                    let mut out = format!("*{}\r\n", s.len()).into_bytes();
                    for m in s.iter() {
                        out.extend(bulk(Some(m)));
                    }
                    out
                }
                Some(_) => error(WRONG_TYPE),
                None => b"*0\r\n".to_vec(),
            },
            _ => error(&format!(
                "ERR unknown command or wrong number of arguments for '{name}'"
            )),
        }
    }

    fn read_request(r: &mut BufReader<TcpStream>) -> Result<Vec<Vec<u8>>> {
        let line = read_line(r)?;
        let Some((b'*', n)) = line.split_first() else {
            bail!("expected a command array");
        };
        let n = usize::try_from(number(n)?)?;
        if n == 0 || n > MAX_ARRAY {
            bail!("bad command length");
        }
        (0..n)
            .map(|_| {
                let line = read_line(r)?;
                match line.split_first() {
                    Some((b'$', len)) => read_bulk(r, number(len)?)?.context("null argument"),
                    _ => bail!("expected a bulk string"),
                }
            })
            .collect()
    }

    fn serve_client(stream: TcpStream, store: Shared, password: Option<String>) -> Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;
        let mut authed = password.is_none();
        loop {
            let args = match read_request(&mut reader) {
                Ok(a) => a,
                Err(_) => return Ok(()),
            };
            let quit = args[0].eq_ignore_ascii_case(b"QUIT");
            writer.write_all(&command(&store, &args, &mut authed, password.as_deref()))?;
            if quit {
                return Ok(());
            }
        }
    }

    pub fn start(listen: &str, password: Option<String>) -> Result<SocketAddr> {
        let listener =
            TcpListener::bind(listen).with_context(|| format!("listening on {listen}"))?;
        let addr = listener.local_addr()?;
        let store: Shared = Arc::default();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (store, password) = (store.clone(), password.clone());
                std::thread::spawn(move || serve_client(stream, store, password));
            }
        });
        Ok(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        let ep = Endpoint::parse("redis://ops:s%40cret@cache.internal:6380/2").unwrap();
        assert_eq!(
            ep,
            Endpoint {
                host: "cache.internal".into(),
                port: 6380,
                user: Some("ops".into()),
                password: Some("s@cret".into()),
                db: Some(2),
            }
        );
        assert_eq!(
            ep.display(),
            "redis://ops@cache.internal:6380/2",
            "no password"
        );
        let ep = Endpoint::parse("redis://[::1]").unwrap();
        assert_eq!((ep.host.as_str(), ep.port), ("::1", 6379));
        assert_eq!(ep.display(), "redis://[::1]:6379");
        assert!(Endpoint::parse("rediss://h:1")
            .unwrap_err()
            .to_string()
            .contains("TLS"));
        let err = Endpoint::parse("http://:hunter2@h")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("hunter2"), "{err}");
    }

    #[test]
    fn client_and_server() {
        let addr = server::start("127.0.0.1:0", Some("pw".into())).unwrap();
        let url = format!("redis://127.0.0.1:{}", addr.port());
        let mut ep = Endpoint::parse(&url).unwrap();
        let err = Kv::connect(&ep).err().unwrap();
        assert!(format!("{err:#}").contains("NOAUTH"), "{err:#}");
        ep.password = Some("nope".into());
        assert!(Kv::connect(&ep).is_err());
        ep.password = Some("pw".into());
        let mut kv = Kv::connect(&ep).unwrap();

        assert_eq!(kv.get("k").unwrap(), None);
        let binary: Vec<u8> = (0..=255).collect();
        assert!(kv.set_nx("k", &binary).unwrap());
        assert!(!kv.set_nx("k", b"other").unwrap(), "NX keeps the first");
        assert_eq!(kv.get("k").unwrap().unwrap(), binary);
        assert!(kv.exists("k").unwrap() && !kv.exists("nope").unwrap());
        kv.set("k", b"\r\n").unwrap();
        assert_eq!(kv.get("k").unwrap().unwrap(), b"\r\n");
        kv.expire("k", 0).unwrap();
        assert!(!kv.exists("k").unwrap(), "expired");

        kv.sadd("s", "b").unwrap();
        kv.sadd("s", "a").unwrap();
        kv.sadd("s", "a").unwrap();
        assert_eq!(kv.smembers("s").unwrap(), ["a", "b"]);
        kv.srem("s", "a").unwrap();
        assert_eq!(kv.smembers("s").unwrap(), ["b"]);
        assert!(kv.get("s").is_err(), "wrong type is an error, not a crash");
        assert!(kv.smembers("none").unwrap().is_empty());
    }
}
