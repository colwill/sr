//! Asking the router to forward a port to this machine, so that users outside the local network
//! can connect. It tries NAT-PMP (RFC 6886) and then UPnP, and both report the router's public
//! IPv4 address. Nothing outside the local network is contacted.
use anyhow::{bail, Context, Result};
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

pub const NATPMP_PORT: u16 = 5351;
pub const SSDP: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900));

const MAX_HTTP: usize = 1 << 20;
const DESCRIPTION: &str = "rsr kvc";

#[derive(Clone, Debug)]
pub struct Config {
    pub natpmp_gateway: Option<SocketAddr>,
    pub ssdp: SocketAddr,
    pub lifetime: Duration,
    pub timeout: Duration,
    pub retry: Duration,
    #[doc(hidden)]
    pub on_loopback: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            natpmp_gateway: None,
            ssdp: SSDP,
            lifetime: Duration::from_secs(3600),
            timeout: Duration::from_secs(2),
            retry: Duration::from_secs(300),
            on_loopback: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Via {
    NatPmp,
    Upnp,
}

impl fmt::Display for Via {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Via::NatPmp => "NAT-PMP",
            Via::Upnp => "UPnP",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub via: Via,
    pub external: SocketAddrV4,
    pub internal_port: u16,
    pub lifetime: Duration,
    gateway: Gateway,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Gateway {
    NatPmp(SocketAddr),
    Upnp {
        control: Url,
        service: String,
        internal_client: Ipv4Addr,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Router {
    NotAsked(String),
    Asking,
    Forwarded { via: Via, external: SocketAddrV4 },
    Private { via: Via, external: Ipv4Addr },
    Failed(String),
}

impl fmt::Display for Router {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Router::NotAsked(reason) => {
                write!(f, "The router was not asked to forward a port: {reason}.")
            }
            Router::Asking => write!(f, "Asking the router to forward a port."),
            Router::Forwarded { via, external } => write!(
                f,
                "The router forwards port {} of its public address {} to this machine \
                 (through {via}).",
                external.port(),
                external.ip()
            ),
            Router::Private { via, external } => write!(
                f,
                "The router answered through {via}, but its public address {external} is \
                 a private address. Another router or the internet provider's network is \
                 between it and the internet, so users outside the local network still \
                 cannot connect to this machine."
            ),
            Router::Failed(reason) => write!(f, "The router did not forward a port: {reason}."),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Loopback,
    Local,
    Shared,
    Global,
    Unusable,
}

pub fn scope(ip: IpAddr) -> Scope {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback() {
                Scope::Loopback
            } else if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || o[0] == 0 {
                Scope::Unusable
            } else if v4.is_private() || v4.is_link_local() {
                Scope::Local
            } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
                Scope::Shared
            } else {
                Scope::Global
            }
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return scope(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            if v6.is_loopback() {
                Scope::Loopback
            } else if v6.is_unspecified() || v6.is_multicast() {
                Scope::Unusable
            } else if (first & 0xffc0) == 0xfe80 || (first & 0xfe00) == 0xfc00 {
                Scope::Local
            } else if (first & 0xe000) == 0x2000 {
                Scope::Global
            } else {
                Scope::Unusable
            }
        }
    }
}

pub fn map(cfg: &Config, internal_port: u16, external: Option<u16>) -> Result<Mapping> {
    let natpmp = match natpmp_gateway(cfg) {
        Some(gw) => natpmp_map(cfg, gw, internal_port, external),
        None => Err(anyhow::anyhow!("no default gateway was found")),
    };
    let natpmp = match natpmp {
        Ok(m) => return Ok(m),
        Err(e) => e,
    };
    let upnp = match upnp_map(cfg, internal_port, external) {
        Ok(m) => return Ok(m),
        Err(e) => e,
    };
    bail!("NAT-PMP: {natpmp:#}; UPnP: {upnp:#}")
}

pub fn renew(cfg: &Config, m: &Mapping) -> Result<Mapping> {
    match &m.gateway {
        Gateway::NatPmp(gw) => natpmp_map(cfg, *gw, m.internal_port, Some(m.external.port())),
        Gateway::Upnp {
            control,
            service,
            internal_client,
        } => {
            let lease = upnp_add(
                cfg,
                control,
                service,
                m.external.port(),
                m.internal_port,
                *internal_client,
            )?;
            let ip = upnp_external_ip(cfg, control, service)?;
            Ok(Mapping {
                external: SocketAddrV4::new(ip, m.external.port()),
                lifetime: lease,
                ..m.clone()
            })
        }
    }
}

pub fn unmap(cfg: &Config, m: &Mapping) -> Result<()> {
    match &m.gateway {
        Gateway::NatPmp(gw) => {
            let mut req = [0u8; 12];
            req[1] = 2;
            req[4..6].copy_from_slice(&m.internal_port.to_be_bytes());
            natpmp_request(*gw, &req, 16, cfg.timeout)?;
            Ok(())
        }
        Gateway::Upnp {
            control, service, ..
        } => {
            soap(
                cfg,
                control,
                service,
                "DeletePortMapping",
                &[
                    ("NewRemoteHost", String::new()),
                    ("NewExternalPort", m.external.port().to_string()),
                    ("NewProtocol", "TCP".into()),
                ],
            )?;
            Ok(())
        }
    }
}

pub(crate) fn keep(
    cfg: &Config,
    internal_port: u16,
    stop: &Receiver<bool>,
    mut report: impl FnMut(Router),
) {
    let mut current: Option<Mapping> = None;
    loop {
        let attempt = match &current {
            Some(m) => renew(cfg, m).or_else(|_| map(cfg, internal_port, Some(m.external.port()))),
            None => map(cfg, internal_port, None),
        };
        let wait = match attempt {
            Ok(m) if scope(IpAddr::V4(*m.external.ip())) == Scope::Global => {
                report(Router::Forwarded {
                    via: m.via,
                    external: m.external,
                });
                let wait = if m.lifetime.is_zero() {
                    cfg.lifetime / 2
                } else {
                    m.lifetime / 2
                };
                current = Some(m);
                wait.max(Duration::from_secs(1))
            }
            Ok(m) => {
                let _ = unmap(cfg, &m);
                current = None;
                report(Router::Private {
                    via: m.via,
                    external: *m.external.ip(),
                });
                cfg.retry
            }
            Err(e) => {
                current = None;
                report(Router::Failed(format!("{e:#}")));
                cfg.retry
            }
        };
        match stop.recv_timeout(wait) {
            Ok(remove) => {
                if let (true, Some(m)) = (remove, &current) {
                    let _ = unmap(cfg, m);
                }
                return;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn natpmp_gateway(cfg: &Config) -> Option<SocketAddr> {
    cfg.natpmp_gateway.or_else(|| {
        let gw = default_gateway().or_else(|| {
            let IpAddr::V4(me) = local_ip_towards(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))? else {
                return None;
            };
            let o = me.octets();
            (scope(IpAddr::V4(me)) == Scope::Local).then(|| Ipv4Addr::new(o[0], o[1], o[2], 1))
        })?;
        Some(SocketAddr::new(IpAddr::V4(gw), NATPMP_PORT))
    })
}

fn natpmp_map(
    cfg: &Config,
    gw: SocketAddr,
    internal_port: u16,
    external: Option<u16>,
) -> Result<Mapping> {
    let lifetime = cfg.lifetime.as_secs().clamp(1, u32::MAX as u64) as u32;
    let resp = natpmp_request(
        gw,
        &natpmp_map_request(internal_port, external, lifetime),
        16,
        cfg.timeout,
    )?;
    let (port, granted) = natpmp_map_response(&resp);
    if port == 0 {
        bail!("the router at {gw} answered without a port");
    }
    let resp = natpmp_request(gw, &[0, 0], 12, cfg.timeout)?;
    let ip = Ipv4Addr::new(resp[8], resp[9], resp[10], resp[11]);
    Ok(Mapping {
        via: Via::NatPmp,
        external: SocketAddrV4::new(ip, port),
        internal_port,
        lifetime: Duration::from_secs(granted.into()),
        gateway: Gateway::NatPmp(gw),
    })
}

fn natpmp_map_request(internal_port: u16, external: Option<u16>, lifetime: u32) -> [u8; 12] {
    let mut req = [0u8; 12];
    req[1] = 2;
    req[4..6].copy_from_slice(&internal_port.to_be_bytes());
    req[6..8].copy_from_slice(&external.unwrap_or(internal_port).to_be_bytes());
    req[8..12].copy_from_slice(&lifetime.to_be_bytes());
    req
}

fn natpmp_map_response(resp: &[u8]) -> (u16, u32) {
    (
        u16::from_be_bytes([resp[10], resp[11]]),
        u32::from_be_bytes([resp[12], resp[13], resp[14], resp[15]]),
    )
}

fn natpmp_request(gw: SocketAddr, req: &[u8], len: usize, timeout: Duration) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind(if gw.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    sock.connect(gw)?;
    let deadline = Instant::now() + timeout;
    let mut wait = Duration::from_millis(250);
    let mut buf = [0u8; 64];
    loop {
        sock.send(req)
            .with_context(|| format!("sending a NAT-PMP request to {gw}"))?;
        let until = (Instant::now() + wait).min(deadline);
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            sock.set_read_timeout(Some(left))?;
            match sock.recv(&mut buf) {
                Ok(n) if n >= 4 && buf[0] == 0 && buf[1] == req[1] + 128 => {
                    let code = u16::from_be_bytes([buf[2], buf[3]]);
                    if code != 0 {
                        bail!("the router at {gw} refused: {}", natpmp_result(code));
                    }
                    if n < len {
                        bail!("the router at {gw} sent a NAT-PMP answer that is too short");
                    }
                    return Ok(buf[..n].to_vec());
                }
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    bail!("the router at {gw} does not answer NAT-PMP requests")
                }
                Err(e) => return Err(e).context(format!("reading the answer from {gw}")),
            }
        }
        if Instant::now() >= deadline {
            bail!(
                "the router at {gw} did not answer NAT-PMP requests within {:.1}s",
                timeout.as_secs_f64()
            );
        }
        wait *= 2;
    }
}

fn natpmp_result(code: u16) -> String {
    match code {
        1 => "it does not support this version of NAT-PMP".into(),
        2 => "it does not allow port forwarding (it may be turned off in its settings)".into(),
        3 => "it is not connected to the internet".into(),
        4 => "it has no ports left to forward".into(),
        5 => "it does not support this request".into(),
        n => format!("result code {n}"),
    }
}

fn default_gateway() -> Option<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    {
        parse_proc_route(&std::fs::read_to_string("/proc/net/route").ok()?)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        let out = std::process::Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        parse_route_get(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        None
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_route(text: &str) -> Option<Ipv4Addr> {
    const RTF_UP: u32 = 1;
    const RTF_GATEWAY: u32 = 2;
    text.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (dest, gw, flags) = (f.get(1)?, f.get(2)?, f.get(3)?);
        let flags = u32::from_str_radix(flags, 16).ok()?;
        if *dest != "00000000" || flags & (RTF_UP | RTF_GATEWAY) != RTF_UP | RTF_GATEWAY {
            return None;
        }
        let gw = u32::from_str_radix(gw, 16).ok()?;
        Some(Ipv4Addr::from(gw.to_ne_bytes())).filter(|ip| !ip.is_unspecified())
    })
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn parse_route_get(text: &str) -> Option<Ipv4Addr> {
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("gateway:")?;
        rest.trim().parse().ok()
    })
}

pub(crate) fn local_ip_towards(ip: IpAddr) -> Option<IpAddr> {
    let s = UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    s.connect(SocketAddr::new(ip, 9)).ok()?;
    Some(s.local_addr().ok()?.ip()).filter(|ip| !ip.is_unspecified())
}

const SEARCH_TARGETS: [&str; 3] = [
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
];

fn upnp_map(cfg: &Config, internal_port: u16, external: Option<u16>) -> Result<Mapping> {
    let found = discover(cfg)?;
    let mut failures = vec![];
    for location in &found {
        match upnp_map_at(cfg, location, internal_port, external) {
            Ok(m) => return Ok(m),
            Err(e) => failures.push(format!("{e:#}")),
        }
    }
    bail!("{}", failures.join("; "))
}

fn discover(cfg: &Config) -> Result<Vec<Url>> {
    let sock = UdpSocket::bind("0.0.0.0:0").context("opening a socket for the UPnP search")?;
    let _ = sock.set_multicast_ttl_v4(2);
    for st in SEARCH_TARGETS {
        let msg = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n",
            cfg.ssdp
        );
        sock.send_to(msg.as_bytes(), cfg.ssdp)
            .context("sending the UPnP search")?;
    }
    let mut deadline = Instant::now() + cfg.timeout;
    let mut found: Vec<Url> = vec![];
    let mut buf = [0u8; 2048];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        sock.set_read_timeout(Some(left))?;
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => break,
            Err(e) => return Err(e).context("reading answers to the UPnP search"),
        };
        let Some(location) = ssdp_location(&String::from_utf8_lossy(&buf[..n])) else {
            continue;
        };
        let Ok(url) = Url::parse(&location) else {
            continue;
        };
        if url.ip() != Some(from.ip()) || found.contains(&url) {
            continue;
        }
        if found.is_empty() {
            deadline = deadline.min(Instant::now() + Duration::from_millis(200));
        }
        found.push(url);
    }
    if found.is_empty() {
        bail!(
            "no router answered the UPnP search within {:.1}s",
            cfg.timeout.as_secs_f64()
        );
    }
    Ok(found)
}

fn ssdp_location(answer: &str) -> Option<String> {
    let mut lines = answer.split("\r\n");
    let status = lines.next()?;
    if !status.starts_with("HTTP/") || status.split_whitespace().nth(1) != Some("200") {
        return None;
    }
    lines.find_map(|l| {
        let (name, value) = l.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("location")
            .then(|| value.trim().to_string())
    })
}

fn upnp_map_at(
    cfg: &Config,
    location: &Url,
    internal_port: u16,
    external: Option<u16>,
) -> Result<Mapping> {
    let (status, body) = http(location, "GET", &[], b"", cfg.timeout)
        .with_context(|| format!("reading the router's description at {location}"))?;
    if status != 200 {
        bail!("the router's description at {location} answered with HTTP status {status}");
    }
    let desc = String::from_utf8_lossy(&body);
    let (service, control) = find_service(&desc)
        .with_context(|| format!("the device at {location} does not offer port forwarding"))?;
    let base = match element(&desc, "URLBase").map(|b| unescape(b.trim())) {
        Some(b) if !b.is_empty() => Url::parse(&b)?,
        _ => location.clone(),
    };
    let control = base.join(&control)?;
    if control.host != location.host {
        bail!("the router at {location} named another machine to send requests to");
    }
    let router = control
        .ip()
        .context("the router's address is not an IP address")?;
    let Some(IpAddr::V4(internal_client)) = local_ip_towards(router) else {
        bail!("this machine has no IPv4 address on the router's network");
    };
    let mut ports = vec![external.unwrap_or(internal_port)];
    for _ in 0..3 {
        ports.push(random_port()?);
    }
    let mut last = None;
    for port in ports {
        match upnp_add(
            cfg,
            &control,
            &service,
            port,
            internal_port,
            internal_client,
        ) {
            Ok(lease) => {
                let ip = match upnp_external_ip(cfg, &control, &service) {
                    Ok(ip) => ip,
                    Err(e) => {
                        let m = Mapping {
                            via: Via::Upnp,
                            external: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port),
                            internal_port,
                            lifetime: lease,
                            gateway: Gateway::Upnp {
                                control: control.clone(),
                                service: service.clone(),
                                internal_client,
                            },
                        };
                        let _ = unmap(cfg, &m);
                        return Err(e);
                    }
                };
                return Ok(Mapping {
                    via: Via::Upnp,
                    external: SocketAddrV4::new(ip, port),
                    internal_port,
                    lifetime: lease,
                    gateway: Gateway::Upnp {
                        control,
                        service,
                        internal_client,
                    },
                });
            }
            Err(e) if fault_code(&e) == Some(718) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("the router forwarded no port")))
}

fn upnp_add(
    cfg: &Config,
    control: &Url,
    service: &str,
    external: u16,
    internal: u16,
    client: Ipv4Addr,
) -> Result<Duration> {
    let add = |lease: u64| {
        soap(
            cfg,
            control,
            service,
            "AddPortMapping",
            &[
                ("NewRemoteHost", String::new()),
                ("NewExternalPort", external.to_string()),
                ("NewProtocol", "TCP".into()),
                ("NewInternalPort", internal.to_string()),
                ("NewInternalClient", client.to_string()),
                ("NewEnabled", "1".into()),
                ("NewPortMappingDescription", DESCRIPTION.into()),
                ("NewLeaseDuration", lease.to_string()),
            ],
        )
    };
    let lease = cfg.lifetime.as_secs().clamp(1, u32::MAX as u64);
    match add(lease) {
        Ok(_) => Ok(Duration::from_secs(lease)),
        Err(e) if fault_code(&e) == Some(725) => add(0).map(|_| Duration::ZERO),
        Err(e) => Err(e),
    }
}

fn upnp_external_ip(cfg: &Config, control: &Url, service: &str) -> Result<Ipv4Addr> {
    let answer = soap(cfg, control, service, "GetExternalIPAddress", &[])?;
    let ip = element(&answer, "NewExternalIPAddress")
        .map(|s| unescape(s.trim()))
        .unwrap_or_default();
    if ip.is_empty() {
        bail!("the router has no public address");
    }
    ip.parse()
        .with_context(|| format!("the router reported {ip:?} as its public address"))
}

fn find_service(desc: &str) -> Option<(String, String)> {
    let mut best: Option<(usize, String, String)> = None;
    for s in elements(desc, "service") {
        let Some(kind) = element(s, "serviceType").map(|t| unescape(t.trim())) else {
            continue;
        };
        let Some(control) = element(s, "controlURL").map(|c| unescape(c.trim())) else {
            continue;
        };
        let rank = [
            "urn:schemas-upnp-org:service:WANIPConnection:2",
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            "urn:schemas-upnp-org:service:WANPPPConnection:1",
        ]
        .iter()
        .position(|k| *k == kind);
        if let Some(rank) = rank {
            if best.as_ref().map_or(true, |(b, _, _)| rank < *b) {
                best = Some((rank, kind, control));
            }
        }
    }
    best.map(|(_, kind, control)| (kind, control))
}

#[derive(Debug)]
struct Fault {
    action: String,
    code: u32,
    text: String,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "the router refused {}: error {} ({})",
            self.action, self.code, self.text
        )
    }
}

impl std::error::Error for Fault {}

fn fault_code(e: &anyhow::Error) -> Option<u32> {
    e.downcast_ref::<Fault>().map(|f| f.code)
}

fn soap(
    cfg: &Config,
    control: &Url,
    service: &str,
    action: &str,
    args: &[(&str, String)],
) -> Result<String> {
    let mut body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service}\">"
    );
    for (name, value) in args {
        body.push_str(&format!("<{name}>{}</{name}>", escape(value)));
    }
    body.push_str(&format!("</u:{action}></s:Body></s:Envelope>\r\n"));
    let headers = [
        ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
        ("SOAPAction", format!("\"{service}#{action}\"")),
    ];
    let (status, answer) = http(control, "POST", &headers, body.as_bytes(), cfg.timeout)
        .with_context(|| format!("sending {action} to the router at {control}"))?;
    let answer = String::from_utf8_lossy(&answer).into_owned();
    if status == 200 {
        return Ok(answer);
    }
    if let Some(code) = element(&answer, "errorCode").and_then(|c| c.trim().parse().ok()) {
        let text = element(&answer, "errorDescription")
            .map(|t| unescape(t.trim()))
            .unwrap_or_default();
        return Err(Fault {
            action: action.into(),
            code,
            text,
        }
        .into());
    }
    bail!("the router answered {action} with HTTP status {status}")
}

fn random_port() -> Result<u16> {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no random numbers available: {e}"))?;
    Ok(49152 + u16::from_be_bytes(b) % 16384)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Url {
    host: String,
    port: u16,
    path: String,
}

impl Url {
    fn parse(s: &str) -> Result<Url> {
        let rest = s
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("http://"))
            .map(|_| &s[7..])
            .with_context(|| format!("{s} is not an http:// URL"))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = if let Some(end) = authority.strip_prefix('[').and_then(|a| a.find(']'))
        {
            let host = &authority[..end + 2];
            match &authority[end + 2..] {
                "" => (host, 80),
                p => (host, p.strip_prefix(':').context("bad port")?.parse()?),
            }
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, p.parse().with_context(|| format!("bad port in {s}"))?),
                None => (authority, 80),
            }
        };
        if host.is_empty() {
            bail!("{s} has no host");
        }
        Ok(Url {
            host: host.to_string(),
            port,
            path: path.to_string(),
        })
    }

    fn ip(&self) -> Option<IpAddr> {
        self.host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .ok()
    }

    fn join(&self, reference: &str) -> Result<Url> {
        if reference
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        {
            return Url::parse(reference);
        }
        let path = if reference.starts_with('/') {
            reference.to_string()
        } else {
            let dir = &self.path[..self.path.rfind('/').map_or(0, |i| i + 1)];
            format!("{}{reference}", if dir.is_empty() { "/" } else { dir })
        };
        Ok(Url {
            path,
            ..self.clone()
        })
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "http://{}:{}{}", self.host, self.port, self.path)
    }
}

fn http(
    url: &Url,
    method: &str,
    headers: &[(&str, String)],
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    let ip = url
        .ip()
        .context("the router's address is not an IP address")?;
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, url.port), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n",
        url.path, url.host, url.port
    );
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    let mut out = req.into_bytes();
    out.extend_from_slice(body);
    stream.write_all(&out)?;
    let mut data = vec![];
    let mut buf = [0u8; 8192];
    loop {
        if let Some(done) = parse_response(&data)? {
            return Ok(done);
        }
        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                bail!(
                    "the router did not finish its answer within {:.1}s",
                    timeout.as_secs_f64()
                )
            }
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            return parse_complete(&data);
        }
        data.extend_from_slice(&buf[..n]);
        if data.len() > MAX_HTTP {
            bail!("the router's answer is larger than {MAX_HTTP} bytes");
        }
    }
}

struct Head {
    status: u16,
    body_start: usize,
    length: Option<usize>,
    chunked: bool,
}

fn parse_head(data: &[u8]) -> Result<Option<Head>> {
    let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&data[..end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .strip_prefix("HTTP/")
        .and_then(|s| s.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("the router sent an answer that is not HTTP: {status_line:?}"))?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("content-length") {
            length = value.parse().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.to_ascii_lowercase().contains("chunked");
        }
    }
    Ok(Some(Head {
        status,
        body_start: end + 4,
        length,
        chunked,
    }))
}

fn parse_response(data: &[u8]) -> Result<Option<(u16, Vec<u8>)>> {
    let Some(head) = parse_head(data)? else {
        return Ok(None);
    };
    let body = &data[head.body_start..];
    if head.chunked {
        return Ok(dechunk(body)?.map(|b| (head.status, b)));
    }
    match head.length {
        Some(n) if body.len() >= n => Ok(Some((head.status, body[..n].to_vec()))),
        _ => Ok(None),
    }
}

fn parse_complete(data: &[u8]) -> Result<(u16, Vec<u8>)> {
    let head = parse_head(data)?.context("the router closed the connection before answering")?;
    let body = &data[head.body_start..];
    if head.chunked {
        return dechunk(body)?
            .map(|b| (head.status, b))
            .context("the router's answer was cut short");
    }
    match head.length {
        Some(n) if body.len() < n => bail!("the router's answer was cut short"),
        Some(n) => Ok((head.status, body[..n].to_vec())),
        None => Ok((head.status, body.to_vec())),
    }
}

fn dechunk(mut data: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut out = vec![];
    loop {
        let Some(eol) = data.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let line = String::from_utf8_lossy(&data[..eol]);
        let size = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size, 16)
            .with_context(|| format!("the router sent a bad chunk size {size:?}"))?;
        data = &data[eol + 2..];
        if size == 0 {
            return Ok(Some(out));
        }
        if data.len() < size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    elements(xml, name).into_iter().next()
}

fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = vec![];
    let mut at = 0;
    while let Some(i) = xml[at..].find('<') {
        let start = at + i + 1;
        let tag_end = match xml[start..].find(|c: char| c == '>' || c == '/' || c.is_whitespace()) {
            Some(j) => start + j,
            None => break,
        };
        let tag = &xml[start..tag_end];
        let local = tag.rsplit(':').next().unwrap_or(tag);
        if local != name || tag.starts_with(['/', '?', '!']) {
            at = start;
            continue;
        }
        let Some(open_end) = xml[tag_end..].find('>').map(|j| tag_end + j) else {
            break;
        };
        if xml[..open_end].ends_with('/') {
            out.push("");
            at = open_end + 1;
            continue;
        }
        let close = format!("</{tag}>");
        let Some(c) = xml[open_end + 1..].find(&close) else {
            break;
        };
        out.push(&xml[open_end + 1..open_end + 1 + c]);
        at = open_end + 1 + c + close.len();
    }
    out
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn scopes() {
        let s = |a: &str| scope(a.parse().unwrap());
        assert_eq!(s("127.0.0.1"), Scope::Loopback);
        assert_eq!(s("192.168.1.20"), Scope::Local);
        assert_eq!(s("10.1.2.3"), Scope::Local);
        assert_eq!(s("172.16.0.1"), Scope::Local);
        assert_eq!(s("172.32.0.1"), Scope::Global);
        assert_eq!(s("169.254.3.4"), Scope::Local);
        assert_eq!(s("100.64.0.1"), Scope::Shared);
        assert_eq!(s("100.127.255.255"), Scope::Shared);
        assert_eq!(s("100.128.0.1"), Scope::Global);
        assert_eq!(s("203.0.113.7"), Scope::Global);
        assert_eq!(s("0.0.0.0"), Scope::Unusable);
        assert_eq!(s("::1"), Scope::Loopback);
        assert_eq!(s("fe80::1"), Scope::Local);
        assert_eq!(s("fd12:3456::1"), Scope::Local);
        assert_eq!(s("2001:db8::5"), Scope::Global);
        assert_eq!(s("::ffff:192.168.1.2"), Scope::Local);
        assert_eq!(s("ff02::1"), Scope::Unusable);
        assert_eq!(scope(Ipv6Addr::UNSPECIFIED.into()), Scope::Unusable);
    }

    #[test]
    fn natpmp_packets() {
        let req = natpmp_map_request(7420, None, 3600);
        assert_eq!(req, [0, 2, 0, 0, 0x1c, 0xfc, 0x1c, 0xfc, 0, 0, 0x0e, 0x10]);
        let req = natpmp_map_request(7420, Some(40000), 7200);
        assert_eq!(&req[6..8], &40000u16.to_be_bytes());
        let resp = [
            0, 130, 0, 0, 0, 0, 0, 9, 0x1c, 0xfc, 0x9c, 0x40, 0, 0, 0x1c, 0x20,
        ];
        assert_eq!(natpmp_map_response(&resp), (40000, 7200));
    }

    #[test]
    fn gateway_from_the_routing_table() {
        let linux =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                     wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
                     wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n";
        let expect = if cfg!(target_endian = "little") {
            Ipv4Addr::new(192, 168, 1, 1)
        } else {
            Ipv4Addr::new(1, 1, 168, 192)
        };
        assert_eq!(parse_proc_route(linux), Some(expect));
        assert_eq!(parse_proc_route("Iface\tDestination\n"), None);
        let mac = "   route to: default\ndestination: default\n       mask: default\n    gateway: 10.0.0.1\n  interface: en0\n";
        assert_eq!(parse_route_get(mac), Some(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn search_answers() {
        let answer = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        assert_eq!(
            ssdp_location(answer).as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );
        assert_eq!(
            ssdp_location("NOTIFY * HTTP/1.1\r\nLOCATION: http://x/\r\n\r\n"),
            None
        );
    }

    #[test]
    fn urls() {
        let u = Url::parse("http://192.168.1.1:5000/rootDesc.xml").unwrap();
        assert_eq!(u.ip(), Some("192.168.1.1".parse().unwrap()));
        assert_eq!((u.port, u.path.as_str()), (5000, "/rootDesc.xml"));
        assert_eq!(
            u.join("/ctl/IPConn").unwrap().to_string(),
            "http://192.168.1.1:5000/ctl/IPConn"
        );
        assert_eq!(u.join("ctl").unwrap().path, "/ctl");
        let deep = Url::parse("HTTP://10.0.0.1/a/b/desc.xml").unwrap();
        assert_eq!(deep.port, 80);
        assert_eq!(deep.join("c/d").unwrap().path, "/a/b/c/d");
        assert_eq!(
            deep.join("http://10.0.0.1:80/x").unwrap(),
            Url::parse("http://10.0.0.1/x").unwrap()
        );
        let v6 = Url::parse("http://[fe80::1]:49000/igd.xml").unwrap();
        assert_eq!(v6.ip(), Some("fe80::1".parse().unwrap()));
        assert!(Url::parse("https://192.168.1.1/").is_err());
        assert!(Url::parse("http://:80/").is_err());
    }

    #[test]
    fn http_answers() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(
            parse_response(plain).unwrap(),
            Some((200, b"hello".to_vec()))
        );
        assert_eq!(parse_response(&plain[..plain.len() - 1]).unwrap(), None);
        let chunked = b"HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n";
        assert_eq!(
            parse_response(chunked).unwrap(),
            Some((500, b"abcde".to_vec()))
        );
        assert_eq!(parse_response(&chunked[..chunked.len() - 5]).unwrap(), None);
        let no_length = b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\nbody";
        assert_eq!(parse_response(no_length).unwrap(), None);
        assert_eq!(parse_complete(no_length).unwrap(), (200, b"body".to_vec()));
        assert!(parse_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").is_err());
        assert!(parse_response(b"SSH-2.0-OpenSSH\r\n\r\n").is_err());
    }

    #[test]
    fn router_descriptions() {
        let desc = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><URLBase>http://192.168.1.1:5000</URLBase>
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
<controlURL>/ctl/L3F</controlURL></service></serviceList>
<deviceList><device><deviceList><device><serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/PPP</controlURL></service>
<service>
  <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
  <controlURL>/ctl/IPConn?a=1&amp;b=2</controlURL>
</service></serviceList></device></deviceList></device></deviceList></device></root>"#;
        assert_eq!(
            find_service(desc),
            Some((
                "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
                "/ctl/IPConn?a=1&b=2".into()
            ))
        );
        assert_eq!(element(desc, "URLBase"), Some("http://192.168.1.1:5000"));
        assert_eq!(find_service("<root><service/></root>"), None);
        let fault = r#"<s:Envelope><s:Body><s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
        assert_eq!(element(fault, "errorCode"), Some("718"));
        let ip = "<u:GetExternalIPAddressResponse xmlns:u=\"x\"><NewExternalIPAddress>203.0.113.7</NewExternalIPAddress></u:GetExternalIPAddressResponse>";
        assert_eq!(element(ip, "NewExternalIPAddress"), Some("203.0.113.7"));
        assert_eq!(
            elements("<a:x>1</a:x><x>2</x><xy>3</xy>", "x"),
            vec!["1", "2"]
        );
        assert_eq!(escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&apos;");
        assert_eq!(unescape("&amp;lt;"), "&lt;");
    }
}
