//! Nodes ask a fake router on localhost to forward their port: one that speaks NAT-PMP,
//! and one that speaks UPnP.

use rsr_kvc::portmap::{self, Via};
use rsr_kvc::ticket::Ticket;
use rsr_kvc::{Event, Hub, Node, Options, Router};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(ms(10));
    }
}

fn closed_udp_port() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

fn router(natpmp: SocketAddr, ssdp: SocketAddr) -> portmap::Config {
    portmap::Config {
        natpmp_gateway: Some(natpmp),
        ssdp,
        timeout: ms(500),
        retry: Duration::from_secs(60),
        on_loopback: true,
        ..portmap::Config::default()
    }
}

fn opts(name: &str, router: Option<portmap::Config>) -> Options {
    Options {
        grace: ms(500),
        heartbeat: ms(100),
        timeout: ms(1000),
        port_mapping: router,
        ..Options::named(name)
    }
}

fn ticket_addrs(node: &Node) -> Vec<String> {
    node.ticket().parse::<Ticket>().unwrap().addrs
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NatPmpMap {
    internal: u16,
    external: u16,
    lifetime: u32,
}

struct FakeNatPmp {
    addr: SocketAddr,
    maps: Arc<Mutex<Vec<NatPmpMap>>>,
}

impl FakeNatPmp {
    fn start(public: Ipv4Addr, granted: Option<u32>, delay: Duration) -> FakeNatPmp {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let maps = Arc::new(Mutex::new(vec![]));
        let log = maps.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    return;
                };
                let epoch = 1234u32.to_be_bytes();
                match &buf[..n] {
                    [0, 0] => {
                        let mut r = vec![0, 128, 0, 0];
                        r.extend_from_slice(&epoch);
                        r.extend_from_slice(&public.octets());
                        let _ = sock.send_to(&r, from);
                    }
                    [0, 2, 0, 0, req @ ..] if req.len() == 8 => {
                        let internal = u16::from_be_bytes([req[0], req[1]]);
                        let external = u16::from_be_bytes([req[2], req[3]]);
                        let lifetime = u32::from_be_bytes([req[4], req[5], req[6], req[7]]);
                        log.lock().unwrap().push(NatPmpMap {
                            internal,
                            external,
                            lifetime,
                        });
                        std::thread::sleep(delay);
                        let mut r = vec![0, 130, 0, 0];
                        r.extend_from_slice(&epoch);
                        r.extend_from_slice(&internal.to_be_bytes());
                        let (external, lifetime) = match lifetime {
                            0 => (0, 0),
                            _ => (external, granted.unwrap_or(lifetime)),
                        };
                        r.extend_from_slice(&external.to_be_bytes());
                        r.extend_from_slice(&lifetime.to_be_bytes());
                        let _ = sock.send_to(&r, from);
                    }
                    _ => {}
                }
            }
        });
        FakeNatPmp { addr, maps }
    }

    fn maps(&self) -> Vec<NatPmpMap> {
        self.maps.lock().unwrap().clone()
    }

    fn removed(&self, internal: u16) -> bool {
        self.maps()
            .iter()
            .any(|m| m.internal == internal && m.lifetime == 0)
    }
}

struct FakeUpnp {
    ssdp: SocketAddr,
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

impl FakeUpnp {
    fn start(public: Ipv4Addr, taken: Vec<u16>) -> FakeUpnp {
        let http = TcpListener::bind("127.0.0.1:0").unwrap();
        let location = format!("http://{}/rootDesc.xml", http.local_addr().unwrap());
        let ssdp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ssdp_addr = ssdp.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = ssdp.recv_from(&mut buf) {
                if String::from_utf8_lossy(&buf[..n]).starts_with("M-SEARCH") {
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: \
                         urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
                         LOCATION: {location}\r\n\r\n"
                    );
                    let _ = ssdp.send_to(answer.as_bytes(), from);
                }
            }
        });
        let calls = Arc::new(Mutex::new(vec![]));
        let log = calls.clone();
        std::thread::spawn(move || {
            for stream in http.incoming() {
                let Ok(stream) = stream else { return };
                let (log, taken) = (log.clone(), taken.clone());
                std::thread::spawn(move || serve_upnp(stream, public, &taken, &log));
            }
        });
        FakeUpnp {
            ssdp: ssdp_addr,
            calls,
        }
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }
}

fn serve_upnp(
    mut stream: TcpStream,
    public: Ipv4Addr,
    taken: &[u16],
    log: &Mutex<Vec<(String, String)>>,
) {
    let mut data = vec![];
    let mut buf = [0u8; 4096];
    let (head, body) = loop {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            return;
        }
        data.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&data).into_owned();
        let Some(end) = text.find("\r\n\r\n") else {
            continue;
        };
        let length = text[..end]
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .map_or(0, |n| n.trim().parse().unwrap());
        if data.len() >= end + 4 + length {
            break (text[..end].to_string(), text[end + 4..].to_string());
        }
    };
    let field = |name: &str| {
        let open = format!("<{name}>");
        let start = body.find(&open)? + open.len();
        let end = body[start..].find('<')? + start;
        Some(body[start..end].to_string())
    };
    let ok = |body: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let answer = if head.starts_with("GET /rootDesc.xml ") {
        let desc = r#"<?xml version="1.0"?><root><device><deviceList><device><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></deviceList></device></root>"#;
        let (a, b) = desc.split_at(100);
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
            a.len(),
            b.len()
        )
    } else if head.starts_with("POST /ctl/IPConn ") {
        let action = head
            .lines()
            .find_map(|l| l.strip_prefix("SOAPAction: "))
            .and_then(|a| a.trim().trim_matches('"').split('#').nth(1))
            .unwrap_or_default()
            .to_string();
        log.lock().unwrap().push((action.clone(), body.clone()));
        match action.as_str() {
            "AddPortMapping" => {
                let port: u16 = field("NewExternalPort").unwrap().parse().unwrap();
                if taken.contains(&port) {
                    let fault = "<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>";
                    format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{fault}",
                        fault.len()
                    )
                } else {
                    ok("<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>")
                }
            }
            "GetExternalIPAddress" => ok(&format!(
                "<s:Envelope><s:Body><u:GetExternalIPAddressResponse xmlns:u=\"x\"><NewExternalIPAddress>{public}</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
            )),
            _ => ok("<s:Envelope><s:Body/></s:Envelope>"),
        }
    } else {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
    };
    let _ = stream.write_all(answer.as_bytes());
}

fn port_of(addr: &str) -> u16 {
    addr.parse::<SocketAddr>().unwrap().port()
}

#[test]
fn the_routers_public_address_is_in_the_join_code_until_the_host_leaves() {
    let public = Ipv4Addr::new(203, 0, 113, 7);
    let nat = FakeNatPmp::start(public, None, Duration::ZERO);
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(
        a.path(),
        opts("ana", Some(router(nat.addr, closed_udp_port()))),
    )
    .unwrap();
    let port = port_of(&ana.addr());
    let addrs = ticket_addrs(&ana);
    assert_eq!(
        addrs,
        vec![format!("127.0.0.1:{port}"), format!("{public}:{port}")]
    );
    assert_eq!(
        ana.router(),
        Router::Forwarded {
            via: Via::NatPmp,
            external: SocketAddrV4::new(public, port),
        }
    );
    assert_eq!(
        nat.maps()[0],
        NatPmpMap {
            internal: port,
            external: port,
            lifetime: 3600,
        }
    );
    assert!(!ana.events().iter().any(|e| matches!(e, Event::Router(_))));

    ana.put("a", "1").unwrap();
    let kai = Node::join(k.path(), &ana.ticket(), opts("kai", None)).unwrap();
    assert_eq!(kai.get("a").as_deref(), Some(&b"1"[..]));
    let creator = kai.status().creator.unwrap();
    assert!(
        creator.addrs.contains(&format!("{public}:{port}")),
        "{creator:?}"
    );

    assert!(!nat.removed(port));
    ana.leave();
    assert!(nat.removed(port), "{:?}", nat.maps());
}

#[test]
fn the_forwarding_is_renewed_and_left_in_place_by_a_crash() {
    let public = Ipv4Addr::new(203, 0, 113, 7);
    let nat = FakeNatPmp::start(public, Some(2), Duration::ZERO);
    let a = tempfile::tempdir().unwrap();
    let ana = Node::create(
        a.path(),
        opts("ana", Some(router(nat.addr, closed_udp_port()))),
    )
    .unwrap();
    let port = port_of(&ana.addr());
    eventually("the forwarding is renewed twice", || nat.maps().len() >= 3);
    assert!(nat
        .maps()
        .iter()
        .all(|m| m.internal == port && m.external == port));
    ana.crash();
    std::thread::sleep(ms(200));
    assert!(!nat.removed(port));
}

#[test]
fn upnp_is_used_when_the_router_does_not_answer_nat_pmp() {
    let public = Ipv4Addr::new(198, 51, 100, 4);
    let a = tempfile::tempdir().unwrap();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let upnp = FakeUpnp::start(public, vec![port]);
    let routes = tempfile::tempdir().unwrap();
    let ana = Node::create(
        a.path(),
        Options {
            listen: format!("127.0.0.1:{port}"),
            registry: Some(routes.path().to_path_buf()),
            ..opts("ana", Some(router(closed_udp_port(), upnp.ssdp)))
        },
    )
    .unwrap();
    let addrs = ticket_addrs(&ana);
    let Router::Forwarded { via, external } = ana.router() else {
        panic!("{:?}", ana.router());
    };
    assert_eq!(via, Via::Upnp);
    assert_eq!(*external.ip(), public);
    assert_ne!(external.port(), port);
    assert_eq!(
        addrs,
        vec![format!("127.0.0.1:{port}"), external.to_string()]
    );
    let calls = upnp.calls();
    let adds: Vec<&String> = calls
        .iter()
        .filter(|(a, _)| a == "AddPortMapping")
        .map(|(_, b)| b)
        .collect();
    assert_eq!(adds.len(), 2, "{calls:?}");
    assert!(adds[0].contains(&format!("<NewExternalPort>{port}</NewExternalPort>")));
    assert!(adds[1].contains(&format!("<NewInternalPort>{port}</NewInternalPort>")));
    assert!(adds[1].contains("<NewInternalClient>127.0.0.1</NewInternalClient>"));
    assert!(adds[1].contains("<NewProtocol>TCP</NewProtocol>"));

    ana.leave();
    let removed = upnp.calls().into_iter().any(|(a, b)| {
        a == "DeletePortMapping"
            && b.contains(&format!(
                "<NewExternalPort>{}</NewExternalPort>",
                external.port()
            ))
    });
    assert!(removed, "{:?}", upnp.calls());
}

#[test]
fn a_router_behind_another_network_is_not_given_out() {
    let nat = FakeNatPmp::start(Ipv4Addr::new(100, 64, 0, 9), None, Duration::ZERO);
    let a = tempfile::tempdir().unwrap();
    let ana = Node::create(
        a.path(),
        opts("ana", Some(router(nat.addr, closed_udp_port()))),
    )
    .unwrap();
    let port = port_of(&ana.addr());
    assert_eq!(ticket_addrs(&ana), vec![format!("127.0.0.1:{port}")]);
    assert!(
        matches!(ana.router(), Router::Private { .. }),
        "{:?}",
        ana.router()
    );
    assert!(nat.removed(port), "the useless forwarding was removed");
}

#[test]
fn no_router_is_asked_when_listening_on_this_machine_only() {
    let nat = FakeNatPmp::start(Ipv4Addr::new(203, 0, 113, 7), None, Duration::ZERO);
    let a = tempfile::tempdir().unwrap();
    let ana = Node::create(
        a.path(),
        opts(
            "ana",
            Some(portmap::Config {
                on_loopback: false,
                ..router(nat.addr, closed_udp_port())
            }),
        ),
    )
    .unwrap();
    assert!(matches!(ana.router(), Router::NotAsked(_)));
    assert_eq!(ticket_addrs(&ana).len(), 1);
    assert!(nat.maps().is_empty());
}

#[test]
fn the_host_learns_a_joiners_public_address_when_its_router_answers() {
    let public = Ipv4Addr::new(203, 0, 113, 8);
    let nat = FakeNatPmp::start(public, None, ms(300));
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(a.path(), opts("ana", None)).unwrap();
    let kai = Node::join(
        k.path(),
        &ana.ticket(),
        opts("kai", Some(router(nat.addr, closed_udp_port()))),
    )
    .unwrap();
    let kai_port = port_of(&kai.addr());
    let theirs = format!("{public}:{kai_port}");
    eventually("ana knows kai's public address", || {
        ana.status()
            .peers
            .iter()
            .any(|p| p.id == kai.id() && p.addrs.contains(&theirs))
    });
    assert_eq!(kai.addrs(), vec![format!("127.0.0.1:{kai_port}"), theirs]);
}

#[test]
fn only_the_process_holding_a_shared_port_asks_the_router_and_a_successor_asks_again() {
    let public = Ipv4Addr::new(203, 0, 113, 9);
    let nat = FakeNatPmp::start(public, None, Duration::ZERO);
    let routes = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let listen = format!("127.0.0.1:{port}");
    let shared = |name: &str| Options {
        listen: listen.clone(),
        registry: Some(routes.path().to_path_buf()),
        hub: Some(Hub::new()),
        ..opts(name, Some(router(nat.addr, closed_udp_port())))
    };
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(a.path(), shared("ana")).unwrap();
    let bob = Node::create(b.path(), shared("bob")).unwrap();
    let forwarded = Router::Forwarded {
        via: Via::NatPmp,
        external: SocketAddrV4::new(public, port),
    };
    let both = vec![listen.clone(), format!("{public}:{port}")];
    assert_eq!(ticket_addrs(&ana), both);
    assert_eq!(
        ticket_addrs(&bob),
        both,
        "bob gives out what ana's router said"
    );
    assert_eq!(bob.router(), forwarded);
    let asked = || nat.maps().iter().filter(|m| m.lifetime != 0).count();
    assert_eq!(asked(), 1, "only the holder asks: {:?}", nat.maps());

    ana.leave();
    assert!(nat.removed(port), "{:?}", nat.maps());
    eventually("bob's process takes over and asks the router", || {
        asked() == 2
    });
    eventually("bob gives out the public address again", || {
        bob.router() == forwarded && bob.addrs() == both
    });
    bob.leave();
    let removals = nat.maps().iter().filter(|m| m.lifetime == 0).count();
    assert_eq!(removals, 2, "{:?}", nat.maps());
}
