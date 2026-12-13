//! Several sessions behind one shared port (a front door), in one process and in two
//! hubs that stand in for two processes.

use rsr_kvc::door;
use rsr_kvc::ticket::Ticket;
use rsr_kvc::wire::{read_msg, Msg};
use rsr_kvc::{Event, Hub, Node, Options, Role};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn opts(name: &str) -> Options {
    Options {
        grace: ms(500),
        heartbeat: ms(100),
        timeout: ms(1000),
        write_timeout: ms(10_000),
        ..Options::named(name)
    }
}

fn behind(name: &str, listen: &str, routes: &Path) -> Options {
    Options {
        listen: listen.to_string(),
        registry: Some(routes.to_path_buf()),
        ..opts(name)
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(ms(10));
    }
}

fn wait_for_event(node: &Node, what: &str, pred: impl Fn(&Event) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = vec![];
    loop {
        seen.extend(node.events());
        if seen.iter().any(&pred) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}; saw {seen:?}"
        );
        node.wait_for_change(node.seq(), ms(50));
    }
}

fn get(node: &Node, key: &str) -> Option<String> {
    node.get(key).map(|v| String::from_utf8(v).unwrap())
}

fn routes_in(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_str().unwrap();
            name.len() == 32 && name.chars().all(|c| c.is_ascii_hexdigit())
        })
        .collect()
}

#[test]
fn two_sessions_share_one_port_and_keep_their_writes_apart() {
    let routes = tempfile::tempdir().unwrap();
    let listen = format!("127.0.0.1:{}", free_port());
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let ana = Node::create(dirs[0].path(), behind("ana", &listen, routes.path())).unwrap();
    let bob = Node::create(dirs[1].path(), behind("bob", &listen, routes.path())).unwrap();
    assert_eq!(ana.addrs(), vec![listen.clone()]);
    assert_eq!(bob.addrs(), vec![listen.clone()]);
    assert_ne!(ana.session().id, bob.session().id);
    ana.put("who", "ana's session").unwrap();
    bob.put("who", "bob's session").unwrap();

    let kai = Node::join(dirs[2].path(), &ana.ticket(), opts("kai")).unwrap();
    let lia = Node::join(dirs[3].path(), &bob.ticket(), opts("lia")).unwrap();
    assert_eq!(get(&kai, "who").as_deref(), Some("ana's session"));
    assert_eq!(get(&lia, "who").as_deref(), Some("bob's session"));
    assert_eq!(kai.status().creator.unwrap().id, ana.id());
    assert_eq!(lia.status().creator.unwrap().id, bob.id());

    kai.put("from-kai", "1").unwrap();
    lia.put("from-lia", "1").unwrap();
    eventually("ana has kai's write", || get(&ana, "from-kai").is_some());
    eventually("bob has lia's write", || get(&bob, "from-lia").is_some());
    assert_eq!(get(&ana, "from-lia"), None);
    assert_eq!(get(&bob, "from-kai"), None);
    assert_eq!(get(&lia, "from-kai"), None);
    assert_eq!(
        routes_in(routes.path()).len(),
        2,
        "one route per node behind the door"
    );
}

#[test]
fn a_joiner_behind_the_same_port_reaches_the_creator_not_itself() {
    let routes = tempfile::tempdir().unwrap();
    let listen = format!("127.0.0.1:{}", free_port());
    let (a, k, m) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let ana = Node::create(a.path(), behind("ana", &listen, routes.path())).unwrap();
    ana.put("a", "1").unwrap();
    let kai = Node::join(
        k.path(),
        &ana.ticket(),
        behind("kai", &listen, routes.path()),
    )
    .unwrap();
    assert_eq!(get(&kai, "a").as_deref(), Some("1"));
    assert_eq!(kai.status().role, Role::Joiner);
    assert_eq!(kai.status().creator.unwrap().id, ana.id());
    assert_eq!(
        kai.addrs(),
        ana.addrs(),
        "both are reached through the same port"
    );
    kai.put("b", "2").unwrap();
    eventually("ana has kai's write", || get(&ana, "b").is_some());

    ana.leave();
    wait_for_event(&kai, "kai to take over", |e| {
        matches!(e, Event::TookOver { .. })
    });
    let t: Ticket = kai.ticket().parse().unwrap();
    assert_eq!(t.host, kai.id());
    assert_eq!(t.addrs, vec![listen.clone()]);
    let mo = Node::join(m.path(), &kai.ticket(), opts("mo")).unwrap();
    assert_eq!(get(&mo, "b").as_deref(), Some("2"));
    assert_eq!(mo.status().creator.unwrap().id, kai.id());
}

#[test]
fn another_process_takes_over_the_port_when_its_holder_leaves() {
    let routes = tempfile::tempdir().unwrap();
    let listen = format!("127.0.0.1:{}", free_port());
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let ana = Node::create(
        dirs[0].path(),
        Options {
            hub: Some(Hub::new()),
            ..behind("ana", &listen, routes.path())
        },
    )
    .unwrap();
    let bob = Node::create(
        dirs[1].path(),
        Options {
            hub: Some(Hub::new()),
            ..behind("bob", &listen, routes.path())
        },
    )
    .unwrap();
    assert_eq!(bob.addrs(), vec![listen.clone()]);
    bob.put("x", "1").unwrap();
    let kai = Node::join(dirs[2].path(), &bob.ticket(), opts("kai")).unwrap();
    assert_eq!(get(&kai, "x").as_deref(), Some("1"));

    ana.leave();
    let left = Instant::now();
    let lia = loop {
        match Node::join(dirs[3].path(), &bob.ticket(), opts("lia")) {
            Ok(n) => break n,
            Err(e) => assert!(
                left.elapsed() < Duration::from_secs(3),
                "nobody took over the port: {e:#}"
            ),
        }
        std::thread::sleep(ms(50));
    };
    assert!(left.elapsed() < Duration::from_secs(3));
    assert_eq!(get(&lia, "x").as_deref(), Some("1"));
    bob.put("y", "2").unwrap();
    eventually("kai still follows bob", || get(&kai, "y").is_some());
    eventually("lia follows bob", || get(&lia, "y").is_some());
}

#[test]
fn a_connection_naming_an_unknown_node_is_refused_and_closed() {
    let routes = tempfile::tempdir().unwrap();
    let listen = format!("127.0.0.1:{}", free_port());
    let a = tempfile::tempdir().unwrap();
    let _ana = Node::create(a.path(), behind("ana", &listen, routes.path())).unwrap();
    let solo_dir = tempfile::tempdir().unwrap();
    let solo = Node::create(solo_dir.path(), opts("solo")).unwrap();
    for target in [listen.clone(), solo.addr()] {
        let s = TcpStream::connect(&target).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        door::write_preamble(&mut &s, &[0x42; 16]).unwrap();
        match read_msg(&mut &s, 1 << 16).unwrap() {
            Msg::Refused { reason } => assert!(reason.contains("key"), "{reason}"),
            other => panic!("{target} sent {} instead of Refused", other.kind()),
        }
        let mut rest = vec![];
        assert_eq!(
            (&s).read_to_end(&mut rest).unwrap(),
            0,
            "{target} closed it"
        );
    }
    let mut s = TcpStream::connect(&listen).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut rest = vec![];
    assert_eq!(s.read_to_end(&mut rest).unwrap_or(0), 0);
}

#[test]
fn a_node_leaving_removes_its_route_and_the_port_is_freed() {
    let routes = tempfile::tempdir().unwrap();
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let a = tempfile::tempdir().unwrap();
    let ana = Node::create(a.path(), behind("ana", &listen, routes.path())).unwrap();
    assert_eq!(routes_in(routes.path()).len(), 1);
    ana.leave();
    assert!(routes_in(routes.path()).is_empty());
    TcpListener::bind(&listen).expect("the last node to leave frees the port");
}

#[test]
fn a_port_taken_by_another_program_is_reported() {
    let routes = tempfile::tempdir().unwrap();
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = taken.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for conn in taken.incoming() {
            std::thread::sleep(ms(1500));
            drop(conn);
        }
    });
    let a = tempfile::tempdir().unwrap();
    let err = Node::create(a.path(), behind("ana", &listen, routes.path()))
        .err()
        .expect("the port is taken");
    assert!(
        format!("{err:#}").contains("in use by another program"),
        "{err:#}"
    );
}

#[test]
fn a_resumed_node_comes_back_behind_the_same_port() {
    let routes = tempfile::tempdir().unwrap();
    let listen = format!("127.0.0.1:{}", free_port());
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(a.path(), behind("ana", &listen, routes.path())).unwrap();
    ana.put("a", "1").unwrap();
    let ticket = ana.ticket();
    ana.leave();
    let ana = Node::resume(
        a.path(),
        Options {
            registry: Some(routes.path().to_path_buf()),
            ..opts("ana")
        },
    )
    .unwrap();
    assert_eq!(ana.addrs(), vec![listen.clone()]);
    let kai = Node::join(k.path(), &ticket, opts("kai")).unwrap();
    assert_eq!(get(&kai, "a").as_deref(), Some("1"));
}

#[test]
fn a_join_code_names_its_host_and_survives_copying() {
    let a = tempfile::tempdir().unwrap();
    let ana = Node::create(a.path(), opts("ana")).unwrap();
    let code = ana.ticket();
    let t: Ticket = code.parse().unwrap();
    assert_eq!(t.host, ana.id());
    assert_eq!(t.session, ana.session().id);
    assert_eq!(t.to_string().parse::<Ticket>().unwrap(), t);
    let mut changed: Vec<char> = code.chars().collect();
    changed[30] = if changed[30] == 'A' { 'B' } else { 'A' };
    let changed: String = changed.into_iter().collect();
    let err = changed.parse::<Ticket>().unwrap_err();
    assert!(
        format!("{err:#}").contains("changed when it was copied"),
        "{err:#}"
    );
}

#[test]
fn another_process_takes_over_the_port_when_its_holder_dies() {
    let routes = tempfile::tempdir().unwrap();
    let listen = format!("127.0.0.1:{}", free_port());
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let in_hub = |name: &str| Options {
        hub: Some(Hub::new()),
        ..behind(name, &listen, routes.path())
    };
    let ana = Node::create(dirs[0].path(), in_hub("ana")).unwrap();
    let bob = Node::create(dirs[1].path(), in_hub("bob")).unwrap();
    bob.put("x", "1").unwrap();
    ana.crash();
    let died = Instant::now();
    let kai = loop {
        match Node::join(dirs[2].path(), &bob.ticket(), opts("kai")) {
            Ok(n) => break n,
            Err(e) => assert!(
                died.elapsed() < Duration::from_secs(3),
                "nobody took over the port: {e:#}"
            ),
        }
        std::thread::sleep(ms(50));
    };
    assert_eq!(get(&kai, "x").as_deref(), Some("1"));
}
