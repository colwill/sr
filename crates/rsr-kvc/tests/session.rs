//! Two users' nodes in one process, talking over real TCP connections on localhost.

use rsr_kvc::ticket::{Key, Ticket};
use rsr_kvc::{Event, Expect, Node, Op, Options, Outcome, Role};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn opts(name: &str, grace: Duration) -> Options {
    Options {
        grace,
        heartbeat: ms(100),
        timeout: ms(1000),
        write_timeout: ms(10_000),
        ..Options::named(name)
    }
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(ms(10));
    }
}

fn wait_for_event(node: &Node, what: &str, pred: impl Fn(&Event) -> bool) -> Vec<Event> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = vec![];
    loop {
        seen.extend(node.events());
        if seen.iter().any(&pred) {
            return seen;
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

struct Pair {
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    ana_dir: std::path::PathBuf,
    kai_dir: std::path::PathBuf,
    ana: Node,
    kai: Node,
}

fn pair(grace: Duration) -> Pair {
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(a.path(), opts("ana", grace)).unwrap();
    ana.put("before-join", "1").unwrap();
    let kai = Node::join(k.path(), &ana.ticket(), opts("kai", grace)).unwrap();
    wait_for_event(
        &ana,
        "kai to join",
        |e| matches!(e, Event::PeerJoined(p) if p.name == "kai"),
    );
    Pair {
        ana_dir: a.path().to_path_buf(),
        kai_dir: k.path().to_path_buf(),
        _dirs: (a, k),
        ana,
        kai,
    }
}

#[test]
fn a_joiner_receives_the_cache_and_then_each_new_record() {
    let p = pair(Duration::from_secs(10));
    assert_eq!(get(&p.kai, "before-join").as_deref(), Some("1"));
    assert_eq!(p.kai.status().role, Role::Joiner);
    assert_eq!(p.kai.session(), p.ana.session());

    for i in 0..20 {
        p.ana.put(format!("k{i}"), format!("v{i}")).unwrap();
    }
    p.ana.delete("k3").unwrap();
    eventually("kai has every record", || p.kai.seq() == p.ana.seq());
    assert_eq!(p.kai.scan("k"), p.ana.scan("k"));
    assert_eq!(get(&p.kai, "k3"), None);
    assert_eq!(p.kai.stats().snapshots_received, 0);
    assert_eq!(p.kai.stats().records_received, 22);
}

#[test]
fn after_sync_a_joiner_sees_the_creators_latest_writes() {
    let p = pair(Duration::from_secs(10));
    for i in 0..50 {
        let seq = p.ana.put(format!("k{i}"), vec![i as u8; 4096]).unwrap();
        assert_eq!(p.kai.sync(Duration::from_secs(5)).unwrap(), seq);
        assert_eq!(p.kai.get(&format!("k{i}")), Some(vec![i as u8; 4096]));
    }
    assert_eq!(p.ana.sync(Duration::from_secs(5)).unwrap(), p.ana.seq());
}

#[test]
fn a_joiner_far_behind_receives_a_full_copy() {
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(a.path(), opts("ana", ms(500))).unwrap();
    for i in 0..5 {
        ana.put(format!("k{i}"), "x").unwrap();
    }
    ana.compact().unwrap();
    let kai = Node::join(k.path(), &ana.ticket(), opts("kai", ms(500))).unwrap();
    assert_eq!(kai.stats().snapshots_received, 1);
    assert_eq!(kai.scan(""), ana.scan(""));
    ana.put("after", "y").unwrap();
    eventually("kai has the next record", || get(&kai, "after").is_some());
    assert_eq!(kai.stats().records_received, 1);
}

#[test]
fn a_joiners_writes_are_ordered_by_the_creator() {
    let p = pair(Duration::from_secs(10));
    let seq = p.kai.put("from-kai", "hello").unwrap();
    assert_eq!(get(&p.kai, "from-kai").as_deref(), Some("hello"));
    assert_eq!(p.kai.seq(), seq);
    eventually("ana has kai's write", || p.ana.seq() >= seq);
    assert_eq!(get(&p.ana, "from-kai").as_deref(), Some("hello"));

    assert!(p.kai.put_if_absent("slot:1", "kai").unwrap());
    assert!(!p.ana.put_if_absent("slot:1", "ana").unwrap());
    assert!(p.ana.put_if_absent("slot:2", "ana").unwrap());
    eventually("kai has slot 2", || p.kai.get("slot:2").is_some());
    assert!(!p.kai.put_if_absent("slot:2", "kai").unwrap());
    assert!(p
        .kai
        .compare_and_swap("slot:1", Some(b"kai"), Some(b"kai2".to_vec()))
        .unwrap());
    assert!(!p
        .kai
        .compare_and_swap("slot:1", Some(b"kai"), Some(b"kai3".to_vec()))
        .unwrap());
    let before = p.kai.seq();
    let outcome = p
        .kai
        .write(
            vec![Expect::equals("slot:2", "ana"), Expect::absent("slot:9")],
            vec![Op::put("slot:9", "both"), Op::delete("slot:2")],
        )
        .unwrap();
    assert_eq!(outcome, Outcome::Committed(before + 1));
    eventually("both copies agree", || p.ana.seq() == p.kai.seq());
    assert_eq!(p.ana.scan(""), p.kai.scan(""));
    assert_eq!(get(&p.ana, "slot:1").as_deref(), Some("kai2"));
    assert_eq!(get(&p.ana, "slot:2"), None);
}

#[test]
fn a_joiner_that_restarts_receives_only_what_it_missed() {
    let p = pair(Duration::from_secs(10));
    p.ana.put("a", "1").unwrap();
    eventually("kai has a", || get(&p.kai, "a").is_some());
    p.kai.crash();
    wait_for_event(&p.ana, "kai to drop", |e| matches!(e, Event::PeerLeft(_)));
    p.ana.put("b", "2").unwrap();
    p.ana.put("c", "3").unwrap();

    let kai = Node::resume(&p.kai_dir, opts("kai", Duration::from_secs(10))).unwrap();
    eventually("kai has caught up", || kai.seq() == p.ana.seq());
    assert_eq!(get(&kai, "c").as_deref(), Some("3"));
    assert_eq!(kai.stats().records_received, 2);
    assert_eq!(kai.stats().snapshots_received, 0);
    assert_eq!(kai.session(), p.ana.session());
}

#[test]
fn the_joiner_takes_over_at_once_when_the_creator_leaves() {
    let p = pair(Duration::from_secs(30));
    p.ana.put("a", "1").unwrap();
    eventually("kai has a", || get(&p.kai, "a").is_some());
    let first = p.ana.session();
    let last = p.ana.seq();
    let started = Instant::now();
    p.ana.leave();

    let events = wait_for_event(&p.kai, "kai to take over", |e| {
        matches!(e, Event::TookOver { .. })
    });
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(events.contains(&Event::CreatorLeft {
        creator: "ana".into()
    }));
    assert!(p.kai.is_creator());
    let second = p.kai.session();
    assert_ne!(second.id, first.id);
    assert_eq!(second.parent(), Some(first.id.as_str()));
    assert_eq!(second.start_seq, last);
    assert_eq!(second.creator, "kai");
    assert_eq!(
        get(&p.kai, "a").as_deref(),
        Some("1"),
        "the cache is intact"
    );
    p.kai.put("b", "2").unwrap();

    let ana = Node::resume(&p.ana_dir, opts("ana", Duration::from_secs(30))).unwrap();
    let events = wait_for_event(&ana, "ana to follow kai", |e| {
        matches!(e, Event::CreatorChanged { .. })
    });
    assert!(events.contains(&Event::CreatorChanged {
        session: second.clone()
    }));
    assert_eq!(ana.status().role, Role::Joiner);
    assert_eq!(ana.session(), second);
    assert_eq!(get(&ana, "b").as_deref(), Some("2"));
    ana.put("c", "3").unwrap();
    eventually("kai has ana's write", || get(&p.kai, "c").is_some());
}

#[test]
fn a_host_that_missed_the_take_over_follows_the_newer_session() {
    let p = pair(Duration::from_secs(30));
    p.ana.leave();
    wait_for_event(&p.kai, "kai to take over", |e| {
        matches!(e, Event::TookOver { .. })
    });
    p.kai.put("written-while-ana-was-away", "1").unwrap();
    let newer = p.kai.session();
    p.kai.leave();

    let ana = Node::resume(&p.ana_dir, opts("ana", Duration::from_secs(30))).unwrap();
    assert!(ana.is_creator());
    assert_ne!(ana.session(), newer);
    let kai = Node::resume(&p.kai_dir, opts("kai", Duration::from_secs(30))).unwrap();
    assert!(kai.is_creator());
    assert_eq!(kai.session(), newer);
    wait_for_event(
        &ana,
        "ana to follow kai",
        |e| matches!(e, Event::CreatorChanged { session } if *session == newer),
    );
    assert_eq!(ana.status().role, Role::Joiner);
    eventually("ana has kai's write", || {
        get(&ana, "written-while-ana-was-away").is_some()
    });
    ana.put("together-again", "1").unwrap();
    eventually("kai has ana's write", || {
        get(&kai, "together-again").is_some()
    });
}

#[test]
fn the_joiner_takes_over_after_the_grace_period_when_the_creator_crashes() {
    let grace = ms(800);
    let p = pair(grace);
    let first = p.ana.session();
    let started = Instant::now();
    p.ana.crash();
    let events = wait_for_event(&p.kai, "kai to take over", |e| {
        matches!(e, Event::TookOver { .. })
    });
    assert!(
        started.elapsed() >= grace,
        "took over before the grace period ended"
    );
    assert!(events.contains(&Event::CreatorLost {
        creator: "ana".into()
    }));
    assert_eq!(p.kai.session().parent(), Some(first.id.as_str()));
    assert_eq!(get(&p.kai, "before-join").as_deref(), Some("1"));
}

#[test]
fn a_creator_that_returns_within_the_grace_period_keeps_its_session() {
    let p = pair(Duration::from_secs(5));
    let session = p.ana.session();
    p.ana.crash();
    wait_for_event(&p.kai, "kai to notice", |e| {
        matches!(e, Event::CreatorLost { .. })
    });
    let ana = Node::resume(&p.ana_dir, opts("ana", Duration::from_secs(5))).unwrap();
    assert!(ana.is_creator());
    assert_eq!(ana.session(), session);
    wait_for_event(&p.kai, "kai to reconnect", |e| {
        matches!(e, Event::Reconnected { .. })
    });
    assert_eq!(p.kai.session(), session);
    ana.put("after", "1").unwrap();
    eventually("kai has the new record", || get(&p.kai, "after").is_some());
}

#[test]
fn a_joiners_write_waits_for_the_take_over() {
    let p = pair(ms(500));
    p.ana.crash();
    let seq = p.kai.put("queued", "1").unwrap();
    assert!(p.kai.is_creator());
    assert_eq!(p.kai.seq(), seq);
    assert_eq!(get(&p.kai, "queued").as_deref(), Some("1"));
}

#[test]
fn a_joiner_can_start_its_own_session_from_the_shared_cache() {
    let p = pair(Duration::from_secs(10));
    let first = p.ana.session();
    let second = p.kai.take_over().unwrap();
    assert_eq!(second.parent(), Some(first.id.as_str()));
    wait_for_event(&p.ana, "kai to leave", |e| matches!(e, Event::PeerLeft(_)));
    p.ana.put("only-ana", "1").unwrap();
    p.kai.put("only-kai", "1").unwrap();
    std::thread::sleep(ms(200));
    assert_eq!(get(&p.kai, "only-ana"), None);
    assert_eq!(get(&p.ana, "only-kai"), None);
    assert!(p.ana.is_creator() && p.kai.is_creator());
}

#[test]
fn a_record_the_new_creator_never_had_is_replaced() {
    let p = pair(Duration::from_secs(10));
    p.kai.take_over().unwrap();
    wait_for_event(&p.ana, "kai to leave", |e| matches!(e, Event::PeerLeft(_)));
    let a = p.ana.put("k", "ana").unwrap();
    let k = p.kai.put("k", "kai").unwrap();
    assert_eq!(a, k);
    p.ana.leave();

    let ana = Node::join(
        &p.ana_dir,
        &p.kai.ticket(),
        opts("ana", Duration::from_secs(10)),
    )
    .unwrap();
    assert_eq!(ana.stats().snapshots_received, 1);
    assert_eq!(get(&ana, "k").as_deref(), Some("kai"));
    assert_eq!(ana.scan(""), p.kai.scan(""));
    ana.put("after", "1").unwrap();
    eventually("kai has ana's write", || get(&p.kai, "after").is_some());
}

#[test]
fn the_cache_survives_a_restart_and_a_new_session_continues_it() {
    let d = tempfile::tempdir().unwrap();
    let first = {
        let ana = Node::create(d.path(), opts("ana", ms(500))).unwrap();
        ana.put("a", "1").unwrap();
        ana.put("b", "2").unwrap();
        ana.delete("a").unwrap();
        let s = ana.session();
        ana.leave();
        s
    };
    let ana = Node::resume(d.path(), opts("ana", ms(500))).unwrap();
    assert_eq!(ana.session(), first);
    assert_eq!(
        (get(&ana, "a"), get(&ana, "b").as_deref()),
        (None, Some("2"))
    );
    let ticket = ana.ticket();
    ana.leave();
    drop(ana);

    let ana = Node::create(d.path(), opts("ana", ms(500))).unwrap();
    let second = ana.session();
    assert_eq!(second.parent(), Some(first.id.as_str()));
    assert_eq!(second.start_seq, 3);
    assert_eq!(get(&ana, "b").as_deref(), Some("2"));
    let parse = |t: &str| t.parse::<Ticket>().unwrap();
    assert_eq!(parse(&ana.ticket()).key, parse(&ticket).key);
    assert_ne!(parse(&ana.ticket()).session, parse(&ticket).session);
}

#[test]
fn damage_at_the_end_of_the_log_is_repaired_on_resume() {
    let d = tempfile::tempdir().unwrap();
    {
        let ana = Node::create(d.path(), opts("ana", ms(500))).unwrap();
        ana.put("a", "1").unwrap();
        ana.put("b", "2").unwrap();
        ana.leave();
    }
    let log = d.path().join("log");
    let len = std::fs::metadata(&log).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&log)
        .unwrap()
        .set_len(len - 2)
        .unwrap();
    let ana = Node::resume(d.path(), opts("ana", ms(500))).unwrap();
    assert!(matches!(ana.events().as_slice(), [Event::Recovered { .. }]));
    assert_eq!(
        (get(&ana, "a").as_deref(), get(&ana, "b")),
        (Some("1"), None)
    );
    ana.put("b", "again").unwrap();
}

#[test]
fn a_joiner_tries_each_address_in_the_ticket() {
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(a.path(), opts("ana", ms(500))).unwrap();
    ana.put("a", "1").unwrap();
    let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = unused.local_addr().unwrap().to_string();
    drop(unused);
    let ticket = Ticket {
        addrs: vec![dead.clone(), ana.addr().to_string()],
        ..ana.ticket().parse().unwrap()
    };
    let kai = Node::join(k.path(), &ticket.to_string(), opts("kai", ms(500))).unwrap();
    assert_eq!(get(&kai, "a").as_deref(), Some("1"));
    let creator = kai.status().creator.unwrap();
    assert_eq!(creator.addrs, vec![ana.addr()]);
    assert_eq!(creator.id, ana.id());

    let k2 = tempfile::tempdir().unwrap();
    let nowhere = Ticket {
        addrs: vec![dead.clone(), dead],
        ..ticket
    };
    let err = Node::join(k2.path(), &nowhere.to_string(), opts("kai", ms(500)))
        .err()
        .expect("nothing listens there");
    assert!(
        format!("{err:#}").contains("any of its 2 addresses"),
        "{err:#}"
    );
}

#[test]
fn an_address_that_never_answers_does_not_hold_up_the_others() {
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(a.path(), opts("ana", ms(500))).unwrap();
    ana.put("a", "1").unwrap();
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ticket = Ticket {
        addrs: vec![silent.local_addr().unwrap().to_string(), ana.addr()],
        ..ana.ticket().parse().unwrap()
    };
    let slow = Options {
        timeout: Duration::from_secs(5),
        ..opts("kai", ms(500))
    };
    let started = Instant::now();
    let kai = Node::join(k.path(), &ticket.to_string(), slow).unwrap();
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "joining took {took:?}");
    assert_eq!(get(&kai, "a").as_deref(), Some("1"));
}

#[test]
fn a_node_keeps_its_id_and_the_others_know_it_by_it() {
    let p = pair(ms(500));
    let kai_id = p.kai.id().to_string();
    assert_ne!(kai_id, p.ana.id());
    eventually("ana lists kai", || {
        p.ana.status().peers.iter().any(|x| x.id == kai_id)
    });
    p.kai.leave();
    let kai = Node::resume(&p.kai_dir, opts("kai", ms(500))).unwrap();
    assert_eq!(kai.id(), kai_id);
    eventually("ana lists kai once", || {
        let peers = p.ana.status().peers;
        peers.len() == 1 && peers[0].id == kai_id
    });
}

#[test]
fn a_ticket_with_the_wrong_key_is_refused() {
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(a.path(), opts("ana", ms(500))).unwrap();
    let forged = Ticket {
        key: Key([0; 32]),
        ..ana.ticket().parse().unwrap()
    }
    .to_string();
    let err = Node::join(k.path(), &forged, opts("kai", ms(500)))
        .err()
        .expect("joining with the wrong key must fail");
    assert!(format!("{err:#}").contains("key"), "{err:#}");
    assert!(
        !Node::exists(k.path()),
        "a failed join leaves nothing to resume"
    );
    assert!(ana.events().is_empty(), "nobody joined");
}

#[test]
fn the_cache_files_are_private() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("cache");
    let ana = Node::create(&dir, opts("ana", ms(500))).unwrap();
    ana.put("a", "1").unwrap();
    ana.compact().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        for f in ["node.json", "log", "snapshot"] {
            assert_eq!(mode(&dir.join(f)), 0o600, "{f}");
        }
    }
}

type Captured = Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>>;

struct Tap {
    addr: String,
    captured: Captured,
    corrupt: Arc<AtomicBool>,
}

impl Tap {
    fn start(target: String) -> Tap {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tap = Tap {
            addr: listener.local_addr().unwrap().to_string(),
            captured: Arc::default(),
            corrupt: Arc::default(),
        };
        let (captured, corrupt) = (tap.captured.clone(), tap.corrupt.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(dialer) = conn else { continue };
                let Ok(listener_side) = TcpStream::connect(&target) else {
                    continue;
                };
                let directions = [
                    (
                        dialer.try_clone().unwrap(),
                        listener_side.try_clone().unwrap(),
                        false,
                    ),
                    (listener_side, dialer, true),
                ];
                for (mut from, mut to, towards_dialer) in directions {
                    let buf = Arc::new(Mutex::new(vec![]));
                    captured.lock().unwrap().push(buf.clone());
                    let corrupt = corrupt.clone();
                    std::thread::spawn(move || {
                        let mut chunk = [0u8; 8192];
                        loop {
                            let n = match from.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            buf.lock().unwrap().extend_from_slice(&chunk[..n]);
                            if towards_dialer && corrupt.swap(false, Ordering::SeqCst) {
                                chunk[n - 1] ^= 1;
                            }
                            if to.write_all(&chunk[..n]).is_err() {
                                break;
                            }
                        }
                        let _ = to.shutdown(Shutdown::Both);
                        let _ = from.shutdown(Shutdown::Both);
                    });
                }
            }
        });
        tap
    }

    fn ticket_for(&self, node: &Node) -> String {
        Ticket {
            addrs: vec![self.addr.clone()],
            ..node.ticket().parse().unwrap()
        }
        .to_string()
    }

    fn captured(&self) -> Vec<Vec<u8>> {
        let all = self.captured.lock().unwrap();
        all.iter().map(|b| b.lock().unwrap().clone()).collect()
    }
}

#[test]
fn only_participants_can_read_the_traffic() {
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(
        a.path(),
        Options {
            label: "a-label-only-participants-see".into(),
            ..opts("ana-the-host", Duration::from_secs(10))
        },
    )
    .unwrap();
    ana.put("a-key-name", "a-value-that-must-not-leak").unwrap();
    let tap = Tap::start(ana.addr().to_string());
    let kai = Node::join(
        k.path(),
        &tap.ticket_for(&ana),
        opts("kai-the-joiner", Duration::from_secs(10)),
    )
    .unwrap();
    assert_eq!(
        get(&kai, "a-key-name").as_deref(),
        Some("a-value-that-must-not-leak")
    );
    kai.put("written-by-kai", "another-secret-value").unwrap();
    ana.put("written-by-ana", "a-third-secret-value").unwrap();
    eventually("kai has ana's write", || {
        get(&kai, "written-by-ana").is_some()
    });

    let captured = tap.captured();
    assert!(
        captured.iter().map(Vec::len).sum::<usize>() > 1000,
        "traffic went through the proxy"
    );
    let key_bytes = ana.ticket().parse::<Ticket>().unwrap().key.0;
    let key_hex = hex::encode(key_bytes);
    let session_id = ana.session().id;
    let (kai_addr, kai_id) = (kai.addr(), kai.id().to_string());
    let secrets = [
        "a-key-name",
        "a-value-that-must-not-leak",
        "written-by-kai",
        "another-secret-value",
        "written-by-ana",
        "a-third-secret-value",
        "ana-the-host",
        "kai-the-joiner",
        "a-label-only-participants-see",
        session_id.as_str(),
        kai_addr.as_str(),
        kai_id.as_str(),
        key_hex.as_str(),
    ];
    for bytes in &captured {
        for secret in secrets {
            assert!(
                !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "{secret:?} was readable on the wire"
            );
        }
        assert!(
            !bytes.windows(32).any(|w| w == key_bytes),
            "the raw key was sent"
        );
    }
}

#[test]
fn traffic_altered_on_the_way_is_rejected_and_sent_again() {
    let (a, k) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ana = Node::create(a.path(), opts("ana", Duration::from_secs(10))).unwrap();
    let tap = Tap::start(ana.addr().to_string());
    let kai = Node::join(
        k.path(),
        &tap.ticket_for(&ana),
        opts("kai", Duration::from_secs(10)),
    )
    .unwrap();
    tap.corrupt.store(true, Ordering::SeqCst);
    ana.put("x", "1").unwrap();
    wait_for_event(&kai, "kai to lose the connection", |e| {
        matches!(e, Event::CreatorLost { .. })
    });
    wait_for_event(&kai, "kai to reconnect", |e| {
        matches!(e, Event::Reconnected { .. })
    });
    eventually("kai has x", || get(&kai, "x").is_some());
    assert_eq!(kai.scan(""), ana.scan(""));
    assert!(
        !tap.corrupt.load(Ordering::SeqCst),
        "the proxy altered a frame"
    );
}
