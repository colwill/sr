//! Runs two `rsr live` sessions in separate network namespaces inside one Docker container, with a
//! router namespace between them, so the session cache (kvc) crosses a routed network. The router
//! adds delay and loss, NAT or a firewall. Git uses the container's shared filesystem, so only the
//! kvc traffic crosses that network. Run with `cargo test -p rsr --test live_network -- --ignored`.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const IMAGE: &str = "rsr-netlab:1";

const DOCKERFILE: &str = "FROM debian:trixie-slim\n\
RUN apt-get update && apt-get install -y --no-install-recommends git iproute2 iptables \
ca-certificates && rm -rf /var/lib/apt/lists/*\n";

const SETUP: &str = r#"
for n in alice bob router; do ip netns add $n; ip -n $n link set lo up; done
ip link add a0 netns alice type veth peer name ra netns router
ip link add b0 netns bob type veth peer name rb netns router
ip -n alice addr add 10.1.0.2/24 dev a0
ip -n bob addr add 10.2.0.2/24 dev b0
ip -n router addr add 10.1.0.1/24 dev ra
ip -n router addr add 10.2.0.1/24 dev rb
ip -n alice link set a0 up
ip -n bob link set b0 up
ip -n router link set ra up
ip -n router link set rb up
ip -n alice route add default via 10.1.0.1
ip -n bob route add default via 10.2.0.1
ip netns exec router sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
git config --global user.name Seed
git config --global user.email seed@example.com
git config --global init.defaultBranch main
git config --global commit.gpgsign false
git config --global safe.directory '*'
mkdir -p /lab
cd /lab
git init -q --bare -b main origin.git
git init -q --bare -b main records.git
git clone -q /lab/origin.git seed 2>/dev/null
cd seed
echo hello > README.md
git add -A
git commit -qm init
git push -q origin main
RSR_HOME=/lab/seed-home RSR_CCC=off rsr init --records /lab/records.git >/dev/null
sed -i -e 's/^router = true/router = false/' \
    -e 's/^listen = "0.0.0.0:0"/listen = "0.0.0.0:7420"/' \
    -e 's|^command = \[\]|command = ["/lab/agent.sh"]|' .rsr/config.toml
grep -q '^router = false' .rsr/config.toml
grep -q '^listen = "0.0.0.0:7420"' .rsr/config.toml
grep -q '^command = \["/lab/agent.sh"\]' .rsr/config.toml
git add -A
git commit -qm "rsr config"
git push -q origin rsr/default rsr/default:main
cat > /lab/agent.sh <<'EOF'
#!/bin/sh
mkdir -p src
echo "pub fn turn_$(date +%s%N)() {}" >> src/lib.rs
echo "added a function"
EOF
chmod +x /lab/agent.sh
for p in alice bob; do git clone -q /lab/origin.git /lab/$p 2>/dev/null; done
git -C /lab/alice config user.name Alice
git -C /lab/alice config user.email alice@example.com
git -C /lab/bob config user.name Bob
git -C /lab/bob config user.email bob@example.com
"#;

const SLOW_LOSSY: &str = "
tc qdisc add dev ra root netem delay 150ms 50ms loss 5%
tc qdisc add dev rb root netem delay 150ms 50ms loss 5%
";

const BOB_BEHIND_NAT: &str = "
iptables -t nat -A POSTROUTING -s 10.2.0.0/24 -o ra -j MASQUERADE
iptables -A FORWARD -i ra -o rb -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i ra -o rb -j DROP
";

const ALICE_BEHIND_NAT: &str = "
iptables -t nat -A POSTROUTING -s 10.1.0.0/24 -o rb -j MASQUERADE
iptables -A FORWARD -i rb -o ra -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i rb -o ra -j DROP
";

const PORT_BLOCKED: &str = "
iptables -A FORWARD -p tcp -d 10.1.0.2 --dport 7420 -j DROP
";

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker is installed");
    assert!(
        out.status.success(),
        "docker {}: {}{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn build_image() {
    static BUILT: OnceLock<()> = OnceLock::new();
    BUILT.get_or_init(|| {
        let mut child = Command::new("docker")
            .args(["build", "-q", "-t", IMAGE, "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("docker is installed");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(DOCKERFILE.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "docker build: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

struct Lab {
    name: String,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}

impl Lab {
    fn new(tag: &str) -> Lab {
        build_image();
        let name = format!("rsr-netlab-{tag}-{}", std::process::id());
        let _ = Command::new("docker").args(["rm", "-f", &name]).output();
        let bin = format!("{}:/usr/local/bin/rsr:ro", env!("CARGO_BIN_EXE_rsr"));
        docker(&[
            "run",
            "-d",
            "--privileged",
            "--network",
            "none",
            "--name",
            &name,
            "-v",
            &bin,
            IMAGE,
            "sleep",
            "infinity",
        ]);
        let lab = Lab { name };
        lab.sh(SETUP);
        lab
    }

    fn sh(&self, script: &str) -> String {
        docker(&["exec", &self.name, "sh", "-ec", script])
    }

    fn router(&self, script: &str) -> String {
        docker(&[
            "exec", &self.name, "ip", "netns", "exec", "router", "sh", "-ec", script,
        ])
    }

    fn spawn(&self, who: &'static str, args: &str) -> Person {
        let script = format!(
            "cd /lab/{who} && exec env RSR_HOME=/lab/{who}-home RSR_CCC=off NO_COLOR=1 \
             rsr {args} 2>&1"
        );
        let mut child = Command::new("docker")
            .args([
                "exec", "-i", &self.name, "ip", "netns", "exec", who, "sh", "-c", &script,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("docker is installed");
        let stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let log = Arc::new(Mutex::new(Log::default()));
        let reader = log.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                let n = stdout.read(&mut buf).unwrap_or(0);
                let mut log = reader.lock().unwrap();
                log.changed = Instant::now();
                if n == 0 {
                    log.closed = true;
                    return;
                }
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                log.text.push_str(&text);
                for c in text.chars() {
                    if c == '\n' {
                        let line = std::mem::take(&mut log.partial);
                        log.lines.push((Instant::now(), line));
                    } else {
                        log.partial.push(c);
                    }
                }
            }
        });
        Person {
            who,
            child,
            stdin,
            log,
            seen: 0,
            sent: vec![],
        }
    }

    fn head(&self, who: &str) -> String {
        self.sh(&format!("git -C /lab/{who} rev-parse HEAD"))
            .trim()
            .to_string()
    }
}

struct Log {
    text: String,
    lines: Vec<(Instant, String)>,
    partial: String,
    changed: Instant,
    closed: bool,
}

impl Default for Log {
    fn default() -> Self {
        Log {
            text: String::new(),
            lines: vec![],
            partial: String::new(),
            changed: Instant::now(),
            closed: false,
        }
    }
}

struct Person {
    who: &'static str,
    child: Child,
    stdin: ChildStdin,
    log: Arc<Mutex<Log>>,
    seen: usize,
    sent: Vec<(Instant, String)>,
}

impl Person {
    fn transcript(&self) -> String {
        self.log.lock().unwrap().text.clone()
    }

    fn send(&mut self, line: &str) {
        self.seen = self.log.lock().unwrap().text.len();
        self.sent.push((Instant::now(), line.to_string()));
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn wait_for(&mut self, pattern: &str, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            {
                let log = self.log.lock().unwrap();
                if let Some(i) = log.text[self.seen..].find(pattern) {
                    let rest = log.text[self.seen + i..].to_string();
                    return rest;
                }
                assert!(
                    !log.closed,
                    "{} ended before showing {pattern:?}:\n{}",
                    self.who, log.text
                );
            }
            assert!(
                Instant::now() < deadline,
                "{} did not show {pattern:?} within {timeout:?}:\n{}",
                self.who,
                self.transcript()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn question(&self) -> Option<(String, String)> {
        let log = self.log.lock().unwrap();
        if log.closed || log.changed.elapsed() < Duration::from_millis(300) {
            return None;
        }
        let new = log.text[self.seen..].to_string();
        if new.is_empty() {
            return None;
        }
        let tail = new.rsplit('\n').next().unwrap_or("").to_string();
        let last = new.trim_end().lines().last().unwrap_or("").to_string();
        let asks_lines =
            last.contains("(finish with an empty line)") || last.contains("empty line to finish");
        (!tail.trim().is_empty() || asks_lines).then_some((new, tail))
    }

    fn line_at(&self, pattern: &str, after: Instant) -> Option<Instant> {
        self.log
            .lock()
            .unwrap()
            .lines
            .iter()
            .find(|(t, l)| *t >= after && l.contains(pattern))
            .map(|(t, _)| *t)
    }

    fn finish(&mut self, deadline: Instant, abort: &AtomicBool) -> ExitStatus {
        let _guard = Abort(abort);
        let mut turns = 0;
        loop {
            assert!(
                !abort.load(Ordering::SeqCst),
                "{} stopped because the partner's driver failed:\n{}",
                self.who,
                self.transcript()
            );
            if let Some(status) = self.child.try_wait().unwrap() {
                while !self.log.lock().unwrap().closed {
                    thread::sleep(Duration::from_millis(20));
                }
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "{} did not finish in time:\n{}",
                self.who,
                self.transcript()
            );
            if let Some((new, tail)) = self.question() {
                match answer(&mut turns, &new, &tail) {
                    Some(a) => self.send(&a),
                    None => panic!(
                        "{} was asked a question that this test does not know:\n{}",
                        self.who,
                        self.transcript()
                    ),
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

struct Abort<'a>(&'a AtomicBool);

impl Drop for Abort<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.store(true, Ordering::SeqCst);
        }
    }
}

fn answer(turns: &mut u32, new: &str, tail: &str) -> Option<String> {
    let t = tail.trim();
    let last = new.trim_end().lines().last().unwrap_or("");
    let a = if t.ends_with("you>") {
        *turns += 1;
        if *turns == 1 {
            "add a greeting function"
        } else {
            "/done"
        }
    } else if last.contains("Problem statement") {
        "Greet the user by name.\n"
    } else if t == "-"
        || t.starts_with("Title:")
        || t.starts_with("Test command")
        || t.starts_with("Max changed lines")
    {
        ""
    } else if t.starts_with("choose") && new.contains("Decisions:") {
        "3"
    } else if t.starts_with("choose") && new.contains("described the problem:") {
        "1"
    } else if t.contains("[o]k / [d]efect") {
        "o"
    } else if t.contains("ote (optional):")
        || t.contains("ack — note")
        || t.contains("Why are no decisions needed?")
    {
        ""
    } else if t.ends_with("[Y/n]") || t.ends_with("[y/N]") {
        "y"
    } else {
        return None;
    };
    Some(a.to_string())
}

fn join_code(alice: &mut Person) -> String {
    let rest = alice.wait_for("rsr live --join ", Duration::from_secs(60));
    rest["rsr live --join ".len()..]
        .split_whitespace()
        .next()
        .expect("a join code")
        .to_string()
}

fn start(lab: &Lab) -> (Person, String, String) {
    let mut alice = lab.spawn("alice", "live --new --title Greeting");
    alice.wait_for("Start the session? [y/N]", Duration::from_secs(60));
    alice.send("y");
    let started = alice.wait_for("started live session ", Duration::from_secs(60));
    let id = started["started live session ".len()..]
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    let code = join_code(&mut alice);
    (alice, id, code)
}

fn join(lab: &Lab, code: &str) -> Person {
    let mut bob = lab.spawn("bob", "live --join");
    bob.wait_for("Join code:", Duration::from_secs(60));
    bob.send(code);
    bob.wait_for("Join the session? [y/N]", Duration::from_secs(60));
    bob.send("y");
    bob
}

fn pair(lab: &Lab, timeout: Duration) -> (Person, Person, String) {
    let (alice, id, code) = start(lab);
    let bob = join(lab, &code);
    let deadline = Instant::now() + timeout;
    let abort = AtomicBool::new(false);
    let (alice, bob) = thread::scope(|s| {
        let abort = &abort;
        let a = s.spawn(move || {
            let mut p = alice;
            let status = p.finish(deadline, abort);
            (p, status)
        });
        let b = s.spawn(move || {
            let mut p = bob;
            let status = p.finish(deadline, abort);
            (p, status)
        });
        (a.join(), b.join())
    });
    let (alice, bob) = match (alice, bob) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), Ok(_)) | (Ok(_), Err(e)) => std::panic::resume_unwind(e),
        (Err(a), Err(b)) => {
            let aborted = |e: &Box<dyn std::any::Any + Send>| {
                e.downcast_ref::<String>()
                    .is_some_and(|m| m.contains("partner's driver failed"))
            };
            std::panic::resume_unwind(if aborted(&a) { b } else { a })
        }
    };
    for (p, status) in [&alice, &bob] {
        assert!(status.success(), "{} failed:\n{}", p.who, p.transcript());
        assert!(
            p.transcript().contains("session complete"),
            "{}:\n{}",
            p.who,
            p.transcript()
        );
    }
    (alice.0, bob.0, id)
}

fn check_records(lab: &Lab, id: &str) {
    let branch = format!("rsr/live/{id}");
    lab.sh(&format!(
        "git -C /lab/origin.git rev-parse --verify -q refs/heads/{branch}"
    ));
    let records = lab.sh("git -C /lab/records.git ls-tree -r --name-only main");
    assert!(
        records.contains(&format!("/changes/{id}/PR.md")),
        "{records}"
    );
    let code = lab.sh(&format!(
        "git -C /lab/origin.git ls-tree -r --name-only {branch}"
    ));
    assert!(!code.contains("changes/"), "{code}");
    assert_eq!(lab.head("alice"), lab.head("bob"));
}

fn handoffs(alice: &Person, bob: &Person) -> Vec<(String, Duration)> {
    let steps = [
        (alice, "add a greeting function", bob, "Your turn (turn 2)"),
        (bob, "add a greeting function", alice, "Your turn (turn 3)"),
        (alice, "/done", bob, "Your turn (turn 4)"),
    ];
    let found: Vec<(String, Duration)> = steps
        .iter()
        .enumerate()
        .filter_map(|(i, (from, said, to, seen))| {
            let t0 = from.sent.iter().find(|(_, l)| l == said)?.0;
            let t1 = to.line_at(seen, t0)?;
            Some((
                format!("turn {} by {} reached {}", i + 1, from.who, to.who),
                t1 - t0,
            ))
        })
        .collect();
    assert_eq!(found.len(), steps.len(), "every handoff was seen");
    found
}

fn refused_join(lab: &Lab) -> (Duration, String) {
    let (_alice, _id, code) = start(lab);
    let mut bob = join(lab, &code);
    let asked = Instant::now();
    let status = bob.finish(asked + Duration::from_secs(120), &AtomicBool::new(false));
    let took = asked.elapsed();
    let out = bob.transcript();
    assert!(!status.success(), "Bob joined anyway:\n{out}");
    assert!(out.contains("error:"), "{out}");
    assert!(
        out.contains("10.1.0.2:7420"),
        "the error names the address:\n{out}"
    );
    assert!(out.contains("timed out"), "the error says why:\n{out}");
    (took, out)
}

#[test]
#[ignore = "needs Docker: cargo test -p rsr --test live_network -- --ignored"]
fn a_session_finishes_over_a_slow_lossy_link() {
    let lab = Lab::new("slow");
    lab.router(SLOW_LOSSY);
    let (alice, bob, id) = pair(&lab, Duration::from_secs(600));
    check_records(&lab, &id);
    let stats = lab.router("tc -s qdisc show dev ra; tc -s qdisc show dev rb");
    assert!(stats.contains("netem"), "{stats}");
    println!("over 150 ms ± 50 ms delay and 5% loss in each direction, from prompt to partner:");
    for (what, took) in handoffs(&alice, &bob) {
        println!("  {what}: {} ms", took.as_millis());
    }
    println!("router queues:\n{stats}");
}

#[test]
#[ignore = "needs Docker: cargo test -p rsr --test live_network -- --ignored"]
fn a_partner_behind_nat_joins_and_the_session_finishes() {
    let lab = Lab::new("bobnat");
    lab.router(BOB_BEHIND_NAT);
    let (alice, bob, id) = pair(&lab, Duration::from_secs(300));
    check_records(&lab, &id);
    let nat = lab.router("iptables -t nat -L POSTROUTING -v -n -x");
    let packets: u64 = nat
        .lines()
        .find(|l| l.contains("MASQUERADE"))
        .and_then(|l| l.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(packets > 0, "Bob's traffic was not translated:\n{nat}");
    println!("with Bob behind NAT, from prompt to partner:");
    for (what, took) in handoffs(&alice, &bob) {
        println!("  {what}: {} ms", took.as_millis());
    }
}

#[test]
#[ignore = "needs Docker: cargo test -p rsr --test live_network -- --ignored"]
fn a_host_behind_nat_gives_a_quick_clear_error() {
    let lab = Lab::new("alicenat");
    lab.router(ALICE_BEHIND_NAT);
    let (took, out) = refused_join(&lab);
    println!("Bob gave up after {} ms:\n{out}", took.as_millis());
    assert!(took < Duration::from_secs(30), "took {took:?}:\n{out}");
}

#[test]
#[ignore = "needs Docker: cargo test -p rsr --test live_network -- --ignored"]
fn a_blocked_port_gives_a_quick_clear_error() {
    let lab = Lab::new("blocked");
    lab.router(PORT_BLOCKED);
    let (took, out) = refused_join(&lab);
    println!("Bob gave up after {} ms:\n{out}", took.as_millis());
    assert!(took < Duration::from_secs(30), "took {took:?}:\n{out}");
}
