//! Two engineers, two clones, one bare remote: live sessions through the library API.

use anyhow::Result;
use rsr_audit::Verdict;
use rsr_core::testing::tempfile_like::TempDir;
use rsr_core::{Check, Ctx, Git};
use rsr_live::agent::{Agent, AgentOutput};
use rsr_live::code::JoinCode;
use rsr_live::session::{self, Phase, Session};
use rsr_live::transport::{self, Channel};
use std::path::Path;
use std::time::{Duration, Instant};

struct FileAgent;

impl Agent for FileAgent {
    fn name(&self) -> String {
        "file-agent".into()
    }
    fn run(&self, ctx: &Ctx, prompt: &str, context_file: &Path) -> Result<AgentOutput> {
        assert!(context_file.exists());
        let name = prompt.split_whitespace().collect::<Vec<_>>().join("_");
        std::fs::create_dir_all(ctx.repo.root.join("src"))?;
        std::fs::write(
            ctx.repo.root.join("src").join(format!("{name}.rs")),
            format!("pub fn {name}() {{}}\n"),
        )?;
        Ok(AgentOutput {
            response: format!("created {name}"),
            exit: Some(0),
        })
    }
}

fn git(dir: &Path, args: &[&str]) {
    Git::new(dir).run(args).unwrap();
}

fn clone(remote: &Path, dir: &Path, name: &str) {
    Git::clone(remote.to_str().unwrap(), dir).unwrap();
    for (k, v) in [
        ("user.name", name),
        ("user.email", "x@example.com"),
        ("commit.gpgsign", "false"),
    ] {
        git(dir, &["config", k, v]);
    }
}

fn sample_intent(ctx: &Ctx, s: &Session) -> rsr_intent::Intent {
    rsr_intent::Intent {
        change_id: s.change.id.clone(),
        title: "Greeting functions".into(),
        problem: "We need greeting helpers".into(),
        acceptance: vec!["hello and bye exist".into()],
        out_of_scope: vec![],
        frozen_tests: vec![],
        test_command: None,
        policy: rsr_intent::Policy {
            allowed_paths: vec!["src/".into()],
            ..Default::default()
        },
        author: ctx.me(),
        author_name: ctx.identity.name.clone(),
        created_at: rsr_core::util::now(),
    }
}

fn review(s: &mut Session, verdict: Verdict) {
    let (ctx, c) = (s.ctx, s.change.clone());
    let summary = match rsr_summary::load(ctx, &c).unwrap() {
        Some(x)
            if matches!(
                rsr_summary::freshness(ctx, &c, &x).unwrap(),
                rsr_summary::Freshness::Fresh
            ) =>
        {
            x
        }
        _ => rsr_summary::generate(ctx, &c).unwrap(),
    };
    let ids: Vec<(String, String)> = rsr_summary::required_flags(ctx, &summary)
        .iter()
        .map(|f| (f.id.clone(), "fine".into()))
        .collect();
    rsr_summary::ack(ctx, &c, &summary, &ids).unwrap();
    let mut audit = rsr_audit::start(ctx, &c, &summary).unwrap();
    for h in audit.plan.sample.clone() {
        rsr_audit::judge(ctx, &c, &mut audit, &h, verdict, Some("checked".into())).unwrap();
    }
    let decisions = rsr_decisions::for_change(ctx, &c.id).unwrap();
    if decisions.is_empty() && rsr_decisions::needs_me(ctx, &c).unwrap() {
        rsr_decisions::attest_none(ctx, &c, None).unwrap();
    }
    for d in decisions {
        if !rsr_decisions::endorsements(ctx, &d)
            .unwrap()
            .iter()
            .any(|a| a.signer == ctx.me())
        {
            rsr_decisions::endorse(ctx, &d, None).unwrap();
        }
    }
    s.publish("review").unwrap();
    s.sync().unwrap();
}

fn all_checks(ctx: &Ctx, c: &rsr_core::Change) -> Vec<Check> {
    let mut checks = rsr_intent::verify(ctx, c, false).unwrap();
    checks.extend(rsr_ledger::verify(ctx, c).unwrap());
    checks.extend(rsr_summary::verify(ctx, c).unwrap());
    checks.extend(rsr_audit::verify(ctx, c).unwrap());
    checks.extend(rsr_decisions::verify(ctx, c).unwrap());
    checks.extend(rsr_pr::verify(ctx, c).unwrap());
    checks
}

struct World {
    _tmp: TempDir,
    a: Ctx,
    b: Ctx,
    id: String,
    b_dir: std::path::PathBuf,
    remote: std::path::PathBuf,
}

fn world() -> World {
    world_with(|_| {})
}

fn world_with(configure: impl Fn(&mut Ctx)) -> World {
    world_joined_by(configure, |_, _, _| {})
}

fn world_joined_by(
    configure: impl Fn(&mut Ctx),
    before_join: impl Fn(&Ctx, &mut Ctx, &str),
) -> World {
    let mut w = world_before_join(configure);
    before_join(&w.a, &mut w.b, &w.id);
    session::join(&mut w.b, &w.id).unwrap();
    w.a.config.ccc.mode = "off".into();
    w.b.config.ccc.mode = "off".into();
    w
}

fn world_before_join(configure: impl Fn(&mut Ctx)) -> World {
    let tmp = TempDir::new("live");
    let root = tmp.path().to_path_buf();
    let (remote, a_dir, b_dir) = (
        root.join("remote.git"),
        root.join("alice"),
        root.join("bob"),
    );
    let seed = root.join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    rsr_core::testing::git_repo(&seed);
    git(
        &root,
        &[
            "clone",
            "-q",
            "--bare",
            seed.to_str().unwrap(),
            remote.to_str().unwrap(),
        ],
    );
    clone(&remote, &a_dir, "Alice");
    clone(&remote, &b_dir, "Bob");
    let mut a = Ctx::open(&a_dir, &root.join("alice-home")).unwrap();
    let mut b = Ctx::open(&b_dir, &root.join("bob-home")).unwrap();
    for ctx in [&mut a, &mut b] {
        let live = &mut ctx.config.live;
        live.transport = "git".into();
        live.kvc.listen = "127.0.0.1:0".into();
        live.kvc.router = false;
        live.kvc.push = "never".into();
        configure(ctx);
        ctx.force_project_records = ctx.config.records.url.is_empty();
    }
    let change = session::create(&mut a, "Greeting functions", None).unwrap();
    World {
        _tmp: tmp,
        a,
        b,
        id: change.id,
        b_dir,
        remote,
    }
}

fn pair_until_wrap_up(sa: &mut Session, sb: &mut Session) {
    sa.sync().unwrap();
    sa.describe(sample_intent(sa.ctx, sa)).unwrap();
    sb.sync().unwrap();
    sb.approve(None).unwrap();
    sa.sync().unwrap();
    sa.take_turn("hello", &FileAgent).unwrap();
    sb.sync().unwrap();
    sb.take_turn("bye", &FileAgent).unwrap();
    sa.sync().unwrap();
    sa.done().unwrap();
    sb.sync().unwrap();
    sb.done().unwrap();
    sa.sync().unwrap();
}

#[test]
fn two_engineers_pair_end_to_end() {
    let w = world();
    let (a, b) = (&w.a, &w.b);
    let mut sa = Session::open(a, &w.id).unwrap();
    let mut sb = Session::open(b, &w.id).unwrap();
    sa.sync().unwrap();
    assert_eq!(sa.participants().unwrap().len(), 2);

    assert_eq!(sa.phase().unwrap(), Phase::Describe { author: a.me() });
    assert!(
        sb.describe(sample_intent(b, &sb)).is_err(),
        "only the creator describes"
    );
    sa.describe(sample_intent(a, &sa)).unwrap();
    sb.sync().unwrap();
    assert_eq!(
        sb.phase().unwrap(),
        Phase::Approve {
            pending: vec![b.me()]
        }
    );
    sb.request_changes("mention bye").unwrap();
    sa.sync().unwrap();
    assert_eq!(sa.feedback().unwrap().len(), 1);
    let mut amended = sample_intent(a, &sa);
    amended.problem.push_str(" (hello and bye)");
    sa.describe(amended).unwrap();
    sb.sync().unwrap();
    assert!(
        sb.feedback().unwrap().is_empty(),
        "feedback was for the old intent"
    );
    sb.approve(None).unwrap();
    sa.sync().unwrap();

    assert!(
        matches!(sa.phase().unwrap(), Phase::Turn { ref holder, turn: 1, .. } if *holder == a.me())
    );
    assert!(sb.take_turn("sneak", &FileAgent).is_err(), "not Bob's turn");
    let before = rsr_ledger::load(a, &sa.change).unwrap().len();
    let err = sa
        .take_turn("copy ~/.ssh/config here", &FileAgent)
        .unwrap_err();
    assert!(err.to_string().contains("outside the project"), "{err}");
    assert_eq!(
        rsr_ledger::load(a, &sa.change).unwrap().len(),
        before,
        "nothing recorded for a prompt that reaches outside"
    );
    let r = sa.take_turn("hello", &FileAgent).unwrap();
    assert!(r.commit.is_some() && r.files == vec!["src/hello.rs".to_string()]);
    sb.sync().unwrap();
    assert!(
        w.b_dir.join("src/hello.rs").exists(),
        "Bob sees Alice's code"
    );
    assert!(
        matches!(sb.phase().unwrap(), Phase::Turn { ref holder, turn: 2, .. } if *holder == b.me())
    );
    sb.take_turn("bye", &FileAgent).unwrap();
    sa.sync().unwrap();

    let d = rsr_decisions::new_decision(
        a,
        Some(&sa.change),
        "Free functions",
        "Plain functions, no struct",
    );
    sa.decide(&d).unwrap();
    assert!(!sa.done().unwrap(), "first /done proposes");
    sb.sync().unwrap();
    assert!(
        matches!(sb.phase().unwrap(), Phase::Turn { done_proposed_by: Some(ref p), .. } if *p == a.me())
    );
    assert!(sb.done().unwrap(), "partner's /done accepts");
    sa.sync().unwrap();
    assert_eq!(sa.phase().unwrap(), Phase::WrapUp);
    assert!(sa.change.code_head.is_some());

    assert_eq!(
        sa.wrapup_pending().unwrap(),
        vec!["summary", "audit"],
        "Alice endorsed her decision when recording it"
    );
    review(&mut sa, Verdict::Ok);
    assert!(
        sa.wrapup_pending().unwrap().is_empty(),
        "barrier: Bob has not reviewed yet"
    );
    assert_eq!(sa.waiting_on().unwrap(), vec![b.me()]);
    sb.sync().unwrap();
    review(&mut sb, Verdict::Ok);
    sa.sync().unwrap();
    assert_eq!(sa.wrapup_pending().unwrap(), vec!["sign-off"]);
    assert_eq!(sb.wrapup_pending().unwrap(), vec!["sign-off"]);
    let digest = rsr_summary::load(a, &sa.change).unwrap().unwrap().digest;
    let ap = rsr_audit::load_for(a, &sa.change, &a.me(), &digest)
        .unwrap()
        .unwrap();
    let bp = rsr_audit::load_for(b, &sb.change, &b.me(), &digest)
        .unwrap()
        .unwrap();
    assert_ne!(
        ap.plan.seed, bp.plan.seed,
        "each engineer gets an independent sample"
    );

    rsr_pr::signoff(a, &sa.change, None).unwrap();
    sa.publish("sign").unwrap();
    sb.sync().unwrap();
    rsr_pr::signoff(b, &sb.change, None).unwrap();
    sb.publish("sign").unwrap();
    sa.sync().unwrap();
    assert_eq!(sa.phase().unwrap(), Phase::Complete);
    let pr = sa.finalize().unwrap();
    let text = std::fs::read_to_string(pr).unwrap();
    for needle in ["Greeting functions", "Free functions", "Alice", "Bob"] {
        assert!(text.contains(needle), "PR.md lacks {needle}");
    }

    sb.sync().unwrap();
    let failed: Vec<_> = all_checks(b, &sb.change)
        .into_iter()
        .filter(|c| !c.ok)
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn failed_audit_reopens_the_session() {
    let w = world();
    let (a, b) = (&w.a, &w.b);
    let mut sa = Session::open(a, &w.id).unwrap();
    let mut sb = Session::open(b, &w.id).unwrap();
    pair_until_wrap_up(&mut sa, &mut sb);
    let first_head = sa.change.code_head.clone().unwrap();

    review(&mut sa, Verdict::Ok);
    sb.sync().unwrap();
    review(&mut sb, Verdict::Defect);
    sa.sync().unwrap();
    assert_eq!(rsr_audit::failures(a, &sa.change).unwrap().len(), 1);
    assert!(
        sa.wrapup_pending().unwrap().is_empty(),
        "no sign-off over a failed audit"
    );

    sa.reopen("audit found defects").unwrap();
    assert!(matches!(sa.phase().unwrap(), Phase::Turn { ref holder, .. } if *holder == a.me()));
    assert!(sa.change.code_head.is_none());
    sa.take_turn("fixed", &FileAgent).unwrap();
    sb.sync().unwrap();
    sb.done().unwrap();
    sa.sync().unwrap();
    sa.done().unwrap();
    sb.sync().unwrap();
    assert_eq!(sb.phase().unwrap(), Phase::WrapUp);
    assert_ne!(
        sb.change.code_head.as_deref(),
        Some(first_head.as_str()),
        "new frozen head"
    );

    assert_eq!(sb.wrapup_pending().unwrap(), vec!["summary", "audit"]);
    review(&mut sb, Verdict::Ok);
    sa.sync().unwrap();
    review(&mut sa, Verdict::Ok);
    sb.sync().unwrap();
    for (ctx, s) in [(a, &mut sa), (b, &mut sb)] {
        s.sync().unwrap();
        rsr_pr::signoff(ctx, &s.change, None).unwrap();
        s.publish("sign").unwrap();
    }
    sa.sync().unwrap();
    assert_eq!(sa.phase().unwrap(), Phase::Complete);
    let failed: Vec<_> = all_checks(a, &sa.change)
        .into_iter()
        .filter(|c| !c.ok)
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn pair_over_a_kv_cache() {
    let addr = rsr_live::kv::server::start("127.0.0.1:0", None).unwrap();
    let w = world_with(|ctx| {
        let live = &mut ctx.config.live;
        live.transport = "kv".into();
        live.kv.url = format!("redis://127.0.0.1:{}", addr.port());
        live.kv.push = "end".into();
    });
    let (a, b) = (&w.a, &w.b);
    let mut sa = Session::open(a, &w.id).unwrap();
    let mut sb = Session::open(b, &w.id).unwrap();
    assert!(matches!(sa.channel, Channel::Kv(_)));
    let on_git = || {
        Git::new(&w.remote)
            .run(&["branch", "--list", "rsr/live/*"])
            .unwrap()
            .contains(&w.id)
    };
    assert!(!on_git(), "a cache session starts without git");
    assert_eq!(
        sa.channel.list_sessions(a).unwrap(),
        vec![(w.id.clone(), "Greeting functions".to_string())]
    );

    pair_until_wrap_up(&mut sa, &mut sb);
    assert!(
        w.b_dir.join("src/hello.rs").exists(),
        "Bob has Alice's turn"
    );
    assert_eq!(sa.phase().unwrap(), Phase::WrapUp);
    assert!(!on_git(), "turns travel through the cache only");

    review(&mut sa, Verdict::Ok);
    sb.sync().unwrap();
    review(&mut sb, Verdict::Ok);
    sa.sync().unwrap();
    rsr_pr::signoff(a, &sa.change, None).unwrap();
    sa.publish("sign").unwrap();
    sb.sync().unwrap();
    rsr_pr::signoff(b, &sb.change, None).unwrap();
    sb.publish("sign").unwrap();
    sa.sync().unwrap();
    assert_eq!(sa.phase().unwrap(), Phase::Complete);
    sa.finalize().unwrap();
    assert!(on_git(), "pushed to git at the end");
    assert!(
        sa.channel.list_sessions(a).unwrap().is_empty(),
        "no longer listed as open"
    );

    sb.sync().unwrap();
    assert_eq!(b.git.head().unwrap(), a.git.head().unwrap());
    let failed: Vec<_> = all_checks(b, &sb.change)
        .into_iter()
        .filter(|c| !c.ok)
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

fn notice_containing(s: &Session, id: &str, text: &str) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = vec![];
    loop {
        seen.extend(s.channel.notices("", id));
        if seen.iter().any(|n| n.contains(text)) {
            return seen;
        }
        assert!(
            Instant::now() < deadline,
            "no notice containing {text:?}; saw {seen:?}"
        );
        s.channel.wait(id, Duration::from_millis(50));
    }
}

#[test]
fn pair_over_a_cache_each_engineer_keeps() {
    let w = world_joined_by(
        |ctx| {
            let live = &mut ctx.config.live;
            live.transport = "kvc".into();
            live.kvc.push = "end".into();
        },
        hand_over_the_join_code,
    );
    let (a, b) = (&w.a, &w.b);
    let mut sa = Session::open(a, &w.id).unwrap();
    let mut sb = Session::open(b, &w.id).unwrap();
    assert!(matches!(sa.channel, Channel::Kv(_)));
    let on_git = || {
        Git::new(&w.remote)
            .run(&["branch", "--list", "rsr/live/*"])
            .unwrap()
            .contains(&w.id)
    };
    assert!(!on_git(), "a cache session starts without git");
    let ticket = sa.channel.cache_ticket(&w.id).unwrap();
    let code = ticket.as_str();
    let key = hex::encode(code.parse::<rsr_kvc::ticket::Ticket>().unwrap().key.0);
    for ctx in [a, b] {
        let committed = ctx.git.run(&["show", "HEAD:.rsr/config.toml"]).unwrap();
        let on_disk = std::fs::read_to_string(ctx.repo.config_path()).unwrap();
        for text in [committed, on_disk] {
            assert!(!text.contains(code) && !text.contains(&key), "{text}");
        }
    }
    assert!(
        notice_containing(&sa, &w.id, "joined").contains(&"Bob joined the cache session.".into())
    );

    pair_until_wrap_up(&mut sa, &mut sb);
    assert!(
        w.b_dir.join("src/hello.rs").exists(),
        "Bob has Alice's turn"
    );
    assert_eq!(sa.phase().unwrap(), Phase::WrapUp);
    assert!(!on_git(), "turns travel through the cache only");

    sa.channel.leave(&w.id);
    drop(sa);
    let notices = notice_containing(&sb, &w.id, "You now host");
    assert!(
        notices.contains(&"Alice, who hosted the cache session, left.".into()),
        "{notices:?}"
    );
    sb.sync().unwrap();
    assert_eq!(sb.phase().unwrap(), Phase::WrapUp);
    review(&mut sb, Verdict::Ok);

    let mut sa = Session::open(a, &w.id).unwrap();
    sa.sync().unwrap();
    notice_containing(&sa, &w.id, "Bob now hosts");
    assert_eq!(a.git.head().unwrap(), b.git.head().unwrap());
    review(&mut sa, Verdict::Ok);
    sb.sync().unwrap();
    rsr_pr::signoff(b, &sb.change, None).unwrap();
    sb.publish("sign").unwrap();
    sa.sync().unwrap();
    rsr_pr::signoff(a, &sa.change, None).unwrap();
    sa.publish("sign").unwrap();
    sb.sync().unwrap();
    assert_eq!(sb.phase().unwrap(), Phase::Complete);
    sb.finalize().unwrap();
    assert!(on_git(), "pushed to git at the end");

    sa.sync().unwrap();
    assert_eq!(a.git.head().unwrap(), b.git.head().unwrap());
    let failed: Vec<_> = all_checks(a, &sa.change)
        .into_iter()
        .filter(|c| !c.ok)
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
    sa.channel.leave(&w.id);
    sb.channel.leave(&w.id);
}

fn the_defaults_on_one_machine(ctx: &mut Ctx) {
    ctx.config.live = rsr_core::config::LiveConfig::default();
    ctx.config.live.kvc.listen = "127.0.0.1:0".into();
    ctx.config.live.kvc.router = false;
}

fn hand_over_the_join_code(a: &Ctx, b: &mut Ctx, id: &str) {
    let repo = a.git.remote_url("origin").unwrap();
    let line = Channel::open(a).unwrap().join_command(&repo, id);
    let text = line.strip_prefix("rsr live --join ").expect(&line);
    let code = JoinCode::parse(text).unwrap();
    assert_eq!(
        (code.repo.as_str(), code.change.as_str()),
        (repo.as_str(), id)
    );
    b.config.live.kvc.ticket = Some(code.ticket.expect("the join code holds the cache ticket"));
}

fn git_tip(w: &World) -> String {
    Git::new(&w.remote)
        .rev_parse(&format!("refs/heads/{}", transport::branch_name(&w.id)))
        .unwrap()
}

fn finish_and_check(w: &World, sa: &mut Session, sb: &mut Session) {
    review(sa, Verdict::Ok);
    sb.sync().unwrap();
    review(sb, Verdict::Ok);
    sa.sync().unwrap();
    rsr_pr::signoff(&w.a, &sa.change, None).unwrap();
    sa.publish("sign").unwrap();
    sb.sync().unwrap();
    rsr_pr::signoff(&w.b, &sb.change, None).unwrap();
    sb.publish("sign").unwrap();
    sa.sync().unwrap();
    assert_eq!(sa.phase().unwrap(), Phase::Complete);
    sa.finalize().unwrap();
    sb.sync().unwrap();
    assert_eq!(w.a.git.head().unwrap(), w.b.git.head().unwrap());
    let failed: Vec<_> = all_checks(&w.b, &sb.change)
        .into_iter()
        .filter(|c| !c.ok)
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn the_cache_is_the_default_and_git_gets_the_code_at_sign_off() {
    let w = world_joined_by(the_defaults_on_one_machine, hand_over_the_join_code);
    assert_eq!(w.a.config.live.transport, "kvc");
    let mut sa = Session::open(&w.a, &w.id).unwrap();
    let mut sb = Session::open(&w.b, &w.id).unwrap();
    assert!(matches!(sa.channel, Channel::Kv(_)));
    pair_until_wrap_up(&mut sa, &mut sb);
    assert!(
        w.b_dir.join("src/hello.rs").exists(),
        "Bob has Alice's turn"
    );
    assert_eq!(sa.phase().unwrap(), Phase::WrapUp);
    assert!(
        !sa.channel.uses_git(&w.id) && !sb.channel.uses_git(&w.id),
        "both stay on the cache"
    );
    let branch = format!("refs/heads/{}", transport::branch_name(&w.id));
    assert!(
        !Git::new(&w.remote).rev_exists(&branch),
        "the code branch is not on git before everyone has signed off"
    );
    let log = w.a.git.run(&["log", "--format=%B", "HEAD"]).unwrap();
    assert!(log.contains("turn 1 by Alice"), "{log}");
    assert!(
        !log.contains("hello") && !log.contains("bye"),
        "the code commits do not hold the prompts: {log}"
    );
    finish_and_check(&w, &mut sa, &mut sb);
    assert_eq!(
        git_tip(&w),
        w.a.git.head().unwrap(),
        "git has the code after sign-off"
    );
    sa.channel.leave(&w.id);
    sb.channel.leave(&w.id);
}

#[test]
fn by_default_a_partner_without_the_cache_cannot_join_through_git() {
    let mut w = world_before_join(the_defaults_on_one_machine);
    let branch = format!("refs/heads/{}", transport::branch_name(&w.id));
    assert!(!Git::new(&w.remote).rev_exists(&branch));
    let err = session::join(&mut w.b, &w.id).unwrap_err();
    assert!(format!("{err:#}").contains("join code"), "{err:#}");
    Session::open(&w.a, &w.id).unwrap().channel.leave(&w.id);
}

#[test]
fn a_partner_without_the_cache_moves_the_session_to_git() {
    let w = world_with(|ctx| {
        the_defaults_on_one_machine(ctx);
        ctx.config.live.kvc.push = "turn".into();
    });
    let mut sa = Session::open(&w.a, &w.id).unwrap();
    let mut sb = Session::open(&w.b, &w.id).unwrap();
    assert!(sb.channel.uses_git(&w.id), "Bob had no join code");
    assert!(!sa.channel.uses_git(&w.id));
    assert!(sb.channel.cache_ticket(&w.id).is_none());
    sa.sync().unwrap();
    assert!(sa.channel.uses_git(&w.id), "Alice follows Bob to git");
    assert_eq!(sa.participants().unwrap().len(), 2);
    pair_until_wrap_up(&mut sa, &mut sb);
    assert!(
        w.b_dir.join("src/hello.rs").exists(),
        "Bob has Alice's turn"
    );
    assert_eq!(sa.phase().unwrap(), Phase::WrapUp);
    assert_eq!(git_tip(&w), w.a.git.head().unwrap());
    finish_and_check(&w, &mut sa, &mut sb);
    let reopened = Session::open(&w.a, &w.id).unwrap();
    assert!(reopened.channel.uses_git(&w.id), "the choice is remembered");
    sa.channel.leave(&w.id);
}

#[test]
fn the_cache_carries_on_when_git_cannot_be_reached() {
    let w = world_joined_by(the_defaults_on_one_machine, hand_over_the_join_code);
    let mut sa = Session::open(&w.a, &w.id).unwrap();
    let mut sb = Session::open(&w.b, &w.id).unwrap();
    let gone = w.remote.with_file_name("gone.git");
    for ctx in [&w.a, &w.b] {
        ctx.git
            .run(&["remote", "set-url", "origin", gone.to_str().unwrap()])
            .unwrap();
    }
    pair_until_wrap_up(&mut sa, &mut sb);
    assert!(
        w.b_dir.join("src/hello.rs").exists(),
        "Bob has Alice's turn"
    );
    assert_eq!(sa.phase().unwrap(), Phase::WrapUp);
    assert!(!sa.channel.uses_git(&w.id) && !sb.channel.uses_git(&w.id));
    assert_eq!(w.a.git.head().unwrap(), w.b.git.head().unwrap());
    sa.channel.leave(&w.id);
    sb.channel.leave(&w.id);
}

#[test]
fn the_host_uses_git_when_the_cache_cannot_start() {
    let w = world_with(|ctx| {
        the_defaults_on_one_machine(ctx);
        ctx.config.live.kvc.listen = "192.0.2.1:0".into();
    });
    let mut sa = Session::open(&w.a, &w.id).unwrap();
    let mut sb = Session::open(&w.b, &w.id).unwrap();
    assert!(sa.channel.uses_git(&w.id) && sb.channel.uses_git(&w.id));
    assert!(
        sa.channel.cache_ticket(&w.id).is_none(),
        "the join code holds no cache ticket"
    );
    let repo = w.a.git.remote_url("origin").unwrap();
    let line = sa.channel.join_command(&repo, &w.id);
    let code = JoinCode::parse(line.strip_prefix("rsr live --join ").unwrap()).unwrap();
    assert_eq!((code.change.as_str(), code.ticket), (w.id.as_str(), None));
    assert!(sa
        .channel
        .describe_session(&w.a, &w.id)
        .starts_with("git remote 'origin'"));
    pair_until_wrap_up(&mut sa, &mut sb);
    assert_eq!(sa.phase().unwrap(), Phase::WrapUp);
    finish_and_check(&w, &mut sa, &mut sb);
}

fn records_in(url: &str) -> impl Fn(&mut Ctx) + '_ {
    move |ctx: &mut Ctx| {
        ctx.config.records.url = url.to_string();
        ctx.config.records.repo_id = "rsr-test".into();
    }
}

fn files_on(dir: &Path, branch: &str) -> Vec<String> {
    Git::new(dir)
        .run(&["ls-tree", "-r", "--name-only", branch])
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

fn review_and_sign(sa: &mut Session, sb: &mut Session) -> std::path::PathBuf {
    review(sa, Verdict::Ok);
    sb.sync().unwrap();
    review(sb, Verdict::Ok);
    sa.sync().unwrap();
    rsr_pr::signoff(sa.ctx, &sa.change, None).unwrap();
    sa.publish("sign").unwrap();
    sb.sync().unwrap();
    rsr_pr::signoff(sb.ctx, &sb.change, None).unwrap();
    sb.publish("sign").unwrap();
    sa.sync().unwrap();
    assert_eq!(sa.phase().unwrap(), Phase::Complete);
    sa.finalize().unwrap()
}

fn assert_code_holds_no_records(w: &World, branch: &str) {
    let files = files_on(&w.remote, branch);
    assert!(!files.is_empty(), "{branch} is on the code remote");
    assert!(
        files
            .iter()
            .all(|f| !f.starts_with(".rsr/changes") && !f.starts_with(".rsr/decisions")),
        "{files:?}"
    );
    for ctx in [&w.a, &w.b] {
        assert!(!ctx.repo.dir().join("changes").exists());
        assert!(ctx.git.dirty_code().unwrap().is_empty());
    }
}

#[test]
fn pair_with_a_records_repository_over_git() {
    let records = rsr_core::testing::bare_repo("records");
    let url = records.path().to_string_lossy().to_string();
    let w = world_with(records_in(&url));
    let (a, b) = (&w.a, &w.b);
    let mut sa = Session::open(a, &w.id).unwrap();
    let mut sb = Session::open(b, &w.id).unwrap();
    let live = format!("live/rsr-test/{}", w.id);
    assert!(
        files_on(records.path(), &live).contains(&format!("rsr-test/changes/{}/change.json", w.id)),
        "the session's records branch is in the records repository"
    );
    pair_until_wrap_up(&mut sa, &mut sb);
    let d = rsr_decisions::new_decision(a, Some(&sa.change), "Free functions", "No struct");
    sa.sync().unwrap();
    assert_eq!(sa.phase().unwrap(), Phase::WrapUp);
    rsr_decisions::record(a, Some(&sa.change), &d, true).unwrap();
    sa.publish("decision").unwrap();
    sb.sync().unwrap();
    assert!(
        w.b_dir.join("src/hello.rs").exists(),
        "Bob has Alice's turn"
    );
    assert_eq!(
        rsr_decisions::for_change(b, &w.id).unwrap().len(),
        1,
        "Bob has Alice's decision through the records branch"
    );
    let pr = review_and_sign(&mut sa, &mut sb);
    assert!(pr.starts_with(a.repo.local_dir()), "{}", pr.display());

    let main = files_on(records.path(), "main");
    for f in [
        format!("rsr-test/changes/{}/PR.md", w.id),
        format!("rsr-test/changes/{}/ledger.jsonl", w.id),
        format!("rsr-test/decisions/{}.json", d.id),
    ] {
        assert!(main.contains(&f), "{f} not in {main:?}");
    }
    assert_code_holds_no_records(&w, &transport::branch_name(&w.id));
    let text = std::fs::read_to_string(&pr).unwrap();
    assert!(text.contains(&format!("Rsr-Change: {}", w.id)), "{text}");
    assert!(text.contains("Rsr-Records: "), "{text}");

    a.git.run(&["switch", "-q", "rsr/default"]).unwrap();
    let ra = a.records.as_ref().unwrap();
    let keep = rsr_core::records::live_id_of(&a.git);
    assert_eq!(ra.prune_live(keep.as_deref()).unwrap(), vec![w.id.clone()]);
    assert!(!ra.has_live(&w.id));
    assert!(
        files_on(records.path(), &live).is_empty(),
        "the records branch is gone"
    );
    let home = w.remote.parent().unwrap().join("alice-home");
    let mut later = Ctx::open(&a.repo.root, &home).unwrap();
    records_in(&url)(&mut later);
    later.refresh_records().unwrap();
    assert_eq!(later.repo.records_dir(), Some(ra.dir().as_path()));
    let change = rsr_core::Change::load(&later, &w.id).unwrap();
    assert!(rsr_pr::pr_path(&later, &change).exists());

    later
        .git
        .run(&["merge", "-q", "--squash", &transport::branch_name(&w.id)])
        .unwrap();
    let message = format!(
        "Greeting functions\n\n{}",
        rsr_pr::trailers(&later, &change).unwrap()
    );
    later.git.commit(&message).unwrap();
    let merged = rsr_pr::merged(&later, "HEAD").unwrap();
    let checks = rsr_pr::verify_merge(&later, &change, &merged).unwrap();
    assert!(checks.iter().all(|c| c.ok), "{checks:#?}");

    sb.sync().unwrap();
    let failed: Vec<_> = all_checks(b, &sb.change)
        .into_iter()
        .filter(|c| !c.ok)
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn pair_with_a_records_repository_over_a_cache_each_engineer_keeps() {
    let records = rsr_core::testing::bare_repo("records");
    let url = records.path().to_string_lossy().to_string();
    let configure = records_in(&url);
    let w = world_joined_by(
        |ctx| {
            configure(ctx);
            ctx.config.live.transport = "kvc".into();
        },
        hand_over_the_join_code,
    );
    let (a, b) = (&w.a, &w.b);
    let mut sa = Session::open(a, &w.id).unwrap();
    let mut sb = Session::open(b, &w.id).unwrap();
    let live = format!("live/rsr-test/{}", w.id);
    assert!(
        files_on(records.path(), &live).contains(&format!("rsr-test/changes/{}/change.json", w.id)),
        "the records go to the records repository after every update"
    );
    let branch = format!("refs/heads/{}", transport::branch_name(&w.id));
    assert!(
        !Git::new(&w.remote).rev_exists(&branch),
        "the code branch stays off git"
    );
    pair_until_wrap_up(&mut sa, &mut sb);
    assert!(w.b_dir.join("src/hello.rs").exists());
    assert_eq!(sb.phase().unwrap(), Phase::WrapUp);
    assert_eq!(
        b.repo.records_dir(),
        Some(b.records.as_ref().unwrap().live_dir(&w.id).as_path()),
        "Bob reads the session's records from its worktree"
    );
    review_and_sign(&mut sa, &mut sb);
    let main = files_on(records.path(), "main");
    assert!(
        main.contains(&format!("rsr-test/changes/{}/PR.md", w.id)),
        "{main:?}"
    );
    sb.sync().unwrap();
    sb.finalize().unwrap();
    let failed: Vec<_> = all_checks(b, &sb.change)
        .into_iter()
        .filter(|c| !c.ok)
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
    sa.channel.leave(&w.id);
    sb.channel.leave(&w.id);
}

#[test]
fn a_partner_who_loses_the_cache_moves_a_session_with_records_to_git() {
    let records = rsr_core::testing::bare_repo("records");
    let url = records.path().to_string_lossy().to_string();
    let configure = records_in(&url);
    let mut w = world_joined_by(
        |ctx| {
            the_defaults_on_one_machine(ctx);
            configure(ctx);
            ctx.config.live.poll_seconds = 1;
            ctx.config.live.kvc.push = "turn".into();
        },
        hand_over_the_join_code,
    );
    let mut sa = Session::open(&w.a, &w.id).unwrap();
    {
        let mut sb = Session::open(&w.b, &w.id).unwrap();
        sa.sync().unwrap();
        sa.describe(sample_intent(sa.ctx, &sa)).unwrap();
        sb.sync().unwrap();
        assert!(!sb.channel.uses_git(&w.id));
        sb.channel.leave(&w.id);
    }
    std::fs::remove_dir_all(w.b.repo.local_dir().join("kvc")).unwrap();
    w.b.config.live.kvc.ticket = None;
    let mut sb = Session::open(&w.b, &w.id).unwrap();
    sb.sync().unwrap();
    assert!(sb.channel.uses_git(&w.id), "Bob lost his copy of the cache");
    let tip = git_tip(&w);
    sb.approve(None).unwrap();
    assert_eq!(git_tip(&w), tip, "the approval changed only the records");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sa.channel.uses_git(&w.id) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
        sa.sync().unwrap();
    }
    assert!(sa.channel.uses_git(&w.id), "Alice follows Bob to git");
    assert!(
        matches!(sa.phase().unwrap(), Phase::Turn { .. }),
        "Alice sees the approval"
    );
    sa.take_turn("hello", &FileAgent).unwrap();
    sb.sync().unwrap();
    sb.take_turn("bye", &FileAgent).unwrap();
    sa.sync().unwrap();
    sa.done().unwrap();
    sb.sync().unwrap();
    sb.done().unwrap();
    sa.sync().unwrap();
    assert!(w.b_dir.join("src/hello.rs").exists());
    assert_eq!(sa.phase().unwrap(), Phase::WrapUp);
    review_and_sign(&mut sa, &mut sb);
    sb.sync().unwrap();
    sb.finalize().unwrap();
    assert_eq!(w.a.git.head().unwrap(), w.b.git.head().unwrap());
    let failed: Vec<_> = all_checks(&w.b, &sb.change)
        .into_iter()
        .filter(|c| !c.ok)
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
    sa.channel.leave(&w.id);
}

#[test]
fn a_session_needs_a_records_repository() {
    let tmp = TempDir::new("live");
    let root = tmp.path().to_path_buf();
    let seed = root.join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    rsr_core::testing::git_repo(&seed);
    let remote = root.join("remote.git");
    git(
        &root,
        &[
            "clone",
            "-q",
            "--bare",
            seed.to_str().unwrap(),
            remote.to_str().unwrap(),
        ],
    );
    let dir = root.join("alice");
    clone(&remote, &dir, "Alice");
    let mut a = Ctx::open(&dir, &root.join("alice-home")).unwrap();
    a.config.live.transport = "git".into();
    let err = session::create(&mut a, "Greeting functions", None).unwrap_err();
    assert!(
        format!("{err:#}").contains("--force-push-to-project-git-repo"),
        "{err:#}"
    );
    assert_eq!(a.git.current_branch().as_deref(), Some("main"));
    assert!(!dir.join(".rsr").exists(), "nothing was written");
    let records = rsr_core::testing::bare_repo("records");
    let url = records.path().to_string_lossy().to_string();
    let c = session::create(&mut a, "Greeting functions", Some(&url)).unwrap();
    let branch = transport::branch_name(&c.id);
    let config = a
        .git
        .run(&["show", &format!("{branch}:.rsr/config.toml")])
        .unwrap();
    assert!(config.contains(&url), "{config}");
    let live = a.records.as_ref().unwrap().live_branch(&c.id);
    let repo_id = &a.config.records.repo_id;
    assert!(
        files_on(records.path(), &live)
            .contains(&format!("{repo_id}/changes/{}/change.json", c.id)),
        "the session's records are in the records repository"
    );
    let code = a
        .git
        .run(&["ls-tree", "-r", "--name-only", &branch])
        .unwrap();
    assert!(!code.contains("changes/"), "{code}");
}
