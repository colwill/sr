//! The interactive loop each engineer runs during a live session.

use crate::agent::{self, Agent};
use crate::session::{Phase, Session};
use anyhow::{Context, Result};
use rsr_core::util::first_line;
use rsr_core::{ui, Ctx};
use rsr_ledger::kinds;
use serde_json::Value;
use std::time::Duration;

const HELP: &str = "\
  <text>      prompt the agent (ends your turn)
  /note TEXT  add a note to the ledger
  /decide     record a decision
  /pass       hand the turn over without prompting
  /done       propose the change is complete (or accept your partner's proposal)
  /status     show the session state
  /quit       leave; resume later with `rsr live`";

pub fn run(ctx: &Ctx, id: &str) -> Result<()> {
    let result = run_session(ctx, id);
    crate::transport::leave_caches();
    result
}

fn run_session(ctx: &Ctx, id: &str) -> Result<()> {
    let mut s = Session::open(ctx, id)?;
    let agent = agent::from_config(ctx);
    let poll = s.channel.poll(ctx);
    header(&s)?;
    let entries = rsr_ledger::load(ctx, &s.change)?;
    for e in entries.iter().skip(entries.len().saturating_sub(6)) {
        show_entry(&s, e);
    }
    let mut seen = entries.len();
    let mut waiting: Option<String> = None;
    loop {
        s.sync()?;
        for notice in s.channel.notices(&repo_url(&s), id) {
            ui::info(&notice);
        }
        seen = show_new(&s, seen)?;
        let me = s.me();
        match s.phase()? {
            Phase::WaitingForPartner => {
                let msg = format!("waiting for a partner to join: {}", join_command(&s));
                wait(&s, &mut waiting, msg, poll);
            }
            Phase::Describe { author } if author == me => {
                waiting = None;
                ui::heading("You started this session: describe the problem to your partner.");
                let intent = rsr_intent::wizard(ctx, &s.change, None)?;
                s.describe(intent)?;
                ui::ok("intent published, waiting for approval");
            }
            Phase::Describe { author } => {
                let msg = format!("{} is describing the problem…", s.name(&author));
                wait(&s, &mut waiting, msg, poll)
            }
            Phase::Approve { pending } => {
                let intent = rsr_intent::load(ctx, &s.change)?.context("intent missing")?;
                let feedback = s.feedback()?;
                if pending.contains(&me) && !feedback.iter().any(|f| f.by == me) {
                    waiting = None;
                    rsr_intent::print(&intent);
                    let choice = ui::select(
                        &format!("{} described the problem:", intent.author_name),
                        &[
                            "Approve: I understand it and agree",
                            "Request changes",
                            "Quit for now",
                        ],
                        0,
                    )?;
                    match choice {
                        0 => {
                            let note = ui::input("Note (optional):", None)?;
                            s.approve(Some(note))?;
                            ui::ok("intent approved");
                        }
                        1 => {
                            let note = ui::input_required("What should change?", None)?;
                            s.request_changes(&note)?;
                            ui::ok("feedback sent");
                        }
                        _ => return Ok(()),
                    }
                } else if intent.author == me && !feedback.is_empty() {
                    waiting = None;
                    for f in &feedback {
                        ui::warn(&format!("{} requested changes: {}", f.name, f.note));
                    }
                    if !ui::confirm("Amend the intent now?", true)? {
                        return Ok(());
                    }
                    let amended = rsr_intent::wizard(ctx, &s.change, Some(&intent))?;
                    s.describe(amended)?;
                    ui::ok("amended intent published");
                } else {
                    let names: Vec<String> = pending.iter().map(|p| s.name(p)).collect();
                    wait(
                        &s,
                        &mut waiting,
                        format!("waiting for {} to approve the intent", names.join(", ")),
                        poll,
                    );
                }
            }
            Phase::Turn {
                holder,
                turn,
                done_proposed_by,
            } if holder == me => {
                waiting = None;
                if let Some(p) = done_proposed_by.filter(|p| *p != me) {
                    ui::info(&format!(
                        "{} thinks the change is complete: /done to accept, or keep prompting",
                        s.name(&p)
                    ));
                }
                if !my_turn(&mut s, turn, agent.as_ref())? {
                    return Ok(());
                }
            }
            Phase::Turn { holder, turn, .. } => {
                let msg = format!("{}'s turn (turn {turn})…", s.name(&holder));
                wait(&s, &mut waiting, msg, poll)
            }
            Phase::WrapUp => {
                let failures = rsr_audit::failures(ctx, &s.change)?;
                if !failures.is_empty() {
                    waiting = None;
                    for a in &failures {
                        ui::fail(&format!(
                            "{}'s audit found {} defect(s)",
                            a.auditor_name,
                            a.defects()
                        ));
                        for f in a
                            .findings
                            .iter()
                            .filter(|f| f.verdict == rsr_audit::Verdict::Defect)
                        {
                            println!(
                                "    {} {}",
                                ui::dim(&f.hunk),
                                f.note.as_deref().unwrap_or("")
                            );
                        }
                    }
                    if !ui::confirm(
                        "Reopen the session for another round of turns to fix them?",
                        true,
                    )? {
                        return Ok(());
                    }
                    s.reopen("audit found defects")?;
                    continue;
                }
                let pending = s.wrapup_pending()?;
                match pending.first() {
                    Some(step) => {
                        waiting = None;
                        if !wrap_up_step(&mut s, step)? {
                            return Ok(());
                        }
                    }
                    None => {
                        let names: Vec<String> =
                            s.waiting_on()?.iter().map(|fp| s.name(fp)).collect();
                        wait(
                            &s,
                            &mut waiting,
                            format!("waiting for {} to finish wrap-up", names.join(", ")),
                            poll,
                        );
                    }
                }
            }
            Phase::Complete => {
                let path = rsr_pr::pr_path(ctx, &s.change);
                let rendered = rsr_pr::render(ctx, &s.change)?;
                if std::fs::read_to_string(&path).ok().as_deref() != Some(rendered.as_str()) {
                    s.finalize()?;
                }
                ui::ok("session complete: every participant signed off");
                rsr_pr::report::save(ctx, &s.change);
                println!("\n  PR summary: {}", ctx.repo.rel(&path));
                println!(
                    "  open the PR:  gh pr create --head {} --title {:?} --body-file {}",
                    s.branch(),
                    s.change.title,
                    ctx.repo.rel(&path)
                );
                return Ok(());
            }
        }
    }
}

fn header(s: &Session) -> Result<()> {
    let names: Vec<String> = s.participants()?.iter().map(|p| s.name(p)).collect();
    ui::heading(&format!("rsr live · {} — {}", s.change.id, s.change.title));
    println!("  branch        {}", s.branch());
    println!(
        "  travels via   {}",
        s.channel.describe_session(s.ctx, &s.change.id)
    );
    println!("  participants  {}", names.join(", "));
    println!("  partner joins {}", join_command(s));
    let (addrs, notes) = s.channel.reach(&s.change.id);
    for (i, line) in addrs.iter().enumerate() {
        let label = if i == 0 { "reachable at" } else { "" };
        println!("  {label:<12}  {line}");
    }
    for note in notes {
        println!("                {}", ui::dim(&note));
    }
    Ok(())
}

fn repo_url(s: &Session) -> String {
    s.ctx
        .git
        .remote_url(&s.ctx.config.live.remote)
        .unwrap_or_default()
}

fn join_command(s: &Session) -> String {
    s.channel.join_command(&repo_url(s), &s.change.id)
}

fn wait(s: &Session, waiting: &mut Option<String>, msg: String, poll: Duration) {
    if waiting.as_ref() != Some(&msg) {
        println!(
            "  {} {msg} {}",
            ui::dim("·"),
            ui::dim("(Ctrl-C to leave, `rsr live` to resume)")
        );
        *waiting = Some(msg);
    }
    s.channel.wait(&s.change.id, poll);
}

fn show_new(s: &Session, seen: usize) -> Result<usize> {
    let entries = rsr_ledger::load(s.ctx, &s.change)?;
    let me = s.me();
    for e in entries.iter().skip(seen).filter(|e| e.body.actor != me) {
        show_entry(s, e);
    }
    Ok(entries.len())
}

fn show_entry(s: &Session, e: &rsr_ledger::Entry) {
    let who = e.source();
    match e.kind() {
        kinds::PROMPT => {
            println!(
                "\n  {} {}",
                ui::cyan(&format!("▸ {who} prompted:")),
                first_line(&e.text(), 200)
            );
        }
        kinds::RESPONSE => {
            println!("  {}", ui::cyan(&format!("◂ {who} replied:")));
            for line in e.text().lines().take(12) {
                println!("    {} {line}", ui::dim("│"));
            }
        }
        kinds::COMMIT => {
            let sha = e.body.data.get("sha").and_then(Value::as_str).unwrap_or("");
            println!(
                "  {} {}",
                ui::green(&format!("● {who} committed")),
                ui::dim(sha.get(..10).unwrap_or(sha))
            );
            if let Some(stat) = e.body.data.get("stat").and_then(Value::as_str) {
                for line in stat.lines() {
                    println!("    {}", ui::green(line));
                }
            }
        }
        kinds::NOTE => println!("  ✉ {who}: {}", e.text()),
        kinds::DECISION => println!("  ◆ {who} recorded a decision: {}", e.text()),
        kinds::LIVE => match e.event() {
            Some("turn") => {
                let next = e
                    .body
                    .data
                    .get("next")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let label = if next == s.me() {
                    ui::bold("your turn")
                } else {
                    format!("{}'s turn", s.name(next))
                };
                println!("  → {label}");
            }
            Some("done.propose") => println!("  ✔ {who} proposes the change is complete"),
            Some("done.accept") => println!("  ✔ {who} agreed: wrap-up begins"),
            Some("reopen") => println!("  ↺ {who} reopened the session to fix audit findings"),
            _ => {}
        },
        _ => {}
    }
}

fn my_turn(s: &mut Session, turn: u64, agent: &dyn Agent) -> Result<bool> {
    ui::heading(&format!(
        "Your turn (turn {turn}): prompt the agent, or /help"
    ));
    loop {
        let line = ui::input(&format!("{}>", ui::cyan("you")), None)?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (cmd, rest) = line
            .split_once(' ')
            .map(|(a, b)| (a, b.trim()))
            .unwrap_or((line, ""));
        match cmd {
            "/help" => println!("{HELP}"),
            "/status" => {
                println!("  phase: {:?}", s.phase()?);
                println!(
                    "  {}",
                    rsr_ledger::stats(&rsr_ledger::load(s.ctx, &s.change)?).describe()
                );
            }
            "/note" if !rest.is_empty() => {
                s.note(rest)?;
                ui::ok("noted");
            }
            "/note" => ui::warn("usage: /note TEXT"),
            "/decide" => {
                let d = rsr_decisions::wizard(s.ctx, Some(&s.change))?;
                s.decide(&d)?;
                ui::ok(&format!("decision {} recorded", d.id));
            }
            "/pass" => {
                s.pass()?;
                return Ok(true);
            }
            "/done" => {
                if s.done()? {
                    ui::ok("agreed: wrap-up begins");
                } else {
                    ui::ok("proposed: your partner decides on their turn");
                }
                return Ok(true);
            }
            "/quit" | "/exit" => return Ok(false),
            c if c.starts_with('/') => ui::warn(&format!("unknown command {c} (try /help)")),
            _ => {
                let r = s.take_turn(line, agent)?;
                match &r.commit {
                    Some(sha) => ui::ok(&format!(
                        "turn {} committed {} file(s) as {}",
                        r.turn,
                        r.files.len(),
                        &sha[..10]
                    )),
                    None => ui::info(&format!("turn {}: no code changes", r.turn)),
                }
                return Ok(true);
            }
        }
    }
}

fn wrap_up_step(s: &mut Session, step: &str) -> Result<bool> {
    let (ctx, change) = (s.ctx, s.change.clone());
    match step {
        "summary" => {
            ui::heading("Wrap-up: change brief (acknowledge flagged risks)");
            rsr_summary::interactive(ctx, &change)?;
        }
        "audit" => {
            ui::heading("Wrap-up: sampling audit (your own random sample)");
            rsr_audit::interactive(ctx, &change)?;
        }
        "decisions" => {
            ui::heading("Wrap-up: decisions");
            rsr_decisions::interactive(ctx, &change)?;
        }
        _ => {
            ui::heading("Wrap-up: sign-off");
            let m = rsr_pr::manifest(ctx, &change)?;
            println!("  {} record(s) in the manifest", m.records.len());
            if !ui::confirm("Co-sign this change?", true)? {
                return Ok(false);
            }
            let note = ui::input("Note (optional):", None)?;
            rsr_pr::signoff(ctx, &change, Some(note))?;
        }
    }
    s.publish(&format!("rsr(live): {} {step}", ctx.identity.name))?;
    if s.wrapup_pending()?.first() == Some(&step)
        && !ui::confirm(&format!("{step} is not complete yet. Continue now?"), true)?
    {
        return Ok(false);
    }
    Ok(true)
}
