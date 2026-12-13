//! The review report: the whole record of a change as one HTML page for people to keep. It is
//! written to `.rsr/local/reports/<change>.html`, which is never committed. The page follows
//! ccc's change report with the RunSR wordmark, and its template and script are in `assets/`.
use crate::{manifest, missing_signers, signoffs, trailers};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rsr_core::attest::{self, kind, Attestation};
use rsr_core::canon::digest;
use rsr_core::change::Change;
use rsr_core::util::{now, truncate};
use rsr_core::{store, ui, Check, Ctx, StepStatus};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const TEMPLATE: &str = include_str!("../assets/report.html");
const SCRIPT: &str = include_str!("../assets/report.js");
const LOGO: &[u8] = include_bytes!("../../../logo.png");
const FAVICON: &[u8] = include_bytes!("../assets/favicon.png");

pub const SCHEMA: &str = "rsr-report/1";

const MAX_TEXT: usize = 6000;
const MAX_TOOL: usize = 600;

pub fn path(ctx: &Ctx, change: &Change) -> PathBuf {
    ctx.repo
        .local_dir()
        .join("reports")
        .join(format!("{}.html", change.id))
}

pub fn save(ctx: &Ctx, change: &Change) -> Option<PathBuf> {
    match write(ctx, change) {
        Ok(p) => {
            ui::ok(&format!("review report written to {}", file_url(&p)));
            Some(p)
        }
        Err(e) => {
            ui::warn(&format!("{e:#}"));
            None
        }
    }
}

pub fn write(ctx: &Ctx, change: &Change) -> Result<PathBuf> {
    let p = path(ctx, change);
    write_to(ctx, change, &p)?;
    Ok(p)
}

pub fn write_to(ctx: &Ctx, change: &Change, out: &Path) -> Result<()> {
    let report = build(ctx, change)?;
    store::write_text(out, &render(&report, &page_title(change)))
        .with_context(|| format!("writing the review report to {}", out.display()))
}

pub fn file_url(path: &Path) -> String {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut url = String::from("file://");
    for c in abs.to_string_lossy().replace('\\', "/").chars() {
        match c {
            ' ' => url.push_str("%20"),
            '#' => url.push_str("%23"),
            '?' => url.push_str("%3F"),
            '%' => url.push_str("%25"),
            c => url.push(c),
        }
    }
    url
}

fn page_title(change: &Change) -> String {
    format!("{} · RunSR review", change.title)
}

pub fn render(report: &Value, title: &str) -> String {
    let logo = STANDARD.encode(LOGO);
    let favicon = STANDARD.encode(FAVICON);
    let script = SCRIPT.replace("</script", "<\\/script");
    let json = inline_json(report);
    fill(
        TEMPLATE,
        &[
            ("__RSR_TITLE__", &esc(title)),
            ("__RSR_LOGO__", &logo),
            ("__RSR_FAVICON__", &favicon),
            ("/*__RSR_REPORT_JS__*/", &script),
            ("__RSR_REPORT__", &json),
        ],
    )
}

fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut out =
        String::with_capacity(template.len() + values.iter().map(|v| v.1.len()).sum::<usize>());
    let mut rest = template;
    loop {
        let next = values
            .iter()
            .filter_map(|(k, v)| rest.find(k).map(|i| (i, *k, *v)))
            .min_by_key(|(i, _, _)| *i);
        let Some((i, key, value)) = next else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..i]);
        out.push_str(value);
        rest = &rest[i + key.len()..];
    }
}

fn inline_json(value: &Value) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "{}".into())
        .replace("</", "<\\/")
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn build(ctx: &Ctx, change: &Change) -> Result<Value> {
    let base = crate::github_blob_base(ctx, change);
    let record = |p: &Path| -> Value {
        let name = ctx.repo.record_rel(p);
        json!({ "url": base.as_ref().map(|b| format!("{b}/{name}")), "name": name })
    };

    let steps: Vec<Value> = [
        ("intent", "Intent", rsr_intent::status(ctx, change)?),
        ("ledger", "Ledger", rsr_ledger::status(ctx, change)?),
        ("brief", "Change brief", rsr_summary::status(ctx, change)?),
        ("audit", "Sampling audit", rsr_audit::status(ctx, change)?),
        (
            "decisions",
            "Decisions",
            rsr_decisions::status(ctx, change)?,
        ),
        ("signoff", "Sign-off", crate::status(ctx, change)?),
    ]
    .into_iter()
    .map(|(key, name, st)| {
        let state = match st {
            StepStatus::Todo => "todo",
            StepStatus::Doing(_) => "doing",
            StepStatus::Done(_) => "done",
            StepStatus::Stale(_) => "stale",
        };
        json!({ "key": key, "name": name, "state": state, "detail": st.detail() })
    })
    .collect();
    let complete = steps.iter().all(|s| s["state"] == "done");

    let participants: Vec<Value> = change
        .participants(ctx)?
        .into_iter()
        .map(|p| json!({ "name": p.key.name, "fingerprint": p.key.fingerprint, "joined_at": p.joined_at }))
        .collect();

    let intent = match rsr_intent::load(ctx, change)? {
        None => Value::Null,
        Some(i) => {
            let d = rsr_intent::intent_digest(&i)?;
            let state = rsr_intent::approval_state(ctx, change, &i)?;
            let approvals = attest::current_valid(
                &ctx.repo,
                &change.attest_dir(ctx),
                kind::INTENT_APPROVE,
                &change.id,
                &d,
            )?;
            let mut v = serde_json::to_value(&i)?;
            v["digest"] = json!(d);
            v["approved"] = json!(state.satisfied);
            v["approvals_needed"] = json!(state.needed);
            v["approvals"] = signatures(&approvals);
            v["missing"] = json!(names(ctx, change, &state.missing));
            v["record"] = record(&rsr_intent::path(ctx, change));
            v
        }
    };

    let entries = rsr_ledger::load(ctx, change)?;
    let stats = rsr_ledger::stats(&entries);
    let chain = rsr_ledger::verify_chain(ctx, &entries);
    let ledger = json!({
        "entries": stats.entries,
        "prompts": stats.prompts(),
        "prompts_by_actor": stats.prompts_by_actor,
        "sources": stats.sources,
        "channels": stats.channels,
        "tools": stats.tools,
        "first_at": stats.first_at,
        "last_at": stats.last_at,
        "head": entries.last().map(|e| e.hash.clone()),
        "chain_ok": chain.is_ok(),
        "chain_error": chain.err(),
        "closed": rsr_ledger::is_closed(change, &entries),
        "record": record(&rsr_ledger::path(ctx, change)),
        "timeline": entries.iter().map(entry).collect::<Vec<_>>(),
    });

    let summary = rsr_summary::load(ctx, change)?;
    let brief = match &summary {
        None => Value::Null,
        Some(s) => {
            let acks = rsr_summary::valid_acks(ctx, change, s)?;
            let acked: Vec<_> = acks
                .iter()
                .map(|a| (a.name.clone(), rsr_summary::acked_flags(a)))
                .collect();
            let min = rsr_summary::min_ack_severity(ctx);
            let flags: Vec<Value> = s
                .analysis
                .flags
                .iter()
                .map(|f| {
                    let mut v = serde_json::to_value(f).unwrap_or_default();
                    v["required"] = json!(f.severity >= min);
                    v["acks"] = acked
                        .iter()
                        .filter_map(|(name, m)| {
                            m.get(&f.id)
                                .map(|note| json!({ "name": name, "note": note }))
                        })
                        .collect();
                    v
                })
                .collect();
            let stale = match rsr_summary::freshness(ctx, change, s) {
                Ok(rsr_summary::Freshness::Fresh) => None,
                Ok(rsr_summary::Freshness::Stale(why)) => Some(why),
                Err(e) => Some(format!("{e:#}")),
            };
            let a = &s.analysis;
            let brief_md = change.dir(ctx).join("summary.md");
            json!({
                "digest": s.digest,
                "base": a.base,
                "head": a.head,
                "base_tree": a.base_tree,
                "head_tree": a.head_tree,
                "totals": a.totals,
                "files": a.files,
                "hunks": a.hunks,
                "api": a.api,
                "ccc": a.ccc,
                "flags": flags,
                "stale": stale,
                "ack_min_severity": min.label(),
                "signers_needed": change.required_signers(ctx)?.len(),
                "record": record(&rsr_summary::path(ctx, change)),
                "brief_md": brief_md.exists().then(|| record(&brief_md)),
            })
        }
    };

    let mut audits = vec![];
    for p in rsr_audit::audit_files_for(ctx, change)? {
        let a = rsr_audit::load_file(&p)?;
        audits.push(json!({
            "auditor": a.auditor_name,
            "complete": a.complete,
            "verdict": a.verdict,
            "defects": a.defects(),
            "current": summary.as_ref().is_some_and(|s| s.digest == a.summary_digest),
            "claim": a.plan.claim(),
            "plan": a.plan,
            "findings": a.findings,
            "record": record(&p),
        }));
    }

    let all = rsr_decisions::list(ctx)?;
    let mut decisions = vec![];
    for d in all
        .iter()
        .filter(|d| d.change_id.as_deref() == Some(change.id.as_str()))
    {
        let mut v = serde_json::to_value(d)?;
        v["links"] = json!(d.links.iter().map(ToString::to_string).collect::<Vec<_>>());
        v["status"] = json!(rsr_decisions::status_of(ctx, d, &all)?);
        v["endorsements"] = signatures(&rsr_decisions::endorsements(ctx, d)?);
        v["record"] = record(&rsr_decisions::dir(ctx).join(format!("{}.json", d.id)));
        decisions.push(v);
    }
    let decisions_none = attest::current_valid(
        &ctx.repo,
        &change.attest_dir(ctx),
        kind::DECISIONS_NONE,
        &change.id,
        &digest(&change.id)?,
    )?;

    let m = manifest(ctx, change)?;
    let missing = missing_signers(ctx, change)?;
    let records: Vec<Value> = m
        .records
        .iter()
        .map(|(name, d)| {
            json!({ "name": name, "digest": d, "url": base.as_ref().map(|b| format!("{b}/{name}")) })
        })
        .collect();
    let signoff = json!({
        "complete": missing.is_empty(),
        "signed": signatures(&signoffs(ctx, change)?),
        "missing": names(ctx, change, &missing),
        "digest": digest(&m)?,
        "base_tree": m.base_tree,
        "head_tree": m.head_tree,
        "records": records,
        "trailers": trailers(ctx, change)?,
    });

    Ok(json!({
        "schema": SCHEMA,
        "generated_at": now(),
        "rsr_version": env!("CARGO_PKG_VERSION"),
        "change": change,
        "participants": participants,
        "complete": complete,
        "steps": steps,
        "intent": intent,
        "ledger": ledger,
        "brief": brief,
        "audits": audits,
        "decisions": decisions,
        "decisions_none": signatures(&decisions_none),
        "signoff": signoff,
        "checks": checks(ctx, change),
    }))
}

fn entry(e: &rsr_ledger::Entry) -> Value {
    let tool = e.kind() == rsr_ledger::kinds::TOOL;
    let data = &e.body.data;
    json!({
        "seq": e.body.seq,
        "at": e.body.at,
        "actor": e.body.actor_name,
        "source": e.source(),
        "agent": e.by_agent(),
        "channel": e.body.channel,
        "kind": e.body.kind,
        "text": truncate(&e.text(), if tool { MAX_TOOL } else { MAX_TEXT }),
        "tool": data.get("tool"),
        "file": data.get("file"),
    })
}

fn signatures(list: &[Attestation]) -> Value {
    list.iter()
        .map(|a| json!({ "name": a.name, "signer": a.signer, "at": a.at, "note": a.note }))
        .collect()
}

fn names(ctx: &Ctx, change: &Change, fingerprints: &[String]) -> Vec<String> {
    fingerprints
        .iter()
        .map(|fp| change.name_of(ctx, fp))
        .collect()
}

fn checks(ctx: &Ctx, change: &Change) -> Vec<Value> {
    let steps: [(&str, Result<Vec<Check>>); 6] = [
        ("intent", rsr_intent::verify(ctx, change, false)),
        ("ledger", rsr_ledger::verify(ctx, change)),
        ("brief", rsr_summary::verify(ctx, change)),
        ("audit", rsr_audit::verify(ctx, change)),
        ("decisions", rsr_decisions::verify(ctx, change)),
        ("signoff", crate::verify(ctx, change)),
    ];
    let mut out = vec![];
    for (step, result) in steps {
        match result {
            Ok(list) => {
                out.extend(list.into_iter().map(
                    |c| json!({ "step": step, "name": c.name, "ok": c.ok, "detail": c.detail }),
                ))
            }
            Err(e) => out.push(json!({
                "step": step,
                "name": step,
                "ok": false,
                "detail": format!("the check could not run: {e:#}"),
            })),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsr_core::change::Mode;
    use rsr_core::testing::Fixture;

    fn embedded(html: &str) -> Value {
        let start = html
            .find(r#"<script id="rsr-report" type="application/json">"#)
            .unwrap();
        let rest = &html[start..];
        let open = rest.find('>').unwrap() + 1;
        let close = rest.find("</script>").unwrap();
        serde_json::from_str(&rest[open..close]).unwrap()
    }

    #[test]
    fn the_page_carries_its_report_script_and_brand_inline() {
        let report = json!({ "schema": SCHEMA, "change": { "title": "t" } });
        let html = render(&report, "Fix the parser · RunSR review");
        assert!(!html.contains("__RSR_"), "a placeholder was left unfilled");
        assert!(html.contains("<title>Fix the parser · RunSR review</title>"));
        assert_eq!(embedded(&html), report);
        assert!(html.contains("const R = JSON.parse"));
        assert!(html.contains(&format!("data:image/png;base64,{}", STANDARD.encode(LOGO))));
        assert!(html.contains(&format!(
            "data:image/png;base64,{}",
            STANDARD.encode(FAVICON)
        )));
        assert!(html.contains("cdn.tailwindcss.com") && html.contains("Montserrat"));
    }

    #[test]
    fn text_in_the_report_is_never_read_as_markup_or_a_placeholder() {
        let nasty = "</script><script>alert(1)</script> __RSR_REPORT__ /*__RSR_REPORT_JS__*/";
        let report = json!({ "change": { "title": nasty } });
        let html = render(&report, nasty);
        assert_eq!(embedded(&html)["change"]["title"], nasty);
        assert_eq!(html.matches("const R = JSON.parse").count(), 1);
        assert!(html.contains(
            "<title>&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt; __RSR_REPORT__"
        ));
    }

    #[test]
    fn every_fold_starts_closed() {
        assert!(!TEMPLATE.contains("<details open"));
        assert!(!SCRIPT.contains("<details open") && !SCRIPT.contains("' open'"));
    }

    #[test]
    fn arrows_are_the_brand_glyph() {
        for page in [TEMPLATE, SCRIPT] {
            assert!(!page.contains("&rarr;") && !page.contains('\u{2192}'));
        }
        assert!(SCRIPT.contains(r#"class="rsr-arrow""#) && TEMPLATE.contains(".rsr-arrow {"));
    }

    #[test]
    fn a_signed_off_change_reports_every_record() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        ctx.git.run(&["switch", "-q", "-c", "feature"]).unwrap();
        fx.write("src/lib.rs", "pub fn a() {}\n");
        fx.commit(&ctx, "add a");
        let c = Change::create(&ctx, "Add a", Mode::Solo, None).unwrap();
        rsr_ledger::append(
            &ctx,
            &c,
            rsr_ledger::channels::MANUAL,
            rsr_ledger::kinds::PROMPT,
            json!({ "text": "add a function called a" }),
        )
        .unwrap();
        rsr_summary::generate(&ctx, &c).unwrap();
        crate::signoff(&ctx, &c, Some("looks right".into())).unwrap();

        let r = build(&ctx, &c).unwrap();
        assert_eq!(r["schema"], SCHEMA);
        assert_eq!(r["change"]["id"], json!(c.id));
        assert_eq!(r["steps"].as_array().unwrap().len(), 6);
        assert_eq!(r["ledger"]["prompts"], 1);
        assert_eq!(r["ledger"]["chain_ok"], true);
        assert_eq!(
            r["ledger"]["timeline"][0]["text"],
            "add a function called a"
        );
        assert_eq!(r["ledger"]["timeline"][0]["source"], "Test User");
        assert_eq!(r["ledger"]["sources"]["Test User"], 1);
        assert_eq!(r["brief"]["totals"]["files"], 1);
        assert_eq!(r["signoff"]["complete"], true);
        assert_eq!(r["signoff"]["signed"][0]["note"], "looks right");
        assert!(r["signoff"]["trailers"].as_str().unwrap().contains(&c.id));
        assert!(r["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "pr.signoff" && c["ok"] == true));
        assert!(r["intent"].is_null());
        assert_eq!(r["complete"], false);

        let p = write(&ctx, &c).unwrap();
        assert!(
            p.starts_with(ctx.repo.local_dir()),
            "the report is never committed"
        );
        assert_eq!(
            embedded(&std::fs::read_to_string(&p).unwrap())["change"]["id"],
            json!(c.id)
        );
    }
}
