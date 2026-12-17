//! `rsr ledger`: the ledger, which answers who asked for the change and how.
//!
//! Each change has an append-only JSONL file of signed entries, and each entry holds the hash of
//! the one before. Secrets and private details are removed before an entry is hashed, and
//! requests that reach outside the project are not recorded at all.
use anyhow::{bail, Context, Result};
use rsr_core::branches;
use rsr_core::canon::digest;
use rsr_core::change::{self, Change, Mode};
use rsr_core::identity::{lookup, verify_hex};
use rsr_core::privacy::{self, Privacy, Removed};
use rsr_core::scope::Scope;
use rsr_core::secrets;
use rsr_core::util::{first_line, now, truncate};
use rsr_core::{store, ui, Check, Ctx, StepStatus};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub mod kinds {
    pub const PROMPT: &str = "prompt";
    pub const RESPONSE: &str = "response";
    pub const TOOL: &str = "tool";
    pub const COMMIT: &str = "commit";
    pub const NOTE: &str = "note";
    pub const SESSION: &str = "session";
    pub const LIVE: &str = "live";
    pub const DECISION: &str = "decision";
}

pub mod channels {
    pub const MANUAL: &str = "manual";
    pub const CLAUDE_CODE: &str = "claude-code";
    pub const IMPORT: &str = "claude-code-import";
    pub const LIVE: &str = "rsr-live";
    pub const CCC_PREFIX: &str = "ccc-";
}

pub const HOOK_COMMAND: &str = "rsr ledger hook";
pub const AGENT_PREFIX: &str = "Agent-";
const QUIET_TOOLS: &[&str] = &["Read", "Glob", "Grep", "LS", "TodoWrite", "TodoRead"];

pub fn source_for(name: &str, kind: &str) -> String {
    match kind {
        kinds::RESPONSE | kinds::TOOL | kinds::COMMIT => format!("{AGENT_PREFIX}{name}"),
        _ => name.to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Body {
    pub seq: u64,
    pub prev: String,
    pub at: String,
    pub actor: String,
    pub actor_name: String,
    pub channel: String,
    pub kind: String,
    pub data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    #[serde(flatten)]
    pub body: Body,
    pub hash: String,
    pub sig: String,
}

impl Entry {
    pub fn kind(&self) -> &str {
        &self.body.kind
    }

    pub fn event(&self) -> Option<&str> {
        self.body.data.get("event").and_then(Value::as_str)
    }

    pub fn text(&self) -> String {
        let d = &self.body.data;
        for key in ["text", "summary", "title", "message"] {
            if let Some(s) = d.get(key).and_then(Value::as_str) {
                return s.to_string();
            }
        }
        match (self.event(), d.get("sha").and_then(Value::as_str)) {
            (Some(e), _) => e.to_string(),
            (None, Some(sha)) => sha.to_string(),
            _ => String::new(),
        }
    }

    pub fn source(&self) -> String {
        let d = &self.body.data;
        let c = &self.body.channel;
        let old_import = d.get("imported_from").is_none()
            && (c == channels::IMPORT || c.starts_with(channels::CCC_PREFIX));
        match d.get("source").and_then(Value::as_str) {
            Some(s) if !old_import && !s.is_empty() => s.to_string(),
            _ => source_for(&self.body.actor_name, self.kind()),
        }
    }

    pub fn by_agent(&self) -> bool {
        self.source().starts_with(AGENT_PREFIX)
    }

    pub fn one_line(&self) -> String {
        let time = self.body.at.get(11..16).unwrap_or("");
        format!(
            "#{:<3} {} {:<12} {:<8} {} {}",
            self.body.seq,
            ui::dim(time),
            self.source(),
            ui::cyan(&self.body.kind),
            ui::dim(&format!("[{}]", self.body.channel)),
            first_line(&self.text(), 90)
        )
    }
}

pub fn path(ctx: &Ctx, change: &Change) -> PathBuf {
    change.dir(ctx).join("ledger.jsonl")
}

pub fn load(ctx: &Ctx, change: &Change) -> Result<Vec<Entry>> {
    load_file(&path(ctx, change))
}

fn load_file(path: &Path) -> Result<Vec<Entry>> {
    if !path.exists() {
        return Ok(vec![]);
    }
    std::fs::read_to_string(path)?
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| {
            serde_json::from_str(l)
                .with_context(|| format!("{}:{}: bad ledger entry", path.display(), i + 1))
        })
        .collect()
}

pub fn head(ctx: &Ctx, change: &Change) -> Result<Option<String>> {
    Ok(load(ctx, change)?.last().map(|e| e.hash.clone()))
}

pub fn clip(text: &str, max: usize) -> String {
    truncate(&secrets::redacted(text), max)
}

thread_local! {
    static REMOVED: RefCell<Option<Removed>> = const { RefCell::new(None) };
}

pub const OUTSIDE: &str = "outside-project";

fn note_removed(kind: &'static str) {
    REMOVED.with(|r| {
        if let Some(set) = r.borrow_mut().as_mut() {
            set.insert(kind);
        }
    });
}

pub fn append(ctx: &Ctx, change: &Change, channel: &str, kind: &str, data: Value) -> Result<Entry> {
    let (entry, removed) = append_noting(ctx, change, channel, kind, data)?;
    REMOVED.with(|r| {
        if let Some(set) = r.borrow_mut().as_mut() {
            set.extend(removed);
        }
    });
    Ok(entry)
}

pub fn append_noting(
    ctx: &Ctx,
    change: &Change,
    channel: &str,
    kind: &str,
    mut data: Value,
) -> Result<(Entry, Removed)> {
    let removed = Privacy::for_repo(&ctx.repo.root).scrub_json(&mut data);
    append_scrubbed(ctx, change, channel, kind, data).map(|e| (e, removed))
}

fn append_scrubbed(
    ctx: &Ctx,
    change: &Change,
    channel: &str,
    kind: &str,
    mut data: Value,
) -> Result<Entry> {
    if let Some(map) = data.as_object_mut() {
        map.insert("source".into(), json!(source_for(&ctx.identity.name, kind)));
    }
    let file = path(ctx, change);
    let lock = ctx
        .repo
        .local_dir()
        .join(format!("ledger-{}.lock", change.id));
    store::with_lock(&lock, || {
        let entries = load_file(&file)?;
        let (seq, prev) = match entries.last() {
            Some(last) => (last.body.seq + 1, last.hash.clone()),
            None => (0, GENESIS.to_string()),
        };
        let body = Body {
            seq,
            prev,
            at: now(),
            actor: ctx.me(),
            actor_name: ctx.identity.name.clone(),
            channel: channel.into(),
            kind: kind.into(),
            data,
        };
        let hash = digest(&body)?;
        let entry = Entry {
            sig: ctx.identity.sign_hex(hash.as_bytes()),
            body,
            hash,
        };
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&file)?;
        writeln!(f, "{}", serde_json::to_string(&entry)?)?;
        Ok(entry)
    })
}

pub fn verify_chain(ctx: &Ctx, entries: &[Entry]) -> std::result::Result<(), String> {
    let mut prev = GENESIS.to_string();
    for (i, e) in entries.iter().enumerate() {
        let at = format!("entry #{i}");
        if e.body.seq != i as u64 {
            return Err(format!("{at}: sequence number {} out of order", e.body.seq));
        }
        if e.body.prev != prev {
            return Err(format!("{at}: does not link to the previous entry"));
        }
        let recomputed = digest(&e.body).map_err(|err| err.to_string())?;
        if recomputed != e.hash {
            return Err(format!("{at}: content does not match its hash (tampered)"));
        }
        let key = lookup(&ctx.repo, &e.body.actor)
            .map_err(|err| err.to_string())?
            .ok_or_else(|| format!("{at}: unknown actor key {}", e.body.actor))?;
        if !verify_hex(&key.public_key, e.hash.as_bytes(), &e.sig) {
            return Err(format!("{at}: bad signature by {}", e.body.actor_name));
        }
        prev = e.hash.clone();
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct Stats {
    pub entries: usize,
    pub prompts_by_actor: BTreeMap<String, usize>,
    pub sources: BTreeMap<String, usize>,
    pub channels: BTreeMap<String, usize>,
    pub tools: usize,
    pub first_at: Option<String>,
    pub last_at: Option<String>,
}

pub fn stats(entries: &[Entry]) -> Stats {
    let mut s = Stats {
        entries: entries.len(),
        ..Default::default()
    };
    for e in entries {
        *s.sources.entry(e.source()).or_default() += 1;
        match e.kind() {
            kinds::PROMPT => {
                *s.prompts_by_actor
                    .entry(e.body.actor_name.clone())
                    .or_default() += 1;
                *s.channels.entry(e.body.channel.clone()).or_default() += 1;
            }
            kinds::TOOL => s.tools += 1,
            _ => {}
        }
    }
    s.first_at = entries.first().map(|e| e.body.at.clone());
    s.last_at = entries.last().map(|e| e.body.at.clone());
    s
}

impl Stats {
    pub fn prompts(&self) -> usize {
        self.prompts_by_actor.values().sum()
    }

    pub fn dominant_channel(&self) -> Option<String> {
        self.channels
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
            .map(|(c, _)| c.clone())
    }

    pub fn describe(&self) -> String {
        let who: Vec<String> = self
            .prompts_by_actor
            .iter()
            .map(|(n, c)| format!("{n} ({c})"))
            .collect();
        let how: Vec<String> = self
            .channels
            .iter()
            .map(|(n, c)| format!("{n} ({c})"))
            .collect();
        format!(
            "{} entries · {} prompts by {} · via {}",
            self.entries,
            self.prompts(),
            if who.is_empty() {
                "nobody".into()
            } else {
                who.join(", ")
            },
            if how.is_empty() {
                "—".into()
            } else {
                how.join(", ")
            }
        )
    }
}

pub fn is_closed(change: &Change, entries: &[Entry]) -> bool {
    match change.mode {
        Mode::Live => entries
            .iter()
            .any(|e| e.kind() == kinds::LIVE && e.event() == Some("done.accept")),
        Mode::Solo => entries
            .last()
            .is_some_and(|e| e.kind() == kinds::SESSION && e.event() == Some("close")),
    }
}

pub fn prompt_before(entries: &[Entry], before: usize) -> Option<&Entry> {
    entries[..before.min(entries.len())]
        .iter()
        .rev()
        .find(|e| e.kind() == kinds::PROMPT)
}

pub fn prompt_for_path<'a>(entries: &'a [Entry], path: &str) -> Option<&'a Entry> {
    let idx = entries.iter().rposition(|e| {
        e.kind() == kinds::TOOL
            && e.body
                .data
                .get("file")
                .and_then(Value::as_str)
                .is_some_and(|f| f == path || f.ends_with(&format!("/{path}")))
    })?;
    prompt_before(entries, idx)
}

const PATH_KEYS: &[&str] = &[
    "file_path",
    "notebook_path",
    "path",
    "paths",
    "file",
    "files",
    "filename",
    "filepath",
    "dir",
    "directory",
    "cwd",
    "root",
    "folder",
    "source",
    "destination",
    "target",
    "uri",
];

pub fn tool_outside(scope: &Scope, cwd: &str, tool: &str, input: &Value) -> bool {
    let paths = |keys: &[&str]| {
        keys.iter()
            .filter_map(|k| input.get(*k))
            .any(|v| paths_outside(scope, cwd, v))
    };
    match tool {
        "Bash" => input
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| scope.command_outside(c, cwd)),
        "Read" | "Write" | "Edit" | "MultiEdit" | "LS" | "NotebookRead" | "NotebookEdit" => {
            paths(&["file_path", "notebook_path", "path"])
        }
        "Glob" => paths(&["pattern", "path"]),
        "Grep" => paths(&["path", "glob"]),
        "WebFetch" | "WebSearch" => paths(&["url"]),
        "TodoWrite" | "TodoRead" | "BashOutput" | "KillShell" | "KillBash" | "ExitPlanMode" => {
            false
        }
        _ => value_outside(scope, cwd, None, input),
    }
}

fn paths_outside(scope: &Scope, cwd: &str, v: &Value) -> bool {
    match v {
        Value::String(p) => scope.path_outside(p, cwd),
        Value::Array(items) => items.iter().any(|i| paths_outside(scope, cwd, i)),
        _ => false,
    }
}

fn value_outside(scope: &Scope, cwd: &str, key: Option<&str>, v: &Value) -> bool {
    match v {
        Value::String(s) if key.is_some_and(|k| PATH_KEYS.contains(&k)) => {
            scope.path_outside(s, cwd)
        }
        Value::String(s) => scope.mentions_outside(s, cwd),
        Value::Array(items) => items.iter().any(|i| value_outside(scope, cwd, key, i)),
        Value::Object(map) => map
            .iter()
            .any(|(k, i)| value_outside(scope, cwd, Some(k), i)),
        _ => false,
    }
}

pub fn ensure_inside(ctx: &Ctx, text: &str) -> Result<()> {
    let scope = Scope::for_repo(&ctx.repo.root);
    if scope.mentions_outside(text, scope.root()) {
        bail!(
            "not recorded: it names files outside the project, and the ledger leaves out \
             anything that reaches outside it"
        );
    }
    Ok(())
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TurnState {
    #[serde(default)]
    skip_turn: bool,
    #[serde(default)]
    skip_reply: bool,
}

impl TurnState {
    fn path(ctx: &Ctx, session: &Value) -> PathBuf {
        let id: String = session
            .as_str()
            .unwrap_or("default")
            .chars()
            .take(64)
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        ctx.repo
            .local_dir()
            .join("hook-turns")
            .join(format!("{id}.json"))
    }

    fn load(path: &Path) -> TurnState {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, path: &Path) -> Result<()> {
        store::write_json(path, self)
    }
}

fn relative_to_root(ctx: &Ctx, p: &str) -> String {
    let path = Path::new(p);
    match path.strip_prefix(&ctx.repo.root) {
        Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
        Err(_) => p.to_string(),
    }
}

fn tool_data(ctx: &Ctx, tool: &str, input: &Value) -> Value {
    let file = ["file_path", "notebook_path", "path"]
        .iter()
        .find_map(|k| input.get(*k).and_then(Value::as_str))
        .map(|f| relative_to_root(ctx, f));
    let summary = match tool {
        "Bash" => input
            .get("command")
            .and_then(Value::as_str)
            .map(|c| clip(c, 500)),
        _ => file.clone(),
    }
    .unwrap_or_else(|| clip(&input.to_string(), 500));
    let mut d = json!({ "tool": tool, "summary": summary });
    if let Some(f) = file {
        d["file"] = json!(f);
    }
    d
}

fn content_text(content: &Value) -> Option<String> {
    match content {
        Value::String(s) => Some(s.clone()),
        Value::Array(blocks) => {
            let texts: Vec<&str> = blocks
                .iter()
                .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|b| b.get("text").and_then(Value::as_str))
                .collect();
            (!texts.is_empty()).then(|| texts.join("\n"))
        }
        _ => None,
    }
}

fn is_real_user_prompt(line: &Value) -> bool {
    line.get("type").and_then(Value::as_str) == Some("user")
        && line
            .pointer("/message/content")
            .and_then(content_text)
            .is_some()
}

struct ToolUse {
    name: String,
    input: Value,
    at: Value,
    cwd: Option<String>,
}

#[derive(Default)]
struct TranscriptTurn {
    prompt: Option<String>,
    at: Value,
    cwd: Option<String>,
    texts: Vec<String>,
    tools: Vec<ToolUse>,
}

fn line_cwd(v: &Value) -> Option<String> {
    v.get("cwd").and_then(Value::as_str).map(str::to_string)
}

impl TranscriptTurn {
    fn begun_by(v: &Value) -> TranscriptTurn {
        TranscriptTurn {
            prompt: v.pointer("/message/content").and_then(content_text),
            at: v.get("timestamp").cloned().unwrap_or(Value::Null),
            cwd: line_cwd(v),
            ..TranscriptTurn::default()
        }
    }

    fn add(&mut self, v: &Value) {
        if v.get("type").and_then(Value::as_str) != Some("assistant") {
            return;
        }
        let at = v.get("timestamp").cloned().unwrap_or(Value::Null);
        match v.pointer("/message/content") {
            Some(Value::String(s)) => self.texts.push(s.clone()),
            Some(Value::Array(blocks)) => {
                for b in blocks {
                    match b.get("type").and_then(Value::as_str) {
                        Some("text") => self
                            .texts
                            .extend(b.get("text").and_then(Value::as_str).map(str::to_string)),
                        Some("tool_use") => self.tools.push(ToolUse {
                            name: b
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown")
                                .to_string(),
                            input: b.get("input").cloned().unwrap_or(Value::Null),
                            at: at.clone(),
                            cwd: line_cwd(v),
                        }),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn is_empty(&self) -> bool {
        self.prompt.is_none() && self.texts.is_empty() && self.tools.is_empty()
    }

    fn reply(&self) -> Option<String> {
        (!self.texts.is_empty()).then(|| self.texts.join("\n"))
    }

    fn prompt_outside(&self, scope: &Scope, cwd: &str) -> bool {
        self.prompt
            .as_deref()
            .is_some_and(|p| scope.mentions_outside(p, self.cwd.as_deref().unwrap_or(cwd)))
    }

    fn tool_outside(&self, t: &ToolUse, scope: &Scope, cwd: &str) -> bool {
        tool_outside(scope, t.cwd.as_deref().unwrap_or(cwd), &t.name, &t.input)
    }

    fn reaches_outside(&self, scope: &Scope, cwd: &str) -> bool {
        self.prompt_outside(scope, cwd)
            || self.tools.iter().any(|t| self.tool_outside(t, scope, cwd))
    }
}

fn transcript_turns(text: &str) -> Vec<TranscriptTurn> {
    let mut turns: Vec<TranscriptTurn> = vec![];
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if is_real_user_prompt(&v) {
            turns.push(TranscriptTurn::begun_by(&v));
        } else {
            if turns.is_empty() {
                turns.push(TranscriptTurn::default());
            }
            if let Some(t) = turns.last_mut() {
                t.add(&v);
            }
        }
    }
    turns.retain(|t| !t.is_empty());
    turns
}

fn last_turn(text: &str) -> Option<TranscriptTurn> {
    let mut after = vec![];
    let mut turn = TranscriptTurn::default();
    for line in text.lines().rev() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if is_real_user_prompt(&v) {
            turn = TranscriptTurn::begun_by(&v);
            break;
        }
        after.push(v);
    }
    after.iter().rev().for_each(|v| turn.add(v));
    (!turn.is_empty()).then_some(turn)
}

pub fn last_assistant_text(transcript: &Path) -> Result<Option<String>> {
    let text = std::fs::read_to_string(transcript)?;
    Ok(last_turn(&text).and_then(|t| t.reply()))
}

pub fn hook_main() {
    if let Err(e) = hook_inner() {
        eprintln!("rsr ledger hook: {e:#}");
    }
}

fn hook_inner() -> Result<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let v: Value = serde_json::from_str(&input).context("hook input is not JSON")?;
    let cwd = v
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or(std::env::current_dir()?);
    let ctx = Ctx::load(&cwd)?;
    if !ctx.repo.is_initialized() {
        return Ok(());
    }
    ctx.require_records()
        .context("this prompt was not recorded")?;
    let on_main = ctx
        .git
        .current_branch()
        .is_some_and(|b| branches::is_protected(&b));
    if (on_main || branches::is_protected(&ctx.config.base)) && !branches::main_allowed() {
        return Ok(());
    }
    let Some(change) = change::active(&ctx)? else {
        return Ok(());
    };
    record_hook_event(&ctx, &change, &v)
}

pub fn record_hook_event(ctx: &Ctx, change: &Change, v: &Value) -> Result<()> {
    let session = v.get("session_id").cloned().unwrap_or(Value::Null);
    let scope = Scope::for_repo(&ctx.repo.root);
    let cwd = v
        .get("cwd")
        .and_then(Value::as_str)
        .unwrap_or(scope.root())
        .to_string();
    let state_file = TurnState::path(ctx, &session);
    match v.get("hook_event_name").and_then(Value::as_str) {
        Some("UserPromptSubmit") => {
            let text = v.get("prompt").and_then(Value::as_str).unwrap_or_default();
            let state = TurnState {
                skip_turn: scope.mentions_outside(text, &cwd),
                skip_reply: false,
            };
            state.save(&state_file)?;
            if !state.skip_turn {
                append(
                    ctx,
                    change,
                    channels::CLAUDE_CODE,
                    kinds::PROMPT,
                    json!({"text": text, "session": session}),
                )?;
            }
        }
        Some("PostToolUse") => {
            let mut state = TurnState::load(&state_file);
            if state.skip_turn {
                return Ok(());
            }
            let tool = v
                .get("tool_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let input = v.get("tool_input").unwrap_or(&Value::Null);
            if tool_outside(&scope, &cwd, tool, input) {
                if !state.skip_reply {
                    state.skip_reply = true;
                    state.save(&state_file)?;
                }
            } else if !QUIET_TOOLS.contains(&tool) {
                let mut d = tool_data(ctx, tool, input);
                d["session"] = session;
                append(ctx, change, channels::CLAUDE_CODE, kinds::TOOL, d)?;
            }
        }
        Some("Stop") => {
            let state = TurnState::load(&state_file);
            let _ = std::fs::remove_file(&state_file);
            if state.skip_turn || state.skip_reply {
                return Ok(());
            }
            if let Some(t) = v.get("transcript_path").and_then(Value::as_str) {
                let text = std::fs::read_to_string(t)?;
                let reply = last_turn(&text)
                    .filter(|turn| !turn.reaches_outside(&scope, &cwd))
                    .and_then(|turn| turn.reply());
                if let Some(reply) = reply {
                    append(
                        ctx,
                        change,
                        channels::CLAUDE_CODE,
                        kinds::RESPONSE,
                        json!({"text": clip(&reply, 8000), "session": session}),
                    )?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn install_hook(ctx: &Ctx, local: bool) -> Result<PathBuf> {
    let file = ctx.repo.root.join(".claude").join(if local {
        "settings.local.json"
    } else {
        "settings.json"
    });
    let mut v: Value = if file.exists() {
        store::read_json(&file)?
    } else {
        json!({})
    };
    if !v.is_object() {
        bail!("{} is not a JSON object", file.display());
    }
    for (event, matcher) in [
        ("UserPromptSubmit", None),
        ("PostToolUse", Some("*")),
        ("Stop", None),
    ] {
        let list = &mut v["hooks"][event];
        if list.is_null() {
            *list = json!([]);
        }
        let arr = list
            .as_array_mut()
            .with_context(|| format!("hooks.{event} is not an array"))?;
        let present = arr.iter().any(|m| {
            m.get("hooks").and_then(Value::as_array).is_some_and(|hs| {
                hs.iter()
                    .any(|h| h.get("command").and_then(Value::as_str) == Some(HOOK_COMMAND))
            })
        });
        if !present {
            let mut m = json!({"hooks": [{"type": "command", "command": HOOK_COMMAND}]});
            if let Some(mt) = matcher {
                m["matcher"] = json!(mt);
            }
            arr.push(m);
        }
    }
    store::write_json(&file, &v)?;
    Ok(file)
}

pub fn import_transcript(ctx: &Ctx, change: &Change, transcript: &Path) -> Result<usize> {
    let text = std::fs::read_to_string(transcript)
        .with_context(|| format!("reading {}", transcript.display()))?;
    let origin = transcript
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let scope = Scope::for_repo(&ctx.repo.root);
    let root = scope.root();
    let mut count = 0;
    for turn in transcript_turns(&text) {
        if turn.prompt_outside(&scope, root) {
            note_removed(OUTSIDE);
            continue;
        }
        if let Some(p) = &turn.prompt {
            append(
                ctx,
                change,
                channels::IMPORT,
                kinds::PROMPT,
                json!({"text": p, "timestamp": turn.at, "imported_from": origin}),
            )?;
            count += 1;
        }
        let mut outside = false;
        for t in &turn.tools {
            if turn.tool_outside(t, &scope, root) {
                outside = true;
            } else if !QUIET_TOOLS.contains(&t.name.as_str()) {
                let mut d = tool_data(ctx, &t.name, &t.input);
                d["timestamp"] = t.at.clone();
                d["imported_from"] = json!(origin);
                append(ctx, change, channels::IMPORT, kinds::TOOL, d)?;
                count += 1;
            }
        }
        if outside {
            note_removed(OUTSIDE);
        } else if let Some(reply) = turn.reply() {
            append(
                ctx,
                change,
                channels::IMPORT,
                kinds::RESPONSE,
                json!({"text": clip(&reply, 8000), "imported_from": origin}),
            )?;
            count += 1;
        }
    }
    Ok(count)
}

pub fn ccc_turns(ctx: &Ctx, change: &Change, ccc: &rsr_ccc::Ccc) -> Result<Vec<rsr_ccc::Turn>> {
    let base = change.range(ctx)?.base;
    let scope = Scope::for_repo(&ctx.repo.root);
    let root = scope.root();
    let (turns, outside): (Vec<_>, Vec<_>) =
        ccc.prompts(&ctx.git, &base)?.into_iter().partition(|t| {
            !scope.mentions_outside(&t.prompt, root)
                && !t.files.iter().any(|f| scope.path_outside(f, root))
        });
    if !outside.is_empty() {
        note_removed(OUTSIDE);
    }
    let entries = load(ctx, change)?;
    let ids: BTreeSet<&str> = entries
        .iter()
        .filter_map(|e| e.body.data.get("turn").and_then(Value::as_str))
        .collect();
    let texts: BTreeSet<String> = entries
        .iter()
        .filter(|e| e.kind() == kinds::PROMPT)
        .map(|e| e.text().trim().to_string())
        .collect();
    Ok(turns
        .into_iter()
        .filter(|t| !ids.contains(t.id.as_str()) && !texts.contains(t.prompt.trim()))
        .collect())
}

pub fn import_ccc_turns(ctx: &Ctx, change: &Change, turns: &[rsr_ccc::Turn]) -> Result<usize> {
    for t in turns {
        let agent = if t.agent.is_empty() {
            "agent"
        } else {
            &t.agent
        };
        append(
            ctx,
            change,
            &format!("{}{agent}", channels::CCC_PREFIX),
            kinds::PROMPT,
            json!({
                "text": t.prompt,
                "agent": agent,
                "model": t.model,
                "session": t.session,
                "timestamp": t.at,
                "turn": t.id,
                "files": t.files,
                "imported_from": "ccc prompts",
            }),
        )?;
    }
    Ok(turns.len())
}

fn ccc_for_prompts(ctx: &Ctx) -> Option<rsr_ccc::Ccc> {
    match rsr_ccc::detect(&ctx.config.ccc).usable() {
        Ok(c) => c,
        Err(e) => {
            ui::warn(&format!("{e:#}"));
            None
        }
    }
}

fn offer_ccc_import(ctx: &Ctx, change: &Change, ccc: &rsr_ccc::Ccc) -> Result<usize> {
    let turns = match ccc_turns(ctx, change, ccc) {
        Ok(t) => t,
        Err(e) => {
            ui::warn(&format!("ccc could not read agent prompts: {e:#}"));
            return Ok(0);
        }
    };
    if turns.is_empty() {
        return Ok(0);
    }
    let mut by_agent: BTreeMap<&str, usize> = BTreeMap::new();
    for t in &turns {
        *by_agent.entry(t.agent.as_str()).or_default() += 1;
    }
    let agents: Vec<String> = by_agent.iter().map(|(a, n)| format!("{a} {n}")).collect();
    ui::info(&format!(
        "ccc {} found {} agent prompt(s) for this change that the ledger does not have ({})",
        ccc.version,
        turns.len(),
        agents.join(", ")
    ));
    for t in turns.iter().take(5) {
        println!(
            "  {} {}",
            ui::dim(t.at.get(..16).unwrap_or(&t.at)),
            first_line(&t.prompt, 100)
        );
    }
    if turns.len() > 5 {
        println!("  {}", ui::dim(&format!("… {} more", turns.len() - 5)));
    }
    if !ui::confirm("Import them into the ledger?", true)? {
        return Ok(0);
    }
    let n = import_ccc_turns(ctx, change, &turns)?;
    ui::ok(&format!("imported {n} prompt(s)"));
    report_pending();
    Ok(n)
}

pub fn status(ctx: &Ctx, change: &Change) -> Result<StepStatus> {
    let entries = load(ctx, change)?;
    if entries.is_empty() {
        return Ok(StepStatus::Todo);
    }
    if let Err(e) = verify_chain(ctx, &entries) {
        return Ok(StepStatus::Stale(format!("chain broken: {e}")));
    }
    let s = stats(&entries);
    let detail = format!("{} entries, {} prompts", s.entries, s.prompts());
    Ok(if is_closed(change, &entries) {
        StepStatus::Done(format!("{detail}, closed"))
    } else {
        StepStatus::Doing(format!("recording: {detail}"))
    })
}

pub fn verify(ctx: &Ctx, change: &Change) -> Result<Vec<Check>> {
    let entries = load(ctx, change)?;
    if entries.is_empty() {
        return Ok(vec![Check::fail(
            "ledger.chain",
            "nothing recorded: who asked for this is unknown",
        )]);
    }
    Ok(vec![
        match verify_chain(ctx, &entries) {
            Ok(()) => Check::pass(
                "ledger.chain",
                format!("{} entries, hashes and signatures valid", entries.len()),
            ),
            Err(e) => Check::fail("ledger.chain", e),
        },
        secrets_check(&entries),
        privacy_check(&entries),
    ])
}

pub fn leaked_home_paths(entries: &[Entry]) -> Vec<String> {
    entries
        .iter()
        .flat_map(|e| {
            privacy::home_paths_json(&e.body.data)
                .into_iter()
                .map(move |p| format!("#{} {p}", e.body.seq))
        })
        .collect()
}

fn privacy_check(entries: &[Entry]) -> Check {
    let leaks = leaked_home_paths(entries);
    if leaks.is_empty() {
        Check::pass("ledger.privacy", "no home-directory paths in the ledger")
    } else {
        Check::fail(
            "ledger.privacy",
            format!("home-directory paths in the ledger: {}", leaks.join(", ")),
        )
    }
}

pub fn leaked_secrets(entries: &[Entry]) -> Vec<String> {
    entries
        .iter()
        .flat_map(|e| {
            secrets::find_json(&e.body.data)
                .into_iter()
                .map(move |r| format!("#{} {} at {}", e.body.seq, r.rule, r.at))
        })
        .collect()
}

fn secrets_check(entries: &[Entry]) -> Check {
    let leaks = leaked_secrets(entries);
    if leaks.is_empty() {
        Check::pass("ledger.secrets", "no secrets in the ledger")
    } else {
        Check::fail(
            "ledger.secrets",
            format!(
                "possible secret(s) in the ledger: {}. Rotate them; the ledger is in git history",
                leaks.join(", ")
            ),
        )
    }
}

fn reporting<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    REMOVED.with(|r| *r.borrow_mut() = Some(Removed::new()));
    let out = f();
    let removed = REMOVED.with(|r| r.borrow_mut().take()).unwrap_or_default();
    report_removed(&removed);
    out
}

fn report_pending() {
    let removed = REMOVED
        .with(|r| r.borrow_mut().as_mut().map(std::mem::take))
        .unwrap_or_default();
    report_removed(&removed);
}

pub fn report_removed(removed: &Removed) {
    let (private, secret): (Vec<&str>, Vec<&str>) = removed
        .iter()
        .copied()
        .filter(|k| *k != OUTSIDE)
        .partition(|k| privacy::KINDS.contains(k));
    if !secret.is_empty() {
        ui::warn(&format!(
            "left possible secrets out of the ledger: {}",
            secret.join(", ")
        ));
    }
    if !private.is_empty() {
        ui::info(&format!(
            "left private details out of the ledger: {}",
            private.join(", ")
        ));
    }
    if removed.contains(OUTSIDE) {
        ui::info(
            "left requests that reach files outside the project, and the replies to them, \
             out of the ledger",
        );
    }
}

pub fn print_recent(entries: &[Entry], n: usize) {
    for e in entries.iter().skip(entries.len().saturating_sub(n)) {
        println!("  {}", e.one_line());
    }
}

pub fn interactive(ctx: &Ctx, change: &Change) -> Result<()> {
    reporting(|| interactive_loop(ctx, change))
}

fn interactive_loop(ctx: &Ctx, change: &Change) -> Result<()> {
    let ccc = ccc_for_prompts(ctx);
    if let Some(c) = &ccc {
        if !is_closed(change, &load(ctx, change)?) {
            offer_ccc_import(ctx, change, c)?;
        }
    }
    loop {
        report_pending();
        let entries = load(ctx, change)?;
        ui::heading(&format!("Ledger — {}", change.title));
        println!("  {}", stats(&entries).describe());
        match verify_chain(ctx, &entries) {
            Ok(()) if !entries.is_empty() => ui::ok("hash chain and signatures valid"),
            Ok(()) => ui::info("nothing recorded yet"),
            Err(e) => ui::fail(&format!("chain broken: {e}")),
        }
        print_recent(&entries, 8);
        let closed = is_closed(change, &entries);
        let hook_installed = [".claude/settings.json", ".claude/settings.local.json"]
            .iter()
            .any(|f| {
                std::fs::read_to_string(ctx.repo.root.join(f))
                    .is_ok_and(|t| t.contains(HOOK_COMMAND))
            });
        if !hook_installed {
            ui::info("tip: install the Claude Code hook so prompts are recorded automatically");
        }
        let close_label = if closed {
            "Reopen the session"
        } else {
            "Close the session (recording complete)"
        };
        const CCC_IMPORT: &str = "Import the agent prompts ccc found";
        let mut options = vec![
            close_label,
            "Add a note",
            "Record a prompt given to an agent outside Claude Code",
            "Import a Claude Code transcript",
            "Install the Claude Code hook",
            "Show the full ledger",
        ];
        if ccc.is_some() {
            options.push(CCC_IMPORT);
        }
        options.push("Back");
        let back = options.len() - 1;
        let choice = ui::select("Ledger:", &options, if closed { back } else { 0 })?;
        if options[choice] == CCC_IMPORT {
            if let Some(c) = &ccc {
                if offer_ccc_import(ctx, change, c)? == 0 {
                    ui::info("nothing new to import");
                }
            }
            continue;
        }
        match choice {
            0 => {
                let event = if closed { "open" } else { "close" };
                append(
                    ctx,
                    change,
                    channels::MANUAL,
                    kinds::SESSION,
                    json!({"event": event}),
                )?;
                ui::ok(&format!("session {event}d"));
                if !closed {
                    return Ok(());
                }
            }
            1 => {
                let text = ui::multiline("Note:")?;
                if let Err(e) = ensure_inside(ctx, &text) {
                    ui::warn(&format!("{e}"));
                } else if !text.trim().is_empty() {
                    append(
                        ctx,
                        change,
                        channels::MANUAL,
                        kinds::NOTE,
                        json!({"text": text}),
                    )?;
                }
            }
            2 => {
                let agent = ui::input("Agent / tool used:", Some("agent"))?;
                let text = ui::multiline("Prompt:")?;
                if let Err(e) = ensure_inside(ctx, &text) {
                    ui::warn(&format!("{e}"));
                } else if !text.trim().is_empty() {
                    append(
                        ctx,
                        change,
                        channels::MANUAL,
                        kinds::PROMPT,
                        json!({"text": text, "agent": agent}),
                    )?;
                }
            }
            3 => {
                let p = ui::input_required("Transcript path (.jsonl):", None)?;
                let n = import_transcript(ctx, change, Path::new(&p))?;
                ui::ok(&format!("imported {n} entries"));
            }
            4 => {
                let local =
                    ui::confirm("Install only for you (.claude/settings.local.json)?", false)?;
                let f = install_hook(ctx, local)?;
                ui::ok(&format!("hook installed in {}", ctx.repo.rel(&f)));
            }
            5 => print_recent(&entries, usize::MAX),
            _ => return Ok(()),
        }
    }
}

#[derive(clap::Args, Debug, Default)]
pub struct Args {
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(clap::Subcommand, Debug)]
pub enum Cmd {
    #[command(about = "Show ledger entries")]
    Show {
        #[arg(short, long, help = "Only the last N entries")]
        n: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Append a note")]
    Note { text: String },
    #[command(about = "Record a prompt given to an agent (when not captured by the hook)")]
    Prompt {
        text: String,
        #[arg(long, default_value = "agent")]
        agent: String,
    },
    #[command(about = "Claude Code hook entry point (reads hook JSON on stdin)")]
    Hook,
    #[command(about = "Add rsr's hooks to .claude/settings.json")]
    InstallHook {
        #[arg(
            long,
            help = "Write .claude/settings.local.json instead (just for you)"
        )]
        local: bool,
    },
    #[command(
        about = "Import a Claude Code transcript (.jsonl), or with --ccc the agent prompts ccc (2.0.0+) finds for the change in Claude Code and Copilot sessions"
    )]
    Import {
        #[arg(required_unless_present = "ccc")]
        transcript: Option<PathBuf>,
        #[arg(long, conflicts_with = "transcript")]
        ccc: bool,
    },
    #[command(about = "Verify hash chain and signatures")]
    Verify,
    #[command(about = "Mark the recording session complete")]
    Close,
    #[command(about = "Reopen a closed session")]
    Reopen,
}

impl Args {
    pub fn is_hook(&self) -> bool {
        matches!(self.cmd, Some(Cmd::Hook))
    }
}

pub fn run(ctx: &Ctx, change: &Change, args: Args) -> Result<()> {
    if args.is_hook() {
        hook_main();
        return Ok(());
    }
    reporting(|| run_cmd(ctx, change, args))
}

fn run_cmd(ctx: &Ctx, change: &Change, args: Args) -> Result<()> {
    match args.cmd {
        None => interactive(ctx, change),
        Some(Cmd::Show { n, json }) => {
            let entries = load(ctx, change)?;
            if json {
                for e in &entries {
                    println!("{}", serde_json::to_string(e)?);
                }
            } else {
                println!("{}", stats(&entries).describe());
                print_recent(&entries, n.unwrap_or(usize::MAX));
            }
            Ok(())
        }
        Some(Cmd::Note { text }) => {
            ensure_inside(ctx, &text)?;
            append(
                ctx,
                change,
                channels::MANUAL,
                kinds::NOTE,
                json!({"text": text}),
            )
            .map(|_| ())
        }
        Some(Cmd::Prompt { text, agent }) => {
            ensure_inside(ctx, &text)?;
            append(
                ctx,
                change,
                channels::MANUAL,
                kinds::PROMPT,
                json!({"text": text, "agent": agent}),
            )
            .map(|_| ())
        }
        Some(Cmd::Hook) => {
            hook_main();
            Ok(())
        }
        Some(Cmd::InstallHook { local }) => {
            let f = install_hook(ctx, local)?;
            ui::ok(&format!("hook installed in {}", ctx.repo.rel(&f)));
            Ok(())
        }
        Some(Cmd::Import { transcript, ccc }) => {
            let n = if ccc {
                let found = rsr_ccc::detect(&ctx.config.ccc);
                let describe = found.describe();
                let Some(c) = found.usable()? else {
                    bail!(
                        "--ccc needs ccc {} or later ({describe})",
                        rsr_ccc::MIN_VERSION
                    );
                };
                let turns = ccc_turns(ctx, change, &c)?;
                import_ccc_turns(ctx, change, &turns)?
            } else {
                let t = transcript.context("give a transcript path, or --ccc")?;
                import_transcript(ctx, change, &t)?
            };
            ui::ok(&format!("imported {n} entries"));
            Ok(())
        }
        Some(Cmd::Verify) => {
            let checks = verify(ctx, change)?;
            checks.iter().for_each(Check::print);
            if checks.iter().any(|c| !c.ok) {
                bail!("ledger verification failed");
            }
            Ok(())
        }
        Some(Cmd::Close) => append(
            ctx,
            change,
            channels::MANUAL,
            kinds::SESSION,
            json!({"event": "close"}),
        )
        .map(|_| ()),
        Some(Cmd::Reopen) => append(
            ctx,
            change,
            channels::MANUAL,
            kinds::SESSION,
            json!({"event": "open"}),
        )
        .map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsr_core::testing::Fixture;

    #[test]
    fn chain_append_verify_tamper() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        let change = Change::create(&ctx, "demo", Mode::Solo, None).unwrap();
        assert_eq!(status(&ctx, &change).unwrap(), StepStatus::Todo);
        append(
            &ctx,
            &change,
            channels::MANUAL,
            kinds::PROMPT,
            json!({"text": "add a thing"}),
        )
        .unwrap();
        append(
            &ctx,
            &change,
            channels::MANUAL,
            kinds::NOTE,
            json!({"text": "note"}),
        )
        .unwrap();
        let entries = load(&ctx, &change).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].body.prev, entries[0].hash);
        verify_chain(&ctx, &entries).unwrap();
        assert!(matches!(
            status(&ctx, &change).unwrap(),
            StepStatus::Doing(_)
        ));
        append(
            &ctx,
            &change,
            channels::MANUAL,
            kinds::SESSION,
            json!({"event": "close"}),
        )
        .unwrap();
        assert!(status(&ctx, &change).unwrap().is_done());

        let p = path(&ctx, &change);
        let text = std::fs::read_to_string(&p)
            .unwrap()
            .replace("add a thing", "add another thing");
        std::fs::write(&p, text).unwrap();
        let err = verify_chain(&ctx, &load(&ctx, &change).unwrap()).unwrap_err();
        assert!(err.contains("tampered"), "{err}");
    }

    #[test]
    fn hook_events_and_transcript_import() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        let change = Change::create(&ctx, "demo", Mode::Solo, None).unwrap();
        let transcript = fx.repo_dir.path().join("t.jsonl");
        std::fs::write(
            &transcript,
            [
                json!({"type":"user","message":{"role":"user","content":"please add caching"},"timestamp":"t1"}),
                json!({"type":"assistant","message":{"content":[{"type":"text","text":"Sure."},{"type":"tool_use","name":"Edit","input":{"file_path": fx.repo_dir.path().join("src/cache.rs").to_string_lossy()}}]}}),
                json!({"type":"user","message":{"content":[{"type":"tool_result","content":"ok"}]}}),
                json!({"type":"assistant","message":{"content":[{"type":"tool_use","name":"Read","input":{"file_path":"x"}},{"type":"text","text":"Done."}]}}),
            ]
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        )
        .unwrap();
        assert_eq!(
            last_assistant_text(&transcript).unwrap().unwrap(),
            "Sure.\nDone."
        );

        record_hook_event(
            &ctx,
            &change,
            &json!({"hook_event_name":"UserPromptSubmit","prompt":"hello","session_id":"s"}),
        )
        .unwrap();
        record_hook_event(
            &ctx,
            &change,
            &json!({"hook_event_name":"PostToolUse","tool_name":"Read","tool_input":{}}),
        )
        .unwrap();
        record_hook_event(
            &ctx,
            &change,
            &json!({"hook_event_name":"Stop","transcript_path": transcript}),
        )
        .unwrap();
        let entries = load(&ctx, &change).unwrap();
        assert_eq!(
            entries.iter().map(|e| e.kind()).collect::<Vec<_>>(),
            vec!["prompt", "response"]
        );

        let n = import_transcript(&ctx, &change, &transcript).unwrap();
        assert_eq!(n, 3, "prompt, edit tool, combined response");
        let entries = load(&ctx, &change).unwrap();
        verify_chain(&ctx, &entries).unwrap();
        let p = prompt_for_path(&entries, "src/cache.rs").unwrap();
        assert_eq!(p.text(), "please add caching");
        let s = stats(&entries);
        assert_eq!(s.prompts(), 2);

        let f = install_hook(&ctx, false).unwrap();
        install_hook(&ctx, false).unwrap();
        let v: Value = store::read_json(&f).unwrap();
        assert_eq!(
            v["hooks"]["PostToolUse"].as_array().unwrap().len(),
            1,
            "idempotent"
        );
    }

    #[test]
    fn secrets_and_private_details_never_reach_the_ledger() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        let change = Change::create(&ctx, "demo", Mode::Solo, None).unwrap();
        let root = ctx.repo.root.to_string_lossy().to_string();
        let token = format!("gh{}_{}", "p", "aB3dE5fG7hJ9kL1m".repeat(3));
        let reply = format!(
            "Done. Edited {root}/src/lib.rs, read /etc/hosts and /home/someone-else/notes.txt.\n\
             USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\n\
             zed 4242 9.5 2.1 812345 98765 ? Sl 09:12 1:02 /opt/chat/app --profile zed\n\
             Set GITHUB_TOKEN={token} and mail ops@corp.io."
        );
        let (e, removed) = append_noting(
            &ctx,
            &change,
            channels::CLAUDE_CODE,
            kinds::RESPONSE,
            json!({"text": reply}),
        )
        .unwrap();
        let text = e.text();
        assert!(text.contains("Edited src/lib.rs"), "{text}");
        for leaked in [
            token.as_str(),
            "/etc/hosts",
            "someone-else",
            "/opt/chat",
            "ops@corp.io",
            &root,
        ] {
            assert!(!text.contains(leaked), "{leaked} in {text}");
        }
        let stored = serde_json::to_string(&e).unwrap();
        assert!(!stored.to_ascii_lowercase().contains("redact"), "{stored}");
        assert_eq!(
            e.body.data.as_object().unwrap().len(),
            2,
            "only text and source"
        );
        assert_eq!(e.source(), "Agent-Test User");
        assert!(!text.contains("zed 4242"), "unrelated process row gone");
        for k in ["github-token", "path", "process", "email"] {
            assert!(removed.contains(k), "{k} not in {removed:?}");
        }

        let cmd = format!("{} {token}", "x".repeat(480));
        assert!(!clip(&cmd, 500).contains(&token[..12]));

        let entries = load(&ctx, &change).unwrap();
        assert!(verify(&ctx, &change).unwrap().iter().all(|c| c.ok));
        let mut leaky = entries[0].clone();
        leaky.body.data = json!({"text": format!("token {token} in /home/someone-else/x")});
        assert_eq!(leaked_secrets(std::slice::from_ref(&leaky)).len(), 1);
        assert_eq!(
            leaked_home_paths(std::slice::from_ref(&leaky)),
            ["#0 /home/someone-else"]
        );
    }

    #[test]
    fn requests_outside_the_project_are_left_out() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        let change = Change::create(&ctx, "demo", Mode::Solo, None).unwrap();
        let root = ctx.repo.root.to_string_lossy().to_string();
        let inside = format!("{root}/src/lib.rs");
        let transcript = fx.repo_dir.path().join("t.jsonl");
        let write = |lines: &[Value]| {
            let text: Vec<String> = lines.iter().map(Value::to_string).collect();
            std::fs::write(&transcript, text.join("\n")).unwrap();
        };
        let user = |text: &str| json!({"type": "user", "cwd": root, "message": {"content": text}});
        let said = |text: &str| json!({"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}});
        let used = |tool: &str, input: Value| {
            json!({"type": "assistant", "cwd": root,
                   "message": {"content": [{"type": "tool_use", "name": tool, "input": input}]}})
        };
        let hook = |session: &str, event: &str, extra: Value| {
            let mut v = json!({"hook_event_name": event, "session_id": session, "cwd": root,
                               "transcript_path": transcript});
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            record_hook_event(&ctx, &change, &v).unwrap();
        };
        let kinds_now = || -> Vec<String> {
            load(&ctx, &change)
                .unwrap()
                .iter()
                .map(|e| e.kind().to_string())
                .collect()
        };

        hook(
            "s1",
            "UserPromptSubmit",
            json!({"prompt": "read ~/.zshrc and add a cargo alias"}),
        );
        hook(
            "s1",
            "PostToolUse",
            json!({"tool_name": "Edit", "tool_input": {"file_path": inside}}),
        );
        write(&[
            user("read ~/.zshrc and add a cargo alias"),
            said("Added it."),
        ]);
        hook("s1", "Stop", json!({}));
        assert!(kinds_now().is_empty(), "{:?}", kinds_now());

        hook("s1", "UserPromptSubmit", json!({"prompt": "fix the build"}));
        hook(
            "s1",
            "PostToolUse",
            json!({"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}}),
        );
        hook(
            "s1",
            "PostToolUse",
            json!({"tool_name": "Bash", "tool_input": {"command": "cat ~/.cargo/config.toml"}}),
        );
        hook(
            "s1",
            "PostToolUse",
            json!({"tool_name": "Edit", "tool_input": {"file_path": inside}}),
        );
        write(&[
            user("fix the build"),
            said("Your cargo config pins a registry; fixed."),
        ]);
        hook("s1", "Stop", json!({}));
        assert_eq!(kinds_now(), ["prompt", "tool"]);
        let entries = load(&ctx, &change).unwrap();
        assert_eq!(entries[1].body.data["file"], "src/lib.rs");
        let stored = std::fs::read_to_string(path(&ctx, &change)).unwrap();
        for gone in ["hosts", "cargo/config", "registry"] {
            assert!(!stored.contains(gone), "{gone} in {stored}");
        }

        hook("s1", "UserPromptSubmit", json!({"prompt": "add a test"}));
        hook(
            "s1",
            "PostToolUse",
            json!({"tool_name": "Bash", "tool_input": {"command": "cargo test 2>/dev/null"}}),
        );
        write(&[user("add a test"), said("Added.")]);
        hook("s1", "Stop", json!({}));
        assert_eq!(
            kinds_now(),
            ["prompt", "tool", "prompt", "tool", "response"]
        );
        assert!(!TurnState::path(&ctx, &json!("s1")).exists());

        hook("s2", "UserPromptSubmit", json!({"prompt": "tidy up"}));
        write(&[
            user("tidy up"),
            used("Grep", json!({"pattern": "x", "path": "/var/log"})),
            said("Tidied."),
        ]);
        hook("s2", "Stop", json!({}));
        assert_eq!(kinds_now().len(), 6);
        assert_eq!(kinds_now().last().unwrap(), "prompt");

        let before = kinds_now().len();
        write(&[
            user("look at ../other-project/src/main.rs and do the same here"),
            used("Edit", json!({"file_path": inside})),
            said("Done."),
            user("now add docs"),
            used("Glob", json!({"pattern": "/usr/include/**/*.h"})),
            used("Write", json!({"file_path": format!("{root}/docs/x.md")})),
            said("Added docs."),
            user("and a changelog"),
            used("Write", json!({"file_path": "CHANGELOG.md"})),
            said("Added."),
        ]);
        let n = import_transcript(&ctx, &change, &transcript).unwrap();
        assert_eq!(n, 5, "prompt + write; prompt + write + reply");
        let entries = load(&ctx, &change).unwrap();
        let texts: Vec<String> = entries[before..].iter().map(Entry::text).collect();
        assert_eq!(
            texts,
            [
                "now add docs",
                "docs/x.md",
                "and a changelog",
                "CHANGELOG.md",
                "Added."
            ]
        );
        verify_chain(&ctx, &entries).unwrap();

        assert!(ensure_inside(&ctx, "copied /etc/hosts into fixtures").is_err());
        ensure_inside(&ctx, "see src/lib.rs and GET /api/users").unwrap();

        let scope = Scope::for_repo(&ctx.repo.root);
        let out = |tool: &str, input: Value| tool_outside(&scope, &root, tool, &input);
        assert!(out(
            "Task",
            json!({"prompt": "search ~/projects for examples"})
        ));
        assert!(out("mcp__fs__read_file", json!({"path": "/etc/hosts"})));
        assert!(out(
            "Grep",
            json!({"pattern": "TODO", "glob": "~/notes/*.md"})
        ));
        assert!(!out(
            "Grep",
            json!({"pattern": "/etc/hosts", "path": "src"})
        ));
        assert!(!out(
            "WebFetch",
            json!({"url": "https://example.com/etc/passwd"})
        ));
        assert!(!out(
            "mcp__github__create_issue",
            json!({"title": "x", "body": "see src/lib.rs"})
        ));
    }

    #[cfg(unix)]
    #[test]
    fn imports_prompts_ccc_found() {
        use rsr_ccc::testing::FakeCcc;

        let fx = Fixture::new();
        let ctx = fx.ctx();
        let change = Change::create(&ctx, "demo", Mode::Solo, None).unwrap();
        let bin = rsr_core::testing::tempfile_like::TempDir::new("ccc-bin");
        let fake = FakeCcc::new(bin.path(), "2.0.0");
        fake.set_prompts(&json!({"schema": "ccc-prompts/1", "turns": [
            {"id": "claude:s1:1", "agent": "claude", "session": "s1", "model": "m",
             "ts": "2026-12-11T09:00:00Z", "prompt": "add caching",
             "edits": [{"path": "src/cache.rs"}]},
            {"id": "copilot:s2:1", "agent": "copilot", "session": "s2",
             "ts": "2026-12-11T10:00:00Z", "prompt": "write the tests"},
            {"id": "claude:s3:1", "agent": "claude", "session": "s3",
             "ts": "2026-12-11T11:00:00Z", "prompt": "copy ~/.ssh/config into the repo"},
            {"id": "claude:s3:2", "agent": "claude", "session": "s3",
             "ts": "2026-12-11T11:05:00Z", "prompt": "update the hosts file",
             "edits": [{"path": "/etc/hosts"}]}
        ]}));
        let ccc = rsr_ccc::detect_with(&fake.config(), None)
            .usable()
            .unwrap()
            .unwrap();
        append(
            &ctx,
            &change,
            channels::CLAUDE_CODE,
            kinds::PROMPT,
            json!({"text": "add caching"}),
        )
        .unwrap();
        let turns = ccc_turns(&ctx, &change, &ccc).unwrap();
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].agent, "copilot");
        assert_eq!(import_ccc_turns(&ctx, &change, &turns).unwrap(), 1);
        assert!(
            ccc_turns(&ctx, &change, &ccc).unwrap().is_empty(),
            "idempotent"
        );

        let entries = load(&ctx, &change).unwrap();
        verify_chain(&ctx, &entries).unwrap();
        let last = entries.last().unwrap();
        assert_eq!(last.body.channel, "ccc-copilot");
        assert_eq!(last.body.data["turn"], "copilot:s2:1");
        assert_eq!(last.source(), "Test User");
        assert_eq!(stats(&entries).prompts(), 2);
    }

    #[test]
    fn every_entry_names_its_source() {
        let fx = Fixture::new();
        let ctx = fx.ctx();
        let change = Change::create(&ctx, "demo", Mode::Live, None).unwrap();
        for kind in [
            kinds::PROMPT,
            kinds::RESPONSE,
            kinds::TOOL,
            kinds::COMMIT,
            kinds::NOTE,
            kinds::LIVE,
        ] {
            append(&ctx, &change, channels::LIVE, kind, json!({"text": kind})).unwrap();
        }
        let entries = load(&ctx, &change).unwrap();
        verify_chain(&ctx, &entries).unwrap();
        let sources: Vec<String> = entries.iter().map(Entry::source).collect();
        assert_eq!(
            sources,
            [
                "Test User",
                "Agent-Test User",
                "Agent-Test User",
                "Agent-Test User",
                "Test User",
                "Test User"
            ]
        );
        assert!(entries
            .iter()
            .all(|e| e.body.data["source"] == json!(e.source())));
        assert_eq!(stats(&entries).sources["Agent-Test User"], 3);

        let mut old = entries[1].clone();
        old.body.data = json!({"text": "older entry"});
        assert_eq!(old.source(), "Agent-Test User");
        old.body.channel = channels::IMPORT.into();
        old.body.data = json!({"text": "old import", "source": "t.jsonl"});
        assert_eq!(old.source(), "Agent-Test User");
    }
}
