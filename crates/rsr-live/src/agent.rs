//! Running the coding agent for a turn.

use anyhow::{Context, Result};
use rsr_core::change::Change;
use rsr_core::util::truncate;
use rsr_core::{store, ui, Ctx};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub struct AgentOutput {
    pub response: String,
    pub exit: Option<i32>,
}

pub trait Agent {
    fn name(&self) -> String;
    fn run(&self, ctx: &Ctx, prompt: &str, context_file: &Path) -> Result<AgentOutput>;
}

pub fn from_config(ctx: &Ctx) -> Box<dyn Agent> {
    if ctx.config.agent.command.is_empty() {
        Box::new(Manual)
    } else {
        Box::new(CommandAgent {
            argv: ctx.config.agent.command.clone(),
        })
    }
}

pub struct CommandAgent {
    pub argv: Vec<String>,
}

impl Agent for CommandAgent {
    fn name(&self) -> String {
        self.argv.first().cloned().unwrap_or_default()
    }

    fn run(&self, ctx: &Ctx, prompt: &str, context_file: &Path) -> Result<AgentOutput> {
        let ctxf = context_file.to_string_lossy();
        let argv: Vec<String> = self
            .argv
            .iter()
            .map(|a| a.replace("{prompt}", prompt).replace("{context}", &ctxf))
            .collect();
        let (program, args) = argv.split_first().context("agent.command is empty")?;
        let mut child = Command::new(program)
            .args(args)
            .current_dir(&ctx.repo.root)
            .env("RSR_PROMPT", prompt)
            .env("RSR_CONTEXT_FILE", context_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .with_context(|| format!("failed to start agent `{program}`"))?;
        let mut captured = String::new();
        let source = rsr_ledger::source_for(&ctx.identity.name, rsr_ledger::kinds::RESPONSE);
        println!("  {}", ui::cyan(&format!("◂ {source} replied:")));
        if let Some(out) = child.stdout.take() {
            for line in BufReader::new(out).lines() {
                let line = line?;
                println!("  {} {line}", ui::dim("│"));
                captured.push_str(&line);
                captured.push('\n');
            }
        }
        let status = child.wait()?;
        Ok(AgentOutput {
            response: captured,
            exit: status.code(),
        })
    }
}

pub struct Manual;

impl Agent for Manual {
    fn name(&self) -> String {
        "manual".into()
    }

    fn run(&self, _ctx: &Ctx, prompt: &str, context_file: &Path) -> Result<AgentOutput> {
        println!("\n  {}", ui::bold("Run this prompt in your agent now:"));
        ui::block(prompt);
        println!(
            "  {}",
            ui::dim(&format!(
                "(shared session context: {})",
                context_file.display()
            ))
        );
        ui::input("Press Enter when the agent has finished…", None)?;
        let response = ui::multiline("Optional: summarise what the agent did")?;
        Ok(AgentOutput {
            response,
            exit: None,
        })
    }
}

pub fn write_context(ctx: &Ctx, change: &Change) -> Result<PathBuf> {
    let mut s = format!("# Live session context — {}\n\n", change.title);
    if let Some(i) = rsr_intent::load(ctx, change)? {
        s.push_str(&rsr_intent::render_markdown(&i));
        s.push('\n');
    }
    s.push_str("## Previous turns\n\n");
    for e in rsr_ledger::load(ctx, change)? {
        match e.kind() {
            rsr_ledger::kinds::PROMPT => {
                s.push_str(&format!("### {} asked\n\n{}\n\n", e.source(), e.text()))
            }
            rsr_ledger::kinds::RESPONSE => s.push_str(&format!(
                "{} replied:\n\n{}\n\n",
                e.source(),
                truncate(&e.text(), 2000)
            )),
            rsr_ledger::kinds::COMMIT => {
                if let Some(stat) = e.body.data.get("stat").and_then(|v| v.as_str()) {
                    s.push_str(&format!("Changes:\n\n```\n{stat}\n```\n\n"));
                }
            }
            rsr_ledger::kinds::NOTE => {
                s.push_str(&format!("Note from {}: {}\n\n", e.source(), e.text()))
            }
            _ => {}
        }
    }
    let p = ctx
        .repo
        .local_dir()
        .join(format!("live-context-{}.md", change.id));
    store::write_text(&p, &s)?;
    Ok(p)
}
