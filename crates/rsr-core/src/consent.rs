//! Questions that rsr asks before it writes to the project's repository. Each question lists what
//! rsr will write and needs the answer "y". The answer defaults to no, so a run without a terminal
//! stops instead of writing.
use crate::{records, ui, Ctx};
use anyhow::{bail, Result};

pub fn agree(intro: &str, lines: &[String], question: &str) -> Result<()> {
    println!("\n{}", ui::bold(intro));
    for line in lines {
        println!("  - {line}");
    }
    if ui::confirm(question, false)? {
        return Ok(());
    }
    bail!("stopped without changing this repository")
}

pub fn ask_records_url(ctx: &Ctx) -> Result<Option<String>> {
    if ctx.records.is_some() {
        return Ok(None);
    }
    ui::info(
        "rsr keeps the records of each change in a separate git repository. It does not write \
         them to this repository.",
    );
    let url = ui::input("Git repository for the records:", None)?;
    let url = url.trim();
    if !url.is_empty() {
        return Ok(Some(url.to_string()));
    }
    if ctx.force_project_records {
        return Ok(None);
    }
    Err(records::not_configured())
}

pub fn init_lines(ctx: &Ctx, base: Option<&str>, records_url: Option<&str>) -> Vec<String> {
    let rel = |p: &std::path::Path| ctx.repo.rel(p);
    let config = rel(&ctx.repo.config_path());
    let mut lines = vec![match records_url {
        Some(url) => {
            format!("{config} holds rsr's settings, including the records repository {url}.")
        }
        None => format!("{config} holds rsr's settings."),
    }];
    lines.push(format!(
        "{} keeps .rsr/local/ out of git.",
        rel(&ctx.repo.dir().join(".gitignore"))
    ));
    lines.push(format!(
        "{} holds your public key, so that others can check what you sign.",
        rel(&ctx.key_path())
    ));
    if let Some(base) = base.filter(|b| !ctx.git.rev_exists(&format!("refs/heads/{b}"))) {
        lines.push(format!(
            "The branch '{base}' is created from the main branch, because it does not exist yet."
        ));
    }
    if records_url.is_none() && ctx.records.is_none() && ctx.force_project_records {
        lines.push(format!(
            ".rsr/changes/ and .rsr/decisions/ hold the records in this repository, because you \
             passed {}.",
            records::FORCE_FLAG
        ));
    }
    lines
}

pub fn ensure_key(ctx: &Ctx) -> Result<()> {
    if ctx.key_published()? {
        return Ok(());
    }
    let rel = ctx.repo.rel(&ctx.key_path());
    agree(
        "Your public key is not in this repository yet. rsr adds this file, and it does not commit \
         it. Commit it with your change.",
        &[format!(
            "{rel} holds your public key, so that others can check what you sign."
        )],
        "Add your public key?",
    )?;
    ctx.publish_key()?;
    ui::ok(&format!("added {rel}"));
    Ok(())
}
