//! Minimal terminal UI: styled output and line-based prompts.
//!
//! Prompts read plain lines from stdin so every interactive flow can also be scripted
//! (pipe answers in). Colour is used only on a terminal and honours `NO_COLOR`.

use anyhow::{bail, Result};
use std::io::{BufRead, IsTerminal, Write};

pub fn color_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

fn paint(code: &str, s: &str) -> String {
    if color_enabled() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn red(s: &str) -> String {
    paint("31", s)
}
pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn blue(s: &str) -> String {
    paint("34", s)
}
pub fn cyan(s: &str) -> String {
    paint("36", s)
}

pub fn heading(s: &str) {
    println!("\n{}", bold(s));
}

pub fn ok(s: &str) {
    println!("{} {s}", green("✓"));
}

pub fn warn(s: &str) {
    println!("{} {s}", yellow("!"));
}

pub fn fail(s: &str) {
    println!("{} {s}", red("✗"));
}

pub fn info(s: &str) {
    println!("{} {s}", blue("·"));
}

pub fn read_line() -> Result<Option<String>> {
    std::io::stdout().flush()?;
    let mut line = String::new();
    let n = std::io::stdin().lock().read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim_end_matches(['\n', '\r']).to_string()))
}

fn require_line() -> Result<String> {
    match read_line()? {
        Some(l) => Ok(l),
        None => bail!("input ended (stdin closed) while waiting for an answer"),
    }
}

pub fn input(prompt: &str, default: Option<&str>) -> Result<String> {
    match default {
        Some(d) if !d.is_empty() => print!("{} {} ", bold(prompt), dim(&format!("[{d}]"))),
        _ => print!("{} ", bold(prompt)),
    }
    let line = require_line()?;
    let line = line.trim();
    Ok(if line.is_empty() {
        default.unwrap_or("").to_string()
    } else {
        line.to_string()
    })
}

pub fn input_required(prompt: &str, default: Option<&str>) -> Result<String> {
    loop {
        let v = input(prompt, default)?;
        if !v.trim().is_empty() {
            return Ok(v);
        }
        warn("a value is required");
    }
}

pub fn multiline(prompt: &str) -> Result<String> {
    println!("{} {}", bold(prompt), dim("(finish with an empty line)"));
    let mut lines = vec![];
    while let Some(l) = read_line()? {
        if l.trim().is_empty() {
            break;
        }
        lines.push(l);
    }
    Ok(lines.join("\n"))
}

pub fn list(prompt: &str) -> Result<Vec<String>> {
    println!(
        "{} {}",
        bold(prompt),
        dim("(one per line, empty line to finish)")
    );
    let mut items = vec![];
    loop {
        print!("  {} ", dim("-"));
        match read_line()? {
            Some(l) if !l.trim().is_empty() => items.push(l.trim().to_string()),
            _ => break,
        }
    }
    Ok(items)
}

pub fn confirm(prompt: &str, default: bool) -> Result<bool> {
    let hint = if default { "[Y/n]" } else { "[y/N]" };
    loop {
        print!("{} {} ", bold(prompt), dim(hint));
        let Some(line) = read_line()? else {
            return Ok(default);
        };
        match line.trim().to_ascii_lowercase().as_str() {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => warn("please answer y or n"),
        }
    }
}

pub fn select(prompt: &str, options: &[&str], default: usize) -> Result<usize> {
    println!("{}", bold(prompt));
    for (i, o) in options.iter().enumerate() {
        println!("  {} {o}", cyan(&format!("{})", i + 1)));
    }
    loop {
        print!("{} {} ", bold("choose"), dim(&format!("[{}]", default + 1)));
        let line = require_line()?;
        let line = line.trim();
        if line.is_empty() {
            return Ok(default);
        }
        match line.parse::<usize>() {
            Ok(n) if (1..=options.len()).contains(&n) => return Ok(n - 1),
            _ => warn(&format!("enter a number between 1 and {}", options.len())),
        }
    }
}

pub fn block(text: &str) {
    for line in text.lines() {
        println!("  {line}");
    }
}

pub fn diff_line(line: &str) -> String {
    match line.chars().next() {
        Some('+') => green(line),
        Some('-') => red(line),
        Some('@') => cyan(line),
        _ => line.to_string(),
    }
}
