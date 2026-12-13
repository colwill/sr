//! Which branches rsr works with. Changes go to rsr's own branch, `rsr/default` unless set
//! otherwise, and never straight to `main`. rsr refuses `main` and `master` as the base, as the
//! working branch and as a change's branch unless `--use-main` is given. `RSR_USE_MAIN=1` does
//! the same for the Claude Code hook and for CI.
use crate::Ctx;
use anyhow::{bail, Result};
use std::sync::atomic::{AtomicBool, Ordering};

pub const DEFAULT_BASE: &str = "rsr/default";

pub const PROTECTED: &[&str] = &["main", "master"];

static USE_MAIN: AtomicBool = AtomicBool::new(false);

pub fn use_main(on: bool) {
    USE_MAIN.store(on, Ordering::Relaxed);
}

pub fn main_allowed() -> bool {
    USE_MAIN.load(Ordering::Relaxed)
        || std::env::var("RSR_USE_MAIN")
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub fn is_protected(branch: &str) -> bool {
    PROTECTED.contains(&branch)
}

pub fn check_base(base: &str) -> Result<()> {
    if is_protected(base) && !main_allowed() {
        bail!(
            "rsr doesn't run against '{base}' unless you pass --use-main: changes go to \
             '{DEFAULT_BASE}'. `rsr init` switches this repository's base to '{DEFAULT_BASE}'"
        );
    }
    Ok(())
}

pub fn check_branch(branch: Option<&str>) -> Result<()> {
    match branch {
        Some(b) if is_protected(b) && !main_allowed() => bail!(
            "you're on '{b}', and rsr doesn't run on '{b}' unless you pass --use-main. \
             Work on a branch from {DEFAULT_BASE}: `git switch -c my-change {DEFAULT_BASE}` \
             (`rsr init` creates {DEFAULT_BASE})"
        ),
        _ => Ok(()),
    }
}

pub fn check(ctx: &Ctx) -> Result<()> {
    if ctx.repo.is_initialized() {
        check_base(&ctx.config.base)?;
    }
    check_branch(ctx.git.current_branch().as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn main_needs_the_override() {
        use_main(false);
        if main_allowed() {
            return;
        }
        assert!(check_base("main").is_err());
        assert!(check_base("master").is_err());
        assert!(check_branch(Some("main")).is_err());
        check_base(DEFAULT_BASE).unwrap();
        check_branch(Some("feature/x")).unwrap();
        check_branch(None).unwrap();
        let err = check_base("main").unwrap_err().to_string();
        assert!(
            err.contains("--use-main") && err.contains(DEFAULT_BASE),
            "{err}"
        );
        use_main(true);
        check_base("main").unwrap();
        check_branch(Some("main")).unwrap();
        use_main(false);
    }
}
