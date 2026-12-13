//! `rsr install` — copy the running binary into a bin directory (default `~/.local/bin`).
//!
//! Used by `install.sh` after downloading a release asset, mirroring `ccc install`.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

#[derive(clap::Args, Debug, Default)]
pub struct Args {
    #[arg(long, help = "Directory to install into (default: ~/.local/bin)")]
    pub dir: Option<PathBuf>,
    #[arg(long, help = "Overwrite an existing installation")]
    pub force: bool,
}

pub fn binary_name() -> &'static str {
    if cfg!(windows) {
        "rsr.exe"
    } else {
        "rsr"
    }
}

pub fn default_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".local").join("bin")
}

fn on_path(dir: &Path) -> bool {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let want = canon(dir);
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| canon(&d) == want))
        .unwrap_or(false)
}

pub fn install(source: &Path, dir: &Path, force: bool) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let dest = dir.join(binary_name());
    if dest.exists() {
        if std::fs::canonicalize(&dest).ok() == std::fs::canonicalize(source).ok() {
            return Ok(dest);
        }
        if !force {
            bail!(
                "{} already exists (use --force to overwrite)",
                dest.display()
            );
        }
    }
    let tmp = dir.join(format!(".{}.tmp-{}", binary_name(), std::process::id()));
    std::fs::copy(source, &tmp).with_context(|| format!("copying to {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    if cfg!(windows) && dest.exists() {
        let _ = std::fs::rename(&dest, dir.join("rsr.old.exe"));
    }
    std::fs::rename(&tmp, &dest).with_context(|| format!("installing {}", dest.display()))?;
    Ok(dest)
}

pub fn run(args: Args) -> Result<()> {
    let exe = std::env::current_exe().context("cannot locate the running rsr binary")?;
    let dir = args.dir.unwrap_or_else(default_dir);
    let dest = install(&exe, &dir, args.force)?;
    println!(
        "installed rsr {} to {}",
        env!("CARGO_PKG_VERSION"),
        dest.display()
    );
    if !on_path(&dir) {
        println!("\n{} is not on your PATH. Add it, e.g.:", dir.display());
        println!(
            "  echo 'export PATH=\"{}:$PATH\"' >> ~/.bashrc   # or ~/.zshrc",
            dir.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_and_respects_force() {
        let tmp = std::env::temp_dir().join(format!("rsr-install-test-{}", std::process::id()));
        let src = tmp.join("src-bin");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(&src, b"binary").unwrap();
        let bin = tmp.join("bin");
        let dest = install(&src, &bin, false).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"binary");
        assert!(install(&src, &bin, false).is_err());
        std::fs::write(&src, b"binary2").unwrap();
        install(&src, &bin, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"binary2");
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
