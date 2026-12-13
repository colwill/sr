//! Integration with ccc <https://github.com/colwill/ccc> 2.0.0 or later, found without setup.
//!
//! With ccc, the change brief adds the changed functions and their tests, the tests to run,
//! dependency advisories and SAST findings. The audit shows the tests for each hunk, and the
//! ledger can import ccc's agent prompts. `[ccc] mode` and `RSR_CCC` override detection.
pub mod impact;
pub mod run;
#[cfg(unix)]
pub mod testing;

use anyhow::{bail, Result};
use rsr_core::config::CccConfig;
use std::cmp::Ordering;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use impact::{AddedLines, Advisory, DepChange, Finding, Function, Impact, Risk, TestRef};
pub use run::Turn;

pub const MIN_VERSION: Version = Version::new(2, 0, 0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl Version {
    pub const fn new(major: u64, minor: u64, patch: u64) -> Version {
        Version {
            major,
            minor,
            patch,
            pre: None,
        }
    }

    pub fn parse(text: &str) -> Option<Version> {
        let token = text
            .split_whitespace()
            .map(|t| t.trim_start_matches('v'))
            .find(|t| t.starts_with(|c: char| c.is_ascii_digit()))?;
        let (core, pre) = match token.find(['-', '+']) {
            Some(i) if token[i..].starts_with('-') => {
                let rest = &token[i + 1..];
                let pre = rest.split('+').next().unwrap_or("");
                (&token[..i], (!pre.is_empty()).then(|| pre.to_string()))
            }
            Some(i) => (&token[..i], None),
            None => (token, None),
        };
        let mut parts = core.split('.');
        let mut next = |required: bool| -> Option<u64> {
            match parts.next() {
                Some(p) => p.parse().ok(),
                None if required => None,
                None => Some(0),
            }
        };
        Some(Version {
            major: next(true)?,
            minor: next(false)?,
            patch: next(false)?,
            pre,
        })
    }

    pub fn supported(&self) -> bool {
        *self >= MIN_VERSION
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(p) = &self.pre {
            write!(f, "-{p}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Ccc {
    pub path: PathBuf,
    pub version: Version,
    pub sast: bool,
    pub required: bool,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub enum Detection {
    Off,
    Missing {
        required: bool,
    },
    TooOld {
        path: PathBuf,
        version: Version,
        required: bool,
    },
    Found(Ccc),
}

impl Detection {
    pub fn found(&self) -> Option<&Ccc> {
        match self {
            Detection::Found(c) => Some(c),
            _ => None,
        }
    }

    pub fn usable(self) -> Result<Option<Ccc>> {
        match self {
            Detection::Found(c) => Ok(Some(c)),
            Detection::Missing { required: true } => bail!(
                "ccc is required ([ccc] mode = \"on\") but was not found: install ccc \
                 {MIN_VERSION} or later, or set [ccc] mode = \"auto\""
            ),
            Detection::TooOld {
                path,
                version,
                required: true,
            } => bail!(
                "ccc {version} ({}) is older than {MIN_VERSION}, which RunSR needs \
                 ([ccc] mode = \"on\")",
                path.display()
            ),
            _ => Ok(None),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Detection::Off => "ccc integration is off".into(),
            Detection::Missing { .. } => "ccc is not installed".into(),
            Detection::TooOld { version, .. } => {
                format!("ccc {version} is older than {MIN_VERSION}")
            }
            Detection::Found(c) => format!("ccc {} ({})", c.version, c.path.display()),
        }
    }
}

pub fn detect(cfg: &CccConfig) -> Detection {
    detect_with(cfg, std::env::var("RSR_CCC").ok().as_deref())
}

pub fn detect_with(cfg: &CccConfig, env: Option<&str>) -> Detection {
    let mut mode = cfg.mode.trim().to_ascii_lowercase();
    let mut explicit = cfg.path.as_deref().map(PathBuf::from);
    if let Some(v) = env.map(str::trim).filter(|v| !v.is_empty()) {
        match v.to_ascii_lowercase().as_str() {
            "off" | "0" | "false" | "no" => mode = "off".into(),
            "on" | "1" | "true" | "yes" => mode = "on".into(),
            "auto" => mode = "auto".into(),
            _ => {
                explicit = Some(PathBuf::from(v));
                mode = "on".into();
            }
        }
    }
    if mode == "off" {
        return Detection::Off;
    }
    let required = mode == "on";
    let mut too_old = None;
    for path in candidates(explicit) {
        let Some(version) = run::version_of(&path) else {
            continue;
        };
        if version.supported() {
            return Detection::Found(Ccc {
                path,
                version,
                sast: cfg.sast,
                required,
                timeout: Duration::from_secs(cfg.timeout_seconds.max(1)),
            });
        }
        too_old.get_or_insert((path, version));
    }
    match too_old {
        Some((path, version)) => Detection::TooOld {
            path,
            version,
            required,
        },
        None => Detection::Missing { required },
    }
}

fn exe_name(name: &str) -> String {
    if cfg!(windows) && !name.ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn on_path(name: &str) -> Vec<PathBuf> {
    let exe = exe_name(name);
    std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join(&exe))
                .filter(|c| c.is_file())
                .collect()
        })
        .unwrap_or_default()
}

fn candidates(explicit: Option<PathBuf>) -> Vec<PathBuf> {
    if let Some(p) = explicit {
        let bare = p.components().count() == 1 && !p.is_file();
        return if bare {
            on_path(&p.to_string_lossy())
        } else {
            vec![p]
        };
    }
    let mut out = on_path("ccc");
    if let Some(h) = home() {
        let c = h.join(".local").join("bin").join(exe_name("ccc"));
        if c.is_file() && !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

pub fn is_record(path: &str) -> bool {
    path == ".rsr" || path.starts_with(".rsr/") || Path::new(path).starts_with(".rsr")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse_and_order() {
        let v = Version::parse("ccc 2.0.0").unwrap();
        assert_eq!(v, Version::new(2, 0, 0));
        assert!(v.supported());
        assert_eq!(v.to_string(), "2.0.0");
        let rc = Version::parse("ccc v2.0.0-rc.1 (abc123)").unwrap();
        assert_eq!(rc.pre.as_deref(), Some("rc.1"));
        assert!(rc < v && !rc.supported());
        assert_eq!(
            Version::parse("ccc 2.1.0+build.7").unwrap(),
            Version::new(2, 1, 0)
        );
        assert_eq!(Version::parse("3").unwrap(), Version::new(3, 0, 0));
        assert!(!Version::parse("ccc 1.9.12").unwrap().supported());
        assert!(Version::parse("ccc 10.0.0").unwrap() > Version::parse("9.99.99").unwrap());
        assert!(Version::parse("ccc").is_none());
        assert!(Version::parse("").is_none());
    }

    #[test]
    fn records_are_excluded() {
        assert!(is_record(".rsr/changes/x/ledger.jsonl"));
        assert!(is_record(".rsr"));
        assert!(!is_record("src/.rsrc"));
        assert!(!is_record("docs/.rsr/x"));
    }

    #[test]
    fn off_wins_and_paths_are_required() {
        let cfg = CccConfig::default();
        assert!(matches!(detect_with(&cfg, Some("off")), Detection::Off));
        let off = CccConfig {
            mode: "off".into(),
            ..CccConfig::default()
        };
        assert!(matches!(detect_with(&off, None), Detection::Off));
        let missing = detect_with(&cfg, Some("/nonexistent/rsr-test/ccc"));
        assert!(matches!(missing, Detection::Missing { required: true }));
        assert!(missing.usable().is_err());
        let auto = CccConfig {
            path: Some("/nonexistent/rsr-test/ccc".into()),
            ..CccConfig::default()
        };
        assert!(detect_with(&auto, None).usable().unwrap().is_none());
    }
}
