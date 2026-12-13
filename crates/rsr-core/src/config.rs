//! `.rsr/config.toml`.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub base: String,
    pub intent: IntentConfig,
    pub summary: SummaryConfig,
    pub audit: AuditConfig,
    pub agent: AgentConfig,
    pub live: LiveConfig,
    pub ccc: CccConfig,
    pub records: RecordsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RecordsConfig {
    pub url: String,
    pub repo_id: String,
    pub branch: String,
}

impl Default for RecordsConfig {
    fn default() -> Self {
        RecordsConfig {
            url: String::new(),
            repo_id: String::new(),
            branch: "main".into(),
        }
    }
}

impl RecordsConfig {
    pub fn effective_url(&self) -> Option<String> {
        std::env::var("RSR_RECORDS_URL")
            .ok()
            .filter(|u| !u.trim().is_empty())
            .or_else(|| Some(self.url.clone()).filter(|u| !u.trim().is_empty()))
            .map(|u| u.trim().to_string())
    }

    pub fn branch(&self) -> &str {
        if self.branch.trim().is_empty() {
            "main"
        } else {
            self.branch.trim()
        }
    }
}

pub fn url_has_credentials(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.starts_with("http") {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    authority.contains('@')
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IntentConfig {
    pub required_approvals: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SummaryConfig {
    pub ack_min_severity: String,
    pub large_file_lines: u64,
    pub sensitive_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    pub confidence: f64,
    pub tolerable_defect_rate: f64,
    pub history_weight: f64,
    pub min_sample: usize,
    pub flow: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AgentConfig {
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveConfig {
    pub remote: String,
    pub poll_seconds: u64,
    pub min_participants: usize,
    pub transport: String,
    pub kv: KvConfig,
    pub kvc: KvcConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KvConfig {
    pub url: String,
    pub namespace: String,
    pub push: String,
    pub poll_millis: u64,
}

impl Default for KvConfig {
    fn default() -> Self {
        KvConfig {
            url: "redis://127.0.0.1:6379".into(),
            namespace: "rsr".into(),
            push: "never".into(),
            poll_millis: 250,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KvcConfig {
    pub listen: String,
    pub advertise: Option<String>,
    pub router: bool,
    pub push: String,
    pub grace_seconds: u64,
    pub poll_millis: u64,
    #[serde(skip)]
    pub ticket: Option<String>,
}

impl Default for KvcConfig {
    fn default() -> Self {
        KvcConfig {
            listen: "0.0.0.0:0".into(),
            advertise: None,
            router: true,
            push: "turn".into(),
            grace_seconds: 10,
            poll_millis: 1000,
            ticket: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CccConfig {
    pub mode: String,
    pub path: Option<String>,
    pub sast: bool,
    pub timeout_seconds: u64,
}

impl Default for CccConfig {
    fn default() -> Self {
        CccConfig {
            mode: "auto".into(),
            path: None,
            sast: true,
            timeout_seconds: 300,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            base: crate::branches::DEFAULT_BASE.into(),
            intent: IntentConfig::default(),
            summary: SummaryConfig::default(),
            audit: AuditConfig::default(),
            agent: AgentConfig::default(),
            live: LiveConfig::default(),
            ccc: CccConfig::default(),
            records: RecordsConfig::default(),
        }
    }
}

impl Default for IntentConfig {
    fn default() -> Self {
        IntentConfig {
            required_approvals: 1,
        }
    }
}

impl Default for SummaryConfig {
    fn default() -> Self {
        SummaryConfig {
            ack_min_severity: "medium".into(),
            large_file_lines: 400,
            sensitive_paths: [
                "**/auth/**",
                "**/*auth*.*",
                "**/security/**",
                "**/*crypto*",
                "**/*secret*",
                "**/*password*",
                "**/migrations/**",
                "**/*.sql",
                "**/.env*",
                "**/permissions/**",
                "**/payment*/**",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

impl Default for AuditConfig {
    fn default() -> Self {
        AuditConfig {
            confidence: 0.95,
            tolerable_defect_rate: 0.05,
            history_weight: 0.5,
            min_sample: 1,
            flow: None,
        }
    }
}

impl Default for LiveConfig {
    fn default() -> Self {
        LiveConfig {
            remote: "origin".into(),
            poll_seconds: 3,
            min_participants: 2,
            transport: "kvc".into(),
            kv: KvConfig::default(),
            kvc: KvcConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        if !path.exists() {
            return Ok(Config::default());
        }
        let text = std::fs::read_to_string(path)?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn set_base(path: &Path, base: &str) -> Result<()> {
        let text = std::fs::read_to_string(path)?;
        let line = format!("base = {}", toml::Value::String(base.into()));
        let re = regex::Regex::new(r"(?m)^base\s*=.*$").expect("valid pattern");
        let text = if re.is_match(&text) {
            re.replace(&text, regex::NoExpand(&line)).into_owned()
        } else {
            format!("{line}\n{text}")
        };
        crate::store::write_text(path, &text)
    }

    pub fn set_records(path: &Path, url: &str, repo_id: &str) -> Result<()> {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let header = lines.iter().position(|l| l.trim() == "[records]");
        let quoted = |v: &str| toml::Value::String(v.into()).to_string();
        let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
        match header {
            None => {
                if out.last().is_some_and(|l| !l.trim().is_empty()) {
                    out.push(String::new());
                }
                out.push("[records]".into());
                out.push(format!("url = {}", quoted(url)));
                out.push(format!("repo_id = {}", quoted(repo_id)));
            }
            Some(h) => {
                let mut insert_at = h + 1;
                for (key, value) in [("url", url), ("repo_id", repo_id)] {
                    let end = out[h + 1..]
                        .iter()
                        .position(|l| l.trim_start().starts_with('['))
                        .map_or(out.len(), |i| h + 1 + i);
                    let re = regex::Regex::new(&format!(r"^\s*{key}\s*=")).expect("valid pattern");
                    let line = format!("{key} = {}", quoted(value));
                    match (h + 1..end).find(|&i| re.is_match(&out[i])) {
                        Some(i) => {
                            out[i] = line;
                            insert_at = i + 1;
                        }
                        None => {
                            out.insert(insert_at, line);
                            insert_at += 1;
                        }
                    }
                }
            }
        }
        let mut text = out.join("\n");
        text.push('\n');
        crate::store::write_text(path, &text)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let body = toml::to_string_pretty(self)?;
        let text = format!(
            "# RunSR configuration. See REFINE.md §8.\n\
             # agent.command example: [\"claude\", \"-p\", \"--permission-mode\", \"acceptEdits\", \"{{prompt}}\"]\n\n{body}"
        );
        crate::store::write_text(path, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_records_adds_or_replaces_the_table() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        std::fs::write(
            &p,
            "base = \"rsr/default\"\n\n[live]\nremote = \"origin\"\n",
        )
        .unwrap();
        Config::set_records(&p, "git@example.com:r.git", "rsr-1").unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.records.url, "git@example.com:r.git");
        assert_eq!(c.records.repo_id, "rsr-1");
        assert_eq!(c.live.remote, "origin");
        Config::set_records(&p, "git@example.com:s.git", "rsr-1").unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert_eq!(text.matches("[records]").count(), 1);
        assert_eq!(
            Config::load(&p).unwrap().records.url,
            "git@example.com:s.git"
        );
        let mut full = Config::default();
        full.records.branch = "records".into();
        full.save(&p).unwrap();
        Config::set_records(&p, "https://example.com/r.git", "rsr-2").unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(
            (
                c.records.url.as_str(),
                c.records.repo_id.as_str(),
                c.records.branch()
            ),
            ("https://example.com/r.git", "rsr-2", "records")
        );
    }

    #[test]
    fn credentials_in_urls_are_spotted() {
        assert!(url_has_credentials(
            "https://x-access-token:abc@github.com/o/r.git"
        ));
        assert!(url_has_credentials("https://abc@github.com/o/r.git"));
        assert!(!url_has_credentials("https://github.com/o/r.git"));
        assert!(!url_has_credentials("git@github.com:o/r.git"));
        assert!(!url_has_credentials("ssh://git@github.com/o/r.git"));
    }
}
