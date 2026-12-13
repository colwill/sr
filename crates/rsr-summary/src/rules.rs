//! Risk rules: deterministic static (and light semantic) analysis over a parsed diff.

use crate::diff::{FileDiff, Line, Status};
use anyhow::Result;
use regex::Regex;
use rsr_core::canon::sha256_hex;
use rsr_core::config::SummaryConfig;
use rsr_intent::Intent;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn parse(s: &str) -> Severity {
        match s.to_ascii_lowercase().as_str() {
            "low" => Severity::Low,
            "high" => Severity::High,
            _ => Severity::Medium,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Flag {
    pub id: String,
    pub rule: String,
    pub severity: Severity,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

impl Flag {
    pub fn new(
        rule: &str,
        severity: Severity,
        path: &str,
        line: Option<u64>,
        message: String,
        evidence: Option<String>,
    ) -> Flag {
        let key = format!("{rule}|{path}|{}", evidence.as_deref().unwrap_or(&message));
        Flag {
            id: sha256_hex(key.as_bytes())[..10].to_string(),
            rule: rule.into(),
            severity,
            path: path.into(),
            line,
            message,
            evidence,
        }
    }

    pub fn location(&self) -> String {
        match (self.path.is_empty(), self.line) {
            (true, _) => "(whole change)".into(),
            (false, Some(l)) => format!("{}:{l}", self.path),
            (false, None) => self.path.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiChange {
    pub path: String,
    pub line: u64,
    pub change: String,
    pub signature: String,
}

struct LineRule {
    rule: &'static str,
    severity: Severity,
    what: &'static str,
    re: Option<Regex>,
    exts: &'static [&'static str],
    redact: bool,
}

fn line_rules() -> &'static [LineRule] {
    static RULES: OnceLock<Vec<LineRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let r = |rule, severity, what, pat: &str, exts, redact| LineRule {
            rule,
            severity,
            what,
            re: Some(Regex::new(pat).expect("valid rule regex")),
            exts,
            redact,
        };
        use Severity::*;
        vec![
            LineRule {
                rule: "secret",
                severity: High,
                what: "possible secret added",
                re: None,
                exts: &[],
                redact: true,
            },
            r("tls-verification-disabled", High, "TLS certificate verification disabled", r"(?i)verify\s*=\s*False|InsecureSkipVerify:\s*true|danger_accept_invalid_certs\(\s*true|rejectUnauthorized:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", &[], false),
            r("dangerous-construct", Medium, "unsafe Rust added", r"\bunsafe\s*(\{|fn\b|impl\b)", &["rs"], false),
            r("dangerous-construct", Medium, "dynamic code execution", r"\beval\s*\(|\bnew\s+Function\s*\(|\bexec\s*\(\s*compile", &["js", "jsx", "ts", "tsx", "py", "rb", "php"], false),
            r("dangerous-construct", Medium, "raw HTML injection", r"dangerouslySetInnerHTML|\.innerHTML\s*=|v-html=|\|\s*safe\b", &[], false),
            r("dangerous-construct", Medium, "shell command execution", r"\bos\.system\s*\(|shell\s*=\s*True|child_process|Runtime\.getRuntime\(\)\.exec|\bsystem\s*\(", &["py", "js", "ts", "java", "rb", "php", "c", "cpp"], false),
            r("suppression", Low, "panic-on-error added", r"\.unwrap\(\)|\.expect\(", &["rs"], false),
            r("suppression", Low, "type/lint check suppressed", r"@ts-ignore|@ts-nocheck|eslint-disable|#\[allow\(|//\s*nolint|#\s*noqa|#\s*type:\s*ignore|@SuppressWarnings", &[], false),
            r("suppression", Low, "error swallowed", r"except\s*(Exception\s*)?:\s*pass|catch\s*(\([^)]*\))?\s*\{\s*\}|_\s*=\s*err\b", &[], false),
            r("todo", Low, "TODO/FIXME added", r"\b(TODO|FIXME|HACK|XXX)\b", &[], false),
        ]
    })
}

fn test_marker() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"#\[(tokio::)?test\]|\bdef test_|\bfunc Test[A-Z_]|\b(it|test)\s*\(\s*["'`]|@Test\b|\[Fact\]|\[Test\]"#).unwrap()
    })
}

fn api_patterns() -> &'static [(&'static [&'static str], Regex)] {
    static RE: OnceLock<Vec<(&'static [&'static str], Regex)>> = OnceLock::new();
    RE.get_or_init(|| {
        vec![
            (&["rs"][..], Regex::new(r#"^\s*pub\s+((async|unsafe|const|extern\s+"[^"]*")\s+)*(fn|struct|enum|trait|type|const|static|mod)\s+\w+"#).unwrap()),
            (&["ts", "tsx", "js", "jsx", "mjs"][..], Regex::new(r"^\s*export\s+(default\s+)?(async\s+)?(function|class|const|let|var|interface|type|enum)\b").unwrap()),
            (&["go"][..], Regex::new(r"^func\s+(\([^)]*\)\s*)?[A-Z]\w*\s*[\[(]|^type\s+[A-Z]\w*\s").unwrap()),
            (&["py"][..], Regex::new(r"^(async\s+)?def\s+[A-Za-z]\w*\s*\(|^class\s+[A-Za-z]\w*").unwrap()),
            (&["java", "cs", "kt", "swift"][..], Regex::new(r"^\s*public\s+").unwrap()),
        ]
    })
}

const MANIFESTS: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "go.mod",
    "pyproject.toml",
    "Pipfile",
    "Gemfile",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "mix.exs",
    "pubspec.yaml",
    "Package.swift",
    "setup.py",
    "setup.cfg",
];
const LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.sum",
    "poetry.lock",
    "Pipfile.lock",
    "Gemfile.lock",
    "composer.lock",
    "uv.lock",
    "bun.lockb",
    "mix.lock",
    "pubspec.lock",
];
const INFRA: &[&str] = &[
    ".github/workflows/**",
    ".gitlab-ci.yml",
    "**/Jenkinsfile",
    "**/Dockerfile*",
    "**/docker-compose*.y*ml",
    "**/*.tf",
    "**/k8s/**",
    "**/helm/**",
    "**/kustomization.y*ml",
];

pub fn is_test_path(path: &str) -> bool {
    let p = format!("/{path}");
    let name = path.rsplit('/').next().unwrap_or(path);
    ["/test/", "/tests/", "/spec/", "/__tests__/", "/testdata/"]
        .iter()
        .any(|d| p.contains(d))
        || name.starts_with("test_")
        || ["_test.", ".test.", ".spec.", "_spec."]
            .iter()
            .any(|m| name.contains(m))
}

fn is_manifest(name: &str) -> bool {
    MANIFESTS.contains(&name)
        || (name.starts_with("requirements") && name.ends_with(".txt"))
        || name.ends_with(".csproj")
}

pub struct Input<'a> {
    pub files: &'a [FileDiff],
    pub config: &'a SummaryConfig,
    pub intent: Option<&'a Intent>,
}

fn line_no(l: &Line) -> Option<u64> {
    l.new_no.or(l.old_no)
}

fn excerpt(s: &str) -> String {
    rsr_core::util::first_line(&rsr_core::secrets::redacted(s.trim()), 120)
}

pub fn api_changes(files: &[FileDiff]) -> Vec<ApiChange> {
    let mut out = vec![];
    for f in files {
        let ext = f.extension();
        let Some((_, re)) = api_patterns().iter().find(|(exts, _)| exts.contains(&ext)) else {
            continue;
        };
        for l in f
            .hunks
            .iter()
            .flat_map(|h| &h.lines)
            .filter(|l| l.kind != ' ')
        {
            if re.is_match(&l.text) {
                out.push(ApiChange {
                    path: f.path.clone(),
                    line: line_no(l).unwrap_or(0),
                    change: if l.kind == '+' { "added" } else { "removed" }.into(),
                    signature: excerpt(&l.text),
                });
            }
        }
    }
    out
}

pub fn evaluate(input: &Input) -> Result<Vec<Flag>> {
    let cfg = input.config;
    let mut flags = vec![];
    let infra: Vec<String> = INFRA.iter().map(|s| s.to_string()).collect();
    let mut total_lines = 0u64;

    for f in input.files {
        let name = f.file_name();
        let path = f.path.as_str();
        let changed = f.added() + f.removed();
        total_lines += changed;

        if rsr_intent::matches_any(&cfg.sensitive_paths, path)? {
            flags.push(Flag::new(
                "sensitive-path",
                Severity::Medium,
                path,
                None,
                "touches a sensitive path".into(),
                None,
            ));
        }
        if is_manifest(name) {
            let ev = f
                .added_lines()
                .map(|l| l.text.trim())
                .find(|t| !t.is_empty())
                .map(excerpt);
            flags.push(Flag::new(
                "dependency-manifest",
                Severity::Medium,
                path,
                None,
                "dependency manifest changed".into(),
                ev,
            ));
        }
        if LOCKFILES.contains(&name) {
            flags.push(Flag::new(
                "lockfile",
                Severity::Low,
                path,
                None,
                "lockfile changed".into(),
                None,
            ));
        }
        if rsr_intent::matches_any(&infra, path)? {
            flags.push(Flag::new(
                "infra-config",
                Severity::Medium,
                path,
                None,
                "CI / infrastructure configuration changed".into(),
                None,
            ));
        }
        if changed > cfg.large_file_lines {
            flags.push(Flag::new(
                "large-change",
                Severity::Medium,
                path,
                None,
                format!("{changed} lines changed in one file"),
                None,
            ));
        }
        if f.binary {
            flags.push(Flag::new(
                "binary",
                Severity::Low,
                path,
                None,
                "binary file changed".into(),
                None,
            ));
        }
        if f.status == Status::Deleted {
            flags.push(Flag::new(
                "deleted-file",
                Severity::Medium,
                path,
                None,
                "file deleted".into(),
                None,
            ));
        }
        if let (Some(o), Some(n)) = (&f.old_mode, &f.new_mode) {
            if o != n {
                flags.push(Flag::new(
                    "mode-change",
                    Severity::Low,
                    path,
                    None,
                    format!("file mode {o} → {n}"),
                    None,
                ));
            }
        }
        let removed_tests = f
            .removed_lines()
            .filter(|l| test_marker().is_match(&l.text))
            .count();
        let added_tests = f
            .added_lines()
            .filter(|l| test_marker().is_match(&l.text))
            .count();
        if is_test_path(path) && f.status == Status::Deleted {
            flags.push(Flag::new(
                "tests-removed",
                Severity::High,
                path,
                None,
                "test file deleted".into(),
                None,
            ));
        } else if removed_tests > added_tests {
            let first = f.removed_lines().find(|l| test_marker().is_match(&l.text));
            flags.push(Flag::new(
                "tests-removed",
                Severity::High,
                path,
                first.and_then(line_no),
                format!("{} test case(s) removed", removed_tests - added_tests),
                first.map(|l| excerpt(&l.text)),
            ));
        }
        let ext = f.extension();
        let mut hits: BTreeMap<(&str, &str), (usize, &Line, &LineRule)> = BTreeMap::new();
        for l in f.added_lines() {
            for rule in line_rules() {
                let hit = match &rule.re {
                    Some(re) => re.is_match(&l.text),
                    None => !rsr_core::secrets::scan(&l.text).is_empty(),
                };
                if (!rule.exts.is_empty() && !rule.exts.contains(&ext)) || !hit {
                    continue;
                }
                hits.entry((rule.rule, rule.what))
                    .and_modify(|h| h.0 += 1)
                    .or_insert((1, l, rule));
            }
        }
        for ((_, what), (count, l, rule)) in hits {
            let msg = if count > 1 {
                format!("{what} ({count}×)")
            } else {
                what.to_string()
            };
            let ev = if rule.redact {
                Some(format!("{what} [redacted]"))
            } else {
                Some(excerpt(&l.text))
            };
            flags.push(Flag::new(
                rule.rule,
                rule.severity,
                path,
                line_no(l),
                msg,
                ev,
            ));
        }
    }

    let api = api_changes(input.files);
    let mut by_file: BTreeMap<&str, Vec<&ApiChange>> = BTreeMap::new();
    for a in &api {
        by_file.entry(a.path.as_str()).or_default().push(a);
    }
    for (path, changes) in by_file {
        let added = changes.iter().filter(|c| c.change == "added").count();
        let removed = changes.len() - added;
        flags.push(Flag::new(
            "public-api",
            Severity::Medium,
            path,
            Some(changes[0].line),
            format!("public API changed (+{added} / −{removed} signatures)"),
            Some(changes[0].signature.clone()),
        ));
    }

    if let Some(intent) = input.intent {
        let paths: Vec<String> = input
            .files
            .iter()
            .map(|f| f.path.clone())
            .chain(input.files.iter().filter_map(|f| f.old_path.clone()))
            .collect();
        for t in &intent.frozen_tests {
            if paths.contains(&t.path) {
                flags.push(Flag::new(
                    "frozen-test-modified",
                    Severity::High,
                    &t.path,
                    None,
                    "a frozen test from the intent contract changed".into(),
                    None,
                ));
            }
        }
        for (p, why) in rsr_intent::path_violations(&intent.policy, &paths)? {
            flags.push(Flag::new(
                "outside-policy",
                Severity::High,
                &p,
                None,
                format!("intent policy: {why}"),
                None,
            ));
        }
        if let Some(max) = intent.policy.max_changed_lines {
            if total_lines > max {
                flags.push(Flag::new(
                    "line-budget",
                    Severity::Medium,
                    "",
                    None,
                    format!("{total_lines} changed lines exceeds the intent budget of {max}"),
                    None,
                ));
            }
        }
    }

    flags.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.path.cmp(&b.path))
            .then(a.rule.cmp(&b.rule))
            .then(a.id.cmp(&b.id))
    });
    flags.dedup_by(|a, b| a.id == b.id);
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::parse;

    #[test]
    fn flags_risky_lines() {
        let diff = "\
diff --git a/src/auth/login.rs b/src/auth/login.rs
--- a/src/auth/login.rs
+++ b/src/auth/login.rs
@@ -1,4 +1,5 @@
-#[test]
-fn checks_password() {}
+pub fn login(user: &str) -> bool {
+    let api_key = \"abcd1234efgh5678\";
+    unsafe { std::ptr::null::<u8>().read() };
+    user.parse::<u8>().unwrap(); // TODO
+}
diff --git a/Cargo.toml b/Cargo.toml
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -1 +1,2 @@
 [dependencies]
+leftpad = \"1\"
";
        let files = parse(diff);
        let cfg = SummaryConfig::default();
        let flags = evaluate(&Input {
            files: &files,
            config: &cfg,
            intent: None,
        })
        .unwrap();
        let rules: Vec<&str> = flags.iter().map(|f| f.rule.as_str()).collect();
        for r in [
            "secret",
            "tests-removed",
            "sensitive-path",
            "dangerous-construct",
            "suppression",
            "todo",
            "public-api",
            "dependency-manifest",
        ] {
            assert!(rules.contains(&r), "missing {r} in {rules:?}");
        }
        let secret = flags.iter().find(|f| f.rule == "secret").unwrap();
        assert!(
            !secret.evidence.as_ref().unwrap().contains("abcd1234"),
            "secrets are redacted"
        );
        assert_eq!(flags[0].severity, Severity::High, "sorted by severity");
        assert_eq!(
            flags,
            evaluate(&Input {
                files: &files,
                config: &cfg,
                intent: None
            })
            .unwrap()
        );
    }
}
