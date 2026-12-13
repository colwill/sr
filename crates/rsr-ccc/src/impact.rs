//! ccc's view of a change, normalised for the change brief.
//!
//! Everything here except `advisories` is a pure function of the code and ccc's version,
//! so a verifier with the same ccc can re-run it and expect the same result.

use crate::is_record;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub type AddedLines = BTreeMap<String, BTreeSet<u64>>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Function {
    pub file: String,
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub tested: bool,
    pub coverage: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tested_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TestRef {
    pub file: String,
    pub line: u64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DepChange {
    pub file: String,
    pub name: String,
    pub kind: String,
    pub ecosystem: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub to: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dev: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Finding {
    pub file: String,
    pub line: u64,
    pub rule: String,
    pub severity: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Advisory {
    pub package: String,
    pub version: String,
    pub id: String,
    pub ecosystem: String,
    pub file: String,
    pub severity: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Impact {
    pub version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<Function>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<TestRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_commands: Vec<String>,
    pub tests_exact: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<DepChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub telemetry_breaking: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<Advisory>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sast: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Risk {
    pub rule: String,
    pub severity: &'static str,
    pub path: String,
    pub line: Option<u64>,
    pub message: String,
    pub evidence: Option<String>,
}

fn s(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn opt(v: &Value, key: &str) -> Option<String> {
    Some(s(v, key)).filter(|x| !x.is_empty())
}

fn arr<'a>(v: &'a Value, pointer: &str) -> &'a [Value] {
    v.pointer(pointer)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn strings(v: &Value, pointer: &str) -> Vec<String> {
    let mut out: Vec<String> = arr(v, pointer)
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    out
}

fn is_commit(v: &str) -> bool {
    v.len() >= 12 && v.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn severity(raw: &str) -> &'static str {
    match raw.to_ascii_lowercase().as_str() {
        "critical" | "high" | "error" => "high",
        "medium" | "moderate" | "warn" | "warning" => "medium",
        _ => "low",
    }
}

fn rank(sev: &str) -> u8 {
    match sev {
        "high" => 2,
        "medium" => 1,
        _ => 0,
    }
}

fn family(rule: &str) -> &str {
    match rule {
        "hardcoded-secret" | "secret-in-change" => "secret",
        r => r,
    }
}

impl Impact {
    pub fn from_reports(
        version: &str,
        changes: &Value,
        sast: Option<&Value>,
        added: &AddedLines,
    ) -> Impact {
        let mut functions: Vec<Function> = arr(changes, "/changed_functions")
            .iter()
            .filter_map(|f| {
                let file = s(f, "file");
                if file.is_empty() || is_record(&file) {
                    return None;
                }
                let lines = arr(f, "/lines");
                let at = |i: usize| lines.get(i).and_then(Value::as_u64).unwrap_or(0);
                let tested = f.get("tested").and_then(Value::as_bool).unwrap_or_default();
                Some(Function {
                    name: s(f, "function"),
                    start: at(0),
                    end: at(1).max(at(0)),
                    coverage: opt(f, "coverage")
                        .unwrap_or_else(|| if tested { "tested" } else { "untested" }.into()),
                    tested,
                    tested_by: strings(f, "/tested_by"),
                    file,
                })
            })
            .collect();
        functions.sort_by(|a, b| (&a.file, a.start, &a.name).cmp(&(&b.file, b.start, &b.name)));
        functions.dedup();

        let mut deleted: Vec<String> = arr(changes, "/deleted_functions")
            .iter()
            .filter_map(|d| match d {
                Value::String(x) => Some(x.clone()),
                Value::Object(_) => {
                    let file = s(d, "file");
                    let name = opt(d, "function").unwrap_or_else(|| s(d, "name"));
                    (!is_record(&file)).then(|| format!("{file}::{name}"))
                }
                _ => None,
            })
            .collect();
        deleted.sort();
        deleted.dedup();

        let mut tests: Vec<TestRef> = arr(changes, "/minimal_tests/tests")
            .iter()
            .map(|t| TestRef {
                file: s(t, "file"),
                line: t.get("line").and_then(Value::as_u64).unwrap_or(0),
                name: s(t, "test"),
            })
            .filter(|t| !t.name.is_empty())
            .collect();
        tests.sort();
        tests.dedup();

        let test_commands: Vec<String> = arr(changes, "/minimal_tests/commands")
            .iter()
            .map(|c| s(c, "command"))
            .filter(|c| !c.is_empty())
            .collect();

        let join = |v: &Value, key: &str| {
            arr(v, &format!("/{key}"))
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let manifest = |v: &Value| {
            opt(v, "lockfile")
                .or_else(|| {
                    arr(v, "/locations")
                        .first()
                        .and_then(|l| opt(l, "manifest"))
                })
                .unwrap_or_default()
        };
        let mut dependencies: Vec<DepChange> = arr(changes, "/deps/changes")
            .iter()
            .map(|d| DepChange {
                file: manifest(d),
                name: s(d, "name"),
                kind: s(d, "kind"),
                ecosystem: s(d, "ecosystem"),
                from: join(d, "from"),
                to: join(d, "to"),
                dev: d.get("dev").and_then(Value::as_bool).unwrap_or_default(),
            })
            .filter(|d| !d.name.is_empty())
            .collect();
        dependencies.sort();
        dependencies.dedup();

        let mut advisories: Vec<Advisory> = arr(changes, "/deps/introduced")
            .iter()
            .filter_map(|d| {
                let p = d.get("package")?;
                let a = d.get("advisory")?;
                Some(Advisory {
                    package: s(p, "name"),
                    version: s(p, "version"),
                    id: s(a, "id"),
                    ecosystem: s(p, "ecosystem"),
                    file: opt(p, "lockfile").unwrap_or_else(|| manifest(d)),
                    severity: severity(&s(a, "severity")).into(),
                    summary: s(a, "summary"),
                    fixed: opt(a, "fixed").filter(|f| !is_commit(f)),
                    url: opt(a, "url"),
                })
            })
            .filter(|a| !a.package.is_empty() && !a.id.is_empty())
            .collect();
        advisories.sort();
        advisories.dedup();

        let mut findings: Vec<Finding> = vec![];
        let mut seen: BTreeSet<(String, u64, String)> = BTreeSet::new();
        let sast_findings = sast.map(|v| arr(v, "/findings")).unwrap_or_default();
        for (f, rule) in sast_findings.iter().map(|f| (f, s(f, "rule"))).chain(
            arr(changes, "/secrets/findings")
                .iter()
                .map(|f| (f, "secret-in-change".to_string())),
        ) {
            let file = s(f, "file");
            let line = f.get("line").and_then(Value::as_u64).unwrap_or(0);
            if file.is_empty() || is_record(&file) || rule.is_empty() {
                continue;
            }
            let from_sast = rule != "secret-in-change";
            if from_sast && !added.get(&file).is_some_and(|l| l.contains(&line)) {
                continue;
            }
            if !seen.insert((file.clone(), line, family(&rule).to_string())) {
                continue;
            }
            findings.push(Finding {
                message: opt(f, "message").unwrap_or_else(|| s(f, "what")),
                severity: severity(&s(f, "severity")).into(),
                evidence: opt(f, "evidence")
                    .filter(|e| family(&rule) != "secret" && !e.contains("redacted")),
                cwe: opt(f, "cwe"),
                hint: opt(f, "hint"),
                file,
                line,
                rule,
            });
        }
        findings.sort();

        Impact {
            version: version.to_string(),
            services: strings(changes, "/services_to_test"),
            functions,
            deleted,
            tests,
            test_commands,
            tests_exact: changes
                .pointer("/minimal_tests/exact")
                .and_then(Value::as_bool)
                .unwrap_or_default(),
            dependencies,
            findings,
            telemetry_breaking: changes
                .pointer("/telemetry/counts/breaking")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            advisories,
            sast: sast.is_some(),
        }
    }

    pub fn stable(&self) -> Impact {
        Impact {
            advisories: vec![],
            ..self.clone()
        }
    }

    pub fn untested(&self) -> impl Iterator<Item = &Function> {
        self.functions.iter().filter(|f| !f.tested)
    }

    pub fn functions_in<'a>(
        &'a self,
        path: &'a str,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = &'a Function> {
        self.functions
            .iter()
            .filter(move |f| f.file == path && f.start <= end && start <= f.end)
    }

    pub fn findings_in<'a>(
        &'a self,
        path: &'a str,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = &'a Finding> {
        self.findings
            .iter()
            .filter(move |f| f.file == path && (start..=end).contains(&f.line))
    }

    pub fn risks(&self) -> Vec<Risk> {
        let mut out = vec![];
        let mut untested: BTreeMap<&str, Vec<&Function>> = BTreeMap::new();
        for f in self.untested() {
            untested.entry(&f.file).or_default().push(f);
        }
        for (file, fs) in untested {
            let names: Vec<String> = fs.iter().map(|f| format!("{}()", f.name)).collect();
            out.push(Risk {
                rule: "ccc/untested".into(),
                severity: "medium",
                path: file.into(),
                line: fs.first().map(|f| f.start),
                message: if fs.len() == 1 {
                    format!("changed function {} is not reached by any test", names[0])
                } else {
                    format!("{} changed functions are not reached by any test", fs.len())
                },
                evidence: Some(names.join(", ")),
            });
        }
        for f in &self.findings {
            out.push(Risk {
                rule: format!("ccc/{}", f.rule),
                severity: severity(&f.severity),
                path: f.file.clone(),
                line: Some(f.line),
                message: match &f.cwe {
                    Some(c) => format!("{} ({c})", f.message),
                    None => f.message.clone(),
                },
                evidence: f.evidence.clone(),
            });
        }
        let mut vulnerable: BTreeMap<(&str, &str, &str), Vec<&Advisory>> = BTreeMap::new();
        for a in &self.advisories {
            vulnerable
                .entry((&a.file, &a.package, &a.version))
                .or_default()
                .push(a);
        }
        for ((file, package, version), adv) in vulnerable {
            let worst = adv
                .iter()
                .map(|a| severity(&a.severity))
                .max_by_key(|s| rank(s))
                .unwrap_or("low");
            let fix = adv
                .iter()
                .filter_map(|a| a.fixed.as_deref())
                .max_by(|x, y| {
                    crate::Version::parse(x)
                        .cmp(&crate::Version::parse(y))
                        .then_with(|| x.cmp(y))
                })
                .map(|v| format!("; fixed by {v}"))
                .unwrap_or_default();
            out.push(Risk {
                rule: "ccc/vulnerable-dependency".into(),
                severity: worst,
                path: file.into(),
                line: None,
                message: format!(
                    "{package} {version} has {} known advisor{}{fix}",
                    adv.len(),
                    if adv.len() == 1 { "y" } else { "ies" }
                ),
                evidence: Some(
                    adv.iter()
                        .map(|a| a.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            });
        }
        if self.telemetry_breaking > 0 {
            out.push(Risk {
                rule: "ccc/telemetry-breaking".into(),
                severity: "medium",
                path: String::new(),
                line: None,
                message: format!(
                    "{} breaking telemetry change(s): dashboards or alerts may stop working",
                    self.telemetry_breaking
                ),
                evidence: None,
            });
        }
        out
    }

    pub fn headline(&self) -> String {
        let untested = self.untested().count();
        let mut parts = vec![format!(
            "{} changed function{}",
            self.functions.len(),
            if self.functions.len() == 1 { "" } else { "s" }
        )];
        if untested > 0 {
            parts.push(format!("{untested} untested"));
        }
        if !self.tests.is_empty() {
            parts.push(format!(
                "{} test{} to run{}",
                self.tests.len(),
                if self.tests.len() == 1 { "" } else { "s" },
                if self.tests_exact {
                    ""
                } else {
                    " (plus the full suite to be sure)"
                }
            ));
        }
        if !self.services.is_empty() {
            parts.push(format!("services: {}", self.services.join(", ")));
        }
        parts.join(" · ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reports() -> (Value, Value) {
        let changes = json!({
            "schema": "ccc-changes/3",
            "services_to_test": ["."],
            "changed_files": [{"path": "src/lib.py", "status": "modified"},
                              {"path": ".rsr/changes/c/summary.json", "status": "added"}],
            "changed_functions": [
                {"file": "src/lib.py", "function": "run", "lines": [7, 8], "tested": false,
                 "coverage": "untested", "tested_by": []},
                {"file": "src/lib.py", "function": "add", "lines": [3, 4], "tested": true,
                 "coverage": "direct", "tested_by": ["test_add"]},
                {"file": "src/lib.py", "function": "digest", "lines": [5, 6], "tested": false,
                 "coverage": "untested", "tested_by": []}
            ],
            "deleted_functions": [{"file": "src/old.py", "function": "gone"}],
            "minimal_tests": {
                "tests": [{"test": "test_add", "file": "tests/test_lib.py", "line": 2}],
                "exact": true,
                "commands": [{"command": "pytest tests/test_lib.py::test_add"}]
            },
            "deps": {
                "changes": [{"kind": "added", "ecosystem": "PyPi", "name": "flask",
                             "lockfile": "requirements.txt", "from": [], "to": ["0.1"],
                             "direct": true, "dev": false}],
                "introduced": [
                    {"package": {"ecosystem": "PyPi", "name": "flask", "version": "0.1",
                                 "lockfile": "requirements.txt"},
                     "advisory": {"id": "GHSA-562c-5r94-xh97", "severity": "high",
                                  "summary": "DoS via JSON", "fixed": "0.12.3"}},
                    {"package": {"ecosystem": "PyPi", "name": "flask", "version": "0.1",
                                 "lockfile": "requirements.txt"},
                     "advisory": {"id": "GHSA-m2qf-hxjv-5gpq", "severity": "moderate",
                                  "summary": "cookie leak", "fixed": "2.2.5"}},
                    {"package": {"ecosystem": "PyPi", "name": "flask", "version": "0.1",
                                 "lockfile": "requirements.txt"},
                     "advisory": {"id": "PYSEC-2023-62", "summary": "cache",
                                  "fixed": "70f906c51ce49c485f1d355703e9cc3386b1cc2b"}}
                ]
            },
            "secrets": {"findings": [{"file": "src/lib.py", "line": 2, "severity": "High",
                                      "what": "a Stripe live secret key",
                                      "evidence": "sk_live_... (40 chars, redacted)"}]},
            "telemetry": {"counts": {"breaking": 0}}
        });
        let sast = json!({"findings": [
            {"rule": "hardcoded-secret", "severity": "High", "cwe": "CWE-798", "file": "src/lib.py",
             "line": 2, "message": "a literal that looks like a Stripe live secret key",
             "evidence": "sk_l... (40 chars, redacted)", "hint": "move it to a secret store"},
            {"rule": "shell-injection", "severity": "High", "cwe": "CWE-78", "file": "src/lib.py",
             "line": 8, "message": "a subprocess is run through a shell",
             "evidence": "subprocess.call(cmd, shell=True)"},
            {"rule": "weak-hash", "severity": "Low", "cwe": "CWE-327", "file": "src/legacy.py",
             "line": 40, "message": "a broken hash algorithm is used"}
        ]});
        (changes, sast)
    }

    fn added() -> AddedLines {
        BTreeMap::from([("src/lib.py".to_string(), (1..=10).collect())])
    }

    #[test]
    fn normalises_reports() {
        let (changes, sast) = reports();
        let i = Impact::from_reports("2.0.0", &changes, Some(&sast), &added());
        let names: Vec<&str> = i.functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["add", "digest", "run"], "sorted by position");
        assert_eq!(i.untested().count(), 2);
        assert_eq!(i.deleted, ["src/old.py::gone"]);
        assert_eq!(i.tests[0].name, "test_add");
        assert_eq!(i.test_commands, ["pytest tests/test_lib.py::test_add"]);
        assert!(i.tests_exact);
        assert_eq!(i.dependencies[0].to, "0.1");
        assert_eq!(i.advisories.len(), 3);
        assert_eq!(
            i.advisories[2].fixed, None,
            "a fixing commit is not a version"
        );
        let rules: Vec<&str> = i.findings.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(rules, ["hardcoded-secret", "shell-injection"]);
        assert_eq!(i.findings[0].cwe.as_deref(), Some("CWE-798"));
        assert_eq!(i.findings[0].evidence, None, "no part of a secret is kept");
        assert!(
            i.findings[1].evidence.is_some(),
            "other findings keep theirs"
        );
        assert_eq!(i.functions_in("src/lib.py", 6, 7).count(), 2);
        assert_eq!(i.findings_in("src/lib.py", 8, 8).count(), 1);

        let bare = Impact::from_reports("2.0.0", &changes, None, &added());
        assert_eq!(bare.findings.len(), 1);
        assert_eq!(bare.findings[0].rule, "secret-in-change");

        let back: Impact = serde_json::from_value(serde_json::to_value(&i).unwrap()).unwrap();
        assert_eq!(back, i);
        let mut later = i.clone();
        later.advisories.pop();
        assert_ne!(later, i);
        assert_eq!(later.stable(), i.stable());
    }

    #[test]
    fn raises_risks() {
        let (changes, sast) = reports();
        let i = Impact::from_reports("2.0.0", &changes, Some(&sast), &added());
        let risks = i.risks();
        let rules: Vec<&str> = risks.iter().map(|r| r.rule.as_str()).collect();
        assert_eq!(
            rules,
            [
                "ccc/untested",
                "ccc/hardcoded-secret",
                "ccc/shell-injection",
                "ccc/vulnerable-dependency"
            ]
        );
        assert_eq!(risks[0].evidence.as_deref(), Some("digest(), run()"));
        assert_eq!(risks[0].severity, "medium");
        assert_eq!(risks[1].severity, "high");
        assert!(risks[2].message.ends_with("(CWE-78)"));
        let dep = &risks[3];
        assert_eq!(dep.severity, "high");
        assert_eq!(dep.path, "requirements.txt");
        assert!(
            dep.message.ends_with("3 known advisories; fixed by 2.2.5"),
            "{}",
            dep.message
        );
        assert!(i.headline().contains("3 changed functions · 2 untested"));
    }

    #[test]
    fn empty_and_unknown_reports_are_harmless() {
        let i = Impact::from_reports("2.0.0", &json!({}), Some(&json!([])), &AddedLines::new());
        assert!(i.functions.is_empty() && i.findings.is_empty() && i.risks().is_empty());
        assert_eq!(severity("CRITICAL"), "high");
        assert_eq!(severity("Moderate"), "medium");
        assert_eq!(severity("info"), "low");
    }
}
