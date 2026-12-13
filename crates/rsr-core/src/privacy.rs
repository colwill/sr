//! Removal of private details from the text rsr records in the ledger, on top of secret removal.
//!
//! Paths inside the project become relative. Paths that reveal the machine, account and host
//! names, email addresses and unrelated process listings are removed without a trace. This runs
//! when entries are written, and `home_paths` is the check that a verifier can run later.
use crate::secrets;
use regex::{Captures, Regex};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;

pub const KINDS: &[&str] = &["path", "user", "host", "email", "process"];

pub type Removed = BTreeSet<&'static str>;

const GENERIC_USERS: &[&str] = &[
    "root",
    "admin",
    "user",
    "users",
    "guest",
    "shared",
    "node",
    "ubuntu",
    "debian",
    "runner",
    "vscode",
    "codespace",
    "app",
    "ec2-user",
    "centos",
    "fedora",
    "docker",
    "jenkins",
    "git",
    "build",
    "dev",
    "test",
    "redacted",
    "path",
    "host",
    "email",
    "process",
];

const MACHINE_DIRS: &[&str] = &[
    "home",
    "Users",
    "root",
    "etc",
    "var",
    "tmp",
    "private",
    "opt",
    "srv",
    "mnt",
    "media",
    "proc",
    "sys",
    "run",
    "boot",
    "snap",
    "Volumes",
    "Library",
    "Applications",
    "System",
    "data",
    "workspace",
    "workspaces",
    "scratch",
    "nfs",
    "afs",
    "net",
    "Network",
    "cygdrive",
];

const KEEP: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/dev/",
    "/nix/store/",
    "/opt/homebrew/",
];

#[derive(Debug, Clone, Default)]
pub struct Machine {
    pub home: Option<String>,
    pub users: Vec<String>,
    pub hosts: Vec<String>,
}

fn usable_name(n: &str) -> bool {
    n.len() >= 3
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !GENERIC_USERS.contains(&n.to_ascii_lowercase().as_str())
}

impl Machine {
    pub fn detect() -> &'static Machine {
        static M: OnceLock<Machine> = OnceLock::new();
        M.get_or_init(|| {
            let home = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .ok()
                .filter(|h| h.len() > 1);
            let mut users: Vec<String> = ["USER", "LOGNAME", "USERNAME"]
                .iter()
                .filter_map(|k| std::env::var(k).ok())
                .collect();
            if let Some(h) = &home {
                users.extend(
                    Path::new(h)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string()),
                );
            }
            for dir in ["/home", "/Users"] {
                if let Ok(rd) = std::fs::read_dir(dir) {
                    users.extend(
                        rd.flatten()
                            .filter(|e| e.path().is_dir())
                            .map(|e| e.file_name().to_string_lossy().to_string()),
                    );
                }
            }
            let mut hosts: Vec<String> = vec![];
            let host = std::fs::read_to_string("/etc/hostname")
                .ok()
                .or_else(|| std::env::var("HOSTNAME").ok())
                .or_else(|| std::env::var("COMPUTERNAME").ok())
                .or_else(|| {
                    std::process::Command::new("hostname")
                        .output()
                        .ok()
                        .filter(|o| o.status.success())
                        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                });
            if let Some(h) = host.map(|h| h.trim().to_string()) {
                if let Some((short, _)) = h.split_once('.') {
                    hosts.push(short.to_string());
                }
                hosts.push(h);
            }
            Machine::new(home, users, hosts)
        })
    }

    pub fn new(home: Option<String>, users: Vec<String>, hosts: Vec<String>) -> Machine {
        let clean = |mut v: Vec<String>| {
            v.retain(|n| usable_name(n) && n != "localhost");
            v.sort();
            v.dedup();
            v
        };
        Machine {
            home: home.map(|h| h.trim_end_matches(['/', '\\']).to_string()),
            users: clean(users),
            hosts: clean(hosts),
        }
    }
}

fn words(names: &[String]) -> Option<Regex> {
    if names.is_empty() {
        return None;
    }
    let mut names = names.to_vec();
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    let alt: Vec<String> = names.iter().map(|n| regex::escape(n)).collect();
    Regex::new(&format!(r"\b(?:{})\b", alt.join("|"))).ok()
}

pub(crate) struct Patterns {
    pub(crate) unix: Regex,
    pub(crate) tilde: Regex,
    pub(crate) windows: Regex,
    pub(crate) parent: Regex,
    email: Regex,
    ps: Vec<Regex>,
    home_paths: Regex,
}

pub(crate) fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| {
        let pre = r#"(^|[\s"'`(\[{<>=,;|:])"#;
        let seg = r"[A-Za-z0-9._@%+~#\-]";
        let re = |s: &str| Regex::new(s).expect("valid privacy pattern");
        Patterns {
            unix: re(&format!(r"(?m){pre}(/{seg}+(?:/{seg}*)*)")),
            tilde: re(&format!(
                r"(?m){pre}((?:~[A-Za-z0-9._\-]*|\$HOME|\$\{{HOME\}})/{seg}*(?:/{seg}*)*)"
            )),
            windows: re(&format!(
                r#"(?m){pre}((?:[A-Za-z]:|\\\\[A-Za-z0-9._\-]+)\\[^\s"'`<>|*?]*)"#
            )),
            parent: re(&format!(r"(?m){pre}((?:\.\./)+{seg}*(?:/{seg}*)*)")),
            email: re(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b"),
            ps: [
                r"^\s*\S+\s+\d+\s+\d+(?:[.,]\d+)?\s+\d+(?:[.,]\d+)?\s+\d+\s+\d+\s+\S+\s+\S+\s+\S+\s+\d+:\d\d(?:[.:]\d+)?\s+\S.*$",
                r"^\s*\S+\s+\d+\s+\d+\s+\d+\s+\S+\s+\S+\s+(?:\d+-)?\d+:\d\d(?::\d\d)?\s+\S.*$",
                r"^\s*\d+\s+(?:\?\?|\?|pts/\d+|tty\S*|ttys\d+|console)\s+(?:\d+-)?\d+:\d\d(?:[.:]\d+)?\s+\S.*$",
                r"^\s*\d+\s+\S+\s+(?:-?\d+|rt)\s+-?\d+\s+[\d.]+[kmgtKMGT]?\s+[\d.]+[kmgtKMGT]?\s+[\d.]+[kmgtKMGT]?\s+[RSDZTIW]\s+[\d.]+\s+[\d.]+\s+[\d:.]+\s+\S.*$",
            ]
            .iter()
            .map(|p| re(p))
            .collect(),
            home_paths: re(r#"(?:^|[^A-Za-z0-9._\-])(/home/[^/\s"'`]+|/Users/[^/\s"'`]+|[A-Za-z]:\\Users\\[^\\\s"'`]+)"#),
        }
    })
}

pub struct Privacy {
    roots: Vec<String>,
    windows_roots: Vec<String>,
    tilde_roots: Vec<String>,
    users: Option<Regex>,
    hosts: Option<Regex>,
}

pub(crate) fn root_spellings(root: &Path) -> Vec<String> {
    let mut roots = vec![root.to_string_lossy().to_string()];
    if let Ok(c) = root.canonicalize() {
        let c = c.to_string_lossy().to_string();
        if let Some(s) = c.strip_prefix("/private") {
            roots.push(s.to_string());
        }
        roots.push(c);
    }
    for r in &mut roots {
        while r.len() > 1 && (r.ends_with('/') || r.ends_with('\\')) {
            r.pop();
        }
    }
    roots.retain(|r| r.len() > 1);
    roots.sort_by_key(|r| std::cmp::Reverse(r.len()));
    roots.dedup();
    roots
}

fn strip(p: &str, root: &str, sep: char) -> Option<String> {
    let rest = p.strip_prefix(root)?;
    if rest.is_empty() {
        return Some(".".into());
    }
    let rest = rest.strip_prefix(sep)?;
    Some(if rest.is_empty() {
        ".".into()
    } else {
        rest.into()
    })
}

impl Privacy {
    pub fn for_repo(root: &Path) -> Privacy {
        Privacy::new(root, Machine::detect())
    }

    pub fn new(root: &Path, machine: &Machine) -> Privacy {
        let roots = root_spellings(root);
        let tilde_roots = match &machine.home {
            Some(h) => roots
                .iter()
                .filter_map(|r| r.strip_prefix(h.as_str()))
                .filter(|rest| rest.starts_with('/'))
                .flat_map(|rest| {
                    [
                        format!("~{rest}"),
                        format!("$HOME{rest}"),
                        format!("${{HOME}}{rest}"),
                    ]
                })
                .collect(),
            None => vec![],
        };
        let windows_roots = roots
            .iter()
            .filter(|r| r.contains('\\') || r.chars().nth(1) == Some(':'))
            .cloned()
            .collect();
        Privacy {
            roots,
            windows_roots,
            tilde_roots,
            users: words(&machine.users),
            hosts: words(&machine.hosts),
        }
    }

    fn mentions_project(&self, line: &str) -> bool {
        self.roots
            .iter()
            .chain(&self.tilde_roots)
            .any(|r| line.contains(r.as_str()))
    }

    fn unix_path(&self, p: &str) -> Option<String> {
        for r in &self.roots {
            if let Some(rel) = strip(p, r, '/') {
                return Some(rel);
            }
        }
        if KEEP.iter().any(|k| p.starts_with(k)) {
            return Some(p.to_string());
        }
        let first = p[1..].split('/').next().unwrap_or("");
        (!MACHINE_DIRS.contains(&first)).then(|| p.to_string())
    }

    fn tilde_path(&self, p: &str) -> Option<String> {
        self.tilde_roots.iter().find_map(|r| strip(p, r, '/'))
    }

    fn windows_path(&self, p: &str) -> Option<String> {
        self.windows_roots.iter().find_map(|r| strip(p, r, '\\'))
    }

    pub fn redact(&self, text: &str) -> (String, Removed) {
        let p = patterns();
        let removed = RefCell::new(Removed::new());
        let gone = |kind: &'static str| {
            removed.borrow_mut().insert(kind);
            String::new()
        };
        let mut out = String::with_capacity(text.len());
        for line in text.split_inclusive('\n') {
            let body = line.trim_end_matches(['\n', '\r']);
            if p.ps.iter().any(|re| re.is_match(body)) && !self.mentions_project(body) {
                gone("process");
            } else {
                out.push_str(line);
            }
        }
        let path = |c: &Captures, kept: Option<String>| {
            format!("{}{}", &c[1], kept.unwrap_or_else(|| gone("path")))
        };
        let out = p
            .windows
            .replace_all(&out, |c: &Captures| path(c, self.windows_path(&c[2])));
        let out = p
            .tilde
            .replace_all(&out, |c: &Captures| path(c, self.tilde_path(&c[2])));
        let out = p
            .unix
            .replace_all(&out, |c: &Captures| path(c, self.unix_path(&c[2])));
        let out = p.parent.replace_all(&out, |c: &Captures| path(c, None));
        let out = p.email.replace_all(&out, |c: &Captures| {
            let addr = c[0].to_ascii_lowercase();
            let (local, domain) = addr.split_once('@').unwrap_or(("", ""));
            let keep = local == "git"
                || local.contains("noreply")
                || local.contains("no-reply")
                || ["example.com", "example.org", "example.net"]
                    .iter()
                    .any(|d| domain == *d || domain.ends_with(&format!(".{d}")));
            if keep {
                c[0].to_string()
            } else {
                gone("email")
            }
        });
        let mut out = out.into_owned();
        for (re, kind) in [(&self.hosts, "host"), (&self.users, "user")] {
            if let Some(re) = re {
                if re.is_match(&out) {
                    gone(kind);
                    out = re.replace_all(&out, "").into_owned();
                }
            }
        }
        (out, removed.into_inner())
    }

    pub fn scrub(&self, text: &str) -> (String, Removed) {
        let (text, secret_rules) = secrets::redact(text);
        let (text, mut removed) = self.redact(&text);
        let (text, more) = secrets::redact(&text);
        removed.extend(secret_rules);
        removed.extend(more);
        (text, removed)
    }

    pub fn scrub_json(&self, v: &mut Value) -> Removed {
        let mut removed = Removed::new();
        self.scrub_into(v, &mut removed);
        removed
    }

    fn scrub_into(&self, v: &mut Value, removed: &mut Removed) {
        match v {
            Value::String(s) => {
                let (t, r) = self.scrub(s);
                if !r.is_empty() || t != *s {
                    *s = t;
                    removed.extend(r);
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|i| self.scrub_into(i, removed)),
            Value::Object(map) => map.values_mut().for_each(|i| self.scrub_into(i, removed)),
            _ => {}
        }
    }
}

pub fn home_paths(text: &str) -> Vec<String> {
    patterns()
        .home_paths
        .captures_iter(text)
        .map(|c| c[1].to_string())
        .filter(|p| !p.ends_with("/Shared"))
        .collect()
}

pub fn home_paths_json(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => home_paths(s),
        Value::Array(items) => items.iter().flat_map(home_paths_json).collect(),
        Value::Object(map) => map.values().flat_map(home_paths_json).collect(),
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> Privacy {
        let m = Machine::new(
            Some("/home/alice".into()),
            vec!["alice".into(), "bob".into(), "root".into(), "x".into()],
            vec!["alice-laptop".into(), "localhost".into()],
        );
        Privacy::new(Path::new("/home/alice/work/proj"), &m)
    }

    fn text(p: &Privacy, input: &str) -> String {
        p.redact(input).0
    }

    #[test]
    fn paths() {
        let p = alice();
        for (input, want) in [
            (
                "edit /home/alice/work/proj/src/lib.rs:12",
                "edit src/lib.rs:12",
            ),
            ("cd /home/alice/work/proj && ls", "cd . && ls"),
            ("see ~/work/proj/README.md", "see README.md"),
            ("cat /home/alice/.ssh/config", "cat "),
            ("cat ~/.aws/credentials", "cat "),
            ("ls $HOME/Downloads", "ls "),
            ("diff ../other-project/notes.txt", "diff "),
            ("/etc/passwd", ""),
            ("wrote /tmp/out-123.log", "wrote "),
            ("PATH=/usr/bin:/home/alice/bin", "PATH=/usr/bin:"),
            (r"C:\Users\alice\notes.txt", ""),
            ("#!/usr/bin/env python3", "#!/usr/bin/env python3"),
            (
                "https://github.com/colwill/rsr",
                "https://github.com/colwill/rsr",
            ),
            ("s.replace(/foo/g, x)", "s.replace(/foo/g, x)"),
            ("GET /api/users/42", "GET /api/users/42"),
            (
                "12/11/2026 and/or **/auth/**",
                "12/11/2026 and/or **/auth/**",
            ),
        ] {
            assert_eq!(text(&p, input), want, "{input}");
        }
        let (_, removed) = p.redact("cat /etc/passwd ~/x");
        assert_eq!(removed, Removed::from(["path"]));
    }

    #[test]
    fn people_hosts_and_processes() {
        let p = alice();
        let (out, removed) = p.redact("alice@alice-laptop:~$ whoami\nalice");
        assert_eq!(out, "@:~$ whoami\n");
        assert_eq!(removed, Removed::from(["host", "user"]));
        assert_eq!(text(&p, "ask bob, the root cause"), "ask , the root cause");
        assert_eq!(text(&p, "alice_test stays"), "alice_test stays");
        assert_eq!(
            text(
                &p,
                "mail carol.jones@corp.io or git@github.com:o/r.git; noreply@anthropic.com"
            ),
            "mail  or git@github.com:o/r.git; noreply@anthropic.com"
        );
        let header = "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n";
        let ours = "alice     4300  0.0  0.1  12345  6789 pts/1    S+   09:20   0:00 cargo test --manifest-path /home/alice/work/proj/Cargo.toml\n";
        let ps = format!(
            "{header}\
alice     4242  9.5  2.1 812345 98765 ?        Sl   09:12   1:02 /usr/lib/firefox/firefox --private
{ours}\
root         1  0.0  0.0 168000 11000 ?        Ss   08:00   0:03 /sbin/init
"
        );
        let (out, removed) = p.redact(&ps);
        let kept = ours
            .replace("alice", "")
            .replace("/home//work/proj/", "")
            .replace("/home/alice/work/proj/", "");
        assert_eq!(out, format!("{header}{kept}"));
        assert!(kept.ends_with("--manifest-path Cargo.toml\n"), "{kept}");
        assert!(removed.contains("process") && removed.contains("user"));
        let ef = "UID PID PPID C STIME TTY TIME CMD\nbob 77 1 0 08:01 ? 00:00:01 /opt/vpn/agent --user bob\n";
        assert_eq!(text(&p, ef), "UID PID PPID C STIME TTY TIME CMD\n");
        assert_eq!(text(&p, "  981 pts/2    00:00:00 bash"), "");
        assert_eq!(
            text(&p, "3 files changed, 12 insertions"),
            "3 files changed, 12 insertions"
        );
    }

    #[test]
    fn scrub_leaves_no_trace() {
        let p = alice();
        let input =
            "bob ran /home/alice/work/proj/run.sh with password=\"S3cr3tPa55w0rd\" on alice-laptop";
        let (once, removed) = p.scrub(input);
        assert_eq!(once, " ran run.sh with password=\"\" on ");
        assert_eq!(removed, Removed::from(["assigned-secret", "host", "user"]));
        assert!(!once.to_ascii_uppercase().contains("REDACTED"));
        let mut v = serde_json::json!({"text": input, "files": ["/home/alice/.bashrc"]});
        let removed = p.scrub_json(&mut v);
        assert_eq!(v["files"][0], "");
        assert_eq!(v["text"], once.as_str());
        assert!(removed.contains("path"));
        assert!(home_paths_json(&v).is_empty());
        assert_eq!(
            home_paths("saw /home/carol/x and /Users/dan/y and /Users/Shared/z"),
            ["/home/carol", "/Users/dan"]
        );
    }
}
