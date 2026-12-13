//! Secret detection and removal for the text rsr commits for people: ledger entries and excerpts
//! in the change brief. The rules lean towards removing, because a missed secret is published in
//! git history. A removed value leaves no trace, and removal repeats until nothing matches.
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    Any,
    Plausible,
    Random,
}

struct Rule {
    name: &'static str,
    re: Regex,
    group: usize,
    check: Check,
}

struct Rules {
    any: RegexSet,
    rules: Vec<Rule>,
}

fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| {
        use Check::*;
        let specs: Vec<(&'static str, &str, usize, Check)> = vec![
            (
                "private-key",
                r"-----BEGIN[A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----(?:(?:\s|\\[rn])+(?:(?:Proc-Type|DEK-Info|Comment):[^\r\n\\]*|[A-Za-z0-9+/=]{16,}))*(?:(?:\s|\\[rn])+-----END[A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----)?",
                0,
                Any,
            ),
            ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0, Any),
            (
                "github-token",
                r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
                0,
                Any,
            ),
            ("gitlab-token", r"\bglpat-[A-Za-z0-9_\-]{20,}", 0, Any),
            ("slack-token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", 0, Any),
            (
                "slack-webhook",
                r"https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9_/\-]{20,}",
                0,
                Any,
            ),
            ("stripe-key", r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}", 0, Any),
            ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", 0, Any),
            (
                "openai-key",
                r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}",
                0,
                Random,
            ),
            ("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}", 0, Any),
            ("google-oauth-secret", r"\bGOCSPX-[A-Za-z0-9_\-]{28}", 0, Any),
            ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b", 0, Any),
            ("pypi-token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}", 0, Any),
            ("huggingface-token", r"\bhf_[A-Za-z0-9]{34,}\b", 0, Any),
            (
                "sendgrid-key",
                r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",
                0,
                Any,
            ),
            ("digitalocean-token", r"\bdo[opr]_v1_[a-f0-9]{64}\b", 0, Any),
            ("shopify-token", r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b", 0, Any),
            ("azure-storage-key", r"(?i)AccountKey=([A-Za-z0-9+/=]{40,})", 1, Any),
            (
                "jwt",
                r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
                0,
                Any,
            ),
            (
                "url-credentials",
                r#"\b[A-Za-z][A-Za-z0-9+.\-]{1,20}://[^\s:/@"'<>]{1,64}:([^\s:/@"'<>]{3,128})@"#,
                1,
                Plausible,
            ),
            (
                "auth-header",
                r#"(?i)\b(?:authorization|proxy-authorization|x-api-key|api-key|x-auth-token|private-token)\\?["']?\s*[:=]\s*\\?["']?(?:(?:bearer|basic|token|bot)\s+)?([A-Za-z0-9._~+/=\-]{12,})"#,
                1,
                Random,
            ),
            (
                "bearer-token",
                r"(?i)\bbearer\s+([A-Za-z0-9._~+/\-]{20,}=*)",
                1,
                Random,
            ),
            (
                "assigned-secret",
                r#"(?i)\b[A-Za-z0-9_.\-]*?(?:api[_.\-]?key|apikey|secret|passw(?:or)?d|token|access[_.\-]?key|private[_.\-]?key|auth[_.\-]?key|credentials?)(?:[_.\-]?key)?\\?["']?\s*(?::=|=>|[:=])\s*\\?["'`]([^"'`\s\\]{8,})\\?["'`]"#,
                1,
                Plausible,
            ),
            (
                "env-secret",
                r#"(?m)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:API_KEY|APIKEY|SECRET|PASSWORD|PASSWD|TOKEN|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)(?:_[A-Z0-9]+)*[ \t]*=[ \t]*([^\s"'#]{8,})"#,
                1,
                Plausible,
            ),
        ];
        let any = RegexSet::new(specs.iter().map(|s| s.1)).expect("valid secret rules");
        let rules = specs
            .into_iter()
            .map(|(name, pat, group, check)| Rule {
                name,
                re: Regex::new(pat).expect("valid secret rule"),
                group,
                check,
            })
            .collect();
        Rules { any, rules }
    })
}

fn entropy(s: &str) -> f64 {
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    for c in s.chars() {
        *counts.entry(c).or_default() += 1;
    }
    let n = s.chars().count() as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn plausible(v: &str) -> bool {
    const STARTS: &[char] = &['$', '[', '{', '%', '(', '*', '<'];
    const CONTAINS: &[&str] = &[
        "example",
        "placeholder",
        "changeme",
        "change_me",
        "change-me",
        "your_",
        "your-",
        "yourkey",
        "yourtoken",
        "yourpassword",
        "<",
        ">",
        "${",
        "{{",
        "xxxx",
        "****",
        "....",
        "redacted",
        "dummy",
        "process.env",
        "os.environ",
        "getenv",
        "env(",
        "env[",
        "secrets.",
        "vault:",
    ];
    const EXACT: &[&str] = &[
        "password",
        "passwd",
        "pass",
        "secret",
        "token",
        "none",
        "null",
        "undefined",
    ];
    let lower = v.to_ascii_lowercase();
    !v.starts_with(STARTS)
        && !CONTAINS.iter().any(|p| lower.contains(p))
        && !EXACT.contains(&lower.as_str())
        && v.chars().any(|c| c != v.chars().next().unwrap_or(c))
}

fn random(v: &str) -> bool {
    plausible(v)
        && v.chars().any(|c| c.is_ascii_digit())
        && v.chars().any(|c| c.is_ascii_alphabetic())
        && entropy(v) >= 3.0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub rule: &'static str,
    pub start: usize,
    pub end: usize,
}

pub fn scan(text: &str) -> Vec<Hit> {
    let r = rules();
    let matched = r.any.matches(text);
    if !matched.matched_any() {
        return vec![];
    }
    let mut hits = vec![];
    for i in matched.iter() {
        let rule = &r.rules[i];
        for caps in rule.re.captures_iter(text) {
            let Some(m) = caps.get(rule.group) else {
                continue;
            };
            let ok = match rule.check {
                Check::Any => true,
                Check::Plausible => plausible(m.as_str()),
                Check::Random => random(m.as_str()),
            };
            if ok && !m.is_empty() {
                hits.push(Hit {
                    rule: rule.name,
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
    }
    hits.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut out: Vec<Hit> = vec![];
    for h in hits {
        match out.last_mut() {
            Some(last) if h.start < last.end => last.end = last.end.max(h.end),
            _ => out.push(h),
        }
    }
    out
}

pub fn redact(text: &str) -> (String, Vec<&'static str>) {
    let mut out = text.to_string();
    let mut rules = vec![];
    loop {
        let hits = scan(&out);
        if hits.is_empty() {
            return (out, rules);
        }
        let mut next = String::with_capacity(out.len());
        let mut at = 0;
        for h in &hits {
            next.push_str(&out[at..h.start]);
            at = h.end;
            rules.push(h.rule);
        }
        next.push_str(&out[at..]);
        out = next;
    }
}

pub fn redacted(text: &str) -> String {
    redact(text).0
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Redaction {
    pub rule: String,
    pub at: String,
}

fn pointer_escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn walk(v: &mut Value, at: &mut String, f: &mut dyn FnMut(&mut String, &str)) {
    match v {
        Value::String(s) => f(s, at),
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                let len = at.len();
                at.push_str(&format!("/{i}"));
                walk(item, at, f);
                at.truncate(len);
            }
        }
        Value::Object(map) => {
            for (k, item) in map.iter_mut() {
                let len = at.len();
                at.push('/');
                at.push_str(&pointer_escape(k));
                walk(item, at, f);
                at.truncate(len);
            }
        }
        _ => {}
    }
}

pub fn redact_json(v: &mut Value) -> usize {
    let mut n = 0;
    walk(v, &mut String::new(), &mut |s, _| {
        let (text, rules) = redact(s);
        if !rules.is_empty() {
            n += rules.len();
            *s = text;
        }
    });
    n
}

pub fn find_json(v: &Value) -> Vec<Redaction> {
    let mut v = v.clone();
    let mut out = vec![];
    walk(&mut v, &mut String::new(), &mut |s, at| {
        for h in scan(s) {
            out.push(Redaction {
                rule: h.rule.into(),
                at: at.to_string(),
            });
        }
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tok(prefix: &[&str], body: &str, n: usize) -> String {
        let mut s = prefix.concat();
        while s.len() < prefix.concat().len() + n {
            s.push_str(body);
        }
        s.truncate(prefix.concat().len() + n);
        s
    }

    fn only(text: &str) -> Vec<&'static str> {
        scan(text).into_iter().map(|h| h.rule).collect()
    }

    #[test]
    fn known_formats() {
        let cases = [
            ("aws-access-key", tok(&["AK", "IA"], "Q3EGHT7ZLK2M5PXR", 16)),
            ("github-token", tok(&["gh", "p_"], "aB3dE5fG7hJ9kL1m", 36)),
            (
                "github-token",
                tok(&["github", "_pat_"], "11ABCDE0aB3dE5fG7", 60),
            ),
            ("gitlab-token", tok(&["gl", "pat-"], "aB3dE5fG7hJ9", 20)),
            ("slack-token", tok(&["xo", "xb-"], "1234567890-abc", 30)),
            ("stripe-key", tok(&["sk", "_live_"], "aB3dE5fG7hJ9kL1m", 24)),
            (
                "anthropic-key",
                tok(&["sk", "-ant-api03-"], "aB3dE5fG7h_J9kL1m", 40),
            ),
            ("openai-key", tok(&["sk", "-proj-"], "aB3dE5fG7hJ9kL1m", 48)),
            ("google-api-key", tok(&["AI", "za"], "Sy3dE5fG7hJ9kL1m", 35)),
            ("npm-token", tok(&["np", "m_"], "aB3dE5fG7hJ9kL1m", 36)),
            (
                "huggingface-token",
                tok(&["h", "f_"], "aB3dE5fG7hJ9kL1m", 34),
            ),
            (
                "jwt",
                format!(
                    "{}.{}.{}",
                    tok(&["ey", "J"], "hbGciOiJIUzI1NiJ9", 20),
                    tok(&["ey", "J"], "zdWIiOiIxMjM0NTY3ODkwIn0", 24),
                    tok(&[], "SflKxwRJSMeKKF2QT4fwpMeJf36", 27)
                ),
            ),
        ];
        for (rule, secret) in cases {
            let text = format!("use {secret} here");
            assert_eq!(only(&text), [rule], "{secret}");
            let (out, _) = redact(&text);
            assert_eq!(out, "use  here", "nothing of the {rule} is left");
        }
    }

    #[test]
    fn keys_headers_urls_and_assignments() {
        let body = tok(&[], "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo", 64);
        let pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{body}\n{body}\n-----END RSA PRIVATE KEY-----\nafter"
        );
        assert_eq!(redacted(&pem), "\nafter");
        let cut = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n{body}");
        assert_eq!(redacted(&cut), "");

        let pass = tok(&[], "S3cr3tPa55", 12);
        assert_eq!(
            redacted(&format!("postgres://app:{pass}@db:5432/app")),
            "postgres://app:@db:5432/app"
        );
        let bearer = tok(&[], "q8Zr2Lk9Xw4Tn7Vb1Mc3", 32);
        assert_eq!(
            redacted(&format!(
                "curl -H 'Authorization: Bearer {bearer}' https://api"
            )),
            "curl -H 'Authorization: Bearer ' https://api"
        );
        assert_eq!(
            redacted(&format!(r#"{{"password": "{pass}", "user": "me"}}"#)),
            r#"{"password": "", "user": "me"}"#
        );
        assert_eq!(
            redacted(&format!(r#"config = {{\"api_key\": \"{pass}\"}}"#)),
            r#"config = {\"api_key\": \"\"}"#,
            "JSON-escaped JSON"
        );
        assert_eq!(
            redacted(&format!("DB=1\nexport STRIPE_SECRET_KEY={pass}\n")),
            "DB=1\nexport STRIPE_SECRET_KEY=\n"
        );
    }

    #[test]
    fn leaves_ordinary_text_and_placeholders_alone() {
        for text in [
            "commit 4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39 fixed it",
            "max_tokens = 4096",
            r#"tokenizer = "cl100k_base""#,
            r#"token_endpoint = "https://auth.example.org/token""#,
            "<div class=\"sk-loading-spinner-container\">",
            "https://github.com/colwill/rsr",
            "PWD=/home/someone/src",
            r#"api_key = "${API_KEY}""#,
            r#"password: "<your-password>""#,
            "API_TOKEN=changeme123",
            r#"secret = os.environ["APP_SECRET"]"#,
            "postgres://app:password@localhost/app",
            "Authorization: Bearer ",
        ] {
            assert!(scan(text).is_empty(), "{text}: {:?}", scan(text));
        }
    }

    #[test]
    fn idempotent_and_json() {
        let gh = tok(&["gh", "p_"], "aB3dE5fG7hJ9kL1m", 36);
        let pass = tok(&[], "S3cr3tPa55", 12);
        let text = format!("token {gh} and password=\"{pass}\"");
        let once = redacted(&text);
        assert_eq!(redacted(&once), once);
        assert!(!once.contains(&gh) && !once.contains(&pass));

        let mut v =
            json!({"text": text, "files": ["a.rs"], "nested": {"a/b": [format!("key {gh}")]}});
        let found: Vec<(String, String)> =
            find_json(&v).into_iter().map(|r| (r.rule, r.at)).collect();
        let want = [
            ("github-token", "/nested/a~1b/0"),
            ("github-token", "/text"),
            ("assigned-secret", "/text"),
        ]
        .map(|(r, a)| (r.to_string(), a.to_string()));
        assert_eq!(found, want);
        assert_eq!(redact_json(&mut v), 3);
        assert!(find_json(&v).is_empty());
        assert_eq!(v["text"], "token  and password=\"\"");
        assert_eq!(v["nested"]["a/b"][0], "key ");
        assert!(!v.to_string().contains("REDACTED"));
    }
}
