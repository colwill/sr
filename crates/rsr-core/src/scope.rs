//! Whether a request reaches outside the project, so that the ledger can leave it out. It checks
//! a path that a tool is given, a shell command read the way a shell reads it, and the free text
//! of a prompt. Each check takes `cwd`, the directory that relative paths start from.
use crate::privacy::{patterns, root_spellings, Machine};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

const MACHINE_ONLY: &[&str] = &[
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
    "nix",
    "usr",
    "dev",
    "Volumes",
    "Library",
    "Applications",
    "System",
    "cygdrive",
];

const DEVICES: &[&str] = &[
    "/dev/null",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/stderr",
    "/dev/tty",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
];

const PROGRAM_DIRS: &[&str] = &[
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/local/bin/",
    "/opt/homebrew/bin/",
];

const OUTSIDE_VARS: &[&str] = &[
    "TMPDIR",
    "TMP",
    "TEMP",
    "OLDPWD",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "APPDATA",
    "LOCALAPPDATA",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "GOPATH",
    "GOROOT",
    "GOMODCACHE",
    "NVM_DIR",
    "PYENV_ROOT",
];

const MACHINE_SEARCH: &[&str] = &["locate", "plocate", "mlocate", "mdfind", "updatedb"];

const NOT_FILES: &[&str] = &[
    "echo", "printf", "export", "alias", "unalias", "which", "whereis", "type", "true", "false",
    "exit", "return", "set", "unset", "shift", "sleep", "kill", "pkill",
];

const WRAPPERS: &[&str] = &[
    "sudo",
    "doas",
    "env",
    "time",
    "nohup",
    "exec",
    "command",
    "builtin",
    "nice",
    "ionice",
    "timeout",
    "xargs",
    "stdbuf",
    "watch",
    "caffeinate",
    "then",
    "do",
    "else",
    "if",
    "elif",
    "while",
    "until",
    "!",
];

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];

const INTERPRETERS: &[&str] = &[
    "python",
    "python2",
    "python3",
    "node",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
    "lua",
    "Rscript",
    "osascript",
    "pwsh",
    "powershell",
];

fn is_shell(program: &str) -> bool {
    SHELLS.contains(&program)
}

fn is_interpreter(program: &str) -> bool {
    is_shell(program)
        || INTERPRETERS.contains(&program)
        || program.starts_with("python3.")
        || program.starts_with("pypy")
}

#[derive(Debug, PartialEq)]
enum Res {
    Unix(String),
    Windows(String),
    Outside,
    Unknown,
}

fn normalise(path: &str, sep: char) -> String {
    let mut parts: Vec<&str> = vec![];
    for seg in path.split(sep) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join(&sep.to_string())
}

fn is_windows(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        || p.starts_with("\\\\")
}

fn windows_key(p: &str) -> String {
    let p = p.to_ascii_lowercase().replace('\\', "/");
    match p.strip_prefix("//") {
        Some(unc) => format!("//{}", normalise(unc, '/')),
        None => {
            let (drive, rest) = p.split_at(2);
            format!("{drive}/{}", normalise(rest, '/'))
        }
    }
}

fn leading_var(p: &str) -> Option<(&str, &str)> {
    for (form, name) in [("$(pwd)", "PWD"), ("`pwd`", "PWD")] {
        if let Some(rest) = p.strip_prefix(form) {
            return Some((name, rest));
        }
    }
    let body = p.strip_prefix('$')?;
    if let Some(braced) = body.strip_prefix('{') {
        let end = braced.find('}')?;
        let name = &braced[..end];
        let name = name.split([':', '-', '=']).next().unwrap_or(name);
        return Some((name, &braced[end + 1..]));
    }
    let end = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(body.len());
    (end > 0).then(|| (&body[..end], &body[end..]))
}

fn trim_prose(p: &str) -> &str {
    let p = p.trim_end_matches([',', ';', ':', ')', ']', '}', '!', '?']);
    match p.strip_suffix('.') {
        Some(s) if !s.is_empty() && !s.ends_with('.') && !s.ends_with('/') => s,
        _ => p,
    }
}

fn first_segment(p: &str) -> &str {
    p.trim_start_matches('/').split('/').next().unwrap_or("")
}

fn is_device(p: &str) -> bool {
    DEVICES.contains(&p) || p.starts_with("/dev/fd/")
}

#[derive(Debug, Clone)]
pub struct Scope {
    roots: Vec<String>,
    windows_roots: Vec<String>,
    home: Option<String>,
}

impl Scope {
    pub fn for_repo(root: &Path) -> Scope {
        Scope::new(root, Machine::detect())
    }

    pub fn new(root: &Path, machine: &Machine) -> Scope {
        let mut roots: Vec<String> = root_spellings(root)
            .into_iter()
            .filter(|r| !is_windows(r))
            .map(|r| format!("/{}", normalise(&r, '/')))
            .collect();
        if roots.is_empty() {
            roots.push(root.to_string_lossy().to_string());
        }
        let windows_roots = root_spellings(root)
            .into_iter()
            .filter(|r| is_windows(r))
            .map(|r| windows_key(&r))
            .collect();
        Scope {
            roots,
            windows_roots,
            home: machine.home.as_ref().map(|h| {
                if is_windows(h) {
                    h.clone()
                } else {
                    format!("/{}", normalise(h, '/'))
                }
            }),
        }
    }

    pub fn root(&self) -> &str {
        &self.roots[0]
    }

    fn inside(&self, p: &str) -> bool {
        self.roots.iter().any(|r| {
            p == r
                || r == "/"
                || p.strip_prefix(r.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    fn inside_windows(&self, p: &str) -> bool {
        self.windows_roots.iter().any(|r| {
            p == r
                || p.strip_prefix(r.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    fn resolve(&self, raw: &str, cwd: &str) -> Res {
        let p = raw.strip_prefix("file://").unwrap_or(raw);
        if is_windows(p) {
            return Res::Windows(windows_key(p));
        }
        let (base, rest): (&str, &str) = if let Some(after) = p.strip_prefix('~') {
            let (user, rest) = after.split_at(after.find('/').unwrap_or(after.len()));
            match (&self.home, user.is_empty()) {
                (Some(h), true) => (h, rest),
                _ => return Res::Outside,
            }
        } else if let Some((name, rest)) = leading_var(p) {
            if !(rest.is_empty() || rest.starts_with('/')) {
                return Res::Unknown;
            }
            match name {
                "HOME" | "USERPROFILE" => match &self.home {
                    Some(h) => (h, rest),
                    None => return Res::Outside,
                },
                "PWD" => (cwd, rest),
                n if OUTSIDE_VARS.contains(&n) || n.starts_with("XDG_") => return Res::Outside,
                _ => return Res::Unknown,
            }
        } else if p.starts_with('/') {
            ("", p)
        } else {
            (cwd, p)
        };
        let joined = if rest.is_empty() || rest.starts_with('/') {
            format!("{base}{rest}")
        } else {
            format!("{base}/{rest}")
        };
        if is_windows(&joined) {
            return Res::Windows(windows_key(&joined));
        }
        Res::Unix(format!("/{}", normalise(&joined, '/')))
    }

    pub fn path_outside(&self, p: &str, cwd: &str) -> bool {
        let p = p.trim();
        if p.is_empty() || (p.contains("://") && !p.starts_with("file://")) {
            return false;
        }
        match self.resolve(p, cwd) {
            Res::Unix(p) => !self.inside(&p) && !is_device(&p),
            Res::Windows(p) => !self.inside_windows(&p),
            Res::Outside => true,
            Res::Unknown => false,
        }
    }

    fn word_outside(&self, w: &str, cwd: &str) -> bool {
        if w.is_empty() || (w.contains("://") && !w.starts_with("file://")) {
            return false;
        }
        match self.resolve(w, cwd) {
            Res::Unix(p) => {
                !self.inside(&p)
                    && !is_device(&p)
                    && (p == "/" || {
                        let first = first_segment(&p);
                        MACHINE_ONLY.contains(&first)
                            || Path::new("/").join(first).exists()
                            || !w.starts_with('/')
                    })
            }
            Res::Windows(p) => !self.inside_windows(&p),
            Res::Outside => true,
            Res::Unknown => false,
        }
    }

    pub fn mentions_outside(&self, text: &str, cwd: &str) -> bool {
        let pats = patterns();
        let unix = pats.unix.captures_iter(text).any(|c| {
            let p = trim_prose(&c[2]);
            match self.resolve(p, cwd) {
                Res::Unix(p) => {
                    if self.inside(&p) || is_device(&p) {
                        return false;
                    }
                    if PROGRAM_DIRS.iter().any(|d| p.starts_with(d)) {
                        return false;
                    }
                    let first = first_segment(&p);
                    if MACHINE_ONLY.contains(&first) {
                        return true;
                    }
                    let project_relative = Path::new(self.root()).join(first).exists();
                    !project_relative && Path::new("/").join(first).exists()
                }
                _ => false,
            }
        });
        unix || [&pats.tilde, &pats.windows, &pats.parent].iter().any(|re| {
            re.captures_iter(text)
                .any(|c| self.path_outside(trim_prose(&c[2]), cwd))
        }) || file_urls()
            .captures_iter(text)
            .any(|c| self.path_outside(trim_prose(&c[1]), cwd))
    }

    pub fn command_outside(&self, cmd: &str, cwd: &str) -> bool {
        self.command_outside_at(cmd, cwd, 0)
    }

    fn command_outside_at(&self, cmd: &str, cwd: &str, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        let mut cwd = cwd.to_string();
        let mut program = String::new();
        let mut at_command = true;
        let mut next = Next::Arg;
        for tok in tokens(cmd) {
            match tok {
                Tok::Sep => {
                    if next == Next::CdTarget {
                        match &self.home {
                            Some(h) if self.inside(h) => cwd = h.clone(),
                            _ => cwd = "/~".into(),
                        }
                    }
                    at_command = true;
                    program.clear();
                    next = Next::Arg;
                }
                Tok::Sub(inner) => {
                    if self.command_outside_at(&inner, &cwd, depth + 1) {
                        return true;
                    }
                }
                Tok::Heredoc(body) => {
                    let outside = if is_shell(&program) {
                        self.command_outside_at(&body, &cwd, depth + 1)
                    } else if is_interpreter(&program) {
                        self.mentions_outside(&body, &cwd)
                    } else {
                        false
                    };
                    if outside {
                        return true;
                    }
                }
                Tok::Redirect => next = Next::File,
                Tok::HereString => next = Next::Data,
                Tok::Word(w) => {
                    match std::mem::replace(&mut next, Next::Arg) {
                        Next::File => {
                            if self.word_outside(&w, &cwd) {
                                return true;
                            }
                            continue;
                        }
                        Next::Data => continue,
                        Next::Script => {
                            let outside = if is_shell(&program) {
                                self.command_outside_at(&w, &cwd, depth + 1)
                            } else {
                                self.mentions_outside(&w, &cwd)
                            };
                            if outside {
                                return true;
                            }
                            continue;
                        }
                        Next::CdTarget => {
                            if w == "-" || w.starts_with('-') && w.len() == 2 {
                                if w != "-" {
                                    next = Next::CdTarget;
                                }
                                continue;
                            }
                            if self.word_outside(&w, &cwd) {
                                return true;
                            }
                            if let Res::Unix(p) = self.resolve(&w, &cwd) {
                                cwd = p;
                            }
                            continue;
                        }
                        Next::Arg => {}
                    }
                    if at_command {
                        if let Some((name, value)) = assignment(&w) {
                            if !name.ends_with("PATH")
                                && value.split(':').any(|v| self.word_outside(v, &cwd))
                            {
                                return true;
                            }
                            continue;
                        }
                        if w.starts_with('-') && WRAPPERS.contains(&program.as_str()) {
                            continue;
                        }
                        let name = w.rsplit(['/', '\\']).next().unwrap_or(&w).to_string();
                        if MACHINE_SEARCH.contains(&name.as_str()) {
                            return true;
                        }
                        at_command = WRAPPERS.contains(&name.as_str());
                        if matches!(name.as_str(), "cd" | "pushd") {
                            next = Next::CdTarget;
                        }
                        program = name;
                        continue;
                    }
                    if is_interpreter(&program)
                        && matches!(
                            w.as_str(),
                            "-c" | "-e" | "-E" | "--eval" | "-p" | "--print" | "-Command"
                        )
                    {
                        next = Next::Script;
                        continue;
                    }
                    if NOT_FILES.contains(&program.as_str()) {
                        continue;
                    }
                    let arg = match w.split_once('=') {
                        Some((flag, value)) if flag.starts_with('-') => value,
                        _ if w.starts_with('-') => continue,
                        _ => w.as_str(),
                    };
                    if self.word_outside(arg, &cwd) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn file_urls() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"file://(/[^\s"'`<>]*)"#).expect("valid file URL pattern"))
}

fn assignment(w: &str) -> Option<(&str, &str)> {
    let (name, value) = w.split_once('=')?;
    let ok = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    ok.then_some((name, value))
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Next {
    Arg,
    File,
    Data,
    Script,
    CdTarget,
}

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String),
    Sep,
    Redirect,
    HereString,
    Heredoc(String),
    Sub(String),
}

fn tokens(cmd: &str) -> Vec<Tok> {
    let chars: Vec<char> = cmd.chars().collect();
    let n = chars.len();
    let mut out = vec![];
    let mut word = String::new();
    let mut in_word = false;
    let mut heredocs: Vec<(String, bool)> = vec![];
    let mut i = 0;
    fn flush(out: &mut Vec<Tok>, word: &mut String, in_word: &mut bool) {
        if *in_word {
            out.push(Tok::Word(std::mem::take(word)));
            *in_word = false;
        }
    }
    let balanced = |i: &mut usize, open: char, close: char| -> String {
        let mut depth = 1;
        let mut inner = String::new();
        while *i < n {
            let c = chars[*i];
            *i += 1;
            if c == close && open != close {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            } else if c == close {
                break;
            } else if c == open {
                depth += 1;
            }
            inner.push(c);
        }
        inner
    };
    while i < n {
        let c = chars[i];
        match c {
            '\'' => {
                in_word = true;
                i += 1;
                while i < n && chars[i] != '\'' {
                    word.push(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '"' => {
                in_word = true;
                i += 1;
                while i < n && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < n {
                        i += 1;
                    } else if chars[i] == '$' && chars.get(i + 1) == Some(&'(') {
                        i += 2;
                        let inner = balanced(&mut i, '(', ')');
                        word.push_str(&format!("$({inner})"));
                        out.push(Tok::Sub(inner));
                        continue;
                    }
                    word.push(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '\\' => {
                if chars.get(i + 1) != Some(&'\n') {
                    in_word = true;
                    word.extend(chars.get(i + 1));
                }
                i += 2;
            }
            ' ' | '\t' | '\r' => {
                flush(&mut out, &mut word, &mut in_word);
                i += 1;
            }
            '\n' => {
                flush(&mut out, &mut word, &mut in_word);
                i += 1;
                for (delim, strip_tabs) in std::mem::take(&mut heredocs) {
                    let mut body = vec![];
                    while i < n {
                        let end = (i..n).find(|&j| chars[j] == '\n').unwrap_or(n);
                        let line: String = chars[i..end].iter().collect();
                        i = (end + 1).min(n);
                        let line_cmp = if strip_tabs {
                            line.trim_start_matches('\t')
                        } else {
                            line.as_str()
                        };
                        if line_cmp == delim {
                            break;
                        }
                        body.push(line);
                    }
                    out.push(Tok::Heredoc(body.join("\n")));
                }
                out.push(Tok::Sep);
            }
            ';' | '|' | '(' | ')' => {
                flush(&mut out, &mut word, &mut in_word);
                out.push(Tok::Sep);
                i += 1;
            }
            '&' => {
                flush(&mut out, &mut word, &mut in_word);
                if chars.get(i + 1) == Some(&'>') {
                    out.push(Tok::Redirect);
                    i += 2;
                    if chars.get(i) == Some(&'>') {
                        i += 1;
                    }
                } else {
                    out.push(Tok::Sep);
                    i += 1;
                }
            }
            '<' | '>' => {
                if in_word && !word.is_empty() && word.chars().all(|d| d.is_ascii_digit()) {
                    word.clear();
                    in_word = false;
                }
                flush(&mut out, &mut word, &mut in_word);
                if c == '<' && chars.get(i + 1) == Some(&'<') {
                    if chars.get(i + 2) == Some(&'<') {
                        out.push(Tok::HereString);
                        i += 3;
                        continue;
                    }
                    i += 2;
                    let strip_tabs = chars.get(i) == Some(&'-');
                    if strip_tabs {
                        i += 1;
                    }
                    while i < n && matches!(chars[i], ' ' | '\t') {
                        i += 1;
                    }
                    let mut delim = String::new();
                    while i < n && !matches!(chars[i], ' ' | '\t' | '\n' | ';' | '|' | '&') {
                        if !matches!(chars[i], '\'' | '"' | '\\') {
                            delim.push(chars[i]);
                        }
                        i += 1;
                    }
                    heredocs.push((delim, strip_tabs));
                    continue;
                }
                i += 1;
                if matches!(chars.get(i), Some('>') | Some('|')) {
                    i += 1;
                }
                if chars.get(i) == Some(&'&') {
                    i += 1;
                    while i < n && (chars[i].is_ascii_digit() || chars[i] == '-') {
                        i += 1;
                    }
                    continue;
                }
                out.push(Tok::Redirect);
            }
            '$' if chars.get(i + 1) == Some(&'(') => {
                in_word = true;
                i += 2;
                let inner = balanced(&mut i, '(', ')');
                word.push_str(&format!("$({inner})"));
                out.push(Tok::Sub(inner));
            }
            '`' => {
                in_word = true;
                i += 1;
                let inner = balanced(&mut i, '`', '`');
                word.push_str(&format!("`{inner}`"));
                out.push(Tok::Sub(inner));
            }
            '#' if !in_word => {
                while i < n && chars[i] != '\n' {
                    i += 1;
                }
            }
            _ => {
                in_word = true;
                word.push(c);
                i += 1;
            }
        }
    }
    flush(&mut out, &mut word, &mut in_word);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "/home/alice/work/proj";

    fn alice() -> Scope {
        let m = Machine::new(Some("/home/alice".into()), vec!["alice".into()], vec![]);
        Scope::new(Path::new(ROOT), &m)
    }

    #[test]
    fn paths_given_to_tools() {
        let s = alice();
        for (p, outside) in [
            ("/home/alice/work/proj/src/lib.rs", false),
            ("/home/alice/work/proj", false),
            ("src/lib.rs", false),
            ("**/*.rs", false),
            ("~/work/proj/README.md", false),
            ("${HOME}/work/proj/x", false),
            ("$PWD/src", false),
            ("/dev/null", false),
            ("$SOME_VAR/x", false),
            ("https://example.com/a/b", false),
            ("/home/alice/work/project-two/x", true),
            ("../other/x", true),
            ("src/../../x", true),
            ("~/.ssh/config", true),
            ("~bob/notes", true),
            ("$HOME/.bashrc", true),
            ("$TMPDIR/x", true),
            ("/etc/hosts", true),
            ("/", true),
            ("file:///etc/passwd", true),
            (r"C:\Users\alice\notes.txt", true),
        ] {
            assert_eq!(s.path_outside(p, ROOT), outside, "{p}");
        }
        let src = format!("{ROOT}/src");
        assert!(!s.path_outside("../Cargo.toml", &src));
        assert!(s.path_outside("../../x", &src));
        assert!(s.path_outside("x", "/tmp"), "cwd outside the project");
    }

    #[test]
    fn shell_commands() {
        let s = alice();
        for (cmd, outside) in [
            (
                "cargo test --manifest-path /home/alice/work/proj/Cargo.toml",
                false,
            ),
            ("grep -rn TODO src | head -20", false),
            ("cd src && cat ../Cargo.toml", false),
            ("cargo build 2>/dev/null | tail -5 2>&1", false),
            ("sed -i '/^$/d' src/x.rs", false),
            ("awk '/start/,/end/' notes.md", false),
            ("/usr/bin/env python3 scripts/gen.py", false),
            ("~/.cargo/bin/cargo clippy", false),
            ("PATH=/usr/local/bin:$PATH cargo build", false),
            ("git commit -m 'fix /etc/hosts parsing'", false),
            ("curl -s https://example.com/api/x -o out.json", false),
            ("echo $HOME", false),
            (
                "cat > src/a.rs <<'EOF'\nlet p = \"/etc/hosts\";\nEOF\ncargo build",
                false,
            ),
            ("ls -la /", true),
            ("cat ~/.ssh/config", true),
            ("find / -name '*.pem'", true),
            ("cd .. && ls", true),
            ("cd src && cat ../../x", true),
            ("cd && cat .bashrc", true),
            ("git -C ../other status", true),
            ("echo hi > /tmp/out.log", true),
            ("cargo build --target-dir=/tmp/t", true),
            ("CARGO_TARGET_DIR=/tmp/t cargo build", true),
            ("sudo cat /etc/shadow", true),
            ("ls $HOME", true),
            ("ls \"$HOME/Downloads\"", true),
            ("echo $(cat /etc/hostname)", true),
            ("echo `cat ~/.netrc`", true),
            ("locate id_rsa", true),
            ("bash -c 'cat ~/.netrc'", true),
            ("python3 -c \"print(open('/etc/hosts').read())\"", true),
            (
                "python3 - <<'EOF'\nprint(open('/etc/hosts').read())\nEOF",
                true,
            ),
            ("diff src/a.rs file:///etc/passwd", true),
        ] {
            assert_eq!(s.command_outside(cmd, ROOT), outside, "{cmd}");
        }
    }

    #[test]
    fn prose() {
        let s = alice();
        for (text, outside) in [
            ("please fix src/lib.rs", false),
            ("the GET /api/users/42 route 404s", false),
            ("see /home/alice/work/proj/src/x.rs.", false),
            ("start the file with #!/usr/bin/env python3", false),
            ("https://github.com/colwill/rsr and 12/11/2026", false),
            ("pipe it to /dev/null", false),
            ("read ~/.zshrc and add an alias", true),
            ("compare with ../other-project/config.toml", true),
            ("copy /etc/hosts into fixtures/", true),
            ("what's in /home/alice/Downloads?", true),
            (r"open C:\Users\alice\notes.txt", true),
            ("load file:///etc/passwd", true),
            ("use $HOME/.config/tool.toml", true),
        ] {
            assert_eq!(s.mentions_outside(text, ROOT), outside, "{text}");
        }
    }

    #[test]
    fn tokenising() {
        assert_eq!(
            tokens("a 'b c' \"d\\\"e\" 2>&1 >f <<<g"),
            vec![
                Tok::Word("a".into()),
                Tok::Word("b c".into()),
                Tok::Word("d\"e".into()),
                Tok::Redirect,
                Tok::Word("f".into()),
                Tok::HereString,
                Tok::Word("g".into()),
            ]
        );
        assert_eq!(
            tokens("cat <<-EOF > x\n\tbody\n\tEOF\nls # comment"),
            vec![
                Tok::Word("cat".into()),
                Tok::Redirect,
                Tok::Word("x".into()),
                Tok::Heredoc("\tbody".into()),
                Tok::Sep,
                Tok::Word("ls".into()),
            ]
        );
    }
}
