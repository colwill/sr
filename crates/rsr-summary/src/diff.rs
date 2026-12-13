//! Unified diff parsing.

use anyhow::Result;
use rsr_core::canon::sha256_hex;
use rsr_core::git::{Git, EXCLUDE_RSR};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Added,
    #[default]
    Modified,
    Deleted,
    Renamed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub kind: char,
    pub text: String,
    pub old_no: Option<u64>,
    pub new_no: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Hunk {
    pub old_start: u64,
    pub old_lines: u64,
    pub new_start: u64,
    pub new_lines: u64,
    pub context: String,
    pub lines: Vec<Line>,
}

impl Hunk {
    pub fn added(&self) -> u64 {
        self.lines.iter().filter(|l| l.kind == '+').count() as u64
    }

    pub fn removed(&self) -> u64 {
        self.lines.iter().filter(|l| l.kind == '-').count() as u64
    }

    pub fn content_id(&self, path: &str) -> String {
        let mut s = format!("{path}\n");
        for l in &self.lines {
            s.push(l.kind);
            s.push_str(&l.text);
            s.push('\n');
        }
        sha256_hex(s.as_bytes())[..12].to_string()
    }

    pub fn header(&self) -> String {
        format!(
            "@@ -{},{} +{},{} @@ {}",
            self.old_start, self.old_lines, self.new_start, self.new_lines, self.context
        )
        .trim_end()
        .to_string()
    }

    pub fn render(&self) -> Vec<String> {
        let mut out = vec![self.header()];
        out.extend(self.lines.iter().map(|l| format!("{}{}", l.kind, l.text)));
        out
    }
}

#[derive(Debug, Clone, Default)]
pub struct FileDiff {
    pub path: String,
    pub old_path: Option<String>,
    pub status: Status,
    pub binary: bool,
    pub old_mode: Option<String>,
    pub new_mode: Option<String>,
    pub hunks: Vec<Hunk>,
}

impl FileDiff {
    pub fn added(&self) -> u64 {
        self.hunks.iter().map(Hunk::added).sum()
    }

    pub fn removed(&self) -> u64 {
        self.hunks.iter().map(Hunk::removed).sum()
    }

    pub fn added_lines(&self) -> impl Iterator<Item = &Line> {
        self.hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind == '+')
    }

    pub fn removed_lines(&self) -> impl Iterator<Item = &Line> {
        self.hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind == '-')
    }

    pub fn extension(&self) -> &str {
        self.path
            .rsplit_once('.')
            .map(|(_, e)| e)
            .filter(|e| !e.contains('/'))
            .unwrap_or("")
    }

    pub fn file_name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

pub fn diff(git: &Git, base: &str, head: &str) -> Result<Vec<FileDiff>> {
    let text = git.run(&[
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--find-renames",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "-U3",
        base,
        head,
        "--",
        ".",
        EXCLUDE_RSR,
    ])?;
    Ok(parse(&text))
}

fn unquote(p: &str) -> String {
    let p = p.trim();
    if p.len() >= 2 && p.starts_with('"') && p.ends_with('"') {
        p[1..p.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else {
        p.to_string()
    }
}

fn strip_prefix(p: &str, prefix: &str) -> Option<String> {
    let p = unquote(p);
    if p == "/dev/null" {
        return None;
    }
    Some(p.strip_prefix(prefix).map(str::to_string).unwrap_or(p))
}

fn parse_hunk_header(line: &str) -> Option<Hunk> {
    let rest = line.strip_prefix("@@ -")?;
    let (ranges, context) = rest.split_once(" @@").unwrap_or((rest, ""));
    let (old, new) = ranges.split_once(" +")?;
    let parse = |r: &str| -> Option<(u64, u64)> {
        match r.split_once(',') {
            Some((s, n)) => Some((s.parse().ok()?, n.parse().ok()?)),
            None => Some((r.parse().ok()?, 1)),
        }
    };
    let (old_start, old_lines) = parse(old)?;
    let (new_start, new_lines) = parse(new)?;
    Some(Hunk {
        old_start,
        old_lines,
        new_start,
        new_lines,
        context: context.trim().to_string(),
        lines: vec![],
    })
}

pub fn parse(text: &str) -> Vec<FileDiff> {
    let mut files: Vec<FileDiff> = vec![];
    let (mut old_no, mut new_no) = (0u64, 0u64);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let path = rest
                .rfind(" b/")
                .map(|i| rest[i + 3..].to_string())
                .unwrap_or_else(|| rest.to_string());
            files.push(FileDiff {
                path: unquote(&path),
                ..Default::default()
            });
            continue;
        }
        let Some(f) = files.last_mut() else { continue };
        if line.starts_with("@@ ") {
            if let Some(h) = parse_hunk_header(line) {
                old_no = h.old_start;
                new_no = h.new_start;
                f.hunks.push(h);
            }
            continue;
        }
        if let Some(h) = f.hunks.last_mut() {
            let (kind, text) = match line.chars().next() {
                Some(c @ ('+' | '-' | ' ')) => (c, &line[1..]),
                Some('\\') => continue,
                None => (' ', ""),
                _ => continue,
            };
            let (o, n) = match kind {
                '+' => {
                    new_no += 1;
                    (None, Some(new_no - 1))
                }
                '-' => {
                    old_no += 1;
                    (Some(old_no - 1), None)
                }
                _ => {
                    old_no += 1;
                    new_no += 1;
                    (Some(old_no - 1), Some(new_no - 1))
                }
            };
            h.lines.push(Line {
                kind,
                text: text.to_string(),
                old_no: o,
                new_no: n,
            });
            continue;
        }
        if let Some(m) = line.strip_prefix("new file mode ") {
            f.status = Status::Added;
            f.new_mode = Some(m.trim().to_string());
        } else if let Some(m) = line.strip_prefix("deleted file mode ") {
            f.status = Status::Deleted;
            f.old_mode = Some(m.trim().to_string());
        } else if let Some(m) = line.strip_prefix("old mode ") {
            f.old_mode = Some(m.trim().to_string());
        } else if let Some(m) = line.strip_prefix("new mode ") {
            f.new_mode = Some(m.trim().to_string());
        } else if let Some(p) = line.strip_prefix("rename from ") {
            f.status = Status::Renamed;
            f.old_path = Some(unquote(p));
        } else if let Some(p) = line.strip_prefix("rename to ") {
            f.status = Status::Renamed;
            f.path = unquote(p);
        } else if line.starts_with("Binary files ") || line == "GIT binary patch" {
            f.binary = true;
        } else if let Some(p) = line.strip_prefix("--- ") {
            if let Some(old) = strip_prefix(p, "a/") {
                if f.status == Status::Deleted {
                    f.path = old;
                }
            }
        } else if let Some(p) = line.strip_prefix("+++ ") {
            if let Some(new) = strip_prefix(p, "b/") {
                f.path = new;
            }
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,4 @@ fn main() {
 a
-b
+c
+-- not a header
 d
@@ -10 +11 @@
-x
+y
\\ No newline at end of file
diff --git a/old.txt b/new.txt
similarity index 90%
rename from old.txt
rename to new.txt
diff --git a/gone.rs b/gone.rs
deleted file mode 100644
--- a/gone.rs
+++ /dev/null
@@ -1 +0,0 @@
-bye
diff --git a/img.png b/img.png
new file mode 100644
Binary files /dev/null and b/img.png differ
diff --git a/run.sh b/run.sh
old mode 100644
new mode 100755
";

    #[test]
    fn parses_all_shapes() {
        let files = parse(SAMPLE);
        assert_eq!(files.len(), 5);
        let lib = &files[0];
        assert_eq!(lib.path, "src/lib.rs");
        assert_eq!((lib.added(), lib.removed()), (3, 2));
        assert_eq!(lib.hunks[0].context, "fn main() {");
        let plus: Vec<_> = lib
            .added_lines()
            .map(|l| (l.text.as_str(), l.new_no))
            .collect();
        assert_eq!(
            plus,
            vec![
                ("c", Some(2)),
                ("-- not a header", Some(3)),
                ("y", Some(11))
            ]
        );
        assert_eq!(files[1].status, Status::Renamed);
        assert_eq!(
            (files[1].path.as_str(), files[1].old_path.as_deref()),
            ("new.txt", Some("old.txt"))
        );
        assert_eq!(
            (files[2].status, files[2].path.as_str()),
            (Status::Deleted, "gone.rs")
        );
        assert!(files[3].binary && files[3].status == Status::Added);
        assert_eq!(files[4].new_mode.as_deref(), Some("100755"));
        assert_ne!(lib.hunks[0].content_id("a"), lib.hunks[1].content_id("a"));
    }
}
