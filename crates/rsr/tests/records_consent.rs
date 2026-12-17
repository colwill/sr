//! Runs the rsr binary to check that it keeps records out of the project's repository unless
//! --force-push-to-project-git-repo is passed, and that it asks before it writes anything there.
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const FLAG: &str = "--force-push-to-project-git-repo";

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn project(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "user.name", "Test User"]);
    git(dir, &["config", "user.email", "test@example.com"]);
    git(dir, &["config", "commit.gpgsign", "false"]);
    std::fs::write(dir.join("README.md"), "hello\n").unwrap();
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", "init"]);
}

fn bare(dir: &Path) -> String {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "--bare", "-b", "main"]);
    dir.to_string_lossy().into_owned()
}

fn rsr(dir: &Path, home: &Path, args: &[&str], input: &str) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsr"))
        .current_dir(dir)
        .env("RSR_HOME", home)
        .env("RSR_CCC", "off")
        .env("NO_COLOR", "1")
        .env_remove("RSR_RECORDS_URL")
        .env_remove("RSR_USE_MAIN")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out: Output = child.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

fn commits(dir: &Path) -> usize {
    git(dir, &["rev-list", "--all", "--count"])
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn nothing_is_written_without_a_records_repository() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, home) = (tmp.path().join("project"), tmp.path().join("home"));
    project(&dir);

    let (ok, text) = rsr(&dir, &home, &["status"], "");
    assert!(!ok && text.contains("no .rsr/ yet"), "{text}");

    let (ok, text) = rsr(&dir, &home, &["init"], "");
    assert!(!ok && text.contains(FLAG), "{text}");

    let (ok, text) = rsr(&dir, &home, &[], "\n\n");
    assert!(!ok && text.contains(FLAG), "{text}");

    let records = bare(&tmp.path().join("records.git"));
    let (ok, text) = rsr(&dir, &home, &[], &format!("\n{records}\nn\n"));
    assert!(
        !ok && text.contains("stopped without changing this repository"),
        "{text}"
    );
    assert!(
        text.contains(".rsr/config.toml holds rsr's settings"),
        "{text}"
    );

    let (ok, text) = rsr(&dir, &home, &[], &format!("\n{records}\n"));
    assert!(!ok, "no answer is a no: {text}");

    assert!(!dir.join(".rsr").exists(), "nothing was written");
    assert!(!git(&dir, &["branch", "--list"]).contains("rsr/default"));
    assert_eq!(commits(&dir), 1);
}

#[test]
fn the_guided_setup_writes_what_it_lists_and_commits_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, home) = (tmp.path().join("project"), tmp.path().join("home"));
    project(&dir);
    let records = bare(&tmp.path().join("records.git"));
    let (_, text) = rsr(&dir, &home, &[], &format!("\n{records}\ny\nn\n"));
    assert!(text.contains("initialised .rsr/"), "{text}");
    let config = std::fs::read_to_string(dir.join(".rsr/config.toml")).unwrap();
    assert!(config.contains(&records), "{config}");
    assert!(!dir.join(".rsr/changes").exists());
    assert!(!dir.join(".claude").exists(), "the hook was declined");
    assert_eq!(commits(&dir), 1, "rsr committed nothing");
}

#[test]
fn records_go_to_the_records_repository_and_keys_need_a_yes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("project");
    let (alice, bob) = (tmp.path().join("alice"), tmp.path().join("bob"));
    project(&dir);
    let records = bare(&tmp.path().join("records.git"));

    let (ok, text) = rsr(&dir, &alice, &["init", "--records", &records], "");
    assert!(ok, "{text}");
    assert!(text.contains("rsr wrote these files"), "{text}");
    assert!(!dir.join(".rsr/changes").exists());
    let keys = || std::fs::read_dir(dir.join(".rsr/keys")).unwrap().count();
    assert_eq!(keys(), 1);
    git(&dir, &["switch", "-q", "-c", "feature"]);

    let (ok, text) = rsr(&dir, &bob, &["new", "Greeting"], "n\n");
    assert!(
        !ok && text.contains("Your public key is not in this repository"),
        "{text}"
    );
    assert_eq!(keys(), 1, "Bob's key was not added");

    let (ok, text) = rsr(&dir, &bob, &["new", "Greeting"], "y\n");
    assert!(ok, "{text}");
    assert_eq!(keys(), 2, "Bob's key was added");

    let pushed = git(
        Path::new(&records),
        &["ls-tree", "-r", "--name-only", "main"],
    );
    assert!(pushed.contains("/changes/chg-"), "{pushed}");
    assert!(!dir.join(".rsr/changes").exists());
    assert_eq!(commits(&dir), 1, "rsr committed nothing to the project");
}

#[test]
fn the_flag_is_needed_on_every_run_to_keep_records_in_the_project() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, home) = (tmp.path().join("project"), tmp.path().join("home"));
    project(&dir);
    let (ok, text) = rsr(&dir, &home, &[FLAG, "init"], "");
    assert!(ok, "{text}");
    assert!(dir.join(".rsr/changes").exists());
    let (ok, text) = rsr(&dir, &home, &["changes"], "");
    assert!(!ok && text.contains(FLAG), "{text}");
    let (ok, text) = rsr(&dir, &home, &[FLAG, "changes"], "");
    assert!(ok, "{text}");
}
