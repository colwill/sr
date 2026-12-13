//! A scriptable stand-in for ccc, for tests across the workspace.

use rsr_core::config::CccConfig;
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub struct FakeCcc {
    dir: PathBuf,
}

impl FakeCcc {
    pub fn new(dir: &Path, version: &str) -> FakeCcc {
        std::fs::create_dir_all(dir).unwrap();
        let d = dir.to_string_lossy().replace('\'', r"'\''");
        let script = format!(
            r#"#!/bin/sh
d='{d}'
case "$1" in
  --version) echo "ccc {version}" ;;
  changes|sast|prompts)
    pwd -P >> "$d/dirs.log"
    if [ -f "$d/$1.json" ]; then cat "$d/$1.json"
    elif [ "$1" = changes ]; then echo '{{"schema":"ccc-changes/3"}}'
    elif [ "$1" = sast ]; then echo '{{"findings":[]}}'
    else echo '{{"turns":[]}}'
    fi
    # Like ccc, sast exits 1 when it has findings.
    [ "$1" = sast ] && exit 1
    exit 0 ;;
  *) echo "ccc: unknown command $1" >&2; exit 2 ;;
esac
"#
        );
        let tmp = dir.join(".ccc.tmp");
        std::fs::write(&tmp, script).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.join("ccc");
        std::fs::rename(&tmp, &path).unwrap();
        for _ in 0..50 {
            if std::process::Command::new(&path)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        FakeCcc {
            dir: dir.to_path_buf(),
        }
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join("ccc")
    }

    pub fn config(&self) -> CccConfig {
        CccConfig {
            mode: "on".into(),
            path: Some(self.path().to_string_lossy().into()),
            ..CccConfig::default()
        }
    }

    pub fn set_raw(&self, command: &str, text: &str) {
        std::fs::write(self.dir.join(format!("{command}.json")), text).unwrap();
    }

    pub fn set_changes(&self, v: &Value) {
        self.set_raw("changes", &v.to_string());
    }

    pub fn set_sast(&self, v: &Value) {
        self.set_raw("sast", &v.to_string());
    }

    pub fn set_prompts(&self, v: &Value) {
        self.set_raw("prompts", &v.to_string());
    }

    pub fn dirs(&self) -> Vec<PathBuf> {
        std::fs::read_to_string(self.dir.join("dirs.log"))
            .unwrap_or_default()
            .lines()
            .map(PathBuf::from)
            .collect()
    }
}
