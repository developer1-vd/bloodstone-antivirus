//! Audit autostart / persistence locations per OS and flag suspicious entries.
use regex::Regex;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Serialize, Clone, Debug)]
pub struct Entry {
    pub location: String,
    pub detail: String,
    pub suspicious: bool,
}

fn suspicious_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?i)(powershell.*(-enc|-w\s*hidden|downloadstring)|mshta|wscript|cscript.*\.(vbs|js)|\\appdata\\local\\temp\\|\\users\\public\\|/tmp/|/dev/shm/|curl[^|]*\|\s*(ba)?sh|base64\s+-d|nc\s+-e|osascript.*curl)",
        )
        .unwrap()
    })
}

fn mk(loc: impl Into<String>, detail: &str) -> Entry {
    let d: String = detail.trim().chars().take(300).collect();
    Entry { location: loc.into(), suspicious: suspicious_re().is_match(detail), detail: d }
}
fn read(p: &Path) -> String {
    std::fs::read(p).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}
fn files_in(d: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(d).map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file()).collect()).unwrap_or_default()
}

pub fn audit() -> Vec<Entry> {
    let mut out = vec![];
    let home = dirs::home_dir().unwrap_or_default();
    if cfg!(windows) {
        for hive in ["HKCU", "HKLM"] {
            for sub in [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"] {
                let key = format!(r"{hive}\{sub}");
                if let Ok(o) = std::process::Command::new("reg").args(["query", &key]).output() {
                    for line in String::from_utf8_lossy(&o.stdout).lines().filter(|l| l.contains("REG_")) {
                        out.push(mk(&key, line));
                    }
                }
            }
        }
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let d = PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            for f in files_in(&d) {
                out.push(mk(d.display().to_string(), &f.file_name().unwrap_or_default().to_string_lossy()));
            }
        }
    } else if cfg!(target_os = "macos") {
        for d in [home.join("Library/LaunchAgents"), "/Library/LaunchAgents".into(), "/Library/LaunchDaemons".into()] {
            for f in files_in(&d).into_iter().filter(|f| f.extension().is_some_and(|e| e == "plist")) {
                out.push(mk(f.display().to_string(), &read(&f)));
            }
        }
    } else {
        for d in [home.join(".config/autostart"), home.join(".config/systemd/user"), "/etc/xdg/autostart".into()] {
            for f in files_in(&d) {
                out.push(mk(f.display().to_string(), &read(&f)));
            }
        }
        let mut lined: Vec<PathBuf> = vec![home.join(".bashrc"), home.join(".profile"), home.join(".zshrc"), "/etc/crontab".into()];
        lined.extend(files_in(Path::new("/etc/cron.d")));
        for f in lined {
            for line in read(&f).lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')) {
                if suspicious_re().is_match(line) {
                    out.push(mk(f.display().to_string(), line));
                }
            }
        }
    }
    out
}
