//! Built-in and user-supplied detection signatures: SHA-256 blocklist + regex patterns.
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Standard (harmless) antivirus test file hash: https://www.eicar.org
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

#[derive(Clone, Debug)]
pub struct PatternRule {
    pub name: String,
    pub source: String,
    pub regex: Regex,
    pub severity: u8, // 1 (low) .. 10 (critical)
    pub description: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PatternDef {
    pub name: String,
    pub regex: String,
    #[serde(default = "five")]
    pub severity: u8,
    #[serde(default)]
    pub description: String,
}
fn five() -> u8 {
    5
}

#[derive(Serialize, Deserialize, Default)]
struct DbFile {
    #[serde(default)]
    hashes: HashMap<String, String>,
    #[serde(default)]
    patterns: Vec<PatternDef>,
}

const BUILTIN: &[(&str, &str, u8, &str)] = &[
    ("Test.EICAR", r"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*", 10, "EICAR antivirus test string"),
    ("Tool.Mimikatz", r"sekurlsa::logonpasswords|gentilkiwi|mimikatz", 9, "Credential-dumping tool markers"),
    ("Script.PS.DownloadCradle", r"(iex|invoke-expression)\s*\(?\s*\(?\s*new-object\s+net\.webclient\)?\.download(string|file)", 8, "PowerShell download-and-execute cradle"),
    ("Script.PS.EncodedCommand", r"powershell(\.exe)?\s+.*-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{80,}", 7, "PowerShell with long encoded command"),
    ("Script.Shell.ReverseShell", r"bash\s+-i\s+>&\s*/dev/tcp/|/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|nc(at)?\s+(-\w+\s+)*-e\s+/bin/(ba)?sh", 9, "Reverse shell one-liner"),
    ("Script.Shell.CurlPipeShell", r"(curl|wget)\s+[^\n|]{3,200}\|\s*(sudo\s+)?(ba|z)?sh\b", 5, "Remote script piped to a shell"),
    ("Script.PHP.Webshell", r"eval\s*\(\s*(base64_decode|gzinflate|str_rot13)\s*\(|assert\s*\(\s*\$_(POST|REQUEST|GET)", 9, "PHP web shell / obfuscated eval"),
    ("Script.VBS.WScriptDropper", r#"CreateObject\(\s*["']WScript\.Shell["']\s*\).*\.Run.*powershell"#, 7, "VBScript launching PowerShell"),
    ("Script.macOS.OsascriptCurl", r#"osascript\s+-e\s+['"]do shell script.*curl"#, 7, "AppleScript downloader (common macOS stealer technique)"),
    ("Ransom.Note", r"your files (have been|are) encrypted.{0,200}(bitcoin|btc|monero|decrypt)", 8, "Ransom note text"),
    ("Android.SMSFraud", r"SmsManager.{0,80}sendTextMessage.{0,200}premium", 6, "Premium-SMS fraud indicator"),
];

fn compile(src: &str) -> Result<Regex, regex::Error> {
    regex::bytes::RegexBuilder::new(src).case_insensitive(true).dot_matches_new_line(true).build()
}

pub struct SignatureDb {
    pub hashes: HashMap<String, String>,
    pub patterns: Vec<PatternRule>,
    builtin_count: usize,
}

impl Default for SignatureDb {
    fn default() -> Self {
        let patterns: Vec<PatternRule> = BUILTIN
            .iter()
            .map(|(n, r, s, d)| PatternRule {
                name: n.to_string(),
                source: r.to_string(),
                regex: compile(r).expect("builtin regex"),
                severity: *s,
                description: d.to_string(),
            })
            .collect();
        let mut hashes = HashMap::new();
        hashes.insert(EICAR_SHA256.to_string(), "Test.EICAR".to_string());
        SignatureDb { hashes, builtin_count: patterns.len(), patterns }
    }
}

impl SignatureDb {
    /// Built-ins plus the user database at `path` if it exists.
    pub fn load(path: Option<&Path>) -> Self {
        let mut db = Self::default();
        if let Some(p) = path {
            if p.exists() {
                let _ = db.merge_file(p);
            }
        }
        db
    }

    /// Merge `{"hashes": {sha256: name}, "patterns": [{name, regex, severity, description}]}`.
    pub fn merge_file(&mut self, path: &Path) -> Result<usize, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let file: DbFile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let mut added = 0;
        for (h, n) in file.hashes {
            let h = h.trim().to_lowercase();
            if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                self.hashes.insert(h, n);
                added += 1;
            }
        }
        for p in file.patterns {
            let regex = compile(&p.regex).map_err(|e| format!("{}: {e}", p.name))?;
            self.patterns.push(PatternRule { name: p.name, source: p.regex, regex, severity: p.severity, description: p.description });
            added += 1;
        }
        Ok(added)
    }

    pub fn save_user_db(&self, path: &Path) -> Result<(), String> {
        let file = DbFile {
            hashes: self.hashes.iter().filter(|(h, _)| h.as_str() != EICAR_SHA256).map(|(a, b)| (a.clone(), b.clone())).collect(),
            patterns: self.patterns[self.builtin_count..]
                .iter()
                .map(|r| PatternDef { name: r.name.clone(), regex: r.source.clone(), severity: r.severity, description: r.description.clone() })
                .collect(),
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(path, serde_json::to_string_pretty(&file).unwrap()).map_err(|e| e.to_string())
    }
}
