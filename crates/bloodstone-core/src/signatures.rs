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
    /// SHA-256 -> name of BloodStone's own released files, never reported (built-in file only).
    #[serde(default, skip_serializing)]
    trusted: HashMap<String, String>,
}

/// Built-in rules, shared with the Android app (`signatures/builtin.json`). Stored XOR-encoded by
/// `build.rs` so BloodStone's own binaries don't match their own rules.
const BUILTIN_ENCODED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/builtin.sig"));
const BUILTIN_KEY: &[u8] = b"BloodStone signature encoding";

pub(crate) fn builtin_json() -> String {
    let plain: Vec<u8> = BUILTIN_ENCODED.iter().enumerate().map(|(i, b)| b ^ BUILTIN_KEY[i % BUILTIN_KEY.len()]).collect();
    String::from_utf8(plain).expect("builtin signatures are UTF-8")
}

fn compile(src: &str) -> Result<Regex, regex::Error> {
    regex::bytes::RegexBuilder::new(src).case_insensitive(true).dot_matches_new_line(true).build()
}

pub struct SignatureDb {
    pub hashes: HashMap<String, String>,
    /// BloodStone's own files: published releases plus the running program and its sibling binaries.
    pub trusted: HashMap<String, String>,
    pub patterns: Vec<PatternRule>,
    builtin_count: usize,
}

impl Default for SignatureDb {
    fn default() -> Self {
        let file: DbFile = serde_json::from_str(&builtin_json()).expect("builtin signatures are valid JSON");
        let patterns: Vec<PatternRule> = file
            .patterns
            .into_iter()
            .map(|p| PatternRule { regex: compile(&p.regex).expect("builtin regex"), name: p.name, source: p.regex, severity: p.severity, description: p.description })
            .collect();
        let mut trusted: HashMap<String, String> = file.trusted.into_iter().filter(|(k, _)| !k.starts_with('_')).collect();
        trusted.extend(own_binaries());
        // The signature list itself, wherever a copy lies (a source checkout, an unpacked APK).
        trusted.insert(sha256_hex(builtin_json().as_bytes()), format!("BloodStone {} signature list", crate::VERSION));
        SignatureDb { hashes: file.hashes, trusted, builtin_count: patterns.len(), patterns }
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
            trusted: HashMap::new(),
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

/// SHA-256 of the running BloodStone program, so a scan never reports BloodStone itself whatever
/// version or build is running. Only the running file is trusted: trusting files by name would let
/// anything named `bloodstone.exe` hide. Computed once.
fn own_binaries() -> HashMap<String, String> {
    use std::sync::OnceLock;
    static OWN: OnceLock<HashMap<String, String>> = OnceLock::new();
    OWN.get_or_init(|| {
        let mut out = HashMap::new();
        if let Some(bytes) = std::env::current_exe().ok().and_then(|p| std::fs::read(p).ok()) {
            out.insert(sha256_hex(&bytes), format!("BloodStone {} (running program)", crate::VERSION));
        }
        out
    })
    .clone()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}
