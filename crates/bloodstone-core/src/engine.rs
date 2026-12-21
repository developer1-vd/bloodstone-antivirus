//! Scan engine: hash match -> pattern match -> heuristics -> verdict.
use crate::heuristics;
use crate::signatures::SignatureDb;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use walkdir::WalkDir;

const MAX_SAMPLE: usize = 8 * 1024 * 1024;
const MAX_FILE: u64 = 512 * 1024 * 1024;
pub const DEFAULT_THRESHOLD: u32 = 7;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Infected,
    Error,
    Skipped,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanResult {
    pub path: PathBuf,
    pub verdict: Verdict,
    pub threat: String,
    pub severity: u32,
    pub sha256: String,
    pub reasons: Vec<String>,
}

impl ScanResult {
    fn new(path: &Path, verdict: Verdict) -> Self {
        ScanResult { path: path.to_path_buf(), verdict, threat: String::new(), severity: 0, sha256: String::new(), reasons: vec![] }
    }
}

pub struct Scanner {
    pub db: SignatureDb,
    pub threshold: u32,
    pub exclude: Vec<PathBuf>,
}

impl Scanner {
    pub fn new(db: SignatureDb) -> Self {
        // BloodStone's own data folder holds the user's signature file (plain rule text), the
        // encoded quarantine and settings; scanning it would only report BloodStone's own rules.
        Scanner { db, threshold: DEFAULT_THRESHOLD, exclude: vec![crate::quarantine::home_dir()] }
    }

    fn excluded(&self, p: &Path) -> bool {
        self.exclude.iter().any(|e| p.starts_with(e))
    }

    pub fn scan_file(&self, path: &Path) -> ScanResult {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => return err(path, e),
        };
        if !meta.is_file() {
            return ScanResult::new(path, Verdict::Skipped);
        }
        if meta.len() > MAX_FILE {
            let mut r = ScanResult::new(path, Verdict::Skipped);
            r.reasons.push("file too large".into());
            return r;
        }
        let mut f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) => return err(path, e),
        };
        let mut hasher = Sha256::new();
        let mut sample = Vec::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if sample.len() < MAX_SAMPLE {
                        let take = n.min(MAX_SAMPLE - sample.len());
                        sample.extend_from_slice(&buf[..take]);
                    }
                    hasher.update(&buf[..n]);
                }
                Err(e) => return err(path, e),
            }
        }
        let mut res = ScanResult::new(path, Verdict::Clean);
        res.sha256 = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();

        if let Some(name) = self.db.hashes.get(&res.sha256) {
            res.verdict = Verdict::Infected;
            res.threat = name.clone();
            res.severity = 10;
            res.reasons.push("known-bad SHA-256".into());
            return res;
        }
        for rule in &self.db.patterns {
            if rule.regex.is_match(&sample) {
                res.reasons.push(format!("{}: {}", rule.name, rule.description));
                if rule.severity as u32 > res.severity {
                    res.severity = rule.severity as u32;
                    res.threat = rule.name.clone();
                }
            }
        }
        if res.severity >= 8 {
            res.verdict = Verdict::Infected;
            return res;
        }
        let heur = heuristics::analyze(path, &sample);
        res.reasons.extend(heur.reasons);
        let total = heur.score + res.severity;
        if total >= self.threshold {
            res.verdict = Verdict::Suspicious;
            if res.threat.is_empty() {
                res.threat = "Heur.Suspicious".into();
            }
            res.severity = res.severity.max(total.min(7));
        } else if res.severity > 0 {
            res.verdict = Verdict::Suspicious;
        }
        res
    }

    /// Files under `root` (a file yields itself). Symlinks are not followed.
    pub fn walk<'a>(&'a self, root: &Path) -> impl Iterator<Item = PathBuf> + 'a {
        WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(move |e| !self.excluded(e.path()))
            .filter_map(|e| e.ok())
            .filter(|e| !e.file_type().is_dir())
            .map(|e| e.into_path())
    }

    /// Scan everything under `root`; `cancel` aborts early. Returns all results.
    pub fn scan(&self, root: &Path, cancel: Option<&AtomicBool>, mut on_result: impl FnMut(&ScanResult)) -> Vec<ScanResult> {
        let mut out = vec![];
        for p in self.walk(root) {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let r = self.scan_file(&p);
            on_result(&r);
            out.push(r);
        }
        out
    }
}

fn err(path: &Path, e: std::io::Error) -> ScanResult {
    let mut r = ScanResult::new(path, Verdict::Error);
    r.reasons.push(e.to_string());
    r
}
