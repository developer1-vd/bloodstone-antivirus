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
    /// The user's YARA rules (see [`crate::yara`]), if any are installed.
    #[cfg(feature = "yara")]
    yara: Option<crate::yara::Matcher>,
}

impl Scanner {
    pub fn new(db: SignatureDb) -> Self {
        // BloodStone's own data folder holds the user's signature file (plain rule text), the
        // encoded quarantine and settings; scanning it would only report BloodStone's own rules.
        Scanner {
            db,
            threshold: DEFAULT_THRESHOLD,
            exclude: vec![crate::quarantine::home_dir()],
            #[cfg(feature = "yara")]
            yara: crate::yara::shared().map(|c| crate::yara::Matcher::new(&c)),
        }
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

        if let Some(name) = self.db.trusted.get(&res.sha256) {
            res.reasons.push(format!("{name}, part of BloodStone itself"));
            return res;
        }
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
        #[cfg(feature = "yara")]
        if let Some(m) = self.yara.as_ref().filter(|_| !crate::yara::is_rule_file(path)) {
            match m.scan(path) {
                Ok(hits) => {
                    for h in &hits {
                        let what = if h.description.is_empty() { String::new() } else { format!(": {}", h.description) };
                        res.reasons.push(format!("YARA rule {}{what}", h.rule));
                    }
                    if let Some(h) = hits.iter().find(|h| h.threat) {
                        res.threat = format!("YARA.{}", h.rule);
                        res.severity = 9;
                        res.verdict = Verdict::Infected;
                        return res;
                    }
                    if let Some(h) = hits.first() {
                        if res.severity < 6 {
                            res.threat = format!("YARA.{}", h.rule);
                            res.severity = 6;
                        }
                    }
                }
                Err(e) => res.reasons.push(format!("YARA rules skipped: {e}")),
            }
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
    /// Excluded folders are compared as absolute paths, so `-x target` also skips `./target/...`.
    pub fn walk<'a>(&'a self, root: &Path) -> impl Iterator<Item = PathBuf> + 'a {
        let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
        let excl: Vec<PathBuf> = self.exclude.iter().map(|e| abs(e)).collect();
        let (root_owned, abs_root) = (root.to_path_buf(), abs(root));
        WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(move |e| {
                let p = e.path();
                let full = p.strip_prefix(&root_owned).map(|rel| abs_root.join(rel)).unwrap_or_else(|_| p.to_path_buf());
                !excl.iter().any(|x| full.starts_with(x))
            })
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

/// What a multi-path or full-system scan found. Clean files are counted, not kept, so a full scan
/// of millions of files stays small in memory.
#[derive(Default, Debug)]
pub struct ScanSummary {
    pub checked: usize,
    pub errors: usize,
    pub findings: Vec<ScanResult>,
    pub cancelled: bool,
}

impl Scanner {
    /// Scan several files or folders in one run. Findings (threats and suspicious files) are kept;
    /// every result, clean ones included, goes to `on_result` for progress.
    pub fn scan_paths(&self, roots: &[PathBuf], cancel: Option<&AtomicBool>, mut on_result: impl FnMut(&ScanResult)) -> ScanSummary {
        let mut sum = ScanSummary::default();
        for root in &distinct_roots(roots) {
            for p in self.walk(root) {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    sum.cancelled = true;
                    return sum;
                }
                let r = self.scan_file(&p);
                on_result(&r);
                match r.verdict {
                    Verdict::Infected | Verdict::Suspicious => {
                        sum.checked += 1;
                        sum.findings.push(r);
                    }
                    Verdict::Clean => sum.checked += 1,
                    Verdict::Error => sum.errors += 1,
                    Verdict::Skipped => {}
                }
            }
        }
        sum
    }

    /// A scanner set up for a full system scan: it skips virtual and system-managed folders that
    /// hold no real files (see [`system_excludes`]).
    pub fn for_full_scan(db: SignatureDb) -> Self {
        let mut s = Scanner::new(db);
        s.exclude.extend(system_excludes());
        s
    }
}

/// Drop duplicate roots and roots inside another root, so overlapping choices scan each file once.
fn distinct_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let full: Vec<PathBuf> = roots.iter().map(|r| r.canonicalize().unwrap_or_else(|_| r.clone())).collect();
    let mut out: Vec<PathBuf> = Vec::new();
    for (i, r) in full.iter().enumerate() {
        let covered = full.iter().enumerate().any(|(j, o)| j != i && r.starts_with(o) && (r != o || j < i));
        if !covered {
            out.push(roots[i].clone());
        }
    }
    out
}

/// Where a full system scan starts: every drive on Windows, `/` elsewhere.
pub fn system_roots() -> Vec<PathBuf> {
    if cfg!(windows) {
        ('C'..='Z').map(|d| PathBuf::from(format!("{d}:\\"))).filter(|p| p.exists()).collect()
    } else {
        vec![PathBuf::from("/")]
    }
}

/// Folders a full system scan skips: kernel and device file systems (Linux `/proc`, `/sys`, `/dev`,
/// `/run`), and on macOS the system volume mirrors that would scan the same files twice.
pub fn system_excludes() -> Vec<PathBuf> {
    let list: &[&str] = if cfg!(target_os = "macos") {
        &["/dev", "/System/Volumes", "/private/var/vm", "/net", "/home", "/Volumes/Recovery"]
    } else if cfg!(windows) {
        &[]
    } else {
        &["/proc", "/sys", "/dev", "/run", "/var/run", "/var/lib/docker/overlay2", "/snap"]
    };
    list.iter().map(PathBuf::from).collect()
}

fn err(path: &Path, e: std::io::Error) -> ScanResult {
    let mut r = ScanResult::new(path, Verdict::Error);
    r.reasons.push(e.to_string());
    r
}
