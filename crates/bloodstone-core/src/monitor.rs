//! Real-time protection: lightweight polling watcher (std only, all OSes).
//! Scans files that are new or modified since the previous poll.
use crate::engine::{ScanResult, Scanner};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::SystemTime;

pub struct Watcher<'a> {
    scanner: &'a Scanner,
    roots: Vec<PathBuf>,
    seen: HashMap<PathBuf, (Option<SystemTime>, u64)>,
}

impl<'a> Watcher<'a> {
    /// Records the current state of `roots` as the baseline (existing files are not scanned).
    pub fn new(scanner: &'a Scanner, roots: &[PathBuf]) -> Self {
        let mut w = Watcher { scanner, roots: roots.to_vec(), seen: HashMap::new() };
        w.sweep(true);
        w
    }

    /// Scan files changed since the last poll.
    pub fn poll(&mut self) -> Vec<ScanResult> {
        self.sweep(false)
    }

    fn sweep(&mut self, baseline: bool) -> Vec<ScanResult> {
        let mut out = vec![];
        for root in self.roots.clone() {
            for p in self.scanner.walk(&root) {
                let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
                let sig = (md.modified().ok(), md.len());
                if self.seen.get(&p) != Some(&sig) {
                    self.seen.insert(p.clone(), sig);
                    if !baseline {
                        out.push(self.scanner.scan_file(&p));
                    }
                }
            }
        }
        out
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }
}
