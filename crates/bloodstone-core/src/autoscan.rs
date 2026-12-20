//! Scheduled auto-scan: scan immediately, wait the interval, repeat — until stopped.
use crate::engine::{ScanResult, Scanner, Verdict};
use crate::quarantine::Quarantine;
use crate::signatures::SignatureDb;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AutoScanSettings {
    pub enabled: bool,
    pub interval_minutes: u64,
    pub paths: Vec<PathBuf>,
    pub quarantine: bool,
}

impl Default for AutoScanSettings {
    fn default() -> Self {
        let dl = dirs::download_dir().or_else(|| dirs::home_dir().map(|h| h.join("Downloads"))).unwrap_or_else(|| ".".into());
        AutoScanSettings { enabled: false, interval_minutes: 60, paths: vec![dl], quarantine: true }
    }
}

#[derive(Debug, Clone)]
pub enum AutoScanEvent {
    Started { run: u64 },
    Threat { result: ScanResult, quarantined: Option<String> },
    Finished { run: u64, files: usize, infected: usize, suspicious: usize, at_unix: u64 },
    /// Waiting; next scan begins at `next_unix`.
    Waiting { next_unix: u64 },
}

fn unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Blocking loop: run on a background thread. Returns when `stop` is set.
pub fn run(settings: &AutoScanSettings, stop: &AtomicBool, mut on_event: impl FnMut(AutoScanEvent)) {
    let interval = Duration::from_secs(settings.interval_minutes.max(1) * 60);
    run_with_interval(settings, interval, stop, &mut on_event)
}

pub fn run_with_interval(settings: &AutoScanSettings, interval: Duration, stop: &AtomicBool, on_event: &mut dyn FnMut(AutoScanEvent)) {
    let q = if settings.quarantine { Quarantine::open(None).ok() } else { None };
    let mut run = 0;
    while !stop.load(Ordering::Relaxed) {
        run += 1;
        on_event(AutoScanEvent::Started { run });
        // Reload signatures every run so `bloodstone update` takes effect without restarting.
        let sc = Scanner::new(SignatureDb::load(Some(&crate::quarantine::user_db_path())));
        let (mut files, mut inf, mut sus) = (0, 0, 0);
        for root in settings.paths.iter().filter(|p| p.exists()) {
            sc.scan(root, Some(stop), |r| {
                files += 1;
                match r.verdict {
                    Verdict::Infected => inf += 1,
                    Verdict::Suspicious => sus += 1,
                    _ => return,
                }
                let quarantined = match (&q, r.verdict) {
                    (Some(q), Verdict::Infected) => q.add(&r.path, &r.threat).ok().map(|i| i.id),
                    _ => None,
                };
                on_event(AutoScanEvent::Threat { result: r.clone(), quarantined });
            });
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        on_event(AutoScanEvent::Finished { run, files, infected: inf, suspicious: sus, at_unix: unix() });
        on_event(AutoScanEvent::Waiting { next_unix: unix() + interval.as_secs() });
        let until = Instant::now() + interval;
        while Instant::now() < until && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200).min(until.saturating_duration_since(Instant::now())));
        }
    }
}
