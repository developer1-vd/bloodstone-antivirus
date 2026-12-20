//! BloodStone antivirus engine: signatures, heuristics, quarantine, real-time watcher, autostart audit.
pub mod engine;
pub mod heuristics;
pub mod monitor;
pub mod persistence;
pub mod quarantine;
pub mod signatures;

pub use engine::{ScanResult, Scanner, Verdict};
pub use quarantine::Quarantine;
pub use signatures::SignatureDb;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BANNER: &str = r"
  ___ _             _ ___ _
 | _ ) |___  ___  __| / __| |_ ___ _ _  ___
 | _ \ / _ \/ _ \/ _` \__ \  _/ _ \ ' \/ -_)
 |___/_\___/\___/\__,_|___/\__\___/_||_\___|";
