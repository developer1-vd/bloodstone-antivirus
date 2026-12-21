//! BloodStone antivirus engine: signatures, heuristics, quarantine, real-time watcher, autostart audit.
pub mod autoscan;
pub mod engine;
pub mod heuristics;
pub mod monitor;
pub mod persistence;
pub mod qr;
pub mod quarantine;
pub mod settings;
pub mod signatures;
pub mod totp;
pub mod utils;
pub mod vault;
pub mod yara;

pub use engine::{system_roots, ScanResult, ScanSummary, Scanner, Verdict};
pub use quarantine::Quarantine;
pub use signatures::SignatureDb;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
