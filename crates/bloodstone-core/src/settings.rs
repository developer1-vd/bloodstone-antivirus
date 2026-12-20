//! Persistent user settings (shared by GUI and TUI).
use crate::autoscan::AutoScanSettings;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Settings {
    #[serde(default)]
    pub autoscan: AutoScanSettings,
    #[serde(default)]
    pub realtime_paths: Vec<PathBuf>,
}

pub fn path() -> PathBuf {
    crate::quarantine::home_dir().join("settings.json")
}

impl Settings {
    pub fn load() -> Self {
        std::fs::read_to_string(path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }
    pub fn save(&self) -> Result<(), String> {
        let p = path();
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        std::fs::write(p, serde_json::to_string_pretty(self).unwrap()).map_err(|e| e.to_string())
    }
}
