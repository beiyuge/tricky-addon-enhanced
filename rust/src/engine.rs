//! Attestation-engine resolution.
//!
//! Historically every engine-facing path in this crate pointed at the
//! `tricky_store` module slot, because TrickyStore, TrickyStoreOSS and
//! TEESimulator-RS all install there and read their state from
//! `/data/adb/tricky_store`. The original TEESimulator (JingMatrix) is a
//! separate module (`id=teesim`, data in `/data/adb/teesim`), so those
//! hardcoded paths never matched it. This module locates the engine that
//! is actually installed; callers use it instead of assuming the
//! tricky_store layout. When the tricky_store slot is present it always
//! wins, preserving the previous behaviour.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

pub const TRICKY_DATA_DIR: &str = "/data/adb/tricky_store";
pub const TEESIM_DATA_DIR: &str = "/data/adb/teesim";
const MODULES_DIR: &str = "/data/adb/modules";
const TS_MODULE: &str = "/data/adb/modules/tricky_store";
const TS_MODULE_HIDDEN: &str = "/data/adb/modules/.tricky_store";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    /// TrickyStore / TrickyStoreOSS / TEESimulator-RS in the tricky_store slot.
    TrickyStoreSlot,
    /// Original TEESimulator by JingMatrix (module id `teesim`).
    TeeSimulator,
}

#[derive(Debug, Clone)]
pub struct Engine {
    pub kind: EngineKind,
    pub module_dir: PathBuf,
    pub data_dir: PathBuf,
}

pub fn detect() -> Option<Engine> {
    for dir in [TS_MODULE, TS_MODULE_HIDDEN] {
        if Path::new(dir).is_dir() {
            return Some(Engine {
                kind: EngineKind::TrickyStoreSlot,
                module_dir: PathBuf::from(dir),
                data_dir: PathBuf::from(TRICKY_DATA_DIR),
            });
        }
    }
    if let Ok(entries) = std::fs::read_dir(MODULES_DIR) {
        for entry in entries.flatten() {
            let prop_path = entry.path().join("module.prop");
            let Ok(content) = std::fs::read_to_string(&prop_path) else {
                continue;
            };
            let id = prop_value(&content, "id");
            let name = prop_value(&content, "name");
            // The original TEESimulator ships id=teesim / name=TEESimulator.
            // TEESimulator-RS (name=TEESimulator-RS) lives in the tricky_store
            // slot and is handled above, so an exact name match is safe here.
            if id.as_deref() == Some("teesim") || name.as_deref() == Some("TEESimulator") {
                return Some(Engine {
                    kind: EngineKind::TeeSimulator,
                    module_dir: entry.path(),
                    data_dir: PathBuf::from(TEESIM_DATA_DIR),
                });
            }
        }
    }
    None
}

pub fn is_teessim() -> bool {
    matches!(detect(), Some(e) if e.kind == EngineKind::TeeSimulator)
}

/// Where the active engine reads its keybox from.
pub fn keybox_path() -> PathBuf {
    match detect() {
        Some(e) => e.data_dir.join("keybox.xml"),
        None => PathBuf::from(TRICKY_DATA_DIR).join("keybox.xml"),
    }
}

pub fn keybox_backup_path() -> PathBuf {
    let p = keybox_path();
    PathBuf::from(format!("{}.bak", p.display()))
}

/// Module directories worth probing for an engine, best candidate first:
/// the detected engine's own directory, then the tricky_store slot.
pub fn module_dir_candidates() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(e) = detect() {
        dirs.push(e.module_dir);
    }
    for dir in [TS_MODULE, TS_MODULE_HIDDEN] {
        let p = PathBuf::from(dir);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

fn prop_value(content: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    content
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .map(|v| v.trim().to_string())
}

// --- Original TEESimulator config.json helpers ---
//
// TEESimulator has no target.txt / security_patch.txt: its target apps and
// patch levels live in the `profiles` object of /data/adb/teesim/config.json.

pub fn teessim_config_path() -> PathBuf {
    PathBuf::from(TEESIM_DATA_DIR).join("config.json")
}

pub fn read_teessim_config() -> Option<serde_json::Value> {
    let content = std::fs::read_to_string(teessim_config_path()).ok()?;
    serde_json::from_str(&content).ok()
}

pub fn write_teessim_config(value: &serde_json::Value) -> Result<()> {
    crate::platform::fs::ensure_dir(Path::new(TEESIM_DATA_DIR))?;
    let text = serde_json::to_string_pretty(value)?;
    crate::platform::fs::atomic_write(&teessim_config_path(), text.as_bytes())
        .context("failed to write TEESimulator config.json")
}

/// Default config.json content, mirroring the module's config.default.json.
pub fn teessim_default_config() -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "profiles": {
            "default": {
                "keybox": "keybox.xml",
                "mode": "patch",
                "patchLevel": { "system": "", "vendor": "YYYY-MM-05", "boot": "YYYY-MM-05" },
                "osVersion": "",
                "brand": "",
                "device": "",
                "product": "",
                "manufacturer": "",
                "model": "",
                "serial": "",
                "imei": "",
                "meid": "",
                "imei2": "",
                "apps": []
            }
        }
    })
}

/// Union of the `apps` arrays of every profile in TEESimulator's config.json.
pub fn teessim_apps() -> Vec<String> {
    let mut apps: Vec<String> = Vec::new();
    if let Some(cfg) = read_teessim_config() {
        if let Some(profiles) = cfg.get("profiles").and_then(|p| p.as_object()) {
            for profile in profiles.values() {
                if let Some(list) = profile.get("apps").and_then(|a| a.as_array()) {
                    for item in list {
                        if let Some(pkg) = item.as_str() {
                            if !apps.iter().any(|a| a == pkg) {
                                apps.push(pkg.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    apps
}
