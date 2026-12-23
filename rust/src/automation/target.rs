use std::path::Path;
use crate::platform::fs::atomic_write;

const TARGET_FILE: &str = "/data/adb/tricky_store/target.txt";
pub(crate) const AUTO_ADDED: &str = "/data/adb/tricky_store/.automation/auto_added.txt";

pub fn read_target() -> anyhow::Result<Vec<String>> {
    // The original TEESimulator keeps its target apps in config.json profiles.
    if crate::engine::is_teessim() {
        return Ok(crate::engine::teessim_apps());
    }
    let path = Path::new(TARGET_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(path)?;
    Ok(content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| strip_suffix(l).to_string())
        .collect())
}

pub fn read_target_raw() -> anyhow::Result<Vec<String>> {
    if crate::engine::is_teessim() {
        return Ok(crate::engine::teessim_apps());
    }
    let path = Path::new(TARGET_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(path)?;
    Ok(content
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

pub fn write_target(entries: &[String]) -> anyhow::Result<()> {
    if crate::engine::is_teessim() {
        return write_teessim_target(entries);
    }
    let mut content = entries.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    atomic_write(Path::new(TARGET_FILE), content.as_bytes())
}

/// TEESimulator has no target.txt: the managed app set is stored as the
/// `apps` array of the `default` profile in its config.json. The tricky_store
/// `!`/`?` suffix markers have no TEESimulator equivalent and are stripped.
fn write_teessim_target(entries: &[String]) -> anyhow::Result<()> {
    let mut cfg = crate::engine::read_teessim_config()
        .unwrap_or_else(crate::engine::teessim_default_config);

    let apps: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| strip_suffix(e).to_string())
        .filter(|e| !e.is_empty())
        .map(serde_json::Value::String)
        .collect();

    {
        let profiles = cfg
            .get_mut("profiles")
            .and_then(|p| p.as_object_mut())
            .ok_or_else(|| anyhow::anyhow!("TEESimulator config.json has no profiles object"))?;
        if !profiles.contains_key("default") {
            let def = crate::engine::teessim_default_config();
            profiles.insert("default".into(), def["profiles"]["default"].clone());
        }
        if let Some(profile) = profiles.get_mut("default").and_then(|p| p.as_object_mut()) {
            profile.insert("apps".into(), serde_json::Value::Array(apps));
        }
    }

    crate::engine::write_teessim_config(&cfg)
}

pub fn add_package(pkg: &str, exclude_list: &[String]) -> anyhow::Result<bool> {
    if is_excluded(pkg, exclude_list) {
        return Ok(false);
    }

    let lines = read_target_raw()?;
    let bare = strip_suffix(pkg);

    for line in &lines {
        if strip_suffix(line) == bare {
            return Ok(false);
        }
    }

    let mut lines = lines;
    lines.push(pkg.to_string());
    write_target(&lines)?;
    Ok(true)
}

pub fn remove_package(pkg: &str) -> anyhow::Result<bool> {
    let lines = read_target_raw()?;
    let original_len = lines.len();
    let bare = strip_suffix(pkg);
    let filtered: Vec<String> = lines
        .into_iter()
        .filter(|l| strip_suffix(l) != bare)
        .collect();

    let changed = filtered.len() != original_len;
    if changed {
        write_target(&filtered)?;
    }
    Ok(changed)
}

pub(crate) fn record_auto_added(pkg: &str) -> anyhow::Result<()> {
    let path = Path::new(AUTO_ADDED);
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let bare = strip_suffix(pkg);
    if existing.lines().any(|l| strip_suffix(l.trim()) == bare) {
        return Ok(());
    }
    let mut content = existing;
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(pkg);
    content.push('\n');
    atomic_write(path, content.as_bytes())
}

pub(crate) fn forget_auto_added(pkg: &str) -> anyhow::Result<()> {
    let path = Path::new(AUTO_ADDED);
    if !path.exists() {
        return Ok(());
    }
    let bare = strip_suffix(pkg);
    let mut content = String::new();
    for line in std::fs::read_to_string(path)?.lines() {
        if strip_suffix(line.trim()) != bare {
            content.push_str(line);
            content.push('\n');
        }
    }
    atomic_write(path, content.as_bytes())
}

pub(crate) fn write_auto_added(entries: &[String]) -> anyhow::Result<()> {
    let mut content = entries.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    atomic_write(Path::new(AUTO_ADDED), content.as_bytes())
}

fn is_excluded(pkg: &str, exclude_list: &[String]) -> bool {
    exclude_list.iter().any(|pattern| {
        if pattern.ends_with('*') {
            let prefix = &pattern[..pattern.len() - 1];
            pkg.starts_with(prefix)
        } else {
            pkg == pattern
        }
    })
}

fn strip_suffix(s: &str) -> &str {
    s.trim_end_matches('!').trim_end_matches('?')
}
