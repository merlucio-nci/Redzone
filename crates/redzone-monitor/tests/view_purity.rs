#![allow(clippy::unwrap_used)]
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn dependencies(path: &Path) -> BTreeSet<String> {
    let text = fs::read_to_string(path).unwrap();
    let mut deps = BTreeSet::new();
    let mut in_dependencies = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "[dependencies]" {
            in_dependencies = true;
            continue;
        }
        if line.starts_with('[') {
            in_dependencies = false;
        }
        if !in_dependencies || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, _)) = line.split_once('=') else {
            continue;
        };
        deps.insert(name.trim().trim_end_matches(".workspace").to_owned());
    }
    deps
}

#[test]
fn tui_depends_only_on_monitor_ratatui_and_thiserror() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../redzone-tui/Cargo.toml");
    let deps = dependencies(&path);
    let allowed = BTreeSet::from([
        "redzone-monitor".to_owned(),
        "ratatui".to_owned(),
        "thiserror".to_owned(),
    ]);
    assert_eq!(deps, allowed, "TUI dependency purity was violated");
}

#[test]
fn dashboard_depends_only_on_the_allowed_view_stack() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../redzone-dashboard/Cargo.toml");
    let deps = dependencies(&path);
    let allowed = BTreeSet::from([
        "axum".to_owned(),
        "redzone-monitor".to_owned(),
        "serde".to_owned(),
        "serde_json".to_owned(),
        "thiserror".to_owned(),
        "tokio".to_owned(),
    ]);
    assert_eq!(deps, allowed, "dashboard dependency purity was violated");
}
