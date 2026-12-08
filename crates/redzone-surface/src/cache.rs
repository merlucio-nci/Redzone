use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::SurfaceError;
use crate::model::{SurfaceOptions, SurfaceReport};

#[derive(Debug, Serialize, Deserialize)]
struct CacheEntry {
    key: String,
    report: SurfaceReport,
}

pub(crate) fn cache_key(options: &SurfaceOptions) -> String {
    let mut hasher = Sha256::new();
    hasher.update(options.root.to_string_lossy().as_bytes());
    hasher.update([0]);
    if let Some(compile_commands) = &options.compile_commands {
        match fs::read(compile_commands) {
            Ok(contents) => hasher.update(contents),
            Err(_) => hasher.update(b"<missing>"),
        }
    } else {
        hasher.update(b"<none>");
    }
    hasher.update([0]);
    if let Some(header) = &options.public_header {
        hasher.update(header.to_string_lossy().as_bytes());
        if let Ok(metadata) = fs::metadata(header)
            && let Ok(modified) = metadata.modified()
            && let Ok(duration) = modified.duration_since(std::time::UNIX_EPOCH)
        {
            hasher.update(duration.as_secs().to_le_bytes());
            hasher.update(duration.subsec_nanos().to_le_bytes());
        }
    } else {
        hasher.update(b"<none>");
    }
    hasher.update([0]);
    hasher.update(options.git_diff.as_deref().unwrap_or("<none>").as_bytes());
    let digest = hasher.finalize();
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

pub(crate) fn load(path: &Path, key: &str) -> Result<Option<SurfaceReport>, SurfaceError> {
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(path)
        .map_err(|source| SurfaceError::io("read surface cache", path, source))?;
    let Ok(entry) = serde_json::from_str::<CacheEntry>(&text) else {
        return Ok(None);
    };
    if entry.key == key {
        Ok(Some(entry.report))
    } else {
        Ok(None)
    }
}

pub(crate) fn store(path: &Path, key: &str, report: &SurfaceReport) -> Result<(), SurfaceError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|source| SurfaceError::io("create surface cache directory", parent, source))?;
    }
    let entry = CacheEntry {
        key: key.to_owned(),
        report: report.clone(),
    };
    let json = serde_json::to_string(&entry).map_err(|error| SurfaceError::InvalidOptions {
        reason: format!("could not serialize surface cache: {error}"),
    })?;
    fs::write(path, json).map_err(|source| SurfaceError::io("write surface cache", path, source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SurfaceReport;

    fn empty_report() -> SurfaceReport {
        SurfaceReport {
            entries: Vec::new(),
            diagnostics: Vec::new(),
            compile_commands: None,
            trusted: false,
            public_header: None,
            public_functions: Vec::new(),
            notices: Vec::new(),
            call_graph: crate::callgraph::CallGraph::default(),
            type_snippets: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn cache_key_changes_with_git_diff_and_compile_commands() {
        let root = tempfile::tempdir().unwrap();
        let mut options = SurfaceOptions::new(root.path());
        let first = cache_key(&options);
        assert_eq!(first, cache_key(&options));
        options.git_diff = Some("main..HEAD".to_owned());
        let second = cache_key(&options);
        assert_ne!(first, second);
        let commands = root.path().join("compile_commands.json");
        fs::write(&commands, "[]").unwrap();
        options.compile_commands = Some(commands);
        assert_ne!(second, cache_key(&options));
    }

    #[test]
    fn cache_round_trips_and_ignores_mismatched_keys() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("cache.json");
        assert!(load(&path, "k").unwrap().is_none());
        store(&path, "k", &empty_report()).unwrap();
        assert!(load(&path, "k").unwrap().is_some());
        assert!(load(&path, "other").unwrap().is_none());
        fs::write(&path, "not json").unwrap();
        assert!(load(&path, "k").unwrap().is_none());
    }
}
