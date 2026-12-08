use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::FuzzError;

#[derive(Debug, Clone, PartialEq)]
pub struct FuzzerStats {
    pub execs_done: u64,

    pub edges_found: u64,

    pub saved_crashes: u64,

    pub saved_hangs: u64,

    pub execs_per_sec: f64,

    pub cycles_done: u64,

    pub last_update: Option<u64>,

    pub raw: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CombinedStats {
    pub execs_done: u64,

    pub edges_found: u64,

    pub saved_crashes: u64,

    pub saved_hangs: u64,

    pub execs_per_sec: f64,

    pub instances: usize,
}

pub fn parse_fuzzer_stats(text: &str) -> Result<FuzzerStats, FuzzError> {
    parse_stats(text).map_err(|reason| FuzzError::StatsParse {
        path: PathBuf::from("<fuzzer_stats>"),
        reason,
    })
}

pub fn read_fuzzer_stats(path: &Path) -> Result<FuzzerStats, FuzzError> {
    let text = fs::read_to_string(path)
        .map_err(|source| FuzzError::io("read fuzzer stats", path, source))?;
    parse_stats(&text).map_err(|reason| FuzzError::StatsParse {
        path: path.to_path_buf(),
        reason,
    })
}

pub fn collect_stats(findings: &Path) -> Result<Vec<FuzzerStats>, FuzzError> {
    let entries = fs::read_dir(findings)
        .map_err(|source| FuzzError::io("read findings directory", findings, source))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|source| FuzzError::io("read findings entry", findings, source))?;
        if entry
            .file_type()
            .map_err(|source| FuzzError::io("inspect findings entry", entry.path(), source))?
            .is_dir()
        {
            let stats = entry.path().join("fuzzer_stats");
            if stats.is_file() {
                paths.push(stats);
            }
        }
    }
    paths.sort();

    let mut stats = Vec::with_capacity(paths.len());
    for path in paths {
        stats.push(read_fuzzer_stats(&path)?);
    }
    Ok(stats)
}

#[must_use]
pub fn combine_stats(stats: &[FuzzerStats]) -> CombinedStats {
    CombinedStats {
        execs_done: stats.iter().map(|stat| stat.execs_done).sum(),
        edges_found: stats.iter().map(|stat| stat.edges_found).max().unwrap_or(0),
        saved_crashes: stats.iter().map(|stat| stat.saved_crashes).sum(),
        saved_hangs: stats.iter().map(|stat| stat.saved_hangs).sum(),
        execs_per_sec: stats.iter().map(|stat| stat.execs_per_sec).sum(),
        instances: stats.len(),
    }
}

fn parse_stats(text: &str) -> Result<FuzzerStats, String> {
    let mut raw = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        raw.insert(key.trim().to_owned(), value.trim().to_owned());
    }

    let execs_done = required_u64(&raw, "execs_done")?;
    let edges_found = required_u64(&raw, "edges_found")?;
    let saved_crashes = optional_u64(&raw, "saved_crashes")?.unwrap_or(0);
    let saved_hangs = optional_u64(&raw, "saved_hangs")?.unwrap_or(0);
    let cycles_done = optional_u64(&raw, "cycles_done")?.unwrap_or(0);
    let last_update = optional_u64(&raw, "last_update")?;
    let execs_per_sec = optional_f64(&raw, "execs_per_sec")?.unwrap_or(0.0);

    Ok(FuzzerStats {
        execs_done,
        edges_found,
        saved_crashes,
        saved_hangs,
        execs_per_sec,
        cycles_done,
        last_update,
        raw,
    })
}

fn required_u64(raw: &BTreeMap<String, String>, key: &str) -> Result<u64, String> {
    raw.get(key)
        .ok_or_else(|| format!("missing required key `{key}`"))?
        .parse::<u64>()
        .map_err(|error| format!("invalid `{key}` value: {error}"))
}

fn optional_u64(raw: &BTreeMap<String, String>, key: &str) -> Result<Option<u64>, String> {
    raw.get(key)
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|error| format!("invalid `{key}` value: {error}"))
        })
        .transpose()
}

fn optional_f64(raw: &BTreeMap<String, String>, key: &str) -> Result<Option<f64>, String> {
    raw.get(key)
        .map(|value| {
            value
                .parse::<f64>()
                .map_err(|error| format!("invalid `{key}` value: {error}"))
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_STATS: &str = include_str!("../tests/fixtures/fuzzer_stats.txt");

    fn stat(execs: u64, edges: u64, crashes: u64) -> FuzzerStats {
        FuzzerStats {
            execs_done: execs,
            edges_found: edges,
            saved_crashes: crashes,
            saved_hangs: 0,
            execs_per_sec: 1.0,
            cycles_done: 0,
            last_update: None,
            raw: BTreeMap::new(),
        }
    }

    #[test]
    fn parses_real_afl_stats() {
        let stats = parse_fuzzer_stats(REAL_STATS).unwrap();
        assert_eq!(stats.execs_done, 1685);
        assert_eq!(stats.edges_found, 3);
        assert_eq!(stats.saved_crashes, 0);
        assert_eq!(stats.cycles_done, 6);
        assert!((stats.execs_per_sec - 336.73).abs() < 0.01);
        assert_eq!(stats.raw.get("map_size"), None);
        assert_eq!(stats.raw.get("total_edges").map(String::as_str), Some("11"));
    }

    #[test]
    fn combines_execs_by_sum_and_edges_by_max() {
        let combined = combine_stats(&[stat(100, 50, 1), stat(200, 80, 2)]);
        assert_eq!(combined.execs_done, 300);
        assert_eq!(combined.edges_found, 80);
        assert_eq!(combined.saved_crashes, 3);
        assert_eq!(combined.instances, 2);
        assert!((combined.execs_per_sec - 2.0).abs() < f64::EPSILON);
    }

    #[test]
    fn empty_stats_combine_to_zero() {
        let combined = combine_stats(&[]);
        assert_eq!(combined.execs_done, 0);
        assert_eq!(combined.edges_found, 0);
        assert_eq!(combined.instances, 0);
    }

    #[test]
    fn missing_required_key_is_an_error() {
        let error = parse_fuzzer_stats("saved_crashes : 1\n").unwrap_err();
        assert!(matches!(error, FuzzError::StatsParse { .. }));
    }

    #[test]
    fn malformed_known_value_is_an_error() {
        let error = parse_fuzzer_stats("execs_done : nope\nedges_found : 1\n").unwrap_err();
        assert!(matches!(error, FuzzError::StatsParse { .. }));
    }
}
