use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::FuzzError;

#[derive(Debug, Clone, PartialEq)]
pub struct PlotPoint {
    pub relative_time: u64,

    pub cycles_done: u64,

    pub corpus_count: u64,

    pub saved_crashes: u64,

    pub saved_hangs: u64,

    pub execs_per_sec: f64,

    pub total_execs: u64,

    pub edges_found: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageNotice {
    NoCurveRecorded,

    ResumedCampaign,
}

impl CoverageNotice {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoCurveRecorded => "NoCurveRecorded",
            Self::ResumedCampaign => "ResumedCampaign",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CoverageCurve {
    pub instance: Option<String>,

    pub points: Vec<PlotPoint>,

    pub notice: Option<CoverageNotice>,
}

impl CoverageCurve {
    #[must_use]
    pub fn latest_edges(&self) -> Option<u64> {
        self.points.last().map(|point| point.edges_found)
    }
}

pub fn parse_plot_data(text: &str) -> Result<Vec<PlotPoint>, FuzzError> {
    parse_plot_body(text).map_err(|reason| FuzzError::PlotParse {
        path: PathBuf::from("<plot_data>"),
        reason,
    })
}

pub fn load_coverage(findings: &Path) -> Result<CoverageCurve, FuzzError> {
    let Some((instance, path)) = authoritative_plot(findings)? else {
        return Ok(CoverageCurve {
            instance: None,
            points: Vec::new(),
            notice: Some(CoverageNotice::NoCurveRecorded),
        });
    };

    let text = fs::read_to_string(&path)
        .map_err(|source| FuzzError::io("read plot data", &path, source))?;
    let points = parse_plot_body(&text).map_err(|reason| FuzzError::PlotParse {
        path: path.clone(),
        reason,
    })?;

    if points.is_empty() {
        return Ok(CoverageCurve {
            instance: Some(instance),
            points,
            notice: Some(CoverageNotice::NoCurveRecorded),
        });
    }

    let resumed = points
        .windows(2)
        .any(|window| window[1].edges_found < window[0].edges_found);

    Ok(CoverageCurve {
        instance: Some(instance),
        points,
        notice: if resumed {
            Some(CoverageNotice::ResumedCampaign)
        } else {
            None
        },
    })
}

fn authoritative_plot(findings: &Path) -> Result<Option<(String, PathBuf)>, FuzzError> {
    for preferred in ["main", "default"] {
        let path = findings.join(preferred).join("plot_data");
        if path.is_file() {
            return Ok(Some((preferred.to_owned(), path)));
        }
    }

    let entries = fs::read_dir(findings)
        .map_err(|source| FuzzError::io("read findings directory", findings, source))?;
    let mut candidates = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|source| FuzzError::io("read findings entry", findings, source))?;
        if entry
            .file_type()
            .map_err(|source| FuzzError::io("inspect findings entry", entry.path(), source))?
            .is_dir()
        {
            let path = entry.path().join("plot_data");
            if path.is_file() {
                candidates.push((entry.file_name().to_string_lossy().into_owned(), path));
            }
        }
    }
    candidates.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(candidates.into_iter().next())
}

fn parse_plot_body(text: &str) -> Result<Vec<PlotPoint>, String> {
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let Some(header) = lines.next() else {
        return Ok(Vec::new());
    };
    let header = header.trim_start_matches('#').trim();
    let columns: Vec<&str> = header.split(',').map(str::trim).collect();
    let indices = column_indices(&columns)?;

    let mut points = Vec::new();
    for (line_number, line) in lines.enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        let point = PlotPoint {
            relative_time: parse_field(
                &fields,
                indices.relative_time,
                "relative_time",
                line_number,
            )?,
            cycles_done: parse_field(&fields, indices.cycles_done, "cycles_done", line_number)?,
            corpus_count: parse_field(&fields, indices.corpus_count, "corpus_count", line_number)?,
            saved_crashes: parse_field(
                &fields,
                indices.saved_crashes,
                "saved_crashes",
                line_number,
            )?,
            saved_hangs: parse_field(&fields, indices.saved_hangs, "saved_hangs", line_number)?,
            execs_per_sec: parse_float_field(
                &fields,
                indices.execs_per_sec,
                "execs_per_sec",
                line_number,
            )?,
            total_execs: parse_field(&fields, indices.total_execs, "total_execs", line_number)?,
            edges_found: parse_field(&fields, indices.edges_found, "edges_found", line_number)?,
        };
        points.push(point);
    }
    Ok(points)
}

#[derive(Debug, Clone, Copy)]
struct ColumnIndices {
    relative_time: usize,
    cycles_done: usize,
    corpus_count: usize,
    saved_crashes: usize,
    saved_hangs: usize,
    execs_per_sec: usize,
    total_execs: usize,
    edges_found: usize,
}

fn column_indices(columns: &[&str]) -> Result<ColumnIndices, String> {
    let wanted = [
        "relative_time",
        "cycles_done",
        "corpus_count",
        "saved_crashes",
        "saved_hangs",
        "execs_per_sec",
        "total_execs",
        "edges_found",
    ];
    let mut index = BTreeMap::new();
    for (position, name) in columns.iter().enumerate() {
        index.insert(*name, position);
    }
    for name in wanted {
        if !index.contains_key(name) {
            return Err(format!("missing required column `{name}`"));
        }
    }
    Ok(ColumnIndices {
        relative_time: index["relative_time"],
        cycles_done: index["cycles_done"],
        corpus_count: index["corpus_count"],
        saved_crashes: index["saved_crashes"],
        saved_hangs: index["saved_hangs"],
        execs_per_sec: index["execs_per_sec"],
        total_execs: index["total_execs"],
        edges_found: index["edges_found"],
    })
}

fn parse_field(fields: &[&str], index: usize, name: &str, line: usize) -> Result<u64, String> {
    fields
        .get(index)
        .ok_or_else(|| format!("line {line} is missing column `{name}`"))?
        .parse::<u64>()
        .map_err(|error| format!("line {line} has invalid `{name}`: {error}"))
}

fn parse_float_field(
    fields: &[&str],
    index: usize,
    name: &str,
    line: usize,
) -> Result<f64, String> {
    fields
        .get(index)
        .ok_or_else(|| format!("line {line} is missing column `{name}`"))?
        .parse::<f64>()
        .map_err(|error| format!("line {line} has invalid `{name}`: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_PLOT: &str = include_str!("../tests/fixtures/plot_data.txt");
    const HEADER: &str = "# relative_time, cycles_done, cur_item, corpus_count, pending_total, \
                          pending_favs, map_size, saved_crashes, saved_hangs, max_depth, \
                          execs_per_sec, total_execs, edges_found";

    #[test]
    fn parses_real_afl_plot_data() {
        let points = parse_plot_data(REAL_PLOT).unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].relative_time, 5);
        assert_eq!(points[0].cycles_done, 6);
        assert_eq!(points[0].corpus_count, 2);
        assert_eq!(points[0].edges_found, 3);
        assert_eq!(points[0].total_execs, 1685);
        assert!((points[0].execs_per_sec - 352.22).abs() < 0.01);
    }

    #[test]
    fn detects_a_resumed_campaign_drop() {
        let text = format!(
            "{HEADER}\n1, 1, 0, 1, 0, 0, 10%, 0, 0, 1, 100.0, 10, 20\n\
             2, 2, 0, 1, 0, 0, 10%, 0, 0, 1, 100.0, 20, 25\n\
             3, 3, 0, 2, 0, 0, 10%, 0, 0, 1, 100.0, 30, 22\n"
        );
        let points = parse_plot_data(&text).unwrap();
        assert_eq!(points.len(), 3);
        assert!(
            points
                .windows(2)
                .any(|w| w[1].edges_found < w[0].edges_found)
        );
    }

    #[test]
    fn header_only_is_an_empty_curve() {
        assert!(parse_plot_data(HEADER).unwrap().is_empty());
    }

    #[test]
    fn malformed_data_is_an_error() {
        let text = format!("{HEADER}\nnot, numbers\n");
        let error = parse_plot_data(&text).unwrap_err();
        assert!(matches!(error, FuzzError::PlotParse { .. }));
    }

    #[test]
    fn missing_plot_data_is_a_notice_not_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let curve = load_coverage(directory.path()).unwrap();
        assert_eq!(curve.notice, Some(CoverageNotice::NoCurveRecorded));
        assert!(curve.points.is_empty());
        assert!(curve.instance.is_none());
    }

    #[test]
    fn main_then_default_then_first_is_authoritative() {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir_all(directory.path().join("secondary1")).unwrap();
        fs::write(directory.path().join("secondary1/plot_data"), REAL_PLOT).unwrap();
        let curve = load_coverage(directory.path()).unwrap();
        assert_eq!(curve.instance.as_deref(), Some("secondary1"));

        fs::create_dir_all(directory.path().join("default")).unwrap();
        fs::write(directory.path().join("default/plot_data"), REAL_PLOT).unwrap();
        let curve = load_coverage(directory.path()).unwrap();
        assert_eq!(curve.instance.as_deref(), Some("default"));

        fs::create_dir_all(directory.path().join("main")).unwrap();
        fs::write(directory.path().join("main/plot_data"), REAL_PLOT).unwrap();
        let curve = load_coverage(directory.path()).unwrap();
        assert_eq!(curve.instance.as_deref(), Some("main"));
    }
}
