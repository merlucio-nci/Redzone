use std::collections::BTreeSet;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use redzone_core::SanitizerReport;
use redzone_fuzz::{ReplayOptions, replay_input};
use serde::{Deserialize, Serialize};

use crate::error::AutopsyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteRole {
    AddressControl,

    LayoutShift,

    CrashDependency,

    PathDivergence,

    Inert,
}

impl ByteRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AddressControl => "address_control",
            Self::LayoutShift => "layout_shift",
            Self::CrashDependency => "crash_dependency",
            Self::PathDivergence => "path_divergence",
            Self::Inert => "inert",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteInfluence {
    pub offset: usize,

    pub original: u8,

    pub mutated: u8,

    pub role: ByteRole,

    pub fault_address: Option<u64>,

    pub stack_hash: Option<String>,

    pub timed_out: bool,

    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfluenceMap {
    pub input_len: usize,

    pub probes_run: usize,

    pub baseline_fault: Option<u64>,

    pub baseline_hash: Option<String>,

    pub bytes: Vec<ByteInfluence>,

    pub notes: Vec<String>,
}

impl InfluenceMap {
    #[must_use]
    pub fn count(&self, role: ByteRole) -> usize {
        self.bytes.iter().filter(|byte| byte.role == role).count()
    }

    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "{} probes: address_control={} layout_shift={} crash_dependency={} path_divergence={} inert={}",
            self.probes_run,
            self.count(ByteRole::AddressControl),
            self.count(ByteRole::LayoutShift),
            self.count(ByteRole::CrashDependency),
            self.count(ByteRole::PathDivergence),
            self.count(ByteRole::Inert)
        )
    }
}

pub fn build_influence_map(
    target: &std::path::Path,
    input: &[u8],
    max_probes: usize,
) -> Result<InfluenceMap, AutopsyError> {
    build_influence_map_with_jobs(target, input, max_probes, default_influence_jobs())
}

#[must_use]
pub fn default_influence_jobs() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, 4)
}

pub fn build_influence_map_with_jobs(
    target: &std::path::Path,
    input: &[u8],
    max_probes: usize,
    jobs: usize,
) -> Result<InfluenceMap, AutopsyError> {
    let mut notes = Vec::new();
    if input.is_empty() {
        notes.push("empty input; influence map skipped".to_owned());
        return Ok(InfluenceMap {
            input_len: 0,
            probes_run: 0,
            baseline_fault: None,
            baseline_hash: None,
            bytes: Vec::new(),
            notes,
        });
    }
    let max_probes = max_probes.clamp(1, 4096);
    let indices = sample_indices(input.len(), max_probes);
    let mut options = ReplayOptions::new(target);
    options.timeout = Duration::from_secs(2);
    if setarch_available() {
        options.command_prefix = vec!["setarch".to_owned(), "-R".to_owned()];
        notes.push("ASLR disabled with setarch -R for stable fault addresses".to_owned());
    } else {
        notes.push("setarch unavailable; fault addresses may move between runs".to_owned());
    }

    let temp = tempfile::NamedTempFile::new()
        .map_err(|source| AutopsyError::io("create influence probe file", target, source))?;
    std::fs::write(temp.path(), input)
        .map_err(|source| AutopsyError::io("write influence probe file", temp.path(), source))?;
    let baseline = replay_input(temp.path(), &options)?;
    let baseline_report = SanitizerReport::parse(&baseline.sanitizer_report);
    let baseline_fault = baseline_report.fault_address;
    let baseline_hash = baseline.stack_hash.clone();
    if !baseline.reproduced {
        notes.push("baseline input did not reproduce a sanitizer crash".to_owned());
        return Ok(InfluenceMap {
            input_len: input.len(),
            probes_run: 0,
            baseline_fault,
            baseline_hash,
            bytes: Vec::new(),
            notes,
        });
    }

    let workers = jobs.clamp(1, 4).min(indices.len().max(1));
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Result<ByteInfluence, AutopsyError>>> =
        Mutex::new(Vec::with_capacity(indices.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(offset) = indices.get(index).copied() else {
                        break;
                    };
                    let result = probe_byte(
                        target,
                        input,
                        offset,
                        &options,
                        baseline_hash.as_deref(),
                        baseline_fault,
                    );
                    let mut guard = results
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.push(result);
                }
            });
        }
    });
    let mut collected: Vec<ByteInfluence> = Vec::with_capacity(indices.len());
    let results = results
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for result in results {
        collected.push(result?);
    }
    collected.sort_by_key(|byte| byte.offset);
    Ok(InfluenceMap {
        input_len: input.len(),
        probes_run: collected.len(),
        baseline_fault,
        baseline_hash,
        bytes: collected,
        notes,
    })
}

fn probe_byte(
    target: &std::path::Path,
    input: &[u8],
    offset: usize,
    options: &ReplayOptions,
    baseline_hash: Option<&str>,
    baseline_fault: Option<u64>,
) -> Result<ByteInfluence, AutopsyError> {
    let temp = tempfile::NamedTempFile::new()
        .map_err(|source| AutopsyError::io("create influence probe file", target, source))?;
    let mut mutated = input.to_vec();
    mutated[offset] ^= 0xff;
    std::fs::write(temp.path(), &mutated)
        .map_err(|source| AutopsyError::io("write influence probe file", temp.path(), source))?;
    let probe = replay_input(temp.path(), options)?;
    let report = SanitizerReport::parse(&probe.sanitizer_report);
    let fault_address = report.fault_address;
    let mut note = if probe.timed_out {
        Some("replay timed out; classified as crash dependency".to_owned())
    } else {
        None
    };
    let role = if !probe.reproduced {
        ByteRole::CrashDependency
    } else if probe.stack_hash.as_deref() != baseline_hash {
        ByteRole::PathDivergence
    } else if fault_address != baseline_fault {
        let role = confirm_control(
            target,
            input,
            offset,
            options,
            baseline_hash,
            baseline_fault,
            fault_address,
        )?;
        if role == ByteRole::LayoutShift {
            note = Some(
                "multi-mutation produced only two fault-address states; classified as layout shift"
                    .to_owned(),
            );
        }
        role
    } else {
        ByteRole::Inert
    };
    Ok(ByteInfluence {
        offset,
        original: input[offset],
        mutated: mutated[offset],
        role,
        fault_address,
        stack_hash: probe.stack_hash,
        timed_out: probe.timed_out,
        note,
    })
}

#[allow(clippy::too_many_arguments)]
fn confirm_control(
    target: &std::path::Path,
    input: &[u8],
    offset: usize,
    options: &ReplayOptions,
    baseline_hash: Option<&str>,
    baseline_fault: Option<u64>,
    first_fault: Option<u64>,
) -> Result<ByteRole, AutopsyError> {
    let mut addresses = BTreeSet::new();
    if let Some(address) = baseline_fault {
        addresses.insert(address);
    }
    if let Some(address) = first_fault {
        addresses.insert(address);
    }
    for mutated_byte in [input[offset] ^ 0x01, input[offset].wrapping_add(0x10)] {
        let mut candidate = input.to_vec();
        candidate[offset] = mutated_byte;
        let temp = tempfile::NamedTempFile::new()
            .map_err(|source| AutopsyError::io("create confirmation probe file", target, source))?;
        std::fs::write(temp.path(), &candidate).map_err(|source| {
            AutopsyError::io("write confirmation probe file", temp.path(), source)
        })?;
        let probe = replay_input(temp.path(), options)?;
        if probe.reproduced
            && probe.stack_hash.as_deref() == baseline_hash
            && let Some(address) = SanitizerReport::parse(&probe.sanitizer_report).fault_address
        {
            addresses.insert(address);
        }
    }
    if addresses.len() >= 3 {
        Ok(ByteRole::AddressControl)
    } else {
        Ok(ByteRole::LayoutShift)
    }
}

fn sample_indices(len: usize, max_probes: usize) -> Vec<usize> {
    if len <= max_probes {
        return (0..len).collect();
    }
    let step = len.div_ceil(max_probes);
    let mut indices: Vec<usize> = (0..len).step_by(step).take(max_probes).collect();
    let count = indices.len();
    if let Some(last) = indices.last_mut()
        && *last != len - 1
    {
        if count < max_probes {
            indices.push(len - 1);
        } else {
            *last = len - 1;
        }
    }
    indices
}

fn setarch_available() -> bool {
    Command::new("setarch")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_indices_covers_small_inputs() {
        assert_eq!(sample_indices(4, 16), vec![0, 1, 2, 3]);
    }

    #[test]
    fn sample_indices_is_bounded() {
        let indices = sample_indices(10_000, 64);
        assert!(indices.len() <= 64);
        assert_eq!(indices.first(), Some(&0));
        assert_eq!(indices.last(), Some(&9_999));
    }

    #[test]
    fn summary_counts_roles() {
        let map = InfluenceMap {
            input_len: 2,
            probes_run: 2,
            baseline_fault: Some(0x1000),
            baseline_hash: Some("hash".to_owned()),
            bytes: vec![
                ByteInfluence {
                    offset: 0,
                    original: 0,
                    mutated: 0xff,
                    role: ByteRole::AddressControl,
                    fault_address: Some(0x2000),
                    stack_hash: Some("hash".to_owned()),
                    timed_out: false,
                    note: None,
                },
                ByteInfluence {
                    offset: 1,
                    original: 1,
                    mutated: 0xfe,
                    role: ByteRole::Inert,
                    fault_address: Some(0x1000),
                    stack_hash: Some("hash".to_owned()),
                    timed_out: false,
                    note: None,
                },
            ],
            notes: Vec::new(),
        };
        assert!(map.summary().contains("address_control=1"));
        assert!(map.summary().contains("layout_shift=0"));
        assert!(map.summary().contains("inert=1"));
    }
}
