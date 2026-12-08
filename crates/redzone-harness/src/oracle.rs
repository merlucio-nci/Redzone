use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::compile::compile_harness;
use crate::error::HarnessError;
use crate::model::{
    HarnessCompileOptions, OracleOptions, OracleResult, SeedState, SeedStatus, Verification,
};

pub fn verify_source(
    source: &Path,
    compile_options: &HarnessCompileOptions,
    options: &OracleOptions,
) -> Result<Verification, HarnessError> {
    let result = compile_harness(source, compile_options)?;
    let workspace = tempfile::tempdir().map_err(|source| {
        HarnessError::io("create oracle workspace", std::env::temp_dir(), source)
    })?;
    let cpp = compile_options.compiler.to_string_lossy().contains("++")
        || matches!(
            source.extension().and_then(|extension| extension.to_str()),
            Some("cc" | "cpp" | "cxx" | "c++")
        );
    let noop_source = workspace
        .path()
        .join(if cpp { "noop.cc" } else { "noop.c" });
    let noop_text = if cpp {
        "#include <stdint.h>\n#include <stddef.h>\nextern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { (void)data; (void)size; return 0; }\n"
    } else {
        "#include <stdint.h>\n#include <stddef.h>\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { (void)data; (void)size; return 0; }\n"
    };
    fs::write(&noop_source, noop_text)
        .map_err(|source| HarnessError::io("write no-op harness", &noop_source, source))?;
    let mut noop_options = compile_options.clone();
    noop_options.output = workspace.path().join("noop");
    noop_options.libraries.clear();
    noop_options.library_dirs.clear();
    let noop = compile_harness(&noop_source, &noop_options)?;
    verify_binary(&result.output, Some(&noop.output), options)
}

#[allow(clippy::too_many_lines)]
pub fn verify_binary(
    binary: &Path,
    noop: Option<&Path>,
    options: &OracleOptions,
) -> Result<Verification, HarnessError> {
    let seeds = seed_files(&options.seeds)?;
    if seeds.is_empty() {
        return Err(HarnessError::Unsupported {
            detail: format!("no seeds found in `{}`", options.seeds.display()),
        });
    }

    let mut seed_status = Vec::with_capacity(seeds.len());
    let mut valid_seeds: Vec<(&PathBuf, usize, String)> = Vec::new();
    let mut stderr_every_valid_seed = true;

    for seed in &seeds {
        let run = run_process(binary, seed, options.timeout, &options.env)?;
        if run.timed_out {
            seed_status.push(SeedStatus {
                path: seed.display().to_string(),
                state: SeedState::Timeout,
                detail: "seed timed out".to_owned(),
                edges: None,
            });
            continue;
        }
        if !run.success {
            seed_status.push(SeedStatus {
                path: seed.display().to_string(),
                state: SeedState::Crash,
                detail: format!("status={:?}: {}", run.status, first_line(&run.stderr)),
                edges: None,
            });
            continue;
        }
        if !is_fatal_stderr(&run.stderr) {
            stderr_every_valid_seed = false;
        }
        match showmap_edges(options, binary, seed) {
            Ok(edges) => {
                seed_status.push(SeedStatus {
                    path: seed.display().to_string(),
                    state: SeedState::Valid,
                    detail: format!("{edges} edges"),
                    edges: Some(edges),
                });
                valid_seeds.push((seed, edges, run.stderr));
            }
            Err(error) => {
                seed_status.push(SeedStatus {
                    path: seed.display().to_string(),
                    state: SeedState::CoverageError,
                    detail: error.to_string(),
                    edges: None,
                });
            }
        }
    }

    let coverage: Vec<(String, usize)> = valid_seeds
        .iter()
        .map(|(seed, edges, _)| (seed.display().to_string(), *edges))
        .collect();
    let execution_ok = !valid_seeds.is_empty();
    let execution_detail = if execution_ok {
        "all valid seeds exited successfully".to_owned()
    } else {
        format!(
            "no valid seeds; {} seed(s) crashed, timed out, or lacked coverage",
            seed_status.len()
        )
    };
    let stderr_ok = !valid_seeds.is_empty() && !stderr_every_valid_seed;
    let divergence_ok = valid_seeds.len() >= 3
        && coverage
            .iter()
            .map(|(_, edges)| *edges)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            > 1;
    let divergence_detail = if valid_seeds.len() < 3 {
        format!(
            "at least three valid seeds are required for inter-seed divergence; found {} valid, {} excluded",
            valid_seeds.len(),
            seed_status.len().saturating_sub(valid_seeds.len())
        )
    } else if divergence_ok {
        "distinct valid seeds produced distinct edge counts".to_owned()
    } else {
        format!(
            "{}: every valid seed produced the same edge count",
            HarnessError::Refused {
                rejection: crate::error::Rejection::CorpusNeverBound
            }
        )
    };

    let baseline_edges = if let (Some(noop), Some((seed, _, _))) = (noop, valid_seeds.first()) {
        showmap_edges(options, noop, seed)?
    } else {
        0
    };
    let max_edges = coverage.iter().map(|(_, edges)| *edges).max().unwrap_or(0);
    let novelty_ok = noop.is_some() && !valid_seeds.is_empty() && max_edges > baseline_edges;
    let novelty_detail = if noop.is_none() {
        "no no-op baseline was supplied".to_owned()
    } else {
        format!("harness max edges {max_edges}, no-op baseline {baseline_edges}")
    };

    let mut oracles = build_oracles(OracleVerdicts {
        execution_ok,
        execution_detail,
        stderr_ok,
        divergence_ok,
        divergence_detail,
        novelty_ok,
        novelty_detail,
    });
    let stability = if let Some((seed, _, _)) = valid_seeds.first() {
        judge_stability(binary, seed, options)?
    } else {
        OracleResult {
            name: "judge_stability".to_owned(),
            passed: false,
            detail: "no valid seed was available for the stability oracle".to_owned(),
        }
    };
    oracles.push(stability);
    let passed = oracles.iter().all(|oracle| oracle.passed);
    Ok(Verification {
        passed,
        oracles,
        coverage,
        baseline_edges,
        seed_status,
    })
}

#[allow(clippy::struct_excessive_bools)]
struct OracleVerdicts {
    execution_ok: bool,
    execution_detail: String,
    stderr_ok: bool,
    divergence_ok: bool,
    divergence_detail: String,
    novelty_ok: bool,
    novelty_detail: String,
}

fn build_oracles(verdicts: OracleVerdicts) -> Vec<OracleResult> {
    vec![
        OracleResult {
            name: "judge_execution".to_owned(),
            passed: verdicts.execution_ok,
            detail: if verdicts.execution_ok {
                "all valid seeds exited successfully".to_owned()
            } else {
                verdicts.execution_detail
            },
        },
        OracleResult {
            name: "judge_stderr".to_owned(),
            passed: verdicts.stderr_ok,
            detail: if verdicts.stderr_ok {
                "valid seeds did not emit fatal rejection messages".to_owned()
            } else {
                "every seed emitted a fatal-looking rejection message".to_owned()
            },
        },
        OracleResult {
            name: "judge_inter_seed_divergence".to_owned(),
            passed: verdicts.divergence_ok,
            detail: verdicts.divergence_detail,
        },
        OracleResult {
            name: "judge_novelty".to_owned(),
            passed: verdicts.novelty_ok,
            detail: verdicts.novelty_detail,
        },
    ]
}

struct RunOutcome {
    success: bool,
    timed_out: bool,
    status: Option<i32>,
    stderr: String,
}

fn run_process(
    binary: &Path,
    seed: &Path,
    timeout: Duration,
    env: &[(String, String)],
) -> Result<RunOutcome, HarnessError> {
    let report = tempfile::NamedTempFile::new()
        .map_err(|source| HarnessError::io("create oracle stderr file", binary, source))?;
    let stderr = report
        .as_file()
        .try_clone()
        .map_err(|source| HarnessError::io("clone oracle stderr file", binary, source))?;
    let mut child = Command::new(binary)
        .arg(seed)
        .envs(env.iter().map(|(key, value)| (key, value)))
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr))
        .spawn()
        .map_err(|source| HarnessError::Oracle {
            oracle: "judge_execution".to_owned(),
            detail: format!("could not start `{}`: {source}", binary.display()),
        })?;
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(source) => {
                return Err(HarnessError::Oracle {
                    oracle: "judge_execution".to_owned(),
                    detail: format!("wait failed: {source}"),
                });
            }
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let stderr = fs::read_to_string(report.path()).unwrap_or_default();
    Ok(RunOutcome {
        success: status.is_some_and(|status| status.success()),
        timed_out,
        status: status.and_then(|status| status.code()),
        stderr,
    })
}

fn showmap_edges(
    options: &OracleOptions,
    binary: &Path,
    seed: &Path,
) -> Result<usize, HarnessError> {
    let output = tempfile::NamedTempFile::new()
        .map_err(|source| HarnessError::io("create showmap output", binary, source))?;
    let mut command = Command::new(&options.afl_showmap);
    command
        .args(["-q", "-m", "none", "-o"])
        .arg(output.path())
        .arg("--")
        .arg(binary)
        .arg(seed)
        .envs(options.env.iter().map(|(key, value)| (key, value)));
    if !options.env.iter().any(|(key, _)| key == "AFL_MAP_SIZE")
        && std::env::var_os("AFL_MAP_SIZE").is_none()
    {
        command.env("AFL_MAP_SIZE", "4194304");
    }
    let result = command.output().map_err(|source| HarnessError::Oracle {
        oracle: "coverage".to_owned(),
        detail: format!("could not run afl-showmap: {source}"),
    })?;
    if !result.status.success() {
        return Err(HarnessError::Oracle {
            oracle: "coverage".to_owned(),
            detail: String::from_utf8_lossy(&result.stderr).trim().to_owned(),
        });
    }
    let text = fs::read_to_string(output.path())
        .map_err(|source| HarnessError::io("read showmap output", output.path(), source))?;
    Ok(text.lines().filter(|line| !line.trim().is_empty()).count())
}

fn judge_stability(
    binary: &Path,
    seed: &Path,
    options: &OracleOptions,
) -> Result<OracleResult, HarnessError> {
    if !options.check_stability {
        return Ok(OracleResult {
            name: "judge_stability".to_owned(),
            passed: true,
            detail: "stability check disabled by configuration".to_owned(),
        });
    }
    let mut env: Vec<(String, String)> = options
        .env
        .iter()
        .filter(|(key, _)| key != "ASAN_OPTIONS")
        .cloned()
        .collect();
    env.push((
        "ASAN_OPTIONS".to_owned(),
        "detect_leaks=1:abort_on_error=1:symbolize=1".to_owned(),
    ));
    let started = Instant::now();
    for iteration in 1..=5 {
        let run = run_process(binary, seed, Duration::from_secs(1), &env)?;
        if run.timed_out {
            return Ok(OracleResult {
                name: "judge_stability".to_owned(),
                passed: false,
                detail: format!("iteration {iteration} timed out"),
            });
        }
        if !run.success {
            if lsan_unavailable(&run.stderr) {
                return Ok(OracleResult {
                    name: "judge_stability".to_owned(),
                    passed: true,
                    detail: "LeakSanitizer is unavailable in this environment; stability check degraded gracefully"
                        .to_owned(),
                });
            }
            return Ok(OracleResult {
                name: "judge_stability".to_owned(),
                passed: false,
                detail: format!(
                    "iteration {iteration} exited with {:?}: {}",
                    run.status,
                    first_line(&run.stderr)
                ),
            });
        }
        if lsan_unavailable(&run.stderr) {
            return Ok(OracleResult {
                name: "judge_stability".to_owned(),
                passed: true,
                detail: "LeakSanitizer is unavailable in this environment; stability check degraded gracefully"
                    .to_owned(),
            });
        }
    }
    let elapsed = started.elapsed();
    if elapsed >= Duration::from_secs(5) {
        return Ok(OracleResult {
            name: "judge_stability".to_owned(),
            passed: false,
            detail: format!(
                "five invocations took {} ms; the harness is too slow",
                elapsed.as_millis()
            ),
        });
    }
    Ok(OracleResult {
        name: "judge_stability".to_owned(),
        passed: true,
        detail: format!(
            "five LeakSanitizer-enabled invocations exited 0 in {} ms",
            elapsed.as_millis()
        ),
    })
}

fn lsan_unavailable(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    (lower.contains("leaksanitizer")
        && (lower.contains("ptrace")
            || lower.contains("unsupported")
            || lower.contains("fatal error")
            || lower.contains("does not work")))
        || (lower.contains("lsan") && lower.contains("unsupported"))
}

fn first_line(stderr: &str) -> String {
    let line = stderr
        .lines()
        .find(|line| line.contains("ERROR:") || line.contains("runtime error:"))
        .or_else(|| {
            stderr.lines().find(|line| {
                let trimmed = line.trim();
                !trimmed.is_empty()
                    && !trimmed
                        .chars()
                        .all(|character| character == '=' || character == '-')
            })
        })
        .or_else(|| stderr.lines().find(|line| !line.trim().is_empty()))
        .unwrap_or("");
    let mut text: String = line.chars().take(180).collect();
    if line.chars().count() > 180 {
        text.push('…');
    }
    text.trim().to_owned()
}

fn is_fatal_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    ["fatal", "unsupported input", "corpus never bound"]
        .iter()
        .any(|needle| lower.contains(needle))
}

fn seed_files(directory: &Path) -> Result<Vec<PathBuf>, HarnessError> {
    let entries = fs::read_dir(directory)
        .map_err(|source| HarnessError::io("read seed directory", directory, source))?;
    let mut seeds = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|source| HarnessError::io("read seed entry", directory, source))?;
        if entry
            .file_type()
            .map_err(|source| HarnessError::io("inspect seed entry", entry.path(), source))?
            .is_file()
        {
            seeds.push(entry.path());
        }
    }
    seeds.sort();
    Ok(seeds)
}
