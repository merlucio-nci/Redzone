#![allow(clippy::cast_precision_loss)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_possible_wrap)]
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::FuzzError;
use crate::runner::{AflOptions, run_campaign};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchMetric {
    ExecsPerSec,

    EdgesFound,
}

impl BenchMetric {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExecsPerSec => "execs-per-sec",
            Self::EdgesFound => "edges-found",
        }
    }

    #[must_use]
    pub const fn higher_is_better(self) -> bool {
        true
    }
}

#[derive(Debug, Clone)]
pub struct BenchOptions {
    pub before: PathBuf,

    pub after: PathBuf,

    pub seeds: PathBuf,

    pub trials: usize,

    pub trial_duration: Duration,

    pub instances: usize,

    pub metric: BenchMetric,

    pub env: Vec<(String, String)>,

    pub target_args: Vec<std::ffi::OsString>,
}

impl BenchOptions {
    #[must_use]
    pub fn new(
        before: impl Into<PathBuf>,
        after: impl Into<PathBuf>,
        seeds: impl Into<PathBuf>,
    ) -> Self {
        Self {
            before: before.into(),
            after: after.into(),
            seeds: seeds.into(),
            trials: 30,
            trial_duration: Duration::from_secs(10),
            instances: 1,
            metric: BenchMetric::ExecsPerSec,
            env: Vec::new(),
            target_args: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BenchSummary {
    pub n: usize,

    pub min: f64,

    pub q1: f64,

    pub median: f64,

    pub q3: f64,

    pub max: f64,
}

impl BenchSummary {
    pub fn from_samples(samples: &[f64]) -> Result<Self, FuzzError> {
        if samples.is_empty() {
            return Err(FuzzError::Bench {
                reason: "at least one sample is required".to_owned(),
            });
        }
        if samples.iter().any(|value| !value.is_finite()) {
            return Err(FuzzError::Bench {
                reason: "samples must be finite numbers".to_owned(),
            });
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(f64::total_cmp);
        let min = sorted[0];
        let max = sorted[sorted.len() - 1];
        Ok(Self {
            n: sorted.len(),
            min,
            q1: quantile(&sorted, 0.25).unwrap_or(min),
            median: quantile(&sorted, 0.5).unwrap_or(min),
            q3: quantile(&sorted, 0.75).unwrap_or(max),
            max,
        })
    }

    #[must_use]
    pub fn iqr(&self) -> f64 {
        self.q3 - self.q1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchVerdict {
    AfterBetter,

    BeforeBetter,

    NoSignificantDifference,

    InsufficientTrials,
}

impl BenchVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AfterBetter => "after-better",
            Self::BeforeBetter => "before-better",
            Self::NoSignificantDifference => "no-significant-difference",
            Self::InsufficientTrials => "insufficient-trials",
        }
    }
}

impl std::fmt::Display for BenchVerdict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BenchReport {
    pub metric: BenchMetric,

    pub trials: usize,

    pub before: Vec<f64>,

    pub after: Vec<f64>,

    pub before_summary: BenchSummary,

    pub after_summary: BenchSummary,

    pub u_statistic: f64,

    pub p_value: f64,

    pub a12: f64,

    pub verdict: BenchVerdict,

    pub notes: Vec<String>,
}

impl BenchReport {
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "metric: {}", self.metric.as_str());
        let _ = writeln!(out, "trials: {}", self.trials);
        let _ = writeln!(out, "before: {}", summary_text(&self.before_summary));
        let _ = writeln!(out, "after:  {}", summary_text(&self.after_summary));
        let _ = writeln!(out, "mann-whitney u: {:.3}", self.u_statistic);
        let _ = writeln!(out, "p-value: {:.6}", self.p_value);
        let _ = writeln!(out, "a12: {:.6}", self.a12);
        let _ = writeln!(out, "verdict: {}", self.verdict);
        if self.verdict == BenchVerdict::InsufficientTrials {
            let _ = writeln!(
                out,
                "NOTE: fewer than 20 trials; no statistical verdict is issued."
            );
        }
        for note in &self.notes {
            let _ = writeln!(out, "note: {note}");
        }
        out
    }
}

fn summary_text(summary: &BenchSummary) -> String {
    format!(
        "median {:.3}, IQR [{:.3}, {:.3}], min {:.3}, max {:.3}, n {}",
        summary.median, summary.q1, summary.q3, summary.min, summary.max, summary.n
    )
}

pub fn analyze_bench(
    metric: BenchMetric,
    before: &[f64],
    after: &[f64],
) -> Result<BenchReport, FuzzError> {
    if before.len() != after.len() {
        return Err(FuzzError::Bench {
            reason: format!(
                "before and after must have the same trial count ({} vs {})",
                before.len(),
                after.len()
            ),
        });
    }
    if before.is_empty() {
        return Err(FuzzError::Bench {
            reason: "at least one trial is required".to_owned(),
        });
    }
    let before_summary = BenchSummary::from_samples(before)?;
    let after_summary = BenchSummary::from_samples(after)?;
    let statistics = mann_whitney(before, after)?;

    let verdict = if before.len() < 20 {
        BenchVerdict::InsufficientTrials
    } else if statistics.p_value < 0.05 {
        let after_better = if metric.higher_is_better() {
            statistics.a12 < 0.5
        } else {
            statistics.a12 > 0.5
        };
        if after_better {
            BenchVerdict::AfterBetter
        } else if (statistics.a12 - 0.5).abs() < f64::EPSILON {
            BenchVerdict::NoSignificantDifference
        } else {
            BenchVerdict::BeforeBetter
        }
    } else {
        BenchVerdict::NoSignificantDifference
    };

    Ok(BenchReport {
        metric,
        trials: before.len(),
        before: before.to_vec(),
        after: after.to_vec(),
        before_summary,
        after_summary,
        u_statistic: statistics.u,
        p_value: statistics.p_value,
        a12: statistics.a12,
        verdict,
        notes: vec![
            "median/IQR are reported instead of mean/stddev (Klees et al., CCS 2018).".to_owned(),
            "Mann-Whitney U uses a normal approximation with tie correction.".to_owned(),
            "A12 > 0.5 favors the before arm; A12 < 0.5 favors the after arm for \
             higher-is-better metrics."
                .to_owned(),
            "A verdict is refused below 20 trials (Schloegel et al., S&P 2024).".to_owned(),
        ],
    })
}

pub fn run_bench(options: &BenchOptions) -> Result<BenchReport, FuzzError> {
    if options.trials == 0 {
        return Err(FuzzError::Bench {
            reason: "trials must be greater than zero".to_owned(),
        });
    }
    if options.trial_duration.is_zero() {
        return Err(FuzzError::Bench {
            reason: "trial duration must be greater than zero".to_owned(),
        });
    }
    if options.instances == 0 {
        return Err(FuzzError::Bench {
            reason: "instances must be greater than zero".to_owned(),
        });
    }

    let workspace = tempfile::tempdir().map_err(|source| {
        FuzzError::io("create benchmark workspace", std::env::temp_dir(), source)
    })?;
    let mut before = Vec::with_capacity(options.trials);
    let mut after = Vec::with_capacity(options.trials);

    for trial in 0..options.trials {
        if trial % 2 == 0 {
            before.push(run_arm(
                "before",
                &options.before,
                options,
                workspace.path(),
                trial,
            )?);
            after.push(run_arm(
                "after",
                &options.after,
                options,
                workspace.path(),
                trial,
            )?);
        } else {
            after.push(run_arm(
                "after",
                &options.after,
                options,
                workspace.path(),
                trial,
            )?);
            before.push(run_arm(
                "before",
                &options.before,
                options,
                workspace.path(),
                trial,
            )?);
        }
    }

    analyze_bench(options.metric, &before, &after)
}

fn run_arm(
    label: &str,
    binary: &Path,
    options: &BenchOptions,
    workspace: &Path,
    trial: usize,
) -> Result<f64, FuzzError> {
    let findings = workspace.join(format!("{label}-{trial}"));
    let log_dir = workspace.join(format!("logs-{label}-{trial}"));
    let mut afl = AflOptions::new(binary, &options.seeds, &findings);
    afl.duration = options.trial_duration;
    afl.instances = options.instances;
    afl.env.clone_from(&options.env);
    afl.target_args.clone_from(&options.target_args);
    afl.log_dir = Some(log_dir);
    afl.harvest_crashes = false;

    let run = run_campaign(&afl)?;
    let stats = run.stats.ok_or_else(|| FuzzError::Bench {
        reason: format!("{label} trial {trial} produced no fuzzer stats"),
    })?;
    Ok(match options.metric {
        BenchMetric::ExecsPerSec => stats.execs_per_sec,
        BenchMetric::EdgesFound => stats.edges_found as f64,
    })
}

struct MannWhitney {
    u: f64,
    p_value: f64,
    a12: f64,
}

fn mann_whitney(before: &[f64], after: &[f64]) -> Result<MannWhitney, FuzzError> {
    if before.iter().chain(after).any(|value| !value.is_finite()) {
        return Err(FuzzError::Bench {
            reason: "samples must be finite numbers".to_owned(),
        });
    }
    let n1 = before.len();
    let n2 = after.len();
    if n1 == 0 || n2 == 0 {
        return Err(FuzzError::Bench {
            reason: "both arms need at least one sample".to_owned(),
        });
    }

    let mut combined: Vec<(f64, bool)> = before
        .iter()
        .map(|value| (*value, true))
        .chain(after.iter().map(|value| (*value, false)))
        .collect();
    combined.sort_by(|left, right| left.0.total_cmp(&right.0));

    let total = combined.len();
    let mut ranks = vec![0.0; total];
    let mut tie_sum = 0_i64;
    let mut index = 0_usize;
    while index < total {
        let mut end = index + 1;
        while end < total && combined[end].0.total_cmp(&combined[index].0).is_eq() {
            end += 1;
        }
        let count = end - index;
        let average_rank = f64::midpoint((index + 1) as f64, end as f64);
        for rank in ranks.iter_mut().take(end).skip(index) {
            *rank = average_rank;
        }
        let count_i = count as i64;
        tie_sum += count_i * count_i * count_i - count_i;
        index = end;
    }

    let rank_sum_before: f64 = ranks
        .iter()
        .zip(&combined)
        .filter(|(_, (_, is_before))| *is_before)
        .map(|(rank, _)| *rank)
        .sum();
    let n1_f = n1 as f64;
    let n2_f = n2 as f64;
    let u1 = rank_sum_before - n1_f * (n1_f + 1.0) / 2.0;
    let u2 = n1_f * n2_f - u1;
    let u = u1.min(u2);

    let total_f = total as f64;
    let mean = n1_f * n2_f / 2.0;
    let tie_term = tie_sum as f64 / (total_f * (total_f - 1.0));
    let variance = (n1_f * n2_f / 12.0) * ((total_f + 1.0) - tie_term);
    let sigma = variance.max(0.0).sqrt();
    let p_value = if sigma <= 0.0 || (u - mean).abs() <= f64::EPSILON {
        1.0
    } else {
        let z = ((u - mean).abs() - 0.5).max(0.0) / sigma;
        (2.0 * (1.0 - normal_cdf(z))).clamp(0.0, 1.0)
    };

    let mut greater = 0_usize;
    let mut equal = 0_usize;
    for left in before {
        for right in after {
            if left > right {
                greater += 1;
            } else if left.total_cmp(right).is_eq() {
                equal += 1;
            }
        }
    }
    let a12 = (greater as f64 + 0.5 * equal as f64) / (n1_f * n2_f);

    Ok(MannWhitney { u, p_value, a12 })
}

fn quantile(sorted: &[f64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let q = q.clamp(0.0, 1.0);
    let position = (sorted.len() - 1) as f64 * q;
    let lower = position.floor() as usize;
    let upper = position.ceil() as usize;
    if lower == upper {
        Some(sorted[lower])
    } else {
        let fraction = position - lower as f64;
        Some(sorted[lower] + (sorted[upper] - sorted[lower]) * fraction)
    }
}

fn normal_cdf(z: f64) -> f64 {
    0.5 * (1.0 + erf(z / std::f64::consts::SQRT_2))
}

fn erf(x: f64) -> f64 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let x = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * x);
    let y = 1.0
        - (((((1.061_405_429 * t - 1.453_152_027) * t) + 1.421_413_741) * t - 0.284_496_736) * t
            + 0.254_829_592)
            * t
            * (-x * x).exp();
    sign * y
}

#[cfg(test)]
mod tests {
    #![allow(clippy::float_cmp)]
    use super::*;

    #[test]
    fn summary_uses_linear_quantiles() {
        let summary = BenchSummary::from_samples(&[4.0, 1.0, 3.0, 2.0]).unwrap();
        assert_eq!(summary.n, 4);
        assert_eq!(summary.min, 1.0);
        assert!((summary.q1 - 1.75).abs() < 1e-9);
        assert!((summary.median - 2.5).abs() < 1e-9);
        assert!((summary.q3 - 3.25).abs() < 1e-9);
        assert_eq!(summary.max, 4.0);
        assert!((summary.iqr() - 1.5).abs() < 1e-9);
    }

    #[test]
    fn separated_samples_favor_after() {
        let before: Vec<f64> = (0..25).map(f64::from).collect();
        let after: Vec<f64> = (0..25).map(|value| f64::from(value + 100)).collect();
        let report = analyze_bench(BenchMetric::ExecsPerSec, &before, &after).unwrap();
        assert_eq!(report.verdict, BenchVerdict::AfterBetter);
        assert!(report.p_value < 0.05);
        assert_eq!(report.a12, 0.0);
    }

    #[test]
    fn identical_samples_have_no_difference() {
        let before = vec![10.0; 25];
        let after = vec![10.0; 25];
        let report = analyze_bench(BenchMetric::ExecsPerSec, &before, &after).unwrap();
        assert_eq!(report.verdict, BenchVerdict::NoSignificantDifference);
        assert!((report.a12 - 0.5).abs() < 1e-9);
        assert!((report.p_value - 1.0).abs() < 1e-9);
    }

    #[test]
    fn fewer_than_twenty_trials_refuses_a_verdict() {
        let before = vec![1.0, 2.0, 3.0, 4.0, 5.0];
        let after = vec![100.0, 200.0, 300.0, 400.0, 500.0];
        let report = analyze_bench(BenchMetric::ExecsPerSec, &before, &after).unwrap();
        assert_eq!(report.verdict, BenchVerdict::InsufficientTrials);
        assert!(report.to_text().contains("fewer than 20 trials"));
    }

    #[test]
    fn mismatched_trial_counts_are_rejected() {
        let error = analyze_bench(BenchMetric::ExecsPerSec, &[1.0], &[1.0, 2.0]).unwrap_err();
        assert!(matches!(error, FuzzError::Bench { .. }));
    }

    #[test]
    fn non_finite_samples_are_rejected() {
        let error = analyze_bench(BenchMetric::ExecsPerSec, &[f64::NAN], &[1.0]).unwrap_err();
        assert!(matches!(error, FuzzError::Bench { .. }));
    }

    #[test]
    fn tie_correction_handles_equal_values() {
        let report = analyze_bench(
            BenchMetric::EdgesFound,
            &[1.0, 1.0, 2.0, 2.0, 3.0, 3.0, 4.0, 4.0],
            &[1.0, 1.0, 2.0, 2.0, 3.0, 3.0, 4.0, 4.0],
        )
        .unwrap();
        assert!((report.a12 - 0.5).abs() < 1e-9);
        assert!((report.p_value - 1.0).abs() < 1e-9);
    }
}
