#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
pub const DEFAULT_AFL_MAP_SIZE: &str = "4194304";

#[must_use]
pub(crate) fn with_afl_env(env: &[(String, String)]) -> Vec<(String, String)> {
    if env.iter().any(|(key, _)| key == "AFL_MAP_SIZE")
        || std::env::var_os("AFL_MAP_SIZE").is_some()
    {
        return env.to_vec();
    }
    let mut merged = env.to_vec();
    merged.push(("AFL_MAP_SIZE".to_owned(), DEFAULT_AFL_MAP_SIZE.to_owned()));
    merged
}

pub mod bench;
pub mod corpus;
pub mod dictionary;
pub mod error;
pub mod hangs;
pub mod minimize;
pub mod plot;
pub mod runner;
pub mod stats;

pub use bench::{
    BenchMetric, BenchOptions, BenchReport, BenchSummary, BenchVerdict, analyze_bench, run_bench,
};
pub use corpus::{CminOptions, CminOutcome, cmin};
pub use dictionary::{
    DEFAULT_DICTIONARY_ROOT, DictionarySelection, MAX_DICTIONARIES, SeedFormat, detect_formats,
    select_dictionaries,
};
pub use error::FuzzError;
pub use hangs::{
    DEFAULT_HANG_TIMEOUT_MS, DEFAULT_MAX_HANGS, HangGroup, HangInput, hang_files, triage_hangs,
};
pub use minimize::{
    MinimizeVerification, TminOptions, TminOutcome, minimize_and_verify, minimize_input,
};
pub use plot::{CoverageCurve, CoverageNotice, PlotPoint, load_coverage, parse_plot_data};
pub use runner::{
    AflOptions, CampaignRun, HarvestedCrash, InstanceRole, MAX_REPORT_BYTES, PowerSchedule,
    ReplayOptions, harvest, replay_input, run_campaign,
};
pub use stats::{CombinedStats, FuzzerStats, collect_stats, combine_stats, parse_fuzzer_stats};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_map_size_is_large_enough_for_lto() {
        assert_eq!(DEFAULT_AFL_MAP_SIZE, "4194304");
    }

    #[test]
    fn explicit_map_size_is_not_duplicated() {
        let env = vec![("AFL_MAP_SIZE".to_owned(), "65536".to_owned())];
        let merged = with_afl_env(&env);
        assert_eq!(
            merged
                .iter()
                .filter(|(key, _)| key == "AFL_MAP_SIZE")
                .count(),
            1
        );
        assert_eq!(merged[0].1, "65536");
    }
}
