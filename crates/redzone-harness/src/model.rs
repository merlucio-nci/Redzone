use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessSource {
    pub source: String,

    pub header: PathBuf,

    pub entry: String,

    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessOptions {
    pub header: PathBuf,

    pub include_dirs: Vec<PathBuf>,

    pub cleanup: Option<String>,

    pub jmpbuf: Option<String>,
}

impl HarnessOptions {
    #[must_use]
    pub fn new(header: impl Into<PathBuf>) -> Self {
        Self {
            header: header.into(),
            include_dirs: Vec::new(),
            cleanup: None,
            jmpbuf: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessCompileOptions {
    pub compiler: PathBuf,

    pub driver: PathBuf,

    pub output: PathBuf,

    pub include_dirs: Vec<PathBuf>,

    pub libraries: Vec<PathBuf>,

    pub library_dirs: Vec<PathBuf>,

    pub extra_flags: Vec<String>,
}

impl HarnessCompileOptions {
    #[must_use]
    pub fn new(output: impl Into<PathBuf>) -> Self {
        Self {
            compiler: PathBuf::from("afl-clang-lto"),
            driver: PathBuf::from("/usr/lib/afl/libAFLDriver.a"),
            output: output.into(),
            include_dirs: Vec::new(),
            libraries: Vec::new(),
            library_dirs: Vec::new(),
            extra_flags: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleOptions {
    pub seeds: PathBuf,

    pub timeout: Duration,

    pub afl_showmap: PathBuf,

    pub env: Vec<(String, String)>,

    pub check_stability: bool,
}

impl OracleOptions {
    #[must_use]
    pub fn new(seeds: impl Into<PathBuf>) -> Self {
        Self {
            seeds: seeds.into(),
            timeout: Duration::from_secs(10),
            afl_showmap: PathBuf::from("afl-showmap"),
            env: vec![
                (
                    "ASAN_OPTIONS".to_owned(),
                    "detect_leaks=0:abort_on_error=1:symbolize=1".to_owned(),
                ),
                (
                    "UBSAN_OPTIONS".to_owned(),
                    "print_stacktrace=1:halt_on_error=1".to_owned(),
                ),
            ],
            check_stability: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleResult {
    pub name: String,

    pub passed: bool,

    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeedState {
    Valid,

    Crash,

    Timeout,

    CoverageError,
}

impl SeedState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Crash => "crash",
            Self::Timeout => "timeout",
            Self::CoverageError => "coverage_error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedStatus {
    pub path: String,

    pub state: SeedState,

    pub detail: String,

    pub edges: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub passed: bool,

    pub oracles: Vec<OracleResult>,

    pub coverage: Vec<(String, usize)>,

    pub baseline_edges: usize,

    pub seed_status: Vec<SeedStatus>,
}
