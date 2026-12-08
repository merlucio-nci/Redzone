use std::path::PathBuf;

use redzone_ingest::BuildSystem;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildPassKind {
    Asan,

    Cmplog,

    Native,
}

impl BuildPassKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asan => "asan",
            Self::Cmplog => "cmplog",
            Self::Native => "native",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPass {
    pub kind: BuildPassKind,

    pub build_dir: PathBuf,

    pub artifacts: Vec<PathBuf>,

    pub compile_commands: Option<PathBuf>,

    pub logs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildResult {
    pub source_root: PathBuf,

    pub work_dir: PathBuf,

    pub build_system: BuildSystem,

    pub asan: BuildPass,

    pub cmplog: BuildPass,

    pub native: Option<BuildPass>,

    pub manifest_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOptions {
    pub source_root: PathBuf,

    pub work_dir: PathBuf,

    pub build_system: BuildSystem,

    pub target: Option<String>,

    pub jobs: usize,

    pub extra_env: Vec<(String, String)>,

    pub sanitize_exclusions: Vec<String>,

    pub with_native: bool,

    pub value_profile: bool,

    pub auto_dict: bool,
}

impl BuildOptions {
    #[must_use]
    pub fn new(
        source_root: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
        build_system: BuildSystem,
    ) -> Self {
        let jobs = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .max(1);
        Self {
            source_root: source_root.into(),
            work_dir: work_dir.into(),
            build_system,
            target: None,
            jobs,
            extra_env: Vec::new(),
            sanitize_exclusions: Vec::new(),
            with_native: false,
            value_profile: false,
            auto_dict: true,
        }
    }
}
