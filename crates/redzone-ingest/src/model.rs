use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BuildSystem {
    Cmake,

    Autotools,

    Meson,

    Make,

    Unknown,
}

impl BuildSystem {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cmake => "cmake",
            Self::Autotools => "autotools",
            Self::Meson => "meson",
            Self::Make => "make",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for BuildSystem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub primary: BuildSystem,

    pub candidates: Vec<BuildSystem>,

    pub evidence: Vec<String>,
}

impl Detection {
    #[must_use]
    pub fn is_known(&self) -> bool {
        self.primary != BuildSystem::Unknown
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceSpec {
    Local(PathBuf),

    Git {
        url: String,

        reference: Option<String>,
    },
}

impl SourceSpec {
    #[must_use]
    pub fn local(path: impl Into<PathBuf>) -> Self {
        Self::Local(path.into())
    }

    #[must_use]
    pub fn git(url: impl Into<String>) -> Self {
        Self::Git {
            url: url.into(),
            reference: None,
        }
    }

    #[must_use]
    pub fn from_input(input: &str) -> Self {
        let looks_remote = input.starts_with("http://")
            || input.starts_with("https://")
            || input.starts_with("ssh://")
            || input.starts_with("git://")
            || input.starts_with("file://")
            || input.starts_with("git@");
        let path = PathBuf::from(input);
        if !looks_remote || path.exists() {
            Self::Local(path)
        } else {
            Self::Git {
                url: input.to_owned(),
                reference: None,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestOptions {
    pub source: SourceSpec,

    pub work_dir: PathBuf,

    pub name: Option<String>,
}

impl IngestOptions {
    #[must_use]
    pub fn new(source: SourceSpec, work_dir: impl Into<PathBuf>) -> Self {
        Self {
            source,
            work_dir: work_dir.into(),
            name: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestedSource {
    pub root: PathBuf,

    pub source: SourceSpec,

    pub detection: Detection,

    pub git_commit: Option<String>,

    pub git_origin: Option<String>,
}

impl IngestedSource {
    #[must_use]
    pub fn build_system(&self) -> BuildSystem {
        self.detection.primary
    }
}
