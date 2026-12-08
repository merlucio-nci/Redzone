use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::callgraph::CallGraph;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryShape {
    DirectBuffer,

    CallbackDriven,

    OpaqueContext,

    Unsupported,
}

impl EntryShape {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectBuffer => "direct-buffer",
            Self::CallbackDriven => "callback-driven",
            Self::OpaqueContext => "opaque-context",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    UnsizedTextParam,

    UnsupportedShape,

    NoProducer,

    ProducerNeedsInput,

    NoConsumer,

    CallbackSignatureUnsupported,

    NotInPublicHeader,

    NoEntryPoints,
}

impl Refusal {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsizedTextParam => "UnsizedTextParam",
            Self::UnsupportedShape => "UnsupportedShape",
            Self::NoProducer => "NoProducer",
            Self::ProducerNeedsInput => "ProducerNeedsInput",
            Self::NoConsumer => "NoConsumer",
            Self::CallbackSignatureUnsupported => "CallbackSignatureUnsupported",
            Self::NotInPublicHeader => "NotInPublicHeader",
            Self::NoEntryPoints => "NoEntryPoints",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamKind {
    Buffer,

    InputText,

    Length,

    Integer,

    OutputPointer,

    OutputLength,

    OpaqueHandle,

    Callback,

    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,

    pub type_name: String,

    pub canonical: String,

    pub kind: ParamKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackSignature {
    pub return_type: String,

    pub params: Vec<Param>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackInfo {
    pub param_index: usize,

    pub signature: String,

    pub callback: CallbackSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Producer {
    pub name: String,

    pub file: PathBuf,

    pub line: u32,

    pub signature: String,

    pub params: Vec<Param>,

    pub score: u32,

    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cleanup {
    pub name: String,

    pub file: PathBuf,

    pub line: u32,

    pub signature: String,

    pub params: Vec<Param>,

    pub score: u32,

    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuxProducer {
    pub handle_type: String,

    pub producer: Producer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumerInfo {
    pub name: String,

    pub file: PathBuf,

    pub line: u32,

    pub signature: String,

    pub params: Vec<Param>,

    pub complexity: u32,

    pub score: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntryPoint {
    pub name: String,

    pub file: PathBuf,

    pub line: u32,

    pub column: u32,

    pub signature: String,

    pub return_type: String,

    pub shape: EntryShape,

    pub params: Vec<Param>,

    pub opaque_type: Option<String>,

    pub producer: Option<Producer>,

    pub cleanup: Option<Cleanup>,

    pub return_cleanup: Option<Cleanup>,

    pub output_cleanup: Option<Cleanup>,

    pub aux_producers: Vec<AuxProducer>,

    pub callback: Option<CallbackInfo>,

    pub consumer: Option<ConsumerInfo>,

    pub complexity: u32,

    pub score: f64,

    pub rank: usize,

    pub refusal: Option<Refusal>,

    pub public: bool,

    pub git_diff_boost: bool,

    #[serde(default)]
    pub transitive_complexity: f64,

    #[serde(default)]
    pub reachable_functions: usize,

    #[serde(default)]
    pub reachable_sinks: u32,

    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticView {
    pub severity: String,

    pub message: String,

    pub file: Option<PathBuf>,

    pub line: u32,

    pub column: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceNoticeCode {
    MissingCompileCommands,

    CompileDiagnostics,

    NoSourceFiles,

    NoEntryPoints,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceNotice {
    pub code: SurfaceNoticeCode,

    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceOptions {
    pub root: PathBuf,

    pub compile_commands: Option<PathBuf>,

    pub git_diff: Option<String>,

    pub include_dirs: Vec<PathBuf>,

    pub public_header: Option<PathBuf>,

    pub include_tests: bool,

    pub cache: Option<PathBuf>,
}

impl SurfaceOptions {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            compile_commands: None,
            git_diff: None,
            include_dirs: Vec::new(),
            public_header: None,
            include_tests: false,
            cache: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfaceReport {
    pub entries: Vec<EntryPoint>,

    pub diagnostics: Vec<DiagnosticView>,

    pub compile_commands: Option<PathBuf>,

    pub trusted: bool,

    pub public_header: Option<PathBuf>,

    pub public_functions: Vec<String>,

    pub notices: Vec<SurfaceNotice>,

    #[serde(default)]
    pub call_graph: CallGraph,

    #[serde(default)]
    pub type_snippets: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankEval {
    pub k: usize,

    pub found: Vec<String>,

    pub missed: Vec<String>,

    pub precision: f64,

    pub recall: f64,
}
