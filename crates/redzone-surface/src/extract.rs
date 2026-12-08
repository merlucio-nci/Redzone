use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use clang::{Clang, Entity, EntityKind, EntityVisitResult, Index};

use crate::callgraph::CallGraph;
use crate::compile_db::{
    CompileCommand, fallback_arguments, find_compile_commands, find_sources, load_compile_commands,
};
use crate::complexity;
use crate::error::SurfaceError;
use crate::model::{CallbackSignature, DiagnosticView, Param, SurfaceOptions};
use crate::signature::{classify_param, post_process_params};

const MAX_TRANSLATION_UNITS: usize = 128;
const MAX_DIAGNOSTICS: usize = 200;
const MAX_TYPE_SNIPPET_CHARS: usize = 1200;

static CLANG_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone)]
pub(crate) struct FunctionRecord {
    pub name: String,
    pub file: PathBuf,
    pub line: u32,
    pub column: u32,
    pub signature: String,
    pub return_type: String,
    pub return_canonical: String,
    pub params: Vec<Param>,
    pub callback: Option<CallbackSignature>,
    pub opaque_type: Option<String>,
    pub complexity: u32,
    pub callees: BTreeSet<String>,
    pub direct_sinks: u32,
    pub is_definition: bool,
    pub end_line: u32,
}

pub(crate) struct Extraction {
    pub functions: Vec<FunctionRecord>,
    pub diagnostics: Vec<DiagnosticView>,
    pub compile_commands: Option<PathBuf>,
    pub parse_failures: usize,
    pub public_header: Option<PathBuf>,
    pub public_functions: BTreeSet<String>,
    pub call_graph: CallGraph,
    pub type_snippets: BTreeMap<String, String>,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn extract(options: &SurfaceOptions) -> Result<Extraction, SurfaceError> {
    let root = std::fs::canonicalize(&options.root)
        .map_err(|source| SurfaceError::io("canonicalize surface root", &options.root, source))?;
    let public_header = options
        .public_header
        .as_ref()
        .map(|path| {
            std::fs::canonicalize(path)
                .map_err(|source| SurfaceError::io("canonicalize public header", path, source))
        })
        .transpose()?;
    let public_headers = public_header
        .as_deref()
        .map(|header| crate::headers::public_header_closure(&root, header));
    let compile_commands = find_compile_commands(&root, options.compile_commands.as_deref());
    let files = if let Some(path) = &compile_commands {
        let commands = load_compile_commands(path)?;
        if commands.is_empty() {
            return Err(SurfaceError::NoSourceFiles { path: root.clone() });
        }
        commands
    } else {
        let sources = find_sources(&root)?;
        if sources.is_empty() {
            return Err(SurfaceError::NoSourceFiles { path: root.clone() });
        }
        sources
            .into_iter()
            .take(MAX_TRANSLATION_UNITS)
            .map(|file| CompileCommand {
                arguments: fallback_arguments(&root, &file, &options.include_dirs),
                directory: root.clone(),
                file,
            })
            .collect()
    };

    let _lock = CLANG_LOCK.lock().map_err(|_| SurfaceError::Clang {
        path: options.root.clone(),
        reason: "the libclang lock was poisoned".to_owned(),
    })?;
    let clang = Clang::new().map_err(|reason| SurfaceError::Clang {
        path: options.root.clone(),
        reason: format!("libclang could not be loaded: {reason}"),
    })?;
    let index = Index::new(&clang, false, false);

    let mut functions = BTreeMap::new();
    let mut public_functions = BTreeSet::new();
    let mut diagnostics = Vec::new();
    let mut type_snippets = BTreeMap::new();
    let mut parse_failures = 0_usize;

    for command in files.iter().take(MAX_TRANSLATION_UNITS) {
        let mut parser = index.parser(&command.file);
        let mut args = Vec::with_capacity(command.arguments.len() + 2);
        args.push("-working-directory".to_owned());
        args.push(command.directory.to_string_lossy().into_owned());
        args.extend(command.arguments.iter().cloned());
        parser.arguments(&args);
        let tu = match parser.parse() {
            Ok(tu) => tu,
            Err(error) => {
                parse_failures += 1;
                diagnostics.push(DiagnosticView {
                    severity: "Fatal".to_owned(),
                    message: format!("{error:?}"),
                    file: Some(command.file.clone()),
                    line: 0,
                    column: 0,
                });
                continue;
            }
        };
        for diagnostic in tu.get_diagnostics() {
            if diagnostics.len() >= MAX_DIAGNOSTICS {
                break;
            }
            let location = diagnostic.get_location().get_file_location();
            diagnostics.push(DiagnosticView {
                severity: format!("{:?}", diagnostic.get_severity()),
                message: diagnostic.get_text(),
                file: location.file.map(|file| file.get_path()),
                line: location.line,
                column: location.column,
            });
        }
        collect_functions(
            &tu.get_entity(),
            &mut functions,
            &mut public_functions,
            &root,
            public_headers.as_ref(),
            options.include_tests,
            &mut type_snippets,
        );
    }

    let call_graph = build_call_graph(&functions);
    Ok(Extraction {
        functions: functions.into_values().collect(),
        diagnostics,
        compile_commands,
        parse_failures,
        public_header,
        public_functions,
        call_graph,
        type_snippets,
    })
}

fn build_call_graph(functions: &BTreeMap<String, FunctionRecord>) -> CallGraph {
    let mut edges = BTreeMap::new();
    let mut local_complexity = BTreeMap::new();
    let mut local_sinks = BTreeMap::new();
    for function in functions.values().filter(|function| function.is_definition) {
        edges.insert(function.name.clone(), function.callees.clone());
        local_complexity.insert(function.name.clone(), function.complexity);
        local_sinks.insert(function.name.clone(), function.direct_sinks);
    }
    CallGraph {
        edges,
        local_complexity,
        local_sinks,
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_functions(
    entity: &Entity<'_>,
    functions: &mut BTreeMap<String, FunctionRecord>,
    public_functions: &mut BTreeSet<String>,
    root: &Path,
    public_headers: Option<&BTreeSet<PathBuf>>,
    include_tests: bool,
    type_snippets: &mut BTreeMap<String, String>,
) {
    entity.visit_children(|child, _| {
        let kind = child.get_kind();
        let child_file = child
            .get_location()
            .and_then(|location| location.get_file_location().file)
            .map(|file| file.get_path());
        if let (Some(headers), Some(file)) = (public_headers, child_file.as_ref())
            && headers.contains(file)
        {
            if kind == EntityKind::FunctionDecl
                && let Some(name) = child.get_name()
            {
                public_functions.insert(name);
            }
            if matches!(
                kind,
                EntityKind::StructDecl | EntityKind::TypedefDecl | EntityKind::EnumDecl
            ) && let Some(name) = child.get_name()
                && let Some(range) = child.get_range()
            {
                let text = range
                    .tokenize()
                    .iter()
                    .map(clang::token::Token::get_spelling)
                    .collect::<Vec<_>>()
                    .join(" ");
                if !text.is_empty() {
                    type_snippets
                        .entry(name)
                        .or_insert_with(|| text.chars().take(MAX_TYPE_SNIPPET_CHARS).collect());
                }
            }
        }
        if kind == EntityKind::FunctionDecl
            && let Some(record) = function_record(&child, root, include_tests)
        {
            let key = record.name.clone();
            match functions.get(&key) {
                Some(existing) if existing.is_definition && !record.is_definition => {}
                _ => {
                    functions.insert(key, record);
                }
            }
        }
        collect_functions(
            &child,
            functions,
            public_functions,
            root,
            public_headers,
            include_tests,
            type_snippets,
        );
        EntityVisitResult::Continue
    });
}

fn function_record(
    entity: &Entity<'_>,
    root: &Path,
    include_tests: bool,
) -> Option<FunctionRecord> {
    let name = entity.get_name()?;
    if name == "main" || name == "LLVMFuzzerTestOneInput" || name.starts_with("__") {
        return None;
    }
    let location = entity.get_location()?.get_file_location();
    let file = location.file?.get_path();
    if !file.starts_with(root) {
        return None;
    }
    if !include_tests && is_test_or_example_path(&file, root) {
        return None;
    }
    let ty = entity.get_type()?;
    let return_type = entity.get_result_type()?;
    let return_canonical = return_type.get_canonical_type().get_display_name();
    let mut params = Vec::new();
    let mut callback = None;
    let mut opaque_type = None;
    for argument in entity.get_arguments().unwrap_or_default() {
        let Some(info) = classify_param(&argument) else {
            continue;
        };
        params.push(info.param);
        if callback.is_none() {
            callback = info.callback;
        }
        if opaque_type.is_none() {
            opaque_type = info.opaque_type;
        }
    }
    post_process_params(&mut params);
    let is_definition = entity.is_definition();
    let (complexity, callees, direct_sinks) = if is_definition {
        let metrics = complexity::measure_details(entity);
        (metrics.complexity, metrics.callees, metrics.direct_sinks)
    } else {
        (0, BTreeSet::new(), 0)
    };
    let end_line = entity.get_range().map_or(location.line, |range| {
        range.get_end().get_file_location().line
    });
    Some(FunctionRecord {
        name,
        file,
        line: location.line,
        column: location.column,
        signature: ty.get_display_name(),
        return_type: return_type.get_display_name(),
        return_canonical,
        params,
        callback,
        opaque_type,
        complexity,
        callees,
        direct_sinks,
        is_definition,
        end_line,
    })
}

pub(crate) fn is_test_or_example_path(path: &Path, root: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let file_name = relative
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if file_name.starts_with("test_")
        || [".c", ".cc", ".cpp", ".cxx", ".c++"]
            .iter()
            .any(|extension| file_name.ends_with(&format!("_test{extension}")))
    {
        return true;
    }
    relative.parent().is_some_and(|parent| {
        parent.components().any(|component| {
            matches!(
                component
                    .as_os_str()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .as_str(),
                "test"
                    | "tests"
                    | "testing"
                    | "example"
                    | "examples"
                    | "fuzz"
                    | "fuzzers"
                    | "bench"
                    | "benchmarks"
                    | "samples"
            )
        })
    })
}

pub(crate) fn has_blocking_diagnostic(diagnostics: &[DiagnosticView]) -> bool {
    diagnostics
        .iter()
        .any(|diagnostic| matches!(diagnostic.severity.as_str(), "Error" | "Fatal"))
}
