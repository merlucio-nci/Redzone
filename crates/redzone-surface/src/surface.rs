#![allow(clippy::cast_precision_loss)]
use std::collections::BTreeSet;

use crate::cache;
use crate::callgraph::{CallGraph, TransitiveMetrics};
use crate::error::SurfaceError;
use crate::extract::{Extraction, FunctionRecord, extract, has_blocking_diagnostic};
use crate::git_diff::GitDiff;
use crate::model::{
    AuxProducer, CallbackInfo, Cleanup, EntryPoint, EntryShape, Param, ParamKind, Producer,
    RankEval, Refusal, SurfaceNotice, SurfaceNoticeCode, SurfaceOptions, SurfaceReport,
};

const SHAPE_WEIGHT_DIRECT: f64 = 100.0;
const SHAPE_WEIGHT_CALLBACK: f64 = 90.0;
const SHAPE_WEIGHT_OPAQUE: f64 = 70.0;
const REFUSAL_PENALTY: f64 = 500.0;
const GIT_DIFF_BOOST: f64 = 30.0;
const GIT_DIFF_TRANSITIVE_BOOST: f64 = 20.0;

pub fn analyze(options: &SurfaceOptions) -> Result<SurfaceReport, SurfaceError> {
    let cache_key = options.cache.as_ref().map(|_| cache::cache_key(options));
    if let (Some(path), Some(key)) = (&options.cache, cache_key.as_deref())
        && let Some(report) = cache::load(path, key)?
    {
        return Ok(report);
    }
    let extraction = extract(options)?;
    let git_diff = options
        .git_diff
        .as_deref()
        .map(|range| GitDiff::from_range(&options.root, range))
        .transpose()?;
    let report = analyze_extraction(&extraction, git_diff.as_ref());
    if let (Some(path), Some(key)) = (&options.cache, cache_key.as_deref()) {
        cache::store(path, key, &report)?;
    }
    Ok(report)
}

fn analyze_extraction(extraction: &Extraction, git_diff: Option<&GitDiff>) -> SurfaceReport {
    let public = extraction
        .public_header
        .as_ref()
        .map(|_| &extraction.public_functions);
    let diff_targets: BTreeSet<String> = git_diff.map_or_else(BTreeSet::new, |diff| {
        extraction
            .functions
            .iter()
            .filter(|function| diff.touches_range(&function.file, function.line, function.end_line))
            .map(|function| function.name.clone())
            .collect()
    });
    let reachable_callers = if diff_targets.is_empty() {
        BTreeSet::new()
    } else {
        extraction.call_graph.callers_reaching(&diff_targets, 8)
    };
    let mut entries = Vec::new();
    for function in &extraction.functions {
        let direct_boost = diff_targets.contains(&function.name);
        let transitive_boost = !direct_boost && reachable_callers.contains(&function.name);
        entries.push(build_entry(
            function,
            &extraction.functions,
            public,
            &extraction.call_graph,
            direct_boost,
            transitive_boost,
        ));
    }
    entries.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.name.cmp(&right.name))
    });
    for (index, entry) in entries.iter_mut().enumerate() {
        entry.rank = index + 1;
    }

    let blocking =
        has_blocking_diagnostic(&extraction.diagnostics) || extraction.parse_failures > 0;
    let trusted = extraction.compile_commands.is_some() && !blocking;
    let mut notices = Vec::new();
    if extraction.compile_commands.is_none() {
        notices.push(SurfaceNotice {
            code: SurfaceNoticeCode::MissingCompileCommands,
            message: "No compile_commands.json was found; parsing with fallback include flags. \
                      Generate it with `redzone build` for trusted type resolution."
                .to_owned(),
        });
    }
    if blocking {
        notices.push(SurfaceNotice {
            code: SurfaceNoticeCode::CompileDiagnostics,
            message: format!(
                "{} error/fatal diagnostic(s) or parse failure(s) invalidate trust; fix the build \
                 flags before relying on this ranking.",
                extraction.diagnostics.len()
            ),
        });
    }
    if entries.is_empty() {
        notices.push(SurfaceNotice {
            code: SurfaceNoticeCode::NoEntryPoints,
            message: "No function entry points were found. Check the compile database and \
                      include paths."
                .to_owned(),
        });
    }

    SurfaceReport {
        entries,
        diagnostics: extraction.diagnostics.clone(),
        compile_commands: extraction.compile_commands.clone(),
        trusted,
        public_header: extraction.public_header.clone(),
        public_functions: extraction.public_functions.iter().cloned().collect(),
        notices,
        call_graph: extraction.call_graph.clone(),
        type_snippets: extraction.type_snippets.clone(),
    }
}

fn build_entry(
    function: &FunctionRecord,
    functions: &[FunctionRecord],
    public: Option<&BTreeSet<String>>,
    call_graph: &CallGraph,
    direct_boost: bool,
    transitive_boost: bool,
) -> EntryPoint {
    let is_public = public.is_none_or(|names| names.contains(&function.name));
    let lower_name = function.name.to_ascii_lowercase();
    let (shape, mut refusal) = classify_shape(function);

    let producer = function
        .opaque_type
        .as_ref()
        .and_then(|opaque| find_producer(function, functions, opaque, public));
    let cleanup = function
        .opaque_type
        .as_ref()
        .and_then(|opaque| find_cleanup(function, functions, opaque, public));
    let consumer = function
        .opaque_type
        .as_ref()
        .and_then(|opaque| find_consumer(function, functions, opaque, public));
    let return_cleanup = find_return_cleanup(function, functions, public);
    let output_cleanup = find_output_cleanup(function, functions, public);
    let callback = callback_info(function);
    let aux_producers = resolve_aux_producers(function, consumer.as_ref(), functions, public);

    if shape == EntryShape::CallbackDriven {
        if callback.is_none() {
            refusal = Some(Refusal::CallbackSignatureUnsupported);
        } else if producer.is_none() {
            refusal = Some(Refusal::NoProducer);
        } else if consumer.is_none() {
            refusal = Some(Refusal::NoConsumer);
        }
    }
    if shape == EntryShape::OpaqueContext && producer.is_none() {
        refusal = Some(Refusal::NoProducer);
    }
    if !is_public {
        refusal = Some(Refusal::NotInPublicHeader);
    }
    if refusal.is_none() {
        refusal = harnessability_refusal(shape, function, producer.as_ref());
    }

    let metrics = call_graph.transitive_metrics(&function.name, 8);
    let reasons = reasons_for(
        shape,
        function,
        producer.as_ref(),
        consumer.as_ref(),
        direct_boost,
        transitive_boost,
        metrics,
        refusal,
    );

    let score = score_for(
        shape,
        metrics,
        &function.params,
        &lower_name,
        direct_boost,
        transitive_boost,
        refusal,
    );

    EntryPoint {
        name: function.name.clone(),
        file: function.file.clone(),
        line: function.line,
        column: function.column,
        signature: function.signature.clone(),
        return_type: function.return_type.clone(),
        shape,
        params: function.params.clone(),
        opaque_type: function.opaque_type.clone(),
        producer,
        cleanup,
        return_cleanup,
        output_cleanup,
        aux_producers,
        callback,
        consumer,
        complexity: function.complexity,
        score,
        rank: 0,
        refusal,
        public: is_public,
        git_diff_boost: direct_boost,
        transitive_complexity: metrics.transitive_complexity,
        reachable_functions: metrics.reachable_functions,
        reachable_sinks: metrics.reachable_sinks,
        reasons,
    }
}

fn harnessability_refusal(
    shape: EntryShape,
    function: &FunctionRecord,
    producer: Option<&Producer>,
) -> Option<Refusal> {
    let data_params = function
        .params
        .iter()
        .filter(|param| {
            matches!(
                param.kind,
                ParamKind::Buffer
                    | ParamKind::InputText
                    | ParamKind::Length
                    | ParamKind::OutputPointer
                    | ParamKind::OutputLength
            )
        })
        .count();
    let input_params = function
        .params
        .iter()
        .filter(|param| matches!(param.kind, ParamKind::Buffer | ParamKind::InputText))
        .count();
    let callback_params = function
        .params
        .iter()
        .filter(|param| param.kind == ParamKind::Callback)
        .count();
    let other_params = function
        .params
        .iter()
        .filter(|param| matches!(param.kind, ParamKind::Callback | ParamKind::Other))
        .count();
    let producer_needs_input = producer.is_some_and(|producer| {
        producer
            .params
            .iter()
            .any(|param| matches!(param.kind, ParamKind::Buffer | ParamKind::InputText))
    });
    if matches!(shape, EntryShape::DirectBuffer | EntryShape::OpaqueContext)
        && (data_params == 0 || input_params == 0)
    {
        Some(Refusal::UnsupportedShape)
    } else if shape == EntryShape::OpaqueContext && producer_needs_input {
        Some(Refusal::ProducerNeedsInput)
    } else if shape != EntryShape::CallbackDriven && callback_params > 0 {
        Some(Refusal::CallbackSignatureUnsupported)
    } else if shape != EntryShape::CallbackDriven && other_params > 2 {
        Some(Refusal::UnsupportedShape)
    } else {
        None
    }
}

fn find_cleanup(
    function: &FunctionRecord,
    functions: &[FunctionRecord],
    opaque_type: &str,
    public: Option<&BTreeSet<String>>,
) -> Option<Cleanup> {
    let suffixes = ["_free", "_unref", "_destroy", "_close", "_release"];
    functions
        .iter()
        .filter(|candidate| candidate.name != function.name)
        .filter(|candidate| public.is_none_or(|names| names.contains(&candidate.name)))
        .filter(|candidate| candidate.params.len() == 1)
        .filter(|candidate| candidate.params[0].kind == ParamKind::OpaqueHandle)
        .filter(|candidate| handle_matches(&candidate.params[0].canonical, opaque_type))
        .filter(|candidate| !conflicting_direction(&function.name, &candidate.name))
        .filter_map(|candidate| {
            let lower = candidate.name.to_ascii_lowercase();
            let mut suffix_score = suffixes
                .iter()
                .position(|suffix| lower.ends_with(suffix))
                .map_or(0, |index| {
                    20_u32.saturating_sub(u32::try_from(index).unwrap_or(u32::MAX))
                });
            if suffix_score == 0
                && ["delete", "destroy", "free", "unref", "release", "close"]
                    .iter()
                    .any(|needle| lower.contains(needle))
            {
                suffix_score = 12;
            }
            (suffix_score > 0).then(|| Cleanup {
                name: candidate.name.clone(),
                file: candidate.file.clone(),
                line: candidate.line,
                signature: candidate.signature.clone(),
                params: candidate.params.clone(),
                score: suffix_score,
                reason: "same handle type, name ends with a cleanup suffix".to_owned(),
            })
        })
        .max_by_key(|cleanup| cleanup.score)
}

fn find_return_cleanup(
    function: &FunctionRecord,
    functions: &[FunctionRecord],
    public: Option<&BTreeSet<String>>,
) -> Option<Cleanup> {
    if function.return_canonical == "void" || function.return_canonical.is_empty() {
        return None;
    }
    let suffixes = ["_free", "_destroy", "_release", "_unref", "_close"];
    functions
        .iter()
        .filter(|candidate| candidate.name != function.name)
        .filter(|candidate| public.is_none_or(|names| names.contains(&candidate.name)))
        .filter(|candidate| candidate.params.len() == 1)
        .filter(|candidate| {
            handle_matches(&candidate.params[0].canonical, &function.return_canonical)
        })
        .filter_map(|candidate| {
            let lower = candidate.name.to_ascii_lowercase();
            let suffix = suffixes
                .iter()
                .position(|suffix| lower.ends_with(suffix))
                .or_else(|| {
                    (lower.starts_with("free") || lower.starts_with("xmlfree"))
                        .then_some(suffixes.len())
                })?;
            Some(Cleanup {
                name: candidate.name.clone(),
                file: candidate.file.clone(),
                line: candidate.line,
                signature: candidate.signature.clone(),
                params: candidate.params.clone(),
                score: 30_u32.saturating_sub(u32::try_from(suffix).unwrap_or(0)),
                reason: "frees the pointer returned by the entry point".to_owned(),
            })
        })
        .max_by_key(|cleanup| cleanup.score)
}

fn find_output_cleanup(
    function: &FunctionRecord,
    functions: &[FunctionRecord],
    public: Option<&BTreeSet<String>>,
) -> Option<Cleanup> {
    let outputs: Vec<&crate::model::Param> = function
        .params
        .iter()
        .filter(|param| {
            matches!(
                param.kind,
                ParamKind::OutputPointer | ParamKind::OutputLength
            )
        })
        .collect();
    if outputs.is_empty() {
        return None;
    }
    let suffixes = ["_free", "_destroy", "_release"];
    functions
        .iter()
        .filter(|candidate| candidate.name != function.name)
        .filter(|candidate| public.is_none_or(|names| names.contains(&candidate.name)))
        .filter(|candidate| candidate.params.len() == outputs.len())
        .filter(|candidate| {
            candidate
                .params
                .iter()
                .zip(&outputs)
                .all(|(left, right)| match right.kind {
                    ParamKind::OutputPointer => left.kind == ParamKind::OutputPointer,
                    ParamKind::OutputLength => {
                        matches!(left.kind, ParamKind::Length | ParamKind::OutputLength)
                    }
                    _ => false,
                })
        })
        .filter(|candidate| {
            let lower = candidate.name.to_ascii_lowercase();
            suffixes.iter().any(|suffix| lower.ends_with(suffix))
        })
        .filter_map(|candidate| {
            let common = common_prefix(function.name.as_str(), candidate.name.as_str());
            (common >= 12).then(|| Cleanup {
                name: candidate.name.clone(),
                file: candidate.file.clone(),
                line: candidate.line,
                signature: candidate.signature.clone(),
                params: candidate.params.clone(),
                score: u32::try_from(common).unwrap_or(u32::MAX),
                reason: "matching output-parameter cleanup".to_owned(),
            })
        })
        .max_by_key(|cleanup| cleanup.score)
}

fn common_prefix(left: &str, right: &str) -> usize {
    left.chars()
        .zip(right.chars())
        .take_while(|(left, right)| left == right)
        .count()
}

fn conflicting_direction(context: &str, candidate: &str) -> bool {
    let context = context.to_ascii_lowercase();
    let candidate = candidate.to_ascii_lowercase();
    (context.contains("read") && candidate.contains("write"))
        || (context.contains("write") && candidate.contains("read"))
}

fn callback_info(function: &FunctionRecord) -> Option<CallbackInfo> {
    function.callback.clone().map(|callback| CallbackInfo {
        param_index: function
            .params
            .iter()
            .position(|param| param.kind == ParamKind::Callback)
            .unwrap_or(0),
        signature: function.signature.clone(),
        callback,
    })
}

#[allow(clippy::too_many_arguments)]
fn reasons_for(
    shape: EntryShape,
    function: &FunctionRecord,
    producer: Option<&Producer>,
    consumer: Option<&crate::model::ConsumerInfo>,
    direct_boost: bool,
    transitive_boost: bool,
    metrics: TransitiveMetrics,
    refusal: Option<Refusal>,
) -> Vec<String> {
    let mut reasons = vec![format!("shape={}", shape.as_str())];
    if function.complexity > 0 {
        reasons.push(format!("complexity={}", function.complexity));
    }
    reasons.push(format!(
        "transitive_complexity={:.1}",
        metrics.transitive_complexity
    ));
    reasons.push(format!(
        "reachable_functions={} reachable_sinks={}",
        metrics.reachable_functions, metrics.reachable_sinks
    ));
    if let Some(producer) = producer {
        reasons.push(format!("producer={}", producer.name));
    }
    if let Some(consumer) = consumer {
        reasons.push(format!("consumer={}", consumer.name));
    }
    if direct_boost {
        reasons.push("git-diff boost".to_owned());
    } else if transitive_boost {
        reasons.push("git-diff transitive boost".to_owned());
    }
    if let Some(refusal) = refusal {
        reasons.push(format!("refusal={}", refusal.as_str()));
    }
    reasons
}

fn classify_shape(function: &FunctionRecord) -> (EntryShape, Option<Refusal>) {
    let count = |kind: ParamKind| {
        function
            .params
            .iter()
            .filter(|param| param.kind == kind)
            .count()
    };
    let lower_name = function.name.to_ascii_lowercase();
    let callback_name = [
        "set_read",
        "set_write",
        "read_fn",
        "read_function",
        "client_open",
        "set_io",
        "callback",
    ]
    .iter()
    .any(|needle| lower_name.contains(needle));
    let callback_registration =
        count(ParamKind::Callback) > 0 && (callback_name || function.opaque_type.is_some());
    let consumer_name = [
        "read", "parse", "load", "process", "decode", "consume", "scan", "handle",
    ]
    .iter()
    .any(|needle| lower_name.contains(needle));
    entry_shape(
        function,
        count(ParamKind::Buffer),
        count(ParamKind::InputText),
        count(ParamKind::Length),
        callback_registration,
        consumer_name,
    )
}

fn entry_shape(
    function: &FunctionRecord,
    buffer_count: usize,
    text_count: usize,
    length_count: usize,
    callback_registration: bool,
    consumer_name: bool,
) -> (EntryShape, Option<Refusal>) {
    let buffer_count = buffer_count + text_count;
    let sized_buffer = buffer_count > 0 && (length_count > 0 || text_count > 0);
    if callback_registration && function.opaque_type.is_some() {
        (EntryShape::CallbackDriven, None)
    } else if function.opaque_type.is_some() && (sized_buffer || consumer_name) {
        (EntryShape::OpaqueContext, None)
    } else if callback_registration || function.opaque_type.is_some() {
        (EntryShape::Unsupported, Some(Refusal::UnsupportedShape))
    } else if sized_buffer {
        (EntryShape::DirectBuffer, None)
    } else if buffer_count > 0 {
        (EntryShape::Unsupported, Some(Refusal::UnsizedTextParam))
    } else {
        (EntryShape::Unsupported, Some(Refusal::UnsupportedShape))
    }
}

fn handle_matches(left: &str, right: &str) -> bool {
    strip_const(left) == strip_const(right)
}

fn strip_const(value: &str) -> &str {
    value.trim().trim_start_matches("const ").trim_start()
}

fn resolve_aux_producers(
    function: &FunctionRecord,
    consumer: Option<&crate::model::ConsumerInfo>,
    functions: &[FunctionRecord],
    public: Option<&BTreeSet<String>>,
) -> Vec<AuxProducer> {
    let primary = function.opaque_type.as_deref();
    let mut types: BTreeSet<String> = function
        .params
        .iter()
        .filter(|param| param.kind == ParamKind::OpaqueHandle)
        .map(|param| param.canonical.clone())
        .collect();
    if let Some(consumer) = consumer {
        types.extend(
            consumer
                .params
                .iter()
                .filter(|param| param.kind == ParamKind::OpaqueHandle)
                .map(|param| param.canonical.clone()),
        );
    }
    types
        .into_iter()
        .filter(|handle_type| primary.is_none_or(|primary| !handle_matches(handle_type, primary)))
        .filter_map(|handle_type| {
            find_producer(function, functions, &handle_type, public).map(|producer| AuxProducer {
                handle_type,
                producer,
            })
        })
        .collect()
}

fn find_producer(
    function: &FunctionRecord,
    functions: &[FunctionRecord],
    opaque_type: &str,
    public: Option<&BTreeSet<String>>,
) -> Option<Producer> {
    let mut best: Option<Producer> = None;
    for candidate in functions {
        if candidate.name == function.name
            || !handle_matches(&candidate.return_canonical, opaque_type)
        {
            continue;
        }
        if public.is_some_and(|names| !names.contains(&candidate.name)) {
            continue;
        }
        let lower = candidate.name.to_ascii_lowercase();
        if ["free", "destroy", "close", "delete"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            continue;
        }
        let mut score = 40_u32;
        let mut reason = "returns the opaque handle".to_owned();
        if ["create", "new", "init", "open", "alloc"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            score += 30;
            reason.push_str("; name affinity");
        }
        if candidate.params.len() <= 3 {
            score += 10;
        }
        if candidate
            .params
            .iter()
            .any(|param| param.kind == ParamKind::Callback)
        {
            score = score.saturating_sub(40);
            reason.push_str("; callback parameter");
        }
        if candidate
            .params
            .iter()
            .any(|param| param.kind == ParamKind::OpaqueHandle)
        {
            score = score.saturating_sub(25);
            reason.push_str("; handle parameter");
        }
        if candidate.params.iter().any(|param| {
            let name = param.name.to_ascii_lowercase();
            name == "fd" || name.ends_with("_fd") || param.canonical == "int" && name.contains("fd")
        }) {
            score = score.saturating_sub(20);
            reason.push_str("; file-descriptor parameter");
        }
        if candidate.params.iter().all(|param| {
            matches!(
                param.kind,
                ParamKind::Buffer
                    | ParamKind::InputText
                    | ParamKind::Length
                    | ParamKind::OutputPointer
                    | ParamKind::OutputLength
            )
        }) {
            score += 15;
            reason.push_str("; scalar-only parameters");
        }
        if candidate.is_definition {
            score += 5;
        }
        if candidate.file == function.file {
            score += 5;
        }
        let producer = Producer {
            name: candidate.name.clone(),
            file: candidate.file.clone(),
            line: candidate.line,
            signature: candidate.signature.clone(),
            params: candidate.params.clone(),
            score,
            reason,
        };
        if best
            .as_ref()
            .is_none_or(|current| producer.score > current.score)
        {
            best = Some(producer);
        }
    }
    best
}

fn find_consumer(
    function: &FunctionRecord,
    functions: &[FunctionRecord],
    opaque_type: &str,
    public: Option<&BTreeSet<String>>,
) -> Option<crate::model::ConsumerInfo> {
    let mut best: Option<crate::model::ConsumerInfo> = None;
    for candidate in functions {
        if candidate.name == function.name {
            continue;
        }
        if public.is_some_and(|names| !names.contains(&candidate.name)) {
            continue;
        }
        let Some(first) = candidate.params.first() else {
            continue;
        };
        if !handle_matches(&first.canonical, opaque_type) {
            continue;
        }
        let lower = candidate.name.to_ascii_lowercase();
        if !["read", "parse", "load", "process", "decode", "consume"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            continue;
        }
        if [
            "set_",
            "create",
            "new",
            "free",
            "destroy",
            "close",
            "read_end",
            "frame_head",
            "finish",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
        {
            continue;
        }
        let mut score = candidate.complexity + 20;
        if ["read", "parse", "load", "process", "decode"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            score += 10;
        }
        if ["read_png", "read_image", "process_data", "decode", "parse"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            score += 15;
        }
        let consumer = crate::model::ConsumerInfo {
            name: candidate.name.clone(),
            file: candidate.file.clone(),
            line: candidate.line,
            signature: candidate.signature.clone(),
            params: candidate.params.clone(),
            complexity: candidate.complexity,
            score,
        };
        if best.as_ref().is_none_or(|current| score > current.score) {
            best = Some(consumer);
        }
    }
    best
}

fn score_for(
    shape: EntryShape,
    metrics: TransitiveMetrics,
    params: &[Param],
    lower_name: &str,
    direct_boost: bool,
    transitive_boost: bool,
    refusal: Option<Refusal>,
) -> f64 {
    let shape_weight = match shape {
        EntryShape::DirectBuffer => SHAPE_WEIGHT_DIRECT,
        EntryShape::CallbackDriven => SHAPE_WEIGHT_CALLBACK,
        EntryShape::OpaqueContext => SHAPE_WEIGHT_OPAQUE,
        EntryShape::Unsupported => 0.0,
    };
    let complexity_reward = ((1.0 + metrics.transitive_complexity).ln() * 22.0).min(85.0);
    let reachability_reward = ((1.0 + metrics.reachable_functions as f64).ln() * 12.0).min(45.0);
    let sink_reward = ((1.0 + f64::from(metrics.reachable_sinks)).ln() * 10.0).min(35.0);
    let other_params = params
        .iter()
        .filter(|param| param.kind == ParamKind::Other)
        .count();
    let other_penalty =
        f64::from(u32::try_from(other_params.saturating_sub(1)).unwrap_or(u32::MAX)) * 6.0;
    let name_bonus = if is_parser_name(lower_name) {
        18.0
    } else if is_trivial_name(lower_name) {
        -12.0
    } else {
        0.0
    };
    let mut score =
        shape_weight + complexity_reward + reachability_reward + sink_reward + name_bonus
            - other_penalty;
    if direct_boost {
        score += GIT_DIFF_BOOST;
    } else if transitive_boost {
        score += GIT_DIFF_TRANSITIVE_BOOST;
    }
    if refusal.is_some() {
        score -= REFUSAL_PENALTY;
    }
    score
}

fn is_parser_name(name: &str) -> bool {
    [
        "parse",
        "read",
        "decode",
        "load",
        "open",
        "unpack",
        "deserialize",
        "process",
        "query",
        "verify",
        "extract",
    ]
    .iter()
    .any(|verb| name.contains(verb))
}

fn is_trivial_name(name: &str) -> bool {
    [
        "version",
        "strerror",
        "is_",
        "get_version",
        "set_debug",
        "dump",
    ]
    .iter()
    .any(|needle| name.contains(needle))
}

#[must_use]
pub fn evaluate_ranking(entries: &[EntryPoint], ground_truth: &[String], k: usize) -> RankEval {
    let top: Vec<&EntryPoint> = entries.iter().take(k).collect();
    let found: Vec<String> = ground_truth
        .iter()
        .filter(|name| top.iter().any(|entry| &entry.name == *name))
        .cloned()
        .collect();
    let missed: Vec<String> = ground_truth
        .iter()
        .filter(|name| !found.contains(name))
        .cloned()
        .collect();
    let precision = if top.is_empty() {
        0.0
    } else {
        found.len() as f64 / top.len() as f64
    };
    let recall = if ground_truth.is_empty() {
        1.0
    } else {
        found.len() as f64 / ground_truth.len() as f64
    };
    RankEval {
        k,
        found,
        missed,
        precision,
        recall,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn rank_eval_counts_top_k() {
        let entry = |name: &str, rank: usize| EntryPoint {
            name: name.to_owned(),
            file: Path::new("/x.c").to_path_buf(),
            line: 1,
            column: 1,
            signature: String::new(),
            return_type: "int".to_owned(),
            shape: EntryShape::DirectBuffer,
            params: Vec::new(),
            opaque_type: None,
            producer: None,
            cleanup: None,
            return_cleanup: None,
            output_cleanup: None,
            aux_producers: Vec::new(),
            callback: None,
            consumer: None,
            complexity: 0,
            score: 1.0,
            rank,
            refusal: None,
            public: true,
            git_diff_boost: false,
            transitive_complexity: 0.0,
            reachable_functions: 1,
            reachable_sinks: 0,
            reasons: Vec::new(),
        };
        let entries = vec![entry("a", 1), entry("b", 2), entry("c", 3)];
        let eval = evaluate_ranking(&entries, &["b".to_owned(), "d".to_owned()], 2);
        assert_eq!(eval.found, vec!["b"]);
        assert_eq!(eval.missed, vec!["d"]);
        assert!((eval.precision - 0.5).abs() < f64::EPSILON);
        assert!((eval.recall - 0.5).abs() < f64::EPSILON);
    }
}
