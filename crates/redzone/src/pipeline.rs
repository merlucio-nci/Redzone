use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, ValueEnum};
use redzone_build::BuildManifest;
use redzone_core::{CampaignStatus, Store, TreeProvenance, group_crashes};
use redzone_fuzz::triage_hangs;
use redzone_fuzz::{
    AflOptions, BenchMetric, BenchOptions, CminOptions, DEFAULT_DICTIONARY_ROOT, ReplayOptions,
    TminOptions, cmin, collect_stats, combine_stats, harvest, load_coverage, minimize_and_verify,
    run_bench, run_campaign, select_dictionaries,
};
use redzone_harness::{
    HarnessCompileOptions, HarnessError, OracleOptions, compile_harness, verify_source,
};
use redzone_llm::{LlmClient, LlmConfig, extract_code, harness_fix_source_prompt};
use redzone_report::{
    Advisory, render_sarif, scan_binary_for_benchmark_canary, write_bundle, write_bundle_with,
};

use crate::CliError;

#[derive(Debug, Args)]
#[command(about = "Run an AFL++ campaign and persist harvested crashes")]
pub struct FuzzArgs {
    #[arg(long, help = "Instrumented target harness binary")]
    pub target: PathBuf,
    #[arg(long, help = "Seed corpus directory")]
    pub seeds: PathBuf,
    #[arg(long, help = "Findings output directory")]
    pub findings: PathBuf,
    #[arg(long, help = "SQLite database path")]
    pub db: PathBuf,
    #[arg(long, default_value_t = 60, help = "Campaign duration in seconds")]
    pub duration: u64,
    #[arg(
        long,
        default_value_t = 1,
        help = "Parallel AFL++ instances including main"
    )]
    pub instances: usize,
    #[arg(long, help = "Optional cmplog-instrumented binary")]
    pub cmplog: Option<PathBuf>,
    #[arg(
        long = "dictionary",
        help = "Extra AFL++ dictionary file (repeatable, max 4)"
    )]
    pub dictionaries: Vec<PathBuf>,
    #[arg(long, help = "Disable seed magic-byte dictionary auto-selection")]
    pub no_dictionaries: bool,
    #[arg(
        long = "target-arg",
        help = "Extra target argument after --; use @@ for file mode"
    )]
    pub target_args: Vec<String>,
    #[arg(long, help = "Disable the AFL++ forkserver")]
    pub no_forkserver: bool,
    #[arg(
        long,
        help = "Build manifest JSON for auto-dictionary and cmplog artifacts"
    )]
    pub manifest: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[command(about = "Bucket hang inputs by top blocking frame")]
pub struct HangsArgs {
    #[arg(long, help = "Findings directory containing */hangs/")]
    pub findings: PathBuf,
    #[arg(long, help = "Target harness binary")]
    pub target: PathBuf,
    #[arg(
        long = "target-arg",
        help = "Target argument template; @@ is replaced with the input path"
    )]
    pub target_args: Vec<String>,
    #[arg(
        long,
        default_value_t = 2000,
        help = "Per-hang replay timeout in milliseconds"
    )]
    pub timeout_ms: u64,
    #[arg(
        long,
        default_value_t = 32,
        help = "Maximum number of hang inputs to triage"
    )]
    pub max_hangs: usize,
    #[arg(long, help = "Emit machine-readable JSON")]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(about = "Distil a seed corpus with afl-cmin")]
pub struct CorpusArgs {
    #[arg(long, help = "Instrumented target harness binary")]
    pub target: PathBuf,
    #[arg(long = "in", help = "Input corpus directory")]
    pub input: PathBuf,
    #[arg(long = "out", help = "Output corpus directory (empty or absent)")]
    pub output: PathBuf,
    #[arg(
        long = "target-arg",
        help = "Extra target argument after --; use @@ for file mode"
    )]
    pub target_args: Vec<String>,
}

#[derive(Debug, Args)]
#[command(about = "Harvest crashes from an existing findings directory")]
pub struct ImportArgs {
    #[arg(long, help = "Findings directory containing */crashes/")]
    pub findings: PathBuf,
    #[arg(long, help = "Instrumented target harness used for replay")]
    pub target: PathBuf,
    #[arg(long, help = "SQLite database path")]
    pub db: PathBuf,
    #[arg(long, help = "Existing campaign ID; omit to create a new campaign")]
    pub campaign: Option<i64>,
}

#[derive(Debug, Args)]
#[command(about = "Minimize one reproducer per distinct bug with afl-tmin")]
pub struct MinimizeArgs {
    #[arg(long, help = "SQLite database path")]
    pub db: PathBuf,
    #[arg(long, help = "Campaign ID")]
    pub campaign: i64,
    #[arg(
        long,
        help = "Instrumented target binary; defaults to the campaign target"
    )]
    pub target: Option<PathBuf>,
    #[arg(
        long,
        default_value = "minimized",
        help = "Output directory for minimized reproducers"
    )]
    pub out: PathBuf,
    #[arg(
        long = "target-arg",
        help = "Extra target argument after --; use @@ for file mode"
    )]
    pub target_args: Vec<String>,
}

#[derive(Debug, Args)]
#[command(about = "Draft OpenSSF-style advisories for a campaign")]
pub struct AdvisoryArgs {
    #[arg(long, help = "SQLite database path")]
    pub db: PathBuf,
    #[arg(long, help = "Campaign ID")]
    pub campaign: i64,
}

#[derive(Debug, Args)]
#[command(about = "Write self-contained disclosure bundles")]
pub struct BundleArgs {
    #[arg(long, help = "SQLite database path")]
    pub db: PathBuf,
    #[arg(long, help = "Campaign ID")]
    pub campaign: i64,
    #[arg(long, help = "Output directory for disclosure bundles")]
    pub out: PathBuf,
    #[arg(
        long,
        default_value = "minimized",
        help = "Directory containing minimized <hash>.min files"
    )]
    pub minimized_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    Md,
    Json,
    Sarif,
}

#[derive(Debug, Args)]
#[command(about = "Render advisories as Markdown, OSV JSON or SARIF")]
pub struct ReportArgs {
    #[arg(long, help = "SQLite database path")]
    pub db: PathBuf,
    #[arg(long, help = "Campaign ID")]
    pub campaign: i64,
    #[arg(long, value_enum, default_value = "md", help = "Output format")]
    pub format: ReportFormat,
    #[arg(long, help = "Write rendered report to this file instead of stdout")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[command(about = "Compare two builds with Mann-Whitney U and A12")]
pub struct BenchArgs {
    #[arg(
        long = "arm",
        required = true,
        help = "before=<binary> and after=<binary> (both required)"
    )]
    pub arms: Vec<String>,
    #[arg(long, help = "Shared seed corpus directory")]
    pub seeds: PathBuf,
    #[arg(
        long,
        default_value_t = 30,
        help = "Paired trials per arm (min 20 for a verdict)"
    )]
    pub trials: usize,
    #[arg(long, default_value_t = 10, help = "Trial duration in seconds")]
    pub trial_seconds: u64,
    #[arg(long, default_value_t = 1, help = "AFL++ instances per trial")]
    pub instances: usize,
    #[arg(
        long,
        default_value = "execs",
        help = "Metric to compare: execs or edges"
    )]
    pub metric: String,
    #[arg(
        long = "target-arg",
        help = "Extra target argument after --; use @@ for file mode"
    )]
    pub target_args: Vec<String>,
}

#[derive(Debug, Args)]
#[command(about = "Check or invoke the optional local LLM booster (Ollama or OpenAI-compatible)")]
pub struct LlmArgs {
    #[arg(
        long,
        default_value = "http://127.0.0.1:11434",
        help = "LLM HTTP endpoint"
    )]
    pub endpoint: String,
    #[arg(long, default_value = "qwen2.5-coder:3b", help = "Model name")]
    pub model: String,
    #[arg(
        long,
        default_value = "auto",
        help = "Wire API: auto, ollama or openai-compatible"
    )]
    pub api: String,
    #[arg(long, default_value_t = 180, help = "Per-request timeout in seconds")]
    pub timeout: u64,
    #[arg(long, help = "Opt in to non-loopback HTTP LLM endpoints")]
    pub allow_remote: bool,
    #[arg(long, help = "Send a free-form prompt and print a gated proposal")]
    pub ask: Option<String>,
    #[arg(
        long,
        help = "Harness source file to improve; original is never overwritten"
    )]
    pub harness: Option<PathBuf>,
    #[arg(
        long,
        help = "Seed corpus directory for verifying the proposal with all five oracles"
    )]
    pub seeds: Option<PathBuf>,
    #[arg(long = "include", help = "Header include directory (repeatable)")]
    pub include: Vec<PathBuf>,
    #[arg(
        long = "library",
        help = "Target library or archive to link (repeatable)"
    )]
    pub library: Vec<PathBuf>,
    #[arg(long = "library-dir", help = "Library search directory (repeatable)")]
    pub library_dir: Vec<PathBuf>,
    #[arg(long = "flag", help = "Extra compiler or linker flag (repeatable)")]
    pub flag: Vec<String>,
    #[arg(long, help = "Proposal output path; defaults to <harness>.llm.c")]
    pub out: Option<PathBuf>,
    #[arg(long, default_value = "afl-clang-lto", help = "Compiler executable")]
    pub compiler: PathBuf,
    #[arg(
        long,
        default_value = "/usr/lib/afl/libAFLDriver.a",
        help = "libAFLDriver archive path"
    )]
    pub driver: PathBuf,
}

pub fn fuzz(args: &FuzzArgs) -> Result<(), CliError> {
    let manifest = args
        .manifest
        .as_deref()
        .map(BuildManifest::load)
        .transpose()?;
    let store = Store::open(&args.db)?;
    let (provenance, warning) = provenance_for(&args.target);
    if let Some(warning) = warning {
        eprintln!("warning: {warning}");
    }
    let campaign = store.create_campaign(&args.target.to_string_lossy(), provenance)?;
    let mut options = AflOptions::new(&args.target, &args.seeds, &args.findings);
    options.duration = Duration::from_secs(args.duration);
    options.instances = args.instances;
    options.cmplog.clone_from(&args.cmplog);
    if options.cmplog.is_none()
        && let Some(manifest) = &manifest
    {
        options.cmplog = manifest
            .cmplog_artifacts
            .iter()
            .find(|path| is_executable(path))
            .cloned();
    }
    options.log_dir = Some(args.findings.join("logs"));
    options.target_args = args
        .target_args
        .iter()
        .map(std::ffi::OsString::from)
        .collect();
    options.env = afl_env();
    if args.no_forkserver {
        options
            .env
            .push(("AFL_NO_FORKSRV".to_owned(), "1".to_owned()));
    }
    let mut selected_dictionaries = dictionaries(args)?;
    if let Some(manifest) = &manifest
        && let Some(auto) = &manifest.auto_dictionary
        && !selected_dictionaries.contains(auto)
    {
        if selected_dictionaries.len() < 4 {
            selected_dictionaries.push(auto.clone());
        } else {
            eprintln!(
                "warning: auto dictionary `{}` skipped because the four-dictionary cap is full",
                auto.display()
            );
        }
    }
    options.dictionaries = selected_dictionaries;

    let run = match run_campaign(&options) {
        Ok(run) => run,
        Err(error) => {
            let _ = store.set_campaign_status(campaign, CampaignStatus::Failed);
            return Err(error.into());
        }
    };
    let status = if run.stopped_by_signal {
        CampaignStatus::Stopped
    } else {
        CampaignStatus::Completed
    };
    store.set_campaign_status(campaign, status)?;
    let inserted = persist_crashes(&store, campaign, &run.crashes)?;
    println!(
        "campaign={campaign} target={} status={} instances={} duration={}s",
        args.target.display(),
        status.as_str(),
        run.instances,
        run.duration.as_secs()
    );
    if let Some(stats) = &run.stats {
        println!(
            "stats: execs={} edges={} saved_crashes={} saved_hangs={}",
            stats.execs_done, stats.edges_found, stats.saved_crashes, stats.saved_hangs
        );
    }
    println!(
        "crashes: harvested={} inserted={inserted}",
        run.crashes.len()
    );
    for crash in &run.crashes {
        println!(
            "  {} hash={} size={} reproduced={}",
            crash.source_path.display(),
            crash
                .stack_hash
                .as_deref()
                .and_then(|hash| hash.get(..12))
                .unwrap_or("unkeyed"),
            crash.input.len(),
            crash.reproduced
        );
    }
    Ok(())
}

pub fn hangs(args: &HangsArgs) -> Result<(), CliError> {
    let groups = triage_hangs(
        &args.findings,
        &args.target,
        &args.target_args,
        args.timeout_ms,
        args.max_hangs,
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&groups)?);
        return Ok(());
    }
    let files: usize = groups.iter().map(|group| group.input_count).sum();
    println!("hangs: groups={} files={files}", groups.len());
    for group in &groups {
        println!("  {}: {} input(s)", group.top_frame, group.input_count);
        for input in &group.inputs {
            println!(
                "    {} size={} sha256={}",
                input.path, input.size, input.sha256
            );
        }
    }
    Ok(())
}

pub fn corpus(args: &CorpusArgs) -> Result<(), CliError> {
    let mut options = CminOptions::new(&args.target, &args.input, &args.output);
    options.target_args = args
        .target_args
        .iter()
        .map(std::ffi::OsString::from)
        .collect();
    let outcome = cmin(&options)?;
    println!(
        "corpus: input={} output={} path={}",
        outcome.input_count,
        outcome.output_count,
        outcome.output.display()
    );
    Ok(())
}

fn import_status(created: bool) -> Option<CampaignStatus> {
    created.then_some(CampaignStatus::Stopped)
}

pub fn import(args: &ImportArgs) -> Result<(), CliError> {
    let store = Store::open(&args.db)?;
    let (campaign, created) = if let Some(campaign) = args.campaign {
        store.campaign(campaign)?;
        (campaign, false)
    } else {
        let (provenance, warning) = provenance_for(&args.target);
        if let Some(warning) = warning {
            eprintln!("warning: {warning}");
        }
        (
            store.create_campaign(&args.target.to_string_lossy(), provenance)?,
            true,
        )
    };
    let mut replay = ReplayOptions::new(&args.target);
    replay.env = replay_env();
    let crashes = harvest(&args.findings, &replay)?;
    let inserted = persist_crashes(&store, campaign, &crashes)?;
    if let Some(status) = import_status(created) {
        store.set_campaign_status(campaign, status)?;
    }
    println!(
        "campaign={campaign} harvested={} inserted={inserted}",
        crashes.len()
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
pub fn minimize(args: &MinimizeArgs) -> Result<(), CliError> {
    let store = Store::open(&args.db)?;
    let campaign = store.campaign(args.campaign)?;
    let target = args
        .target
        .clone()
        .unwrap_or_else(|| PathBuf::from(&campaign.target));
    if !target.is_file() {
        return Err(CliError::Io {
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "target `{}` is not a file; pass --target with the instrumented harness",
                    target.display()
                ),
            ),
        });
    }
    std::fs::create_dir_all(&args.out)?;
    let crashes = store.crashes_for_campaign(args.campaign)?;
    let groups = group_crashes(&crashes);
    let replay = ReplayOptions::new(&target);
    let mut minimized = 0;
    let mut skipped = 0;
    for group in groups.iter().filter(|group| group.stack_hash().is_some()) {
        let representative = group.representative().ok_or_else(|| CliError::Io {
            source: io::Error::new(io::ErrorKind::InvalidData, "empty crash group"),
        })?;
        let hash = group.stack_hash().unwrap_or_default();
        let prefix = hash.get(..12).unwrap_or(hash);
        let original = args.out.join(format!("{prefix}.orig"));
        let minimized_path = args.out.join(format!("{prefix}.min"));
        std::fs::write(&original, &representative.input)?;
        if minimized_path.exists() {
            std::fs::remove_file(&minimized_path)?;
        }
        let mut options = TminOptions::new(&target, &original, &minimized_path);
        options.target_args = args
            .target_args
            .iter()
            .map(std::ffi::OsString::from)
            .collect();
        match minimize_and_verify(&options, &replay) {
            Ok(verification) => {
                minimized += 1;
                println!(
                    "minimize: hash={prefix} {} -> {} bytes verified={}",
                    verification.outcome.input_size,
                    verification.outcome.output_size,
                    verification.original_hash == verification.minimized_hash
                );
            }
            Err(error) => {
                skipped += 1;
                println!("minimize: hash={prefix} skipped: {error}");
            }
        }
    }
    println!(
        "minimized={minimized} skipped={skipped} out={}",
        args.out.display()
    );
    Ok(())
}

pub fn advisory(args: &AdvisoryArgs) -> Result<(), CliError> {
    let store = Store::open(&args.db)?;
    let campaign = store.campaign(args.campaign)?;
    let crashes = store.crashes_for_campaign(args.campaign)?;
    let groups = group_crashes(&crashes);
    let mut drafted = 0;
    for group in &groups {
        if group.stack_hash().is_none() {
            continue;
        }
        let advisory = Advisory::draft(&campaign.target, group, campaign.tree_provenance)?;
        drafted += 1;
        println!("--- {} ---", advisory.id);
        print!("{}", advisory.to_markdown());
    }
    println!(
        "advisories={drafted} unkeyed={}",
        groups
            .iter()
            .filter(|group| group.stack_hash().is_none())
            .count()
    );
    Ok(())
}

pub fn bundle(args: &BundleArgs) -> Result<(), CliError> {
    let store = Store::open(&args.db)?;
    let campaign = store.campaign(args.campaign)?;
    let crashes = store.crashes_for_campaign(args.campaign)?;
    let groups = group_crashes(&crashes);
    let mut written = 0;
    for group in &groups {
        let Some(hash) = group.stack_hash() else {
            continue;
        };
        let prefix = hash.get(..12).unwrap_or(hash);
        let minimized_path = args.minimized_dir.join(format!("{prefix}.min"));
        let minimized = std::fs::read(&minimized_path).ok();
        let bundle = if let Some(bytes) = minimized.as_deref() {
            write_bundle_with(
                &campaign.target,
                group,
                campaign.tree_provenance,
                &args.out,
                Some(bytes),
            )?
        } else {
            write_bundle(&campaign.target, group, campaign.tree_provenance, &args.out)?
        };
        written += 1;
        println!(
            "bundle: {} minimized={} files={}",
            bundle.directory.display(),
            minimized.is_some(),
            bundle.files.len()
        );
    }
    println!("bundles={written}");
    Ok(())
}

pub fn report(args: &ReportArgs) -> Result<(), CliError> {
    let store = Store::open(&args.db)?;
    let campaign = store.campaign(args.campaign)?;
    let crashes = store.crashes_for_campaign(args.campaign)?;
    let groups = group_crashes(&crashes);
    let mut advisories = Vec::new();
    for group in &groups {
        if group.stack_hash().is_none() {
            continue;
        }
        advisories.push(Advisory::draft(
            &campaign.target,
            group,
            campaign.tree_provenance,
        )?);
    }
    let rendered = match args.format {
        ReportFormat::Md => advisories
            .iter()
            .map(Advisory::to_markdown)
            .collect::<Vec<_>>()
            .join("\n---\n"),
        ReportFormat::Json => {
            let values = advisories
                .iter()
                .map(|advisory| {
                    serde_json::from_str::<serde_json::Value>(&advisory.to_json()?)
                        .map_err(CliError::from)
                })
                .collect::<Result<Vec<_>, _>>()?;
            serde_json::to_string_pretty(&values)?
        }
        ReportFormat::Sarif => {
            let references: Vec<&Advisory> = advisories.iter().collect();
            render_sarif(&references)?
        }
    };
    if let Some(path) = &args.out {
        std::fs::write(path, rendered.as_bytes())?;
        println!("wrote {} ({} advisories)", path.display(), advisories.len());
    } else {
        println!("{rendered}");
    }
    Ok(())
}

pub fn findings_coverage(findings: &Path, json: bool) -> Result<(), CliError> {
    let curve = load_coverage(findings)?;
    let stats = collect_stats(findings)?;
    let combined = combine_stats(&stats);
    if json {
        let points: Vec<serde_json::Value> = curve
            .points
            .iter()
            .map(|point| {
                serde_json::json!({
                    "relative_time": point.relative_time,
                    "edges_found": point.edges_found,
                    "total_execs": point.total_execs,
                })
            })
            .collect();
        let value = serde_json::json!({
            "instance": curve.instance,
            "points": points,
            "latest_edges": curve.latest_edges(),
            "notice": curve.notice.map(redzone_fuzz::CoverageNotice::as_str),
            "stats": if stats.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!({
                    "execs_done": combined.execs_done,
                    "edges_found": combined.edges_found,
                    "saved_crashes": combined.saved_crashes,
                    "saved_hangs": combined.saved_hangs,
                    "instances": combined.instances,
                })
            },
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    println!(
        "coverage: instance={} points={} latest_edges={} notice={}",
        curve.instance.as_deref().unwrap_or("none"),
        curve.points.len(),
        curve.latest_edges().unwrap_or(0),
        curve.notice.map_or("none", |notice| notice.as_str())
    );
    if stats.is_empty() {
        println!("stats: unavailable");
    } else {
        println!(
            "stats: execs={} edges={} saved_crashes={} saved_hangs={} instances={}",
            combined.execs_done,
            combined.edges_found,
            combined.saved_crashes,
            combined.saved_hangs,
            combined.instances
        );
    }
    println!("points:");
    for point in &curve.points {
        println!(
            "  t={} edges={} execs={}",
            point.relative_time, point.edges_found, point.total_execs
        );
    }
    Ok(())
}

pub fn bench(args: &BenchArgs) -> Result<(), CliError> {
    let (before, after) = parse_arms(&args.arms)?;
    let mut options = BenchOptions::new(before, after, &args.seeds);
    options.trials = args.trials;
    options.trial_duration = Duration::from_secs(args.trial_seconds);
    options.instances = args.instances;
    options.target_args = args
        .target_args
        .iter()
        .map(std::ffi::OsString::from)
        .collect();
    options.env = afl_env();
    options.metric = match args.metric.as_str() {
        "execs" => BenchMetric::ExecsPerSec,
        "edges" => BenchMetric::EdgesFound,
        other => {
            return Err(CliError::Io {
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown metric `{other}`; use execs or edges"),
                ),
            });
        }
    };
    let report = run_bench(&options)?;
    print!("{}", report.to_text());
    Ok(())
}

pub fn llm(args: &LlmArgs) -> Result<(), CliError> {
    if args.ask.is_some() && args.harness.is_some() {
        return Err(invalid_input(
            "--ask and --harness are mutually exclusive".to_owned(),
        ));
    }
    if args.harness.is_none() && args.out.is_some() {
        return Err(invalid_input("--out requires --harness".to_owned()));
    }
    let client = LlmClient::new(LlmConfig {
        endpoint: args.endpoint.clone(),
        model: args.model.clone(),
        api: parse_llm_api(&args.api)?,
        connect_timeout: Duration::from_secs(10),
        request_timeout: Duration::from_secs(args.timeout),
        allow_remote: args.allow_remote,
        api_key: None,
    })?;
    let status = client.check()?;
    println!(
        "llm: available={} endpoint={} api={} model={} installed={}",
        status.available,
        status.endpoint,
        status.api.as_str(),
        status.model,
        status.model_installed
    );
    if !status.models.is_empty() {
        println!("models: {}", status.models.join(", "));
    }
    if let Some(prompt) = &args.ask {
        let proposal = client.ask(prompt)?;
        println!("--- proposal (gated) ---");
        println!("{}", proposal.text);
        println!("note: {}", proposal.gate);
        return Ok(());
    }
    let Some(harness) = &args.harness else {
        return Ok(());
    };

    let source = std::fs::read_to_string(harness)?;
    let compile_error = match compile_for_llm(harness, args) {
        Ok(()) => "the current harness compiles; propose a stronger corpus binding or coverage improvement".to_owned(),
        Err(error) => error,
    };
    let prompt = harness_fix_source_prompt(&source, &compile_error);
    let proposal = client.ask(&prompt)?;
    let candidate = extract_code(&proposal.text);
    if candidate.trim().is_empty() {
        return Err(CliError::Harness {
            source: HarnessError::Unsupported {
                detail: "the local model returned an empty proposal".to_owned(),
            },
        });
    }
    let output = args
        .out
        .clone()
        .unwrap_or_else(|| harness.with_extension("llm.c"));
    if output == *harness {
        return Err(invalid_input(
            "refusing to overwrite the original harness; choose another --out path".to_owned(),
        ));
    }
    std::fs::write(&output, candidate.as_bytes())?;
    println!("proposal: {} (not applied automatically)", output.display());
    println!("note: {}", proposal.gate);

    if let Some(seeds) = &args.seeds {
        let mut compile = compile_options_for_llm(harness, args);
        compile.output = harness.with_extension("llm-verify");
        let mut oracle = OracleOptions::new(seeds);
        oracle.env.extend(afl_env());
        let verification = verify_source(&output, &compile, &oracle)?;
        for result in &verification.oracles {
            println!(
                "  {}: {} ({})",
                result.name,
                if result.passed { "PASS" } else { "FAIL" },
                result.detail
            );
        }
        if !verification.passed {
            return Err(CliError::Harness {
                source: HarnessError::Unsupported {
                    detail: format!(
                        "the proposal was written to `{}` but did not pass all five oracles; it was not accepted",
                        output.display()
                    ),
                },
            });
        }
        println!("proposal passed all five oracles");
    } else {
        println!(
            "next: redzone verify {} --seeds <DIR> --include ... --library ...",
            output.display()
        );
    }
    Ok(())
}

fn compile_for_llm(harness: &Path, args: &LlmArgs) -> Result<(), String> {
    let compile = compile_options_for_llm(harness, args);
    match compile_harness(harness, &compile) {
        Ok(_) => Ok(()),
        Err(HarnessError::Compile { stderr, .. }) => Err(format!("compiler failed:\n{stderr}")),
        Err(error) => Err(error.to_string()),
    }
}

fn compile_options_for_llm(harness: &Path, args: &LlmArgs) -> HarnessCompileOptions {
    let mut compile = HarnessCompileOptions::new(harness.with_extension("llm-check"));
    compile.compiler.clone_from(&args.compiler);
    compile.driver.clone_from(&args.driver);
    compile.include_dirs.clone_from(&args.include);
    compile.libraries.clone_from(&args.library);
    compile.library_dirs.clone_from(&args.library_dir);
    compile.extra_flags.clone_from(&args.flag);
    compile
}

fn provenance_for(target: &Path) -> (TreeProvenance, Option<String>) {
    match scan_binary_for_benchmark_canary(target) {
        Ok(true) => (TreeProvenance::Benchmark, None),
        Ok(false) => (TreeProvenance::Field, None),
        Err(error) => (
            TreeProvenance::Unknown,
            Some(format!(
                "could not scan target provenance: {error}; campaign marked unknown"
            )),
        ),
    }
}

fn dictionaries(args: &FuzzArgs) -> Result<Vec<PathBuf>, CliError> {
    if !args.dictionaries.is_empty() {
        return Ok(args.dictionaries.clone());
    }
    if args.no_dictionaries {
        return Ok(Vec::new());
    }
    let selection = select_dictionaries(&args.seeds, Path::new(DEFAULT_DICTIONARY_ROOT))?;
    if let Some(warning) = &selection.warning {
        eprintln!("warning: {warning}");
    }
    println!(
        "dictionaries: detected=[{}] selected=[{}]",
        selection.detected_formats.join(","),
        selection.selected_formats.join(",")
    );
    Ok(selection.paths)
}

pub(crate) fn persist_crashes(
    store: &Store,
    campaign: i64,
    crashes: &[redzone_fuzz::HarvestedCrash],
) -> Result<usize, CliError> {
    let existing: BTreeSet<(Option<String>, Vec<u8>)> = store
        .crashes_for_campaign(campaign)?
        .into_iter()
        .map(|crash| (crash.stack_hash, crash.input))
        .collect();
    let mut seen = existing;
    let mut inserted = 0;
    for crash in crashes {
        if !crash.reproduced {
            continue;
        }
        if seen.insert((crash.stack_hash.clone(), crash.input.clone())) {
            store.insert_crash(campaign, &crash.input, &crash.sanitizer_report)?;
            inserted += 1;
        }
    }
    Ok(inserted)
}

fn parse_arms(arms: &[String]) -> Result<(PathBuf, PathBuf), CliError> {
    let mut before = None;
    let mut after = None;
    for arm in arms {
        let Some((name, path)) = arm.split_once('=') else {
            return Err(invalid_input(format!(
                "arm `{arm}` must look like before=<binary> or after=<binary>"
            )));
        };
        match name {
            "before" => before = Some(PathBuf::from(path)),
            "after" => after = Some(PathBuf::from(path)),
            other => {
                return Err(invalid_input(format!(
                    "unknown arm `{other}`; use before or after"
                )));
            }
        }
    }
    before.zip(after).ok_or_else(|| {
        invalid_input("both before=<binary> and after=<binary> are required".to_owned())
    })
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && path
            .metadata()
            .is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
}

fn parse_llm_api(value: &str) -> Result<redzone_llm::LlmApiKind, CliError> {
    match value.to_ascii_lowercase().as_str() {
        "auto" => Ok(redzone_llm::LlmApiKind::Auto),
        "ollama" => Ok(redzone_llm::LlmApiKind::Ollama),
        "openai" | "openai-compatible" => Ok(redzone_llm::LlmApiKind::OpenAiCompatible),
        other => Err(invalid_input(format!(
            "unknown LLM API `{other}`; use auto, ollama or openai-compatible"
        ))),
    }
}

fn invalid_input(message: String) -> CliError {
    CliError::Io {
        source: io::Error::new(io::ErrorKind::InvalidInput, message),
    }
}

fn replay_env() -> Vec<(String, String)> {
    vec![
        (
            "ASAN_OPTIONS".to_owned(),
            "detect_leaks=0:abort_on_error=1:symbolize=1".to_owned(),
        ),
        (
            "UBSAN_OPTIONS".to_owned(),
            "print_stacktrace=1:halt_on_error=1".to_owned(),
        ),
    ]
}

fn afl_env() -> Vec<(String, String)> {
    vec![
        ("AFL_SKIP_CPUFREQ".to_owned(), "1".to_owned()),
        ("AFL_NO_AFFINITY".to_owned(), "1".to_owned()),
        (
            "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_owned(),
            "1".to_owned(),
        ),
        (
            "ASAN_OPTIONS".to_owned(),
            "detect_leaks=0:abort_on_error=1:symbolize=0".to_owned(),
        ),
        (
            "UBSAN_OPTIONS".to_owned(),
            "print_stacktrace=1:halt_on_error=1".to_owned(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn importing_into_an_existing_campaign_preserves_its_status() {
        assert_eq!(import_status(false), None);
        assert_eq!(import_status(true), Some(CampaignStatus::Stopped));
    }
}
