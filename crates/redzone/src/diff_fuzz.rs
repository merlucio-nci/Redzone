use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use redzone_build::{BuildManifest, BuildOptions, build};
use redzone_core::{CampaignStatus, Store, TreeProvenance, group_crashes};
use redzone_fuzz::{AflOptions, run_campaign};
use redzone_harness::{
    AgentOptions, HarnessCompileOptions, HarnessOptions, OracleOptions, synthesize,
    synthesize_with_llm, verify_source,
};
use redzone_ingest::{IngestOptions, SourceSpec, ingest};
use redzone_llm::{LlmApiKind, LlmConfig};
use redzone_report::{Advisory, render_sarif, scan_binary_for_benchmark_canary};
use redzone_surface::{SurfaceOptions, analyze, discover_public_headers};

use crate::CliError;
use crate::pipeline::{self, MinimizeArgs};

#[derive(Debug, Args)]
#[command(about = "Build, rank, verify and fuzz only the public surface touched by a Git range")]
pub struct DiffFuzzArgs {
    #[arg(help = "Local Git repository path")]
    pub repo: PathBuf,
    #[arg(long, help = "Git revision range, e.g. main..HEAD")]
    pub range: String,
    #[arg(
        long,
        help = "Work directory for builds, harnesses, findings and database"
    )]
    pub work: PathBuf,
    #[arg(long, help = "Seed corpus directory")]
    pub seeds: PathBuf,
    #[arg(long, help = "Public header; auto-discovered when omitted")]
    pub header: Option<PathBuf>,
    #[arg(
        long,
        default_value_t = 60,
        help = "Total fuzzing budget in seconds split across targets"
    )]
    pub duration: u64,
    #[arg(
        long,
        default_value_t = 2,
        help = "Parallel AFL++ instances per target"
    )]
    pub instances: usize,
    #[arg(
        long,
        default_value_t = 3,
        help = "Maximum diff-affected public entry points to fuzz"
    )]
    pub max_targets: usize,
    #[arg(long, help = "Optional SARIF 2.1.0 output path")]
    pub sarif: Option<PathBuf>,
    #[arg(
        long,
        help = "Enable the deterministic-first iterative LLM harness loop"
    )]
    pub llm: bool,
    #[arg(long, default_value = "qwen2.5-coder:3b", help = "LLM model name")]
    pub llm_model: String,
    #[arg(
        long,
        default_value = "http://127.0.0.1:11434",
        help = "LLM HTTP endpoint"
    )]
    pub llm_endpoint: String,
    #[arg(
        long,
        default_value = "auto",
        help = "LLM wire API: auto, ollama or openai-compatible"
    )]
    pub llm_api: String,
    #[arg(
        long,
        default_value_t = 180,
        help = "Per-request LLM timeout in seconds"
    )]
    pub llm_timeout: u64,
    #[arg(long, default_value_t = 4, help = "Maximum LLM repair iterations")]
    pub llm_max_iters: usize,
    #[arg(long, help = "Opt in to non-loopback HTTP LLM endpoints")]
    pub llm_allow_remote: bool,
}

struct VerifiedTarget {
    name: String,
    binary: PathBuf,
}

#[allow(clippy::too_many_lines)]
pub fn diff_fuzz(args: &DiffFuzzArgs) -> Result<(), CliError> {
    fs::create_dir_all(&args.work)?;
    let source_work = args.work.join("source");
    let ingested = ingest(&IngestOptions {
        source: SourceSpec::Local(args.repo.clone()),
        work_dir: source_work,
        name: Some("source".to_owned()),
    })?;
    println!(
        "diff-fuzz: source={} build_system={} git={}",
        ingested.root.display(),
        ingested.build_system().as_str(),
        ingested.git_commit.as_deref().unwrap_or("none")
    );
    let mut build_options = BuildOptions::new(
        &ingested.root,
        args.work.join("build"),
        ingested.build_system(),
    );
    build_options.jobs = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(4);
    let build_result = build(&build_options)?;
    let manifest = BuildManifest::load(&build_result.manifest_path)?;
    let header = args
        .header
        .clone()
        .or_else(|| discover_public_headers(&ingested.root).into_iter().next());
    let Some(header) = header else {
        return Err(pipeline_invalid(
            "no public header was discovered; pass --header".to_owned(),
        ));
    };

    let mut surface_options = SurfaceOptions::new(&ingested.root);
    surface_options
        .compile_commands
        .clone_from(&manifest.compile_commands);
    surface_options
        .include_dirs
        .clone_from(&manifest.include_dirs);
    surface_options.git_diff = Some(args.range.clone());
    surface_options.public_header = Some(header.clone());
    surface_options.cache = Some(args.work.join("surface-cache.json"));
    let report = analyze(&surface_options)?;
    let selected: Vec<&redzone_surface::EntryPoint> = report
        .entries
        .iter()
        .filter(|entry| {
            entry.public
                && entry.refusal.is_none()
                && (entry.git_diff_boost
                    || entry
                        .reasons
                        .iter()
                        .any(|reason| reason == "git-diff transitive boost"))
        })
        .take(args.max_targets)
        .collect();
    if selected.is_empty() {
        println!(
            "no public entry points reach the modified lines in {}",
            args.range
        );
        return Ok(());
    }

    let harness_dir = args.work.join("harnesses");
    fs::create_dir_all(&harness_dir)?;
    let mut verified = Vec::new();
    for entry in selected {
        let name = safe_name(&entry.name);
        let mut harness_options = HarnessOptions::new(&header);
        harness_options
            .include_dirs
            .clone_from(&manifest.include_dirs);
        let harness = match synthesize(entry, &harness_options) {
            Ok(harness) => harness,
            Err(error) => {
                eprintln!("diff-fuzz: skip `{}`: {error}", entry.name);
                continue;
            }
        };
        let source_path = harness_dir.join(format!("{name}.c"));
        fs::write(&source_path, &harness.source)?;
        let mut compile = HarnessCompileOptions::new(harness_dir.join(format!("{name}.harness")));
        compile.include_dirs.clone_from(&manifest.include_dirs);
        compile.libraries = manifest
            .asan_artifacts
            .iter()
            .filter(|path| path.extension().is_some_and(|extension| extension == "a"))
            .cloned()
            .collect();
        compile.extra_flags = manifest
            .sanitize_exclusions
            .iter()
            .map(|exclusion| format!("-fno-sanitize={exclusion}"))
            .collect();
        let mut oracle = OracleOptions::new(&args.seeds);
        oracle.env.extend(afl_env());
        if args.llm {
            let agent_out = harness_dir.join(format!("{name}.agent.c"));
            let mut agent_compile = compile.clone();
            agent_compile.output = agent_out.with_extension("harness");
            let agent_options = AgentOptions {
                harness: harness_options,
                compile: agent_compile,
                oracle,
                llm: LlmConfig {
                    endpoint: args.llm_endpoint.clone(),
                    model: args.llm_model.clone(),
                    api: parse_llm_api(&args.llm_api)?,
                    connect_timeout: Duration::from_secs(10),
                    request_timeout: Duration::from_secs(args.llm_timeout),
                    allow_remote: args.llm_allow_remote,
                    api_key: None,
                },
                max_iters: args.llm_max_iters,
                out: agent_out.clone(),
            };
            match synthesize_with_llm(entry, &ingested.root, &report, &agent_options) {
                Ok(agent_report) if agent_report.accepted => {
                    println!("diff-fuzz: `{}` accepted by the agentic loop", entry.name);
                    verified.push(VerifiedTarget {
                        name: entry.name.clone(),
                        binary: agent_out.with_extension("harness"),
                    });
                }
                Ok(agent_report) => {
                    eprintln!(
                        "diff-fuzz: agent refused `{}` after {} iteration(s); rejected={:?}",
                        entry.name, agent_report.iterations, agent_report.rejected
                    );
                }
                Err(error) => eprintln!("diff-fuzz: agent failed for `{}`: {error}", entry.name),
            }
            continue;
        }
        match verify_source(&source_path, &compile, &oracle) {
            Ok(verification) if verification.passed => {
                println!(
                    "diff-fuzz: `{}` passed {} oracles",
                    entry.name,
                    verification.oracles.len()
                );
                verified.push(VerifiedTarget {
                    name: entry.name.clone(),
                    binary: compile.output,
                });
            }
            Ok(verification) => eprintln!(
                "diff-fuzz: `{}` failed oracles: {:?}",
                entry.name,
                verification
                    .oracles
                    .iter()
                    .filter(|oracle| !oracle.passed)
                    .map(|oracle| oracle.name.as_str())
                    .collect::<Vec<_>>()
            ),
            Err(error) => eprintln!("diff-fuzz: `{}` verification failed: {error}", entry.name),
        }
    }
    if verified.is_empty() {
        return Err(pipeline_invalid(
            "no public diff-reachable harness passed the five oracles".to_owned(),
        ));
    }

    let store = Store::open(args.work.join("redzone.db"))?;
    let per_target = (args.duration / u64::try_from(verified.len()).unwrap_or(1)).max(1);
    let mut campaigns = Vec::new();
    for target in &verified {
        let findings = args.work.join("findings").join(safe_name(&target.name));
        let mut options = AflOptions::new(&target.binary, &args.seeds, &findings);
        options.duration = Duration::from_secs(per_target);
        options.instances = args.instances;
        options.target_args = vec![OsString::from("@@")];
        options.env = afl_env();
        options.dictionaries = manifest.auto_dictionary.iter().cloned().collect();
        options.cmplog = manifest
            .cmplog_artifacts
            .iter()
            .find(|path| is_executable(path))
            .cloned();
        let (provenance, warning) = provenance_for(&target.binary);
        if let Some(warning) = warning {
            eprintln!("warning: {warning}");
        }
        let campaign = store.create_campaign(&target.binary.to_string_lossy(), provenance)?;
        match run_campaign(&options) {
            Ok(run) => {
                let status = if run.stopped_by_signal {
                    CampaignStatus::Stopped
                } else {
                    CampaignStatus::Completed
                };
                store.set_campaign_status(campaign, status)?;
                let inserted = pipeline::persist_crashes(&store, campaign, &run.crashes)?;
                println!(
                    "diff-fuzz: target={} campaign={} status={} crashes={} inserted={inserted}",
                    target.name,
                    campaign,
                    status.as_str(),
                    run.crashes.len()
                );
                campaigns.push((campaign, target.binary.clone()));
            }
            Err(error) => {
                let _ = store.set_campaign_status(campaign, CampaignStatus::Failed);
                return Err(error.into());
            }
        }
    }

    let minimized = args.work.join("minimized");
    for (campaign, binary) in &campaigns {
        let minimized_args = MinimizeArgs {
            db: args.work.join("redzone.db"),
            campaign: *campaign,
            target: Some(binary.clone()),
            out: minimized.clone(),
            target_args: vec!["@@".to_owned()],
        };
        if let Err(error) = pipeline::minimize(&minimized_args) {
            eprintln!("diff-fuzz: minimization failed for campaign {campaign}: {error}");
        }
    }

    if let Some(sarif_path) = &args.sarif {
        let mut advisories = Vec::new();
        for (campaign_id, _) in &campaigns {
            let campaign = store.campaign(*campaign_id)?;
            let crashes = store.crashes_for_campaign(*campaign_id)?;
            for group in group_crashes(&crashes) {
                if group.stack_hash().is_none() {
                    continue;
                }
                advisories.push(Advisory::draft(
                    &campaign.target,
                    &group,
                    campaign.tree_provenance,
                )?);
            }
        }
        let references: Vec<&Advisory> = advisories.iter().collect();
        let rendered = render_sarif(&references)?;
        fs::write(sarif_path, rendered)?;
        println!(
            "diff-fuzz: wrote {} ({} advisories)",
            sarif_path.display(),
            advisories.len()
        );
    }
    Ok(())
}

fn parse_llm_api(value: &str) -> Result<LlmApiKind, CliError> {
    match value.to_ascii_lowercase().as_str() {
        "auto" => Ok(LlmApiKind::Auto),
        "ollama" => Ok(LlmApiKind::Ollama),
        "openai" | "openai-compatible" => Ok(LlmApiKind::OpenAiCompatible),
        other => Err(pipeline_invalid(format!(
            "unknown LLM API `{other}`; use auto, ollama or openai-compatible"
        ))),
    }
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

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && path
            .metadata()
            .is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
}

fn safe_name(value: &str) -> String {
    let sanitized: String = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "target".to_owned()
    } else {
        sanitized
    }
}

fn pipeline_invalid(message: String) -> CliError {
    CliError::Io {
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, message),
    }
}
