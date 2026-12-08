use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use redzone_llm::{LlmClient, LlmConfig, agent_harness_prompt, extract_code};
use redzone_surface::{EntryPoint, SurfaceReport, mine_usage_examples};

use crate::error::HarnessError;
use crate::model::{
    HarnessCompileOptions, HarnessOptions, OracleOptions, OracleResult, Verification,
};
use crate::oracle::verify_source;
use crate::synth::{header_include_name, synthesize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOptions {
    pub harness: HarnessOptions,

    pub compile: HarnessCompileOptions,

    pub oracle: OracleOptions,

    pub llm: LlmConfig,

    pub max_iters: usize,

    pub out: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAttempt {
    pub iteration: usize,

    pub diagnostic: String,

    pub oracles: Vec<OracleResult>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHarnessReport {
    pub accepted: bool,

    pub iterations: usize,

    pub out: Option<PathBuf>,

    pub rejected: Option<PathBuf>,

    pub model: String,

    pub coverage: Vec<(String, usize)>,

    pub oracles: Vec<OracleResult>,

    pub attempts: Vec<AgentAttempt>,

    pub notices: Vec<String>,
}

#[allow(clippy::too_many_lines)]
pub fn synthesize_with_llm(
    entry: &EntryPoint,
    root: &Path,
    surface: &SurfaceReport,
    options: &AgentOptions,
) -> Result<AgentHarnessReport, HarnessError> {
    let client = LlmClient::new(options.llm.clone())?;
    let workspace = tempfile::tempdir().map_err(|source| {
        HarnessError::io("create agent workspace", std::env::temp_dir(), source)
    })?;
    let mut attempts = Vec::new();
    let mut notices = Vec::new();
    let mut last_source = None;
    let mut last_diagnostic = String::new();
    let mut last_verification = None;

    if entry.refusal.is_none() {
        match synthesize(entry, &options.harness) {
            Ok(harness) => match attempt_source(&harness.source, &workspace, 0, options) {
                Ok(verification) if verification.passed => {
                    write_harness(&options.out, &harness.source)?;
                    return Ok(AgentHarnessReport {
                        accepted: true,
                        iterations: 0,
                        out: Some(options.out.clone()),
                        rejected: None,
                        model: client.model().to_owned(),
                        coverage: verification.coverage.clone(),
                        oracles: verification.oracles.clone(),
                        attempts,
                        notices,
                    });
                }
                Ok(verification) => {
                    last_diagnostic = oracle_diagnostic(&verification);
                    attempts.push(AgentAttempt {
                        iteration: 0,
                        diagnostic: last_diagnostic.clone(),
                        oracles: verification.oracles.clone(),
                    });
                    last_verification = Some(verification);
                    last_source = Some(harness.source);
                }
                Err(diagnostic) => {
                    last_diagnostic.clone_from(&diagnostic);
                    attempts.push(AgentAttempt {
                        iteration: 0,
                        diagnostic: last_diagnostic.clone(),
                        oracles: Vec::new(),
                    });
                    last_source = Some(harness.source);
                }
            },
            Err(error) => notices.push(format!("deterministic synthesis refused: {error}")),
        }
    } else {
        notices.push(format!(
            "deterministic synthesis refused by surface policy: {:?}",
            entry.refusal
        ));
    }

    let header = header_include_name(&options.harness.header);
    let signature = format!(
        "{} | producer={} | cleanup={} | refusal={}",
        entry.signature,
        entry
            .producer
            .as_ref()
            .map_or("none", |producer| producer.name.as_str()),
        entry
            .cleanup
            .as_ref()
            .map_or("none", |cleanup| cleanup.name.as_str()),
        entry.refusal.map_or("none", |refusal| refusal.as_str())
    );
    let type_snippets = relevant_type_snippets(entry, surface);
    let usage = usage_examples(root, &entry.name);

    for iteration in 1..=options.max_iters {
        let prompt = agent_harness_prompt(
            &header,
            &signature,
            &type_snippets,
            &usage,
            last_source.as_deref(),
            &last_diagnostic,
        );
        let proposal = client.ask(&prompt)?;
        let candidate = extract_code(&proposal.text);
        if let Err(reason) = validate_candidate(&candidate) {
            last_diagnostic =
                format!("static pre-compile safety gate rejected the candidate: {reason}");
            attempts.push(AgentAttempt {
                iteration,
                diagnostic: last_diagnostic.clone(),
                oracles: Vec::new(),
            });
            last_source = Some(candidate);
            continue;
        }
        last_source = Some(candidate.clone());
        match attempt_source(&candidate, &workspace, iteration, options) {
            Ok(verification) if verification.passed => {
                write_harness(&options.out, &candidate)?;
                return Ok(AgentHarnessReport {
                    accepted: true,
                    iterations: iteration,
                    out: Some(options.out.clone()),
                    rejected: None,
                    model: client.model().to_owned(),
                    coverage: verification.coverage.clone(),
                    oracles: verification.oracles.clone(),
                    attempts,
                    notices,
                });
            }
            Ok(verification) => {
                last_diagnostic = oracle_diagnostic(&verification);
                attempts.push(AgentAttempt {
                    iteration,
                    diagnostic: last_diagnostic.clone(),
                    oracles: verification.oracles.clone(),
                });
                last_verification = Some(verification);
            }
            Err(diagnostic) => {
                last_diagnostic.clone_from(&diagnostic);
                attempts.push(AgentAttempt {
                    iteration,
                    diagnostic: last_diagnostic.clone(),
                    oracles: Vec::new(),
                });
            }
        }
    }

    let rejected = if let Some(source) = &last_source {
        let path = rejected_path(&options.out);
        write_harness(&path, source)?;
        Some(path)
    } else {
        None
    };
    Ok(AgentHarnessReport {
        accepted: false,
        iterations: options.max_iters,
        out: None,
        rejected,
        model: client.model().to_owned(),
        coverage: last_verification
            .as_ref()
            .map_or_else(Vec::new, |verification| verification.coverage.clone()),
        oracles: last_verification
            .as_ref()
            .map_or_else(Vec::new, |verification| verification.oracles.clone()),
        attempts,
        notices,
    })
}

pub fn validate_candidate(source: &str) -> Result<(), String> {
    if !source.contains("LLVMFuzzerTestOneInput") {
        return Err("candidate does not define LLVMFuzzerTestOneInput".to_owned());
    }
    let lower = source.to_ascii_lowercase();
    if contains_call_identifier(&lower, "main") {
        return Err("candidate defines main()".to_owned());
    }
    for forbidden in [
        "system", "popen", "execve", "execl", "execvp", "execv", "fork", "vfork", "socket",
        "connect", "unlink", "remove", "chmod", "chown", "setuid", "setgid", "dlopen", "asm",
    ] {
        if contains_call_identifier(&lower, forbidden) {
            return Err(format!(
                "candidate contains forbidden primitive `{forbidden}()`"
            ));
        }
    }
    for forbidden in ["posix_spawn", "__asm__", "__asm"] {
        if contains_word(&lower, forbidden) {
            return Err(format!(
                "candidate contains forbidden primitive `{forbidden}`"
            ));
        }
    }
    Ok(())
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(needle) {
        let index = start + offset;
        let end = index + needle.len();
        let prev_ok = index == 0 || !is_ident_byte(bytes[index - 1]);
        let next_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        start = index + 1;
    }
    false
}

fn contains_call_identifier(haystack: &str, name: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(name) {
        let index = start + offset;
        let end = index + name.len();
        let prev_ok = index == 0 || !is_ident_byte(bytes[index - 1]);
        if prev_ok {
            let mut cursor = end;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'(' {
                return true;
            }
        }
        start = index + 1;
    }
    false
}

fn attempt_source(
    source: &str,
    workspace: &tempfile::TempDir,
    iteration: usize,
    options: &AgentOptions,
) -> Result<Verification, String> {
    let source_path = workspace.path().join(format!("attempt-{iteration}.c"));
    fs::write(&source_path, source).map_err(|error| error.to_string())?;
    let mut compile = options.compile.clone();
    compile.output = workspace.path().join(format!("attempt-{iteration}.bin"));
    match verify_source(&source_path, &compile, &options.oracle) {
        Ok(verification) => Ok(verification),
        Err(HarnessError::Compile { stderr, .. }) => Err(format!("compiler failed:\n{stderr}")),
        Err(error) => Err(error.to_string()),
    }
}

fn oracle_diagnostic(verification: &Verification) -> String {
    let mut diagnostic = String::new();
    for oracle in &verification.oracles {
        if !oracle.passed {
            let _ = writeln!(diagnostic, "{}: FAIL ({})", oracle.name, oracle.detail);
        }
    }
    for seed in &verification.seed_status {
        if seed.state != crate::model::SeedState::Valid {
            let _ = writeln!(
                diagnostic,
                "seed {}: {} ({})",
                seed.path,
                seed.state.as_str(),
                seed.detail
            );
        }
    }
    let _ = writeln!(
        diagnostic,
        "coverage: {:?}; baseline_edges={}",
        verification.coverage, verification.baseline_edges
    );
    diagnostic
}

fn relevant_type_snippets(entry: &EntryPoint, surface: &SurfaceReport) -> String {
    let mut snippets = String::new();
    for (name, snippet) in &surface.type_snippets {
        let relevant = entry
            .opaque_type
            .as_deref()
            .is_some_and(|opaque| opaque.contains(name))
            || entry
                .params
                .iter()
                .any(|param| param.canonical.contains(name));
        if relevant {
            let _ = writeln!(snippets, "{snippet}");
            if snippets.len() >= 3000 {
                break;
            }
        }
    }
    if snippets.is_empty() {
        for snippet in surface.type_snippets.values().take(3) {
            let _ = writeln!(snippets, "{snippet}");
        }
    }
    snippets
}

fn usage_examples(root: &Path, entry: &str) -> String {
    let mut usage = String::new();
    for example in mine_usage_examples(root, entry, 2) {
        let _ = writeln!(
            usage,
            "{}:{}:\n{}",
            example.path.display(),
            example.line,
            example.snippet
        );
        if usage.len() >= 3000 {
            break;
        }
    }
    usage
}

fn write_harness(path: &Path, source: &str) -> Result<(), HarnessError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| {
            HarnessError::io("create harness output directory", parent, source)
        })?;
    }
    fs::write(path, source)
        .map_err(|source| HarnessError::io("write verified harness", path, source))
}

fn rejected_path(out: &Path) -> PathBuf {
    let mut path = out.to_path_buf();
    let file_name = out.file_name().map_or_else(
        || "harness.c".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    path.set_file_name(format!("{file_name}.rejected.c"));
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_gate_rejects_main_and_process_primitives() {
        for source in [
            "int main(void) { return 0; }",
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }\nint main (void) { return 0; }",
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { system(\"id\"); return 0; }",
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { system (\"id\"); return 0; }",
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return socket(0, 0, 0); }",
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { __asm__ volatile(\"nop\"); }",
            "int not_a_harness(void) { return 0; }",
        ] {
            assert!(
                validate_candidate(source).is_err(),
                "expected rejection for {source}"
            );
        }
    }

    #[test]
    fn static_gate_accepts_a_clean_harness() {
        for source in [
            "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { (void)data; (void)size; return 0; }",
            "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { ares_parse_domain(data, size); return 0; }",
        ] {
            assert!(
                validate_candidate(source).is_ok(),
                "expected acceptance for {source}"
            );
        }
    }

    #[test]
    fn rejected_path_is_next_to_the_output() {
        assert_eq!(
            rejected_path(Path::new("/tmp/harness.c")),
            PathBuf::from("/tmp/harness.c.rejected.c")
        );
    }
}
