use std::fmt::Write as _;

use redzone_surface::EntryPoint;

pub const DOCTRINE: &str = "You are a local coding assistant for redzone, a keyless memory-corruption \
scanner. Never invent vulnerability claims, CVSS scores, affected versions, or exploit details. \
A harness proposal is not accepted until it compiles and passes judge_execution, judge_stderr, \
judge_inter_seed_divergence, judge_novelty, and judge_stability. Never define main(). Define only \
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size). Never use system, popen, exec*, \
fork, sockets, file removal, permission changes, dynamic loading, or inline assembly. Return code \
or a concrete diagnosis only.";

#[must_use]
pub fn environment_prompt() -> String {
    format!(
        "{DOCTRINE}\n\nExplain how to check whether Ollama and the configured model are installed \
         locally. Do not suggest a cloud API or an API key."
    )
}

#[must_use]
pub fn harness_fix_source_prompt(source: &str, compiler_error: &str) -> String {
    format!(
        "{DOCTRINE}\n\nThe current harness is:\n```c\n{source}\n```\n\nCompiler/oracle error:\n\
         {compiler_error}\n\nReturn the complete corrected C source in one ```c fenced block. Preserve \
         the libFuzzer entry point and do not add main()."
    )
}

#[must_use]
pub fn extract_code(response: &str) -> String {
    for fence in ["```c", "```C", "```"] {
        if let Some(start) = response.find(fence) {
            let body_start = response[start..]
                .find('\n')
                .map_or(response.len(), |offset| start + offset + 1);
            let rest = &response[body_start..];
            let body_end = rest.find("```").map_or(rest.len(), |offset| offset);
            let candidate = rest[..body_end].trim();
            if !candidate.is_empty() {
                return candidate.to_owned();
            }
        }
    }
    response.trim().to_owned()
}

#[must_use]
pub fn agent_harness_prompt(
    header: &str,
    signature: &str,
    type_snippets: &str,
    usage: &str,
    previous: Option<&str>,
    diagnostic: &str,
) -> String {
    let mut prompt = String::new();
    prompt.push_str(DOCTRINE);
    let _ = writeln!(prompt, "\n\nTarget header: #include \"{header}\"");
    let _ = writeln!(prompt, "API signature: {signature}");
    if !type_snippets.is_empty() {
        let _ = writeln!(
            prompt,
            "\nType definitions:\n{}",
            truncate(type_snippets, 3000)
        );
    }
    if !usage.is_empty() {
        let _ = writeln!(
            prompt,
            "\nReal usage example from tests/examples:\n{}",
            truncate(usage, 3000)
        );
    }
    if let Some(previous) = previous {
        let _ = writeln!(
            prompt,
            "\nPrevious attempt:\n```c\n{}\n```",
            truncate(previous, 3000)
        );
    }
    if !diagnostic.is_empty() {
        let _ = writeln!(
            prompt,
            "\nExact compiler/oracle failure:\n{}",
            truncate(diagnostic, 2000)
        );
    }
    prompt.push_str(
        "\n\nReturn exactly one ```c fenced block with the complete harness. Preserve the \
         libFuzzer entry point and never add main().",
    );
    truncate(&prompt, 8000).to_owned()
}

fn truncate(value: &str, limit: usize) -> &str {
    if value.len() <= limit {
        value
    } else {
        let mut end = limit;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        &value[..end]
    }
}

#[must_use]
pub fn harness_fix_prompt(entry: &EntryPoint, compiler_error: &str) -> String {
    format!(
        "{DOCTRINE}\n\nEntry point: {}\nShape: {}\nSignature: {}\nFile: {}:{}\nProducer: {}\n\
         Refusal: {}\n\nCompiler error:\n{}\n\nPropose a minimal corrected harness body. Do not \
         claim it is verified.",
        entry.name,
        entry.shape.as_str(),
        entry.signature,
        entry.file.display(),
        entry.line,
        entry
            .producer
            .as_ref()
            .map_or("none", |producer| producer.name.as_str()),
        entry.refusal.map_or("none", |refusal| refusal.as_str()),
        compiler_error,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_a_fenced_c_block() {
        let response = "here is the fix\n```c\nint main(void) { return 0; }\n```\n";
        assert_eq!(extract_code(response), "int main(void) { return 0; }");
    }

    #[test]
    fn plain_source_is_returned_trimmed() {
        assert_eq!(extract_code("  int x;  "), "int x;");
    }

    #[test]
    fn source_prompt_keeps_the_doctrine_and_error() {
        let prompt = harness_fix_source_prompt("int LLVMFuzzerTestOneInput", "undefined symbol");
        assert!(prompt.contains("judge_execution"));
        assert!(prompt.contains("undefined symbol"));
        assert!(prompt.contains("```c"));
    }
}
