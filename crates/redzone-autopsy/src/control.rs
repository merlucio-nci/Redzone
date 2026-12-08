use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use redzone_core::SanitizerReport;
use serde::{Deserialize, Serialize};

use crate::error::AutopsyError;
use crate::heatmap::{ByteRole, InfluenceMap};

pub const DEFAULT_GDB_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlledTarget {
    pub target: String,

    pub observed_value: u64,

    pub input_offset: usize,

    pub controlled_bytes: usize,

    pub endianness: String,

    pub method: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GdbProbe {
    pub executed: bool,

    pub signal: Option<String>,

    pub fault_address: Option<u64>,

    pub registers: BTreeMap<String, u64>,

    pub instruction: Option<String>,

    pub backtrace: Vec<String>,

    #[serde(default)]
    pub stack_words: Vec<(usize, u64)>,

    pub raw: String,

    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlEvidence {
    pub crash_hash: Option<String>,

    pub direct: Vec<ControlledTarget>,

    pub probe: Vec<ControlledTarget>,

    pub gdb: GdbProbe,

    pub pattern_length: usize,

    pub notes: Vec<String>,
}

impl ControlEvidence {
    #[must_use]
    pub fn matches(&self) -> Vec<&ControlledTarget> {
        self.direct.iter().chain(self.probe.iter()).collect()
    }

    #[must_use]
    pub fn has_control(&self) -> bool {
        !self.direct.is_empty() || !self.probe.is_empty()
    }
}

#[must_use]
pub fn target_args(template: &[String], input: &Path) -> Vec<String> {
    let mut args = Vec::with_capacity(template.len() + 1);
    let mut replaced = false;
    for arg in template {
        if arg == "@@" {
            args.push(input.display().to_string());
            replaced = true;
        } else {
            args.push(arg.clone());
        }
    }
    if !replaced {
        args.push(input.display().to_string());
    }
    args
}

#[must_use]
pub fn control_from_report(
    report: &SanitizerReport,
    input: &[u8],
    crash_hash: Option<&str>,
) -> ControlEvidence {
    let mut direct = Vec::new();
    let mut registers = asan_header_registers(&report.raw);
    if let Some(fault) = report.fault_address {
        registers.insert("FaultAddress".to_owned(), fault);
    }
    for (name, value) in registers {
        if let Some((offset, width, endianness)) = find_input_window(input, value) {
            direct.push(ControlledTarget {
                target: name,
                observed_value: value,
                input_offset: offset,
                controlled_bytes: width,
                endianness,
                method: "direct_poc_window".to_owned(),
            });
        }
    }
    direct.sort_by(|left, right| left.target.cmp(&right.target));
    ControlEvidence {
        crash_hash: crash_hash.map(ToOwned::to_owned),
        direct,
        probe: Vec::new(),
        gdb: GdbProbe::default(),
        pattern_length: 0,
        notes: vec![
            "Direct matches are heuristic: a 4/8-byte window in the original PoC may occur by chance."
                .to_owned(),
        ],
    }
}

pub fn probe_control(
    target: &Path,
    input: &[u8],
    template: &[String],
    timeout: Duration,
) -> Result<ControlEvidence, AutopsyError> {
    probe_control_guided(target, input, None, template, timeout)
}

#[allow(clippy::too_many_lines)]
pub fn probe_control_guided(
    target: &Path,
    input: &[u8],
    influence: Option<&InfluenceMap>,
    template: &[String],
    timeout: Duration,
) -> Result<ControlEvidence, AutopsyError> {
    let mut notes = Vec::new();
    if input.is_empty() {
        notes.push("empty input; no cyclic probe attempted".to_owned());
        return Ok(ControlEvidence {
            crash_hash: None,
            direct: Vec::new(),
            probe: Vec::new(),
            gdb: GdbProbe::default(),
            pattern_length: 0,
            notes,
        });
    }
    if !gdb_available() {
        notes.push("gdb is not installed; control prover skipped".to_owned());
        return Ok(ControlEvidence {
            crash_hash: None,
            direct: Vec::new(),
            probe: Vec::new(),
            gdb: GdbProbe::default(),
            pattern_length: 0,
            notes,
        });
    }

    let pattern_length = input.len().clamp(256, MAX_PATTERN);
    let pattern = generate_cyclic(pattern_length);
    let mut last_probe = GdbProbe::default();

    if let Some(influence) = influence
        && influence.bytes.iter().any(|byte| {
            matches!(
                byte.role,
                ByteRole::AddressControl | ByteRole::LayoutShift | ByteRole::Inert
            )
        })
    {
        for (start, span_len) in guided_spans(input, influence) {
            let span_len = span_len.min(pattern_length);
            if span_len < 4 || start + span_len > input.len() {
                continue;
            }
            let mut probe_input = input.to_vec();
            probe_input[start..start + span_len].copy_from_slice(&pattern[..span_len]);
            let temp = tempfile::NamedTempFile::new()
                .map_err(|source| AutopsyError::io("create guided probe input", target, source))?;
            fs::write(temp.path(), &probe_input).map_err(|source| {
                AutopsyError::io("write guided probe input", temp.path(), source)
            })?;
            let args = target_args(template, temp.path());
            let gdb = run_gdb_probe(target, &args, timeout)?;
            last_probe = gdb.clone();
            if !gdb.executed {
                notes.push(format!(
                    "guided probe at 0x{start:x} did not produce a usable stop"
                ));
                continue;
            }
            let mut matches = matches_for_probe(&gdb, &pattern, pattern_length);
            if !matches.is_empty() {
                for matched in &mut matches {
                    matched.input_offset = matched.input_offset.saturating_add(start);
                    "debruijn_guided".clone_into(&mut matched.method);
                }
                notes.push(format!(
                    "guided cyclic pattern matched in span 0x{start:x}+0x{span_len:x}"
                ));
                return Ok(ControlEvidence {
                    crash_hash: None,
                    direct: Vec::new(),
                    probe: matches,
                    gdb,
                    pattern_length,
                    notes,
                });
            }
            notes.push(format!(
                "guided probe at 0x{start:x}+0x{span_len:x} produced no pattern match"
            ));
        }
    }

    for header in [0usize, 8, 16] {
        if header >= input.len() {
            continue;
        }
        let mut probe_input = Vec::with_capacity(pattern_length);
        probe_input.extend_from_slice(&input[..header]);
        probe_input.extend_from_slice(&pattern[..pattern_length - header]);
        let temp = tempfile::NamedTempFile::new()
            .map_err(|source| AutopsyError::io("create probe input", target, source))?;
        fs::write(temp.path(), &probe_input)
            .map_err(|source| AutopsyError::io("write probe input", temp.path(), source))?;
        let args = target_args(template, temp.path());
        let gdb = run_gdb_probe(target, &args, timeout)?;
        last_probe = gdb.clone();
        if !gdb.executed {
            notes.push(format!(
                "gdb probe with {header}-byte header did not produce a usable stop"
            ));
            continue;
        }
        let matches = matches_for_probe(&gdb, &pattern, pattern_length);
        if !matches.is_empty() {
            notes.push(format!(
                "cyclic pattern matched with {header}-byte original header preserved"
            ));
            return Ok(ControlEvidence {
                crash_hash: None,
                direct: Vec::new(),
                probe: matches,
                gdb,
                pattern_length,
                notes,
            });
        }
        notes.push(format!(
            "gdb probe with {header}-byte header produced no pattern match"
        ));
    }

    Ok(ControlEvidence {
        crash_hash: None,
        direct: Vec::new(),
        probe: Vec::new(),
        gdb: last_probe,
        pattern_length,
        notes,
    })
}

fn guided_spans(input: &[u8], influence: &InfluenceMap) -> Vec<(usize, usize)> {
    let mut roles: Vec<Option<ByteRole>> = vec![None; input.len()];
    for byte in &influence.bytes {
        if byte.offset < roles.len() {
            roles[byte.offset] = Some(byte.role);
        }
    }
    let mut spans = Vec::new();
    let mut start = None;
    for (offset, role) in roles.iter().enumerate() {
        let usable = role.is_some_and(|role| {
            matches!(
                role,
                ByteRole::AddressControl | ByteRole::LayoutShift | ByteRole::Inert
            )
        });
        if usable {
            if start.is_none() {
                start = Some(offset);
            }
        } else if let Some(begin) = start.take()
            && offset - begin >= 4
        {
            spans.push((begin, offset - begin));
        }
    }
    if let Some(begin) = start
        && input.len() - begin >= 4
    {
        spans.push((begin, input.len() - begin));
    }
    spans.sort_by(|left, right| {
        let left_control = roles[left.0..left.0 + left.1]
            .iter()
            .filter(|role| **role == Some(ByteRole::AddressControl))
            .count();
        let right_control = roles[right.0..right.0 + right.1]
            .iter()
            .filter(|role| **role == Some(ByteRole::AddressControl))
            .count();
        right_control
            .cmp(&left_control)
            .then_with(|| right.1.cmp(&left.1))
            .then_with(|| left.0.cmp(&right.0))
    });
    spans.truncate(3);
    spans
}

pub const MAX_PATTERN: usize = 65_536;

#[must_use]
pub fn generate_cyclic(length: usize) -> Vec<u8> {
    let alphabet = b"abcdefghijklmnopqrstuvwxyz";
    let sequence = de_bruijn(alphabet.len(), 4);
    let mut pattern = Vec::with_capacity(length);
    for digit in sequence {
        pattern.push(alphabet[digit % alphabet.len()]);
        if pattern.len() == length {
            break;
        }
    }
    while pattern.len() < length {
        pattern.push(alphabet[pattern.len() % alphabet.len()]);
    }
    pattern
}

#[must_use]
pub fn cyclic_offset(pattern: &[u8], value: u64) -> Option<(usize, usize, &'static str)> {
    if value == 0 {
        return None;
    }
    let little8 = value.to_le_bytes();
    let big8 = value.to_be_bytes();
    if let Some(offset) = window_offset(pattern, &little8) {
        return Some((offset, 8, "little"));
    }
    if let Some(offset) = window_offset(pattern, &big8) {
        return Some((offset, 8, "big"));
    }
    let low = u32::try_from(value & 0xffff_ffff).unwrap_or_default();
    let little4 = low.to_le_bytes();
    let big4 = low.to_be_bytes();
    if let Some(offset) = window_offset(pattern, &little4) {
        return Some((offset, 4, "little"));
    }
    if let Some(offset) = window_offset(pattern, &big4) {
        return Some((offset, 4, "big"));
    }
    None
}

fn window_offset(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn matches_for_probe(
    gdb: &GdbProbe,
    pattern: &[u8],
    pattern_length: usize,
) -> Vec<ControlledTarget> {
    let mut matches = Vec::new();
    let mut values: Vec<(String, u64)> =
        gdb.registers.iter().map(|(k, v)| (k.clone(), *v)).collect();
    if let Some(fault) = gdb.fault_address {
        values.push(("FaultAddress".to_owned(), fault));
    }
    for (offset, value) in &gdb.stack_words {
        values.push((format!("Stack[RSP+0x{offset:x}]"), *value));
    }
    values.sort_by(|left, right| left.0.cmp(&right.0));
    for (name, value) in values {
        if let Some((offset, width, endianness)) =
            cyclic_offset(&pattern[..pattern_length.min(pattern.len())], value)
        {
            matches.push(ControlledTarget {
                target: name,
                observed_value: value,
                input_offset: offset,
                controlled_bytes: width,
                endianness: endianness.to_owned(),
                method: "debruijn_cyclic".to_owned(),
            });
        }
    }
    matches.sort_by(|left, right| {
        priority(&left.target)
            .cmp(&priority(&right.target))
            .then_with(|| left.input_offset.cmp(&right.input_offset))
    });
    matches
}

fn priority(target: &str) -> u8 {
    match target {
        "rip" | "eip" => 0,
        "FaultAddress" => 1,
        "rsp" | "esp" => 2,
        target if target.starts_with("Stack[") => 3,
        "rbp" | "ebp" => 4,
        _ => 5,
    }
}

fn find_input_window(input: &[u8], value: u64) -> Option<(usize, usize, String)> {
    if value == 0 {
        return None;
    }
    let little8 = value.to_le_bytes();
    let big8 = value.to_be_bytes();
    if let Some(offset) = window_offset(input, &little8) {
        return Some((offset, 8, "little".to_owned()));
    }
    if let Some(offset) = window_offset(input, &big8) {
        return Some((offset, 8, "big".to_owned()));
    }
    let low = u32::try_from(value & 0xffff_ffff).unwrap_or_default();
    let little4 = low.to_le_bytes();
    let big4 = low.to_be_bytes();
    if let Some(offset) = window_offset(input, &little4) {
        return Some((offset, 4, "little".to_owned()));
    }
    if let Some(offset) = window_offset(input, &big4) {
        return Some((offset, 4, "big".to_owned()));
    }
    None
}

fn asan_header_registers(raw: &str) -> BTreeMap<String, u64> {
    let mut registers = BTreeMap::new();
    for line in raw.lines().take(4) {
        if !line.contains(" at pc ") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for (index, token) in tokens.iter().enumerate() {
            if matches!(*token, "pc" | "bp" | "sp")
                && let Some(value) = tokens.get(index + 1).and_then(|value| parse_hex(value))
            {
                registers.insert(token.to_uppercase(), value);
            }
        }
    }
    registers
}

fn parse_hex(value: &str) -> Option<u64> {
    let value = value.trim().trim_start_matches("0x");
    u64::from_str_radix(value, 16).ok()
}

fn gdb_asan_options() -> String {
    gdb_asan_options_with(&std::env::var("ASAN_OPTIONS").unwrap_or_default())
}

fn gdb_asan_options_with(current: &str) -> String {
    let mut parts: Vec<&str> = current
        .split(':')
        .filter(|part| !part.is_empty() && !part.starts_with("detect_leaks="))
        .collect();
    parts.push("detect_leaks=0");
    parts.join(":")
}

fn gdb_available() -> bool {
    Command::new("gdb")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn run_gdb_probe(
    target: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<GdbProbe, AutopsyError> {
    run_gdb_script(target, args, timeout, GDB_SCRIPT)
}

pub(crate) fn run_gdb_script(
    target: &Path,
    args: &[String],
    timeout: Duration,
    script_contents: &str,
) -> Result<GdbProbe, AutopsyError> {
    let directory = tempfile::tempdir()
        .map_err(|source| AutopsyError::io("create gdb temp directory", target, source))?;
    let script = directory.path().join("gdb.cmd");
    fs::write(&script, script_contents)
        .map_err(|source| AutopsyError::io("write gdb script", &script, source))?;

    let mut command = if setarch_available() {
        let mut command = Command::new("setarch");
        command.arg("-R").arg("gdb");
        command
    } else {
        Command::new("gdb")
    };
    command
        .arg("-batch")
        .arg("-nx")
        .arg("-x")
        .arg(&script)
        .arg("--args")
        .arg(target)
        .args(args);
    command
        .env("ASAN_OPTIONS", gdb_asan_options())
        .env("LSAN_OPTIONS", "detect_leaks=0");

    let (status, stdout, stderr, timed_out) = run_with_timeout(command, timeout)?;
    let mut raw = stdout;
    if !stderr.trim().is_empty() {
        raw.push_str("\n--- stderr ---\n");
        raw.push_str(&stderr);
    }
    let parsed = parse_gdb_output(&raw);
    let mut probe = parsed;
    probe.raw = truncate(&raw, 64 * 1024);
    probe.executed = probe.executed
        || raw.contains("===REDZONE_REGISTERS===")
        || raw.contains("Program received signal");
    if timed_out {
        probe.notes.push(format!(
            "gdb probe timed out after {} seconds",
            timeout.as_secs()
        ));
    }
    if let Some(status) = status
        && !status.success()
        && !probe.executed
    {
        probe.notes.push(format!("gdb exited with {status}"));
    }
    Ok(probe)
}

fn parse_gdb_output(raw: &str) -> GdbProbe {
    let mut probe = GdbProbe::default();
    let mut section = "";
    let mut backtrace = Vec::new();
    let mut stack_word_index = 0_usize;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "===REDZONE_REGISTERS===" {
            section = "registers";
            continue;
        }
        if trimmed == "===REDZONE_SIGINFO===" {
            section = "siginfo";
            continue;
        }
        if trimmed == "===REDZONE_DISASM===" {
            section = "disasm";
            continue;
        }
        if trimmed == "===REDZONE_STACK===" {
            section = "stack";
            continue;
        }
        if trimmed == "===REDZONE_BACKTRACE===" {
            section = "backtrace";
            continue;
        }
        if trimmed == "===REDZONE_END===" {
            break;
        }
        if trimmed.contains("Program received signal") {
            probe.signal = Some(trimmed.to_owned());
        }
        match section {
            "registers" => {
                let mut tokens = trimmed.split_whitespace();
                let Some(name) = tokens.next() else {
                    continue;
                };
                let Some(value) = tokens.next().and_then(parse_hex) else {
                    continue;
                };
                if is_register(name) {
                    probe.registers.insert(name.to_owned(), value);
                }
            }
            "siginfo" => {
                if let Some((_, value)) = trimmed.split_once('=')
                    && let Some(address) = parse_hex(value.trim())
                {
                    probe.fault_address = Some(address);
                }
            }
            "disasm" => {
                if probe.instruction.is_none() && trimmed.contains("0x") {
                    probe.instruction = Some(trimmed.to_owned());
                }
            }
            "stack" => {
                if let Some((_, values)) = trimmed.split_once(':') {
                    for word in values.split_whitespace() {
                        if let Some(value) = parse_hex(word) {
                            probe
                                .stack_words
                                .push((stack_word_index.saturating_mul(8), value));
                            stack_word_index += 1;
                        }
                    }
                }
            }
            "backtrace" => {
                if trimmed.starts_with('#') {
                    backtrace.push(trimmed.to_owned());
                }
            }
            _ => {}
        }
    }
    probe.backtrace = backtrace;
    probe
}

fn is_register(name: &str) -> bool {
    if matches!(name, "pc" | "sp" | "lr") {
        return true;
    }
    if let Some(index) = name.strip_prefix('x')
        && index.parse::<u8>().is_ok_and(|index| index <= 30)
    {
        return true;
    }
    matches!(
        name,
        "rip"
            | "eip"
            | "rsp"
            | "esp"
            | "rbp"
            | "ebp"
            | "rax"
            | "eax"
            | "rbx"
            | "ebx"
            | "rcx"
            | "ecx"
            | "rdx"
            | "edx"
            | "rsi"
            | "esi"
            | "rdi"
            | "edi"
            | "r8"
            | "r9"
            | "r10"
            | "r11"
            | "r12"
            | "r13"
            | "r14"
            | "r15"
    )
}

fn setarch_available() -> bool {
    Command::new("setarch")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn run_with_timeout(
    mut command: Command,
    timeout: Duration,
) -> Result<(Option<std::process::ExitStatus>, String, String, bool), AutopsyError> {
    let stdout = tempfile::NamedTempFile::new()
        .map_err(|source| AutopsyError::io("create gdb stdout", "gdb", source))?;
    let stderr = tempfile::NamedTempFile::new()
        .map_err(|source| AutopsyError::io("create gdb stderr", "gdb", source))?;
    let stdout_file = stdout
        .as_file()
        .try_clone()
        .map_err(|source| AutopsyError::io("clone gdb stdout", "gdb", source))?;
    let stderr_file = stderr
        .as_file()
        .try_clone()
        .map_err(|source| AutopsyError::io("clone gdb stderr", "gdb", source))?;
    command
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));
    let mut child = command.spawn().map_err(|source| AutopsyError::Tool {
        tool: "gdb".to_owned(),
        reason: format!("could not start: {source}"),
    })?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok((
                    Some(status),
                    read_file(stdout.path()),
                    read_file(stderr.path()),
                    false,
                ));
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok((
                    None,
                    read_file(stdout.path()),
                    read_file(stderr.path()),
                    true,
                ));
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(source) => {
                return Err(AutopsyError::Tool {
                    tool: "gdb".to_owned(),
                    reason: format!("wait failed: {source}"),
                });
            }
        }
    }
}

fn read_file(path: &Path) -> String {
    let Ok(mut file) = fs::File::open(path) else {
        return String::new();
    };
    let mut buffer = Vec::new();
    let _ = file.read_to_end(&mut buffer);
    String::from_utf8_lossy(&buffer).into_owned()
}

fn truncate(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        value.to_owned()
    } else {
        value.chars().take(limit).collect()
    }
}

pub const GDB_SCRIPT: &str = r"set pagination off
set confirm off
set print pretty off
set disassembly-flavor intel
run
echo \n===REDZONE_REGISTERS===\n
info registers
echo \n===REDZONE_SIGINFO===\n
p/x $_siginfo._sifields._sigfault.si_addr
echo \n===REDZONE_DISASM===\n
x/4i $pc
echo \n===REDZONE_STACK===\n
x/8gx $rsp
echo \n===REDZONE_BACKTRACE===\n
bt 8
echo \n===REDZONE_END===\n
quit
";

#[allow(clippy::many_single_char_names)]
fn de_bruijn(k: usize, n: usize) -> Vec<usize> {
    #[allow(clippy::many_single_char_names)]
    fn db(t: usize, p: usize, k: usize, n: usize, a: &mut [usize], sequence: &mut Vec<usize>) {
        if t > n {
            if n.is_multiple_of(p) {
                sequence.extend_from_slice(&a[1..=p]);
            }
        } else {
            a[t] = a[t - p];
            db(t + 1, p, k, n, a, sequence);
            for value in a[t - p] + 1..k {
                a[t] = value;
                db(t + 1, t, k, n, a, sequence);
            }
        }
    }
    let mut a = vec![0; k * n + 1];
    let mut sequence = Vec::new();
    db(1, 1, k, n, &mut a, &mut sequence);
    sequence
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyclic_pattern_is_unique_for_four_byte_windows() {
        let pattern = generate_cyclic(4096);
        let mut seen = std::collections::BTreeSet::new();
        for window in pattern.windows(4) {
            assert!(seen.insert(window.to_vec()), "duplicate 4-byte window");
        }
    }

    #[test]
    fn cyclic_offset_finds_an_eight_byte_window() {
        let pattern = generate_cyclic(512);
        let expected = 123usize;
        let value = u64::from_le_bytes(pattern[expected..expected + 8].try_into().unwrap());
        let (offset, width, endianness) = cyclic_offset(&pattern, value).unwrap();
        assert_eq!(offset, expected);
        assert_eq!(width, 8);
        assert_eq!(endianness, "little");
    }

    #[test]
    fn direct_match_finds_input_window() {
        let input = b"AAAABBBBCCCC";
        let value = u64::from_le_bytes(*b"BBBBCCCC");
        let (offset, width, _) = find_input_window(input, value).unwrap();
        assert_eq!(offset, 4);
        assert_eq!(width, 8);
    }

    #[test]
    fn target_args_expands_atat() {
        let args = target_args(
            &["--file".to_owned(), "@@".to_owned()],
            Path::new("/tmp/in"),
        );
        assert_eq!(args, vec!["--file", "/tmp/in"]);
    }

    #[test]
    fn target_args_appends_input_when_no_placeholder() {
        let args = target_args(&["--quiet".to_owned()], Path::new("/tmp/in"));
        assert_eq!(args, vec!["--quiet", "/tmp/in"]);
    }

    #[test]
    fn parses_stack_words_with_byte_offsets() {
        let raw = "===REDZONE_STACK===\n0x7fffffffe000: 0x6161616161616162 0x6161616361616164\n===REDZONE_END===\n";
        let probe = parse_gdb_output(raw);
        assert_eq!(
            probe.stack_words,
            vec![(0, 0x6161_6161_6161_6162), (8, 0x6161_6163_6161_6164)]
        );
    }

    #[test]
    fn recognizes_arm64_registers() {
        for name in ["pc", "sp", "lr", "x0", "x30"] {
            assert!(is_register(name), "{name} must be recognized");
        }
        assert!(!is_register("x31"));
        assert!(!is_register("not_a_register"));
    }

    #[test]
    fn stack_words_rank_after_rsp() {
        assert!(priority("rip") < priority("FaultAddress"));
        assert!(priority("FaultAddress") < priority("rsp"));
        assert!(priority("rsp") < priority("Stack[RSP+0x8]"));
        assert!(priority("Stack[RSP+0x8]") < priority("rbp"));
    }

    #[test]
    fn guided_spans_prefer_address_control() {
        let input = b"AAAABBBBCCCCDDDD";
        let map = InfluenceMap {
            input_len: input.len(),
            probes_run: 16,
            baseline_fault: Some(0x1000),
            baseline_hash: Some("hash".to_owned()),
            bytes: (0..16)
                .map(|offset| crate::heatmap::ByteInfluence {
                    offset,
                    original: input[offset],
                    mutated: input[offset] ^ 0xff,
                    role: if (4..8).contains(&offset) {
                        ByteRole::AddressControl
                    } else {
                        ByteRole::Inert
                    },
                    fault_address: Some(0x2000),
                    stack_hash: Some("hash".to_owned()),
                    timed_out: false,
                    note: None,
                })
                .collect(),
            notes: Vec::new(),
        };
        let spans = guided_spans(input, &map);
        assert!(!spans.is_empty());
        let (start, len) = spans[0];
        assert!(start <= 4 && start + len >= 8);
    }

    #[test]
    fn gdb_environment_disables_leak_detection() {
        assert_eq!(
            gdb_asan_options_with("abort_on_error=1:symbolize=1"),
            "abort_on_error=1:symbolize=1:detect_leaks=0"
        );
        assert_eq!(
            gdb_asan_options_with("detect_leaks=1:abort_on_error=1"),
            "abort_on_error=1:detect_leaks=0"
        );
        assert_eq!(gdb_asan_options_with(""), "detect_leaks=0");
    }
}
