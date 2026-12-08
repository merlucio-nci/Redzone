use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use redzone_core::SanitizerReport;
use redzone_fuzz::{ReplayOptions, replay_input};
use serde::{Deserialize, Serialize};

use crate::control::{GdbProbe, run_gdb_script, target_args};
use crate::error::AutopsyError;
use crate::heap::{ChunkRelation, parse_heap};

pub const DEFAULT_ASAN_SHADOW_OFFSET: u64 = 0x7fff_8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostRedzone {
    AsanStopped,

    SecondCrash,

    NoSecondCrash,

    Skipped,

    Unknown,
}

impl PostRedzone {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AsanStopped => "asan_stopped",
            Self::SecondCrash => "second_crash",
            Self::NoSecondCrash => "no_second_crash",
            Self::Skipped => "skipped",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabPlan {
    pub breakpoint: String,

    pub file: String,

    pub line: u32,

    pub function: String,

    pub range_start: u64,

    pub range_end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabEvidence {
    pub attempted: bool,

    pub unpoisoned: bool,

    pub breakpoint: Option<String>,

    pub range: Option<(u64, u64)>,

    pub script: Option<String>,

    pub gdb: GdbProbe,

    pub post_redzone: PostRedzone,

    pub notes: Vec<String>,
}

impl LabEvidence {
    #[must_use]
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            attempted: false,
            unpoisoned: false,
            breakpoint: None,
            range: None,
            script: None,
            gdb: GdbProbe::default(),
            post_redzone: PostRedzone::Skipped,
            notes: vec![reason.into()],
        }
    }
}

pub fn lab_plan(report: &SanitizerReport, unpoison_bytes: usize) -> Result<LabPlan, String> {
    let frame = report
        .frames
        .iter()
        .find(|frame| {
            frame.is_symbolized()
                && !frame.function.starts_with("__asan")
                && !frame.function.starts_with("__interceptor")
                && !frame
                    .file
                    .as_deref()
                    .is_some_and(|file| file.starts_with("/usr/"))
        })
        .ok_or_else(|| "no symbolized target frame for the lab breakpoint".to_owned())?;
    let file = frame
        .file
        .clone()
        .ok_or_else(|| "lab frame has no source file".to_owned())?;
    validate_gdb_breakpoint_file(&file)?;
    let line = frame
        .line
        .ok_or_else(|| "lab frame has no source line".to_owned())?;
    let fault = report
        .fault_address
        .ok_or_else(|| "ASAN report has no fault address".to_owned())?;
    let heap = parse_heap(&report.raw);
    let bytes = unpoison_bytes.clamp(64, 1024 * 1024) as u64;
    let (start, end) = match (heap.relation, heap.chunk_start, heap.chunk_end) {
        (ChunkRelation::After, _, Some(chunk_end)) => (chunk_end, chunk_end.saturating_add(bytes)),
        (ChunkRelation::Before, Some(chunk_start), _) => {
            (chunk_start.saturating_sub(bytes), chunk_start)
        }
        _ => (
            fault.saturating_sub(bytes / 2),
            fault.saturating_add(bytes / 2),
        ),
    };
    let range_start = start & !7;
    let range_end = end.saturating_add(7) & !7;
    Ok(LabPlan {
        breakpoint: format!("{file}:{line}"),
        file,
        line,
        function: frame.function.clone(),
        range_start,
        range_end,
    })
}

pub fn probe_lab(
    target: &Path,
    report: &SanitizerReport,
    input: &[u8],
    template: &[String],
    timeout: Duration,
    unpoison_bytes: usize,
) -> Result<LabEvidence, AutopsyError> {
    if input.is_empty() {
        return Ok(LabEvidence::skipped("empty input; redzone lab skipped"));
    }
    if std::env::consts::ARCH != "x86_64" {
        return Ok(LabEvidence::skipped(format!(
            "redzone lab currently supports x86-64 only (host is {})",
            std::env::consts::ARCH
        )));
    }
    let mut notes = vec![
        "LAB-ONLY: the redzone shadow was temporarily marked addressable.".to_owned(),
        "This result is not a production exploitability claim and is NOT DISCLOSABLE.".to_owned(),
    ];
    let fresh_report = if setarch_available() {
        match replay_with_setarch(target, input, timeout) {
            Ok(Some(fresh)) => {
                notes.push(
                    "baseline replay under setarch -R matched the GDB lab address space".to_owned(),
                );
                Some(fresh)
            }
            Ok(None) => {
                notes.push(
                    "baseline replay under setarch -R did not reproduce; using the stored report"
                        .to_owned(),
                );
                None
            }
            Err(error) => {
                notes.push(format!(
                    "baseline replay under setarch -R failed: {error}; using the stored report"
                ));
                None
            }
        }
    } else {
        notes.push("setarch is unavailable; using the stored report addresses".to_owned());
        None
    };
    let report = fresh_report.as_ref().unwrap_or(report);
    let plan = match lab_plan(report, unpoison_bytes) {
        Ok(plan) => plan,
        Err(reason) => return Ok(LabEvidence::skipped(reason)),
    };
    let temp = tempfile::NamedTempFile::new()
        .map_err(|source| AutopsyError::io("create lab input", target, source))?;
    fs::write(temp.path(), input)
        .map_err(|source| AutopsyError::io("write lab input", temp.path(), source))?;
    let args = target_args(template, temp.path());
    let shadow_offset = dynamic_shadow_offset(report);
    let script = lab_gdb_script(&plan, shadow_offset);
    let gdb = run_gdb_script(target, &args, timeout, &script)?;
    let unpoisoned = gdb.raw.contains("===REDZONE_LAB_UNPOISONED===");
    let post_redzone = if !unpoisoned {
        if gdb
            .signal
            .as_deref()
            .is_some_and(|signal| signal.contains("SIGABRT"))
        {
            PostRedzone::AsanStopped
        } else {
            PostRedzone::Skipped
        }
    } else if gdb.signal.is_some() {
        PostRedzone::SecondCrash
    } else {
        PostRedzone::NoSecondCrash
    };
    if !unpoisoned {
        notes.push(
            "the lab breakpoint was not reached; ASAN likely stopped before the target line"
                .to_owned(),
        );
    }
    Ok(LabEvidence {
        attempted: true,
        unpoisoned,
        breakpoint: Some(plan.breakpoint),
        range: Some((plan.range_start, plan.range_end)),
        script: Some(script),
        gdb,
        post_redzone,
        notes,
    })
}

fn validate_gdb_breakpoint_file(file: &str) -> Result<(), String> {
    if file.is_empty()
        || file.chars().any(|character| {
            character.is_control()
                || character.is_whitespace()
                || matches!(
                    character,
                    '\n' | '\r' | '\0' | ';' | '`' | '"' | '\'' | '\\'
                )
        })
    {
        return Err(format!(
            "lab frame file `{file}` contains characters that are unsafe in a GDB breakpoint"
        ));
    }
    Ok(())
}

fn setarch_available() -> bool {
    Command::new("setarch")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn replay_with_setarch(
    target: &Path,
    input: &[u8],
    timeout: Duration,
) -> Result<Option<SanitizerReport>, AutopsyError> {
    let temp = tempfile::NamedTempFile::new()
        .map_err(|source| AutopsyError::io("create lab replay input", target, source))?;
    fs::write(temp.path(), input)
        .map_err(|source| AutopsyError::io("write lab replay input", temp.path(), source))?;
    let mut options = ReplayOptions::new(target);
    options.timeout = timeout;
    options.command_prefix = vec!["setarch".to_owned(), "-R".to_owned()];
    let replay = replay_input(temp.path(), &options)?;
    if replay.reproduced {
        Ok(Some(SanitizerReport::parse(&replay.sanitizer_report)))
    } else {
        Ok(None)
    }
}

fn dynamic_shadow_offset(report: &SanitizerReport) -> u64 {
    let Some(app) = report.fault_address else {
        return DEFAULT_ASAN_SHADOW_OFFSET;
    };
    let Some(shadow_row) = report.raw.lines().find_map(|line| {
        line.trim()
            .strip_prefix("=>0x")
            .and_then(|rest| rest.split(':').next())
            .and_then(|value| u64::from_str_radix(value, 16).ok())
    }) else {
        return DEFAULT_ASAN_SHADOW_OFFSET;
    };
    let computed = shadow_row.wrapping_sub((app & !127) >> 3);
    if computed.trailing_zeros() >= 12 && (0x7ff0_0000..=0x8000_0000).contains(&computed) {
        computed
    } else {
        DEFAULT_ASAN_SHADOW_OFFSET
    }
}

#[must_use]
pub fn lab_gdb_script(plan: &LabPlan, shadow_offset: u64) -> String {
    format!(
        r"set pagination off
set confirm off
set print pretty off
set disassembly-flavor intel
break {breakpoint}
commands
  silent
  set $rz_start = {range_start:#x}
  set $rz_end = {range_end:#x}
  set $rz_shadow = ($rz_start >> 3) + {shadow_offset:#x}
  set $rz_count = (($rz_end - $rz_start) >> 3) + 1
  while $rz_count > 0
    set {{unsigned char}}$rz_shadow = 0
    set $rz_shadow = $rz_shadow + 1
    set $rz_count = $rz_count - 1
  end
  echo \n===REDZONE_LAB_UNPOISONED===\n
  disable $bpnum
  continue
end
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
",
        breakpoint = plan.breakpoint,
        range_start = plan.range_start,
        range_end = plan.range_end,
        shadow_offset = shadow_offset
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const OOB_WRITE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));

    #[test]
    fn plans_the_heap_redzone_after_the_chunk() {
        let report = SanitizerReport::parse(OOB_WRITE);
        let plan = lab_plan(&report, 4096).unwrap();
        assert!(plan.breakpoint.contains("asan_oob_write.c:7"));
        assert_eq!(plan.range_start, 0x5020_0000_0020);
        assert_eq!(plan.range_end, 0x5020_0000_1020);
    }

    #[test]
    fn script_contains_the_breakpoint_and_shadow_patch() {
        let report = SanitizerReport::parse(OOB_WRITE);
        let plan = lab_plan(&report, 256).unwrap();
        let script = lab_gdb_script(&plan, DEFAULT_ASAN_SHADOW_OFFSET);
        assert!(script.contains("break "));
        assert!(script.contains("===REDZONE_LAB_UNPOISONED==="));
        assert!(script.contains("0x7fff8000"));
        assert!(script.contains("set {unsigned char}$rz_shadow = 0"));
    }

    #[test]
    fn rejects_gdb_breakpoint_file_injection() {
        assert!(validate_gdb_breakpoint_file("/src/a.c").is_ok());
        for file in [
            "/src/a.c\nshell id",
            "/src/a.c\r",
            "/src/a.c;id",
            "/src/a.c`id`",
            "/src/a.c\"",
            "/src/a.c\\",
            "/src/with space.c",
            "/src/a'b.c",
        ] {
            assert!(
                validate_gdb_breakpoint_file(file).is_err(),
                "expected rejection for {file:?}"
            );
        }
    }

    #[test]
    fn computes_the_dynamic_shadow_offset() {
        let raw = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011 at pc 0x10\nWRITE of size 1 at 0x602000000011 thread T0\n=>0x0c047fff8000: fa fa fa fa\n";
        let report = SanitizerReport::parse(raw);
        assert_eq!(dynamic_shadow_offset(&report), DEFAULT_ASAN_SHADOW_OFFSET);

        let five_level = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011 at pc 0x10\nWRITE of size 1 at 0x602000000011 thread T0\n=>0x0c047ffb8000: fa fa fa fa\n";
        assert_eq!(
            dynamic_shadow_offset(&SanitizerReport::parse(five_level)),
            0x7ffb_8000
        );

        assert_eq!(
            dynamic_shadow_offset(&SanitizerReport::parse("not a sanitizer report")),
            DEFAULT_ASAN_SHADOW_OFFSET
        );
    }

    #[test]
    fn script_disables_the_breakpoint_before_continue() {
        let report = SanitizerReport::parse(OOB_WRITE);
        let plan = lab_plan(&report, 256).unwrap();
        let script = lab_gdb_script(&plan, DEFAULT_ASAN_SHADOW_OFFSET);
        assert!(script.contains("disable $bpnum"));
    }

    #[test]
    fn a_report_without_a_target_frame_is_skipped() {
        let report = SanitizerReport::parse("AddressSanitizer: SEGV on unknown address 0x0");
        let error = lab_plan(&report, 64).unwrap_err();
        assert!(error.contains("symbolized target frame"));
    }
}
