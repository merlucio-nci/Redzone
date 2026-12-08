#![allow(clippy::format_push_string)]
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use redzone_core::{Store, group_crashes};
use redzone_triage::{Severity, classify};
use serde::{Deserialize, Serialize};

use crate::control::{
    ControlEvidence, DEFAULT_GDB_TIMEOUT, GDB_SCRIPT, control_from_report, probe_control_guided,
};
use crate::error::AutopsyError;
use crate::hardening::{BinaryHardening, inspect_binary};
use crate::heap::{HeapGeometry, parse_heap};
use crate::heatmap::{
    ByteRole, InfluenceMap, build_influence_map_with_jobs, default_influence_jobs,
};
use crate::lab::{LabEvidence, probe_lab};
use crate::reachability::{ReachabilityEvidence, SurfaceJson, load_surface, reachability_for};

const RESET: &str = "\x1b[0m";
const CRIMSON: &str = "\x1b[38;2;255;42;68m";
const EMBER: &str = "\x1b[38;2;255;118;38m";
const AMBER: &str = "\x1b[38;2;255;198;46m";
const WHITE: &str = "\x1b[38;2;244;238;240m";
const STEEL: &str = "\x1b[38;2;152;136;144m";
const EMERALD: &str = "\x1b[38;2;46;232;138m";
const VIOLET: &str = "\x1b[38;2;216;96;255m";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DossierOptions {
    pub db: PathBuf,

    pub campaign: i64,

    pub crash: Option<String>,

    pub out: PathBuf,

    pub target: Option<PathBuf>,

    pub control_target: Option<PathBuf>,

    pub target_args: Vec<String>,

    pub max_probes: usize,

    pub timeout: Duration,

    pub lab_unpoison: bool,

    pub lab_unpoison_bytes: usize,

    pub fast: bool,

    pub surface_json: Option<PathBuf>,
}

impl DossierOptions {
    #[must_use]
    pub fn new(db: impl Into<PathBuf>, campaign: i64) -> Self {
        Self {
            db: db.into(),
            campaign,
            crash: None,
            out: PathBuf::from("dossiers"),
            target: None,
            control_target: None,
            target_args: Vec::new(),
            max_probes: 64,
            timeout: DEFAULT_GDB_TIMEOUT,
            lab_unpoison: false,
            lab_unpoison_bytes: 4096,
            fast: false,
            surface_json: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DossierGroup {
    pub stack_hash: String,

    pub crash_count: usize,

    pub input_size: usize,

    pub summary: String,

    pub severity: Severity,

    pub severity_reason: String,

    pub hardening: Option<BinaryHardening>,

    #[serde(default)]
    pub lab: Option<LabEvidence>,

    pub control: ControlEvidence,

    pub heap: HeapGeometry,

    #[serde(default)]
    pub reachability: Option<ReachabilityEvidence>,

    pub influence: InfluenceMap,

    pub notes: Vec<String>,

    pub output_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutopsyDossier {
    pub campaign_id: i64,

    pub campaign_target: String,

    pub target_binary: Option<String>,

    pub control_binary: Option<String>,

    pub control_hardening: Option<BinaryHardening>,

    pub groups: Vec<DossierGroup>,
}

#[allow(clippy::too_many_lines)]
pub fn build_dossier(options: &DossierOptions) -> Result<AutopsyDossier, AutopsyError> {
    let store = Store::open(&options.db).map_err(|error| AutopsyError::Store(error.to_string()))?;
    let campaign = store
        .campaign(options.campaign)
        .map_err(|error| AutopsyError::Store(error.to_string()))?;
    let crashes = store
        .crashes_for_campaign(options.campaign)
        .map_err(|error| AutopsyError::Store(error.to_string()))?;
    let groups = group_crashes(&crashes);
    if groups.is_empty() {
        return Err(AutopsyError::Store(format!(
            "campaign {} has no crashes to autopsy",
            options.campaign
        )));
    }
    let surface: Option<SurfaceJson> = options
        .surface_json
        .as_deref()
        .map(load_surface)
        .transpose()?;
    let target = options
        .target
        .clone()
        .unwrap_or_else(|| PathBuf::from(&campaign.target));
    let target_is_binary = target.is_file();
    let control_target = options
        .control_target
        .clone()
        .unwrap_or_else(|| target.clone());
    let control_is_binary = control_target.is_file();
    let control_hardening = if control_is_binary && control_target != target {
        inspect_binary(&control_target).ok()
    } else {
        None
    };
    let group_count = groups
        .iter()
        .filter(|group| {
            group.stack_hash().is_some_and(|hash| {
                options
                    .crash
                    .as_ref()
                    .is_none_or(|prefix| hash.starts_with(prefix))
            }) || (group.stack_hash().is_none() && options.crash.is_none())
        })
        .count();
    let probes = probe_budget(options.fast, group_count, options.max_probes);
    let mut selected = Vec::new();
    for group in groups {
        let Some(representative) = group.representative() else {
            continue;
        };
        let label = group.stack_hash().map_or_else(
            || format!("unkeyed-{}", representative.id),
            ToOwned::to_owned,
        );
        if let Some(prefix) = &options.crash
            && !label.starts_with(prefix)
        {
            continue;
        }
        eprintln!(
            "dossier: group {}/{} {} (probes={})",
            selected.len() + 1,
            group_count,
            label,
            probes
        );
        let report = representative.report();
        let classification = classify(&report);
        let mut notes = Vec::new();
        if control_target != target {
            notes.push(format!("control target: {}", control_target.display()));
        }
        if let Some(control_hardening) = &control_hardening {
            notes.push(format!(
                "control hardening: {}",
                control_hardening.summary()
            ));
        }
        let hardening = if target_is_binary {
            match inspect_binary(&target) {
                Ok(hardening) => Some(hardening),
                Err(error) => {
                    notes.push(format!("hardening inspection failed: {error}"));
                    None
                }
            }
        } else {
            notes.push(format!(
                "target `{}` is not a file; hardening and dynamic probes skipped",
                target.display()
            ));
            None
        };
        if hardening
            .as_ref()
            .is_some_and(|hardening| hardening.asan_instrumented)
        {
            notes.push(
                "target is ASAN-instrumented; the control prover may stop at the redzone. \
                 Rerun against a native build to prove RIP control."
                    .to_owned(),
            );
        }
        let influence = if target_is_binary {
            match build_influence_map_with_jobs(
                &target,
                &representative.input,
                probes,
                default_influence_jobs(),
            ) {
                Ok(map) => map,
                Err(error) => {
                    notes.push(format!("influence map failed: {error}"));
                    empty_influence(&representative.input, "influence map failed")
                }
            }
        } else {
            empty_influence(&representative.input, "target is not a file")
        };
        let mut control = control_from_report(&report, &representative.input, group.stack_hash());
        if control_is_binary && !representative.input.is_empty() {
            let guidance = (!influence.bytes.is_empty()).then_some(&influence);
            match probe_control_guided(
                &control_target,
                &representative.input,
                guidance,
                &options.target_args,
                options.timeout,
            ) {
                Ok(probe) => {
                    control.probe = probe.probe;
                    control.gdb = probe.gdb;
                    control.pattern_length = probe.pattern_length;
                    control.notes.extend(probe.notes);
                }
                Err(error) => control
                    .notes
                    .push(format!("debruijn control probe failed: {error}")),
            }
        }
        let lab = if options.lab_unpoison {
            if target_is_binary
                && hardening
                    .as_ref()
                    .is_some_and(|hardening| hardening.asan_instrumented)
            {
                match probe_lab(
                    &target,
                    &report,
                    &representative.input,
                    &options.target_args,
                    options.timeout,
                    options.lab_unpoison_bytes,
                ) {
                    Ok(lab) => Some(lab),
                    Err(error) => {
                        notes.push(format!("redzone lab failed: {error}"));
                        Some(LabEvidence::skipped(format!("redzone lab failed: {error}")))
                    }
                }
            } else {
                Some(LabEvidence::skipped(
                    "lab unpoison requires an ASAN-instrumented detection target",
                ))
            }
        } else {
            None
        };
        let heap = parse_heap(&report.raw);
        let reachability = surface.as_ref().and_then(|surface| {
            report
                .frames
                .iter()
                .find(|frame| {
                    frame.is_symbolized()
                        && !frame.function.starts_with("__")
                        && frame.function != "??"
                })
                .and_then(|frame| reachability_for(surface, &frame.function))
        });
        let summary = report
            .summary
            .clone()
            .unwrap_or_else(|| report.class.to_string());
        let output_dir = options.out.join(safe_name(&label));
        let dossier_group = DossierGroup {
            stack_hash: label,
            crash_count: group.len(),
            input_size: representative.input.len(),
            summary,
            severity: classification.severity,
            severity_reason: classification.reason,
            hardening,
            lab,
            control,
            heap,
            reachability,
            influence,
            notes,
            output_dir,
        };
        write_group(&dossier_group, representative, &report.raw)?;
        selected.push(dossier_group);
    }
    if selected.is_empty() {
        return Err(AutopsyError::Store(format!(
            "no crash group matched `{}`",
            options.crash.as_deref().unwrap_or("*")
        )));
    }
    Ok(AutopsyDossier {
        campaign_id: options.campaign,
        campaign_target: campaign.target,
        target_binary: target_is_binary.then(|| target.display().to_string()),
        control_binary: (control_target != target).then(|| control_target.display().to_string()),
        control_hardening,
        groups: selected,
    })
}

fn probe_budget(fast: bool, groups: usize, max_probes: usize) -> usize {
    if fast {
        match groups {
            0..=1 => 64,
            2 => 16,
            _ => 8,
        }
    } else {
        max_probes
    }
}

fn empty_influence(input: &[u8], reason: &str) -> InfluenceMap {
    InfluenceMap {
        input_len: input.len(),
        probes_run: 0,
        baseline_fault: None,
        baseline_hash: None,
        bytes: Vec::new(),
        notes: vec![reason.to_owned()],
    }
}

fn safe_name(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}

#[allow(clippy::too_many_lines)]
fn write_group(
    group: &DossierGroup,
    representative: &redzone_core::Crash,
    report: &str,
) -> Result<(), AutopsyError> {
    let directory = &group.output_dir;
    fs::create_dir_all(directory)
        .map_err(|source| AutopsyError::io("create dossier directory", directory, source))?;
    fs::write(directory.join("poc.bin"), &representative.input)
        .map_err(|source| AutopsyError::io("write dossier poc.bin", directory, source))?;
    fs::write(directory.join("report.txt"), report)
        .map_err(|source| AutopsyError::io("write dossier report.txt", directory, source))?;
    fs::write(
        directory.join("dossier.json"),
        serde_json::to_string_pretty(group)?,
    )
    .map_err(|source| AutopsyError::io("write dossier.json", directory, source))?;
    fs::write(directory.join("dossier.md"), render_markdown(group))
        .map_err(|source| AutopsyError::io("write dossier.md", directory, source))?;
    fs::write(
        directory.join("gdb.cmd"),
        format!(
            "# Generated by REDZONE. Usage: gdb -x gdb.cmd --args <target> {}\n{}",
            directory.join("poc.bin").display(),
            GDB_SCRIPT
        ),
    )
    .map_err(|source| AutopsyError::io("write gdb.cmd", directory, source))?;
    if let Some(script) = group.lab.as_ref().and_then(|lab| lab.script.as_ref()) {
        fs::write(directory.join("lab-gdb.cmd"), script)
            .map_err(|source| AutopsyError::io("write lab-gdb.cmd", directory, source))?;
    }
    fs::write(
        directory.join("influence.svg"),
        render_influence_svg(&group.influence),
    )
    .map_err(|source| AutopsyError::io("write influence.svg", directory, source))?;
    fs::write(directory.join("heap.svg"), render_heap_svg(&group.heap))
        .map_err(|source| AutopsyError::io("write heap.svg", directory, source))?;
    Ok(())
}

#[must_use]
pub fn render_console(dossier: &AutopsyDossier) -> String {
    let mut output = String::new();
    output.push_str(&format!(
        "{CRIMSON}◆ REDZONE AUTOPSY{WHITE} campaign={} target={}{RESET}\n",
        dossier.campaign_id, dossier.campaign_target
    ));
    output.push_str(&format!(
        "{STEEL}binary: {}{RESET}\n",
        dossier.target_binary.as_deref().unwrap_or("not resolved")
    ));
    if let Some(control_binary) = &dossier.control_binary {
        output.push_str(&format!("{STEEL}control binary: {control_binary}{RESET}\n"));
    }
    for group in &dossier.groups {
        output.push_str(&format!(
            "\n{CRIMSON}━━ {}{RESET}  {AMBER}{}{RESET}  {STEEL}{} crash(es) • {} bytes{RESET}\n",
            group.stack_hash, group.summary, group.crash_count, group.input_size
        ));
        output.push_str(&format!(
            "{STEEL}severity:{RESET} {EMBER}{}{RESET}  {STEEL}{}{RESET}\n",
            group.severity, group.severity_reason
        ));
        if let Some(hardening) = &group.hardening {
            output.push_str(&format!(
                "{STEEL}hardening:{RESET} {EMERALD}{}{RESET}\n",
                hardening.summary()
            ));
        } else {
            output.push_str(&format!("{STEEL}hardening:{RESET} unavailable\n"));
        }
        output.push_str(&format!(
            "{STEEL}heap:{RESET} {AMBER}{}{RESET}\n",
            group.heap.summary()
        ));
        output.push_str(&render_control_console(&group.control));
        if let Some(reachability) = &group.reachability {
            output.push_str(&render_reachability_console(reachability));
        }
        if let Some(lab) = &group.lab {
            output.push_str(&render_lab_console(lab));
        }
        output.push_str(&render_influence_ansi(&group.influence));
        output.push_str(&format!(
            "{STEEL}artifacts:{RESET} {}\n",
            group.output_dir.display()
        ));
    }
    output
}

fn render_reachability_console(reachability: &ReachabilityEvidence) -> String {
    let mut output = format!(
        "{STEEL}reachability:{RESET} {EMERALD}{}{RESET} (depth {})\n",
        reachability.entry_point, reachability.depth
    );
    for (index, function) in reachability.path.iter().enumerate() {
        let indent = "  ".repeat(index);
        output.push_str(&format!("{STEEL}{indent}└─ {function}{RESET}\n"));
    }
    output
}

fn render_lab_console(lab: &LabEvidence) -> String {
    let mut output = String::new();
    if !lab.attempted {
        output.push_str(&format!(
            "{STEEL}lab:{RESET} skipped ({})\n",
            lab.notes.join("; ")
        ));
        return output;
    }
    output.push_str(&format!(
        "{VIOLET}[LAB-ONLY]{RESET} {WHITE}unpoisoned={}{RESET} post_redzone={}\n",
        lab.unpoisoned,
        lab.post_redzone.as_str()
    ));
    if let Some(breakpoint) = &lab.breakpoint {
        output.push_str(&format!("{STEEL}lab breakpoint:{RESET} {breakpoint}\n"));
    }
    if let Some((start, end)) = lab.range {
        output.push_str(&format!("{STEEL}lab range:{RESET} {start:#x}..{end:#x}\n"));
    }
    if let Some(signal) = &lab.gdb.signal {
        output.push_str(&format!(
            "{STEEL}lab signal:{RESET} {CRIMSON}{signal}{RESET}\n"
        ));
    }
    for note in &lab.notes {
        output.push_str(&format!("{STEEL}lab note:{RESET} {note}\n"));
    }
    output
}

fn render_control_console(control: &ControlEvidence) -> String {
    let mut output = String::new();
    if let Some(signal) = &control.gdb.signal {
        output.push_str(&format!(
            "{STEEL}gdb signal:{RESET} {CRIMSON}{signal}{RESET}\n"
        ));
    }
    if let Some(fault) = control.gdb.fault_address {
        output.push_str(&format!(
            "{STEEL}gdb fault:{RESET} {CRIMSON}0x{fault:x}{RESET}\n"
        ));
    }
    let matches = control.matches();
    if matches.is_empty() {
        output.push_str(&format!(
            "{STEEL}control:{RESET} no register/pointer control proven\n"
        ));
    } else {
        for target in matches {
            output.push_str(&format!(
                "{CRIMSON}[CONTROL]{RESET} {WHITE}{}{RESET} = 0x{:x} at offset 0x{:x} ({} bytes, {})\n",
                target.target,
                target.observed_value,
                target.input_offset,
                target.controlled_bytes,
                target.endianness
            ));
        }
    }
    for note in &control.notes {
        output.push_str(&format!("{STEEL}note:{RESET} {note}\n"));
    }
    output
}

fn render_influence_ansi(map: &InfluenceMap) -> String {
    let mut output = String::new();
    if map.bytes.is_empty() {
        output.push_str(&format!(
            "{STEEL}influence:{RESET} {}{RESET}\n",
            map.notes.join("; ")
        ));
        return output;
    }
    output.push_str(&format!(
        "{STEEL}influence:{RESET} {}{RESET}\n",
        map.summary()
    ));
    let mut by_offset = BTreeMap::new();
    for byte in &map.bytes {
        by_offset.insert(byte.offset, byte);
    }
    for start in (0..map.input_len).step_by(16) {
        output.push_str(&format!("{STEEL}{start:08x}{RESET}  "));
        for offset in start..start + 16 {
            if let Some(byte) = by_offset.get(&offset) {
                output.push_str(&format!(
                    "{}{:02x}{RESET} ",
                    role_color(byte.role),
                    byte.original
                ));
            } else {
                output.push_str("-- ");
            }
        }
        output.push('\n');
    }
    output.push_str(&format!(
        "{STEEL}legend:{RESET} {CRIMSON}address{RESET} {AMBER}layout{RESET} {EMBER}crash{RESET} {VIOLET}path{RESET} {STEEL}inert{RESET}\n"
    ));
    output
}

fn role_color(role: ByteRole) -> &'static str {
    match role {
        ByteRole::AddressControl => CRIMSON,
        ByteRole::LayoutShift => AMBER,
        ByteRole::CrashDependency => EMBER,
        ByteRole::PathDivergence => VIOLET,
        ByteRole::Inert => STEEL,
    }
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_markdown(group: &DossierGroup) -> String {
    let mut output = String::new();
    output.push_str(&format!("# REDZONE Autopsy — `{}`\n\n", group.stack_hash));
    output.push_str(&format!(
        "**Summary:** {}  \n**Crashes:** {}  \n**Input:** {} bytes  \n**Severity:** `{}`  \n**Reason:** {}\n\n",
        group.summary, group.crash_count, group.input_size, group.severity, group.severity_reason
    ));
    output.push_str("## Binary hardening\n\n");
    if let Some(hardening) = &group.hardening {
        output.push_str(&format!(
            "| Mitigation | State |\n|---|---|\n| PIE | `{}` |\n| NX | `{}` |\n| Stack canary | `{}` |\n| RELRO | `{}` |\n| FORTIFY_SOURCE | `{}` |\n| CET IBT | `{}` |\n| CET SHSTK | `{}` |\n| ASAN | `{}` |\n| Host ASLR | `{}` |\n\n",
            hardening.pie.as_str(),
            hardening.nx.as_str(),
            hardening.stack_canary.as_str(),
            hardening.relro.as_str(),
            hardening.fortify.as_str(),
            hardening.cet_ibt.as_str(),
            hardening.cet_shstk.as_str(),
            hardening.asan_instrumented,
            hardening
                .host_aslr_level
                .map_or_else(|| "unknown".to_owned(), |value| value.to_string())
        ));
        if !hardening.evidence.is_empty() {
            output.push_str("Evidence:\n");
            for evidence in &hardening.evidence {
                output.push_str(&format!("- {evidence}\n"));
            }
            output.push('\n');
        }
        output.push_str(&format!(
            "RPATH: `{}`  \nRUNPATH: `{}`  \nStripped: `{}`\n\n",
            hardening.rpath.as_deref().unwrap_or("none"),
            hardening.runpath.as_deref().unwrap_or("none"),
            hardening.stripped
        ));
    } else {
        output.push_str("Hardening profile unavailable (target path is not a file).\n\n");
    }
    if let Some(reachability) = &group.reachability {
        output.push_str("## Reachability\n\n");
        output.push_str(&format!(
            "Public entry point `{}` reaches the crash site in {} edge(s); {} public path(s) found.\n\n",
            reachability.entry_point,
            reachability.depth,
            reachability.public_paths_found
        ));
        output.push_str("```text\n");
        for (index, function) in reachability.path.iter().enumerate() {
            output.push_str(&format!("{}{}\n", "  ".repeat(index), function));
        }
        output.push_str("```\n\n");
    }
    output.push_str("## Register and pointer control\n\n");
    let matches = group.control.matches();
    if matches.is_empty() {
        output.push_str("No direct register or pointer control was proven.\n\n");
    } else {
        output.push_str("| Target | Value | Input offset | Width | Endian | Method |\n|---|---|---|---|---|---|\n");
        for target in matches {
            output.push_str(&format!(
                "| `{}` | `0x{:x}` | `0x{:x}` | {} | {} | `{}` |\n",
                target.target,
                target.observed_value,
                target.input_offset,
                target.controlled_bytes,
                target.endianness,
                target.method
            ));
        }
        output.push('\n');
    }
    if let Some(signal) = &group.control.gdb.signal {
        output.push_str(&format!("GDB signal: `{signal}`  \n"));
    }
    if let Some(fault) = group.control.gdb.fault_address {
        output.push_str(&format!("GDB fault address: `0x{fault:x}`  \n"));
    }
    if !group.control.notes.is_empty() {
        output.push_str("\nNotes:\n");
        for note in &group.control.notes {
            output.push_str(&format!("- {note}\n"));
        }
    }
    output.push_str("\n## Redzone lab (LAB-ONLY)\n\n");
    if let Some(lab) = &group.lab {
        output.push_str("> **LAB-ONLY — NOT DISCLOSABLE.** The redzone shadow was temporarily marked addressable to observe post-detection behavior. This is not a production exploitability claim.\n\n");
        if lab.attempted {
            output.push_str(&format!(
                "| Field | Value |\n|---|---|\n| Unpoisoned | `{}` |\n| Post-redzone | `{}` |\n",
                lab.unpoisoned,
                lab.post_redzone.as_str()
            ));
            if let Some(breakpoint) = &lab.breakpoint {
                output.push_str(&format!("| Breakpoint | `{breakpoint}` |\n"));
            }
            if let Some((start, end)) = lab.range {
                output.push_str(&format!("| Unpoison range | `0x{start:x}..0x{end:x}` |\n"));
            }
            output.push('\n');
            if let Some(signal) = &lab.gdb.signal {
                output.push_str(&format!("GDB signal after unpoison: `{signal}`  \n"));
            }
            if let Some(fault) = lab.gdb.fault_address {
                output.push_str(&format!("GDB fault after unpoison: `0x{fault:x}`  \n"));
            }
            if !lab.gdb.registers.is_empty() {
                output.push_str("\nCaptured registers:\n\n| Register | Value |\n|---|---|\n");
                for (name, value) in &lab.gdb.registers {
                    output.push_str(&format!("| `{name}` | `0x{value:x}` |\n"));
                }
                output.push('\n');
            }
            if !lab.notes.is_empty() {
                output.push_str("Lab notes:\n");
                for note in &lab.notes {
                    output.push_str(&format!("- {note}\n"));
                }
                output.push('\n');
            }
            if lab.script.is_some() {
                output.push_str("- `lab-gdb.cmd`\n\n");
            }
        } else {
            output.push_str(&format!("Lab skipped: {}\n\n", lab.notes.join("; ")));
        }
    } else {
        output.push_str(
            "Redzone lab not requested. Use `--lab-unpoison` on an ASAN-instrumented target.\n\n",
        );
    }
    output.push_str("\n## Heap geometry\n\n");
    output.push_str(&format!("{}\n\n", group.heap.summary()));
    output.push_str("```text\n");
    output.push_str(&render_heap_ascii(&group.heap));
    output.push_str("```\n\n");
    if !group.heap.allocated_by.is_empty() {
        output.push_str("Allocated by:\n");
        for frame in &group.heap.allocated_by {
            output.push_str(&format!(
                "- `{}` {}\n",
                frame.function,
                frame_location(frame)
            ));
        }
        output.push('\n');
    }
    if !group.heap.freed_by.is_empty() {
        output.push_str("Freed by:\n");
        for frame in &group.heap.freed_by {
            output.push_str(&format!(
                "- `{}` {}\n",
                frame.function,
                frame_location(frame)
            ));
        }
        output.push('\n');
    }
    output.push_str("## Input influence\n\n");
    output.push_str(&format!("{}\n\n", group.influence.summary()));
    if !group.influence.bytes.is_empty() {
        output.push_str("| Offset | Original | Mutated | Role | Fault |\n|---|---|---|---|---|\n");
        for byte in &group.influence.bytes {
            output.push_str(&format!(
                "| `0x{:x}` | `0x{:02x}` | `0x{:02x}` | `{}` | `{}` |\n",
                byte.offset,
                byte.original,
                byte.mutated,
                byte.role.as_str(),
                byte.fault_address
                    .map_or_else(|| "none".to_owned(), |value| format!("0x{value:x}"))
            ));
        }
        output.push('\n');
    }
    output.push_str("## Artifacts\n\n");
    for name in [
        "dossier.json",
        "gdb.cmd",
        "influence.svg",
        "heap.svg",
        "poc.bin",
        "report.txt",
    ] {
        output.push_str(&format!("- `{name}`\n"));
    }
    if !group.notes.is_empty() {
        output.push_str("\n## Notes\n\n");
        for note in &group.notes {
            output.push_str(&format!("- {note}\n"));
        }
    }
    output
}

fn frame_location(frame: &crate::heap::HeapFrame) -> String {
    match (frame.file.as_deref(), frame.line) {
        (Some(file), Some(line)) => format!("{file}:{line}"),
        (Some(file), None) => file.to_owned(),
        (None, Some(line)) => format!("line {line}"),
        (None, None) => "<unknown>".to_owned(),
    }
}

#[must_use]
pub fn render_heap_ascii(heap: &HeapGeometry) -> String {
    let Some(size) = heap.chunk_size else {
        return "No ASAN chunk geometry (plain SEGV or missing allocation section).\n".to_owned();
    };
    let start = heap.chunk_start.unwrap_or(0);
    let end = heap.chunk_end.unwrap_or(start.saturating_add(size as u64));
    let fault = heap.fault_address.unwrap_or(0);
    let pointer = if heap.relation == crate::heap::ChunkRelation::After {
        "FAULT -> right redzone"
    } else if heap.relation == crate::heap::ChunkRelation::Before {
        "FAULT -> left redzone"
    } else {
        "FAULT -> inside chunk"
    };
    format!(
        "┌──────────────────────┬──────────────────────────┬──────────────────────┐\n\
         │  LEFT REDZONE (0xfa) │   ALLOCATED CHUNK (0x00) │ RIGHT REDZONE (0xfa) │\n\
         │  {start:#018x} ..     │  [{start:#018x}..{end:#018x}) │  {end:#018x} ..     │\n\
         │      Poisoned        │      {size} bytes (valid)    │      Poisoned        │\n\
         └──────────────────────┴──────────────────────────┴──────────────────────┘\n\
         {pointer} at {fault:#018x}\n"
    )
}

fn render_influence_svg(map: &InfluenceMap) -> String {
    let cell_w = 26;
    let cell_h = 22;
    let columns = 16;
    let visible = map.input_len.min(512);
    let rows = visible.div_ceil(columns);
    let width = (columns * cell_w + 24).max(660);
    let height = rows * cell_h + 90;
    let mut svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<rect width="100%" height="100%" fill="#0a0709"/>
<text x="12" y="24" fill="#ff2a44" font-family="monospace" font-size="14" font-weight="bold">REDZONE INPUT INFLUENCE</text>
<text x="12" y="44" fill="#988890" font-family="monospace" font-size="11">{}</text>
"##,
        xml_escape(&map.summary())
    );
    let mut by_offset = BTreeMap::new();
    for byte in &map.bytes {
        by_offset.insert(byte.offset, byte);
    }
    for offset in 0..visible {
        let row = offset / columns;
        let column = offset % columns;
        let x = 12 + column * cell_w;
        let y = 62 + row * cell_h;
        let (fill, label) = by_offset
            .get(&offset)
            .map_or(("#1b1f27", "--".to_owned()), |byte| {
                let color = match byte.role {
                    ByteRole::AddressControl => "#ff2a44",
                    ByteRole::LayoutShift => "#f59e0b",
                    ByteRole::CrashDependency => "#ff7626",
                    ByteRole::PathDivergence => "#ffc62e",
                    ByteRole::Inert => "#4a3a40",
                };
                (color, format!("{:02x}", byte.original))
            });
        svg.push_str(&format!(
            r##"<rect x="{x}" y="{y}" width="{}" height="{}" rx="3" fill="{fill}"/>
<text x="{}" y="{}" fill="#f4eef0" font-family="monospace" font-size="10">{}</text>
"##,
            cell_w - 2,
            cell_h - 2,
            x + 4,
            y + 15,
            xml_escape(&label)
        ));
    }
    let legend_y = 62 + rows * cell_h + 18;
    svg.push_str(&format!(
        r##"<rect x="12" y="{legend_y}" width="12" height="12" fill="#ff2a44"/><text x="30" y="{}" fill="#988890" font-family="monospace" font-size="11">address control</text>
<rect x="140" y="{legend_y}" width="12" height="12" fill="#f59e0b"/><text x="158" y="{}" fill="#988890" font-family="monospace" font-size="11">layout shift</text>
<rect x="255" y="{legend_y}" width="12" height="12" fill="#ff7626"/><text x="273" y="{}" fill="#988890" font-family="monospace" font-size="11">crash dependency</text>
<rect x="405" y="{legend_y}" width="12" height="12" fill="#ffc62e"/><text x="423" y="{}" fill="#988890" font-family="monospace" font-size="11">path divergence</text>
<rect x="545" y="{legend_y}" width="12" height="12" fill="#4a3a40"/><text x="563" y="{}" fill="#988890" font-family="monospace" font-size="11">inert</text>
</svg>
"##,
        legend_y + 10,
        legend_y + 10,
        legend_y + 10,
        legend_y + 10,
        legend_y + 10
    ));
    svg
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn render_heap_svg(heap: &HeapGeometry) -> String {
    let width = 760;
    let height = 240;
    let mut svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<rect width="100%" height="100%" fill="#0a0709"/>
<text x="20" y="30" fill="#ff2a44" font-family="monospace" font-size="16" font-weight="bold">REDZONE HEAP LAYOUT</text>
"##
    );
    if let Some(size) = heap.chunk_size {
        let start = heap.chunk_start.unwrap_or(0);
        let end = heap.chunk_end.unwrap_or(start.saturating_add(size as u64));
        let fault = heap.fault_address.unwrap_or(0);
        svg.push_str(&format!(
            r##"<rect x="40" y="70" width="180" height="70" fill="#4a0f1a" stroke="#ff2a44"/>
<text x="55" y="100" fill="#ff2a44" font-family="monospace" font-size="12">LEFT REDZONE</text>
<text x="55" y="120" fill="#988890" font-family="monospace" font-size="10">poisoned 0xfa</text>
<rect x="220" y="70" width="300" height="70" fill="#123024" stroke="#2ee88a"/>
<text x="235" y="100" fill="#2ee88a" font-family="monospace" font-size="12">ALLOCATED CHUNK</text>
<text x="235" y="120" fill="#f4eef0" font-family="monospace" font-size="10">{size} bytes [{start:#x}..{end:#x})</text>
<rect x="520" y="70" width="180" height="70" fill="#4a0f1a" stroke="#ff2a44"/>
<text x="535" y="100" fill="#ff2a44" font-family="monospace" font-size="12">RIGHT REDZONE</text>
<text x="535" y="120" fill="#988890" font-family="monospace" font-size="10">poisoned 0xfa</text>
<text x="220" y="180" fill="#ffc62e" font-family="monospace" font-size="12">fault {fault:#x} — {}</text>
"##,
            xml_escape(&heap.summary())
        ));
    } else {
        svg.push_str(
            r##"<text x="40" y="100" fill="#988890" font-family="monospace" font-size="13">No ASAN chunk geometry.</text>
"##,
        );
    }
    svg.push_str("</svg>\n");
    svg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_covers_markup_characters() {
        assert_eq!(
            xml_escape("a&b<c>d\"e'f"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f"
        );
    }

    #[test]
    fn fast_probe_budget_is_adaptive() {
        assert_eq!(probe_budget(true, 1, 64), 64);
        assert_eq!(probe_budget(true, 2, 64), 16);
        assert_eq!(probe_budget(true, 8, 64), 8);
        assert_eq!(probe_budget(false, 8, 64), 64);
    }
}
