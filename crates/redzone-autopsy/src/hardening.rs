use std::fs;
use std::path::{Path, PathBuf};

use object::read::ReadRef;
use object::read::elf::{ElfFile, FileHeader, ProgramHeader, SectionHeader};
use object::{Object, ObjectSymbol, elf};
use serde::{Deserialize, Serialize};

use crate::error::AutopsyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitigationState {
    Enabled,

    Disabled,

    Partial,

    Unknown,
}

impl MitigationState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelroLevel {
    Full,

    Partial,

    None,

    Unknown,
}

impl RelroLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::None => "none",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryHardening {
    pub binary_path: String,

    pub pie: MitigationState,

    pub nx: MitigationState,

    pub stack_canary: MitigationState,

    pub relro: RelroLevel,

    pub fortify: MitigationState,

    pub cet_ibt: MitigationState,

    pub cet_shstk: MitigationState,

    pub asan_instrumented: bool,

    pub host_aslr_level: Option<u8>,

    #[serde(default)]
    pub rpath: Option<String>,

    #[serde(default)]
    pub runpath: Option<String>,

    #[serde(default)]
    pub stripped: bool,

    pub evidence: Vec<String>,
}

impl BinaryHardening {
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "PIE={} NX={} Canary={} RELRO={} FORTIFY={} CET={}/{}",
            self.pie.as_str(),
            self.nx.as_str(),
            self.stack_canary.as_str(),
            self.relro.as_str(),
            self.fortify.as_str(),
            self.cet_ibt.as_str(),
            self.cet_shstk.as_str()
        )
    }
}

pub fn inspect_binary(path: &Path) -> Result<BinaryHardening, AutopsyError> {
    let data =
        fs::read(path).map_err(|source| AutopsyError::io("read target binary", path, source))?;
    let file = object::File::parse(data.as_slice()).map_err(|error| AutopsyError::Tool {
        tool: "object".to_owned(),
        reason: format!("could not parse {}: {error}", path.display()),
    })?;

    let mut evidence = Vec::new();
    let pie = inspect_pie(&file, &mut evidence);
    let nx = inspect_nx(&file, &mut evidence);
    let relro = inspect_relro(&file, &mut evidence);
    let stack_canary = inspect_canary(&file, &mut evidence);
    let fortify = inspect_fortify(&file, &mut evidence);
    let (cet_ibt, cet_shstk) = inspect_cet(&file, &mut evidence);
    let asan_instrumented =
        has_symbol(&file, "__asan_init") || has_symbol(&file, "__asan_report_load8");
    if asan_instrumented {
        evidence.push("ASAN symbols present".to_owned());
    }

    Ok(BinaryHardening {
        binary_path: path.display().to_string(),
        pie,
        nx,
        stack_canary,
        relro,
        fortify,
        cet_ibt,
        cet_shstk,
        asan_instrumented,
        host_aslr_level: host_aslr_level(),
        rpath: dynamic_path(&file, elf::DT_RPATH),
        runpath: dynamic_path(&file, elf::DT_RUNPATH),
        stripped: file.symbols().next().is_none(),
        evidence,
    })
}

fn inspect_pie(file: &object::File<'_>, evidence: &mut Vec<String>) -> MitigationState {
    let has_interp = has_program_type(file, elf::PT_INTERP);
    match file.kind() {
        object::ObjectKind::Executable => {
            evidence.push("ELF type ET_EXEC".to_owned());
            MitigationState::Disabled
        }
        object::ObjectKind::Dynamic if has_interp => {
            evidence.push("ELF type ET_DYN with PT_INTERP".to_owned());
            MitigationState::Enabled
        }
        object::ObjectKind::Dynamic => {
            evidence.push("ELF type ET_DYN without PT_INTERP (shared object)".to_owned());
            MitigationState::Partial
        }
        _ => MitigationState::Unknown,
    }
}

fn inspect_nx(file: &object::File<'_>, evidence: &mut Vec<String>) -> MitigationState {
    if let Some(flags) = program_flags(file, elf::PT_GNU_STACK) {
        if flags.contains(elf::PF_X) {
            evidence.push("PT_GNU_STACK has PF_X".to_owned());
            return MitigationState::Disabled;
        }
        evidence.push("PT_GNU_STACK without PF_X".to_owned());
        return MitigationState::Enabled;
    }
    MitigationState::Unknown
}

fn inspect_relro(file: &object::File<'_>, evidence: &mut Vec<String>) -> RelroLevel {
    if !has_program_type(file, elf::PT_GNU_RELRO) {
        evidence.push("no PT_GNU_RELRO segment".to_owned());
        return RelroLevel::None;
    }
    evidence.push("PT_GNU_RELRO present".to_owned());
    if has_now_binding(file) {
        evidence.push("DT_BIND_NOW/DF_BIND_NOW/DF_1_NOW present".to_owned());
        RelroLevel::Full
    } else {
        RelroLevel::Partial
    }
}

fn has_program_type(file: &object::File<'_>, wanted: elf::ProgramType) -> bool {
    match file {
        object::File::Elf64(elf_file) => elf_file
            .elf_program_headers()
            .iter()
            .any(|header| header.p_type(elf_file.endian()) == wanted),
        object::File::Elf32(elf_file) => elf_file
            .elf_program_headers()
            .iter()
            .any(|header| header.p_type(elf_file.endian()) == wanted),
        _ => false,
    }
}

fn program_flags(file: &object::File<'_>, wanted: elf::ProgramType) -> Option<elf::ProgramFlags> {
    match file {
        object::File::Elf64(elf_file) => elf_file
            .elf_program_headers()
            .iter()
            .find(|header| header.p_type(elf_file.endian()) == wanted)
            .map(|header| header.p_flags(elf_file.endian())),
        object::File::Elf32(elf_file) => elf_file
            .elf_program_headers()
            .iter()
            .find(|header| header.p_type(elf_file.endian()) == wanted)
            .map(|header| header.p_flags(elf_file.endian())),
        _ => None,
    }
}

fn has_now_binding(file: &object::File<'_>) -> bool {
    match file {
        object::File::Elf64(elf_file) => elf_has_now_binding(elf_file),
        object::File::Elf32(elf_file) => elf_has_now_binding(elf_file),
        _ => false,
    }
}

fn elf_has_now_binding<'data, Elf, R>(file: &ElfFile<'data, Elf, R>) -> bool
where
    Elf: FileHeader,
    R: object::ReadRef<'data>,
{
    let Ok(table) = file.elf_dynamic_table() else {
        return false;
    };
    table.iter().any(|entry| {
        entry.tag == elf::DT_BIND_NOW
            || (entry.tag == elf::DT_FLAGS && entry.val & elf::DF_BIND_NOW.0 != 0)
            || (entry.tag == elf::DT_FLAGS_1 && entry.val & elf::DF_1_NOW.0 != 0)
    })
}

fn inspect_canary(file: &object::File<'_>, evidence: &mut Vec<String>) -> MitigationState {
    if has_symbol(file, "__stack_chk_fail") || has_symbol(file, "__stack_chk_guard") {
        evidence.push("__stack_chk_fail/__stack_chk_guard present".to_owned());
        MitigationState::Enabled
    } else {
        MitigationState::Disabled
    }
}

fn inspect_fortify(file: &object::File<'_>, evidence: &mut Vec<String>) -> MitigationState {
    let fortified = file
        .dynamic_symbols()
        .chain(file.symbols())
        .filter_map(|symbol| symbol.name().ok())
        .any(is_fortified_symbol);
    if fortified {
        evidence.push("fortified *_chk symbols present".to_owned());
        MitigationState::Enabled
    } else {
        MitigationState::Disabled
    }
}

fn is_fortified_symbol(name: &str) -> bool {
    name.starts_with("__") && name.ends_with("_chk") && !name.starts_with("__stack_chk")
}

fn dynamic_path(file: &object::File<'_>, tag: elf::DynamicTag) -> Option<String> {
    match file {
        object::File::Elf64(elf_file) => dynamic_path_elf(elf_file, tag),
        object::File::Elf32(elf_file) => dynamic_path_elf(elf_file, tag),
        _ => None,
    }
}

fn dynamic_path_elf<'data, Elf, R>(
    file: &ElfFile<'data, Elf, R>,
    tag: elf::DynamicTag,
) -> Option<String>
where
    Elf: FileHeader,
    R: ReadRef<'data>,
{
    let table = file.elf_dynamic_table().ok()?;
    let offset = table
        .iter()
        .find(|entry| entry.tag == tag)
        .and_then(|entry| u32::try_from(entry.val).ok())?;
    let bytes = table.strings().get(offset).ok()?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn has_symbol(file: &object::File<'_>, needle: &str) -> bool {
    file.symbols()
        .chain(file.dynamic_symbols())
        .filter_map(|symbol| symbol.name().ok())
        .any(|name| name == needle)
}

fn inspect_cet(
    file: &object::File<'_>,
    evidence: &mut Vec<String>,
) -> (MitigationState, MitigationState) {
    match file {
        object::File::Elf64(elf_file) => inspect_cet_elf(elf_file, evidence),
        object::File::Elf32(elf_file) => inspect_cet_elf(elf_file, evidence),
        _ => (MitigationState::Unknown, MitigationState::Unknown),
    }
}

fn inspect_cet_elf<'data, Elf, R>(
    file: &ElfFile<'data, Elf, R>,
    evidence: &mut Vec<String>,
) -> (MitigationState, MitigationState)
where
    Elf: FileHeader,
    R: object::ReadRef<'data>,
{
    let endian = file.endian();
    let mut ibt = MitigationState::Disabled;
    let mut shstk = MitigationState::Disabled;
    let mut found_note = false;
    for section in file.elf_section_table().iter() {
        let Ok(Some(notes)) = section.notes(endian, file.data()) else {
            continue;
        };
        for note in notes.flatten() {
            let Some(properties) = note.gnu_properties(endian) else {
                continue;
            };
            found_note = true;
            for property in properties.flatten() {
                if property.pr_type() == elf::GNU_PROPERTY_X86_FEATURE_1_AND {
                    let Ok(flags) = property.data_u32(endian) else {
                        continue;
                    };
                    if flags & elf::GNU_PROPERTY_X86_FEATURE_1_IBT != 0 {
                        ibt = MitigationState::Enabled;
                    }
                    if flags & elf::GNU_PROPERTY_X86_FEATURE_1_SHSTK != 0 {
                        shstk = MitigationState::Enabled;
                    }
                }
            }
        }
    }
    if found_note {
        evidence.push("GNU property note scanned for CET".to_owned());
    }
    (ibt, shstk)
}

fn host_aslr_level() -> Option<u8> {
    fs::read_to_string("/proc/sys/kernel/randomize_va_space")
        .ok()
        .and_then(|value| value.trim().parse().ok())
}

#[must_use]
pub fn inspect_binary_or_unknown(path: &Path) -> Option<BinaryHardening> {
    inspect_binary(path).ok()
}

#[must_use]
pub fn display_path(path: &Path) -> String {
    path.canonicalize()
        .unwrap_or_else(|_| PathBuf::from(path))
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_the_current_test_binary() {
        let path = std::env::current_exe().unwrap();
        let hardening = inspect_binary(&path).unwrap();
        assert!(!hardening.evidence.is_empty());
        assert_ne!(hardening.pie, MitigationState::Unknown);
        assert_ne!(hardening.nx, MitigationState::Unknown);
    }

    #[test]
    fn fortify_only_matches_double_underscore_chk_symbols() {
        assert!(is_fortified_symbol("__memcpy_chk"));
        assert!(is_fortified_symbol("__sprintf_chk"));
        assert!(!is_fortified_symbol("crc_chk"));
        assert!(!is_fortified_symbol("my__memcpy_chk_helper"));
        assert!(!is_fortified_symbol("__stack_chk_fail"));
        assert!(!is_fortified_symbol("__stack_chk_guard"));
    }

    #[test]
    fn missing_binary_is_an_error() {
        let error = inspect_binary(Path::new("/definitely/not/a/binary")).unwrap_err();
        assert!(matches!(error, AutopsyError::Io { .. }));
    }

    #[test]
    fn summary_contains_every_field() {
        let hardening = BinaryHardening {
            binary_path: "target".to_owned(),
            pie: MitigationState::Enabled,
            nx: MitigationState::Enabled,
            stack_canary: MitigationState::Disabled,
            relro: RelroLevel::Full,
            fortify: MitigationState::Partial,
            cet_ibt: MitigationState::Enabled,
            cet_shstk: MitigationState::Unknown,
            asan_instrumented: false,
            host_aslr_level: Some(2),
            rpath: None,
            runpath: None,
            stripped: false,
            evidence: Vec::new(),
        };
        let summary = hardening.summary();
        assert!(summary.contains("PIE=enabled"));
        assert!(summary.contains("RELRO=full"));
        assert!(summary.contains("CET=enabled/unknown"));
    }
}
