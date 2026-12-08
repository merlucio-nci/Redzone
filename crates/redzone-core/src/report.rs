use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SanitizerKind {
    Address,

    Undefined,

    Leak,

    Unknown,
}

impl SanitizerKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::Undefined => "undefined",
            Self::Leak => "leak",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    Read,

    Write,

    Execute,

    Unknown,
}

impl AccessKind {
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Execute => "execute",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BugClass {
    HeapBufferOverflow(AccessKind),

    StackBufferOverflow(AccessKind),

    GlobalBufferOverflow(AccessKind),

    DynamicStackBufferOverflow(AccessKind),

    ContainerOverflow(AccessKind),

    UseAfterFree(AccessKind),

    StackUseAfterReturn(AccessKind),

    StackUseAfterScope(AccessKind),

    DoubleFree,

    InvalidFree,

    Segv(AccessKind),

    StackOverflow,

    IntegerOverflow,

    ShiftOverflow,

    DivisionByZero,

    NullPointerDereference,

    MisalignedPointer,

    OutOfBounds,

    Leak,

    OutOfMemory,

    AllocationSizeTooBig,

    DeadlySignal(String),

    Timeout,

    Other(String),
}

impl BugClass {
    #[must_use]
    pub const fn access(&self) -> AccessKind {
        match self {
            Self::HeapBufferOverflow(access)
            | Self::StackBufferOverflow(access)
            | Self::GlobalBufferOverflow(access)
            | Self::DynamicStackBufferOverflow(access)
            | Self::ContainerOverflow(access)
            | Self::UseAfterFree(access)
            | Self::StackUseAfterReturn(access)
            | Self::StackUseAfterScope(access)
            | Self::Segv(access) => *access,
            Self::DoubleFree
            | Self::InvalidFree
            | Self::StackOverflow
            | Self::IntegerOverflow
            | Self::ShiftOverflow
            | Self::DivisionByZero
            | Self::NullPointerDereference
            | Self::MisalignedPointer
            | Self::OutOfBounds
            | Self::Leak
            | Self::OutOfMemory
            | Self::AllocationSizeTooBig
            | Self::DeadlySignal(_)
            | Self::Timeout
            | Self::Other(_) => AccessKind::Unknown,
        }
    }
}

impl fmt::Display for BugClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeapBufferOverflow(access) => {
                write!(formatter, "heap-buffer-overflow-{}", access.suffix())
            }
            Self::StackBufferOverflow(access) => {
                write!(formatter, "stack-buffer-overflow-{}", access.suffix())
            }
            Self::GlobalBufferOverflow(access) => {
                write!(formatter, "global-buffer-overflow-{}", access.suffix())
            }
            Self::DynamicStackBufferOverflow(access) => {
                write!(
                    formatter,
                    "dynamic-stack-buffer-overflow-{}",
                    access.suffix()
                )
            }
            Self::ContainerOverflow(access) => {
                write!(formatter, "container-overflow-{}", access.suffix())
            }
            Self::UseAfterFree(access) => {
                write!(formatter, "heap-use-after-free-{}", access.suffix())
            }
            Self::StackUseAfterReturn(access) => {
                write!(formatter, "stack-use-after-return-{}", access.suffix())
            }
            Self::StackUseAfterScope(access) => {
                write!(formatter, "stack-use-after-scope-{}", access.suffix())
            }
            Self::DoubleFree => formatter.write_str("double-free"),
            Self::InvalidFree => formatter.write_str("invalid-free"),
            Self::Segv(access) => write!(formatter, "segv-{}", access.suffix()),
            Self::StackOverflow => formatter.write_str("stack-overflow"),
            Self::IntegerOverflow => formatter.write_str("integer-overflow"),
            Self::ShiftOverflow => formatter.write_str("shift-overflow"),
            Self::DivisionByZero => formatter.write_str("division-by-zero"),
            Self::NullPointerDereference => formatter.write_str("null-pointer-dereference"),
            Self::MisalignedPointer => formatter.write_str("misaligned-pointer"),
            Self::OutOfBounds => formatter.write_str("out-of-bounds"),
            Self::Leak => formatter.write_str("memory-leak"),
            Self::OutOfMemory => formatter.write_str("out-of-memory"),
            Self::AllocationSizeTooBig => formatter.write_str("allocation-size-too-big"),
            Self::DeadlySignal(signal) => write!(formatter, "signal-{signal}"),
            Self::Timeout => formatter.write_str("timeout"),
            Self::Other(label) => formatter.write_str(label),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    pub function: String,

    pub file: Option<String>,

    pub line: Option<u32>,

    pub column: Option<u32>,

    pub module: Option<String>,

    pub pc: Option<u64>,
}

impl Frame {
    #[must_use]
    pub fn is_symbolized(&self) -> bool {
        !self.function.is_empty()
            && self.function != "??"
            && self
                .file
                .as_deref()
                .is_some_and(|file| !file.is_empty() && file != "??")
            && self.line.is_some_and(|line| line > 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowByte {
    Addressable,

    PartiallyAddressable(u8),

    HeapLeftRedzone,

    FreedHeap,

    StackLeftRedzone,

    StackMidRedzone,

    StackRightRedzone,

    StackAfterReturn,

    StackUseAfterScope,

    GlobalRedzone,

    GlobalInitOrder,

    PoisonedByUser,

    ContainerOverflow,

    ArrayCookie,

    IntraObjectRedzone,

    AsanInternal,

    LeftAllocaRedzone,

    RightAllocaRedzone,

    Other(u8),
}

impl ShadowByte {
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0x00 => Self::Addressable,
            0x01..=0x07 => Self::PartiallyAddressable(byte),
            0xfa => Self::HeapLeftRedzone,
            0xfd => Self::FreedHeap,
            0xf1 => Self::StackLeftRedzone,
            0xf2 => Self::StackMidRedzone,
            0xf3 => Self::StackRightRedzone,
            0xf5 => Self::StackAfterReturn,
            0xf8 => Self::StackUseAfterScope,
            0xf9 => Self::GlobalRedzone,
            0xf6 => Self::GlobalInitOrder,
            0xf7 => Self::PoisonedByUser,
            0xfc => Self::ContainerOverflow,
            0xac => Self::ArrayCookie,
            0xbb => Self::IntraObjectRedzone,
            0xfe => Self::AsanInternal,
            0xca => Self::LeftAllocaRedzone,
            0xcb => Self::RightAllocaRedzone,
            other => Self::Other(other),
        }
    }

    #[must_use]
    pub const fn is_freed_heap(self) -> bool {
        matches!(self, Self::FreedHeap)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizerReport {
    pub kind: SanitizerKind,

    pub class: BugClass,

    pub fault_address: Option<u64>,

    pub frames: Vec<Frame>,

    pub summary: Option<String>,

    pub message: Option<String>,

    pub fault_shadow_byte: Option<u8>,

    pub raw: String,
}

impl SanitizerReport {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let kind = detect_kind(raw);
        let access = detect_access(raw);
        let class = detect_class(raw, kind, access);
        let fault_address = parse_fault_address(raw);
        let frames = parse_frames(raw);
        let summary = raw
            .lines()
            .find_map(|line| line.strip_prefix("SUMMARY: "))
            .map(|line| line.trim_end().to_owned());
        let message = detect_message(raw);
        let fault_shadow_byte = parse_fault_shadow(raw);

        Self {
            kind,
            class,
            fault_address,
            frames,
            summary,
            message,
            fault_shadow_byte,
            raw: raw.to_owned(),
        }
    }

    #[must_use]
    pub const fn access(&self) -> AccessKind {
        self.class.access()
    }

    #[must_use]
    pub const fn fault_shadow(&self) -> Option<ShadowByte> {
        match self.fault_shadow_byte {
            Some(byte) => Some(ShadowByte::from_byte(byte)),
            None => None,
        }
    }
}

fn detect_kind(raw: &str) -> SanitizerKind {
    if raw.contains("UndefinedBehaviorSanitizer") || raw.contains("runtime error:") {
        SanitizerKind::Undefined
    } else if raw.contains("LeakSanitizer") {
        SanitizerKind::Leak
    } else if raw.contains("AddressSanitizer") {
        SanitizerKind::Address
    } else {
        SanitizerKind::Unknown
    }
}

fn detect_access(raw: &str) -> AccessKind {
    for line in raw.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("WRITE of size") {
            return AccessKind::Write;
        }
        if trimmed.starts_with("READ of size") {
            return AccessKind::Read;
        }
        if trimmed.contains("The signal is caused by a WRITE memory access") {
            return AccessKind::Write;
        }
        if trimmed.contains("The signal is caused by a READ memory access") {
            return AccessKind::Read;
        }
        if trimmed.contains("The signal is caused by a EXECUTE memory access") {
            return AccessKind::Execute;
        }
    }
    AccessKind::Unknown
}

fn detect_class(raw: &str, kind: SanitizerKind, access: AccessKind) -> BugClass {
    match kind {
        SanitizerKind::Undefined => detect_ubsan_class(raw),
        SanitizerKind::Address | SanitizerKind::Leak | SanitizerKind::Unknown => {
            detect_asan_class(raw, kind, access)
        }
    }
}

fn detect_ubsan_class(raw: &str) -> BugClass {
    let Some(message) = runtime_error_line(raw) else {
        return BugClass::Other("undefined-behavior".to_owned());
    };
    let message = message.to_ascii_lowercase();
    if message.contains("signed integer overflow")
        || message.contains("unsigned integer overflow")
        || message.contains("integer overflow")
    {
        BugClass::IntegerOverflow
    } else if message.contains("shift") {
        BugClass::ShiftOverflow
    } else if message.contains("division by zero") || message.contains("divide by zero") {
        BugClass::DivisionByZero
    } else if message.contains("null pointer") {
        BugClass::NullPointerDereference
    } else if message.contains("misaligned") {
        BugClass::MisalignedPointer
    } else if message.contains("out of bounds") {
        BugClass::OutOfBounds
    } else {
        BugClass::Other("undefined-behavior".to_owned())
    }
}

fn detect_asan_class(raw: &str, kind: SanitizerKind, access: AccessKind) -> BugClass {
    if kind == SanitizerKind::Leak {
        return BugClass::Leak;
    }

    let lower = raw.to_ascii_lowercase();
    if lower.contains("allocator is out of memory")
        || lower.contains("out of memory trying to allocate")
    {
        BugClass::OutOfMemory
    } else if (lower.contains("requested allocation size")
        && lower.contains("exceeds maximum supported size"))
        || lower.contains("allocation-size-too-big")
    {
        BugClass::AllocationSizeTooBig
    } else if lower.contains("addresssanitizer: fpe") {
        BugClass::DeadlySignal("fpe".to_owned())
    } else if lower.contains("addresssanitizer: ill") {
        BugClass::DeadlySignal("ill".to_owned())
    } else if lower.contains("addresssanitizer: bus") {
        BugClass::DeadlySignal("bus".to_owned())
    } else if lower.contains("addresssanitizer: abrt") {
        BugClass::DeadlySignal("abrt".to_owned())
    } else if lower.contains("attempting double-free") || lower.contains("double-free") {
        BugClass::DoubleFree
    } else if lower.contains("heap-use-after-free") {
        BugClass::UseAfterFree(access)
    } else if lower.contains("dynamic-stack-buffer-overflow") {
        BugClass::DynamicStackBufferOverflow(access)
    } else if lower.contains("stack-buffer-overflow") {
        BugClass::StackBufferOverflow(access)
    } else if lower.contains("heap-buffer-overflow") {
        BugClass::HeapBufferOverflow(access)
    } else if lower.contains("global-buffer-overflow") {
        BugClass::GlobalBufferOverflow(access)
    } else if lower.contains("container-overflow") {
        BugClass::ContainerOverflow(access)
    } else if lower.contains("stack-use-after-return") {
        BugClass::StackUseAfterReturn(access)
    } else if lower.contains("stack-use-after-scope") {
        BugClass::StackUseAfterScope(access)
    } else if lower.contains("attempting free on address which was not malloc") {
        BugClass::InvalidFree
    } else if lower.contains("segv") {
        BugClass::Segv(access)
    } else if lower.contains("stack-overflow") {
        BugClass::StackOverflow
    } else if kind == SanitizerKind::Unknown {
        BugClass::Other("unrecognized-crash".to_owned())
    } else {
        BugClass::Other("unknown-address-sanitizer-error".to_owned())
    }
}

fn runtime_error_line(raw: &str) -> Option<&str> {
    raw.lines().find(|line| line.contains("runtime error:"))
}

fn detect_message(raw: &str) -> Option<String> {
    raw.lines()
        .find(|line| {
            line.contains("runtime error:")
                || line.contains("ERROR: AddressSanitizer:")
                || line.contains("ERROR: LeakSanitizer:")
        })
        .map(|line| line.trim().to_owned())
}

fn parse_fault_address(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(address) = parse_hex_after(line, "on unknown address 0x") {
            return Some(address);
        }
        if let Some(address) = parse_hex_after(line, "on address 0x") {
            return Some(address);
        }
    }
    None
}

fn parse_hex_after(line: &str, marker: &str) -> Option<u64> {
    let (_, rest) = line.split_once(marker)?;
    let hex_length = rest.chars().take_while(char::is_ascii_hexdigit).count();
    if hex_length == 0 {
        return None;
    }
    u64::from_str_radix(&rest[..hex_length], 16).ok()
}

fn parse_fault_shadow(raw: &str) -> Option<u8> {
    let line = raw.lines().find(|line| line.contains("=>0x"))?;
    let open = line.find('[')?;
    let close = line[open + 1..].find(']')? + open + 1;
    let token = &line[open + 1..close];
    u8::from_str_radix(token, 16).ok()
}

fn parse_frames(raw: &str) -> Vec<Frame> {
    let mut frames = Vec::new();
    let mut started = false;
    for line in raw.lines() {
        if is_frame_line(line) {
            started = true;
            if let Some(frame) = parse_frame(line) {
                frames.push(frame);
            }
        } else if started {
            if line.trim().is_empty() {
                continue;
            }
            break;
        }
    }
    frames
}

fn is_frame_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    let mut characters = trimmed.chars();
    characters.next() == Some('#')
        && characters
            .next()
            .is_some_and(|character| character.is_ascii_digit())
}

fn parse_frame(line: &str) -> Option<Frame> {
    let trimmed = line.trim();
    let (_, after_hash) = trimmed.split_once('#')?;
    let (index, rest) = after_hash.split_once(' ')?;
    if index.is_empty() || !index.chars().all(|character| character.is_ascii_digit()) {
        return None;
    }

    let (pc, rest) = parse_pc(rest);
    let rest = strip_build_id(rest);

    if let Some(after_in) = rest.strip_prefix("in ") {
        let (head, module) = split_module(after_in);
        let (function, file, line, column) = split_function_location(head);
        Some(Frame {
            function,
            file,
            line,
            column,
            module,
            pc,
        })
    } else {
        Some(Frame {
            function: String::new(),
            file: None,
            line: None,
            column: None,
            module: module_from_parenthesized(rest),
            pc,
        })
    }
}

fn parse_pc(input: &str) -> (Option<u64>, &str) {
    let input = input.trim_start();
    let Some(after_prefix) = input.strip_prefix("0x") else {
        return (None, input);
    };
    let hex_length = after_prefix
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .count();
    if hex_length == 0 {
        return (None, input);
    }
    let pc = u64::from_str_radix(&after_prefix[..hex_length], 16).ok();
    (pc, after_prefix[hex_length..].trim_start())
}

fn strip_build_id(mut input: &str) -> &str {
    input = input.trim_end();
    while let Some(open) = input.rfind(" (BuildId:") {
        if input.ends_with(')') {
            input = input[..open].trim_end();
        } else {
            break;
        }
    }
    input
}

fn split_module(input: &str) -> (&str, Option<String>) {
    let input = input.trim_end();
    if !input.ends_with(')') {
        return (input, None);
    }
    let Some(open) = input.rfind(" (") else {
        return (input, None);
    };
    let inner = &input[open + 2..input.len() - 1];
    if inner.contains("+0x") {
        (input[..open].trim_end(), Some(inner.to_owned()))
    } else {
        (input, None)
    }
}

fn module_from_parenthesized(input: &str) -> Option<String> {
    let input = input.trim();
    if !input.starts_with('(') || !input.ends_with(')') {
        return None;
    }
    let inner = &input[1..input.len() - 1];
    if inner.contains("+0x") {
        Some(inner.to_owned())
    } else {
        None
    }
}

fn split_function_location(head: &str) -> (String, Option<String>, Option<u32>, Option<u32>) {
    let head = strip_discriminator(head.trim());
    if let Some((function, location)) = head.rsplit_once(' ')
        && let Some((file, line, column)) = parse_location(location)
    {
        return (clean_function(function), Some(file), Some(line), column);
    }
    (clean_function(head), None, None, None)
}

fn clean_function(function: &str) -> String {
    let function = function.trim();
    let function = function.strip_suffix(" <null>").unwrap_or(function);
    let function = strip_discriminator(function);
    function.trim().to_owned()
}

fn strip_discriminator(function: &str) -> &str {
    if let Some(open) = function.rfind(" (discriminator ")
        && function.ends_with(')')
    {
        return function[..open].trim_end();
    }
    function
}

fn parse_location(token: &str) -> Option<(String, u32, Option<u32>)> {
    let mut parts = token.rsplitn(3, ':');
    let last = parts.next()?;
    let second = parts.next()?;

    if let (Ok(column), Ok(line)) = (last.parse::<u32>(), second.parse::<u32>()) {
        return parts
            .next()
            .filter(|path| !path.is_empty())
            .map(|path| (path.to_owned(), line, Some(column)));
    }

    if let Ok(line) = last.parse::<u32>()
        && !second.is_empty()
    {
        return Some((second.to_owned(), line, None));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_input_is_not_guessed() {
        let report = SanitizerReport::parse("something unexpected\n");
        assert_eq!(report.kind, SanitizerKind::Unknown);
        assert_eq!(
            report.class,
            BugClass::Other("unrecognized-crash".to_owned())
        );
        assert!(report.frames.is_empty());
        assert_eq!(report.fault_address, None);
    }

    #[test]
    fn parses_allocator_out_of_memory() {
        let raw = "\
==1==ERROR: AddressSanitizer: allocator is out of memory trying to allocate 0xffffffffffffffff bytes
    #0 0x20 in oom_alloc /src/a.c:9:5
";
        let report = SanitizerReport::parse(raw);
        assert_eq!(report.class, BugClass::OutOfMemory);
        assert_eq!(report.class.to_string(), "out-of-memory");
    }

    #[test]
    fn parses_allocation_size_too_big() {
        let raw = "\
==2==ERROR: AddressSanitizer: requested allocation size 0x7fffffffffffffff (0x8000000000000008 after adjustments for alignment, red zones etc.) exceeds maximum supported size of 0x10000000000 (thread T0)
    #0 0x20 in big_alloc /src/a.c:12:5
";
        let report = SanitizerReport::parse(raw);
        assert_eq!(report.class, BugClass::AllocationSizeTooBig);
        assert_eq!(report.class.to_string(), "allocation-size-too-big");
    }

    #[test]
    fn parses_deadly_signals() {
        for (fragment, expected) in [
            ("AddressSanitizer: FPE on unknown address 0x0", "signal-fpe"),
            ("AddressSanitizer: ILL on unknown address 0x0", "signal-ill"),
            ("AddressSanitizer: BUS on unknown address 0x0", "signal-bus"),
            (
                "AddressSanitizer: ABRT on unknown address 0x0",
                "signal-abrt",
            ),
        ] {
            let report = SanitizerReport::parse(fragment);
            assert_eq!(report.class.to_string(), expected);
        }
    }

    #[test]
    fn parses_frames_with_build_ids_and_module_only_frames() {
        let raw = "\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x10 at pc 0x20
WRITE of size 1 at 0x10 thread T0
    #0 0x20 in oob_write /src/a.c:7:16
    #1 0x30 in main /src/a.c:17:5
    #2 0x40  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7) (BuildId: abc)
";
        let report = SanitizerReport::parse(raw);
        assert_eq!(report.frames.len(), 3);
        assert_eq!(report.frames[0].function, "oob_write");
        assert_eq!(report.frames[0].file.as_deref(), Some("/src/a.c"));
        assert_eq!(report.frames[0].line, Some(7));
        assert_eq!(report.frames[0].column, Some(16));
        assert!(report.frames[0].pc.is_some());
        assert!(report.frames[0].is_symbolized());
        assert_eq!(report.frames[2].function, "");
        assert!(!report.frames[2].is_symbolized());
        assert_eq!(
            report.frames[2].module.as_deref(),
            Some("/lib/x86_64-linux-gnu/libc.so.6+0x29ca7")
        );
    }

    #[test]
    fn parses_null_and_discriminator_suffixes() {
        let raw = "\
==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0
    #0 0x20 in foo <null> /src/a.c:7:16 (discriminator 3)
";
        let report = SanitizerReport::parse(raw);
        assert_eq!(report.frames[0].function, "foo");
    }

    #[test]
    fn shadow_legend_never_keys_uaf_on_fb() {
        assert_eq!(ShadowByte::from_byte(0xfd), ShadowByte::FreedHeap);
        assert!(ShadowByte::from_byte(0xfd).is_freed_heap());
        assert_eq!(ShadowByte::from_byte(0xfa), ShadowByte::HeapLeftRedzone);
        assert!(!ShadowByte::from_byte(0xfa).is_freed_heap());
        assert_eq!(ShadowByte::from_byte(0xfb), ShadowByte::Other(0xfb));
        assert!(!ShadowByte::from_byte(0xfb).is_freed_heap());
        assert_eq!(ShadowByte::from_byte(0x00), ShadowByte::Addressable);
    }

    #[test]
    fn parses_fault_shadow_byte() {
        let raw = "\
==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x10
READ of size 4 at 0x10 thread T0
    #0 0x20 in uaf_read /src/a.c:4:12
=>0x10: fa fa[fd]fa fa
";
        let report = SanitizerReport::parse(raw);
        assert_eq!(report.fault_shadow_byte, Some(0xfd));
        assert_eq!(report.fault_shadow(), Some(ShadowByte::FreedHeap));
    }
}
