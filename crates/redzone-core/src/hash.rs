use sha2::{Digest, Sha256};

use crate::report::{Frame, SanitizerReport};

pub const MAX_HASH_FRAMES: usize = 5;

pub const NOISE_FUNCTION_PREFIXES: &[&str] = &[
    "__asan",
    "__ubsan",
    "__msan",
    "__sanitizer",
    "__interceptor",
    "__libc",
    "_start",
];

pub const NOISE_FUNCTION_NAMES: &[&str] = &[
    "kill",
    "abort",
    "raise",
    "main",
    "LLVMFuzzerRunDriver",
    "ExecuteFilesOnyByOne",
    "magma_log",
];

pub const ALLOCATOR_FUNCTION_NAMES: &[&str] = &[
    "free",
    "malloc",
    "calloc",
    "realloc",
    "operator new",
    "operator new[]",
    "operator delete",
    "operator delete[]",
];

pub const STACK_BOUNDARY_NAMES: &[&str] = &[
    "main",
    "LLVMFuzzerRunDriver",
    "ExecuteFilesOnyByOne",
    "_start",
    "__libc_start_main",
];

#[must_use]
pub fn is_noise_function(function: &str) -> bool {
    NOISE_FUNCTION_PREFIXES
        .iter()
        .any(|prefix| function.starts_with(prefix))
        || NOISE_FUNCTION_NAMES
            .iter()
            .any(|name| matches_name(function, name))
        || ALLOCATOR_FUNCTION_NAMES
            .iter()
            .any(|name| matches_name(function, name))
}

fn matches_name(function: &str, name: &str) -> bool {
    function == name
        || function
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(' '))
}

fn is_stack_boundary(function: &str) -> bool {
    STACK_BOUNDARY_NAMES
        .iter()
        .any(|name| matches_name(function, name))
}

fn is_skippable(function: &str) -> bool {
    NOISE_FUNCTION_PREFIXES
        .iter()
        .any(|prefix| function.starts_with(prefix))
        || ["kill", "abort", "raise", "magma_log"]
            .iter()
            .any(|name| matches_name(function, name))
        || ALLOCATOR_FUNCTION_NAMES
            .iter()
            .any(|name| matches_name(function, name))
}

#[must_use]
pub fn surviving_frames(report: &SanitizerReport) -> Vec<&Frame> {
    let mut surviving = Vec::new();
    for frame in &report.frames {
        if is_stack_boundary(&frame.function) {
            break;
        }
        if is_skippable(&frame.function) {
            continue;
        }
        surviving.push(frame);
    }
    surviving
}

#[must_use]
pub fn canonical_frames(report: &SanitizerReport) -> Option<Vec<String>> {
    let surviving = surviving_frames(report);
    let mut frames = Vec::new();
    for frame in surviving {
        if !frame.is_symbolized() {
            break;
        }
        frames.push(format!(
            "{}|{}|{}:{}",
            report.class,
            frame.function,
            frame.file.as_deref().unwrap_or("<unknown>"),
            frame.line.unwrap_or(0)
        ));
        if frames.len() == MAX_HASH_FRAMES {
            break;
        }
    }
    if frames.is_empty() {
        None
    } else {
        Some(frames)
    }
}

#[must_use]
pub fn stack_hash(report: &SanitizerReport) -> Option<String> {
    let frames = canonical_frames(report)?;
    let mut hasher = Sha256::new();
    for frame in frames {
        hasher.update(frame.as_bytes());
        hasher.update(b"\n");
    }
    Some(hex_encode(&hasher.finalize()))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn report_with_frames(frames: &[(&str, &str, u32)]) -> SanitizerReport {
        let mut raw = String::from(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x10\n\
             WRITE of size 1 at 0x10 thread T0\n",
        );
        for (index, (function, file, line)) in frames.iter().enumerate() {
            writeln!(raw, "    #{index} 0x1000 in {function} {file}:{line}:1").unwrap();
        }
        raw.push_str("    #99 0x2000 in main /src/main.c:1:1\n");
        SanitizerReport::parse(&raw)
    }

    #[test]
    fn noise_frames_truncate_the_stack() {
        let report = report_with_frames(&[
            ("foo", "/src/a.c", 10),
            ("bar", "/src/a.c", 20),
            ("main", "/src/a.c", 30),
        ]);
        let frames = canonical_frames(&report).unwrap();
        assert_eq!(frames.len(), 2);
        assert!(frames[0].starts_with("heap-buffer-overflow-write|foo|/src/a.c:10"));
        assert!(frames[1].starts_with("heap-buffer-overflow-write|bar|/src/a.c:20"));
    }

    #[test]
    fn unsymbolized_surviving_frame_refuses_a_hash() {
        let report = report_with_frames(&[
            ("lib_crash", "/src/lib.c", 10),
            ("driver", "/src/main.c", 20),
        ]);
        let mut report = report;
        report.frames[0].file = None;
        report.frames[0].line = None;
        assert!(canonical_frames(&report).is_none());
        assert!(stack_hash(&report).is_none());
    }

    #[test]
    fn drive_frames_with_module_suffixes_are_boundaries() {
        let report = report_with_frames(&[
            ("lib_crash", "/src/lib.c", 10),
            ("ExecuteFilesOnyByOne crtstuff.c", "/src/crtstuff.c", 1),
        ]);
        let frames = canonical_frames(&report).unwrap();
        assert_eq!(frames.len(), 1);
        assert!(frames[0].starts_with("heap-buffer-overflow-write|lib_crash|/src/lib.c:10"));
    }

    #[test]
    fn stack_with_only_noise_is_refused() {
        let report = report_with_frames(&[("main", "/src/a.c", 10)]);
        assert!(stack_hash(&report).is_none());
    }

    #[test]
    fn symbolized_prefix_is_hashed_before_an_unsymbolized_frame() {
        let report = report_with_frames(&[
            ("lib_crash", "/src/lib.c", 10),
            ("driver", "/src/main.c", 20),
        ]);
        let mut report = report;
        report.frames[1].file = None;
        report.frames[1].line = None;
        let frames = canonical_frames(&report).expect("top frame is symbolized");
        assert_eq!(frames.len(), 1);
        assert!(frames[0].starts_with("heap-buffer-overflow-write|lib_crash|/src/lib.c:10"));
        assert!(stack_hash(&report).is_some());
    }

    #[test]
    fn only_the_top_five_frames_are_hashed() {
        let frames = [
            ("f0", "/src/a.c", 1),
            ("f1", "/src/a.c", 2),
            ("f2", "/src/a.c", 3),
            ("f3", "/src/a.c", 4),
            ("f4", "/src/a.c", 5),
            ("f5", "/src/a.c", 6),
            ("f6", "/src/a.c", 7),
            ("f7", "/src/a.c", 8),
        ];
        let report = report_with_frames(&frames);
        let canonical = canonical_frames(&report).unwrap();
        assert_eq!(canonical.len(), MAX_HASH_FRAMES);

        let baseline = stack_hash(&report).unwrap();

        let mut sixth_changed = report.clone();
        sixth_changed.frames[5].line = Some(60);
        assert_eq!(stack_hash(&sixth_changed).unwrap(), baseline);

        let mut fifth_changed = report;
        fifth_changed.frames[4].line = Some(50);
        assert_ne!(stack_hash(&fifth_changed).unwrap(), baseline);
    }

    #[test]
    fn access_kind_and_line_change_the_hash() {
        let mut write = String::from(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x10\n\
             WRITE of size 1 at 0x10 thread T0\n\
             #0 0x1 in foo /src/a.c:10:1\n\
             #1 0x2 in main /src/a.c:20:1\n",
        );
        let write_report = SanitizerReport::parse(&write);
        let write_hash = stack_hash(&write_report).unwrap();

        write = write.replace("WRITE of size", "READ of size");
        let read_report = SanitizerReport::parse(&write);
        assert_ne!(stack_hash(&read_report).unwrap(), write_hash);

        write = write.replace("READ of size", "WRITE of size");
        write = write.replace("/src/a.c:10:1", "/src/a.c:11:1");
        let moved_report = SanitizerReport::parse(&write);
        assert_ne!(stack_hash(&moved_report).unwrap(), write_hash);
    }

    #[test]
    fn hashes_are_lowercase_hex_sha256() {
        let report = report_with_frames(&[("foo", "/src/a.c", 10)]);
        let hash = stack_hash(&report).unwrap();
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|character| character.is_ascii_hexdigit()));
        assert_eq!(hash, hash.to_ascii_lowercase());
    }

    #[test]
    fn allocator_top_frame_is_skipped_not_truncated() {
        let report = report_with_frames(&[
            ("free", "/src/a.c", 1),
            ("double_free_bug", "/src/a.c", 5),
            ("main", "/src/a.c", 13),
        ]);
        let canonical = canonical_frames(&report).unwrap();
        assert_eq!(canonical.len(), 1);
        assert!(canonical[0].contains("double_free_bug"));
        assert!(stack_hash(&report).is_some());
    }

    #[test]
    fn noise_detection_matches_prefixes_and_exact_names() {
        assert!(is_noise_function("__asan_report_store1"));
        assert!(is_noise_function("__ubsan_handle_add_overflow"));
        assert!(is_noise_function("__interceptor_malloc"));
        assert!(is_noise_function("__libc_start_main"));
        assert!(is_noise_function("_start"));
        assert!(is_noise_function("main"));
        assert!(is_noise_function("magma_log"));
        assert!(is_noise_function("free"));
        assert!(is_noise_function("malloc"));
        assert!(!is_noise_function("png_read_row"));
    }
}
