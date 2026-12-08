use redzone_core::ShadowByte;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkRelation {
    Before,

    Inside,

    After,

    #[default]
    Unknown,
}

impl ChunkRelation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Before => "before",
            Self::Inside => "inside",
            Self::After => "after",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeapFrame {
    pub function: String,

    pub file: Option<String>,

    pub line: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowCell {
    pub address: u64,

    pub byte: u8,

    pub shadow: ShadowByte,

    pub highlighted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ShadowMap {
    pub cells: Vec<ShadowCell>,

    pub fault_row_address: Option<u64>,
}

impl ShadowMap {
    #[must_use]
    pub fn highlighted(&self) -> Option<&ShadowCell> {
        self.cells.iter().find(|cell| cell.highlighted)
    }

    #[must_use]
    pub fn rows(&self) -> Vec<&[ShadowCell]> {
        self.cells.chunks(16).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HeapGeometry {
    pub fault_address: Option<u64>,

    pub relation: ChunkRelation,

    pub relative_offset: Option<usize>,

    pub chunk_size: Option<usize>,

    pub chunk_start: Option<u64>,

    pub chunk_end: Option<u64>,

    pub allocator_hint: Option<String>,

    pub allocated_by: Vec<HeapFrame>,

    pub freed_by: Vec<HeapFrame>,

    pub shadow: Option<ShadowMap>,
}

impl HeapGeometry {
    #[must_use]
    pub fn summary(&self) -> String {
        let Some(size) = self.chunk_size else {
            return "heap geometry unavailable".to_owned();
        };
        let relation = match (self.relation, self.relative_offset) {
            (ChunkRelation::After, Some(offset)) => format!("{offset} bytes after"),
            (ChunkRelation::Before, Some(offset)) => format!("{offset} bytes before"),
            (ChunkRelation::Inside, Some(offset)) => format!("{offset} bytes inside"),
            _ => self.relation.as_str().to_owned(),
        };
        let bin = self.allocator_hint.as_deref().unwrap_or("unknown bin");
        format!("{relation} {size}-byte chunk ({bin})")
    }
}

#[must_use]
pub fn parse_heap(raw: &str) -> HeapGeometry {
    let mut geometry = HeapGeometry::default();
    if let Some(line) = raw.lines().find(|line| line.contains(" is located ")) {
        parse_region_line(line, &mut geometry);
    }
    geometry.allocated_by = lifecycle_frames(raw, "allocated by thread");
    if geometry.allocated_by.is_empty() {
        geometry.allocated_by = lifecycle_frames(raw, "previously allocated by thread");
    }
    geometry.freed_by = lifecycle_frames(raw, "freed by thread");
    geometry.shadow = parse_shadow_map(raw);
    geometry
}

fn parse_region_line(line: &str, geometry: &mut HeapGeometry) {
    let Some((fault, rest)) = line.split_once(" is located ") else {
        return;
    };
    geometry.fault_address = parse_hex(fault.trim());
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 5 {
        return;
    }
    geometry.relative_offset = tokens[0].parse().ok();
    geometry.relation = match tokens[2] {
        "after" => ChunkRelation::After,
        "before" => ChunkRelation::Before,
        "inside" => ChunkRelation::Inside,
        _ => ChunkRelation::Unknown,
    };
    let size_token = tokens
        .iter()
        .find(|token| token.ends_with("-byte"))
        .copied();
    geometry.chunk_size = size_token.and_then(|token| token.trim_end_matches("-byte").parse().ok());
    let region_token = tokens.iter().find(|token| token.starts_with('[')).copied();
    if let Some(region) = region_token {
        let region = region.trim_start_matches('[').trim_end_matches(')');
        let mut parts = region.split(',');
        geometry.chunk_start = parts.next().and_then(parse_hex);
        geometry.chunk_end = parts.next().and_then(parse_hex);
    }
    geometry.allocator_hint = geometry.chunk_size.map(allocator_hint);
}

fn allocator_hint(size: usize) -> String {
    if size <= 24 {
        "glibc tcache/fastbin 0x20".to_owned()
    } else if size <= 1032 {
        "glibc tcache bin".to_owned()
    } else {
        "unsorted/large bin".to_owned()
    }
}

fn lifecycle_frames(raw: &str, marker: &str) -> Vec<HeapFrame> {
    let lines: Vec<&str> = raw.lines().collect();
    let Some(index) = lines
        .iter()
        .position(|line| line.contains(marker) && line.trim_end().ends_with("here:"))
    else {
        return Vec::new();
    };
    let mut frames = Vec::new();
    for line in &lines[index + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.starts_with('#') {
            break;
        }
        if let Some(frame) = parse_frame(trimmed) {
            frames.push(frame);
        }
    }
    frames
}

fn parse_frame(line: &str) -> Option<HeapFrame> {
    let (_, after_hash) = line.split_once('#')?;
    let (_, after_address) = after_hash.split_once(' ')?;
    let (_, frame) = after_address.split_once(" in ")?;
    let (function, location) = frame.split_once(' ')?;
    let function = function.trim();
    if function.is_empty() {
        return None;
    }
    let (file, line_number) = split_location(location.trim());
    Some(HeapFrame {
        function: function.to_owned(),
        file,
        line: line_number,
    })
}

fn split_location(location: &str) -> (Option<String>, Option<u32>) {
    let location = location.trim();
    let mut split = location.rsplitn(2, ':');
    let last = split.next();
    let rest = split.next();
    if let (Some(last), Some(rest)) = (last, rest)
        && let Ok(last_number) = last.parse::<u32>()
    {
        if let Some((file, line)) = rest.rsplit_once(':')
            && let Ok(line) = line.parse::<u32>()
        {
            return (Some(file.to_owned()), Some(line));
        }
        return (Some(rest.to_owned()), Some(last_number));
    }
    if let Some(start) = location.find('(')
        && let Some(relative_end) = location[start..].find(')')
    {
        let end = start + relative_end;
        return (Some(location[start + 1..end].to_owned()), None);
    }
    (Some(location.to_owned()), None)
}

fn parse_shadow_map(raw: &str) -> Option<ShadowMap> {
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.starts_with("Shadow bytes around the buggy address:"))?;
    let mut map = ShadowMap::default();
    for line in &lines[start + 1..] {
        let trimmed = line.trim();
        let is_fault_row = trimmed.starts_with("=>");
        let trimmed = trimmed.trim_start_matches("=>");
        let Some((address, bytes)) = trimmed.split_once(':') else {
            if trimmed.is_empty() {
                continue;
            }
            break;
        };
        let Some(address) = parse_hex(address.trim()) else {
            continue;
        };
        if is_fault_row {
            map.fault_row_address = Some(address);
        }
        let mut index = 0u64;
        let mut buffer = String::new();
        let mut highlighted = false;
        for character in bytes.chars() {
            match character {
                '[' => {
                    flush_shadow(
                        &mut buffer,
                        address,
                        &mut index,
                        highlighted,
                        &mut map.cells,
                    );
                    highlighted = true;
                }
                ']' => {
                    flush_shadow(
                        &mut buffer,
                        address,
                        &mut index,
                        highlighted,
                        &mut map.cells,
                    );
                    highlighted = false;
                }
                value if value.is_ascii_hexdigit() => buffer.push(value),
                _ => {
                    flush_shadow(
                        &mut buffer,
                        address,
                        &mut index,
                        highlighted,
                        &mut map.cells,
                    );
                }
            }
        }
        flush_shadow(
            &mut buffer,
            address,
            &mut index,
            highlighted,
            &mut map.cells,
        );
    }
    if map.cells.is_empty() {
        None
    } else {
        Some(map)
    }
}

fn flush_shadow(
    buffer: &mut String,
    base: u64,
    index: &mut u64,
    highlighted: bool,
    cells: &mut Vec<ShadowCell>,
) {
    if buffer.len() != 2 {
        buffer.clear();
        return;
    }
    let Ok(byte) = u8::from_str_radix(buffer, 16) else {
        buffer.clear();
        return;
    };
    cells.push(ShadowCell {
        address: base.saturating_add(index.saturating_mul(8)),
        byte,
        shadow: ShadowByte::from_byte(byte),
        highlighted,
    });
    *index = index.saturating_add(1);
    buffer.clear();
}

fn parse_hex(value: &str) -> Option<u64> {
    let value = value.trim().trim_start_matches("0x");
    u64::from_str_radix(value, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OOB_WRITE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    const UAF: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_uaf.txt"
    ));

    #[test]
    fn parses_an_oob_write_chunk() {
        let heap = parse_heap(OOB_WRITE);
        assert_eq!(heap.relation, ChunkRelation::After);
        assert_eq!(heap.relative_offset, Some(0));
        assert_eq!(heap.chunk_size, Some(16));
        assert_eq!(heap.chunk_start, Some(0x5020_0000_0010));
        assert_eq!(heap.chunk_end, Some(0x5020_0000_0020));
        assert_eq!(
            heap.allocator_hint.as_deref(),
            Some("glibc tcache/fastbin 0x20")
        );
        assert_eq!(heap.allocated_by.len(), 2);
        assert_eq!(heap.freed_by.len(), 0);
        assert_eq!(
            heap.shadow.as_ref().unwrap().highlighted().unwrap().byte,
            0xfa
        );
    }

    #[test]
    fn parses_a_use_after_free_chunk() {
        let heap = parse_heap(UAF);
        assert_eq!(heap.relation, ChunkRelation::Inside);
        assert_eq!(heap.chunk_size, Some(4));
        assert!(!heap.freed_by.is_empty());
        assert!(!heap.allocated_by.is_empty());
        assert_eq!(
            heap.shadow.as_ref().unwrap().highlighted().unwrap().byte,
            0xfd
        );
        assert!(
            heap.shadow
                .as_ref()
                .unwrap()
                .highlighted()
                .unwrap()
                .shadow
                .is_freed_heap()
        );
    }

    #[test]
    fn plain_segv_has_no_geometry() {
        let heap = parse_heap("ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000");
        assert_eq!(heap.relation, ChunkRelation::Unknown);
        assert!(heap.chunk_size.is_none());
    }
}
