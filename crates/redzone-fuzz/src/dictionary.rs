use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use crate::error::FuzzError;

pub const MAX_DICTIONARIES: usize = 4;

pub const DEFAULT_DICTIONARY_ROOT: &str = "/usr/share/doc/afl++-doc/afl/dictionaries";

const MAX_MAGIC_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SeedFormat {
    pub name: &'static str,

    pub dictionary: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DictionarySelection {
    pub paths: Vec<PathBuf>,

    pub detected_formats: Vec<String>,

    pub selected_formats: Vec<String>,

    pub warning: Option<String>,
}

#[must_use]
pub fn detect_formats(seed: &[u8]) -> Vec<SeedFormat> {
    let mut formats = BTreeSet::new();
    detect_binary_formats(seed, &mut formats);
    detect_text_formats(seed, &mut formats);
    formats.into_iter().collect()
}

fn detect_binary_formats(seed: &[u8], formats: &mut BTreeSet<SeedFormat>) {
    if seed.starts_with(b"\x89PNG\r\n\x1a\n") {
        add_format(formats, "png", "png.dict");
    }
    if seed.starts_with(b"GIF87a") || seed.starts_with(b"GIF89a") {
        add_format(formats, "gif", "gif.dict");
    }
    if seed.starts_with(b"\xff\xd8\xff") {
        add_format(formats, "jpeg", "jpeg.dict");
    }
    if seed.starts_with(b"%PDF-") {
        add_format(formats, "pdf", "pdf.dict.gz");
    }
    if seed.starts_with(b"PK\x03\x04")
        || seed.starts_with(b"PK\x05\x06")
        || seed.starts_with(b"PK\x07\x08")
    {
        add_format(formats, "zip", "zip.dict");
    }
    if seed.starts_with(b"\x7fELF") {
        add_format(formats, "elf", "x86.dict.gz");
    }
    if seed.starts_with(b"II*\0") || seed.starts_with(b"MM\0*") {
        add_format(formats, "tiff", "tiff.dict");
    }
    if seed.starts_with(b"BM") {
        add_format(formats, "bmp", "bmp.dict");
    }
    if seed.len() >= 12 && &seed[..4] == b"RIFF" && &seed[8..12] == b"WAVE" {
        add_format(formats, "wav", "wav.dict");
    }
    if seed.starts_with(b"OggS") {
        add_format(formats, "ogg", "ogg.dict");
    }
    if seed.starts_with(b"SQLite format 3\0") {
        add_format(formats, "sqlite", "sql.dict.gz");
    }
    if seed.len() >= 8 && &seed[4..8] == b"ftyp" {
        add_format(formats, "mp4", "mp4.dict");
    }
    if seed.starts_with(b"\xd4\xc3\xb2\xa1")
        || seed.starts_with(b"\xa1\xb2\xc3\xd4")
        || seed.starts_with(b"\x4d\x3c\xb2\xa1")
        || seed.starts_with(b"\xa1\xb2\x3c\x4d")
    {
        add_format(formats, "pcap", "pcap.dict");
    }
}

fn detect_text_formats(seed: &[u8], formats: &mut BTreeSet<SeedFormat>) {
    let after_bom = seed.strip_prefix(b"\xef\xbb\xbf").unwrap_or(seed);
    let xml = after_bom
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map_or(after_bom, |offset| &after_bom[offset..]);
    if xml.starts_with(b"<?xml") {
        add_format(formats, "xml", "xml.dict");
    }

    let json_after_bom = seed.strip_prefix(b"\xef\xbb\xbf").unwrap_or(seed);
    let json = json_after_bom
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map_or(json_after_bom, |offset| &json_after_bom[offset..]);
    if json.starts_with(b"{") || json.starts_with(b"[") {
        add_format(formats, "json", "json.dict");
    }
}

fn add_format(formats: &mut BTreeSet<SeedFormat>, name: &'static str, dictionary: &'static str) {
    formats.insert(SeedFormat { name, dictionary });
}

pub fn select_dictionaries(
    seed_dir: &Path,
    catalog_root: &Path,
) -> Result<DictionarySelection, FuzzError> {
    let seeds = seed_files(seed_dir)?;
    if seeds.is_empty() {
        return Err(FuzzError::NoSeeds {
            path: seed_dir.to_path_buf(),
        });
    }

    let mut formats = BTreeSet::new();
    for seed in &seeds {
        let mut prefix = [0_u8; MAX_MAGIC_BYTES];
        let mut file = File::open(seed)
            .map_err(|source| FuzzError::io("open seed for dictionary detection", seed, source))?;
        let read = std::io::Read::read(&mut file, &mut prefix)
            .map_err(|source| FuzzError::io("read seed for dictionary detection", seed, source))?;
        formats.extend(detect_formats(&prefix[..read]));
    }

    let detected_formats: Vec<String> = formats
        .iter()
        .map(|format| format.name.to_owned())
        .collect();
    let mut warnings = Vec::new();

    if !catalog_root.is_dir() {
        warnings.push(format!(
            "AFL++ dictionary directory `{}` was not found; running without dictionaries.",
            catalog_root.display()
        ));
        return Ok(DictionarySelection {
            paths: Vec::new(),
            detected_formats,
            selected_formats: Vec::new(),
            warning: Some(warnings.join(" ")),
        });
    }

    let mut by_path: BTreeMap<PathBuf, SeedFormat> = BTreeMap::new();
    let mut missing = Vec::new();
    for format in &formats {
        let path = catalog_root.join(format.dictionary);
        if path.is_file() {
            by_path.entry(path).or_insert(*format);
        } else {
            missing.push(format.dictionary.to_owned());
        }
    }
    if !missing.is_empty() {
        warnings.push(format!(
            "Missing AFL++ dictionary files: {}.",
            missing.join(", ")
        ));
    }

    let mut selected: Vec<(SeedFormat, PathBuf)> = by_path
        .into_iter()
        .map(|(path, format)| (format, path))
        .collect();
    selected.sort_by(|left, right| left.0.name.cmp(right.0.name));

    if detected_formats.len() > MAX_DICTIONARIES {
        warnings.push(format!(
            "Detected {} formats ({}) but AFL++ accepts at most {} dictionaries; using the first \
             {} after sorting.",
            detected_formats.len(),
            detected_formats.join(", "),
            MAX_DICTIONARIES,
            MAX_DICTIONARIES
        ));
    }
    if selected.len() > MAX_DICTIONARIES {
        selected.truncate(MAX_DICTIONARIES);
    }

    let selected_formats: Vec<String> = selected
        .iter()
        .map(|(format, _)| format.name.to_owned())
        .collect();
    let paths: Vec<PathBuf> = selected.into_iter().map(|(_, path)| path).collect();

    Ok(DictionarySelection {
        paths,
        detected_formats,
        selected_formats,
        warning: if warnings.is_empty() {
            None
        } else {
            Some(warnings.join(" "))
        },
    })
}

fn seed_files(seed_dir: &Path) -> Result<Vec<PathBuf>, FuzzError> {
    let entries = fs::read_dir(seed_dir)
        .map_err(|source| FuzzError::io("read seed directory", seed_dir, source))?;
    let mut seeds = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| FuzzError::io("read seed entry", seed_dir, source))?;
        let file_type = entry
            .file_type()
            .map_err(|source| FuzzError::io("inspect seed entry", entry.path(), source))?;
        if file_type.is_file() {
            seeds.push(entry.path());
        }
    }
    seeds.sort();
    Ok(seeds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_file(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut file = File::create(path).unwrap();
        file.write_all(bytes).unwrap();
    }

    #[test]
    fn detects_strong_magic_formats() {
        assert_eq!(detect_formats(b"\x89PNG\r\n\x1a\nrest")[0].name, "png");
        assert_eq!(detect_formats(b"GIF89a")[0].name, "gif");
        assert_eq!(detect_formats(b"\xff\xd8\xff\xe0")[0].name, "jpeg");
        assert_eq!(detect_formats(b"%PDF-1.7")[0].name, "pdf");
        assert_eq!(detect_formats(b"PK\x03\x04")[0].name, "zip");
        assert_eq!(detect_formats(b"\x7fELFrest")[0].name, "elf");
        assert_eq!(detect_formats(b"II*\0rest")[0].name, "tiff");
        assert_eq!(detect_formats(b"BMrest")[0].name, "bmp");
        assert_eq!(detect_formats(b"RIFFxxxxWAVE")[0].name, "wav");
        assert_eq!(detect_formats(b"OggSrest")[0].name, "ogg");
        assert_eq!(detect_formats(b"SQLite format 3\0")[0].name, "sqlite");
        assert_eq!(detect_formats(b"xxxxftyp")[0].name, "mp4");
        assert_eq!(detect_formats(b"<?xml version='1.0'?>")[0].name, "xml");
        assert_eq!(detect_formats(b"  {\"a\":1}")[0].name, "json");
    }

    #[test]
    fn selects_and_caps_at_four_dictionaries() {
        let workspace = tempfile::tempdir().unwrap();
        let seeds = workspace.path().join("seeds");
        let catalog = workspace.path().join("dictionaries");
        fs::create_dir_all(&seeds).unwrap();
        for (name, bytes) in [
            ("png", b"\x89PNG\r\n\x1a\n".as_slice()),
            ("gif", b"GIF89a".as_slice()),
            ("jpeg", b"\xff\xd8\xff".as_slice()),
            ("pdf", b"%PDF-".as_slice()),
            ("zip", b"PK\x03\x04".as_slice()),
        ] {
            write_file(&seeds.join(name), bytes);
        }
        for dictionary in [
            "png.dict",
            "gif.dict",
            "jpeg.dict",
            "pdf.dict.gz",
            "zip.dict",
        ] {
            write_file(&catalog.join(dictionary), b"dummy");
        }

        let selection = select_dictionaries(&seeds, &catalog).unwrap();
        assert_eq!(selection.detected_formats.len(), 5);
        assert_eq!(selection.paths.len(), MAX_DICTIONARIES);
        assert_eq!(selection.selected_formats.len(), MAX_DICTIONARIES);
        assert!(selection.warning.as_deref().unwrap().contains("at most 4"));
    }

    #[test]
    fn missing_catalog_is_a_warning_without_dictionaries() {
        let workspace = tempfile::tempdir().unwrap();
        let seeds = workspace.path().join("seeds");
        fs::create_dir_all(&seeds).unwrap();
        write_file(&seeds.join("png"), b"\x89PNG\r\n\x1a\n");
        let selection = select_dictionaries(&seeds, &workspace.path().join("missing")).unwrap();
        assert!(selection.paths.is_empty());
        assert!(selection.warning.as_deref().unwrap().contains("not found"));
    }

    #[test]
    fn empty_seed_directory_is_an_error() {
        let workspace = tempfile::tempdir().unwrap();
        let error = select_dictionaries(workspace.path(), Path::new("/tmp")).unwrap_err();
        assert!(matches!(error, FuzzError::NoSeeds { .. }));
    }

    #[test]
    fn unknown_seed_selects_nothing() {
        let workspace = tempfile::tempdir().unwrap();
        let seeds = workspace.path().join("seeds");
        let catalog = workspace.path().join("dictionaries");
        fs::create_dir_all(&seeds).unwrap();
        fs::create_dir_all(&catalog).unwrap();
        write_file(&seeds.join("plain"), b"plain text");
        let selection = select_dictionaries(&seeds, &catalog).unwrap();
        assert!(selection.paths.is_empty());
        assert!(selection.detected_formats.is_empty());
        assert!(selection.warning.is_none());
    }

    #[test]
    fn default_catalog_resolves_png_dictionary() {
        let root = Path::new(DEFAULT_DICTIONARY_ROOT);
        if !root.is_dir() {
            eprintln!("skipping default dictionary test: AFL++ dictionaries are not installed");
            return;
        }
        let workspace = tempfile::tempdir().unwrap();
        let seeds = workspace.path().join("seeds");
        fs::create_dir_all(&seeds).unwrap();
        write_file(&seeds.join("png"), b"\x89PNG\r\n\x1a\n");
        let selection = select_dictionaries(&seeds, root).unwrap();
        assert_eq!(selection.selected_formats, vec!["png"]);
        assert!(
            selection
                .paths
                .iter()
                .any(|path| path.ends_with("png.dict"))
        );
    }
}
