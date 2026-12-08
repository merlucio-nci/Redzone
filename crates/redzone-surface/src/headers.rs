use std::fs;
use std::path::{Path, PathBuf};

const SKIP_DIRS: &[&str] = &[
    ".git",
    "build",
    "target",
    "CMakeFiles",
    "meson-private",
    "autom4te.cache",
    "tests",
    "test",
    "examples",
    "contrib",
    "docs",
];
const MAX_DEPTH: usize = 3;
const MAX_CANDIDATES: usize = 256;

#[must_use]
pub fn discover_public_headers(root: &Path) -> Vec<PathBuf> {
    let mut headers = Vec::new();
    collect(root, 0, &mut headers);
    headers.sort_by(|left, right| {
        header_score(root, right)
            .cmp(&header_score(root, left))
            .then_with(|| left.cmp(right))
    });
    headers.truncate(MAX_CANDIDATES);
    headers
}

fn collect(directory: &Path, depth: usize, headers: &mut Vec<PathBuf>) {
    if depth > MAX_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !SKIP_DIRS.contains(&name.as_ref()) {
                collect(&path, depth + 1, headers);
            }
        } else if file_type.is_file() && is_header(&path) {
            headers.push(path);
        }
    }
}

#[must_use]
pub(crate) fn public_header_closure(
    root: &Path,
    header: &Path,
) -> std::collections::BTreeSet<PathBuf> {
    let mut all = Vec::new();
    collect(root, 0, &mut all);
    let mut closure = std::collections::BTreeSet::new();
    let mut queue = vec![header.to_path_buf()];
    while let Some(current) = queue.pop() {
        if !closure.insert(current.clone()) || closure.len() > 512 {
            continue;
        }
        let Ok(text) = fs::read_to_string(&current) else {
            continue;
        };
        for include in includes_in(&text) {
            if let Some(found) = all.iter().find(|candidate| candidate.ends_with(&include))
                && !closure.contains(found)
            {
                queue.push(found.clone());
            }
        }
    }
    closure
}

fn includes_in(text: &str) -> Vec<PathBuf> {
    let mut includes = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("#include") else {
            continue;
        };
        let rest = rest.trim();
        let name = if let Some(inner) = rest.strip_prefix('"') {
            inner.split('"').next()
        } else if let Some(inner) = rest.strip_prefix('<') {
            inner.split('>').next()
        } else {
            None
        };
        if let Some(name) = name
            && !name.is_empty()
            && !name.starts_with("std")
        {
            includes.push(PathBuf::from(name));
        }
    }
    includes
}

fn is_header(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("h" | "hpp" | "hh" | "hxx")
    )
}

fn header_score(root: &Path, path: &Path) -> i64 {
    let mut score = 0_i64;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let root_name = root
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if path.parent().is_some_and(|parent| parent == root) {
        score += 100;
    }
    if path
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|parent| parent == "include" || parent == "inc")
    {
        score += 80;
    }
    if root_name.contains(&stem) || stem.contains(&root_name) {
        score += 50;
    }
    if name == format!("{root_name}.h") {
        score += 40;
    }
    if ["public", "api", "lib"]
        .iter()
        .any(|needle| stem.contains(needle))
    {
        score += 20;
    }
    if [
        "internal", "private", "priv", "config", "conf", "detail", "impl",
    ]
    .iter()
    .any(|needle| stem.contains(needle))
    {
        score -= 100;
    }
    score -= i64::try_from(path.components().count()).unwrap_or(0) * 2;
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_more_than_sixteen_candidates_for_entry_prioritization() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("many");
        fs::create_dir_all(root.join("include/lib")).unwrap();
        for index in 0..24 {
            fs::write(
                root.join(format!("include/lib/header{index:02}.h")),
                "#define X 1\n",
            )
            .unwrap();
        }
        let headers = discover_public_headers(&root);
        assert!(headers.len() >= 24, "candidate list was truncated early");
    }

    #[test]
    fn prefers_root_and_public_include_headers() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("libpng");
        fs::create_dir_all(root.join("include")).unwrap();
        fs::create_dir_all(root.join("build")).unwrap();
        fs::create_dir_all(root.join("internal")).unwrap();
        for name in [
            "png.h",
            "pngconf.h",
            "include/png_public.h",
            "build/generated.h",
            "internal/pngpriv.h",
        ] {
            fs::write(root.join(name), "#define X 1\n").unwrap();
        }
        let headers = discover_public_headers(&root);
        assert!(headers[0].ends_with("png.h"));
        assert!(
            headers
                .iter()
                .any(|path| path.ends_with("include/png_public.h"))
        );
        assert!(
            !headers
                .iter()
                .any(|path| path.ends_with("build/generated.h"))
        );
        let internal = headers
            .iter()
            .position(|path| path.ends_with("internal/pngpriv.h"))
            .unwrap();
        assert!(internal > 0);
    }
}
