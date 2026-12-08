use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::detect::detect_build_systems;
use crate::error::IngestError;
use crate::model::{IngestOptions, IngestedSource, SourceSpec};

pub fn ingest(options: &IngestOptions) -> Result<IngestedSource, IngestError> {
    let root = match &options.source {
        SourceSpec::Local(path) => ingest_local(path)?,
        SourceSpec::Git { url, reference } => clone_git(options, url, reference.as_deref())?,
    };
    let detection = detect_build_systems(&root)?;
    Ok(IngestedSource {
        git_commit: git_value(&root, &["rev-parse", "HEAD"]),
        git_origin: git_value(&root, &["config", "--get", "remote.origin.url"]),
        root,
        source: options.source.clone(),
        detection,
    })
}

fn ingest_local(path: &Path) -> Result<PathBuf, IngestError> {
    let metadata = fs::metadata(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            IngestError::LocalPathMissing {
                path: path.to_path_buf(),
            }
        } else {
            IngestError::io("inspect local source", path, source)
        }
    })?;
    if !metadata.is_dir() {
        return Err(IngestError::NotDirectory {
            path: path.to_path_buf(),
        });
    }
    fs::canonicalize(path)
        .map_err(|source| IngestError::io("canonicalize local source", path, source))
}

fn clone_git(
    options: &IngestOptions,
    url: &str,
    reference: Option<&str>,
) -> Result<PathBuf, IngestError> {
    #[cfg(not(test))]
    validate_git_url(url)?;
    #[cfg(test)]
    if !std::path::Path::new(url).is_absolute() {
        validate_git_url(url)?;
    }
    if let Some(reference) = reference {
        validate_reference(reference)?;
    }
    fs::create_dir_all(&options.work_dir).map_err(|source| {
        IngestError::io("create ingest work directory", &options.work_dir, source)
    })?;
    let name = options.name.clone().unwrap_or_else(|| source_name(url));
    let destination = options.work_dir.join(name);
    if destination.exists() {
        if !destination.is_dir() {
            return Err(IngestError::DestinationExists { path: destination });
        }
        let mut entries = fs::read_dir(&destination)
            .map_err(|source| IngestError::io("inspect clone destination", &destination, source))?;
        if entries.next().is_some() {
            return Err(IngestError::DestinationExists { path: destination });
        }
    }

    let mut clone_args = vec![
        "-c".to_owned(),
        "core.hooksPath=/dev/null".to_owned(),
        "clone".to_owned(),
    ];
    if !reference.is_some_and(is_full_hash) {
        clone_args.push("--depth".to_owned());
        clone_args.push("1".to_owned());
    }
    if let Some(reference) = reference
        && !is_full_hash(reference)
    {
        clone_args.push("--branch".to_owned());
        clone_args.push(reference.to_owned());
    }
    clone_args.push("--".to_owned());
    clone_args.push(url.to_owned());
    clone_args.push(destination.to_string_lossy().into_owned());

    let local_test_source = local_test_source(url);
    run_clone_git(local_test_source, &clone_args)?;

    if let Some(reference) = reference
        && is_full_hash(reference)
    {
        run_clone_git(
            local_test_source,
            &[
                "-c".to_owned(),
                "core.hooksPath=/dev/null".to_owned(),
                "-C".to_owned(),
                destination.to_string_lossy().into_owned(),
                "checkout".to_owned(),
                "--detach".to_owned(),
                reference.to_owned(),
                "--".to_owned(),
            ],
        )?;
    }

    fs::canonicalize(&destination)
        .map_err(|source| IngestError::io("canonicalize clone destination", &destination, source))
}

fn run_clone_git(local: bool, args: &[String]) -> Result<(), IngestError> {
    #[cfg(test)]
    if local {
        return run_git_local(args);
    }
    let _ = local;
    run_git(args, None)
}

#[cfg(test)]
fn local_test_source(url: &str) -> bool {
    std::path::Path::new(url).is_absolute()
}

#[cfg(not(test))]
const fn local_test_source(_url: &str) -> bool {
    false
}

fn validate_git_url(url: &str) -> Result<(), IngestError> {
    if url.trim().is_empty() {
        return Err(IngestError::InvalidSource {
            reason: "Git URL is empty".to_owned(),
        });
    }
    if url
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(IngestError::InvalidSource {
            reason: "Git URL must not contain whitespace or control characters".to_owned(),
        });
    }
    if url.starts_with('-') {
        return Err(IngestError::InvalidSource {
            reason: "Git URL must not start with `-`; option injection is refused".to_owned(),
        });
    }
    let lower = url.to_ascii_lowercase();
    for helper in ["ext::", "fd::", "file://"] {
        if lower.starts_with(helper) {
            return Err(IngestError::InvalidSource {
                reason: format!(
                    "Git transport `{helper}` is not allowed; use https, http, ssh, or git"
                ),
            });
        }
    }
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("ssh://")
        || lower.starts_with("git://")
    {
        return Ok(());
    }
    if let Some((authority, path)) = url.split_once(':') {
        let authority_is_scp = authority.split_once('@').is_some_and(|(user, host)| {
            !user.is_empty() && !host.is_empty() && !host.contains('/')
        });
        if authority_is_scp && !path.is_empty() && !path.starts_with('-') {
            return Ok(());
        }
    }
    Err(IngestError::InvalidSource {
        reason: "Git URL must be https://, http://, ssh://, git://, or user@host:path".to_owned(),
    })
}

fn validate_reference(reference: &str) -> Result<(), IngestError> {
    if reference.trim_start().starts_with('-') {
        return Err(IngestError::InvalidSource {
            reason: "Git reference must not start with `-`; option injection is refused".to_owned(),
        });
    }
    if reference
        .chars()
        .any(|character| matches!(character, '\0' | '\r' | '\n') || character.is_control())
    {
        return Err(IngestError::InvalidSource {
            reason: "Git reference must not contain control characters".to_owned(),
        });
    }
    Ok(())
}

fn run_git(args: &[String], cwd: Option<&Path>) -> Result<(), IngestError> {
    run_git_with_protocol(args, cwd, "https:http:ssh:git")
}

#[cfg(test)]
fn run_git_local(args: &[String]) -> Result<(), IngestError> {
    run_git_with_protocol(args, None, "https:http:ssh:git:file")
}

fn run_git_with_protocol(
    args: &[String],
    cwd: Option<&Path>,
    allowed_protocols: &str,
) -> Result<(), IngestError> {
    let mut command = Command::new("git");
    command
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", allowed_protocols);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let output = command.output().map_err(|source| IngestError::ToolFailed {
        tool: "git",
        reason: format!("could not start git: {source}"),
    })?;
    if !output.status.success() {
        return Err(IngestError::ToolFailed {
            tool: "git",
            reason: format!(
                "exit {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    Ok(())
}

fn git_value(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "https:http:ssh:git")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if value.is_empty() { None } else { Some(value) }
}

fn source_name(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or("source");
    let last = last.strip_suffix(".git").unwrap_or(last);
    let sanitized: String = last
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '-'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "source".to_owned()
    } else {
        sanitized
    }
}

fn is_full_hash(reference: &str) -> bool {
    reference.len() == 40
        && reference
            .chars()
            .all(|character| character.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git_available() -> bool {
        Command::new("git")
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    fn run_git_ok(args: &[&str], cwd: &Path) {
        let status = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_TERMINAL_PROMPT", "0")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn local_ingest_canonicalizes_and_detects_cmake() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("CMakeLists.txt"), "project(x C)").unwrap();
        let source = tempfile::tempdir().unwrap();
        let options = IngestOptions::new(
            SourceSpec::Local(root.path().to_path_buf()),
            source.path().to_path_buf(),
        );
        let ingested = ingest(&options).unwrap();
        assert!(ingested.root.is_absolute());
        assert_eq!(ingested.build_system().as_str(), "cmake");
        assert!(ingested.git_commit.is_none());
    }

    #[test]
    fn missing_local_path_is_a_named_error() {
        let source = tempfile::tempdir().unwrap();
        let options = IngestOptions::new(
            SourceSpec::Local(source.path().join("missing")),
            source.path().to_path_buf(),
        );
        let error = ingest(&options).unwrap_err();
        assert!(matches!(error, IngestError::LocalPathMissing { .. }));
    }

    #[test]
    fn file_source_is_rejected() {
        let source = tempfile::tempdir().unwrap();
        let file = source.path().join("source.c");
        fs::write(&file, "int main(void) { return 0; }").unwrap();
        let options = IngestOptions::new(SourceSpec::Local(file), source.path().to_path_buf());
        let error = ingest(&options).unwrap_err();
        assert!(matches!(error, IngestError::NotDirectory { .. }));
    }

    #[test]
    fn git_clone_sets_commit_and_origin() {
        if !git_available() {
            eprintln!("skipping git clone test: git is not available");
            return;
        }
        let repo = tempfile::tempdir().unwrap();
        run_git_ok(&["init", "-q"], repo.path());
        run_git_ok(
            &["config", "user.email", "redzone@example.invalid"],
            repo.path(),
        );
        run_git_ok(&["config", "user.name", "redzone"], repo.path());
        fs::write(repo.path().join("CMakeLists.txt"), "project(x C)").unwrap();
        run_git_ok(&["add", "."], repo.path());
        run_git_ok(&["commit", "-qm", "initial"], repo.path());

        let work = tempfile::tempdir().unwrap();
        let options = IngestOptions {
            source: SourceSpec::Git {
                url: repo.path().to_string_lossy().into_owned(),
                reference: None,
            },
            work_dir: work.path().to_path_buf(),
            name: Some("clone".to_owned()),
        };
        let ingested = ingest(&options).unwrap();
        assert!(ingested.root.join("CMakeLists.txt").is_file());
        assert!(ingested.git_commit.is_some());
        assert!(ingested.git_origin.is_some());
        assert_eq!(ingested.build_system().as_str(), "cmake");
    }

    #[test]
    fn existing_destination_is_rejected() {
        let work = tempfile::tempdir().unwrap();
        let destination = work.path().join("clone");
        fs::create_dir_all(&destination).unwrap();
        fs::write(destination.join("existing"), "x").unwrap();
        let options = IngestOptions {
            source: SourceSpec::Git {
                url: "https://example.invalid/repo.git".to_owned(),
                reference: None,
            },
            work_dir: work.path().to_path_buf(),
            name: Some("clone".to_owned()),
        };
        let error = ingest(&options).unwrap_err();
        assert!(matches!(error, IngestError::DestinationExists { .. }));
    }

    #[test]
    fn input_parsing_prefers_existing_paths() {
        let directory = tempfile::tempdir().unwrap();
        assert!(matches!(
            SourceSpec::from_input(&directory.path().to_string_lossy()),
            SourceSpec::Local(_)
        ));
        assert!(matches!(
            SourceSpec::from_input("https://example.invalid/repo.git"),
            SourceSpec::Git { .. }
        ));
    }

    #[test]
    fn source_name_strips_git_suffix() {
        assert_eq!(source_name("https://example.invalid/foo/bar.git"), "bar");
        assert_eq!(source_name("git@example.invalid:foo/bar.git"), "bar");
    }

    #[test]
    fn git_url_allowlist_rejects_injection_and_local_paths() {
        for url in [
            "",
            "-uhttps://example.invalid/repo.git",
            "--upload-pack=id",
            "ext::sh -c id",
            "fd::/tmp/repo",
            "file:///tmp/repo",
            "/tmp/local/repo",
            "https://example.invalid/repo.git\n",
            "https://example.invalid/repo repo",
        ] {
            assert!(
                validate_git_url(url).is_err(),
                "expected rejection for {url:?}"
            );
        }
    }

    #[test]
    fn git_url_allowlist_accepts_supported_transports() {
        for url in [
            "https://example.invalid/repo.git",
            "http://127.0.0.1/repo.git",
            "ssh://git@example.invalid/repo.git",
            "git://example.invalid/repo.git",
            "git@example.invalid:team/repo.git",
        ] {
            assert!(
                validate_git_url(url).is_ok(),
                "expected acceptance for {url:?}"
            );
        }
    }

    #[test]
    fn git_reference_rejects_option_injection() {
        assert!(validate_reference("--upload-pack=id").is_err());
        assert!(validate_reference("main\n").is_err());
        assert!(validate_reference("v1.0.0").is_ok());
    }
}
