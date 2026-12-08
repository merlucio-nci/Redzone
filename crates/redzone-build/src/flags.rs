use crate::error::BuildError;
use crate::options::{BuildOptions, BuildPassKind};

pub(crate) const AFL_CC: &str = "afl-clang-lto";
pub(crate) const AFL_CXX: &str = "afl-clang-lto++";
pub(crate) const CFLAGS: &str = "-fsanitize=address,undefined -g -O1 -fno-omit-frame-pointer";
pub(crate) const LDFLAGS: &str = "-fsanitize=address,undefined";

pub(crate) fn validate_sanitize_exclusions(exclusions: &[String]) -> Result<(), BuildError> {
    for value in exclusions {
        let valid = !value.is_empty()
            && value.chars().all(|character| {
                character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || matches!(character, '_' | '-')
            });
        if !valid {
            return Err(BuildError::InvalidOptions {
                reason: format!(
                    "--no-sanitize value `{value}` must match ^[a-z0-9_-]+$; refusing to build a \
                     compiler flag from untrusted input"
                ),
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompileConfig {
    pub cc: &'static str,
    pub cxx: &'static str,
    pub cflags: String,
    pub cxxflags: String,
    pub ldflags: &'static str,
}

pub(crate) fn sanitizer_flags(exclusions: &[String]) -> String {
    let mut flags = CFLAGS.to_owned();
    if !exclusions.is_empty() {
        flags.push_str(" -fno-sanitize=");
        flags.push_str(&exclusions.join(","));
    }
    flags
}

pub(crate) fn compile_config(kind: BuildPassKind, exclusions: &[String]) -> CompileConfig {
    match kind {
        BuildPassKind::Native => CompileConfig {
            cc: "clang",
            cxx: "clang++",
            cflags: "-g -O1 -fno-omit-frame-pointer".to_owned(),
            cxxflags: "-g -O1 -fno-omit-frame-pointer".to_owned(),
            ldflags: "",
        },
        BuildPassKind::Asan | BuildPassKind::Cmplog => {
            let cflags = sanitizer_flags(exclusions);
            CompileConfig {
                cc: AFL_CC,
                cxx: AFL_CXX,
                cflags: cflags.clone(),
                cxxflags: cflags,
                ldflags: LDFLAGS,
            }
        }
    }
}

pub(crate) fn base_env(kind: BuildPassKind, options: &BuildOptions) -> Vec<(String, String)> {
    let config = compile_config(kind, &options.sanitize_exclusions);
    let mut env = vec![
        ("CC".to_owned(), config.cc.to_owned()),
        ("CXX".to_owned(), config.cxx.to_owned()),
        ("CFLAGS".to_owned(), config.cflags.clone()),
        ("CXXFLAGS".to_owned(), config.cxxflags.clone()),
        ("LDFLAGS".to_owned(), config.ldflags.to_owned()),
    ];
    match kind {
        BuildPassKind::Asan => {
            if options.auto_dict {
                env.push((
                    "AFL_LLVM_DICT2FILE".to_owned(),
                    options
                        .work_dir
                        .join("auto.dict")
                        .to_string_lossy()
                        .into_owned(),
                ));
            }
            if options.value_profile {
                env.push(("AFL_LLVM_VALUE_PROFILE".to_owned(), "1".to_owned()));
            }
        }
        BuildPassKind::Cmplog => {
            env.push(("AFL_LLVM_CMPLOG".to_owned(), "1".to_owned()));
            if options.value_profile {
                env.push(("AFL_LLVM_VALUE_PROFILE".to_owned(), "1".to_owned()));
            }
        }
        BuildPassKind::Native => {}
    }
    env
}

pub(crate) fn configure_env(kind: BuildPassKind, options: &BuildOptions) -> Vec<(String, String)> {
    let mut env = base_env(kind, options);
    if kind != BuildPassKind::Native {
        env.push(("AFL_NOOPT".to_owned(), "1".to_owned()));
    }
    env
}

pub(crate) fn env_for(
    options: &BuildOptions,
    kind: BuildPassKind,
    autotools_configure: bool,
) -> Vec<(String, String)> {
    let mut env = if autotools_configure {
        configure_env(kind, options)
    } else {
        base_env(kind, options)
    };
    for (key, value) in &options.extra_env {
        if let Some(existing) = env.iter_mut().find(|(existing, _)| existing == key) {
            existing.1.clone_from(value);
        } else {
            env.push((key.clone(), value.clone()));
        }
    }
    env
}

pub(crate) fn make_variable_args(options: &BuildOptions, kind: BuildPassKind) -> Vec<String> {
    let config = compile_config(kind, &options.sanitize_exclusions);
    vec![
        format!("CC={}", config.cc),
        format!("CXX={}", config.cxx),
        format!("CFLAGS={}", config.cflags),
        format!("CXXFLAGS={}", config.cxxflags),
        format!("LDFLAGS={}", config.ldflags),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BuildSystem;

    fn options() -> BuildOptions {
        let mut options = BuildOptions::new(".", "work", BuildSystem::Make);
        options.jobs = 1;
        options
    }

    #[test]
    fn flags_are_the_required_sanitizer_set() {
        assert!(CFLAGS.contains("-fsanitize=address,undefined"));
        assert!(CFLAGS.contains("-g"));
        assert!(CFLAGS.contains("-O1"));
        assert!(CFLAGS.contains("-fno-omit-frame-pointer"));
        assert_eq!(LDFLAGS, "-fsanitize=address,undefined");
    }

    #[test]
    fn sanitizer_exclusions_are_appended() {
        let flags = sanitizer_flags(&["enum".to_owned(), "function".to_owned()]);
        assert!(flags.contains("-fno-sanitize=enum,function"));
    }

    #[test]
    fn asan_env_has_no_noopt_and_no_cmplog() {
        let env = base_env(BuildPassKind::Asan, &options());
        assert!(!env.iter().any(|(key, _)| key == "AFL_NOOPT"));
        assert!(!env.iter().any(|(key, _)| key == "AFL_LLVM_CMPLOG"));
    }

    #[test]
    fn cmplog_env_sets_cmplog() {
        let env = base_env(BuildPassKind::Cmplog, &options());
        assert!(
            env.iter()
                .any(|(key, value)| key == "AFL_LLVM_CMPLOG" && value == "1")
        );
    }

    #[test]
    fn configure_env_sets_noopt() {
        let env = configure_env(BuildPassKind::Asan, &options());
        assert!(
            env.iter()
                .any(|(key, value)| key == "AFL_NOOPT" && value == "1")
        );
    }

    #[test]
    fn native_env_uses_plain_clang_without_afl_or_sanitizers() {
        let env = base_env(BuildPassKind::Native, &options());
        assert!(
            env.iter()
                .any(|(key, value)| key == "CC" && value == "clang")
        );
        assert!(
            env.iter()
                .any(|(key, value)| key == "CXX" && value == "clang++")
        );
        assert!(
            env.iter()
                .any(|(key, value)| key == "CFLAGS" && !value.contains("-fsanitize"))
        );
        assert!(!env.iter().any(|(key, _)| key.starts_with("AFL_")));
        assert!(
            !env.iter()
                .any(|(key, value)| key == "LDFLAGS" && !value.is_empty())
        );
        let configure = configure_env(BuildPassKind::Native, &options());
        assert!(!configure.iter().any(|(key, _)| key == "AFL_NOOPT"));
    }

    #[test]
    fn auto_dictionary_and_value_profile_are_opt_in_env() {
        let env = base_env(BuildPassKind::Asan, &options());
        assert!(env.iter().any(|(key, value)| {
            key == "AFL_LLVM_DICT2FILE" && value.ends_with("work/auto.dict")
        }));
        assert!(!env.iter().any(|(key, _)| key == "AFL_LLVM_VALUE_PROFILE"));

        let mut profiled = options();
        profiled.value_profile = true;
        profiled.auto_dict = false;
        let env = base_env(BuildPassKind::Asan, &profiled);
        assert!(
            env.iter()
                .any(|(key, value)| key == "AFL_LLVM_VALUE_PROFILE" && value == "1")
        );
        assert!(!env.iter().any(|(key, _)| key == "AFL_LLVM_DICT2FILE"));
        let native = base_env(BuildPassKind::Native, &profiled);
        assert!(
            !native
                .iter()
                .any(|(key, _)| key == "AFL_LLVM_VALUE_PROFILE")
        );
    }

    #[test]
    fn make_variables_follow_the_pass_kind() {
        let native = make_variable_args(&options(), BuildPassKind::Native);
        assert!(native.iter().any(|arg| arg == "CC=clang"));
        assert!(!native.iter().any(|arg| arg.contains("-fsanitize")));
        let asan = make_variable_args(&options(), BuildPassKind::Asan);
        assert!(asan.iter().any(|arg| arg == "CC=afl-clang-lto"));
        assert!(
            asan.iter()
                .any(|arg| arg.contains("-fsanitize=address,undefined"))
        );
    }

    #[test]
    fn sanitize_exclusions_are_strictly_validated() {
        assert!(validate_sanitize_exclusions(&["enum".to_owned(), "function".to_owned()]).is_ok());
        assert!(validate_sanitize_exclusions(&["signed-integer-overflow".to_owned()]).is_ok());
        for value in [
            "",
            "enum;id",
            "enum function",
            "ENUM",
            "enum\n",
            "$(id)",
            "enum,address",
        ] {
            assert!(
                validate_sanitize_exclusions(&[value.to_owned()]).is_err(),
                "expected rejection for {value:?}"
            );
        }
    }
}
