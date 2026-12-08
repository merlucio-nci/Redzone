#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
mod artifacts;
mod autotools;
mod build;
mod cmake;
mod command;
mod error;
mod flags;
mod make;
mod manifest;
mod meson;
mod options;

pub use build::build;
pub use error::BuildError;
pub use manifest::BuildManifest;
pub use options::{BuildOptions, BuildPass, BuildPassKind, BuildResult};
pub use redzone_ingest::BuildSystem;
