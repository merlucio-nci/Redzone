#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![allow(clippy::doc_markdown)]
pub mod control;
pub mod error;
pub mod hardening;
pub mod heap;
pub mod heatmap;
pub mod lab;
pub mod reachability;
pub mod render;

pub use control::{
    ControlEvidence, ControlledTarget, GDB_SCRIPT, GdbProbe, control_from_report, probe_control,
    probe_control_guided, target_args,
};
pub use error::AutopsyError;
pub use hardening::{BinaryHardening, MitigationState, RelroLevel, inspect_binary};
pub use heap::{ChunkRelation, HeapFrame, HeapGeometry, ShadowCell, ShadowMap, parse_heap};
pub use heatmap::{
    ByteInfluence, ByteRole, InfluenceMap, build_influence_map, build_influence_map_with_jobs,
    default_influence_jobs,
};
pub use lab::{
    DEFAULT_ASAN_SHADOW_OFFSET, LabEvidence, LabPlan, PostRedzone, lab_gdb_script, lab_plan,
    probe_lab,
};
pub use reachability::{
    CallGraphJson, ReachabilityEvidence, SurfaceJson, load_surface, reachability_for,
};
pub use render::{
    AutopsyDossier, DossierGroup, DossierOptions, build_dossier, render_console, render_heap_ascii,
    render_markdown,
};
