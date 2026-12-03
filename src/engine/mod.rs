//! Pure-Rust certificate evaluation engine shared across native CLI scans,
//! local Web/MCP servers, and Cloudflare Workers WASM builds.
//!
//! Organized by concern:
//! - [`posture`]: Core per-certificate built-in rules (`inspect_certificate_at`, `builtin_finding`, `severity_rank`)
//! - [`presets`]: Built-in policy presets mirroring `checks/*.lua`
//! - [`bundle_scan`]: In-memory bundle scanning, EC scalar-sweep chunking, and metrics aggregation

mod bundle_scan;
mod posture;
mod presets;

pub use bundle_scan::{
    evaluate_in_memory_bundle, extract_compact_ec_targets, sweep_ec_scalar_chunk,
    sweep_ec_scalar_targets, InMemoryScanOptions,
};
pub use posture::{builtin_finding, inspect_certificate_at, severity_rank};
pub use presets::{available_policy_presets, evaluate_policy_preset, PolicyPresetInfo};

// Re-export `render_markdown` here to preserve existing `crate::engine::render_markdown` callers.
pub use crate::report::render_markdown;
