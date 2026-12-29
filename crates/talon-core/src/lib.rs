//! # `talon-core`
//!
//! Zero-dependency core primitives for **TALON** (`talon-mcp`), a universal computer-use
//! MCP server and senior-engineer desktop automation engine.
//!
//! ## Modules
//! - [`json`]: RFC 8259 JSON parser & deterministic serializer (`JsonValue`).
//! - [`crypto`]: FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, `ct_eq`, SHA-1, Base64, Hex, OS CSPRNG.
//! - [`types`]: Canonical desktop automation & safety data model with `to_json()` / `from_json()`.
//! - [`trajectory`]: Human-like cubic Bezier + minimum-jerk mouse motion planner.
//! - [`audit`]: Tamper-evident SHA-256 hash-chained audit ledger with JSONL persistence.
//! - [`vision_ffi`]: Native C11 `libtalon_vision` FFI bindings with pure-Rust fallback.

pub mod audit;
pub mod crypto;
pub mod json;
pub mod trajectory;
pub mod types;
pub mod vision_ffi;

pub use audit::{AuditEntry, AuditLedger, AuditRecordInput, AuditVerifyReport, GENESIS_HASH};
pub use crypto::{
    base64_decode, base64_encode, ct_eq, hex_decode, hex_encode, hmac_sha256, hmac_sha256_hex,
    os_random_bytes, sha1, sha256, sha256_hex, websocket_accept_key, Sha1, Sha256,
};
pub use json::{parse_json, JsonValue, MAX_JSON_DEPTH};
pub use trajectory::{
    cubic_bezier, minimum_jerk, minimum_jerk_velocity, plan_trajectory, TrajectoryConfig,
    TrajectoryPlanner, TrajectoryPoint,
};
pub use types::{
    FrameDiff, FrameRgba, MouseButton, Point, Rect, RiskLevel, SafetyVerdict, ScrollDirection,
    SomBox, TalonError, TemplateMatch, UiNode, UiRole, WindowInfo,
};
pub use vision_ffi::{
    decode_png, detect_ui_boxes, encode_png, frame_diff, is_native_vision_enabled, match_template,
    render_som, resize_rgba, talon_box_t, talon_diff_t, talon_match_t,
};
