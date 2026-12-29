//! # `talon-safety`
//!
//! The Unbreakable **"Senior Engineer" Safety Firewall** for **TALON** (`crates/talon-safety`).
//!
//! Zero external dependencies (pure Rust `std` + `talon-core`).
//!
//! ## Architecture (5 Defense-in-Depth Layers)
//! 1. [`shell_guard`]: Deep Shell & Command AST/Token Risk Analyzer (full lexer, wrapper unwrapping,
//!    obfuscation decoding for `$'...'`, `\x`, `$IFS`, Base64 pipes, `eval`/`sh -c`, process
//!    substitutions, SQL & Git history destruction, fork-bomb detection).
//! 2. [`ui_guard`]: Bilingual (Arabic + English) Semantic UI Action Guard with Arabic Unicode
//!    normalization, password/secret field protection, irreversible deletion/financial/send/privilege
//!    guards, dangerous hotkey interception, and configurable [`PolicyMode`].
//! 3. [`focus_lock`]: Focus-Lock Engine verifying window ID, PID, class, and title immediately
//!    before every input action so popups or focus-stealing windows abort automation instantaneously.
//! 4. [`kill_switch`]: Thread-safe Human Takeover Kill-Switch tripping on physical cursor
//!    displacement (> 28 px), `(0, 0)` panic-corner entry, bilingual vocal `"توقف"`/`"stop"`,
//!    or Control Center emergency stop — latched until explicit operator reset.
//! 5. [`confirmation`]: Cryptographic Two-Phase Confirmation Gate keyed with `os_random_bytes::<32>()`,
//!    RFC 4231 `hmac_sha256`, and constant-time `ct_eq`, enforcing action-fingerprint binding,
//!    120s TTL expiration, explicit out-of-band approval, and single-use replay prevention.
//! 6. [`firewall`]: Unified `Send + Sync` [`SafetyFirewall`] orchestrating all 5 layers with
//!    tamper-evident [`talon_core::AuditLedger`] logging and live telemetry metrics.

pub mod confirmation;
pub mod firewall;
pub mod focus_lock;
pub mod kill_switch;
pub mod shell_guard;
pub mod ui_guard;

pub use confirmation::{
    compute_action_fingerprint, ConfirmationError, ConfirmationGate, ConfirmationRequest,
    PendingConfirmation, DEFAULT_CONFIRMATION_TTL_MS,
};
pub use firewall::{FirewallConfig, SafetyEvent, SafetyFirewall, SafetyMetrics};
pub use focus_lock::{
    FocusLock, FocusMismatchError, FocusMismatchKind, LockedWindow, TitleMatchPolicy,
};
pub use kill_switch::{
    is_voice_stop_phrase, KillSwitch, TakeoverEvent, TripKind, DEFAULT_PANIC_CORNER_RADIUS_PX,
    DEFAULT_TAKEOVER_THRESHOLD_PX,
};
pub use shell_guard::{ShellAssessment, ShellFinding, ShellGuard};
pub use ui_guard::{
    normalize_bilingual_text, PolicyMode, UiActionKind, UiActionRequest, UiAssessment, UiGuard,
};
