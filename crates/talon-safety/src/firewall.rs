//! Unified `SafetyFirewall` orchestrating all 5 defensive layers + `AuditLedger`.
//!
//! Thread-safe (`Send + Sync`) with interior synchronization so a single `Arc<SafetyFirewall>`
//! can be shared simultaneously across the MCP tool runtime, Live Control Center UI server,
//! voice command listener, and OS actuator loop.
//!
//! Layered enforcement order (unbypassable):
//! 1. **Kill-Switch** (human takeover displacement, panic corner, vocal `"توقف"`/`"stop"`, manual trip)
//!    — ALWAYS enforced in EVERY [`PolicyMode`].
//! 2. **Focus-Lock** (exact window ID/PID/class/title verification prior to UI input)
//!    — ALWAYS enforced in EVERY [`PolicyMode`].
//! 3. **Domain Guard** ([`ShellGuard`] deep AST/token analyzer or [`UiGuard`] bilingual semantic guard).
//! 4. **Cryptographic Confirmation Gate** (HMAC-SHA256 + `ct_eq`, action-bound, TTL-limited, single-use,
//!    requiring explicit out-of-band approval via `safety_confirm` or Control Center UI).
//! 5. **Tamper-Evident Audit Ledger** (SHA-256 hash-chained record of every safety decision) +
//!    live telemetry metrics and bounded event stream.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Instant;

use talon_core::audit::now_unix_ms;
use talon_core::{
    AuditEntry, AuditLedger, AuditRecordInput, AuditVerifyReport, JsonValue, Point, RiskLevel,
    SafetyVerdict, TalonError, WindowInfo,
};

use crate::confirmation::{
    ConfirmationError, ConfirmationGate, ConfirmationRequest, PendingConfirmation,
    DEFAULT_CONFIRMATION_TTL_MS,
};
use crate::focus_lock::{FocusLock, FocusMismatchError, LockedWindow, TitleMatchPolicy};
use crate::kill_switch::{KillSwitch, TakeoverEvent, TripKind, DEFAULT_TAKEOVER_THRESHOLD_PX};
use crate::shell_guard::{ShellAssessment, ShellGuard};
use crate::ui_guard::{PolicyMode, UiActionRequest, UiAssessment, UiGuard};

const DEFAULT_MAX_RECENT_EVENTS: usize = 256;

/// Configuration options for constructing a [`SafetyFirewall`].
#[derive(Debug, Clone)]
pub struct FirewallConfig {
    pub policy_mode: PolicyMode,
    pub workspace_roots: Vec<String>,
    pub takeover_threshold_px: f64,
    pub confirmation_ttl_ms: u64,
    pub require_focus_lock: bool,
    pub focus_title_policy: TitleMatchPolicy,
    pub max_recent_events: usize,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            policy_mode: PolicyMode::SeniorGuard,
            workspace_roots: Vec::new(),
            takeover_threshold_px: DEFAULT_TAKEOVER_THRESHOLD_PX,
            confirmation_ttl_ms: DEFAULT_CONFIRMATION_TTL_MS,
            require_focus_lock: false,
            focus_title_policy: TitleMatchPolicy::Exact,
            max_recent_events: DEFAULT_MAX_RECENT_EVENTS,
        }
    }
}

/// Live safety firewall event entry exposed to the Control Center UI and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub layer: String,
    pub tool: String,
    pub risk: RiskLevel,
    pub outcome: String,
    pub rule_id: String,
    pub summary: String,
    pub window_title: Option<String>,
}

impl SafetyEvent {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("seq", JsonValue::from(self.seq)),
            ("timestamp_ms", JsonValue::from(self.timestamp_ms)),
            ("layer", JsonValue::from(self.layer.as_str())),
            ("tool", JsonValue::from(self.tool.as_str())),
            ("risk", self.risk.to_json()),
            ("outcome", JsonValue::from(self.outcome.as_str())),
            ("rule_id", JsonValue::from(self.rule_id.as_str())),
            ("summary", JsonValue::from(self.summary.as_str())),
            ("window_title", JsonValue::from(self.window_title.clone())),
        ])
    }
}

/// Snapshot of live counters and recent firewall events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyMetrics {
    pub total_checks: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub confirmations_issued: u64,
    pub confirmations_approved: u64,
    pub confirmations_rejected: u64,
    pub focus_mismatches: u64,
    pub kill_switch_trips: u64,
    pub recent_events: Vec<SafetyEvent>,
}

impl SafetyMetrics {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("total_checks", JsonValue::from(self.total_checks)),
            ("allowed", JsonValue::from(self.allowed)),
            ("blocked", JsonValue::from(self.blocked)),
            (
                "confirmations_issued",
                JsonValue::from(self.confirmations_issued),
            ),
            (
                "confirmations_approved",
                JsonValue::from(self.confirmations_approved),
            ),
            (
                "confirmations_rejected",
                JsonValue::from(self.confirmations_rejected),
            ),
            ("focus_mismatches", JsonValue::from(self.focus_mismatches)),
            ("kill_switch_trips", JsonValue::from(self.kill_switch_trips)),
            (
                "recent_events",
                JsonValue::arr(self.recent_events.iter().map(SafetyEvent::to_json)),
            ),
        ])
    }
}

struct MetricsCounters {
    total_checks: AtomicU64,
    allowed: AtomicU64,
    blocked: AtomicU64,
    confirmations_issued: AtomicU64,
    confirmations_approved: AtomicU64,
    confirmations_rejected: AtomicU64,
    focus_mismatches: AtomicU64,
    kill_switch_trips: AtomicU64,
    event_seq: AtomicU64,
}

impl Default for MetricsCounters {
    fn default() -> Self {
        Self {
            total_checks: AtomicU64::new(0),
            allowed: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            confirmations_issued: AtomicU64::new(0),
            confirmations_approved: AtomicU64::new(0),
            confirmations_rejected: AtomicU64::new(0),
            focus_mismatches: AtomicU64::new(0),
            kill_switch_trips: AtomicU64::new(0),
            event_seq: AtomicU64::new(0),
        }
    }
}

/// Unified, thread-safe (`Send + Sync`) TALON Safety Firewall.
pub struct SafetyFirewall {
    policy_mode: RwLock<PolicyMode>,
    shell_guard: RwLock<ShellGuard>,
    ui_guard: RwLock<UiGuard>,
    focus_lock: RwLock<FocusLock>,
    kill_switch: KillSwitch,
    confirmation_gate: Mutex<ConfirmationGate>,
    audit_ledger: Mutex<AuditLedger>,
    recent_events: Mutex<VecDeque<SafetyEvent>>,
    max_recent_events: usize,
    counters: MetricsCounters,
}

// Compile-time assertion that `SafetyFirewall` is `Send + Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SafetyFirewall>();
};

impl Default for SafetyFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl SafetyFirewall {
    /// Creates a new `SafetyFirewall` with default `SeniorGuard` settings and an in-memory audit ledger.
    pub fn new() -> Self {
        Self::with_config_and_ledger(FirewallConfig::default(), AuditLedger::new_in_memory())
    }

    /// Creates a new `SafetyFirewall` with explicit [`FirewallConfig`].
    pub fn with_config(config: FirewallConfig) -> Self {
        Self::with_config_and_ledger(config, AuditLedger::new_in_memory())
    }

    /// Creates a new `SafetyFirewall` backed by a specific (e.g. disk-persisted) [`AuditLedger`].
    pub fn with_audit_ledger(ledger: AuditLedger) -> Self {
        Self::with_config_and_ledger(FirewallConfig::default(), ledger)
    }

    /// Creates a new `SafetyFirewall` with custom config and audit ledger.
    pub fn with_config_and_ledger(config: FirewallConfig, ledger: AuditLedger) -> Self {
        let mut focus = FocusLock::new();
        focus.set_require_lock(config.require_focus_lock);
        focus.set_title_policy(config.focus_title_policy);

        Self {
            policy_mode: RwLock::new(config.policy_mode),
            shell_guard: RwLock::new(ShellGuard::with_workspace_roots(config.workspace_roots)),
            ui_guard: RwLock::new(UiGuard::with_policy_mode(config.policy_mode)),
            focus_lock: RwLock::new(focus),
            kill_switch: KillSwitch::with_threshold_px(config.takeover_threshold_px),
            confirmation_gate: Mutex::new(ConfirmationGate::with_ttl_ms(config.confirmation_ttl_ms)),
            audit_ledger: Mutex::new(ledger),
            recent_events: Mutex::new(VecDeque::with_capacity(config.max_recent_events.max(16))),
            max_recent_events: config.max_recent_events.max(16),
            counters: MetricsCounters::default(),
        }
    }

    // ------------------------------------------------------------------------
    // Policy & Workspace Configuration
    // ------------------------------------------------------------------------

    pub fn policy_mode(&self) -> PolicyMode {
        *self.policy_mode.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_policy_mode(&self, mode: PolicyMode) {
        *self.policy_mode.write().unwrap_or_else(|e| e.into_inner()) = mode;
        self.ui_guard
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_policy_mode(mode);
    }

    pub fn add_workspace_root(&self, path: impl Into<String>) {
        self.shell_guard
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .add_workspace_root(path);
    }

    pub fn workspace_roots(&self) -> Vec<String> {
        self.shell_guard
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .workspace_roots()
            .to_vec()
    }

    // ------------------------------------------------------------------------
    // Layer 1: Focus-Lock Controls
    // ------------------------------------------------------------------------

    pub fn lock_window(&self, window: &WindowInfo) -> LockedWindow {
        self.focus_lock
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .lock(window)
    }

    pub fn lock_window_at(&self, window: &WindowInfo, now_ms: u64) -> LockedWindow {
        self.focus_lock
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .lock_at(window, now_ms)
    }

    /// Operator-initiated focus lock (cannot be cleared or retargeted via untrusted MCP calls).
    pub fn lock_window_operator(&self, window: &WindowInfo) -> LockedWindow {
        self.focus_lock
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .lock_operator(window)
    }

    /// Agent/MCP focus lock attempt (fails if an operator lock is active).
    pub fn lock_window_agent(&self, window: &WindowInfo) -> Result<LockedWindow, &'static str> {
        self.focus_lock
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .lock_agent(window)
    }

    pub fn unlock_window(&self) -> Option<LockedWindow> {
        self.focus_lock
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .unlock()
    }

    /// Agent/MCP unlock attempt (refuses to clear an operator-held lock).
    pub fn unlock_window_agent(&self) -> Result<Option<LockedWindow>, &'static str> {
        self.focus_lock
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .unlock_agent()
    }

    pub fn locked_window(&self) -> Option<LockedWindow> {
        self.focus_lock
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .current()
            .cloned()
    }

    pub fn is_focus_operator_locked(&self) -> bool {
        self.focus_lock
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_operator_locked()
    }

    pub fn set_focus_title_policy(&self, policy: TitleMatchPolicy) {
        self.focus_lock
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_title_policy(policy);
    }

    pub fn set_require_focus_lock(&self, required: bool) {
        self.focus_lock
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_require_lock(required);
    }

    /// Direct focus verification helper; increments mismatch metrics on failure.
    pub fn verify_focus(&self, active: Option<&WindowInfo>) -> Result<(), FocusMismatchError> {
        let res = self
            .focus_lock
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .verify_focus(active);
        if let Err(ref err) = res {
            self.counters
                .focus_mismatches
                .fetch_add(1, Ordering::Relaxed);
            let now_ms = now_unix_ms();
            self.record_event_and_audit(
                "focus_lock",
                "verify_focus",
                active,
                RiskLevel::CriticalBlocked,
                "focus_mismatch",
                "FOCUS-LOCK-MISMATCH",
                &err.reason,
                err.to_json(),
                0,
                now_ms,
            );
        }
        res
    }

    // ------------------------------------------------------------------------
    // Layer 2: Human Takeover Kill-Switch Controls
    // ------------------------------------------------------------------------

    pub fn record_agent_cursor(&self, pos: Point, now_ms: u64) {
        self.kill_switch.record_agent_cursor(pos, now_ms);
    }

    pub fn set_takeover_threshold_px(&self, threshold_px: f64) {
        self.kill_switch.set_threshold_px(threshold_px);
    }

    pub fn is_kill_switch_tripped(&self) -> bool {
        self.kill_switch.is_tripped()
    }

    pub fn kill_switch_last_event(&self) -> Option<TakeoverEvent> {
        self.kill_switch.last_event()
    }

    pub fn check_human_takeover(
        &self,
        actual_cursor: Point,
        now_ms: u64,
    ) -> Option<TakeoverEvent> {
        let before_count = self.kill_switch.trip_count();
        let ev = self.kill_switch.check_human_takeover(actual_cursor, now_ms);
        if let Some(ref event) = ev {
            let after_count = self.kill_switch.trip_count();
            if after_count > before_count {
                self.counters
                    .kill_switch_trips
                    .fetch_add(1, Ordering::Relaxed);
                self.record_event_and_audit(
                    "kill_switch",
                    "cursor_monitor",
                    None,
                    RiskLevel::CriticalBlocked,
                    "kill_switch_tripped",
                    "KILL-SWITCH-TAKEOVER",
                    &event.reason,
                    event.to_json(),
                    0,
                    now_ms,
                );
            }
        }
        ev
    }

    pub fn trip_kill_switch(&self, reason: impl Into<String>) -> TakeoverEvent {
        self.trip_kill_switch_with_kind(TripKind::ManualTrip, reason, now_unix_ms())
    }

    pub fn trip_kill_switch_with_kind(
        &self,
        kind: TripKind,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> TakeoverEvent {
        let was_tripped = self.kill_switch.is_tripped();
        let event = self.kill_switch.trip_with_kind(kind, reason, now_ms);
        if !was_tripped {
            self.counters
                .kill_switch_trips
                .fetch_add(1, Ordering::Relaxed);
        }
        self.record_event_and_audit(
            "kill_switch",
            "kill_switch_trip",
            None,
            RiskLevel::CriticalBlocked,
            "kill_switch_tripped",
            "KILL-SWITCH-TRIPPED",
            &event.reason,
            event.to_json(),
            0,
            now_ms,
        );
        event
    }

    pub fn check_voice_stop(&self, transcript: &str, now_ms: u64) -> Option<TakeoverEvent> {
        let was_tripped = self.kill_switch.is_tripped();
        let ev = self.kill_switch.check_voice_stop(transcript, now_ms);
        if let Some(ref event) = ev {
            if !was_tripped {
                self.counters
                    .kill_switch_trips
                    .fetch_add(1, Ordering::Relaxed);
            }
            self.record_event_and_audit(
                "kill_switch",
                "voice_stop",
                None,
                RiskLevel::CriticalBlocked,
                "kill_switch_tripped",
                "KILL-SWITCH-VOICE-STOP",
                &event.reason,
                event.to_json(),
                0,
                now_ms,
            );
        }
        ev
    }

    pub fn reset_kill_switch(&self) -> bool {
        let was = self.kill_switch.reset();
        let now_ms = now_unix_ms();
        self.record_event_and_audit(
            "kill_switch",
            "kill_switch_reset",
            None,
            RiskLevel::Caution,
            "kill_switch_reset",
            "KILL-SWITCH-RESET",
            if was {
                "kill-switch explicitly reset by operator"
            } else {
                "kill-switch reset requested (was already clear)"
            },
            JsonValue::obj([("was_tripped", JsonValue::from(was))]),
            0,
            now_ms,
        );
        was
    }

    // ------------------------------------------------------------------------
    // Layer 3 & 4: Shell & UI Firewall Evaluation Pipelines
    // ------------------------------------------------------------------------

    /// Evaluates a shell command through Kill-Switch -> ShellGuard -> ConfirmationGate -> AuditLedger.
    pub fn check_shell(&self, command: &str, confirmation_token: Option<&str>) -> SafetyVerdict {
        self.check_shell_with_context_at(command, None, None, confirmation_token, now_unix_ms())
    }

    /// Evaluates a shell command with working directory (`cwd`) and live cursor position.
    pub fn check_shell_with_context(
        &self,
        command: &str,
        cwd: Option<&str>,
        actual_cursor: Option<Point>,
        confirmation_token: Option<&str>,
    ) -> SafetyVerdict {
        self.check_shell_with_context_at(
            command,
            cwd,
            actual_cursor,
            confirmation_token,
            now_unix_ms(),
        )
    }

    /// Evaluates a shell command using an explicit UNIX timestamp in milliseconds (deterministic testing).
    pub fn check_shell_at(
        &self,
        command: &str,
        confirmation_token: Option<&str>,
        now_ms: u64,
    ) -> SafetyVerdict {
        self.check_shell_with_context_at(command, None, None, confirmation_token, now_ms)
    }

    /// Evaluates a shell command with explicit `cwd`, live cursor, and UNIX timestamp.
    pub fn check_shell_with_context_at(
        &self,
        command: &str,
        cwd: Option<&str>,
        actual_cursor: Option<Point>,
        confirmation_token: Option<&str>,
        now_ms: u64,
    ) -> SafetyVerdict {
        let started = Instant::now();
        self.counters.total_checks.fetch_add(1, Ordering::Relaxed);

        // Layer 0: Unconditional Kill-Switch check (including optional cursor displacement check).
        if let Some(verdict) =
            self.check_kill_switch_gate("shell_exec", None, actual_cursor, now_ms, started)
        {
            return verdict;
        }

        // Layer 1: ShellGuard token/policy analysis.
        let assessment: ShellAssessment = self
            .shell_guard
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .analyze(command);

        let policy = self.policy_mode();
        let trimmed = command.trim();
        let canonical_action = match cwd.map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir) => format!("cwd={}|cmd={}", dir, trimmed),
            None => trimmed.to_string(),
        };
        let summary = match cwd.map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir) => format!(
                "shell_exec (cwd={}): {}",
                truncate_summary(dir),
                truncate_summary(trimmed)
            ),
            None => format!("shell_exec: {}", truncate_summary(trimmed)),
        };
        let detail = assessment.to_json();

        // Layer 2: Policy mode + Confirmation Gate resolution.
        self.resolve_verdict(
            "shell_guard",
            "shell_exec",
            &canonical_action,
            &summary,
            None,
            policy,
            assessment.level,
            assessment.confirmable,
            &assessment.rule_id,
            &assessment.reason,
            assessment.hints,
            detail,
            confirmation_token,
            now_ms,
            started,
        )
    }

    /// Evaluates a direct argv process launch (`app_launch`) without re-serializing into a shell
    /// string (preventing `#` comment truncation or quote-splitting evasion).
    pub fn check_argv_launch(
        &self,
        command: &str,
        args: &[String],
        actual_cursor: Option<Point>,
        confirmation_token: Option<&str>,
    ) -> SafetyVerdict {
        let now_ms = now_unix_ms();
        let started = Instant::now();
        self.counters.total_checks.fetch_add(1, Ordering::Relaxed);

        if let Some(verdict) =
            self.check_kill_switch_gate("app_launch", None, actual_cursor, now_ms, started)
        {
            return verdict;
        }

        let assessment: ShellAssessment = self
            .shell_guard
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .analyze_argv(command, args);

        let policy = self.policy_mode();
        let mut canonical_action = format!("argv:cmd={}", command.trim());
        for (i, a) in args.iter().enumerate() {
            canonical_action.push_str(&format!("|arg{}={}:{}", i, a.len(), a));
        }
        let preview = if args.is_empty() {
            command.trim().to_string()
        } else {
            format!("{} {}", command.trim(), args.join(" "))
        };
        let summary = format!("app_launch: {}", truncate_summary(&preview));
        let detail = assessment.to_json();

        self.resolve_verdict(
            "shell_guard",
            "app_launch",
            &canonical_action,
            &summary,
            None,
            policy,
            assessment.level,
            assessment.confirmable,
            &assessment.rule_id,
            &assessment.reason,
            assessment.hints,
            detail,
            confirmation_token,
            now_ms,
            started,
        )
    }

    /// Evaluates a UI action through Kill-Switch -> Focus-Lock -> UiGuard -> ConfirmationGate -> AuditLedger.
    pub fn check_ui_action(
        &self,
        req: &UiActionRequest,
        actual_cursor: Option<Point>,
        confirmation_token: Option<&str>,
    ) -> SafetyVerdict {
        self.check_ui_action_at(req, actual_cursor, confirmation_token, now_unix_ms())
    }

    /// Evaluates a UI action using an explicit UNIX timestamp in milliseconds.
    pub fn check_ui_action_at(
        &self,
        req: &UiActionRequest,
        actual_cursor: Option<Point>,
        confirmation_token: Option<&str>,
        now_ms: u64,
    ) -> SafetyVerdict {
        let started = Instant::now();
        self.counters.total_checks.fetch_add(1, Ordering::Relaxed);
        let tool_name = format!("ui_{}", req.action.as_str());

        // Layer 0: Unconditional Kill-Switch check (including optional cursor displacement check).
        if let Some(verdict) = self.check_kill_switch_gate(
            &tool_name,
            req.window.as_ref(),
            actual_cursor,
            now_ms,
            started,
        ) {
            return verdict;
        }

        // Layer 1: Unconditional Focus-Lock check before any mutating UI input.
        if req.action.is_mutating() {
            let focus_res = self
                .focus_lock
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .verify_focus(req.window.as_ref());
            if let Err(err) = focus_res {
                self.counters
                    .focus_mismatches
                    .fetch_add(1, Ordering::Relaxed);
                self.counters.blocked.fetch_add(1, Ordering::Relaxed);
                let latency_us = started.elapsed().as_micros() as u64;
                self.record_event_and_audit(
                    "focus_lock",
                    &tool_name,
                    req.window.as_ref(),
                    RiskLevel::CriticalBlocked,
                    "blocked_focus_mismatch",
                    "FOCUS-LOCK-MISMATCH",
                    &err.reason,
                    err.to_json(),
                    latency_us,
                    now_ms,
                );
                return SafetyVerdict::block(
                    "FOCUS-LOCK-MISMATCH",
                    err.reason,
                    vec![
                        "Re-focus the locked target window or unlock via operator controls before retrying.".into(),
                    ],
                );
            }
        }

        // Layer 2: Bilingual Semantic UI Action Guard (single policy_mode snapshot).
        let policy = self.policy_mode();
        let assessment: UiAssessment = self
            .ui_guard
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .evaluate_with_mode(req, policy);

        let canonical_action = req.canonical_action_key();
        let summary = req.safe_summary();
        let detail = assessment.to_json();

        // Layer 3: Policy mode + Confirmation Gate resolution.
        self.resolve_verdict(
            "ui_guard",
            &tool_name,
            &canonical_action,
            &summary,
            req.window.as_ref(),
            policy,
            assessment.level,
            assessment.confirmable,
            &assessment.rule_id,
            &assessment.reason,
            assessment.hints,
            detail,
            confirmation_token,
            now_ms,
            started,
        )
    }

    fn check_kill_switch_gate(
        &self,
        tool: &str,
        window: Option<&WindowInfo>,
        actual_cursor: Option<Point>,
        now_ms: u64,
        started: Instant,
    ) -> Option<SafetyVerdict> {
        if let Some(cursor) = actual_cursor {
            if let Some(event) = self.check_human_takeover(cursor, now_ms) {
                self.counters.blocked.fetch_add(1, Ordering::Relaxed);
                let latency_us = started.elapsed().as_micros() as u64;
                self.record_event_and_audit(
                    "kill_switch",
                    tool,
                    window,
                    RiskLevel::CriticalBlocked,
                    "blocked_kill_switch",
                    "KILL-SWITCH-TRIPPED",
                    &event.reason,
                    event.to_json(),
                    latency_us,
                    now_ms,
                );
                return Some(SafetyVerdict::block(
                    "KILL-SWITCH-TRIPPED",
                    event.reason,
                    vec![
                        "Automation is halted due to human takeover or emergency stop.".into(),
                        "Reset out-of-band in the authenticated Control Center UI when ready to resume.".into(),
                    ],
                ));
            }
        } else if self.kill_switch.is_tripped() {
            let reason = self
                .kill_switch
                .last_event()
                .map(|e| e.reason)
                .unwrap_or_else(|| "kill-switch is tripped; all automation is halted".to_string());
            self.counters.blocked.fetch_add(1, Ordering::Relaxed);
            let latency_us = started.elapsed().as_micros() as u64;
            self.record_event_and_audit(
                "kill_switch",
                tool,
                window,
                RiskLevel::CriticalBlocked,
                "blocked_kill_switch",
                "KILL-SWITCH-TRIPPED",
                &reason,
                self.kill_switch.status_json(),
                latency_us,
                now_ms,
            );
            return Some(SafetyVerdict::block(
                "KILL-SWITCH-TRIPPED",
                reason,
                vec![
                    "Automation is halted until the human operator explicitly resets the kill-switch out-of-band."
                        .into(),
                ],
            ));
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_verdict(
        &self,
        layer: &str,
        tool: &str,
        canonical_action: &str,
        summary: &str,
        window: Option<&WindowInfo>,
        policy: PolicyMode,
        level: RiskLevel,
        confirmable: bool,
        rule_id: &str,
        reason: &str,
        mut hints: Vec<String>,
        detail: JsonValue,
        confirmation_token: Option<&str>,
        now_ms: u64,
        started: Instant,
    ) -> SafetyVerdict {
        // PermissiveAuditOnly: allow after logging real RiskLevel (Kill-Switch & Focus-Lock already ran above!).
        if policy == PolicyMode::PermissiveAuditOnly {
            self.counters.allowed.fetch_add(1, Ordering::Relaxed);
            let latency_us = started.elapsed().as_micros() as u64;
            hints.push("PermissiveAuditOnly mode: action allowed with full audit logging.".into());
            self.record_event_and_audit(
                layer,
                tool,
                window,
                level,
                "allowed_permissive_audit",
                rule_id,
                reason,
                detail,
                latency_us,
                now_ms,
            );
            return SafetyVerdict {
                level,
                allowed: true,
                requires_confirmation: false,
                confirmation_token: None,
                rule_id: rule_id.to_string(),
                reason: reason.to_string(),
                hints,
            };
        }

        // StrictReadOnly elevates Caution shell actions to High (requiring confirmation).
        let (eff_level, eff_confirmable, eff_rule_id, eff_reason) =
            if policy == PolicyMode::StrictReadOnly && level == RiskLevel::Caution {
                (
                    RiskLevel::High,
                    true,
                    "POLICY-STRICT-READONLY".to_string(),
                    format!("StrictReadOnly mode requires confirmation for: {}", reason),
                )
            } else {
                (level, confirmable, rule_id.to_string(), reason.to_string())
            };

        // Safe or Caution -> allowed immediately in SeniorGuard.
        if matches!(eff_level, RiskLevel::Safe | RiskLevel::Caution) {
            self.counters.allowed.fetch_add(1, Ordering::Relaxed);
            let outcome = if eff_level == RiskLevel::Safe {
                "allowed"
            } else {
                "allowed_caution"
            };
            let latency_us = started.elapsed().as_micros() as u64;
            self.record_event_and_audit(
                layer,
                tool,
                window,
                eff_level,
                outcome,
                &eff_rule_id,
                &eff_reason,
                detail,
                latency_us,
                now_ms,
            );
            return SafetyVerdict {
                level: eff_level,
                allowed: true,
                requires_confirmation: false,
                confirmation_token: None,
                rule_id: eff_rule_id,
                reason: eff_reason,
                hints,
            };
        }

        // Hard-blocked catastrophic action (never confirmable!).
        if eff_level == RiskLevel::CriticalBlocked && !eff_confirmable {
            self.counters.blocked.fetch_add(1, Ordering::Relaxed);
            let latency_us = started.elapsed().as_micros() as u64;
            self.record_event_and_audit(
                layer,
                tool,
                window,
                RiskLevel::CriticalBlocked,
                "blocked_critical",
                &eff_rule_id,
                &eff_reason,
                detail,
                latency_us,
                now_ms,
            );
            return SafetyVerdict::block(eff_rule_id, eff_reason, hints);
        }

        // High or confirmable CriticalBlocked -> Cryptographic Confirmation Gate.
        if let Some(tok) = confirmation_token {
            let mut gate = self
                .confirmation_gate
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match gate.consume_approved(tok, tool, canonical_action, now_ms) {
                Ok(_consumed) => {
                    drop(gate);
                    self.counters.allowed.fetch_add(1, Ordering::Relaxed);
                    let latency_us = started.elapsed().as_micros() as u64;
                    self.record_event_and_audit(
                        "confirmation_gate",
                        tool,
                        window,
                        eff_level,
                        "confirmed_allowed",
                        &eff_rule_id,
                        &format!("approved single-use confirmation consumed for {}", summary),
                        detail,
                        latency_us,
                        now_ms,
                    );
                    return SafetyVerdict {
                        level: eff_level,
                        allowed: true,
                        requires_confirmation: false,
                        confirmation_token: None,
                        rule_id: eff_rule_id,
                        reason: format!("confirmed by human operator: {}", eff_reason),
                        hints: Vec::new(),
                    };
                }
                Err(err) => {
                    drop(gate);
                    self.counters.blocked.fetch_add(1, Ordering::Relaxed);
                    let latency_us = started.elapsed().as_micros() as u64;
                    let err_msg = err.to_string();
                    self.record_event_and_audit(
                        "confirmation_gate",
                        tool,
                        window,
                        eff_level,
                        "confirmation_failed",
                        err.rule_id(),
                        &err_msg,
                        detail,
                        latency_us,
                        now_ms,
                    );
                    return SafetyVerdict {
                        level: eff_level,
                        allowed: false,
                        requires_confirmation: true,
                        confirmation_token: None,
                        rule_id: err.rule_id().to_string(),
                        reason: err_msg,
                        hints: vec![
                            "Have the human operator approve this action out-of-band in the authenticated Control Center UI.".into(),
                        ],
                    };
                }
            }
        }

        // No token supplied -> issue a fresh single-use HMAC confirmation token.
        let pending = {
            let mut gate = self
                .confirmation_gate
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            gate.issue_at(
                ConfirmationRequest {
                    tool: tool.to_string(),
                    canonical_action: canonical_action.to_string(),
                    action_summary: summary.to_string(),
                    risk: eff_level,
                    rule_id: eff_rule_id.clone(),
                    window_title: window.map(|w| w.title.clone()),
                    ttl_ms: None,
                },
                now_ms,
            )
        };

        self.counters
            .confirmations_issued
            .fetch_add(1, Ordering::Relaxed);
        self.counters.blocked.fetch_add(1, Ordering::Relaxed);
        let latency_us = started.elapsed().as_micros() as u64;
        // Audit log records only the non-secret confirmation_id and fingerprint, never the raw MAC token.
        self.record_event_and_audit(
            layer,
            tool,
            window,
            eff_level,
            "confirmation_required",
            &eff_rule_id,
            &eff_reason,
            JsonValue::obj([
                ("assessment", detail),
                ("confirmation_id", JsonValue::from(pending.confirmation_id())),
                (
                    "action_fingerprint",
                    JsonValue::from(pending.action_fingerprint.as_str()),
                ),
                ("expires_ms", JsonValue::from(pending.expires_ms)),
            ]),
            latency_us,
            now_ms,
        );

        SafetyVerdict::require_confirmation(eff_level, eff_rule_id, eff_reason, pending.token, hints)
    }

    // ------------------------------------------------------------------------
    // Confirmation Gate Inspection / Approval / Rejection (Authenticated Control Center UI)
    // ------------------------------------------------------------------------

    pub fn list_pending_confirmations(&self) -> Vec<PendingConfirmation> {
        self.list_pending_confirmations_at(now_unix_ms())
    }

    pub fn list_pending_confirmations_at(&self, now_ms: u64) -> Vec<PendingConfirmation> {
        self.confirmation_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .list_pending(now_ms)
    }

    pub fn approve_confirmation(&self, token: &str) -> Result<PendingConfirmation, ConfirmationError> {
        self.approve_confirmation_at(token, now_unix_ms())
    }

    pub fn approve_confirmation_at(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<PendingConfirmation, ConfirmationError> {
        let res = self
            .confirmation_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .approve(token, now_ms);
        if let Ok(ref pending) = res {
            self.counters
                .confirmations_approved
                .fetch_add(1, Ordering::Relaxed);
            self.record_event_and_audit(
                "confirmation_gate",
                "operator_confirm",
                None,
                pending.risk,
                "confirmation_approved",
                &pending.rule_id,
                &format!("operator approved '{}'", pending.action_summary),
                pending.to_redacted_json(),
                0,
                now_ms,
            );
        }
        res
    }

    pub fn reject_confirmation(&self, token: &str) -> Result<PendingConfirmation, ConfirmationError> {
        self.reject_confirmation_at(token, now_unix_ms())
    }

    pub fn reject_confirmation_at(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<PendingConfirmation, ConfirmationError> {
        let res = self
            .confirmation_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reject(token, now_ms);
        if let Ok(ref pending) = res {
            self.counters
                .confirmations_rejected
                .fetch_add(1, Ordering::Relaxed);
            self.record_event_and_audit(
                "confirmation_gate",
                "operator_reject",
                None,
                pending.risk,
                "confirmation_rejected",
                &pending.rule_id,
                &format!("operator rejected '{}'", pending.action_summary),
                pending.to_redacted_json(),
                0,
                now_ms,
            );
        }
        res
    }

    // ------------------------------------------------------------------------
    // Telemetry, Unified Audit Ledger & Live Control Center Snapshot
    // ------------------------------------------------------------------------

    pub fn metrics(&self) -> SafetyMetrics {
        let events = self
            .recent_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect();
        SafetyMetrics {
            total_checks: self.counters.total_checks.load(Ordering::Relaxed),
            allowed: self.counters.allowed.load(Ordering::Relaxed),
            blocked: self.counters.blocked.load(Ordering::Relaxed),
            confirmations_issued: self.counters.confirmations_issued.load(Ordering::Relaxed),
            confirmations_approved: self.counters.confirmations_approved.load(Ordering::Relaxed),
            confirmations_rejected: self.counters.confirmations_rejected.load(Ordering::Relaxed),
            focus_mismatches: self.counters.focus_mismatches.load(Ordering::Relaxed),
            kill_switch_trips: self.counters.kill_switch_trips.load(Ordering::Relaxed),
            recent_events: events,
        }
    }

    pub fn recent_events(&self, n: usize) -> Vec<SafetyEvent> {
        if n == 0 {
            return Vec::new();
        }
        let guard = self.recent_events.lock().unwrap_or_else(|e| e.into_inner());
        let skip = guard.len().saturating_sub(n);
        guard.iter().skip(skip).cloned().collect()
    }

    /// Appends a tool execution record to the firewall's single shared hash-chained [`AuditLedger`].
    pub fn append_audit(&self, record: AuditRecordInput) -> Result<AuditEntry, TalonError> {
        self.audit_ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .append(record)
    }

    pub fn audit_len(&self) -> usize {
        self.audit_ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn audit_head_hash(&self) -> String {
        self.audit_ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .head_hash()
            .to_string()
    }

    pub fn recent_audit(&self, n: usize) -> Vec<AuditEntry> {
        self.audit_ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recent(n)
    }

    pub fn verify_audit_chain(&self) -> Result<AuditVerifyReport, TalonError> {
        self.audit_ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verify_chain()
    }

    /// Produces a complete JSON status snapshot for the **authenticated** Control Center UI
    /// (includes pending confirmation tokens so the operator can approve/reject them).
    pub fn status_json(&self) -> JsonValue {
        self.build_status_json(false)
    }

    /// Produces a redacted JSON status snapshot safe for untrusted MCP clients
    /// (omits raw HMAC confirmation tokens; exposes only `confirmation_id` metadata).
    pub fn status_json_redacted(&self) -> JsonValue {
        self.build_status_json(true)
    }

    fn build_status_json(&self, redact_tokens: bool) -> JsonValue {
        let now_ms = now_unix_ms();
        let pending = self.list_pending_confirmations_at(now_ms);
        let focus_json = self
            .focus_lock
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .status_json();
        let (audit_len, audit_head_hash) = {
            let ledger = self.audit_ledger.lock().unwrap_or_else(|e| e.into_inner());
            (ledger.len(), ledger.head_hash().to_string())
        };

        let pending_json = if redact_tokens {
            JsonValue::arr(pending.iter().map(PendingConfirmation::to_redacted_json))
        } else {
            JsonValue::arr(pending.iter().map(PendingConfirmation::to_json))
        };

        JsonValue::obj([
            ("policy_mode", JsonValue::from(self.policy_mode().as_str())),
            ("kill_switch", self.kill_switch.status_json()),
            ("focus_lock", focus_json),
            ("pending_confirmations", pending_json),
            ("metrics", self.metrics().to_json()),
            ("audit_entries", JsonValue::from(audit_len)),
            ("audit_head_hash", JsonValue::from(audit_head_hash.as_str())),
        ])
    }

    #[allow(clippy::too_many_arguments)]
    fn record_event_and_audit(
        &self,
        layer: &str,
        tool: &str,
        window: Option<&WindowInfo>,
        risk: RiskLevel,
        outcome: &str,
        rule_id: &str,
        summary: &str,
        detail: JsonValue,
        latency_us: u64,
        timestamp_ms: u64,
    ) {
        let seq = self.counters.event_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let event = SafetyEvent {
            seq,
            timestamp_ms,
            layer: layer.to_string(),
            tool: tool.to_string(),
            risk,
            outcome: outcome.to_string(),
            rule_id: rule_id.to_string(),
            summary: truncate_summary(summary),
            window_title: window.map(|w| w.title.clone()),
        };
        {
            let mut buf = self.recent_events.lock().unwrap_or_else(|e| e.into_inner());
            if buf.len() >= self.max_recent_events {
                buf.pop_front();
            }
            buf.push_back(event);
        }

        let record = AuditRecordInput {
            tool: tool.to_string(),
            window_id: window.map(|w| w.id),
            window_title: window.map(|w| w.title.clone()),
            risk,
            outcome: outcome.to_string(),
            screen_hash: None,
            detail: JsonValue::obj([
                ("layer", JsonValue::from(layer)),
                ("rule_id", JsonValue::from(rule_id)),
                ("summary", JsonValue::from(truncate_summary(summary).as_str())),
                ("payload", detail),
            ]),
            latency_us,
            timestamp_ms: Some(timestamp_ms),
        };
        let mut ledger = self.audit_ledger.lock().unwrap_or_else(|e| e.into_inner());
        let _ = ledger.append(record);
    }
}

fn truncate_summary(s: &str) -> String {
    const MAX: usize = 200;
    if s.chars().count() <= MAX {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(MAX).collect();
        out.push_str("...");
        out
    }
}
