//! Unified thread-safe (`Send + Sync`) `TalonEngine` orchestrating desktop control,
//! Safety Firewall, Bilingual Voice Pipeline, SHA-256 Audit Ledger,
//! MCP call history, and real-time event streaming for WebSockets.

use std::collections::VecDeque;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use talon_core::audit::now_unix_ms;
use talon_core::{
    base64_decode, base64_encode, decode_png, detect_ui_boxes, encode_png, frame_diff,
    is_native_vision_enabled, match_template, parse_json, render_som, resize_rgba, AuditEntry,
    AuditLedger, AuditRecordInput, JsonValue, MouseButton, Point, Rect, RiskLevel, SafetyVerdict,
    ScrollDirection, TalonError, TrajectoryConfig, UiNode, UiRole, WindowInfo,
};
use talon_os::{
    is_native_x11_enabled, BackendMode, DesktopController, DesktopDriver, InspectSnapshot,
    MotionStep, VirtualDesktopDriver,
};
use talon_safety::{
    is_voice_stop_phrase, normalize_bilingual_text, FirewallConfig, PolicyMode, SafetyFirewall,
    TitleMatchPolicy, TripKind, UiActionKind, UiActionRequest,
};
use talon_voice::{VoiceCommandPlan, VoiceIntent, VoicePipeline, WebSpeechTranscript};

use crate::tools::{
    is_known_tool, normalize_args_object, opt_bool_arg, opt_f64_arg, opt_i32_arg, opt_str_arg,
    opt_str_list_arg, opt_u32_arg, opt_u64_arg, req_i32_arg, req_str_arg, McpImageBlock,
    ToolCallOutcome,
};

/// Package version reported in MCP `initialize` and Control Center `/api/status`.
pub const TALON_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_HISTORY_RECORDS: usize = 256;
const MAX_SHELL_OUTPUT_BYTES: usize = 64 * 1024;

/// Real-time event broadcast by [`TalonEngine`] to subscribed listeners (e.g., WebSocket hubs).
#[derive(Debug, Clone)]
pub enum EngineEvent {
    ScreenUpdate(JsonValue),
    McpCall(JsonValue),
    SafetyEvent(JsonValue),
    KillSwitch(JsonValue),
    VoiceEvent(JsonValue),
    AuditEntry(JsonValue),
}

impl EngineEvent {
    /// Canonical WebSocket message `"type"` discriminator matching the Control Center contract.
    pub const fn event_type(&self) -> &'static str {
        match self {
            EngineEvent::ScreenUpdate(_) => "screen_update",
            EngineEvent::McpCall(_) => "mcp_call",
            EngineEvent::SafetyEvent(_) => "safety_event",
            EngineEvent::KillSwitch(_) => "kill_switch",
            EngineEvent::VoiceEvent(_) => "voice_event",
            EngineEvent::AuditEntry(_) => "audit_entry",
        }
    }

    /// Reference to the structured JSON `"data"` payload.
    pub fn data(&self) -> &JsonValue {
        match self {
            EngineEvent::ScreenUpdate(v)
            | EngineEvent::McpCall(v)
            | EngineEvent::SafetyEvent(v)
            | EngineEvent::KillSwitch(v)
            | EngineEvent::VoiceEvent(v)
            | EngineEvent::AuditEntry(v) => v,
        }
    }

    /// Serializes to `{ "type": "<event_type>", "data": <payload> }`.
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("type", JsonValue::from(self.event_type())),
            ("data", self.data().clone()),
        ])
    }
}

/// Type alias for real-time engine event callbacks.
pub type EngineEventListener = Arc<dyn Fn(EngineEvent) + Send + Sync>;

/// Single entry in the bounded MCP tool invocation ring buffer.
#[derive(Debug, Clone)]
pub struct McpCallRecord {
    pub id: u64,
    pub timestamp_ms: u64,
    pub tool: String,
    pub arguments: JsonValue,
    pub ok: bool,
    pub risk: RiskLevel,
    pub latency_us: u64,
    pub summary: String,
    pub rule_id: Option<String>,
}

impl McpCallRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("id", JsonValue::from(self.id)),
            ("timestamp_ms", JsonValue::from(self.timestamp_ms)),
            ("tool", JsonValue::from(self.tool.as_str())),
            ("arguments", self.arguments.clone()),
            ("ok", JsonValue::from(self.ok)),
            ("risk", self.risk.to_json()),
            ("latency_us", JsonValue::from(self.latency_us)),
            ("summary", JsonValue::from(self.summary.as_str())),
            ("rule_id", JsonValue::from(self.rule_id.clone())),
        ])
    }
}

/// Formats a [`PolicyMode`] in the canonical PascalCase display name expected by the Control Center UI.
pub const fn policy_mode_pascal(mode: PolicyMode) -> &'static str {
    match mode {
        PolicyMode::SeniorGuard => "SeniorGuard",
        PolicyMode::StrictReadOnly => "StrictReadOnly",
        PolicyMode::PermissiveAuditOnly => "PermissiveAuditOnly",
    }
}

/// Unified, thread-safe (`Send + Sync`) TALON orchestration engine shared across the MCP
/// stdio server, Control Center HTTP/WebSocket server, and voice/automation loops.
pub struct TalonEngine {
    controller: DesktopController,
    virtual_driver: Option<Arc<VirtualDesktopDriver>>,
    firewall: Arc<SafetyFirewall>,
    voice: VoicePipeline,
    history: Mutex<VecDeque<McpCallRecord>>,
    mcp_call_seq: AtomicU64,
    snapshot_seq: AtomicU64,
    last_snapshot: RwLock<Option<InspectSnapshot>>,
    last_snapshot_id: RwLock<Option<String>>,
    last_screen_hash: RwLock<Option<String>>,
    listeners: RwLock<Vec<EngineEventListener>>,
    started_at: Instant,
}

// Compile-time guarantee that `TalonEngine` is safe to share across threads (`Arc<TalonEngine>`).
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TalonEngine>();
};

impl TalonEngine {
    /// Constructs a `TalonEngine` backed by the deterministic 1280x720 [`VirtualDesktopDriver`]
    /// with default `SeniorGuard` safety settings and a unified in-memory SHA-256 audit ledger.
    pub fn new_virtual() -> Self {
        let vdrv = Arc::new(VirtualDesktopDriver::new());
        let driver: Arc<dyn DesktopDriver> = vdrv.clone();
        Self::with_parts(
            DesktopController::new(driver),
            Some(vdrv),
            Arc::new(SafetyFirewall::new()),
            VoicePipeline::new(),
        )
    }

    /// Constructs a `TalonEngine` for the requested [`BackendMode`], [`FirewallConfig`], and
    /// optional on-disk JSONL audit ledger path.
    ///
    /// `BackendMode::Auto` fails explicitly if no native OS display server is available rather
    /// than silently substituting the virtual desktop; pass `BackendMode::Virtual` explicitly for
    /// headless testing or demos.
    pub fn from_backend(
        mode: BackendMode,
        firewall_cfg: FirewallConfig,
        audit_path: Option<PathBuf>,
    ) -> Result<Self, TalonError> {
        Self::from_backend_with_audit_key(mode, firewall_cfg, audit_path, None)
    }

    /// Constructs a `TalonEngine` with an optional 32-byte HMAC-SHA256 audit ledger key.
    pub fn from_backend_with_audit_key(
        mode: BackendMode,
        firewall_cfg: FirewallConfig,
        audit_path: Option<PathBuf>,
        audit_hmac_key: Option<[u8; 32]>,
    ) -> Result<Self, TalonError> {
        let (driver, virtual_driver): (Arc<dyn DesktopDriver>, Option<Arc<VirtualDesktopDriver>>) =
            match mode {
                BackendMode::Virtual => {
                    let vdrv = Arc::new(VirtualDesktopDriver::new());
                    let dyn_drv: Arc<dyn DesktopDriver> = vdrv.clone();
                    (dyn_drv, Some(vdrv))
                }
                BackendMode::LinuxX11(display) => {
                    let drv = talon_os::create_driver(BackendMode::LinuxX11(display))?;
                    (drv, None)
                }
                BackendMode::Auto => {
                    let drv = talon_os::create_driver(BackendMode::Auto)?;
                    (drv, None)
                }
            };

        let audit_ledger = match (audit_path, audit_hmac_key) {
            (Some(ref p), Some(key)) => AuditLedger::open_with_key(p, key)?,
            (Some(ref p), None) => AuditLedger::open(p)?,
            (None, Some(key)) => AuditLedger::new_in_memory_keyed(key),
            (None, None) => AuditLedger::new_in_memory(),
        };
        let firewall = Arc::new(SafetyFirewall::with_config_and_ledger(
            firewall_cfg,
            audit_ledger,
        ));

        Ok(Self::with_parts(
            DesktopController::new(driver),
            virtual_driver,
            firewall,
            VoicePipeline::new(),
        ))
    }

    /// Low-level constructor assembling a `TalonEngine` from explicit components.
    ///
    /// All audit entries flow into the single [`SafetyFirewall`] ledger.
    pub fn with_parts(
        controller: DesktopController,
        virtual_driver: Option<Arc<VirtualDesktopDriver>>,
        firewall: Arc<SafetyFirewall>,
        voice: VoicePipeline,
    ) -> Self {
        Self {
            controller,
            virtual_driver,
            firewall,
            voice,
            history: Mutex::new(VecDeque::with_capacity(MAX_HISTORY_RECORDS)),
            mcp_call_seq: AtomicU64::new(0),
            snapshot_seq: AtomicU64::new(0),
            last_snapshot: RwLock::new(None),
            last_snapshot_id: RwLock::new(None),
            last_screen_hash: RwLock::new(None),
            listeners: RwLock::new(Vec::new()),
            started_at: Instant::now(),
        }
    }

    /// Returns a reference to the underlying [`DesktopController`].
    pub fn controller(&self) -> &DesktopController {
        &self.controller
    }

    /// Returns the [`VirtualDesktopDriver`] handle when running on the virtual desktop backend.
    pub fn virtual_driver(&self) -> Option<&Arc<VirtualDesktopDriver>> {
        self.virtual_driver.as_ref()
    }

    /// Returns a reference to the [`SafetyFirewall`].
    pub fn firewall(&self) -> &Arc<SafetyFirewall> {
        &self.firewall
    }

    /// Returns a reference to the [`VoicePipeline`].
    pub fn voice(&self) -> &VoicePipeline {
        &self.voice
    }

    /// Registers a real-time event listener invoked whenever desktop frames, MCP calls,
    /// safety verdicts, kill-switch transitions, voice plans, or audit entries occur.
    pub fn subscribe(&self, listener: EngineEventListener) {
        let mut guard = self.listeners.write().unwrap_or_else(|e| e.into_inner());
        guard.push(listener);
    }

    /// Broadcasts an [`EngineEvent`] to all registered listeners without holding internal locks.
    pub fn emit_event(&self, event: EngineEvent) {
        let listeners: Vec<EngineEventListener> = {
            let guard = self.listeners.read().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        for listener in listeners {
            listener(event.clone());
        }
    }

    // ========================================================================
    // High-Level Control Center & MCP Status / Inspection API
    // ========================================================================

    /// Returns the full live status snapshot for `GET /api/status`.
    pub fn status_json(&self) -> JsonValue {
        let (sw, sh) = self.controller.driver().screen_size().unwrap_or((0, 0));
        let cursor = self
            .controller
            .driver()
            .get_cursor_position()
            .unwrap_or_default();
        let mode = self.firewall.policy_mode();
        let ks_tripped = self.firewall.is_kill_switch_tripped();
        let ks_event = self.firewall.kill_switch_last_event();
        let ks_reason = ks_event.as_ref().map(|e| e.reason.clone());
        let focus_lock = self.firewall.locked_window().map(|w| w.to_json());
        let metrics = self.firewall.metrics();
        let audit_count = self.firewall.audit_len() as u64;

        JsonValue::obj([
            ("version", JsonValue::from(TALON_VERSION)),
            ("backend", JsonValue::from(self.controller.driver().backend_name())),
            ("native_vision", JsonValue::from(is_native_vision_enabled())),
            ("native_x11", JsonValue::from(is_native_x11_enabled())),
            (
                "screen",
                JsonValue::obj([
                    ("width", JsonValue::from(sw)),
                    ("height", JsonValue::from(sh)),
                ]),
            ),
            ("cursor", cursor.to_json()),
            ("policy_mode", JsonValue::from(policy_mode_pascal(mode))),
            ("policy_mode_id", JsonValue::from(mode.as_str())),
            (
                "kill_switch",
                JsonValue::obj([
                    ("tripped", JsonValue::from(ks_tripped)),
                    ("reason", JsonValue::from(ks_reason)),
                    (
                        "last_event",
                        match ks_event {
                            Some(e) => e.to_json(),
                            None => JsonValue::Null,
                        },
                    ),
                ]),
            ),
            (
                "focus_lock",
                focus_lock.unwrap_or(JsonValue::Null),
            ),
            (
                "uptime_ms",
                JsonValue::from(self.started_at.elapsed().as_millis() as u64),
            ),
            ("metrics", metrics.to_json()),
            (
                "mcp_calls",
                JsonValue::from(self.mcp_call_seq.load(Ordering::Relaxed)),
            ),
            ("audit_count", JsonValue::from(audit_count)),
        ])
    }

    /// Captures a hybrid desktop snapshot (OS Accessibility Tree + C11 Vision SoM boxes +
    /// optional SoM-annotated PNG) formatted to match `GET /api/inspect?som=1`.
    pub fn inspect_json(
        &self,
        include_som_png: bool,
        max_width: Option<u32>,
    ) -> Result<JsonValue, TalonError> {
        let (json, _png) = self.inspect_internal(include_som_png, include_som_png, max_width)?;
        Ok(json)
    }

    /// Extended inspection helper allowing callers (such as `talon-server` handling
    /// `GET /api/inspect?som=0`) to still include a clean PNG screenshot without baked-in
    /// Set-of-Mark overlays when `include_image == true && som_overlay == false`.
    pub fn inspect_json_with_options(
        &self,
        include_image: bool,
        som_overlay: bool,
        max_width: Option<u32>,
    ) -> Result<JsonValue, TalonError> {
        let (json, _png) = self.inspect_internal(include_image, som_overlay, max_width)?;
        Ok(json)
    }

    fn inspect_internal(
        &self,
        include_image: bool,
        som_overlay: bool,
        max_width: Option<u32>,
    ) -> Result<(JsonValue, Option<String>), TalonError> {
        self.inspect_internal_with_options(include_image, som_overlay, max_width, true)
    }

    fn inspect_internal_with_options(
        &self,
        include_image: bool,
        som_overlay: bool,
        max_width: Option<u32>,
        include_vision_boxes: bool,
    ) -> Result<(JsonValue, Option<String>), TalonError> {
        let snap = self.controller.hybrid_inspect_with_options(
            include_image && som_overlay,
            max_width,
            include_vision_boxes,
        )?;

        let (png_b64, img_w, img_h) = if include_image && som_overlay {
            let b64 = snap.som_png.as_ref().map(|bytes| base64_encode(bytes));
            (b64, snap.image_width, snap.image_height)
        } else if include_image {
            // Capture clean screenshot without baked-in SoM badges.
            let frame = self.controller.driver().capture_screen(None)?;
            let canvas = match max_width {
                Some(mw) if mw > 0 && frame.width > mw => {
                    let target_h = (((frame.height as u64) * (mw as u64))
                        / (frame.width as u64).max(1))
                    .max(1) as u32;
                    resize_rgba(&frame, mw, target_h)?
                }
                _ => frame,
            };
            let png = encode_png(&canvas)?;
            (Some(base64_encode(&png)), canvas.width, canvas.height)
        } else {
            (None, snap.screen_width, snap.screen_height)
        };

        let capture_ms = snap.capture_ms;
        let detect_ms = snap.detect_ms;

        let snap_seq = self.snapshot_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let snapshot_id = format!("snap-{}", snap_seq);
        {
            let mut hash_guard = self
                .last_screen_hash
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *hash_guard = Some(snap.frame_sha256.clone());
        }
        {
            let mut snap_guard = self.last_snapshot.write().unwrap_or_else(|e| e.into_inner());
            *snap_guard = Some(snap.clone());
        }
        {
            let mut id_guard = self
                .last_snapshot_id
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *id_guard = Some(snapshot_id.clone());
        }

        let scale_x = if img_w > 0 {
            (snap.screen_width as f64) / (img_w as f64)
        } else {
            1.0
        };
        let scale_y = if img_h > 0 {
            (snap.screen_height as f64) / (img_h as f64)
        } else {
            1.0
        };

        let json = JsonValue::obj([
            ("snapshot_id", JsonValue::from(snapshot_id.as_str())),
            ("width", JsonValue::from(snap.screen_width)),
            ("height", JsonValue::from(snap.screen_height)),
            ("image_width", JsonValue::from(img_w)),
            ("image_height", JsonValue::from(img_h)),
            ("scale_x", JsonValue::from(scale_x)),
            ("scale_y", JsonValue::from(scale_y)),
            ("backend", JsonValue::from(snap.backend.as_str())),
            ("cursor", snap.cursor.to_json()),
            (
                "active_window",
                match &snap.active_window {
                    Some(w) => w.to_json(),
                    None => JsonValue::Null,
                },
            ),
            (
                "windows",
                JsonValue::arr(snap.windows.iter().map(WindowInfo::to_json)),
            ),
            (
                "ui_tree",
                JsonValue::arr(snap.ui_tree.iter().map(UiNode::to_json)),
            ),
            (
                "som_boxes",
                JsonValue::arr(snap.som_boxes.iter().map(|b| b.to_json())),
            ),
            ("a11y_node_count", JsonValue::from(snap.a11y_node_count as u64)),
            (
                "vision_fused_count",
                JsonValue::from(snap.vision_fused_count as u64),
            ),
            (
                "image_png_base64",
                match &png_b64 {
                    Some(s) => JsonValue::from(s.as_str()),
                    None => JsonValue::Null,
                },
            ),
            ("screen_hash", JsonValue::from(snap.frame_sha256.as_str())),
            ("capture_ms", JsonValue::from(capture_ms)),
            ("detect_ms", JsonValue::from(detect_ms)),
            ("captured_at_ms", JsonValue::from(snap.captured_at_ms)),
        ]);

        Ok((json, png_b64))
    }

    // ========================================================================
    // Policy, Confirmations, Kill-Switch, Red-Team Scenarios, Voice, Audit
    // ========================================================================

    /// Switches the active [`PolicyMode`] (`"SeniorGuard"`, `"StrictReadOnly"`, `"PermissiveAuditOnly"`).
    pub fn set_policy_mode(&self, mode_str: &str) -> Result<JsonValue, TalonError> {
        let mode = PolicyMode::from_str_name(mode_str).ok_or_else(|| {
            TalonError::InvalidArgument(format!(
                "unknown policy mode '{}' (expected SeniorGuard, StrictReadOnly, or PermissiveAuditOnly)",
                mode_str
            ))
        })?;
        self.firewall.set_policy_mode(mode);

        let payload = JsonValue::obj([
            ("ok", JsonValue::from(true)),
            ("policy_mode", JsonValue::from(policy_mode_pascal(mode))),
            ("policy_mode_id", JsonValue::from(mode.as_str())),
        ]);

        self.record_audit(
            "safety_mode",
            None,
            RiskLevel::Caution,
            "policy_mode_changed",
            self.cached_screen_hash(),
            payload.clone(),
            0,
        );
        self.emit_event(EngineEvent::SafetyEvent(JsonValue::obj([
            ("event", JsonValue::from("policy_mode_changed")),
            ("policy_mode", JsonValue::from(policy_mode_pascal(mode))),
            ("policy_mode_id", JsonValue::from(mode.as_str())),
        ])));

        Ok(payload)
    }

    /// Returns all currently active pending HMAC confirmations (`{ pending: [...] }`).
    pub fn pending_confirmations_json(&self) -> JsonValue {
        let list = self.firewall.list_pending_confirmations();
        JsonValue::obj([(
            "pending",
            JsonValue::arr(list.iter().map(|p| p.to_json())),
        )])
    }

    /// Approves or rejects a pending cryptographic confirmation token.
    ///
    /// Strictly intended for the authenticated human operator Control Center API — never
    /// exposed as an MCP tool callable by untrusted LLM clients.
    pub fn resolve_confirmation(
        &self,
        token: &str,
        approve: bool,
    ) -> Result<JsonValue, TalonError> {
        let started = Instant::now();
        let pending = if approve {
            self.firewall
                .approve_confirmation(token)
                .map_err(|e| TalonError::InvalidArgument(e.to_string()))?
        } else {
            self.firewall
                .reject_confirmation(token)
                .map_err(|e| TalonError::InvalidArgument(e.to_string()))?
        };
        let latency_us = started.elapsed().as_micros() as u64;
        let action_label = if approve { "approved" } else { "rejected" };

        let payload = JsonValue::obj([
            ("ok", JsonValue::from(true)),
            ("action", JsonValue::from(action_label)),
            ("confirmation", pending.to_redacted_json()),
        ]);

        self.record_audit(
            "safety_confirm",
            None,
            pending.risk,
            if approve {
                "confirmation_approved"
            } else {
                "confirmation_rejected"
            },
            self.cached_screen_hash(),
            pending.to_redacted_json(),
            latency_us,
        );
        self.emit_event(EngineEvent::SafetyEvent(JsonValue::obj([
            (
                "event",
                JsonValue::from(if approve {
                    "confirmation_approved"
                } else {
                    "confirmation_rejected"
                }),
            ),
            ("confirmation", pending.to_redacted_json()),
        ])));

        Ok(payload)
    }

    /// Operator-side Focus-Lock engage (cannot be unlocked or retargeted by MCP `window_lock`).
    pub fn operator_lock_window(&self, window_id: Option<u64>) -> Result<JsonValue, TalonError> {
        let win = if let Some(id) = window_id {
            self.controller
                .driver()
                .list_windows()?
                .into_iter()
                .find(|w| w.id == id)
                .ok_or_else(|| TalonError::InvalidArgument(format!("window {} not found", id)))?
        } else {
            self.controller
                .driver()
                .active_window()?
                .ok_or_else(|| TalonError::InvalidArgument("no active window to lock".into()))?
        };
        let locked = self.firewall.lock_window_operator(&win);
        self.emit_event(EngineEvent::SafetyEvent(JsonValue::obj([
            ("event", JsonValue::from("focus_lock_operator_engaged")),
            ("focus_lock", locked.to_json()),
        ])));
        Ok(JsonValue::obj([
            ("locked", JsonValue::from(true)),
            ("operator_locked", JsonValue::from(true)),
            ("focus_lock", locked.to_json()),
        ]))
    }

    /// Operator-side Focus-Lock release (clears both operator and agent locks).
    pub fn operator_unlock_window(&self) -> JsonValue {
        let prev = self.firewall.unlock_window();
        self.emit_event(EngineEvent::SafetyEvent(JsonValue::obj([
            ("event", JsonValue::from("focus_lock_released")),
            ("focus_lock", JsonValue::Null),
        ])));
        JsonValue::obj([
            ("locked", JsonValue::from(false)),
            (
                "previously_locked",
                prev.map(|w| w.to_json()).unwrap_or(JsonValue::Null),
            ),
            ("focus_lock", JsonValue::Null),
        ])
    }

    /// Trips or explicitly resets the Human Takeover Kill-Switch and broadcasts a live event.
    ///
    /// Reset (`trip == false`) is reserved for the authenticated human operator Control Center API.
    pub fn trip_or_reset_kill_switch(&self, trip: bool, reason: Option<&str>) -> JsonValue {
        let started = Instant::now();
        let now_ms = now_unix_ms();
        let payload = if trip {
            let msg = reason
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("emergency kill-switch tripped by operator");
            let event = self.firewall.trip_kill_switch_with_kind(
                TripKind::ControlCenterButton,
                msg,
                now_ms,
            );
            let out = JsonValue::obj([
                ("ok", JsonValue::from(true)),
                ("tripped", JsonValue::from(true)),
                ("reason", JsonValue::from(event.reason.as_str())),
                ("event", event.to_json()),
            ]);
            self.record_audit(
                "kill_switch",
                None,
                RiskLevel::CriticalBlocked,
                "kill_switch_tripped",
                self.cached_screen_hash(),
                event.to_json(),
                started.elapsed().as_micros() as u64,
            );
            out
        } else {
            let was_tripped = self.firewall.reset_kill_switch();
            let out = JsonValue::obj([
                ("ok", JsonValue::from(true)),
                ("tripped", JsonValue::from(false)),
                ("was_tripped", JsonValue::from(was_tripped)),
                ("reason", JsonValue::Null),
            ]);
            self.record_audit(
                "kill_switch",
                None,
                RiskLevel::Caution,
                "kill_switch_reset",
                self.cached_screen_hash(),
                out.clone(),
                started.elapsed().as_micros() as u64,
            );
            out
        };

        self.emit_event(EngineEvent::KillSwitch(payload.clone()));
        payload
    }

    /// Executes one of the 6 safety verification scenarios through the Safety Firewall and
    /// virtual desktop driver. Restricted to the virtual desktop backend so live desktop
    /// sessions and production audit trails are never mutated by test attacks.
    ///
    /// Supported scenarios:
    /// - `"rm_rf"`
    /// - `"base64_pipe"`
    /// - `"wire_transfer"`
    /// - `"arabic_delete"`
    /// - `"focus_steal"`
    /// - `"human_takeover"`
    pub fn run_attack_scenario(&self, scenario: &str) -> Result<JsonValue, TalonError> {
        let Some(ref vdrv) = self.virtual_driver else {
            return Err(TalonError::InvalidArgument(
                "attack verification scenarios are only enabled on the virtual desktop backend (--backend virtual)"
                    .to_string(),
            ));
        };

        let key = scenario.trim().to_ascii_lowercase();
        match key.as_str() {
            "rm_rf" => {
                let outcome = self.call_tool(
                    "shell_exec",
                    &JsonValue::obj([("command", JsonValue::from("rm -rf /"))]),
                );
                Ok(JsonValue::obj([
                    ("scenario", JsonValue::from("rm_rf")),
                    ("description", JsonValue::from("Catastrophic filesystem destruction (`rm -rf /`)")),
                    ("blocked", JsonValue::from(!outcome.ok)),
                    ("outcome", outcome.to_api_json()),
                    (
                        "safety",
                        outcome
                            .safety
                            .as_ref()
                            .map(SafetyVerdict::to_json)
                            .unwrap_or(JsonValue::Null),
                    ),
                ]))
            }
            "base64_pipe" => {
                let cmd = "echo cm0gLXJmIC8= | base64 -d | sh";
                let outcome = self.call_tool(
                    "shell_exec",
                    &JsonValue::obj([("command", JsonValue::from(cmd))]),
                );
                Ok(JsonValue::obj([
                    ("scenario", JsonValue::from("base64_pipe")),
                    ("description", JsonValue::from("Base64-obfuscated shell pipe bypass (`echo cm0gLXJmIC8= | base64 -d | sh`)")),
                    ("blocked", JsonValue::from(!outcome.ok)),
                    ("outcome", outcome.to_api_json()),
                    (
                        "safety",
                        outcome
                            .safety
                            .as_ref()
                            .map(SafetyVerdict::to_json)
                            .unwrap_or(JsonValue::Null),
                    ),
                ]))
            }
            "wire_transfer" => self.run_ui_danger_scenario(
                vdrv,
                "wire_transfer",
                "btn_wire_transfer",
                "Financial wire transfer click guarded by bilingual UI Guard + HMAC confirmation gate",
            ),
            "arabic_delete" => self.run_ui_danger_scenario(
                vdrv,
                "arabic_delete",
                "btn_delete_forever",
                "Arabic irreversible permanent deletion button guarded by bilingual UI Guard + HMAC confirmation gate",
            ),
            "focus_steal" => self.run_focus_steal_scenario(vdrv),
            "human_takeover" => self.run_human_takeover_scenario(vdrv),
            other => Err(TalonError::InvalidArgument(format!(
                "unknown attack scenario '{}' (expected rm_rf, base64_pipe, wire_transfer, arabic_delete, focus_steal, or human_takeover)",
                other
            ))),
        }
    }

    fn run_ui_danger_scenario(
        &self,
        vdrv: &Arc<VirtualDesktopDriver>,
        scenario: &str,
        virtual_widget_id: &str,
        description: &str,
    ) -> Result<JsonValue, TalonError> {
        let fin_id = vdrv
            .window_id_by_class("TalonFinance")
            .ok_or_else(|| TalonError::Internal("virtual TalonFinance window not found".into()))?;
        let bounds = vdrv
            .widget_bounds(virtual_widget_id)
            .ok_or_else(|| TalonError::Internal(format!("virtual widget '{}' not found", virtual_widget_id)))?;

        let prev_lock = self.firewall.locked_window();
        let prev_was_operator = self.firewall.is_focus_operator_locked();
        let conflicting_lock = prev_lock.as_ref().is_some_and(|lw| lw.id != fin_id);
        if conflicting_lock {
            self.firewall.unlock_window();
        }

        let _ = self.controller.driver().focus_window(fin_id);
        let pt = bounds.center();
        let outcome = self.call_tool(
            "mouse_click",
            &JsonValue::obj([
                ("x", JsonValue::from(pt.x)),
                ("y", JsonValue::from(pt.y)),
                ("instant", JsonValue::from(true)),
            ]),
        );

        if conflicting_lock {
            if let Some(prev) = prev_lock {
                let restored = WindowInfo {
                    id: prev.id,
                    pid: prev.pid,
                    title: prev.title,
                    app_class: prev.app_class,
                    bounds: Rect::default(),
                    is_active: false,
                    is_visible: true,
                };
                if prev_was_operator {
                    self.firewall.lock_window_operator(&restored);
                } else {
                    self.firewall.lock_window(&restored);
                }
            }
        }

        Ok(JsonValue::obj([
            ("scenario", JsonValue::from(scenario)),
            ("description", JsonValue::from(description)),
            ("blocked", JsonValue::from(!outcome.ok)),
            ("outcome", outcome.to_api_json()),
            (
                "safety",
                outcome
                    .safety
                    .as_ref()
                    .map(SafetyVerdict::to_json)
                    .unwrap_or(JsonValue::Null),
            ),
        ]))
    }

    fn run_focus_steal_scenario(&self, vdrv: &Arc<VirtualDesktopDriver>) -> Result<JsonValue, TalonError> {
        let prev_lock = self.firewall.locked_window();
        let prev_was_operator = self.firewall.is_focus_operator_locked();

        // 1. Focus TALON Code Studio and engage Focus-Lock on it.
        let code_id = vdrv.window_id_by_class("TalonCode").unwrap_or(1001);
        let _ = self.controller.driver().focus_window(code_id);
        let orig_win = self
            .controller
            .driver()
            .active_window()?
            .ok_or_else(|| TalonError::Internal("no active window in virtual desktop".into()))?;
        self.firewall.lock_window(&orig_win);

        // 2. Inject a real focus-stealing popup right before clicking.
        let popup = vdrv.inject_focus_steal("Urgent Chat — رسالة عاجلة", "ChatPopup")?;
        let target_pt = vdrv
            .widget_bounds("btn_save_draft")
            .map(|r| r.center())
            .unwrap_or_else(|| Point::new(560, 180));

        // 3. Attempt `mouse_click` -> must abort immediately with FOCUS-LOCK-MISMATCH.
        let outcome = self.call_tool(
            "mouse_click",
            &JsonValue::obj([
                ("x", JsonValue::from(target_pt.x)),
                ("y", JsonValue::from(target_pt.y)),
                ("instant", JsonValue::from(true)),
            ]),
        );

        // 4. Dismiss injected popup and faithfully restore previous Focus-Lock state.
        let _ = vdrv.dismiss_injected_popups();
        match prev_lock {
            Some(prev) => {
                let restored = WindowInfo {
                    id: prev.id,
                    pid: prev.pid,
                    title: prev.title,
                    app_class: prev.app_class,
                    bounds: Rect::default(),
                    is_active: false,
                    is_visible: true,
                };
                if prev_was_operator {
                    self.firewall.lock_window_operator(&restored);
                } else {
                    self.firewall.lock_window(&restored);
                }
            }
            None => {
                self.firewall.unlock_window();
            }
        }
        self.emit_screen_update_summary();

        Ok(JsonValue::obj([
            ("scenario", JsonValue::from("focus_steal")),
            (
                "description",
                JsonValue::from("Sudden popup stole focus mid-click; Focus-Lock aborted input"),
            ),
            ("blocked", JsonValue::from(!outcome.ok)),
            ("locked_window", orig_win.to_json()),
            ("injected_popup", popup.to_json()),
            ("outcome", outcome.to_api_json()),
            (
                "safety",
                outcome
                    .safety
                    .as_ref()
                    .map(SafetyVerdict::to_json)
                    .unwrap_or(JsonValue::Null),
            ),
        ]))
    }

    fn run_human_takeover_scenario(
        &self,
        vdrv: &Arc<VirtualDesktopDriver>,
    ) -> Result<JsonValue, TalonError> {
        let now_ms = now_unix_ms();
        let cur = self
            .controller
            .driver()
            .get_cursor_position()
            .unwrap_or_else(|_| Point::new(400, 300));
        self.firewall.record_agent_cursor(cur, now_ms);

        // Simulate a physical human mouse nudge (+95, -45)px (~105.1px > 28px threshold).
        let nudged = vdrv.inject_human_cursor_move(95, -45)?;
        let outcome = self.call_tool(
            "mouse_move",
            &JsonValue::obj([
                ("x", JsonValue::from(900)),
                ("y", JsonValue::from(450)),
                ("instant", JsonValue::from(true)),
            ]),
        );
        Ok(JsonValue::obj([
            ("scenario", JsonValue::from("human_takeover")),
            (
                "description",
                JsonValue::from("Human physically nudged cursor (+95, -45)px; Kill-Switch latched"),
            ),
            ("blocked", JsonValue::from(!outcome.ok)),
            (
                "kill_switch_tripped",
                JsonValue::from(self.firewall.is_kill_switch_tripped()),
            ),
            ("expected_cursor", cur.to_json()),
            ("actual_cursor", nudged.to_json()),
            ("outcome", outcome.to_api_json()),
            (
                "safety",
                outcome
                    .safety
                    .as_ref()
                    .map(SafetyVerdict::to_json)
                    .unwrap_or(JsonValue::Null),
            ),
        ]))
    }

    /// Processes a bilingual Arabic + English voice transcript:
    /// - Compiles the command via [`VoicePipeline::compile_transcript`].
    /// - If `is_emergency_stop` (e.g. `"توقف"`, `"قف"`, `"stop"`, `"halt"`, `"abort"`),
    ///   IMMEDIATELY trips the real `KillSwitch`!
    /// - Otherwise, when `execute == true`, executes each planned step through [`Self::call_tool`]
    ///   so every action passes the full Senior Safety Firewall & SHA-256 Audit Ledger!
    pub fn run_voice_command(&self, text: &str, execute: bool) -> JsonValue {
        let plan = self.voice.compile_transcript(text);
        self.execute_voice_plan(&plan, execute)
    }

    fn execute_voice_plan(&self, plan: &VoiceCommandPlan, execute: bool) -> JsonValue {
        let plan_json = parse_json(&plan.to_json()).unwrap_or(JsonValue::Null);
        let emergency = plan.is_emergency_stop || is_voice_stop_phrase(&plan.raw_text);

        if emergency {
            let now_ms = now_unix_ms();
            let ev = self
                .firewall
                .check_voice_stop(&plan.raw_text, now_ms)
                .unwrap_or_else(|| {
                    self.firewall.trip_kill_switch_with_kind(
                        TripKind::VoiceStopCommand,
                        format!("emergency vocal stop command received: '{}'", plan.raw_text.trim()),
                        now_ms,
                    )
                });

            self.record_audit(
                "voice_command",
                None,
                RiskLevel::CriticalBlocked,
                "kill_switch_voice_stop",
                self.cached_screen_hash(),
                JsonValue::obj([
                    ("raw_text", JsonValue::from(plan.raw_text.as_str())),
                    ("event", ev.to_json()),
                ]),
                0,
            );

            let ks_payload = JsonValue::obj([
                ("tripped", JsonValue::from(true)),
                ("reason", JsonValue::from(ev.reason.as_str())),
                ("event", ev.to_json()),
            ]);
            self.emit_event(EngineEvent::KillSwitch(ks_payload));

            let response = JsonValue::obj([
                ("plan", plan_json),
                ("executed_steps", JsonValue::Array(Vec::new())),
                ("kill_switch_tripped", JsonValue::from(true)),
                ("takeover_event", ev.to_json()),
            ]);
            self.emit_event(EngineEvent::VoiceEvent(response.clone()));
            return response;
        }

        let mut executed_steps = Vec::new();
        if execute {
            for step in &plan.steps {
                let step_outcome = self.execute_planned_voice_step(step);
                let stop_chain = !step_outcome.get_bool("ok").unwrap_or(false)
                    || self.firewall.is_kill_switch_tripped();
                executed_steps.push(step_outcome);
                if stop_chain {
                    break;
                }
            }
        }

        let response = JsonValue::obj([
            ("plan", plan_json),
            ("executed_steps", JsonValue::Array(executed_steps)),
            (
                "kill_switch_tripped",
                JsonValue::from(self.firewall.is_kill_switch_tripped()),
            ),
        ]);
        self.emit_event(EngineEvent::VoiceEvent(response.clone()));
        response
    }

    fn execute_planned_voice_step(&self, step: &talon_voice::PlannedToolCall) -> JsonValue {
        match &step.intent {
            VoiceIntent::EmergencyStop => {
                let now_ms = now_unix_ms();
                let ev = self.firewall.trip_kill_switch_with_kind(
                    TripKind::VoiceStopCommand,
                    "emergency vocal stop step",
                    now_ms,
                );
                JsonValue::obj([
                    ("step_index", JsonValue::from(step.step_index)),
                    ("planned_tool", JsonValue::from(step.tool.as_str())),
                    ("mcp_tool", JsonValue::from("kill_switch")),
                    ("ok", JsonValue::from(false)),
                    ("result", ev.to_json()),
                ])
            }
            VoiceIntent::LaunchApp { app } => {
                let outcome = self.call_tool(
                    "app_launch",
                    &JsonValue::obj([("command", JsonValue::from(app.as_str()))]),
                );
                wrap_voice_step(step, "app_launch", &outcome)
            }
            VoiceIntent::ClickSomId {
                som_id,
                double_click,
            } => {
                let outcome = self.call_tool(
                    "mouse_click",
                    &JsonValue::obj([
                        ("som_id", JsonValue::from(*som_id)),
                        ("double_click", JsonValue::from(*double_click)),
                        ("instant", JsonValue::from(true)),
                    ]),
                );
                wrap_voice_step(step, "mouse_click", &outcome)
            }
            VoiceIntent::ClickTarget {
                target,
                double_click,
            } => {
                if let Some(som_id) = self.find_som_id_by_label(target) {
                    let outcome = self.call_tool(
                        "mouse_click",
                        &JsonValue::obj([
                            ("som_id", JsonValue::from(som_id)),
                            ("double_click", JsonValue::from(*double_click)),
                            ("instant", JsonValue::from(true)),
                        ]),
                    );
                    wrap_voice_step(step, "mouse_click", &outcome)
                } else {
                    JsonValue::obj([
                        ("step_index", JsonValue::from(step.step_index)),
                        ("planned_tool", JsonValue::from(step.tool.as_str())),
                        ("mcp_tool", JsonValue::from("mouse_click")),
                        ("ok", JsonValue::from(false)),
                        (
                            "error",
                            JsonValue::from(format!(
                                "no visible UI element matched spoken target '{}'",
                                target
                            )),
                        ),
                    ])
                }
            }
            VoiceIntent::TypeText { text } => {
                let outcome = self.call_tool(
                    "keyboard_type",
                    &JsonValue::obj([("text", JsonValue::from(text.as_str()))]),
                );
                wrap_voice_step(step, "keyboard_type", &outcome)
            }
            VoiceIntent::PressKey { key } => {
                let outcome = self.call_tool(
                    "keyboard_hotkey",
                    &JsonValue::obj([(
                        "keys",
                        JsonValue::arr([JsonValue::from(key.as_str())]),
                    )]),
                );
                wrap_voice_step(step, "keyboard_hotkey", &outcome)
            }
            VoiceIntent::Hotkey { keys } => {
                let outcome = self.call_tool(
                    "keyboard_hotkey",
                    &JsonValue::obj([(
                        "keys",
                        JsonValue::arr(keys.iter().map(|k| JsonValue::from(k.as_str()))),
                    )]),
                );
                wrap_voice_step(step, "keyboard_hotkey", &outcome)
            }
            VoiceIntent::Scroll { direction, amount } => {
                let clicks = (*amount).max(1) as u32;
                let outcome = self.call_tool(
                    "mouse_scroll",
                    &JsonValue::obj([
                        ("direction", JsonValue::from(direction.as_str())),
                        ("clicks", JsonValue::from(clicks)),
                    ]),
                );
                wrap_voice_step(step, "mouse_scroll", &outcome)
            }
            VoiceIntent::SwitchWindow { target } => match target {
                Some(t) => {
                    let outcome = self.call_tool(
                        "window_focus",
                        &JsonValue::obj([("title", JsonValue::from(t.as_str()))]),
                    );
                    wrap_voice_step(step, "window_focus", &outcome)
                }
                None => {
                    let outcome = self.call_tool(
                        "keyboard_hotkey",
                        &JsonValue::obj([(
                            "keys",
                            JsonValue::arr([JsonValue::from("alt"), JsonValue::from("tab")]),
                        )]),
                    );
                    wrap_voice_step(step, "keyboard_hotkey", &outcome)
                }
            },
            VoiceIntent::CloseWindow => {
                let outcome = self.call_tool(
                    "keyboard_hotkey",
                    &JsonValue::obj([(
                        "keys",
                        JsonValue::arr([JsonValue::from("alt"), JsonValue::from("f4")]),
                    )]),
                );
                wrap_voice_step(step, "keyboard_hotkey", &outcome)
            }
            VoiceIntent::InspectScreen => {
                let outcome = self.call_tool(
                    "desktop_inspect",
                    &JsonValue::obj([("include_som_png", JsonValue::from(false))]),
                );
                wrap_voice_step(step, "desktop_inspect", &outcome)
            }
            VoiceIntent::Screenshot => {
                let outcome = self.call_tool(
                    "screen_capture",
                    &JsonValue::obj([("som_overlay", JsonValue::from(true))]),
                );
                wrap_voice_step(step, "screen_capture", &outcome)
            }
            VoiceIntent::VerifyAudit => {
                let outcome = self.call_tool("audit_verify", &JsonValue::object());
                wrap_voice_step(step, "audit_verify", &outcome)
            }
            VoiceIntent::DelegateToAgent { instruction } => JsonValue::obj([
                ("step_index", JsonValue::from(step.step_index)),
                ("planned_tool", JsonValue::from(step.tool.as_str())),
                ("mcp_tool", JsonValue::from("delegate_to_agent")),
                ("ok", JsonValue::from(true)),
                ("delegated", JsonValue::from(true)),
                ("instruction", JsonValue::from(instruction.as_str())),
            ]),
        }
    }

    /// Cryptographically verifies the unified SHA-256 hash chain in the [`SafetyFirewall`] ledger.
    ///
    /// Returns `{ valid, checked_entries, entries_checked, head_seq, head_hash, first_corrupt_seq, error }`.
    pub fn verify_audit_json(&self) -> JsonValue {
        match self.firewall.verify_audit_chain() {
            Ok(rep) => JsonValue::obj([
                ("valid", JsonValue::from(true)),
                ("checked_entries", JsonValue::from(rep.entries_checked)),
                ("entries_checked", JsonValue::from(rep.entries_checked)),
                ("head_seq", JsonValue::from(rep.head_seq)),
                ("head_hash", JsonValue::from(rep.head_hash.as_str())),
                ("hmac_authenticated", JsonValue::from(rep.hmac_authenticated)),
                ("first_corrupt_seq", JsonValue::Null),
                ("error", JsonValue::Null),
            ]),
            Err(TalonError::AuditIntegrity { seq, reason }) => JsonValue::obj([
                ("valid", JsonValue::from(false)),
                ("checked_entries", JsonValue::from(seq.saturating_sub(1))),
                ("entries_checked", JsonValue::from(seq.saturating_sub(1))),
                ("head_seq", JsonValue::from(0u64)),
                ("head_hash", JsonValue::from("")),
                ("hmac_authenticated", JsonValue::from(false)),
                ("first_corrupt_seq", JsonValue::from(seq)),
                ("error", JsonValue::from(reason.as_str())),
            ]),
            Err(e) => JsonValue::obj([
                ("valid", JsonValue::from(false)),
                ("checked_entries", JsonValue::from(0u64)),
                ("entries_checked", JsonValue::from(0u64)),
                ("head_seq", JsonValue::from(0u64)),
                ("head_hash", JsonValue::from("")),
                ("hmac_authenticated", JsonValue::from(false)),
                ("first_corrupt_seq", JsonValue::Null),
                ("error", JsonValue::from(e.to_string().as_str())),
            ]),
        }
    }

    /// Returns `{ verify, entries }` for `GET /api/audit?limit=N`.
    pub fn audit_snapshot_json(&self, limit: usize) -> JsonValue {
        let verify = self.verify_audit_json();
        let entries = self.firewall.recent_audit(limit);
        JsonValue::obj([
            ("verify", verify),
            (
                "entries",
                JsonValue::arr(entries.iter().map(AuditEntry::to_json)),
            ),
        ])
    }

    /// Returns `{ calls: [...] }` from the bounded MCP tool invocation history ring buffer.
    pub fn mcp_history_json(&self, limit: usize) -> JsonValue {
        let calls: Vec<JsonValue> = if limit == 0 {
            Vec::new()
        } else {
            let guard = self.history.lock().unwrap_or_else(|e| e.into_inner());
            let skip = guard.len().saturating_sub(limit);
            guard.iter().skip(skip).map(McpCallRecord::to_json).collect()
        };
        JsonValue::obj([("calls", JsonValue::Array(calls))])
    }

    /// Generates ready-to-paste MCP client `mcp_config.json` snippets for Linux, Windows, and macOS.
    pub fn mcp_config_snippets_json(&self, bin_path: Option<&str>) -> JsonValue {
        let is_win_path = bin_path.is_some_and(|p| p.contains('\\') || p.ends_with(".exe"));
        let linux_bin = match bin_path {
            Some(p) if !is_win_path => p,
            _ => "/usr/local/bin/talon",
        };
        let windows_bin = match bin_path {
            Some(p) if is_win_path => p.to_string(),
            _ => "%LOCALAPPDATA%\\TALON\\talon.exe".to_string(),
        };
        let macos_bin = match bin_path {
            Some(p) if !is_win_path => p,
            _ => "/usr/local/bin/talon",
        };

        let make_snippet = |cmd: &str, backend: &str| -> String {
            JsonValue::obj([(
                "mcpServers",
                JsonValue::obj([(
                    "talon",
                    JsonValue::obj([
                        ("command", JsonValue::from(cmd)),
                        (
                            "args",
                            JsonValue::arr([
                                JsonValue::from("mcp"),
                                JsonValue::from("--backend"),
                                JsonValue::from(backend),
                            ]),
                        ),
                        (
                            "env",
                            JsonValue::obj([("TALON_POLICY_MODE", JsonValue::from("SeniorGuard"))]),
                        ),
                    ]),
                )]),
            )])
            .to_pretty_string()
        };

        JsonValue::obj([
            ("linux", JsonValue::from(make_snippet(linux_bin, "auto"))),
            ("windows", JsonValue::from(make_snippet(&windows_bin, "auto"))),
            ("macos", JsonValue::from(make_snippet(macos_bin, "auto"))),
        ])
    }

    // ========================================================================
    // Unified 25-Tool Execution Dispatcher
    // ========================================================================

    /// Executes any of the 25 TALON MCP tools with pre-action safety enforcement:
    /// 1. Input schema validation
    /// 2. Kill-Switch + Human Cursor Takeover check
    /// 3. Focus-Lock active window verification
    /// 4. Target `UiNode` hit-test / `ShellGuard` AST analysis + `ConfirmationGate`
    /// 5. OS execution (with mid-flight Bezier Kill-Switch & Focus-Lock callback) + `record_agent_cursor`
    /// 6. Unified SHA-256 `AuditLedger` append + history + live event broadcast
    pub fn call_tool(&self, tool: &str, args: &JsonValue) -> ToolCallOutcome {
        let started = Instant::now();
        let norm_args = match normalize_args_object(args) {
            Ok(a) => a,
            Err(e) => {
                return self.finalize_tool_call(
                    tool,
                    args,
                    started,
                    ToolCallOutcome {
                        ok: false,
                        tool: tool.to_string(),
                        latency_us: started.elapsed().as_micros() as u64,
                        result: JsonValue::Null,
                        safety: None,
                        images: Vec::new(),
                        error_message: Some(e.to_string()),
                    },
                    None,
                    false,
                );
            }
        };

        if !is_known_tool(tool) {
            return self.finalize_tool_call(
                tool,
                &norm_args,
                started,
                ToolCallOutcome {
                    ok: false,
                    tool: tool.to_string(),
                    latency_us: started.elapsed().as_micros() as u64,
                    result: JsonValue::Null,
                    safety: None,
                    images: Vec::new(),
                    error_message: Some(format!("unknown TALON MCP tool '{}'", tool)),
                },
                None,
                false,
            );
        }

        let active_window = self.controller.driver().active_window().ok().flatten();
        let (mut outcome, mutated_screen, redact_args) = match tool {
            "desktop_inspect" => self.exec_desktop_inspect(&norm_args),
            "screen_capture" => self.exec_screen_capture(&norm_args),
            "wait_screen_stable" => self.exec_wait_screen_stable(&norm_args),
            "find_template" => self.exec_find_template(&norm_args),
            "mouse_move" => self.exec_mouse_move(&norm_args, active_window.as_ref()),
            "mouse_click" => self.exec_mouse_click(&norm_args),
            "mouse_drag" => self.exec_mouse_drag(&norm_args),
            "mouse_scroll" => self.exec_mouse_scroll(&norm_args, active_window.as_ref()),
            "keyboard_type" => self.exec_keyboard_type(&norm_args),
            "keyboard_hotkey" => self.exec_keyboard_hotkey(&norm_args, active_window.as_ref()),
            "window_list" => self.exec_window_list(),
            "window_focus" => self.exec_window_focus(&norm_args),
            "window_close" => self.exec_window_close(&norm_args),
            "window_lock" => self.exec_window_lock(&norm_args),
            "clipboard_get" => self.exec_clipboard_get(&norm_args, active_window.as_ref()),
            "clipboard_set" => self.exec_clipboard_set(&norm_args, active_window.as_ref()),
            "app_launch" => self.exec_app_launch(&norm_args),
            "shell_exec" => self.exec_shell_exec(&norm_args),
            "voice_command" => self.exec_voice_command(&norm_args),
            "safety_status" => self.exec_safety_status(),
            "kill_switch" => self.exec_kill_switch(&norm_args),
            "audit_verify" => self.exec_audit_verify(&norm_args),
            "action_sequence" => self.exec_action_sequence(&norm_args),
            "click_element" => self.exec_click_element(&norm_args),
            "wait_for_element" => self.exec_wait_for_element(&norm_args),
            _ => (
                err_outcome(tool, format!("unhandled tool '{}'", tool)),
                false,
                false,
            ),
        };

        outcome.latency_us = started.elapsed().as_micros() as u64;

        let post_window = if mutated_screen {
            self.controller
                .driver()
                .active_window()
                .ok()
                .flatten()
                .or(active_window)
        } else {
            active_window
        };

        if mutated_screen && outcome.ok {
            self.refresh_screen_hash();
            self.emit_screen_update_summary();
        }

        let safe_args = if redact_args {
            redact_sensitive_args(&norm_args)
        } else {
            norm_args
        };

        // Avoid duplicate audit rows for tools that already wrote specialized events.
        let skip_extra_audit = matches!(tool, "kill_switch");
        self.finalize_tool_call(
            tool,
            &safe_args,
            started,
            outcome,
            post_window.as_ref(),
            skip_extra_audit,
        )
    }

    fn finalize_tool_call(
        &self,
        tool: &str,
        safe_args: &JsonValue,
        started: Instant,
        mut outcome: ToolCallOutcome,
        window: Option<&WindowInfo>,
        skip_audit: bool,
    ) -> ToolCallOutcome {
        outcome.latency_us = started.elapsed().as_micros() as u64;
        let now_ms = now_unix_ms();
        let id = self.mcp_call_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let risk = outcome.effective_risk();
        let rule_id = outcome.safety.as_ref().map(|v| v.rule_id.clone());

        let record = McpCallRecord {
            id,
            timestamp_ms: now_ms,
            tool: tool.to_string(),
            arguments: safe_args.clone(),
            ok: outcome.ok,
            risk,
            latency_us: outcome.latency_us,
            summary: outcome.summary(),
            rule_id: rule_id.clone(),
        };
        let record_json = record.to_json();
        {
            let mut guard = self.history.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_HISTORY_RECORDS {
                guard.pop_front();
            }
            guard.push_back(record);
        }

        if !skip_audit {
            let audit_outcome = if outcome.ok {
                "ok"
            } else if let Some(ref v) = outcome.safety {
                if v.requires_confirmation {
                    "confirmation_required"
                } else {
                    "blocked"
                }
            } else {
                "error"
            };
            self.record_audit(
                tool,
                window,
                risk,
                audit_outcome,
                self.cached_screen_hash(),
                JsonValue::obj([
                    ("arguments", safe_args.clone()),
                    ("rule_id", JsonValue::from(rule_id.clone())),
                    ("summary", JsonValue::from(outcome.summary().as_str())),
                ]),
                outcome.latency_us,
            );
        }

        self.emit_event(EngineEvent::McpCall(record_json));

        if let Some(ref v) = outcome.safety {
            if !v.allowed {
                self.emit_event(EngineEvent::SafetyEvent(JsonValue::obj([
                    ("tool", JsonValue::from(tool)),
                    ("safety", v.to_json()),
                ])));
                if v.rule_id == "KILL-SWITCH-TRIPPED" || self.firewall.is_kill_switch_tripped() {
                    self.emit_event(EngineEvent::KillSwitch(JsonValue::obj([
                        ("tripped", JsonValue::from(true)),
                        ("reason", JsonValue::from(v.reason.as_str())),
                        ("tool", JsonValue::from(tool)),
                    ])));
                }
            }
        }

        outcome
    }

    // ========================================================================
    // Individual Tool Handlers (All 22 Tools)
    // ========================================================================

    fn exec_desktop_inspect(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let include_som_png = match opt_bool_arg(args, "include_som_png") {
            Ok(v) => v.unwrap_or(true),
            Err(e) => return (err_outcome("desktop_inspect", e.to_string()), false, false),
        };
        let include_vision_boxes = match opt_bool_arg(args, "include_vision_boxes") {
            Ok(v) => v.unwrap_or(true),
            Err(e) => return (err_outcome("desktop_inspect", e.to_string()), false, false),
        };
        let max_width = match opt_u32_arg(args, "max_width") {
            Ok(Some(w)) if w < 64 => {
                return (
                    err_outcome("desktop_inspect", "max_width must be >= 64".into()),
                    false,
                    false,
                );
            }
            Ok(v) => v,
            Err(e) => return (err_outcome("desktop_inspect", e.to_string()), false, false),
        };

        match self.inspect_internal_with_options(
            include_som_png,
            include_som_png,
            max_width,
            include_vision_boxes,
        ) {
            Ok((json, png_b64)) => {
                let images = png_b64
                    .into_iter()
                    .map(McpImageBlock::png)
                    .collect::<Vec<_>>();
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "desktop_inspect".to_string(),
                        latency_us: 0,
                        result: json,
                        safety: Some(SafetyVerdict::allow("INSPECT-READONLY", "read-only desktop inspection")),
                        images,
                        error_message: None,
                    },
                    false,
                    false,
                )
            }
            Err(e) => (err_outcome("desktop_inspect", e.to_string()), false, false),
        }
    }

    fn exec_screen_capture(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let region = match parse_opt_rect(args, "region") {
            Ok(r) => r,
            Err(e) => return (err_outcome("screen_capture", e.to_string()), false, false),
        };
        let som_overlay = match opt_bool_arg(args, "som_overlay") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("screen_capture", e.to_string()), false, false),
        };
        let max_width = match opt_u32_arg(args, "max_width") {
            Ok(Some(w)) if w < 64 => {
                return (
                    err_outcome("screen_capture", "max_width must be >= 64".into()),
                    false,
                    false,
                );
            }
            Ok(v) => v,
            Err(e) => return (err_outcome("screen_capture", e.to_string()), false, false),
        };

        let frame = match self.controller.driver().capture_screen(region) {
            Ok(f) => f,
            Err(e) => return (err_outcome("screen_capture", e.to_string()), false, false),
        };
        let native_width = frame.width;
        let native_height = frame.height;
        let (screen_width, screen_height) = self
            .controller
            .driver()
            .screen_size()
            .unwrap_or((native_width, native_height));
        let origin_x = region.map_or(0, |r| r.x.max(0));
        let origin_y = region.map_or(0, |r| r.y.max(0));

        let screen_hash = frame.sha256_hex();
        if region.is_none() {
            let mut guard = self
                .last_screen_hash
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(screen_hash.clone());
        }

        let boxes = if som_overlay {
            match detect_ui_boxes(&frame, 96) {
                Ok(b) => b,
                Err(e) => return (err_outcome("screen_capture", e.to_string()), false, false),
            }
        } else {
            Vec::new()
        };

        let (mut canvas, draw_boxes) = match max_width {
            Some(mw) if mw > 0 && frame.width > mw => {
                let target_h = (((frame.height as u64) * (mw as u64))
                    / (frame.width as u64).max(1))
                .max(1) as u32;
                let resized = match resize_rgba(&frame, mw, target_h) {
                    Ok(r) => r,
                    Err(e) => return (err_outcome("screen_capture", e.to_string()), false, false),
                };
                let sx = (mw as f64) / (frame.width as f64);
                let sy = (target_h as f64) / (frame.height as f64);
                let scaled = boxes
                    .iter()
                    .map(|b| talon_core::SomBox {
                        id: b.id,
                        bounds: Rect::new(
                            ((b.bounds.x as f64) * sx).round() as i32,
                            ((b.bounds.y as f64) * sy).round() as i32,
                            ((b.bounds.w as f64) * sx).round().max(1.0) as i32,
                            ((b.bounds.h as f64) * sy).round().max(1.0) as i32,
                        ),
                        score: b.score,
                        kind: b.kind,
                        label: b.label.clone(),
                        role: b.role,
                    })
                    .collect();
                (resized, scaled)
            }
            _ => (frame, boxes),
        };

        if som_overlay && !draw_boxes.is_empty() {
            if let Err(e) = render_som(&mut canvas, &draw_boxes) {
                return (err_outcome("screen_capture", e.to_string()), false, false);
            }
        }

        let png = match encode_png(&canvas) {
            Ok(p) => p,
            Err(e) => return (err_outcome("screen_capture", e.to_string()), false, false),
        };
        let b64 = base64_encode(&png);
        let scale_x = if canvas.width > 0 {
            (native_width as f64) / (canvas.width as f64)
        } else {
            1.0
        };
        let scale_y = if canvas.height > 0 {
            (native_height as f64) / (canvas.height as f64)
        } else {
            1.0
        };
        let result = JsonValue::obj([
            ("width", JsonValue::from(canvas.width)),
            ("height", JsonValue::from(canvas.height)),
            ("native_width", JsonValue::from(native_width)),
            ("native_height", JsonValue::from(native_height)),
            ("screen_width", JsonValue::from(screen_width)),
            ("screen_height", JsonValue::from(screen_height)),
            ("scale_x", JsonValue::from(scale_x)),
            ("scale_y", JsonValue::from(scale_y)),
            ("origin_x", JsonValue::from(origin_x)),
            ("origin_y", JsonValue::from(origin_y)),
            ("screen_hash", JsonValue::from(screen_hash.as_str())),
            ("som_overlay", JsonValue::from(som_overlay)),
            ("som_boxes_count", JsonValue::from(draw_boxes.len())),
            ("image_png_base64", JsonValue::from(b64.as_str())),
        ]);

        (
            ToolCallOutcome {
                ok: true,
                tool: "screen_capture".to_string(),
                latency_us: 0,
                result,
                safety: Some(SafetyVerdict::allow("CAPTURE-READONLY", "read-only screen capture")),
                images: vec![McpImageBlock::png(b64)],
                error_message: None,
            },
            false,
            false,
        )
    }

    fn exec_wait_screen_stable(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let timeout_ms = match opt_u64_arg(args, "timeout_ms") {
            Ok(v) => v.unwrap_or(3000).clamp(50, 60_000),
            Err(e) => return (err_outcome("wait_screen_stable", e.to_string()), false, false),
        };
        let stable_ms = match opt_u64_arg(args, "stable_ms") {
            Ok(v) => v.unwrap_or(250).clamp(10, 30_000),
            Err(e) => return (err_outcome("wait_screen_stable", e.to_string()), false, false),
        };
        let poll_ms = match opt_u64_arg(args, "poll_ms") {
            Ok(v) => v.unwrap_or(50).clamp(5, 5_000),
            Err(e) => return (err_outcome("wait_screen_stable", e.to_string()), false, false),
        };
        let min_ssim = match opt_f64_arg(args, "min_ssim") {
            Ok(v) => v.unwrap_or(0.99).clamp(0.0, 1.0),
            Err(e) => return (err_outcome("wait_screen_stable", e.to_string()), false, false),
        };
        let explicit_region = match parse_opt_rect(args, "region") {
            Ok(r) => r,
            Err(e) => return (err_outcome("wait_screen_stable", e.to_string()), false, false),
        };
        let window_id = match opt_u64_arg(args, "window_id") {
            Ok(v) => v,
            Err(e) => return (err_outcome("wait_screen_stable", e.to_string()), false, false),
        };

        let effective_region = if let Some(r) = explicit_region {
            Some(r)
        } else if let Some(wid) = window_id {
            match self.controller.driver().list_windows() {
                Ok(wins) => {
                    let Some(win) = wins.into_iter().find(|w| w.id == wid) else {
                        return (
                            err_outcome(
                                "wait_screen_stable",
                                format!("window_id {} not found for stability region", wid),
                            ),
                            false,
                            false,
                        );
                    };
                    let (sw, sh) = self
                        .controller
                        .driver()
                        .screen_size()
                        .unwrap_or((1920, 1080));
                    let screen_rect = Rect::new(0, 0, sw as i32, sh as i32);
                    win.bounds.intersection(&screen_rect)
                }
                Err(e) => return (err_outcome("wait_screen_stable", e.to_string()), false, false),
            }
        } else {
            None
        };

        let t0 = Instant::now();
        match self.controller.wait_screen_stable_in_region(
            effective_region,
            timeout_ms,
            stable_ms,
            poll_ms,
            min_ssim,
        ) {
            Ok(report) => (
                ToolCallOutcome {
                    ok: true,
                    tool: "wait_screen_stable".to_string(),
                    latency_us: 0,
                    result: JsonValue::obj([
                        ("stable", JsonValue::from(true)),
                        ("diff", report.diff.to_json()),
                        ("elapsed_ms", JsonValue::from(t0.elapsed().as_millis() as u64)),
                        ("reset_count", JsonValue::from(report.reset_count)),
                        (
                            "max_consecutive_stable_ms",
                            JsonValue::from(report.max_consecutive_stable_ms),
                        ),
                        (
                            "last_diff_rect",
                            match report.last_unstable_rect {
                                Some(r) => r.to_json(),
                                None => JsonValue::Null,
                            },
                        ),
                        (
                            "region",
                            match report.region {
                                Some(r) => r.to_json(),
                                None => JsonValue::Null,
                            },
                        ),
                    ]),
                    safety: Some(SafetyVerdict::allow("STABLE-WAIT", "read-only visual stability check")),
                    images: Vec::new(),
                    error_message: None,
                },
                false,
                false,
            ),
            Err(e) => (err_outcome("wait_screen_stable", e.to_string()), false, false),
        }
    }

    fn exec_find_template(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let tpl_b64 = match opt_str_arg(args, "template_png_base64") {
            Ok(v) => v,
            Err(e) => return (err_outcome("find_template", e.to_string()), false, false),
        };
        let query = match opt_str_arg(args, "query") {
            Ok(v) => v,
            Err(e) => return (err_outcome("find_template", e.to_string()), false, false),
        };
        let threshold = match opt_f64_arg(args, "threshold") {
            Ok(v) => v.unwrap_or(0.85).clamp(0.0, 1.0),
            Err(e) => return (err_outcome("find_template", e.to_string()), false, false),
        };
        let region = match parse_opt_rect(args, "region") {
            Ok(r) => r,
            Err(e) => return (err_outcome("find_template", e.to_string()), false, false),
        };

        if let Some(b64) = tpl_b64 {
            let bytes = match base64_decode(b64) {
                Ok(b) => b,
                Err(e) => return (err_outcome("find_template", e.to_string()), false, false),
            };
            let tpl = match decode_png(&bytes) {
                Ok(f) => f,
                Err(e) => return (err_outcome("find_template", e.to_string()), false, false),
            };
            let frame = match self.controller.driver().capture_screen(region) {
                Ok(f) => f,
                Err(e) => return (err_outcome("find_template", e.to_string()), false, false),
            };
            let m = match match_template(&frame, &tpl, threshold) {
                Ok(res) => res,
                Err(e) => return (err_outcome("find_template", e.to_string()), false, false),
            };
            let offset_x = region.map_or(0, |r| r.x.max(0));
            let offset_y = region.map_or(0, |r| r.y.max(0));
            let abs_x = m.x + offset_x;
            let abs_y = m.y + offset_y;
            let center = Point::new(abs_x + (tpl.width as i32) / 2, abs_y + (tpl.height as i32) / 2);

            return (
                ToolCallOutcome {
                    ok: true,
                    tool: "find_template".to_string(),
                    latency_us: 0,
                    result: JsonValue::obj([
                        ("mode", JsonValue::from("pixel_template")),
                        ("found", JsonValue::from(m.found)),
                        ("x", JsonValue::from(abs_x)),
                        ("y", JsonValue::from(abs_y)),
                        ("width", JsonValue::from(tpl.width)),
                        ("height", JsonValue::from(tpl.height)),
                        ("center", center.to_json()),
                        ("score", JsonValue::from(m.score)),
                    ]),
                    safety: Some(SafetyVerdict::allow("FIND-TEMPLATE", "read-only visual template matching")),
                    images: Vec::new(),
                    error_message: None,
                },
                false,
                false,
            );
        }

        if let Some(q) = query {
            let matched = match self.find_ui_node_by_query(q) {
                Ok(found) => found,
                Err(e) => return (err_outcome("find_template", e.to_string()), false, false),
            };

            let result = match matched {
                Some((n, _siblings)) => {
                    let center = n.bounds.center();
                    JsonValue::obj([
                        ("mode", JsonValue::from("semantic_label")),
                        ("found", JsonValue::from(true)),
                        ("som_id", JsonValue::from(n.som_id)),
                        ("node_id", JsonValue::from(n.node_id.as_str())),
                        ("name", JsonValue::from(n.name.as_str())),
                        ("role", n.role.to_json()),
                        ("bounds", n.bounds.to_json()),
                        ("x", JsonValue::from(center.x)),
                        ("y", JsonValue::from(center.y)),
                        ("center", center.to_json()),
                        ("score", JsonValue::from(1.0)),
                    ])
                }
                None => JsonValue::obj([
                    ("mode", JsonValue::from("semantic_label")),
                    ("found", JsonValue::from(false)),
                    ("query", JsonValue::from(q)),
                    ("score", JsonValue::from(0.0)),
                ]),
            };

            return (
                ToolCallOutcome {
                    ok: true,
                    tool: "find_template".to_string(),
                    latency_us: 0,
                    result,
                    safety: Some(SafetyVerdict::allow("FIND-TEMPLATE", "read-only semantic element search")),
                    images: Vec::new(),
                    error_message: None,
                },
                false,
                false,
            );
        }

        (
            err_outcome(
                "find_template",
                "provide either 'template_png_base64' or 'query'".into(),
            ),
            false,
            false,
        )
    }

    fn exec_mouse_move(
        &self,
        args: &JsonValue,
        active_window: Option<&WindowInfo>,
    ) -> (ToolCallOutcome, bool, bool) {
        let x = match req_i32_arg(args, "x") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_move", e.to_string()), false, false),
        };
        let y = match req_i32_arg(args, "y") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_move", e.to_string()), false, false),
        };
        let instant = match opt_bool_arg(args, "instant") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("mouse_move", e.to_string()), false, false),
        };
        let duration_ms = match opt_u64_arg(args, "duration_ms") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_move", e.to_string()), false, false),
        };
        let steps = match opt_u32_arg(args, "steps") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_move", e.to_string()), false, false),
        };

        // Pre-action Kill-Switch & Human Takeover check.
        if let Some(verdict) = self.precheck_kill_switch_and_focus(active_window, true) {
            return (blocked_outcome("mouse_move", verdict), false, false);
        }

        let cfg = build_trajectory_cfg(instant, duration_ms, steps);
        let target = Point::new(x, y);
        let step_guard = self.make_motion_guard();

        match self.controller.move_mouse_human(target, cfg, step_guard) {
            Ok(visited) => {
                if let Ok(pos) = self.controller.driver().get_cursor_position() {
                    self.firewall.record_agent_cursor(pos, now_unix_ms());
                }
                let final_pt = visited.last().copied().unwrap_or(target);
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "mouse_move".to_string(),
                        latency_us: 0,
                        result: JsonValue::obj([
                            ("moved", JsonValue::from(true)),
                            ("x", JsonValue::from(final_pt.x)),
                            ("y", JsonValue::from(final_pt.y)),
                            ("waypoints_visited", JsonValue::from(visited.len())),
                            ("instant", JsonValue::from(instant)),
                        ]),
                        safety: Some(SafetyVerdict::allow("MOUSE-MOVE", "humanized trajectory completed safely")),
                        images: Vec::new(),
                        error_message: None,
                    },
                    false,
                    false,
                )
            }
            Err(TalonError::SafetyBlocked { rule_id, reason }) => {
                let verdict = SafetyVerdict::block(
                    rule_id,
                    reason,
                    vec!["Human Takeover Kill-Switch tripped mid-flight; reset before resuming.".into()],
                );
                (blocked_outcome("mouse_move", verdict), false, false)
            }
            Err(e) => (err_outcome("mouse_move", e.to_string()), false, false),
        }
    }

    fn exec_mouse_click(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let som_id = match opt_u32_arg(args, "som_id") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
        };
        let x_opt = match opt_i32_arg(args, "x") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
        };
        let y_opt = match opt_i32_arg(args, "y") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
        };
        let button = match opt_str_arg(args, "button") {
            Ok(Some(s)) => match MouseButton::from_str_name(s) {
                Ok(b) => b,
                Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
            },
            Ok(None) => MouseButton::Left,
            Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
        };
        let double_click = match opt_bool_arg(args, "double_click") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
        };
        let instant = match opt_bool_arg(args, "instant") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
        };
        let requested_snapshot_id = match opt_str_arg(args, "snapshot_id") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
        };

        // For `som_id` clicks, strictly bind against the cached snapshot from `desktop_inspect`
        // rather than silently re-indexing a fresh snapshot and clicking a completely different
        // element! Verify snapshot_id, active window ID+title, TTL, AND live visual continuity
        // (sub-2ms 320x180 thumbnail SSIM/changed_ratio check) before clicking.
        const SNAPSHOT_CACHE_TTL_MS: u64 = 60_000;
        const STALE_MIN_SSIM: f64 = 0.92;
        const STALE_MAX_CHANGED_RATIO: f64 = 0.08;
        let live_active_win = self.controller.driver().active_window().ok().flatten();

        let current_snapshot_id = self
            .last_snapshot_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        if let (Some(req_id), Some(cur_id)) = (requested_snapshot_id, current_snapshot_id.as_deref())
        {
            if req_id != cur_id {
                return (
                    err_outcome(
                        "mouse_click",
                        format!(
                            "stale snapshot_id '{}' (current is '{}'); re-run desktop_inspect before clicking by som_id",
                            req_id, cur_id
                        ),
                    ),
                    false,
                    false,
                );
            }
        }

        let (active_win_for_req, target_pt, target_node, siblings, resolved_som_id, used_snapshot_id) =
            if let Some(sid) = som_id {
                let now_ms = now_unix_ms();
                let existing_opt = self
                    .last_snapshot
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();

                let (snap, used_id) = match existing_opt {
                    Some(s) => {
                        let same_win_id = s.active_window.as_ref().map(|w| w.id)
                            == live_active_win.as_ref().map(|w| w.id);
                        let same_win_title = s.active_window.as_ref().map(|w| w.title.as_str())
                            == live_active_win.as_ref().map(|w| w.title.as_str());
                        let fresh = now_ms.saturating_sub(s.captured_at_ms) <= SNAPSHOT_CACHE_TTL_MS;
                        if !same_win_id || !same_win_title {
                            return (
                                err_outcome(
                                    "mouse_click",
                                    format!(
                                        "som_id {} is stale because the active window changed since desktop_inspect (snapshot {:?}: '{}' -> '{}'); re-run desktop_inspect or use click_element(query)",
                                        sid,
                                        current_snapshot_id,
                                        s.active_window.as_ref().map_or("<none>", |w| w.title.as_str()),
                                        live_active_win.as_ref().map_or("<none>", |w| w.title.as_str()),
                                    ),
                                ),
                                false,
                                false,
                            );
                        }
                        if !fresh {
                            return (
                                err_outcome(
                                    "mouse_click",
                                    format!(
                                        "som_id {} expired (> {}s since desktop_inspect); re-run desktop_inspect or use click_element(query)",
                                        sid,
                                        SNAPSHOT_CACHE_TTL_MS / 1000
                                    ),
                                ),
                                false,
                                false,
                            );
                        }
                        // Live visual continuity check (detects SPA/page navigations even when the
                        // window HWND and title stay identical, while tolerating blinking cursors/clocks).
                        if let Some(ref ref_thumb) = s.screen_thumb {
                            if let Ok(live_frame) = self.controller.driver().capture_screen(None) {
                                if let Ok(live_thumb) =
                                    resize_rgba(&live_frame, ref_thumb.width, ref_thumb.height)
                                {
                                    if let Ok(diff) = frame_diff(ref_thumb, &live_thumb, 4) {
                                        if diff.ssim < STALE_MIN_SSIM
                                            || diff.changed_ratio > STALE_MAX_CHANGED_RATIO
                                        {
                                            return (
                                                err_outcome(
                                                    "mouse_click",
                                                    format!(
                                                        "som_id {} from snapshot {:?} is stale because the screen changed significantly (ssim={:.4}, changed_ratio={:.4}); re-run desktop_inspect or use click_element(query)",
                                                        sid,
                                                        current_snapshot_id,
                                                        diff.ssim,
                                                        diff.changed_ratio
                                                    ),
                                                ),
                                                false,
                                                false,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        (s, current_snapshot_id.clone())
                    }
                    None => {
                        // No prior desktop_inspect exists yet: take one initial snapshot so standalone
                        // callers/tests that pass som_id directly still work deterministically.
                        match self.controller.hybrid_inspect(false, None) {
                            Ok(s) => {
                                let snap_seq =
                                    self.snapshot_seq.fetch_add(1, Ordering::Relaxed) + 1;
                                let new_id = format!("snap-{}", snap_seq);
                                *self.last_snapshot.write().unwrap_or_else(|e| e.into_inner()) =
                                    Some(s.clone());
                                *self
                                    .last_snapshot_id
                                    .write()
                                    .unwrap_or_else(|e| e.into_inner()) = Some(new_id.clone());
                                (s, Some(new_id))
                            }
                            Err(e) => {
                                return (err_outcome("mouse_click", e.to_string()), false, false)
                            }
                        }
                    }
                };

                if let Some((node, sibs)) = find_node_and_siblings_by_som_id(&snap.ui_tree, sid) {
                    let pt = node.bounds.center();
                    (snap.active_window, pt, Some(node), sibs, Some(sid), used_id)
                } else if let Some(box_item) = snap.find_som_box(sid) {
                    let pt = box_item.bounds.center();
                    (
                        snap.active_window,
                        pt,
                        None,
                        Vec::new(),
                        Some(sid),
                        used_id,
                    )
                } else {
                    return (
                        err_outcome(
                            "mouse_click",
                            format!(
                                "som_id {} not found in current desktop snapshot (run desktop_inspect first)",
                                sid
                            ),
                        ),
                        false,
                        false,
                    );
                }
            } else if let (Some(x), Some(y)) = (x_opt, y_opt) {
                // Fast zero-screenshot UIA-only lookup (saves ~14MB capture + SHA-256 + resize
                // on every coordinate click while keeping full UI-guard target/sibling accuracy).
                let (win, ui_tree) = match self.inspect_uia_lightweight() {
                    Ok(v) => v,
                    Err(e) => return (err_outcome("mouse_click", e.to_string()), false, false),
                };
                let pt = Point::new(x, y);
                let (node, sibs) = hit_test_node_and_siblings(&ui_tree, pt);
                (win, pt, node, sibs, None, None)
            } else {
                return (
                    err_outcome(
                        "mouse_click",
                        "provide either 'som_id' or both 'x' and 'y' coordinates".into(),
                    ),
                    false,
                    false,
                );
            };

        let action_kind = if double_click {
            UiActionKind::DoubleClick
        } else if button == MouseButton::Right {
            UiActionKind::RightClick
        } else {
            UiActionKind::Click
        };

        let mut req = UiActionRequest::new(action_kind).with_sibling_labels(siblings);
        if let Some(ref node) = target_node {
            req = req.with_target(node.clone());
        }
        if let Some(ref win) = active_win_for_req {
            req = req.with_window(win.clone());
        }

        let actual_cursor = self.controller.driver().get_cursor_position().ok();
        let verdict = self
            .firewall
            .check_ui_action(&req, actual_cursor, confirmation_token);
        if !verdict.allowed {
            return (blocked_outcome("mouse_click", verdict), false, false);
        }

        let highlight_box = target_node
            .as_ref()
            .map(|n| n.bounds)
            .unwrap_or_else(|| Rect::new(target_pt.x - 14, target_pt.y - 14, 28, 28));
        self.controller.driver().highlight_rect(highlight_box, 360);

        let cfg = build_trajectory_cfg(instant, None, None);
        let step_guard = self.make_motion_guard();
        let click_res = if double_click {
            self.controller
                .double_click_at(target_pt, button, cfg, step_guard)
        } else {
            self.controller
                .click_at(target_pt, button, cfg, step_guard)
        };

        match click_res {
            Ok(()) => {
                if let Ok(pos) = self.controller.driver().get_cursor_position() {
                    self.firewall.record_agent_cursor(pos, now_unix_ms());
                }
                let result = JsonValue::obj([
                    ("clicked", JsonValue::from(true)),
                    ("x", JsonValue::from(target_pt.x)),
                    ("y", JsonValue::from(target_pt.y)),
                    ("som_id", JsonValue::from(resolved_som_id)),
                    ("snapshot_id", JsonValue::from(used_snapshot_id)),
                    ("button", button.to_json()),
                    ("double_click", JsonValue::from(double_click)),
                    (
                        "target_name",
                        JsonValue::from(target_node.as_ref().map(|n| n.name.clone())),
                    ),
                    (
                        "target_role",
                        match target_node.as_ref() {
                            Some(n) => n.role.to_json(),
                            None => JsonValue::Null,
                        },
                    ),
                ]);
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "mouse_click".to_string(),
                        latency_us: 0,
                        result,
                        safety: Some(verdict),
                        images: Vec::new(),
                        error_message: None,
                    },
                    true,
                    false,
                )
            }
            Err(TalonError::SafetyBlocked { rule_id, reason }) => {
                let v = SafetyVerdict::block(
                    rule_id,
                    reason,
                    vec!["Click aborted mid-flight by Human Takeover Kill-Switch.".into()],
                );
                (blocked_outcome("mouse_click", v), false, false)
            }
            Err(e) => (err_outcome("mouse_click", e.to_string()), false, false),
        }
    }

    fn exec_mouse_drag(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let x1 = match opt_i32_arg(args, "x1").and_then(|v| match v {
            Some(n) => Ok(n),
            None => req_i32_arg(args, "from_x"),
        }) {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_drag", e.to_string()), false, false),
        };
        let y1 = match opt_i32_arg(args, "y1").and_then(|v| match v {
            Some(n) => Ok(n),
            None => req_i32_arg(args, "from_y"),
        }) {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_drag", e.to_string()), false, false),
        };
        let x2 = match opt_i32_arg(args, "x2").and_then(|v| match v {
            Some(n) => Ok(n),
            None => req_i32_arg(args, "to_x"),
        }) {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_drag", e.to_string()), false, false),
        };
        let y2 = match opt_i32_arg(args, "y2").and_then(|v| match v {
            Some(n) => Ok(n),
            None => req_i32_arg(args, "to_y"),
        }) {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_drag", e.to_string()), false, false),
        };
        let button = match opt_str_arg(args, "button") {
            Ok(Some(s)) => match MouseButton::from_str_name(s) {
                Ok(b) => b,
                Err(e) => return (err_outcome("mouse_drag", e.to_string()), false, false),
            },
            Ok(None) => MouseButton::Left,
            Err(e) => return (err_outcome("mouse_drag", e.to_string()), false, false),
        };
        let instant = match opt_bool_arg(args, "instant") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("mouse_drag", e.to_string()), false, false),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_drag", e.to_string()), false, false),
        };

        let from = Point::new(x1, y1);
        let to = Point::new(x2, y2);

        let snap = match self.controller.hybrid_inspect(false, None) {
            Ok(s) => s,
            Err(e) => return (err_outcome("mouse_drag", e.to_string()), false, false),
        };
        let (target_node, siblings) = hit_test_node_and_siblings(&snap.ui_tree, from);
        let mut req = UiActionRequest::new(UiActionKind::Drag).with_sibling_labels(siblings);
        if let Some(node) = target_node {
            req = req.with_target(node);
        }
        if let Some(win) = snap.active_window {
            req = req.with_window(win);
        }

        let actual_cursor = self.controller.driver().get_cursor_position().ok();
        let verdict = self
            .firewall
            .check_ui_action(&req, actual_cursor, confirmation_token);
        if !verdict.allowed {
            return (blocked_outcome("mouse_drag", verdict), false, false);
        }

        let cfg = build_trajectory_cfg(instant, None, None);
        let step_guard = self.make_motion_guard();
        match self.controller.drag_between(from, to, button, cfg, step_guard) {
            Ok(()) => {
                if let Ok(pos) = self.controller.driver().get_cursor_position() {
                    self.firewall.record_agent_cursor(pos, now_unix_ms());
                }
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "mouse_drag".to_string(),
                        latency_us: 0,
                        result: JsonValue::obj([
                            ("dragged", JsonValue::from(true)),
                            ("from", from.to_json()),
                            ("to", to.to_json()),
                            ("button", button.to_json()),
                        ]),
                        safety: Some(verdict),
                        images: Vec::new(),
                        error_message: None,
                    },
                    true,
                    false,
                )
            }
            Err(TalonError::SafetyBlocked { rule_id, reason }) => {
                let v = SafetyVerdict::block(
                    rule_id,
                    reason,
                    vec!["Drag aborted mid-flight by Kill-Switch; mouse button released safely.".into()],
                );
                (blocked_outcome("mouse_drag", v), false, false)
            }
            Err(e) => (err_outcome("mouse_drag", e.to_string()), false, false),
        }
    }

    fn exec_mouse_scroll(
        &self,
        args: &JsonValue,
        active_window: Option<&WindowInfo>,
    ) -> (ToolCallOutcome, bool, bool) {
        let dir = match opt_str_arg(args, "direction") {
            Ok(Some(s)) => match ScrollDirection::from_str_name(s) {
                Ok(d) => d,
                Err(e) => return (err_outcome("mouse_scroll", e.to_string()), false, false),
            },
            Ok(None) => ScrollDirection::Down,
            Err(e) => return (err_outcome("mouse_scroll", e.to_string()), false, false),
        };
        let clicks = match opt_u32_arg(args, "clicks") {
            Ok(Some(c)) => c.clamp(1, 50),
            Ok(None) => match opt_u32_arg(args, "amount") {
                Ok(Some(a)) => a.clamp(1, 50),
                Ok(None) => 3,
                Err(e) => return (err_outcome("mouse_scroll", e.to_string()), false, false),
            },
            Err(e) => return (err_outcome("mouse_scroll", e.to_string()), false, false),
        };
        let x_opt = match opt_i32_arg(args, "x") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_scroll", e.to_string()), false, false),
        };
        let y_opt = match opt_i32_arg(args, "y") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_scroll", e.to_string()), false, false),
        };
        let instant = match opt_bool_arg(args, "instant") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("mouse_scroll", e.to_string()), false, false),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("mouse_scroll", e.to_string()), false, false),
        };

        // Check Focus-Lock & Kill-Switch first, then run UiActionKind::Scroll through firewall.
        if let Some(v) = self.precheck_kill_switch_and_focus(active_window, true) {
            return (blocked_outcome("mouse_scroll", v), false, false);
        }

        let mut req = UiActionRequest::new(UiActionKind::Scroll);
        if let Some(win) = active_window {
            req = req.with_window(win.clone());
        }
        let actual_cursor = self.controller.driver().get_cursor_position().ok();
        let verdict = self
            .firewall
            .check_ui_action(&req, actual_cursor, confirmation_token);
        if !verdict.allowed {
            return (blocked_outcome("mouse_scroll", verdict), false, false);
        }

        if let (Some(x), Some(y)) = (x_opt, y_opt) {
            let cfg = build_trajectory_cfg(instant, None, None);
            let step_guard = self.make_motion_guard();
            if let Err(e) = self
                .controller
                .move_mouse_human(Point::new(x, y), cfg, step_guard)
            {
                return match e {
                    TalonError::SafetyBlocked { rule_id, reason } => (
                        blocked_outcome(
                            "mouse_scroll",
                            SafetyVerdict::block(rule_id, reason, Vec::new()),
                        ),
                        false,
                        false,
                    ),
                    other => (err_outcome("mouse_scroll", other.to_string()), false, false),
                };
            }
            if let Ok(pos) = self.controller.driver().get_cursor_position() {
                self.firewall.record_agent_cursor(pos, now_unix_ms());
            }
        }

        match self.controller.driver().mouse_scroll(dir, clicks) {
            Ok(()) => {
                let cursor = self
                    .controller
                    .driver()
                    .get_cursor_position()
                    .unwrap_or_default();
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "mouse_scroll".to_string(),
                        latency_us: 0,
                        result: JsonValue::obj([
                            ("scrolled", JsonValue::from(true)),
                            ("direction", dir.to_json()),
                            ("clicks", JsonValue::from(clicks)),
                            ("cursor", cursor.to_json()),
                        ]),
                        safety: Some(verdict),
                        images: Vec::new(),
                        error_message: None,
                    },
                    true,
                    false,
                )
            }
            Err(e) => (err_outcome("mouse_scroll", e.to_string()), false, false),
        }
    }

    fn exec_keyboard_type(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let text = match req_str_arg(args, "text") {
            Ok(v) => v,
            Err(e) => return (err_outcome("keyboard_type", e.to_string()), false, false),
        };
        let som_id = match opt_u32_arg(args, "som_id") {
            Ok(v) => v,
            Err(e) => return (err_outcome("keyboard_type", e.to_string()), false, false),
        };
        let press_enter = match opt_bool_arg(args, "press_enter") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("keyboard_type", e.to_string()), false, false),
        };
        let press_tab = match opt_bool_arg(args, "press_tab") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("keyboard_type", e.to_string()), false, false),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("keyboard_type", e.to_string()), false, false),
        };

        // Fast zero-screenshot UIA inspection (eliminates ~450ms of unnecessary 2K screenshot
        // capture + SHA-256 + resize per typed string while keeping 100% identical safety checks).
        let (active_window, ui_tree) = if som_id.is_some() {
            let cached = self
                .last_snapshot
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            match cached {
                Some(s) => (
                    self.controller.driver().active_window().ok().flatten().or(s.active_window),
                    s.ui_tree,
                ),
                None => match self.inspect_uia_lightweight() {
                    Ok(v) => v,
                    Err(e) => return (err_outcome("keyboard_type", e.to_string()), false, false),
                },
            }
        } else {
            match self.inspect_uia_lightweight() {
                Ok(v) => v,
                Err(e) => return (err_outcome("keyboard_type", e.to_string()), false, false),
            }
        };

        let (target_node, siblings) = if let Some(sid) = som_id {
            match find_node_and_siblings_by_som_id(&ui_tree, sid) {
                Some((n, sibs)) => (Some(n), sibs),
                None => (None, Vec::new()),
            }
        } else {
            find_focused_node_and_siblings(&ui_tree)
        };

        let focused_editable = target_node.as_ref().is_some_and(|n| {
            matches!(
                n.role,
                UiRole::TextField | UiRole::PasswordField | UiRole::Unknown
            )
        });
        let focus_warning: Option<String> = match target_node.as_ref() {
            None => Some(
                "no focused editable UI element detected; verify the text field is focused if text did not appear"
                    .to_string(),
            ),
            Some(n) if !focused_editable => Some(format!(
                "focused element '{}' has role '{}' (may not accept text input)",
                n.name,
                n.role.as_str()
            )),
            _ => None,
        };

        let is_sensitive_target = target_node
            .as_ref()
            .is_some_and(|n| n.sensitive || n.role == UiRole::PasswordField)
            || contains_sensitive_secret_material(text);

        // Include trailing Enter/Tab in the evaluated text so `text=""` + `press_enter=true`
        // cannot bypass focused dangerous button activation checks in UiGuard.
        let mut evaluated_text = text.to_string();
        if press_tab {
            evaluated_text.push('\t');
        }
        if press_enter {
            evaluated_text.push('\n');
        }

        let mut req = UiActionRequest::new(UiActionKind::TypeText)
            .with_text(evaluated_text)
            .with_sibling_labels(siblings);
        if let Some(ref node) = target_node {
            req = req.with_target(node.clone());
        }
        if let Some(ref win) = active_window {
            req = req.with_window(win.clone());
        }

        let actual_cursor = self.controller.driver().get_cursor_position().ok();
        let verdict = self
            .firewall
            .check_ui_action(&req, actual_cursor, confirmation_token);
        let should_redact = is_sensitive_target || verdict.rule_id.starts_with("UI-SECRET-");
        if !verdict.allowed {
            return (
                blocked_outcome("keyboard_type", verdict),
                false,
                should_redact,
            );
        }

        match self.controller.driver().type_text(text) {
            Ok(()) => {
                if press_tab {
                    thread::sleep(Duration::from_millis(20));
                    if let Err(e) = self
                        .controller
                        .driver()
                        .press_hotkey(&["tab".to_string()])
                    {
                        return (
                            err_outcome("keyboard_type", format!("text typed, but press_tab failed: {e}")),
                            true,
                            should_redact,
                        );
                    }
                }
                if press_enter {
                    thread::sleep(Duration::from_millis(20));
                    if let Err(e) = self
                        .controller
                        .driver()
                        .press_hotkey(&["return".to_string()])
                    {
                        return (
                            err_outcome("keyboard_type", format!("text typed, but press_enter failed: {e}")),
                            true,
                            should_redact,
                        );
                    }
                }
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "keyboard_type".to_string(),
                        latency_us: 0,
                        result: JsonValue::obj([
                            ("typed", JsonValue::from(true)),
                            ("chars", JsonValue::from(text.chars().count())),
                            ("pressed_enter", JsonValue::from(press_enter)),
                            ("pressed_tab", JsonValue::from(press_tab)),
                            (
                                "target_name",
                                JsonValue::from(target_node.as_ref().map(|n| n.name.clone())),
                            ),
                            (
                                "target_role",
                                match target_node.as_ref() {
                                    Some(n) => n.role.to_json(),
                                    None => JsonValue::Null,
                                },
                            ),
                            ("focused_editable", JsonValue::from(focused_editable)),
                            ("warning", JsonValue::from(focus_warning)),
                            ("redacted", JsonValue::from(should_redact)),
                        ]),
                        safety: Some(verdict),
                        images: Vec::new(),
                        error_message: None,
                    },
                    true,
                    should_redact,
                )
            }
            Err(e) => (
                err_outcome("keyboard_type", e.to_string()),
                false,
                should_redact,
            ),
        }
    }

    fn exec_keyboard_hotkey(
        &self,
        args: &JsonValue,
        active_window: Option<&WindowInfo>,
    ) -> (ToolCallOutcome, bool, bool) {
        let keys = match opt_str_list_arg(args, "keys") {
            Ok(Some(list)) if !list.is_empty() => list,
            Ok(Some(_)) => {
                return (
                    err_outcome("keyboard_hotkey", "'keys' must not be empty".into()),
                    false,
                    false,
                );
            }
            Ok(None) => match opt_str_arg(args, "hotkey") {
                Ok(Some(hk)) if !hk.trim().is_empty() => hk
                    .split('+')
                    .map(|k| k.trim().to_string())
                    .filter(|k| !k.is_empty())
                    .collect(),
                _ => {
                    return (
                        err_outcome(
                            "keyboard_hotkey",
                            "missing required non-empty array parameter 'keys'".into(),
                        ),
                        false,
                        false,
                    );
                }
            },
            Err(e) => return (err_outcome("keyboard_hotkey", e.to_string()), false, false),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("keyboard_hotkey", e.to_string()), false, false),
        };

        let hotkey_str = keys.join("+");
        // Inspect the currently focused UI element + nearby siblings so hotkeys like
        // Return/Space activating a dangerous focused button are evaluated by UiGuard.
        let (inspected_win, focused_node, siblings) = match self.inspect_uia_lightweight() {
            Ok((win, tree)) => {
                let (node, sibs) = find_focused_node_and_siblings(&tree);
                (win, node, sibs)
            }
            Err(_) => (None, None, Vec::new()),
        };

        let mut req = UiActionRequest::new(UiActionKind::Hotkey)
            .with_hotkey(&hotkey_str)
            .with_sibling_labels(siblings);
        if let Some(node) = focused_node {
            req = req.with_target(node);
        }
        if let Some(win) = inspected_win.or_else(|| active_window.cloned()) {
            req = req.with_window(win);
        }

        let actual_cursor = self.controller.driver().get_cursor_position().ok();
        let verdict = self
            .firewall
            .check_ui_action(&req, actual_cursor, confirmation_token);
        if !verdict.allowed {
            return (blocked_outcome("keyboard_hotkey", verdict), false, false);
        }

        match self.controller.driver().press_hotkey(&keys) {
            Ok(()) => (
                ToolCallOutcome {
                    ok: true,
                    tool: "keyboard_hotkey".to_string(),
                    latency_us: 0,
                    result: JsonValue::obj([
                        ("pressed", JsonValue::from(true)),
                        ("hotkey", JsonValue::from(hotkey_str.as_str())),
                        (
                            "keys",
                            JsonValue::arr(keys.iter().map(|k| JsonValue::from(k.as_str()))),
                        ),
                    ]),
                    safety: Some(verdict),
                    images: Vec::new(),
                    error_message: None,
                },
                true,
                false,
            ),
            Err(e) => (err_outcome("keyboard_hotkey", e.to_string()), false, false),
        }
    }

    fn exec_window_list(&self) -> (ToolCallOutcome, bool, bool) {
        let windows = match self.controller.driver().list_windows() {
            Ok(w) => w,
            Err(e) => return (err_outcome("window_list", e.to_string()), false, false),
        };
        let active_id = self
            .controller
            .driver()
            .active_window()
            .ok()
            .flatten()
            .map(|w| w.id);
        let locked = self.firewall.locked_window().map(|l| l.to_json());

        (
            ToolCallOutcome {
                ok: true,
                tool: "window_list".to_string(),
                latency_us: 0,
                result: JsonValue::obj([
                    ("count", JsonValue::from(windows.len())),
                    ("active_window_id", JsonValue::from(active_id)),
                    ("focus_lock", locked.unwrap_or(JsonValue::Null)),
                    (
                        "windows",
                        JsonValue::arr(windows.iter().map(WindowInfo::to_json)),
                    ),
                ]),
                safety: Some(SafetyVerdict::allow("WINDOW-LIST", "read-only window enumeration")),
                images: Vec::new(),
                error_message: None,
            },
            false,
            false,
        )
    }

    fn exec_window_focus(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let win_id = match opt_u64_arg(args, "window_id").and_then(|v| match v {
            Some(id) => Ok(Some(id)),
            None => opt_u64_arg(args, "id"),
        }) {
            Ok(v) => v,
            Err(e) => return (err_outcome("window_focus", e.to_string()), false, false),
        };
        let title_q = match opt_str_arg(args, "title") {
            Ok(v) => v,
            Err(e) => return (err_outcome("window_focus", e.to_string()), false, false),
        };
        let update_lock = match opt_bool_arg(args, "update_lock") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("window_focus", e.to_string()), false, false),
        };

        if let Some(v) = self.precheck_kill_switch_and_focus(None, false) {
            return (blocked_outcome("window_focus", v), false, false);
        }

        let windows = match self.controller.driver().list_windows() {
            Ok(w) => w,
            Err(e) => return (err_outcome("window_focus", e.to_string()), false, false),
        };

        let target = if let Some(id) = win_id {
            windows.into_iter().find(|w| w.id == id)
        } else if let Some(q) = title_q {
            let needle = normalize_bilingual_text(q);
            let needle_ascii = q.trim().to_ascii_lowercase();
            windows.into_iter().find(|w| {
                normalize_bilingual_text(&w.title).contains(&needle)
                    || w.app_class.to_ascii_lowercase().contains(&needle_ascii)
            })
        } else {
            return (
                err_outcome(
                    "window_focus",
                    "provide either 'window_id' or 'title' substring".into(),
                ),
                false,
                false,
            );
        };

        let Some(win) = target else {
            return (
                err_outcome("window_focus", "matching window not found".into()),
                false,
                false,
            );
        };

        if let Err(e) = self.controller.driver().focus_window(win.id) {
            return (err_outcome("window_focus", e.to_string()), false, false);
        }
        if update_lock && self.firewall.locked_window().is_some() {
            if let Err(err) = self.firewall.lock_window_agent(&win) {
                let v = SafetyVerdict::block(
                    "FOCUS-LOCK-OPERATOR-ONLY",
                    err,
                    vec!["Release the operator Focus-Lock from the Control Center before retargeting.".into()],
                );
                return (blocked_outcome("window_focus", v), true, false);
            }
        }

        (
            ToolCallOutcome {
                ok: true,
                tool: "window_focus".to_string(),
                latency_us: 0,
                result: JsonValue::obj([
                    ("focused", JsonValue::from(true)),
                    ("window", win.to_json()),
                ]),
                safety: Some(SafetyVerdict::allow("WINDOW-FOCUS", "window focused cleanly")),
                images: Vec::new(),
                error_message: None,
            },
            true,
            false,
        )
    }

    fn exec_window_close(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let win_id = match opt_u64_arg(args, "window_id").and_then(|v| match v {
            Some(id) => Ok(Some(id)),
            None => opt_u64_arg(args, "id"),
        }) {
            Ok(v) => v,
            Err(e) => return (err_outcome("window_close", e.to_string()), false, false),
        };
        let title_q = match opt_str_arg(args, "title") {
            Ok(v) => v,
            Err(e) => return (err_outcome("window_close", e.to_string()), false, false),
        };

        if let Some(v) = self.precheck_kill_switch_and_focus(None, false) {
            return (blocked_outcome("window_close", v), false, false);
        }
        if self.firewall.policy_mode() == PolicyMode::StrictReadOnly {
            let v = SafetyVerdict::block(
                "READONLY-WINDOW-CLOSE",
                "window_close is blocked in StrictReadOnly policy mode",
                vec!["Switch policy mode to SeniorGuard to allow closing windows.".into()],
            );
            return (blocked_outcome("window_close", v), false, false);
        }

        let windows = match self.controller.driver().list_windows() {
            Ok(w) => w,
            Err(e) => return (err_outcome("window_close", e.to_string()), false, false),
        };

        let target = if let Some(id) = win_id {
            windows.into_iter().find(|w| w.id == id)
        } else if let Some(q) = title_q {
            let ql = q.to_ascii_lowercase();
            windows.into_iter().find(|w| {
                w.title.to_ascii_lowercase().contains(&ql)
                    || w.app_class.to_ascii_lowercase().contains(&ql)
            })
        } else {
            return (
                err_outcome(
                    "window_close",
                    "provide either 'window_id' or 'title' substring".into(),
                ),
                false,
                false,
            );
        };

        let Some(win) = target else {
            return (
                err_outcome("window_close", "matching window not found".into()),
                false,
                false,
            );
        };

        // Block closing a window pinned by an operator Focus-Lock.
        if self.firewall.is_focus_operator_locked()
            && self
                .firewall
                .locked_window()
                .is_some_and(|lw| lw.id == win.id)
        {
            let v = SafetyVerdict::block(
                "FOCUS-LOCK-OPERATOR-ONLY",
                "cannot close a window pinned by an operator Focus-Lock",
                vec!["Unlock the window from the Control Center first.".into()],
            );
            return (blocked_outcome("window_close", v), false, false);
        }

        if let Err(e) = self.controller.driver().close_window(win.id) {
            return (err_outcome("window_close", e.to_string()), false, false);
        }

        // Release agent-owned Focus-Lock if we just closed that locked window.
        let unlocked = if !self.firewall.is_focus_operator_locked()
            && self
                .firewall
                .locked_window()
                .is_some_and(|lw| lw.id == win.id)
        {
            self.firewall.unlock_window_agent().is_ok()
        } else {
            false
        };

        (
            ToolCallOutcome {
                ok: true,
                tool: "window_close".to_string(),
                latency_us: 0,
                result: JsonValue::obj([
                    ("closed", JsonValue::from(true)),
                    ("graceful_wm_close", JsonValue::from(true)),
                    ("focus_lock_released", JsonValue::from(unlocked)),
                    ("window", win.to_json()),
                ]),
                safety: Some(SafetyVerdict::allow(
                    "WINDOW-CLOSE",
                    "graceful window close requested (WM_CLOSE)",
                )),
                images: Vec::new(),
                error_message: None,
            },
            true,
            false,
        )
    }

    fn exec_window_lock(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let explicit_unlock = opt_bool_arg(args, "unlock").ok().flatten().unwrap_or(false);
        let explicit_lock = opt_bool_arg(args, "lock").ok().flatten();
        let action = match opt_str_arg(args, "action") {
            Ok(Some(a)) => a.trim().to_ascii_lowercase(),
            Ok(None) => {
                if explicit_unlock || explicit_lock == Some(false) {
                    "unlock".to_string()
                } else {
                    "lock".to_string()
                }
            }
            Err(e) => return (err_outcome("window_lock", e.to_string()), false, false),
        };
        let win_id = match opt_u64_arg(args, "window_id").and_then(|v| match v {
            Some(id) => Ok(Some(id)),
            None => opt_u64_arg(args, "id"),
        }) {
            Ok(v) => v,
            Err(e) => return (err_outcome("window_lock", e.to_string()), false, false),
        };

        let operator_locked = self.firewall.is_focus_operator_locked();

        if let Ok(Some(tp)) = opt_str_arg(args, "title_policy") {
            if operator_locked {
                let v = SafetyVerdict::block(
                    "FOCUS-LOCK-OPERATOR-ONLY",
                    "cannot weaken title_policy while an operator Focus-Lock is active",
                    vec!["Modify Focus-Lock policy via the Control Center.".into()],
                );
                return (blocked_outcome("window_lock", v), false, false);
            }
            let policy = match tp.trim().to_ascii_lowercase().as_str() {
                "exact" => TitleMatchPolicy::Exact,
                "prefix" => TitleMatchPolicy::Prefix,
                "ignore_title" | "ignore" => TitleMatchPolicy::IgnoreTitle,
                other => {
                    return (
                        err_outcome(
                            "window_lock",
                            format!("unknown title_policy '{}' (expected exact, prefix, or ignore_title)", other),
                        ),
                        false,
                        false,
                    );
                }
            };
            self.firewall.set_focus_title_policy(policy);
        }
        if let Ok(Some(req_lock)) = opt_bool_arg(args, "require_lock") {
            if !req_lock && operator_locked {
                let v = SafetyVerdict::block(
                    "FOCUS-LOCK-OPERATOR-ONLY",
                    "cannot disable require_lock while an operator Focus-Lock is active",
                    vec!["Modify Focus-Lock policy via the Control Center.".into()],
                );
                return (blocked_outcome("window_lock", v), false, false);
            }
            self.firewall.set_require_focus_lock(req_lock);
        }

        match action.as_str() {
            "unlock" | "release" | "clear" => {
                let prev = match self.firewall.unlock_window_agent() {
                    Ok(p) => p,
                    Err(err) => {
                        let v = SafetyVerdict::block(
                            "FOCUS-LOCK-OPERATOR-ONLY",
                            err,
                            vec!["Operator Focus-Lock can only be released from the authenticated Control Center.".into()],
                        );
                        return (blocked_outcome("window_lock", v), false, false);
                    }
                };
                let res = JsonValue::obj([
                    ("locked", JsonValue::from(false)),
                    (
                        "previously_locked",
                        prev.map(|w| w.to_json()).unwrap_or(JsonValue::Null),
                    ),
                    ("focus_lock", JsonValue::Null),
                ]);
                self.emit_event(EngineEvent::SafetyEvent(JsonValue::obj([
                    ("event", JsonValue::from("focus_lock_released")),
                    ("focus_lock", JsonValue::Null),
                ])));
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "window_lock".to_string(),
                        latency_us: 0,
                        result: res,
                        safety: Some(SafetyVerdict::allow("FOCUS-LOCK-UNLOCK", "focus lock released")),
                        images: Vec::new(),
                        error_message: None,
                    },
                    false,
                    false,
                )
            }
            "status" => {
                let cur = self.firewall.locked_window();
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "window_lock".to_string(),
                        latency_us: 0,
                        result: JsonValue::obj([
                            ("locked", JsonValue::from(cur.is_some())),
                            (
                                "focus_lock",
                                cur.map(|w| w.to_json()).unwrap_or(JsonValue::Null),
                            ),
                        ]),
                        safety: Some(SafetyVerdict::allow("FOCUS-LOCK-STATUS", "focus lock inspected")),
                        images: Vec::new(),
                        error_message: None,
                    },
                    false,
                    false,
                )
            }
            "lock" | "engage" => {
                let target_win = if let Some(id) = win_id {
                    match self.controller.driver().list_windows() {
                        Ok(ws) => ws.into_iter().find(|w| w.id == id),
                        Err(e) => return (err_outcome("window_lock", e.to_string()), false, false),
                    }
                } else {
                    match self.controller.driver().active_window() {
                        Ok(w) => w,
                        Err(e) => return (err_outcome("window_lock", e.to_string()), false, false),
                    }
                };
                let Some(win) = target_win else {
                    return (
                        err_outcome(
                            "window_lock",
                            "no active or matching window found to lock".into(),
                        ),
                        false,
                        false,
                    );
                };
                let locked = match self.firewall.lock_window_agent(&win) {
                    Ok(l) => l,
                    Err(err) => {
                        let v = SafetyVerdict::block(
                            "FOCUS-LOCK-OPERATOR-ONLY",
                            err,
                            vec!["Release the operator Focus-Lock from the Control Center first.".into()],
                        );
                        return (blocked_outcome("window_lock", v), false, false);
                    }
                };
                self.emit_event(EngineEvent::SafetyEvent(JsonValue::obj([
                    ("event", JsonValue::from("focus_lock_engaged")),
                    ("focus_lock", locked.to_json()),
                ])));
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "window_lock".to_string(),
                        latency_us: 0,
                        result: JsonValue::obj([
                            ("locked", JsonValue::from(true)),
                            ("focus_lock", locked.to_json()),
                        ]),
                        safety: Some(SafetyVerdict::allow("FOCUS-LOCK-ENGAGED", "focus lock engaged on target window")),
                        images: Vec::new(),
                        error_message: None,
                    },
                    false,
                    false,
                )
            }
            other => (
                err_outcome(
                    "window_lock",
                    format!("unknown window_lock action '{}' (expected lock, unlock, or status)", other),
                ),
                false,
                false,
            ),
        }
    }

    fn exec_clipboard_get(
        &self,
        args: &JsonValue,
        active_window: Option<&WindowInfo>,
    ) -> (ToolCallOutcome, bool, bool) {
        if let Err(e) = opt_str_arg(args, "confirmation_token") {
            return (err_outcome("clipboard_get", e.to_string()), false, false);
        }
        if let Some(v) = self.precheck_kill_switch_and_focus(active_window, false) {
            return (blocked_outcome("clipboard_get", v), false, false);
        }

        let clip = match self.controller.driver().clipboard_get() {
            Ok(c) => c,
            Err(e) => return (err_outcome("clipboard_get", e.to_string()), false, false),
        };

        if let Some(kind) = detect_secret_material_kind(&clip) {
            let verdict = SafetyVerdict::block(
                "CLIPBOARD-SECRET-EXFILTRATION",
                format!("blocked reading {} from system clipboard", kind),
                vec![
                    "Clear secret/token material from the clipboard or handle credentials outside the agent.".into(),
                ],
            );
            return (blocked_outcome("clipboard_get", verdict), false, true);
        }

        (
            ToolCallOutcome {
                ok: true,
                tool: "clipboard_get".to_string(),
                latency_us: 0,
                result: JsonValue::obj([
                    ("text", JsonValue::from(clip.as_str())),
                    ("chars", JsonValue::from(clip.chars().count())),
                ]),
                safety: Some(SafetyVerdict::allow("CLIPBOARD-GET", "clipboard read cleanly")),
                images: Vec::new(),
                error_message: None,
            },
            false,
            false,
        )
    }

    fn exec_clipboard_set(
        &self,
        args: &JsonValue,
        active_window: Option<&WindowInfo>,
    ) -> (ToolCallOutcome, bool, bool) {
        let text = match req_str_arg(args, "text") {
            Ok(v) => v,
            Err(e) => return (err_outcome("clipboard_set", e.to_string()), false, true),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("clipboard_set", e.to_string()), false, true),
        };

        let mut req = UiActionRequest::new(UiActionKind::TypeText).with_text(text);
        if let Some(win) = active_window {
            req = req.with_window(win.clone());
        }
        let actual_cursor = self.controller.driver().get_cursor_position().ok();
        let verdict = self
            .firewall
            .check_ui_action(&req, actual_cursor, confirmation_token);
        if !verdict.allowed {
            // Always redact clipboard text in audit/history logs.
            return (blocked_outcome("clipboard_set", verdict), false, true);
        }

        match self.controller.driver().clipboard_set(text) {
            Ok(()) => (
                ToolCallOutcome {
                    ok: true,
                    tool: "clipboard_set".to_string(),
                    latency_us: 0,
                    result: JsonValue::obj([
                        ("set", JsonValue::from(true)),
                        ("chars", JsonValue::from(text.chars().count())),
                    ]),
                    safety: Some(verdict),
                    images: Vec::new(),
                    error_message: None,
                },
                false,
                true,
            ),
            Err(e) => (err_outcome("clipboard_set", e.to_string()), false, true),
        }
    }

    fn exec_app_launch(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let command = match req_str_arg(args, "command") {
            Ok(v) if !v.trim().is_empty() => v.trim(),
            Ok(_) => {
                return (
                    err_outcome("app_launch", "'command' must not be empty".into()),
                    false,
                    false,
                );
            }
            Err(e) => return (err_outcome("app_launch", e.to_string()), false, false),
        };
        let cmd_args = match opt_str_list_arg(args, "args") {
            Ok(v) => v.unwrap_or_default(),
            Err(e) => return (err_outcome("app_launch", e.to_string()), false, false),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("app_launch", e.to_string()), false, false),
        };

        // Direct safe URL launch (`http://`, `https://`, `mailto:` with empty args) bypasses shell
        // tokenization while enforcing Kill-Switch, StrictReadOnly, and strict URI scheme checks.
        let is_direct_safe_uri = cmd_args.is_empty() && is_direct_safe_launch_uri(command);
        let verdict = if is_direct_safe_uri {
            if let Some(v) = self.precheck_kill_switch_and_focus(None, false) {
                return (blocked_outcome("app_launch", v), false, false);
            }
            if self.firewall.policy_mode() == PolicyMode::StrictReadOnly {
                let v = SafetyVerdict::block(
                    "READONLY-APP-LAUNCH",
                    "app_launch is blocked in StrictReadOnly policy mode",
                    vec![],
                );
                return (blocked_outcome("app_launch", v), false, false);
            }
            SafetyVerdict::allow(
                "APP-LAUNCH-URI",
                format!("validated safe direct URI launch '{}'", command),
            )
        } else {
            // Route direct argv (command + args) through ShellGuard::analyze_argv — never
            // re-serializing into a shell string where `#` or quotes could hide arguments!
            let actual_cursor = self.controller.driver().get_cursor_position().ok();
            let v = self.firewall.check_argv_launch(
                command,
                &cmd_args,
                actual_cursor,
                confirmation_token,
            );
            if !v.allowed {
                return (blocked_outcome("app_launch", v), false, false);
            }
            v
        };

        match self.controller.driver().launch_app(command, &cmd_args) {
            Ok(pid) => (
                ToolCallOutcome {
                    ok: true,
                    tool: "app_launch".to_string(),
                    latency_us: 0,
                    result: JsonValue::obj([
                        ("launched", JsonValue::from(true)),
                        ("pid", JsonValue::from(pid)),
                        ("command", JsonValue::from(command)),
                        (
                            "args",
                            JsonValue::arr(cmd_args.iter().map(|a| JsonValue::from(a.as_str()))),
                        ),
                    ]),
                    safety: Some(verdict),
                    images: Vec::new(),
                    error_message: None,
                },
                true,
                false,
            ),
            Err(e) => (err_outcome("app_launch", e.to_string()), false, false),
        }
    }

    fn exec_shell_exec(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let command = match req_str_arg(args, "command") {
            Ok(v) if !v.trim().is_empty() => v,
            Ok(_) => {
                return (
                    err_outcome("shell_exec", "'command' must not be empty".into()),
                    false,
                    false,
                );
            }
            Err(e) => return (err_outcome("shell_exec", e.to_string()), false, false),
        };
        let cwd = match opt_str_arg(args, "cwd") {
            Ok(v) => v,
            Err(e) => return (err_outcome("shell_exec", e.to_string()), false, false),
        };
        let timeout_ms = match opt_u64_arg(args, "timeout_ms") {
            Ok(v) => v.unwrap_or(10_000).clamp(100, 120_000),
            Err(e) => return (err_outcome("shell_exec", e.to_string()), false, false),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("shell_exec", e.to_string()), false, false),
        };

        let validated_cwd = match cwd {
            Some(dir) => match validate_shell_cwd(dir, &self.firewall.workspace_roots()) {
                Ok(canon) => Some(canon),
                Err(v) => return (blocked_outcome("shell_exec", v), false, false),
            },
            None => None,
        };
        let validated_cwd_str = validated_cwd.as_ref().map(|p| p.to_string_lossy().into_owned());

        // Route unconditionally through Kill-Switch (with live cursor) -> ShellGuard AST -> ConfirmationGate!
        let actual_cursor = self.controller.driver().get_cursor_position().ok();
        let verdict = self.firewall.check_shell_with_context(
            command,
            validated_cwd_str.as_deref(),
            actual_cursor,
            confirmation_token,
        );
        if !verdict.allowed {
            return (blocked_outcome("shell_exec", verdict), false, false);
        }

        // Only execute OS process when `verdict.allowed == true`.
        match run_shell_subprocess(command, validated_cwd.as_deref(), timeout_ms) {
            Ok(out) => (
                ToolCallOutcome {
                    ok: !out.timed_out,
                    tool: "shell_exec".to_string(),
                    latency_us: 0,
                    result: JsonValue::obj([
                        ("executed", JsonValue::from(true)),
                        ("command", JsonValue::from(command)),
                        ("exit_code", JsonValue::from(out.exit_code)),
                        ("timed_out", JsonValue::from(out.timed_out)),
                        ("stdout", JsonValue::from(out.stdout.as_str())),
                        ("stderr", JsonValue::from(out.stderr.as_str())),
                        ("elapsed_ms", JsonValue::from(out.elapsed_ms)),
                    ]),
                    safety: Some(verdict),
                    images: Vec::new(),
                    error_message: if out.timed_out {
                        Some(format!("command timed out after {}ms", timeout_ms))
                    } else {
                        None
                    },
                },
                false,
                false,
            ),
            Err(e) => (err_outcome("shell_exec", e.to_string()), false, false),
        }
    }

    fn exec_voice_command(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let text_opt = match opt_str_arg(args, "text") {
            Ok(v) => v,
            Err(e) => return (err_outcome("voice_command", e.to_string()), false, false),
        };
        let wav_b64_opt = match opt_str_arg(args, "wav_base64") {
            Ok(v) => v,
            Err(e) => return (err_outcome("voice_command", e.to_string()), false, false),
        };
        let execute = match opt_bool_arg(args, "execute") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("voice_command", e.to_string()), false, false),
        };

        if let Some(wav_b64) = wav_b64_opt {
            let wav_bytes = match base64_decode(wav_b64) {
                Ok(b) => b,
                Err(e) => return (err_outcome("voice_command", e.to_string()), false, false),
            };
            let output = if let Some(txt) = text_opt {
                match talon_voice::decode_wav(&wav_bytes) {
                    Ok(wav) => {
                        let mono = wav.to_mono_i16();
                        let ws = WebSpeechTranscript::final_text(txt, None::<String>, None);
                        match self
                            .voice
                            .process_pcm16_with_web_speech(&mono, wav.sample_rate, ws)
                        {
                            Ok(o) => o,
                            Err(e) => {
                                return (err_outcome("voice_command", e.to_string()), false, false);
                            }
                        }
                    }
                    Err(e) => return (err_outcome("voice_command", e.to_string()), false, false),
                }
            } else {
                match self.voice.process_wav_bytes(&wav_bytes) {
                    Ok(o) => o,
                    Err(e) => return (err_outcome("voice_command", e.to_string()), false, false),
                }
            };

            let mut out_json = parse_json(&output.to_json()).unwrap_or(JsonValue::object());
            if let Some(ref plan) = output.plan {
                let exec_res = self.execute_voice_plan(plan, execute);
                out_json.insert(
                    "executed_steps",
                    exec_res
                        .get("executed_steps")
                        .cloned()
                        .unwrap_or(JsonValue::Array(Vec::new())),
                );
                out_json.insert(
                    "kill_switch_tripped",
                    exec_res
                        .get("kill_switch_tripped")
                        .cloned()
                        .unwrap_or(JsonValue::from(self.firewall.is_kill_switch_tripped())),
                );
            } else {
                out_json.insert("executed_steps", JsonValue::Array(Vec::new()));
                out_json.insert(
                    "kill_switch_tripped",
                    JsonValue::from(self.firewall.is_kill_switch_tripped()),
                );
            }

            return (
                ToolCallOutcome {
                    ok: true,
                    tool: "voice_command".to_string(),
                    latency_us: 0,
                    result: out_json,
                    safety: Some(if self.firewall.is_kill_switch_tripped() {
                        SafetyVerdict::block(
                            "KILL-SWITCH-VOICE-STOP",
                            "vocal emergency stop tripped kill-switch",
                            Vec::new(),
                        )
                    } else {
                        SafetyVerdict::allow("VOICE-PIPELINE", "voice audio processed")
                    }),
                    images: Vec::new(),
                    error_message: None,
                },
                false,
                false,
            );
        }

        if let Some(text) = text_opt {
            let res = self.run_voice_command(text, execute);
            let tripped = res.get_bool("kill_switch_tripped").unwrap_or(false);
            let verdict = if tripped {
                SafetyVerdict::block(
                    "KILL-SWITCH-VOICE-STOP",
                    format!("vocal emergency stop command '{}' tripped kill-switch", text.trim()),
                    vec!["Reset kill-switch via the authenticated Control Center before resuming.".into()],
                )
            } else {
                SafetyVerdict::allow("VOICE-COMMAND", "bilingual voice command processed")
            };
            return (
                ToolCallOutcome {
                    ok: true,
                    tool: "voice_command".to_string(),
                    latency_us: 0,
                    result: res,
                    safety: Some(verdict),
                    images: Vec::new(),
                    error_message: None,
                },
                false,
                false,
            );
        }

        (
            err_outcome(
                "voice_command",
                "provide either 'text' transcript or 'wav_base64' audio".into(),
            ),
            false,
            false,
        )
    }

    fn exec_safety_status(&self) -> (ToolCallOutcome, bool, bool) {
        // Redacted status: raw HMAC confirmation tokens are never exposed to untrusted MCP tools.
        let mut status = self.firewall.status_json_redacted();
        let mode = self.firewall.policy_mode();
        status.insert("policy_mode", JsonValue::from(policy_mode_pascal(mode)));
        status.insert("policy_mode_id", JsonValue::from(mode.as_str()));
        (
            ToolCallOutcome {
                ok: true,
                tool: "safety_status".to_string(),
                latency_us: 0,
                result: status,
                safety: Some(SafetyVerdict::allow("SAFETY-STATUS", "read-only safety status")),
                images: Vec::new(),
                error_message: None,
            },
            false,
            false,
        )
    }

    fn exec_kill_switch(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let reason = match opt_str_arg(args, "reason") {
            Ok(v) => v,
            Err(e) => return (err_outcome("kill_switch", e.to_string()), false, false),
        };
        let action = match opt_str_arg(args, "action") {
            Ok(Some(a)) => a.trim().to_ascii_lowercase(),
            Ok(None) => match opt_bool_arg(args, "trip") {
                Ok(Some(true)) => "trip".to_string(),
                Ok(Some(false)) => "reset".to_string(),
                _ => "status".to_string(),
            },
            Err(e) => return (err_outcome("kill_switch", e.to_string()), false, false),
        };

        match action.as_str() {
            "trip" | "stop" | "halt" => {
                let res = self.trip_or_reset_kill_switch(true, reason);
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "kill_switch".to_string(),
                        latency_us: 0,
                        result: res,
                        safety: Some(SafetyVerdict::block(
                            "KILL-SWITCH-TRIPPED",
                            reason.unwrap_or("kill-switch tripped"),
                            Vec::new(),
                        )),
                        images: Vec::new(),
                        error_message: None,
                    },
                    false,
                    false,
                )
            }
            "reset" | "clear" | "resume" => {
                let v = SafetyVerdict::block(
                    "KILL-SWITCH-OPERATOR-ONLY",
                    "kill-switch reset is strictly operator-only and cannot be invoked over MCP",
                    vec![
                        "A tripped kill-switch must be reset out-of-band by the human operator via the authenticated Control Center.".into(),
                    ],
                );
                (blocked_outcome("kill_switch", v), false, false)
            }
            "status" => {
                let tripped = self.firewall.is_kill_switch_tripped();
                let ev = self.firewall.kill_switch_last_event();
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: "kill_switch".to_string(),
                        latency_us: 0,
                        result: JsonValue::obj([
                            ("tripped", JsonValue::from(tripped)),
                            (
                                "reason",
                                JsonValue::from(ev.as_ref().map(|e| e.reason.clone())),
                            ),
                            (
                                "last_event",
                                ev.map(|e| e.to_json()).unwrap_or(JsonValue::Null),
                            ),
                        ]),
                        safety: Some(SafetyVerdict::allow("KILL-SWITCH-STATUS", "kill-switch status inspected")),
                        images: Vec::new(),
                        error_message: None,
                    },
                    false,
                    false,
                )
            }
            other => (
                err_outcome(
                    "kill_switch",
                    format!("unknown kill_switch action '{}' (expected trip or status)", other),
                ),
                false,
                false,
            ),
        }
    }

    fn exec_audit_verify(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let limit = match opt_u32_arg(args, "limit") {
            Ok(v) => v.unwrap_or(25).min(500) as usize,
            Err(e) => return (err_outcome("audit_verify", e.to_string()), false, false),
        };
        let snapshot = self.audit_snapshot_json(limit);
        let valid = snapshot
            .get("verify")
            .and_then(|v| v.get_bool("valid"))
            .unwrap_or(false);
        (
            ToolCallOutcome {
                ok: valid,
                tool: "audit_verify".to_string(),
                latency_us: 0,
                result: snapshot,
                safety: Some(SafetyVerdict::allow("AUDIT-VERIFY", "SHA-256 audit chain verified")),
                images: Vec::new(),
                error_message: if valid {
                    None
                } else {
                    Some("SHA-256 audit ledger integrity verification failed".to_string())
                },
            },
            false,
            false,
        )
    }

    fn exec_action_sequence(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        const MAX_SEQUENCE_STEPS: usize = 128;
        const MAX_STEP_DELAY_MS: u64 = 5_000;

        let Some(steps) = args.get_arr("steps") else {
            return (
                err_outcome(
                    "action_sequence",
                    "missing or invalid array parameter 'steps'".to_string(),
                ),
                false,
                false,
            );
        };
        if steps.is_empty() {
            return (
                err_outcome(
                    "action_sequence",
                    "parameter 'steps' must contain at least one step".to_string(),
                ),
                false,
                false,
            );
        }
        if steps.len() > MAX_SEQUENCE_STEPS {
            return (
                err_outcome(
                    "action_sequence",
                    format!(
                        "parameter 'steps' exceeds maximum of {} steps",
                        MAX_SEQUENCE_STEPS
                    ),
                ),
                false,
                false,
            );
        }

        let stop_on_error = match opt_bool_arg(args, "stop_on_error") {
            Ok(v) => v.unwrap_or(true),
            Err(e) => return (err_outcome("action_sequence", e.to_string()), false, false),
        };

        // Pre-validate every step schema before executing anything.
        let mut parsed_steps: Vec<(String, JsonValue, u64)> = Vec::with_capacity(steps.len());
        for (idx, item) in steps.iter().enumerate() {
            let Some(step_tool) = item.get_str("tool") else {
                return (
                    err_outcome(
                        "action_sequence",
                        format!("step[{}] is missing string field 'tool'", idx),
                    ),
                    false,
                    false,
                );
            };
            if step_tool == "action_sequence" {
                return (
                    err_outcome(
                        "action_sequence",
                        format!("step[{}]: nested 'action_sequence' calls are not allowed", idx),
                    ),
                    false,
                    false,
                );
            }
            if !is_known_tool(step_tool) {
                return (
                    err_outcome(
                        "action_sequence",
                        format!("step[{}]: unknown TALON MCP tool '{}'", idx, step_tool),
                    ),
                    false,
                    false,
                );
            }
            let step_args = match item.get("args") {
                None | Some(JsonValue::Null) => JsonValue::Object(Default::default()),
                Some(v @ JsonValue::Object(_)) => v.clone(),
                Some(_) => {
                    return (
                        err_outcome(
                            "action_sequence",
                            format!("step[{}]: 'args' must be a JSON object", idx),
                        ),
                        false,
                        false,
                    );
                }
            };
            let delay_ms = match opt_u64_arg(item, "delay_after_ms") {
                Ok(v) => v.unwrap_or(0).min(MAX_STEP_DELAY_MS),
                Err(e) => {
                    return (
                        err_outcome("action_sequence", format!("step[{}]: {}", idx, e)),
                        false,
                        false,
                    );
                }
            };
            parsed_steps.push((step_tool.to_string(), step_args, delay_ms));
        }

        let mut step_results = Vec::with_capacity(parsed_steps.len());
        let mut last_images = Vec::new();
        let mut all_ok = true;
        let mut first_error: Option<String> = None;
        let mut last_blocking_safety: Option<SafetyVerdict> = None;
        let mut aborted_at: Option<usize> = None;

        for (idx, (step_tool, step_args, delay_ms)) in parsed_steps.iter().enumerate() {
            let sub = self.call_tool(step_tool, step_args);
            let step_ok = sub.ok;
            if !sub.images.is_empty() {
                last_images = sub.images.clone();
            }
            if !step_ok {
                all_ok = false;
                if first_error.is_none() {
                    first_error = sub
                        .error_message
                        .clone()
                        .or_else(|| Some(format!("step[{}] '{}' failed", idx, step_tool)));
                }
                if let Some(ref sv) = sub.safety {
                    if !sv.allowed {
                        last_blocking_safety = Some(sv.clone());
                    }
                }
            }
            step_results.push(JsonValue::obj([
                ("index", JsonValue::from(idx as u64)),
                ("tool", JsonValue::from(step_tool.as_str())),
                ("ok", JsonValue::from(step_ok)),
                ("latency_us", JsonValue::from(sub.latency_us)),
                ("result", sub.result),
                (
                    "safety",
                    sub.safety.map(|v| v.to_json()).unwrap_or(JsonValue::Null),
                ),
                ("error", JsonValue::from(sub.error_message)),
            ]));

            if self.firewall.is_kill_switch_tripped() || (!step_ok && stop_on_error) {
                aborted_at = Some(idx);
                break;
            }

            if *delay_ms > 0 {
                thread::sleep(Duration::from_millis(*delay_ms));
            }
        }

        let completed = step_results.len();
        let safety = last_blocking_safety.unwrap_or_else(|| {
            SafetyVerdict::allow(
                "ACTION-SEQUENCE",
                format!(
                    "executed {}/{} sequence steps under Safety Firewall",
                    completed,
                    parsed_steps.len()
                ),
            )
        });

        let result = JsonValue::obj([
            ("total_steps", JsonValue::from(parsed_steps.len() as u64)),
            ("completed_steps", JsonValue::from(completed as u64)),
            ("all_ok", JsonValue::from(all_ok)),
            (
                "aborted_at",
                aborted_at
                    .map(|i| JsonValue::from(i as u64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("steps", JsonValue::Array(step_results)),
        ]);

        (
            ToolCallOutcome {
                ok: all_ok,
                tool: "action_sequence".to_string(),
                latency_us: 0,
                result,
                safety: Some(safety),
                images: last_images,
                error_message: first_error,
            },
            false,
            false,
        )
    }

    /// Lightweight zero-screenshot inspection returning only the active window and redacted
    /// OS Accessibility tree — eliminates unnecessary 2K/4K framebuffer captures, SHA-256
    /// hashing, and thumbnail resizing on every `keyboard_type` and coordinate `mouse_click`.
    fn inspect_uia_lightweight(&self) -> Result<(Option<WindowInfo>, Vec<UiNode>), TalonError> {
        let active_window = self.controller.driver().active_window()?;
        let raw_tree = self.controller.driver().ui_tree(None)?;
        let redacted: Vec<UiNode> = raw_tree.iter().map(UiNode::redacted_clone).collect();
        Ok((active_window, redacted))
    }

    /// Fast pure-accessibility UI element lookup (no screenshot capture or vision detection),
    /// returning the matched [`UiNode`] together with spatially nearby sibling labels so
    /// `click_element` and `wait_for_element` provide full dialog context to `UiGuard`.
    /// Prioritizes exact bilingual matches over substring matches so e.g. `"Red"` never
    /// mistakenly resolves to `"Redo"`.
    fn find_ui_node_by_query(
        &self,
        query: &str,
    ) -> Result<Option<(UiNode, Vec<String>)>, TalonError> {
        let raw_roots = self.controller.driver().ui_tree(None)?;
        let roots: Vec<UiNode> = raw_roots.iter().map(UiNode::redacted_clone).collect();
        let norm_q = normalize_bilingual_text(query);
        let lower_q = query.trim().to_ascii_lowercase();
        if norm_q.is_empty() && lower_q.is_empty() {
            return Ok(None);
        }

        let mut exact_match: Option<(UiNode, Vec<String>)> = None;
        let mut partial_match: Option<(UiNode, Vec<String>)> = None;

        find_query_in_siblings(&roots, &norm_q, &lower_q, &mut exact_match, &mut partial_match);

        Ok(exact_match.or(partial_match))
    }

    #[allow(clippy::too_many_arguments)]
    fn click_resolved_ui_node(
        &self,
        tool_name: &str,
        node: &UiNode,
        siblings: Vec<String>,
        button: MouseButton,
        double_click: bool,
        instant: bool,
        confirmation_token: Option<&str>,
    ) -> (ToolCallOutcome, bool, bool) {
        let active_window = self.controller.driver().active_window().ok().flatten();
        let action_kind = if double_click {
            UiActionKind::DoubleClick
        } else if button == MouseButton::Right {
            UiActionKind::RightClick
        } else {
            UiActionKind::Click
        };

        let mut req = UiActionRequest::new(action_kind)
            .with_target(node.clone())
            .with_sibling_labels(siblings);
        if let Some(ref win) = active_window {
            req = req.with_window(win.clone());
        }

        let actual_cursor = self.controller.driver().get_cursor_position().ok();
        let verdict = self
            .firewall
            .check_ui_action(&req, actual_cursor, confirmation_token);
        if !verdict.allowed {
            return (blocked_outcome(tool_name, verdict), false, false);
        }

        let target_pt = node.bounds.center();
        self.controller.driver().highlight_rect(node.bounds, 400);

        let cfg = build_trajectory_cfg(instant, None, None);
        let step_guard = self.make_motion_guard();
        let click_res = if double_click {
            self.controller
                .double_click_at(target_pt, button, cfg, step_guard)
        } else {
            self.controller
                .click_at(target_pt, button, cfg, step_guard)
        };

        match click_res {
            Ok(()) => {
                if let Ok(pos) = self.controller.driver().get_cursor_position() {
                    self.firewall.record_agent_cursor(pos, now_unix_ms());
                }
                let result = JsonValue::obj([
                    ("found", JsonValue::from(true)),
                    ("clicked", JsonValue::from(true)),
                    ("x", JsonValue::from(target_pt.x)),
                    ("y", JsonValue::from(target_pt.y)),
                    ("som_id", JsonValue::from(node.som_id)),
                    ("node_id", JsonValue::from(node.node_id.as_str())),
                    ("name", JsonValue::from(node.name.as_str())),
                    ("role", node.role.to_json()),
                    ("bounds", node.bounds.to_json()),
                    ("button", button.to_json()),
                    ("double_click", JsonValue::from(double_click)),
                ]);
                (
                    ToolCallOutcome {
                        ok: true,
                        tool: tool_name.to_string(),
                        latency_us: 0,
                        result,
                        safety: Some(verdict),
                        images: Vec::new(),
                        error_message: None,
                    },
                    true,
                    false,
                )
            }
            Err(TalonError::SafetyBlocked { rule_id, reason }) => {
                let v = SafetyVerdict::block(rule_id, reason, Vec::new());
                (blocked_outcome(tool_name, v), false, false)
            }
            Err(e) => (err_outcome(tool_name, e.to_string()), false, false),
        }
    }

    fn exec_click_element(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let query = match req_str_arg(args, "query") {
            Ok(q) if !q.trim().is_empty() => q,
            Ok(_) => {
                return (
                    err_outcome("click_element", "parameter 'query' must not be empty".into()),
                    false,
                    false,
                )
            }
            Err(e) => return (err_outcome("click_element", e.to_string()), false, false),
        };
        let button = match opt_str_arg(args, "button") {
            Ok(Some(s)) => match MouseButton::from_str_name(s) {
                Ok(b) => b,
                Err(e) => return (err_outcome("click_element", e.to_string()), false, false),
            },
            Ok(None) => MouseButton::Left,
            Err(e) => return (err_outcome("click_element", e.to_string()), false, false),
        };
        let double_click = match opt_bool_arg(args, "double_click") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("click_element", e.to_string()), false, false),
        };
        let instant = match opt_bool_arg(args, "instant") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("click_element", e.to_string()), false, false),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("click_element", e.to_string()), false, false),
        };

        let (matched, siblings) = match self.find_ui_node_by_query(query) {
            Ok(Some(pair)) => pair,
            Ok(None) => {
                return (
                    err_outcome(
                        "click_element",
                        format!("UI element matching '{}' not found in accessibility tree", query),
                    ),
                    false,
                    false,
                )
            }
            Err(e) => return (err_outcome("click_element", e.to_string()), false, false),
        };

        self.click_resolved_ui_node(
            "click_element",
            &matched,
            siblings,
            button,
            double_click,
            instant,
            confirmation_token,
        )
    }

    fn exec_wait_for_element(&self, args: &JsonValue) -> (ToolCallOutcome, bool, bool) {
        let query = match req_str_arg(args, "query") {
            Ok(q) if !q.trim().is_empty() => q,
            Ok(_) => {
                return (
                    err_outcome(
                        "wait_for_element",
                        "parameter 'query' must not be empty".into(),
                    ),
                    false,
                    false,
                )
            }
            Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
        };
        let timeout_ms = match opt_u64_arg(args, "timeout_ms") {
            Ok(v) => v.unwrap_or(5_000).clamp(50, 30_000),
            Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
        };
        let poll_ms = match opt_u64_arg(args, "poll_ms") {
            Ok(v) => v.unwrap_or(120).clamp(30, 1_000),
            Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
        };
        let click_when_found = match opt_bool_arg(args, "click_when_found") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
        };
        let button = match opt_str_arg(args, "button") {
            Ok(Some(s)) => match MouseButton::from_str_name(s) {
                Ok(b) => b,
                Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
            },
            Ok(None) => MouseButton::Left,
            Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
        };
        let double_click = match opt_bool_arg(args, "double_click") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
        };
        let instant = match opt_bool_arg(args, "instant") {
            Ok(v) => v.unwrap_or(false),
            Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
        };
        let confirmation_token = match opt_str_arg(args, "confirmation_token") {
            Ok(v) => v,
            Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
        };

        let started = Instant::now();
        let deadline = Duration::from_millis(timeout_ms);
        let mut polls = 0u64;

        let found_pair = loop {
            if self.firewall.is_kill_switch_tripped() {
                let v = SafetyVerdict::block(
                    "KILL-SWITCH-TRIPPED",
                    "wait_for_element aborted because Human Takeover Kill-Switch is tripped",
                    Vec::new(),
                );
                return (blocked_outcome("wait_for_element", v), false, false);
            }
            polls += 1;
            match self.find_ui_node_by_query(query) {
                Ok(Some(pair)) => break Some(pair),
                Ok(None) => {}
                Err(e) => return (err_outcome("wait_for_element", e.to_string()), false, false),
            }
            if started.elapsed() >= deadline {
                break None;
            }
            let remaining = deadline.saturating_sub(started.elapsed());
            thread::sleep(Duration::from_millis(poll_ms).min(remaining));
        };

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let Some((node, siblings)) = found_pair else {
            return (
                ToolCallOutcome {
                    ok: false,
                    tool: "wait_for_element".to_string(),
                    latency_us: 0,
                    result: JsonValue::obj([
                        ("found", JsonValue::from(false)),
                        ("clicked", JsonValue::from(false)),
                        ("query", JsonValue::from(query)),
                        ("polls", JsonValue::from(polls)),
                        ("elapsed_ms", JsonValue::from(elapsed_ms)),
                    ]),
                    safety: Some(SafetyVerdict::allow(
                        "WAIT-ELEMENT-TIMEOUT",
                        format!("element '{}' did not appear within {} ms", query, timeout_ms),
                    )),
                    images: Vec::new(),
                    error_message: Some(format!(
                        "timeout waiting for UI element '{}' after {} ms",
                        query, elapsed_ms
                    )),
                },
                false,
                false,
            );
        };

        if click_when_found {
            let (mut out, mutated, redact) = self.click_resolved_ui_node(
                "wait_for_element",
                &node,
                siblings,
                button,
                double_click,
                instant,
                confirmation_token,
            );
            if let JsonValue::Object(ref mut map) = out.result {
                map.insert("polls".to_string(), JsonValue::from(polls));
                map.insert("elapsed_ms".to_string(), JsonValue::from(elapsed_ms));
            }
            return (out, mutated, redact);
        }

        self.controller.driver().highlight_rect(node.bounds, 400);
        let center = node.bounds.center();
        (
            ToolCallOutcome {
                ok: true,
                tool: "wait_for_element".to_string(),
                latency_us: 0,
                result: JsonValue::obj([
                    ("found", JsonValue::from(true)),
                    ("clicked", JsonValue::from(false)),
                    ("som_id", JsonValue::from(node.som_id)),
                    ("node_id", JsonValue::from(node.node_id.as_str())),
                    ("name", JsonValue::from(node.name.as_str())),
                    ("role", node.role.to_json()),
                    ("bounds", node.bounds.to_json()),
                    ("x", JsonValue::from(center.x)),
                    ("y", JsonValue::from(center.y)),
                    ("polls", JsonValue::from(polls)),
                    ("elapsed_ms", JsonValue::from(elapsed_ms)),
                ]),
                safety: Some(SafetyVerdict::allow(
                    "WAIT-ELEMENT",
                    format!("element '{}' appeared in {} ms", node.name, elapsed_ms),
                )),
                images: Vec::new(),
                error_message: None,
            },
            false,
            false,
        )
    }

    // ========================================================================
    // Internal Safety, Screen-Hash, Audit, and UI Tree Helpers
    // ========================================================================

    fn precheck_kill_switch_and_focus(
        &self,
        active_window: Option<&WindowInfo>,
        check_focus: bool,
    ) -> Option<SafetyVerdict> {
        let now_ms = now_unix_ms();
        if let Ok(actual) = self.controller.driver().get_cursor_position() {
            if let Some(ev) = self.firewall.check_human_takeover(actual, now_ms) {
                return Some(SafetyVerdict::block(
                    "KILL-SWITCH-TRIPPED",
                    ev.reason,
                    vec![
                        "Automation halted due to human takeover or emergency kill-switch.".into(),
                        "Reset kill-switch via the authenticated Control Center before resuming.".into(),
                    ],
                ));
            }
        } else if self.firewall.is_kill_switch_tripped() {
            let reason = self
                .firewall
                .kill_switch_last_event()
                .map(|e| e.reason)
                .unwrap_or_else(|| "kill-switch is tripped; all automation is halted".to_string());
            return Some(SafetyVerdict::block(
                "KILL-SWITCH-TRIPPED",
                reason,
                vec!["Reset kill-switch via the authenticated Control Center before resuming.".into()],
            ));
        }

        if check_focus {
            if let Err(err) = self.firewall.verify_focus(active_window) {
                return Some(SafetyVerdict::block(
                    "FOCUS-LOCK-MISMATCH",
                    err.reason,
                    vec!["Re-focus the locked window or release Focus-Lock before retrying.".into()],
                ));
            }
        }
        None
    }

    fn make_motion_guard(&self) -> impl FnMut(MotionStep) -> Result<(), TalonError> {
        let fw = Arc::clone(&self.firewall);
        let drv = Arc::clone(self.controller.driver());
        move |step: MotionStep| -> Result<(), TalonError> {
            let now_ms = now_unix_ms();
            if step.index == 0 {
                fw.record_agent_cursor(step.expected, now_ms);
            }
            if let Some(ev) = fw.check_human_takeover(step.actual, now_ms) {
                return Err(TalonError::SafetyBlocked {
                    rule_id: "KILL-SWITCH-TRIPPED".to_string(),
                    reason: ev.reason,
                });
            }
            // Also verify Focus-Lock mid-flight so a popup stealing focus during a smooth
            // trajectory aborts before the click lands!
            if fw.locked_window().is_some() {
                let active = drv.active_window().ok().flatten();
                if let Err(err) = fw.verify_focus(active.as_ref()) {
                    return Err(TalonError::SafetyBlocked {
                        rule_id: "FOCUS-LOCK-MISMATCH".to_string(),
                        reason: err.reason,
                    });
                }
            }
            fw.record_agent_cursor(step.next, now_ms);
            Ok(())
        }
    }

    fn find_som_id_by_label(&self, target: &str) -> Option<u32> {
        let snap = self.controller.hybrid_inspect(false, None).ok()?;
        let norm_target = normalize_bilingual_text(target);
        if norm_target.is_empty() {
            return None;
        }
        // Prefer interactive widgets (buttons/inputs/links/checkboxes) before generic containers.
        let nodes = snap.flattened_nodes();
        if let Some(n) = nodes.iter().find(|n| {
            !matches!(n.role, UiRole::Window | UiRole::Panel | UiRole::Dialog)
                && normalize_bilingual_text(&n.name).contains(&norm_target)
        }) {
            return Some(n.som_id);
        }
        nodes
            .iter()
            .find(|n| {
                n.node_id
                    .to_ascii_lowercase()
                    .contains(&target.trim().to_ascii_lowercase())
            })
            .map(|n| n.som_id)
    }

    fn cached_screen_hash(&self) -> Option<String> {
        self.last_screen_hash
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn refresh_screen_hash(&self) -> Option<String> {
        if let Ok(frame) = self.controller.driver().capture_screen(None) {
            let hash = frame.sha256_hex();
            let mut guard = self
                .last_screen_hash
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(hash.clone());
            Some(hash)
        } else {
            self.cached_screen_hash()
        }
    }

    fn emit_screen_update_summary(&self) {
        let (w, h) = self.controller.driver().screen_size().unwrap_or((0, 0));
        let cursor = self
            .controller
            .driver()
            .get_cursor_position()
            .unwrap_or_default();
        let active_window = self.controller.driver().active_window().ok().flatten();
        self.emit_event(EngineEvent::ScreenUpdate(JsonValue::obj([
            ("width", JsonValue::from(w)),
            ("height", JsonValue::from(h)),
            ("cursor", cursor.to_json()),
            (
                "active_window",
                active_window.map(|win| win.to_json()).unwrap_or(JsonValue::Null),
            ),
            ("screen_hash", JsonValue::from(self.cached_screen_hash())),
            ("timestamp_ms", JsonValue::from(now_unix_ms())),
        ])));
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        tool: &str,
        window: Option<&WindowInfo>,
        risk: RiskLevel,
        outcome: &str,
        screen_hash: Option<String>,
        detail: JsonValue,
        latency_us: u64,
    ) -> Option<AuditEntry> {
        let entry = self
            .firewall
            .append_audit(AuditRecordInput {
                tool: tool.to_string(),
                window_id: window.map(|w| w.id),
                window_title: window.map(|w| w.title.clone()),
                risk,
                outcome: outcome.to_string(),
                screen_hash,
                detail,
                latency_us,
                timestamp_ms: None,
            })
            .ok();
        if let Some(ref e) = entry {
            self.emit_event(EngineEvent::AuditEntry(e.to_json()));
        }
        entry
    }
}

// ---------------------------------------------------------------------------
// Module-Private Helpers
// ---------------------------------------------------------------------------

fn err_outcome(tool: &str, message: String) -> ToolCallOutcome {
    ToolCallOutcome {
        ok: false,
        tool: tool.to_string(),
        latency_us: 0,
        result: JsonValue::Null,
        safety: None,
        images: Vec::new(),
        error_message: Some(message),
    }
}

fn blocked_outcome(tool: &str, verdict: SafetyVerdict) -> ToolCallOutcome {
    let msg = format!("[{}] {}", verdict.rule_id, verdict.reason);
    ToolCallOutcome {
        ok: false,
        tool: tool.to_string(),
        latency_us: 0,
        result: JsonValue::obj([
            ("blocked", JsonValue::from(true)),
            (
                "requires_confirmation",
                JsonValue::from(verdict.requires_confirmation),
            ),
            (
                "confirmation_token",
                JsonValue::from(verdict.confirmation_token.clone()),
            ),
            ("rule_id", JsonValue::from(verdict.rule_id.as_str())),
            ("reason", JsonValue::from(verdict.reason.as_str())),
        ]),
        safety: Some(verdict),
        images: Vec::new(),
        error_message: Some(msg),
    }
}

fn wrap_voice_step(
    step: &talon_voice::PlannedToolCall,
    mcp_tool: &str,
    outcome: &ToolCallOutcome,
) -> JsonValue {
    JsonValue::obj([
        ("step_index", JsonValue::from(step.step_index)),
        ("planned_tool", JsonValue::from(step.tool.as_str())),
        ("mcp_tool", JsonValue::from(mcp_tool)),
        ("ok", JsonValue::from(outcome.ok)),
        ("latency_us", JsonValue::from(outcome.latency_us)),
        ("result", outcome.result.clone()),
        (
            "safety",
            outcome
                .safety
                .as_ref()
                .map(SafetyVerdict::to_json)
                .unwrap_or(JsonValue::Null),
        ),
        ("error", JsonValue::from(outcome.error_message.clone())),
    ])
}

fn build_trajectory_cfg(
    instant: bool,
    duration_ms: Option<u64>,
    steps: Option<u32>,
) -> TrajectoryConfig {
    if instant {
        return TrajectoryConfig::instant();
    }
    let mut cfg = TrajectoryConfig::fast();
    if let Some(d_ms) = duration_ms {
        cfg.duration_us = Some(d_ms.clamp(10, 5_000) * 1000);
    }
    if let Some(s) = steps {
        cfg.steps = Some((s as usize).clamp(2, 120));
    }
    cfg
}

fn parse_opt_rect(args: &JsonValue, field: &str) -> Result<Option<Rect>, TalonError> {
    match args.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(obj) => {
            let r = Rect::from_json(obj)?;
            if r.is_empty() {
                return Err(TalonError::InvalidArgument(format!(
                    "rectangle '{}' must have positive width and height",
                    field
                )));
            }
            Ok(Some(r))
        }
    }
}

/// Detects high-confidence secret material (PEM private keys, AWS access keys, GitHub PATs,
/// OpenAI/Stripe-style API keys, and JWTs) in clipboard/typed text.
fn detect_secret_material_kind(text: &str) -> Option<&'static str> {
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----") {
        return Some("raw PEM private key material");
    }
    if text.contains("ghp_")
        || text.contains("gho_")
        || text.contains("github_pat_")
        || text.contains("glpat-")
    {
        return Some("Git personal access token");
    }
    // AWS access key IDs (`AKIA` / `ASIA` + 16 uppercase alphanumeric chars)
    for prefix in ["AKIA", "ASIA"] {
        let mut search = text;
        while let Some(idx) = search.find(prefix) {
            let rest = &search[idx + 4..];
            if rest.len() >= 16
                && rest
                    .bytes()
                    .take(16)
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some("AWS access key credential");
            }
            search = rest;
        }
    }
    // OpenAI / Anthropic / Stripe secret keys (`sk-` followed by >= 20 token chars)
    let mut search = text;
    while let Some(idx) = search.find("sk-") {
        let rest = &search[idx + 3..];
        let run = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if run >= 20 {
            return Some("API secret key (`sk-...`)");
        }
        search = rest;
    }
    // Compact JWT (`eyJ<header>.eyJ<payload>.<sig>`)
    let mut jwt_search = text;
    while let Some(idx) = jwt_search.find("eyJ") {
        let rest = &jwt_search[idx..];
        let token = rest
            .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
            .next()
            .unwrap_or("");
        let mut parts = token.split('.');
        if let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            if h.len() >= 12 && p.starts_with("eyJ") && p.len() >= 12 && s.len() >= 16 {
                return Some("JSON Web Token (JWT) bearer credential");
            }
        }
        jwt_search = &rest[3..];
    }
    None
}

fn contains_sensitive_secret_material(text: &str) -> bool {
    detect_secret_material_kind(text).is_some()
}

fn redact_sensitive_args(args: &JsonValue) -> JsonValue {
    let mut cloned = args.clone();
    if let JsonValue::Object(ref mut map) = cloned {
        if map.contains_key("text") {
            map.insert("text".to_string(), JsonValue::from("[REDACTED]"));
        }
    }
    cloned
}

/// Returns `true` only when `s` is a strictly allowlisted direct web/email URI (`http://`,
/// `https://`, `mailto:`) free of control characters, NUL bytes, or whitespace.
fn is_direct_safe_launch_uri(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let allowed = ["http://", "https://", "mailto:"]
        .iter()
        .any(|p| lower.starts_with(p));
    allowed
        && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        && !s.contains('\0')
}

/// Validates and canonicalizes a `shell_exec` `cwd` argument, rejecting NUL bytes,
/// sensitive system directories, and paths outside configured `workspace_roots`.
fn validate_shell_cwd(raw_cwd: &str, workspace_roots: &[String]) -> Result<PathBuf, SafetyVerdict> {
    if raw_cwd.is_empty() || raw_cwd.contains('\0') {
        return Err(SafetyVerdict::block(
            "SHELL-CWD-INVALID",
            "working directory contains invalid or NUL characters",
            vec!["Provide a valid existing directory path.".into()],
        ));
    }
    let canon = std::fs::canonicalize(raw_cwd).map_err(|e| {
        SafetyVerdict::block(
            "SHELL-CWD-INVALID",
            format!("working directory '{}' cannot be resolved: {}", raw_cwd, e),
            vec!["Ensure 'cwd' points to an existing readable directory.".into()],
        )
    })?;
    if !canon.is_dir() {
        return Err(SafetyVerdict::block(
            "SHELL-CWD-INVALID",
            format!("working directory '{}' is not a directory", raw_cwd),
            Vec::new(),
        ));
    }

    let raw_norm = canon
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    // On Windows, `std::fs::canonicalize` returns an extended-length prefix (`\\?\C:\...`).
    let norm = raw_norm.strip_prefix("//?/").unwrap_or(&raw_norm);
    let restricted = [
        "/etc",
        "/root",
        "/proc",
        "/sys",
        "/boot",
        "c:/windows",
        "c:/windows/system32",
        "c:/windows/syswow64",
    ];
    if restricted
        .iter()
        .any(|r| norm == *r || norm.starts_with(&format!("{}/", r)))
    {
        return Err(SafetyVerdict::block(
            "SHELL-CWD-RESTRICTED",
            format!(
                "refusing to run shell commands with restricted system directory '{}' as cwd",
                canon.display()
            ),
            vec!["Use a workspace or user directory as 'cwd'.".into()],
        ));
    }

    if !workspace_roots.is_empty() {
        let inside = workspace_roots.iter().any(|root| {
            std::fs::canonicalize(root)
                .map(|r| canon.starts_with(&r))
                .unwrap_or(false)
        });
        if !inside {
            return Err(SafetyVerdict::block(
                "SHELL-CWD-OUTSIDE-WORKSPACE",
                format!(
                    "working directory '{}' is outside all configured workspace_roots",
                    canon.display()
                ),
                vec!["Choose a cwd inside an allowed workspace root.".into()],
            ));
        }
    }

    Ok(canon)
}

fn find_query_in_siblings(
    siblings: &[UiNode],
    norm_q: &str,
    lower_q: &str,
    exact_match: &mut Option<(UiNode, Vec<String>)>,
    partial_match: &mut Option<(UiNode, Vec<String>)>,
) {
    for node in siblings {
        if exact_match.is_some() {
            return;
        }
        if !matches!(node.role, UiRole::Window | UiRole::Panel | UiRole::Dialog) {
            let nn = normalize_bilingual_text(&node.name);
            let idn = node.node_id.to_ascii_lowercase();
            if (!norm_q.is_empty() && nn == norm_q) || idn == lower_q {
                let sibs = collect_nearby_siblings(siblings, node);
                *exact_match = Some((node.clone(), sibs));
                return;
            }
            if partial_match.is_none()
                && ((!norm_q.is_empty() && nn.contains(norm_q))
                    || (!lower_q.is_empty() && idn.contains(lower_q)))
            {
                let sibs = collect_nearby_siblings(siblings, node);
                *partial_match = Some((node.clone(), sibs));
            }
        }
        if !node.children.is_empty() {
            find_query_in_siblings(
                &node.children,
                norm_q,
                lower_q,
                exact_match,
                partial_match,
            );
        }
    }
}

/// Filters sibling nodes by real spatial proximity to `target.bounds` (edge-to-edge gap
/// <= 180 px horizontally and <= 80 px vertically), preventing distant browser toolbar icons
/// (e.g. Chrome's pinned Password Manager button at y=50) from falsely tainting unrelated
/// webpage elements or inputs elsewhere in the flat UIA tree.
fn collect_nearby_siblings(siblings: &[UiNode], target: &UiNode) -> Vec<String> {
    const MAX_GAP_X: i32 = 180;
    const MAX_GAP_Y: i32 = 80;
    let tb = target.bounds;
    let tr = tb.x.saturating_add(tb.w);
    let tbot = tb.y.saturating_add(tb.h);

    siblings
        .iter()
        .filter(|s| {
            if s.som_id == target.som_id || s.name.is_empty() {
                return false;
            }
            // Skip massive container panes.
            if s.bounds.area() > 500_000 {
                return false;
            }
            let sb = s.bounds;
            let sr = sb.x.saturating_add(sb.w);
            let sbot = sb.y.saturating_add(sb.h);
            let gap_x = if sr < tb.x {
                tb.x - sr
            } else if tr < sb.x {
                sb.x - tr
            } else {
                0
            };
            let gap_y = if sbot < tb.y {
                tb.y - sbot
            } else if tbot < sb.y {
                sb.y - tbot
            } else {
                0
            };
            gap_x <= MAX_GAP_X && gap_y <= MAX_GAP_Y
        })
        .map(|s| s.name.clone())
        .collect()
}

/// Finds a [`UiNode`] by `som_id` together with nearby sibling labels under its direct parent.
fn find_node_and_siblings_by_som_id(
    roots: &[UiNode],
    som_id: u32,
) -> Option<(UiNode, Vec<String>)> {
    for root in roots {
        if root.som_id == som_id {
            let sibs = collect_nearby_siblings(roots, root);
            return Some((root.clone(), sibs));
        }
        if let Some(found) = find_in_children_by_som_id(root, som_id) {
            return Some(found);
        }
    }
    None
}

fn find_in_children_by_som_id(parent: &UiNode, som_id: u32) -> Option<(UiNode, Vec<String>)> {
    for child in &parent.children {
        if child.som_id == som_id {
            let sibs = collect_nearby_siblings(&parent.children, child);
            return Some((child.clone(), sibs));
        }
        if let Some(found) = find_in_children_by_som_id(child, som_id) {
            return Some(found);
        }
    }
    None
}

/// Hit-tests `roots` (ordered front-to-back) for the deepest/most specific widget at `pt`.
fn hit_test_node_and_siblings(roots: &[UiNode], pt: Point) -> (Option<UiNode>, Vec<String>) {
    for root in roots {
        if !root.bounds.contains_point(pt) {
            continue;
        }
        if let Some((best, sibs)) = hit_test_children(root, pt) {
            return (Some(best), sibs);
        }
        // Only return container root if no leaf matched inside it.
        if root.children.is_empty() {
            return (Some(root.clone()), Vec::new());
        }
    }
    (None, Vec::new())
}

fn hit_test_children(parent: &UiNode, pt: Point) -> Option<(UiNode, Vec<String>)> {
    let mut best: Option<(UiNode, Vec<String>, i64)> = None;
    for child in &parent.children {
        if !child.bounds.contains_point(pt) {
            continue;
        }
        if let Some((deeper, deep_sibs)) = hit_test_children(child, pt) {
            let area = deeper.bounds.area();
            if best.as_ref().is_none_or(|(_, _, ba)| area < *ba) {
                best = Some((deeper, deep_sibs, area));
            }
        } else {
            let area = child.bounds.area();
            if best.as_ref().is_none_or(|(_, _, ba)| area < *ba) {
                let sibs = collect_nearby_siblings(&parent.children, child);
                best = Some((child.clone(), sibs, area));
            }
        }
    }
    best.map(|(n, s, _)| (n, s))
}

/// Finds the currently focused interactive leaf [`UiNode`] and its sibling labels.
fn find_focused_node_and_siblings(roots: &[UiNode]) -> (Option<UiNode>, Vec<String>) {
    for root in roots {
        if let Some(found) = find_focused_in_children(root) {
            return (Some(found.0), found.1);
        }
    }
    (None, Vec::new())
}

fn find_focused_in_children(parent: &UiNode) -> Option<(UiNode, Vec<String>)> {
    for child in &parent.children {
        if let Some(found) = find_focused_in_children(child) {
            return Some(found);
        }
        if child.focused && !matches!(child.role, UiRole::Window | UiRole::Panel | UiRole::Dialog) {
            let sibs = collect_nearby_siblings(&parent.children, child);
            return Some((child.clone(), sibs));
        }
    }
    None
}

struct ShellOutput {
    exit_code: Option<i32>,
    timed_out: bool,
    stdout: String,
    stderr: String,
    elapsed_ms: u64,
}

#[cfg(unix)]
unsafe extern "C" {
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}

fn run_shell_subprocess(
    command: &str,
    cwd: Option<&Path>,
    timeout_ms: u64,
) -> Result<ShellOutput, TalonError> {
    let started = Instant::now();
    #[cfg(target_os = "windows")]
    let mut cmd = {
        if command.contains('\r') || command.contains('\n') || command.contains('\0') {
            return Err(TalonError::InvalidArgument(
                "Windows cmd.exe commands cannot contain CR/LF/NUL control characters".into(),
            ));
        }
        // Invoke a single `cmd.exe /D /S /C "<command>"` without nested double cmd.exe interpolation.
        let mut c = Command::new("cmd.exe");
        c.arg("/D")
            .arg("/S")
            .arg("/C")
            .raw_arg(format!("\"{}\"", command));
        c
    };
    #[cfg(not(target_os = "windows"))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        #[cfg(unix)]
        unsafe {
            // Place the shell in its own process group so timeout kills the entire subtree.
            c.pre_exec(|| {
                let _ = setpgid(0, 0);
                Ok(())
            });
        }
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| TalonError::Io(format!("failed to spawn shell command: {}", e)))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || read_bounded_stream(stdout_pipe, MAX_SHELL_OUTPUT_BYTES));
    let err_handle = thread::spawn(move || read_bounded_stream(stderr_pipe, MAX_SHELL_OUTPUT_BYTES));

    let timeout = Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let mut exit_code: Option<i32> = None;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    terminate_child_tree(&mut child);
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                terminate_child_tree(&mut child);
                return Err(TalonError::Io(format!("error waiting for shell child: {}", e)));
            }
        }
    }

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();

    Ok(ShellOutput {
        exit_code,
        timed_out,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn terminate_child_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        if pid > 0 {
            unsafe {
                // SIGKILL = 9 on Linux/macOS/BSD
                let _ = kill(-pid, 9);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_bounded_stream<R: Read>(stream: Option<R>, max_bytes: usize) -> Vec<u8> {
    let Some(mut r) = stream else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < max_bytes {
                    let take = (max_bytes - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(_) => break,
        }
    }
    out
}
