//! Human Takeover Kill-Switch for TALON.
//!
//! Monitors physical mouse displacement against TALON's last expected cursor position,
//! corner panic-zone entry `(0, 0)`, vocal emergency stop commands (`"توقف"` / `"stop"`),
//! and explicit Control Center / API panic triggers.
//!
//! Once tripped, the kill-switch stays latched (`AtomicBool`) until explicitly cleared
//! via [`KillSwitch::reset`], guaranteeing zero runaway automation after human takeover.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use talon_core::audit::now_unix_ms;
use talon_core::{JsonValue, Point};

/// Default physical cursor displacement threshold (in pixels) that indicates human takeover.
pub const DEFAULT_TAKEOVER_THRESHOLD_PX: f64 = 28.0;

/// Default corner panic-zone radius around `(0, 0)` in pixels.
pub const DEFAULT_PANIC_CORNER_RADIUS_PX: i32 = 2;

/// Default agent inactivity gap (in milliseconds) after which the expected cursor position
/// silently re-syncs to the live OS cursor before starting a new turn.
///
/// While actively automating (gap <= `idle_rearm_ms`, e.g. mid-flight Bezier steps or
/// back-to-back tool calls), any physical cursor displacement > `threshold_px` trips the
/// Human Takeover Kill-Switch instantaneously. Between separate user turns (gap > 5 s),
/// natural human mouse movement no longer causes a false kill-switch trip. Set to `0` for
/// permanent strict latching across arbitrarily long idle periods.
pub const DEFAULT_IDLE_REARM_MS: u64 = 5_000;

/// Classification of what triggered the emergency kill-switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TripKind {
    /// OS cursor diverged from TALON's expected position by more than `threshold_px`.
    HumanCursorTakeover,
    /// Cursor entered the top-left `(0, 0)` emergency panic corner.
    CornerPanicZone,
    /// Bilingual vocal stop utterance (`"توقف"`, `"stop"`, etc.) was detected.
    VoiceStopCommand,
    /// Operator pressed the emergency stop button in the Live Control Center UI.
    ControlCenterButton,
    /// Explicit programmatic/API kill-switch trip.
    ManualTrip,
}

impl TripKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            TripKind::HumanCursorTakeover => "human_cursor_takeover",
            TripKind::CornerPanicZone => "corner_panic_zone",
            TripKind::VoiceStopCommand => "voice_stop_command",
            TripKind::ControlCenterButton => "control_center_button",
            TripKind::ManualTrip => "manual_trip",
        }
    }
}

/// Immutable event emitted when the kill-switch trips.
#[derive(Debug, Clone, PartialEq)]
pub struct TakeoverEvent {
    pub kind: TripKind,
    pub reason: String,
    pub expected_pos: Option<Point>,
    pub actual_pos: Option<Point>,
    pub displacement_px: f64,
    pub timestamp_ms: u64,
}

impl TakeoverEvent {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("kind", JsonValue::from(self.kind.as_str())),
            ("reason", JsonValue::from(self.reason.as_str())),
            (
                "expected_pos",
                match self.expected_pos {
                    Some(p) => p.to_json(),
                    None => JsonValue::Null,
                },
            ),
            (
                "actual_pos",
                match self.actual_pos {
                    Some(p) => p.to_json(),
                    None => JsonValue::Null,
                },
            ),
            ("displacement_px", JsonValue::from(self.displacement_px)),
            ("timestamp_ms", JsonValue::from(self.timestamp_ms)),
        ])
    }
}

#[derive(Debug)]
struct KillSwitchInner {
    last_agent_pos: Option<Point>,
    last_agent_move_ms: u64,
    threshold_px: f64,
    idle_rearm_ms: u64,
    panic_corner_enabled: bool,
    panic_corner_radius_px: i32,
    last_event: Option<TakeoverEvent>,
}

/// Thread-safe (`Send + Sync`) Human Takeover Kill-Switch.
#[derive(Debug)]
pub struct KillSwitch {
    tripped: AtomicBool,
    trip_count: AtomicU64,
    inner: Mutex<KillSwitchInner>,
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl KillSwitch {
    /// Creates a new kill-switch with the default 28 px takeover threshold and `(0, 0)` panic corner enabled.
    pub fn new() -> Self {
        Self::with_threshold_px(DEFAULT_TAKEOVER_THRESHOLD_PX)
    }

    /// Creates a new kill-switch with a custom displacement threshold in pixels.
    pub fn with_threshold_px(threshold_px: f64) -> Self {
        let clamped = if threshold_px.is_finite() && threshold_px > 0.0 {
            threshold_px
        } else {
            DEFAULT_TAKEOVER_THRESHOLD_PX
        };
        Self {
            tripped: AtomicBool::new(false),
            trip_count: AtomicU64::new(0),
            inner: Mutex::new(KillSwitchInner {
                last_agent_pos: None,
                last_agent_move_ms: 0,
                threshold_px: clamped,
                idle_rearm_ms: DEFAULT_IDLE_REARM_MS,
                panic_corner_enabled: true,
                panic_corner_radius_px: DEFAULT_PANIC_CORNER_RADIUS_PX,
                last_event: None,
            }),
        }
    }

    /// Fast lock-free check indicating whether automation is currently halted.
    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    /// Total number of times the kill-switch has transitioned into the tripped state.
    pub fn trip_count(&self) -> u64 {
        self.trip_count.load(Ordering::Relaxed)
    }

    /// Updates the displacement threshold (in pixels) for human cursor takeover detection.
    pub fn set_threshold_px(&self, threshold_px: f64) {
        if !threshold_px.is_finite() || threshold_px <= 0.0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.threshold_px = threshold_px;
    }

    /// Returns the active displacement threshold in pixels.
    pub fn threshold_px(&self) -> f64 {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.threshold_px
    }

    /// Configures the idle gap (in ms) after which expected cursor position re-syncs between
    /// separate turns (`0` disables idle re-arm and enforces strict displacement across idle gaps).
    pub fn set_idle_rearm_ms(&self, idle_rearm_ms: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.idle_rearm_ms = idle_rearm_ms;
    }

    /// Returns the active idle re-arm window in milliseconds.
    pub fn idle_rearm_ms(&self) -> u64 {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.idle_rearm_ms
    }

    /// Enables or disables the top-left `(0, 0)` panic-corner trigger.
    pub fn set_panic_corner_enabled(&self, enabled: bool) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.panic_corner_enabled = enabled;
    }

    /// Sets the panic corner radius in pixels around `(0, 0)`.
    pub fn set_panic_corner_radius_px(&self, radius_px: i32) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.panic_corner_radius_px = radius_px.max(0);
    }

    /// Records the cursor position that TALON itself just commanded.
    ///
    /// Does NOT clear a tripped kill-switch.
    pub fn record_agent_cursor(&self, pos: Point, now_ms: u64) {
        if self.is_tripped() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_agent_pos = Some(pos);
        inner.last_agent_move_ms = now_ms;
    }

    /// Returns the last recorded agent cursor position and timestamp, if any.
    pub fn last_agent_cursor(&self) -> Option<(Point, u64)> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_agent_pos.map(|p| (p, inner.last_agent_move_ms))
    }

    /// Compares the actual OS cursor position against TALON's last expected cursor position.
    ///
    /// Immediately trips the kill-switch and returns `Some(TakeoverEvent)` if:
    /// - The kill-switch is already tripped (latched until explicit [`Self::reset`]).
    /// - The cursor entered the top-left `(0, 0)` emergency panic corner (when enabled and not
    ///   placed there by TALON itself).
    /// - The cursor moved by strictly more than `threshold_px` (default 28 px) from TALON's
    ///   expected position.
    pub fn check_human_takeover(
        &self,
        actual_cursor: Point,
        now_ms: u64,
    ) -> Option<TakeoverEvent> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if self.tripped.load(Ordering::SeqCst) {
            return Some(inner.last_event.clone().unwrap_or(TakeoverEvent {
                kind: TripKind::ManualTrip,
                reason: "kill-switch is tripped and awaiting explicit reset".to_string(),
                expected_pos: inner.last_agent_pos,
                actual_pos: Some(actual_cursor),
                displacement_px: 0.0,
                timestamp_ms: now_ms,
            }));
        }

        // Check corner panic-zone (0, 0) unless TALON itself placed cursor within that corner.
        let in_panic_corner = inner.panic_corner_enabled
            && actual_cursor.x >= 0
            && actual_cursor.y >= 0
            && actual_cursor.x <= inner.panic_corner_radius_px
            && actual_cursor.y <= inner.panic_corner_radius_px;

        if in_panic_corner {
            let agent_was_in_corner = inner.last_agent_pos.is_some_and(|p| {
                p.x >= 0
                    && p.y >= 0
                    && p.x <= inner.panic_corner_radius_px
                    && p.y <= inner.panic_corner_radius_px
            });
            if !agent_was_in_corner {
                let dist = inner
                    .last_agent_pos
                    .map_or(0.0, |expected| expected.distance_to(actual_cursor));
                let event = TakeoverEvent {
                    kind: TripKind::CornerPanicZone,
                    reason: format!(
                        "cursor entered emergency panic corner at ({}, {}); halting all automation",
                        actual_cursor.x, actual_cursor.y
                    ),
                    expected_pos: inner.last_agent_pos,
                    actual_pos: Some(actual_cursor),
                    displacement_px: dist,
                    timestamp_ms: now_ms,
                };
                self.tripped.store(true, Ordering::SeqCst);
                self.trip_count.fetch_add(1, Ordering::Relaxed);
                inner.last_event = Some(event.clone());
                return Some(event);
            }
        }

        if let Some(expected) = inner.last_agent_pos {
            let idle_gap_ms = now_ms.saturating_sub(inner.last_agent_move_ms);
            if inner.idle_rearm_ms > 0
                && inner.last_agent_move_ms > 0
                && idle_gap_ms > inner.idle_rearm_ms
            {
                // Agent was idle between separate turns: resync baseline cleanly instead of
                // falsely tripping on natural human cursor movement while the user was chatting.
                inner.last_agent_pos = Some(actual_cursor);
                inner.last_agent_move_ms = now_ms;
                return None;
            }
            let dist = expected.distance_to(actual_cursor);
            if dist > inner.threshold_px {
                let event = TakeoverEvent {
                    kind: TripKind::HumanCursorTakeover,
                    reason: format!(
                        "human mouse takeover detected: cursor displaced {:.1}px (threshold {:.1}px) from expected ({}, {}) to ({}, {})",
                        dist, inner.threshold_px, expected.x, expected.y, actual_cursor.x, actual_cursor.y
                    ),
                    expected_pos: Some(expected),
                    actual_pos: Some(actual_cursor),
                    displacement_px: dist,
                    timestamp_ms: now_ms,
                };
                self.tripped.store(true, Ordering::SeqCst);
                self.trip_count.fetch_add(1, Ordering::Relaxed);
                inner.last_event = Some(event.clone());
                return Some(event);
            }
        }

        None
    }

    /// Immediately trips the kill-switch with a human-readable reason.
    pub fn trip(&self, reason: impl Into<String>) -> TakeoverEvent {
        self.trip_with_kind(TripKind::ManualTrip, reason, now_unix_ms())
    }

    /// Immediately trips the kill-switch with a specific [`TripKind`] and timestamp.
    pub fn trip_with_kind(
        &self,
        kind: TripKind,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> TakeoverEvent {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let was_tripped = self.tripped.swap(true, Ordering::SeqCst);
        if !was_tripped {
            self.trip_count.fetch_add(1, Ordering::Relaxed);
        }
        let event = TakeoverEvent {
            kind,
            reason: reason.into(),
            expected_pos: inner.last_agent_pos,
            actual_pos: None,
            displacement_px: 0.0,
            timestamp_ms: now_ms,
        };
        inner.last_event = Some(event.clone());
        event
    }

    /// Inspects a bilingual (Arabic + English) voice transcript for emergency stop commands
    /// (`"توقف"`, `"قف"`, `"أوقف"`, `"إيقاف"`, `"stop"`, `"halt"`, `"abort"`, `"freeze"`).
    ///
    /// If detected, immediately trips the kill-switch and returns the [`TakeoverEvent`].
    pub fn check_voice_stop(&self, transcript: &str, now_ms: u64) -> Option<TakeoverEvent> {
        if is_voice_stop_phrase(transcript) {
            Some(self.trip_with_kind(
                TripKind::VoiceStopCommand,
                format!("emergency vocal stop command received: '{}'", transcript.trim()),
                now_ms,
            ))
        } else {
            None
        }
    }

    /// Explicitly resets a tripped kill-switch so automation may resume.
    ///
    /// Clears `last_agent_pos` to prevent stale cursor coordinates from immediately
    /// re-tripping on the first resumed check. Returns `true` if it was previously tripped.
    pub fn reset(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let was_tripped = self.tripped.swap(false, Ordering::SeqCst);
        inner.last_agent_pos = None;
        inner.last_agent_move_ms = 0;
        inner.last_event = None;
        was_tripped
    }

    /// Returns the most recent trip event while tripped (or `None` when armed/clear).
    pub fn last_event(&self) -> Option<TakeoverEvent> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_event.clone()
    }

    pub fn status_json(&self) -> JsonValue {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        JsonValue::obj([
            ("tripped", JsonValue::from(self.is_tripped())),
            ("trip_count", JsonValue::from(self.trip_count())),
            ("threshold_px", JsonValue::from(inner.threshold_px)),
            ("idle_rearm_ms", JsonValue::from(inner.idle_rearm_ms)),
            (
                "panic_corner_enabled",
                JsonValue::from(inner.panic_corner_enabled),
            ),
            (
                "last_agent_pos",
                match inner.last_agent_pos {
                    Some(p) => p.to_json(),
                    None => JsonValue::Null,
                },
            ),
            (
                "last_event",
                match &inner.last_event {
                    Some(e) => e.to_json(),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}

/// Checks whether a spoken transcript expresses an immediate stop/kill-switch intent in Arabic or English.
pub fn is_voice_stop_phrase(transcript: &str) -> bool {
    let norm = normalize_voice_text(transcript);
    if norm.is_empty() {
        return false;
    }

    const EXACT_OR_WORD_STOPS: &[&str] = &[
        "stop",
        "halt",
        "abort",
        "freeze",
        "killswitch",
        "توقف",
        "توقفي",
        "قف",
        "اوقف",
        "ايقاف",
        "ستوب",
        "وقف",
    ];

    const PHRASE_STOPS: &[&str] = &[
        "emergency stop",
        "kill switch",
        "stop now",
        "stop everything",
        "abort now",
        "توقف الان",
        "توقف فورا",
        "ايقاف طارئ",
        "ايقاف فوري",
        "اوقف كل شيء",
        "وقف كل شي",
    ];

    for phrase in PHRASE_STOPS {
        if norm.contains(phrase) {
            return true;
        }
    }

    for word in norm.split_whitespace() {
        if EXACT_OR_WORD_STOPS.contains(&word) {
            return true;
        }
    }

    false
}

fn normalize_voice_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_space = true;
    for ch in input.chars() {
        // Strip Arabic diacritics (tashkeel), tatweel, soft hyphen, ALM, and zero-width/BiDi marks.
        if matches!(
            ch,
            '\u{00AD}'
                | '\u{0610}'..='\u{061A}'
                | '\u{061C}'
                | '\u{0640}'
                | '\u{064B}'..='\u{065F}'
                | '\u{0670}'
                | '\u{06D6}'..='\u{06ED}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        ) {
            continue;
        }
        let mapped = match ch {
            'أ' | 'إ' | 'آ' | 'ٱ' => 'ا',
            'ة' => 'ه',
            'ى' | 'ئ' => 'ي',
            'ؤ' => 'و',
            c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
            c if c.is_alphabetic() => c,
            _ => ' ',
        };
        if mapped == ' ' {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(mapped);
            last_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}
