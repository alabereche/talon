//! Focus-Lock Engine for TALON.
//!
//! Eliminates cross-window input mixups by binding desktop automation to a specific
//! target window (`id`, `pid`, `app_class`, `title`) and verifying immediately before
//! every mouse click, drag, or keystroke that focus has not been stolen by a popup,
//! toast notification, chat window, or background process.

use std::fmt;

use talon_core::audit::now_unix_ms;
use talon_core::{JsonValue, WindowInfo};

/// Policy governing how window titles are matched during focus verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TitleMatchPolicy {
    /// Window title must match the locked title verbatim (strictest, default).
    #[default]
    Exact,
    /// Window title must start with the locked title (useful for tabs/unsaved markers).
    Prefix,
    /// Ignore title changes as long as `id`, `pid`, and `app_class` match.
    IgnoreTitle,
}

impl TitleMatchPolicy {
    pub const fn as_str(&self) -> &'static str {
        match self {
            TitleMatchPolicy::Exact => "exact",
            TitleMatchPolicy::Prefix => "prefix",
            TitleMatchPolicy::IgnoreTitle => "ignore_title",
        }
    }
}

/// Snapshot of the window currently locked by the Focus-Lock engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedWindow {
    pub id: u64,
    pub pid: u32,
    pub title: String,
    pub app_class: String,
    pub locked_at_ms: u64,
}

impl LockedWindow {
    /// Creates a [`LockedWindow`] from an OS [`WindowInfo`] at the given timestamp.
    pub fn from_window(window: &WindowInfo, locked_at_ms: u64) -> Self {
        Self {
            id: window.id,
            pid: window.pid,
            title: window.title.clone(),
            app_class: window.app_class.clone(),
            locked_at_ms,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("id", JsonValue::from(self.id)),
            ("pid", JsonValue::from(self.pid)),
            ("title", JsonValue::from(self.title.as_str())),
            ("app_class", JsonValue::from(self.app_class.as_str())),
            ("locked_at_ms", JsonValue::from(self.locked_at_ms)),
        ])
    }
}

/// Specific reason why focus verification aborted an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusMismatchKind {
    /// Focus lock is required by policy, but no window is currently locked.
    LockRequiredButUnset,
    /// No active window was reported by the OS while a focus lock is held.
    NoActiveWindow,
    /// Active window ID differs from the locked target (e.g., popup stole focus).
    WindowIdMismatch,
    /// Active window process ID differs from the locked target.
    PidMismatch,
    /// Active window application class differs from the locked target.
    AppClassMismatch,
    /// Active window title changed unexpectedly under the configured policy.
    TitleMismatch,
}

impl FocusMismatchKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            FocusMismatchKind::LockRequiredButUnset => "lock_required_but_unset",
            FocusMismatchKind::NoActiveWindow => "no_active_window",
            FocusMismatchKind::WindowIdMismatch => "window_id_mismatch",
            FocusMismatchKind::PidMismatch => "pid_mismatch",
            FocusMismatchKind::AppClassMismatch => "app_class_mismatch",
            FocusMismatchKind::TitleMismatch => "title_mismatch",
        }
    }
}

/// Detailed error returned when active window focus diverges from the locked target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FocusMismatchError {
    pub kind: FocusMismatchKind,
    pub expected: Option<Box<LockedWindow>>,
    pub actual: Option<Box<WindowInfo>>,
    pub reason: String,
}

impl FocusMismatchError {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("kind", JsonValue::from(self.kind.as_str())),
            (
                "expected",
                match &self.expected {
                    Some(l) => l.to_json(),
                    None => JsonValue::Null,
                },
            ),
            (
                "actual",
                match &self.actual {
                    Some(w) => w.to_json(),
                    None => JsonValue::Null,
                },
            ),
            ("reason", JsonValue::from(self.reason.as_str())),
        ])
    }
}

impl fmt::Display for FocusMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "focus lock aborted ({}): {}", self.kind.as_str(), self.reason)
    }
}

impl std::error::Error for FocusMismatchError {}

/// Stateful Focus-Lock verifier protecting every input action against focus stealing.
#[derive(Debug, Clone, Default)]
pub struct FocusLock {
    locked: Option<LockedWindow>,
    title_policy: TitleMatchPolicy,
    require_lock: bool,
    /// When `true`, the lock was placed by an operator (Control Center UI/API) and cannot be
    /// unlocked or overwritten by untrusted MCP tool calls.
    operator_locked: bool,
}

impl FocusLock {
    /// Creates an unlocked `FocusLock` with strict exact title matching.
    pub fn new() -> Self {
        Self {
            locked: None,
            title_policy: TitleMatchPolicy::Exact,
            require_lock: false,
            operator_locked: false,
        }
    }

    /// Configures whether actions must fail if no window has been explicitly locked.
    pub fn set_require_lock(&mut self, required: bool) {
        self.require_lock = required;
    }

    /// Returns whether an active focus lock is mandatory before input actions.
    pub fn require_lock(&self) -> bool {
        self.require_lock
    }

    /// Returns `true` if the active focus lock was set by the operator and is protected from MCP unlock.
    pub fn is_operator_locked(&self) -> bool {
        self.locked.is_some() && self.operator_locked
    }

    /// Configures how titles are compared during [`Self::verify_focus`].
    pub fn set_title_policy(&mut self, policy: TitleMatchPolicy) {
        self.title_policy = policy;
    }

    /// Returns the active [`TitleMatchPolicy`].
    pub fn title_policy(&self) -> TitleMatchPolicy {
        self.title_policy
    }

    /// Locks automation focus to `window` using the current wall-clock timestamp.
    pub fn lock(&mut self, window: &WindowInfo) -> LockedWindow {
        self.lock_at(window, now_unix_ms())
    }

    /// Locks automation focus to `window` with an explicit UNIX timestamp in milliseconds.
    pub fn lock_at(&mut self, window: &WindowInfo, now_ms: u64) -> LockedWindow {
        let locked = LockedWindow::from_window(window, now_ms);
        self.locked = Some(locked.clone());
        locked
    }

    /// Operator-initiated lock that cannot be cleared or retargeted by untrusted MCP calls.
    pub fn lock_operator(&mut self, window: &WindowInfo) -> LockedWindow {
        let locked = self.lock_at(window, now_unix_ms());
        self.operator_locked = true;
        locked
    }

    /// Agent/MCP lock attempt: succeeds unless an operator-enforced lock is currently held.
    pub fn lock_agent(&mut self, window: &WindowInfo) -> Result<LockedWindow, &'static str> {
        if self.is_operator_locked() {
            return Err("focus lock is held by the human operator and cannot be retargeted via MCP");
        }
        Ok(self.lock(window))
    }

    /// Releases the current focus lock (operator/internal), returning the previously locked window.
    pub fn unlock(&mut self) -> Option<LockedWindow> {
        self.operator_locked = false;
        self.locked.take()
    }

    /// Agent/MCP unlock attempt: refuses to clear an operator-enforced lock.
    pub fn unlock_agent(&mut self) -> Result<Option<LockedWindow>, &'static str> {
        if self.is_operator_locked() {
            return Err("focus lock is held by the human operator and cannot be unlocked via MCP");
        }
        Ok(self.unlock())
    }

    /// Returns the currently locked window, if any.
    pub fn current(&self) -> Option<&LockedWindow> {
        self.locked.as_ref()
    }

    /// Returns `true` if a target window is currently locked.
    pub fn is_locked(&self) -> bool {
        self.locked.is_some()
    }

    /// Verifies immediately before an input action that the OS active window still matches
    /// the locked target window's ID, PID, class, and title.
    pub fn verify_focus(&self, active: Option<&WindowInfo>) -> Result<(), FocusMismatchError> {
        let locked = match &self.locked {
            Some(l) => l,
            None => {
                if self.require_lock {
                    return Err(FocusMismatchError {
                        kind: FocusMismatchKind::LockRequiredButUnset,
                        expected: None,
                        actual: active.cloned().map(Box::new),
                        reason: "focus lock is required before sending input, but no window is locked"
                            .to_string(),
                    });
                }
                return Ok(());
            }
        };

        let win = match active {
            Some(w) => w,
            None => {
                return Err(FocusMismatchError {
                    kind: FocusMismatchKind::NoActiveWindow,
                    expected: Some(Box::new(locked.clone())),
                    actual: None,
                    reason: format!(
                        "expected locked window '{}' (id={}, class='{}'), but OS reported no active window",
                        locked.title, locked.id, locked.app_class
                    ),
                });
            }
        };

        if win.id != locked.id {
            return Err(FocusMismatchError {
                kind: FocusMismatchKind::WindowIdMismatch,
                expected: Some(Box::new(locked.clone())),
                actual: Some(Box::new(win.clone())),
                reason: format!(
                    "focus stolen by '{}' (id={}, class='{}'); expected locked window '{}' (id={}, class='{}')",
                    win.title, win.id, win.app_class, locked.title, locked.id, locked.app_class
                ),
            });
        }

        if locked.pid != 0 && win.pid != locked.pid {
            return Err(FocusMismatchError {
                kind: FocusMismatchKind::PidMismatch,
                expected: Some(Box::new(locked.clone())),
                actual: Some(Box::new(win.clone())),
                reason: format!(
                    "window id={} PID changed from {} to {} ('{}')",
                    locked.id, locked.pid, win.pid, win.title
                ),
            });
        }

        if win.app_class != locked.app_class {
            return Err(FocusMismatchError {
                kind: FocusMismatchKind::AppClassMismatch,
                expected: Some(Box::new(locked.clone())),
                actual: Some(Box::new(win.clone())),
                reason: format!(
                    "window id={} app_class changed from '{}' to '{}'",
                    locked.id, locked.app_class, win.app_class
                ),
            });
        }

        let title_ok = match self.title_policy {
            TitleMatchPolicy::Exact => win.title == locked.title,
            TitleMatchPolicy::Prefix => win.title.starts_with(&locked.title),
            TitleMatchPolicy::IgnoreTitle => true,
        };

        if !title_ok {
            return Err(FocusMismatchError {
                kind: FocusMismatchKind::TitleMismatch,
                expected: Some(Box::new(locked.clone())),
                actual: Some(Box::new(win.clone())),
                reason: format!(
                    "window id={} title changed from '{}' to '{}' under {:?} policy",
                    locked.id, locked.title, win.title, self.title_policy
                ),
            });
        }

        Ok(())
    }

    pub fn status_json(&self) -> JsonValue {
        JsonValue::obj([
            ("locked", JsonValue::from(self.is_locked())),
            ("operator_locked", JsonValue::from(self.is_operator_locked())),
            ("require_lock", JsonValue::from(self.require_lock)),
            ("title_policy", JsonValue::from(self.title_policy.as_str())),
            (
                "window",
                match &self.locked {
                    Some(l) => l.to_json(),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}
