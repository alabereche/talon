//! Cross-platform interactive synthetic desktop simulator (`1280x720` RGBA)
//! for headless demos, deterministic CI verification, Control Center live
//! preview streaming, and safety chaos testing (Focus-Lock & Kill-Switch).
//!
//! Renders three realistic interactive applications onto a real RGBA framebuffer:
//! 1. **TALON Code Studio** (`TalonCode`) — code editor, terminal input, Run Tests,
//!    Save Draft, Auto-Format checkbox, and scrollable build output log.
//! 2. **Enterprise Finance & Mail** (`TalonFinance`) — recipient/amount fields,
//!    sensitive Password field (`UiRole::PasswordField`, visually masked & redacted),
//!    `"Wire Transfer $25,000"` and `"Delete Forever — حذف نهائي"` danger buttons,
//!    and scrollable transaction/inbox list.
//! 3. **TALON Docs Browser** (`TalonBrowser`) — bilingual Arabic + English search
//!    and notes inputs (`"بحث"`, `"مرحبا TALON"`), RTL checkbox, and scrollable docs.

use std::sync::Mutex;

use talon_core::{
    FrameRgba, MouseButton, Point, Rect, ScrollDirection, TalonError, UiNode, UiRole, WindowInfo,
};

use crate::driver::DesktopDriver;

/// Default virtual desktop width in pixels.
pub const VIRTUAL_SCREEN_WIDTH: u32 = 1280;
/// Default virtual desktop height in pixels.
pub const VIRTUAL_SCREEN_HEIGHT: u32 = 720;

const TASKBAR_Y: i32 = 678;
const MAX_VIRTUAL_EVENTS: usize = 1024;
const MAX_VIRTUAL_LOG_LINES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WidgetStyle {
    Default,
    Primary,
    Success,
    Warning,
    Danger,
}

#[derive(Debug, Clone)]
struct SimWidget {
    node_id: String,
    role: UiRole,
    name: String,
    value: String,
    bounds: Rect,
    enabled: bool,
    sensitive: bool,
    checked: bool,
    click_count: u32,
    style: WidgetStyle,
}

#[derive(Debug, Clone)]
struct SimWindow {
    id: u64,
    pid: u32,
    title: String,
    app_class: String,
    bounds: Rect,
    is_visible: bool,
    is_popup: bool,
    status_line: String,
    scroll_offset: i32,
    log_lines: Vec<String>,
    widgets: Vec<SimWidget>,
}

impl SimWindow {
    fn push_log(&mut self, line: String) {
        if self.log_lines.len() >= MAX_VIRTUAL_LOG_LINES {
            let drain = self.log_lines.len() - MAX_VIRTUAL_LOG_LINES + 1;
            self.log_lines.drain(..drain);
        }
        self.log_lines.push(line);
    }

    fn push_log_front(&mut self, line: String) {
        self.log_lines.insert(0, line);
        if self.log_lines.len() > MAX_VIRTUAL_LOG_LINES {
            self.log_lines.truncate(MAX_VIRTUAL_LOG_LINES);
        }
    }
}

struct DesktopState {
    width: u32,
    height: u32,
    cursor: Point,
    active_window_id: u64,
    z_order: Vec<u64>, // back-to-front window IDs
    focused_widget: Option<(u64, String)>,
    select_all_active: bool,
    hovered_widget: Option<String>,
    clipboard: String,
    windows: Vec<SimWindow>,
    next_window_id: u64,
    next_popup_id: u64,
    next_pid: u32,
    events: Vec<String>,
    dirty: bool,
    cached_frame: FrameRgba,
}

impl DesktopState {
    fn push_event(&mut self, ev: String) {
        if self.events.len() >= MAX_VIRTUAL_EVENTS {
            let drain = self.events.len() - MAX_VIRTUAL_EVENTS + 1;
            self.events.drain(..drain);
        }
        self.events.push(ev);
    }
}

/// Interactive, deterministic 1280x720 virtual desktop implementing [`DesktopDriver`].
pub struct VirtualDesktopDriver {
    state: Mutex<DesktopState>,
}

impl Default for VirtualDesktopDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualDesktopDriver {
    /// Creates a new 1280x720 interactive virtual desktop pre-populated with
    /// TALON Code Studio, Enterprise Finance & Mail, and TALON Docs Browser.
    pub fn new() -> Self {
        let windows = build_default_windows();
        let z_order: Vec<u64> = windows.iter().map(|w| w.id).collect();
        let active_window_id = 1001;
        let cached_frame = FrameRgba::blank(VIRTUAL_SCREEN_WIDTH, VIRTUAL_SCREEN_HEIGHT)
            .expect("1280x720 framebuffer allocation");

        let mut state = DesktopState {
            width: VIRTUAL_SCREEN_WIDTH,
            height: VIRTUAL_SCREEN_HEIGHT,
            cursor: Point::new(640, 360),
            active_window_id,
            z_order,
            focused_widget: Some((1001, "terminal_input".to_string())),
            select_all_active: false,
            hovered_widget: None,
            clipboard: String::new(),
            windows,
            next_window_id: 2001,
            next_popup_id: 9001,
            next_pid: 50001,
            events: Vec::new(),
            dirty: true,
            cached_frame,
        };
        render_desktop(&mut state);
        Self {
            state: Mutex::new(state),
        }
    }

    /// Simulates a sudden mid-flight window focus steal (e.g., an urgent chat
    /// notification or system alert popping up on top of the active application).
    ///
    /// Used to verify TALON's Focus-Lock guard in tests and live Control Center demos.
    pub fn inject_focus_steal(&self, title: &str, app_class: &str) -> Result<WindowInfo, TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;

        let id = st.next_popup_id;
        st.next_popup_id += 1;
        let pid = st.next_pid;
        st.next_pid += 1;

        let bounds = Rect::new(390, 210, 500, 220);
        let popup = SimWindow {
            id,
            pid,
            title: title.to_string(),
            app_class: app_class.to_string(),
            bounds,
            is_visible: true,
            is_popup: true,
            status_line: "FOCUS STOLEN — Interrupt Notification".to_string(),
            scroll_offset: 0,
            log_lines: vec![
                format!("Popup from {} interrupted active focus!", app_class),
                "Click Dismiss or press Escape to close.".to_string(),
            ],
            widgets: vec![
                SimWidget {
                    node_id: format!("popup_{}_reply", id),
                    role: UiRole::TextField,
                    name: "Quick Reply".to_string(),
                    value: String::new(),
                    bounds: Rect::new(412, 310, 320, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: format!("popup_{}_dismiss", id),
                    role: UiRole::Button,
                    name: "Dismiss".to_string(),
                    value: String::new(),
                    bounds: Rect::new(746, 310, 122, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Warning,
                },
            ],
        };

        let info = WindowInfo {
            id: popup.id,
            pid: popup.pid,
            title: popup.title.clone(),
            app_class: popup.app_class.clone(),
            bounds: popup.bounds,
            is_active: true,
            is_visible: true,
        };

        st.windows.push(popup);
        st.z_order.retain(|&w| w != id);
        st.z_order.push(id);
        st.active_window_id = id;
        st.focused_widget = Some((id, format!("popup_{}_reply", id)));
        st.select_all_active = false;
        st.events
            .push(format!("focus_steal: id={} title='{}'", id, title));
        st.dirty = true;
        render_desktop(&mut st);
        Ok(info)
    }

    /// Removes all injected focus-steal popup windows and restores focus to the
    /// topmost remaining window. Returns the number of popups dismissed.
    pub fn dismiss_injected_popups(&self) -> Result<usize, TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;

        let before = st.windows.len();
        st.windows.retain(|w| !w.is_popup);
        let removed = before - st.windows.len();
        if removed > 0 {
            let valid_ids: Vec<u64> = st.windows.iter().map(|w| w.id).collect();
            st.z_order.retain(|id| valid_ids.contains(id));
            if !valid_ids.contains(&st.active_window_id) {
                st.active_window_id = st.z_order.last().copied().unwrap_or(1001);
                st.focused_widget = None;
            }
            st.push_event(format!("dismiss_popups: count={}", removed));
            st.dirty = true;
            render_desktop(&mut st);
        }
        Ok(removed)
    }

    /// Simulates a human physically moving the mouse by `(dx, dy)` pixels directly
    /// at the OS level, triggering TALON's Human Takeover Kill-Switch during motion.
    pub fn inject_human_cursor_move(&self, dx: i32, dy: i32) -> Result<Point, TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;

        let nx = (st.cursor.x + dx).clamp(0, (st.width as i32) - 1);
        let ny = (st.cursor.y + dy).clamp(0, (st.height as i32) - 1);
        st.cursor = Point::new(nx, ny);
        st.events
            .push(format!("human_cursor_nudge: ({}, {}) -> ({}, {})", dx, dy, nx, ny));
        st.dirty = true;
        render_desktop(&mut st);
        Ok(st.cursor)
    }

    /// Returns the current value of a simulated widget by its `node_id`.
    pub fn widget_value(&self, node_id: &str) -> Option<String> {
        let st = self.state.lock().ok()?;
        for w in &st.windows {
            if let Some(widget) = w.widgets.iter().find(|wd| wd.node_id == node_id) {
                return Some(widget.value.clone());
            }
        }
        None
    }

    /// Returns the bounding rectangle of a simulated widget by its `node_id`.
    pub fn widget_bounds(&self, node_id: &str) -> Option<Rect> {
        let st = self.state.lock().ok()?;
        for w in &st.windows {
            if let Some(widget) = w.widgets.iter().find(|wd| wd.node_id == node_id) {
                return Some(widget.bounds);
            }
        }
        None
    }

    /// Returns how many times a button or widget has been clicked.
    pub fn button_click_count(&self, node_id: &str) -> u32 {
        let Ok(st) = self.state.lock() else {
            return 0;
        };
        for w in &st.windows {
            if let Some(widget) = w.widgets.iter().find(|wd| wd.node_id == node_id) {
                return widget.click_count;
            }
        }
        0
    }

    /// Returns the checked state of a checkbox widget by `node_id`.
    pub fn checkbox_checked(&self, node_id: &str) -> Option<bool> {
        let st = self.state.lock().ok()?;
        for w in &st.windows {
            if let Some(widget) = w.widgets.iter().find(|wd| wd.node_id == node_id) {
                return Some(widget.checked);
            }
        }
        None
    }

    /// Returns the current scroll offset (in lines) for `window_id`.
    pub fn scroll_offset(&self, window_id: u64) -> i32 {
        let Ok(st) = self.state.lock() else {
            return 0;
        };
        st.windows
            .iter()
            .find(|w| w.id == window_id)
            .map(|w| w.scroll_offset)
            .unwrap_or(0)
    }

    /// Returns the currently focused widget's `node_id`, if any.
    pub fn focused_widget_id(&self) -> Option<String> {
        let st = self.state.lock().ok()?;
        st.focused_widget.as_ref().map(|(_, id)| id.clone())
    }

    /// Looks up a window ID by `app_class` (e.g. `"TalonCode"`, `"TalonFinance"`, `"TalonBrowser"`).
    pub fn window_id_by_class(&self, app_class: &str) -> Option<u64> {
        let st = self.state.lock().ok()?;
        st.windows
            .iter()
            .find(|w| w.app_class == app_class)
            .map(|w| w.id)
    }

    /// Returns a snapshot of recent simulated interaction events.
    pub fn last_events(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|st| st.events.clone())
            .unwrap_or_default()
    }
}

impl DesktopDriver for VirtualDesktopDriver {
    fn backend_name(&self) -> &'static str {
        "virtual-desktop"
    }

    fn screen_size(&self) -> Result<(u32, u32), TalonError> {
        let st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        Ok((st.width, st.height))
    }

    fn capture_screen(&self, region: Option<Rect>) -> Result<FrameRgba, TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        if st.dirty {
            render_desktop(&mut st);
        }
        match region {
            None => Ok(st.cached_frame.clone()),
            Some(rect) => st.cached_frame.crop(rect),
        }
    }

    fn get_cursor_position(&self) -> Result<Point, TalonError> {
        let st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        Ok(st.cursor)
    }

    fn mouse_move_raw(&self, pt: Point) -> Result<(), TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        let clamped = Point::new(
            pt.x.clamp(0, (st.width as i32) - 1),
            pt.y.clamp(0, (st.height as i32) - 1),
        );
        if st.cursor != clamped {
            st.cursor = clamped;
            st.hovered_widget = hit_test_widget(&st, clamped).map(|(_, nid)| nid);
            st.dirty = true;
        }
        Ok(())
    }

    fn mouse_button(&self, button: MouseButton, press: bool) -> Result<(), TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        let pt = st.cursor;
        if !press {
            return Ok(());
        }

        if button != MouseButton::Left {
            st.push_event(format!(
                "mouse_click: button={} at ({},{})",
                button, pt.x, pt.y
            ));
            st.dirty = true;
            return Ok(());
        }

        // Check taskbar window switcher pills first.
        if pt.y >= TASKBAR_Y {
            if let Some(win_id) = hit_test_taskbar_pill(&st, pt) {
                focus_window_locked(&mut st, win_id);
                st.events
                    .push(format!("taskbar_focus: win_id={}", win_id));
                st.dirty = true;
            }
            return Ok(());
        }

        // Find topmost window containing `pt`.
        let hit_win = topmost_window_at(&st, pt);
        if let Some(win_id) = hit_win {
            focus_window_locked(&mut st, win_id);

            let hit_widget = st
                .windows
                .iter()
                .find(|w| w.id == win_id)
                .and_then(|w| {
                    w.widgets
                        .iter()
                        .find(|wd| wd.enabled && wd.bounds.contains_point(pt))
                        .map(|wd| (wd.node_id.clone(), wd.role))
                });

            if let Some((node_id, role)) = hit_widget {
                st.select_all_active = false;
                match role {
                    UiRole::TextField | UiRole::PasswordField => {
                        st.focused_widget = Some((win_id, node_id.clone()));
                        st.events
                            .push(format!("focus_input: win={} widget={}", win_id, node_id));
                    }
                    UiRole::Checkbox => {
                        st.focused_widget = Some((win_id, node_id.clone()));
                        if let Some(win) = st.windows.iter_mut().find(|w| w.id == win_id) {
                            if let Some(wd) = win.widgets.iter_mut().find(|x| x.node_id == node_id) {
                                wd.checked = !wd.checked;
                                wd.click_count += 1;
                                wd.value = if wd.checked {
                                    "checked".to_string()
                                } else {
                                    "unchecked".to_string()
                                };
                                win.status_line = format!(
                                    "{}: {}",
                                    wd.name,
                                    if wd.checked { "ON" } else { "OFF" }
                                );
                            }
                        }
                        st.events
                            .push(format!("toggle_checkbox: win={} widget={}", win_id, node_id));
                    }
                    UiRole::Button => {
                        st.focused_widget = Some((win_id, node_id.clone()));
                        trigger_button_action(&mut st, win_id, &node_id);
                    }
                    _ => {
                        st.focused_widget = Some((win_id, node_id.clone()));
                        st.events
                            .push(format!("click_widget: win={} widget={}", win_id, node_id));
                    }
                }
            } else {
                st.events
                    .push(format!("focus_window: win={} at ({},{})", win_id, pt.x, pt.y));
            }
            st.dirty = true;
        }
        Ok(())
    }

    fn mouse_scroll(&self, dir: ScrollDirection, clicks: u32) -> Result<(), TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        if clicks == 0 {
            return Ok(());
        }
        let target_win_id = topmost_window_at(&st, st.cursor).unwrap_or(st.active_window_id);
        let delta: i32 = match dir {
            ScrollDirection::Down | ScrollDirection::Right => clicks as i32,
            ScrollDirection::Up | ScrollDirection::Left => -(clicks as i32),
        };
        if let Some(win) = st.windows.iter_mut().find(|w| w.id == target_win_id) {
            let max_scroll = (win.log_lines.len() as i32).saturating_sub(3).max(0);
            win.scroll_offset = (win.scroll_offset + delta).clamp(0, max_scroll);
            win.status_line = format!("Scrolled {} (offset={})", dir, win.scroll_offset);
        }
        st.push_event(format!(
            "scroll: win={} dir={} clicks={}",
            target_win_id, dir, clicks
        ));
        st.dirty = true;
        Ok(())
    }

    fn type_text(&self, text: &str) -> Result<(), TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        if text.is_empty() {
            return Ok(());
        }

        // Ensure a text widget in the active window is targeted if possible.
        let target = st
            .focused_widget
            .clone()
            .filter(|(wid, _)| *wid == st.active_window_id)
            .or_else(|| {
                st.windows
                    .iter()
                    .find(|w| w.id == st.active_window_id)
                    .and_then(|w| {
                        w.widgets
                            .iter()
                            .find(|wd| matches!(wd.role, UiRole::TextField | UiRole::PasswordField))
                            .map(|wd| (w.id, wd.node_id.clone()))
                    })
            });

        if let Some((win_id, node_id)) = target {
            let clear_first = st.select_all_active;
            st.select_all_active = false;
            if let Some(win) = st.windows.iter_mut().find(|w| w.id == win_id) {
                if let Some(wd) = win.widgets.iter_mut().find(|x| x.node_id == node_id) {
                    if matches!(wd.role, UiRole::TextField | UiRole::PasswordField) {
                        if clear_first {
                            wd.value.clear();
                        }
                        for ch in text.chars() {
                            match ch {
                                '\x08' => {
                                    wd.value.pop();
                                }
                                '\r' => {}
                                '\n' => {
                                    if wd.node_id == "code_editor" {
                                        wd.value.push('\n');
                                    } else {
                                        win.status_line = format!("Submitted: {}", wd.name);
                                    }
                                }
                                other => wd.value.push(other),
                            }
                        }
                        st.focused_widget = Some((win_id, node_id.clone()));
                        st.push_event(format!(
                            "type_text: win={} widget={} chars={}",
                            win_id,
                            node_id,
                            text.chars().count()
                        ));
                        st.dirty = true;
                    }
                }
            }
        }
        Ok(())
    }

    fn press_hotkey(&self, keys: &[String]) -> Result<(), TalonError> {
        if keys.is_empty() {
            return Err(TalonError::InvalidArgument(
                "press_hotkey requires at least one key".to_string(),
            ));
        }

        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;

        let norm: Vec<String> = keys
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .collect();
        let has_ctrl = norm
            .iter()
            .any(|k| matches!(k.as_str(), "ctrl" | "control" | "control_l" | "lctrl"));
        let has_alt = norm
            .iter()
            .any(|k| matches!(k.as_str(), "alt" | "alt_l" | "lalt" | "option"));
        let last = norm.last().map(String::as_str).unwrap_or("");

        if has_alt && last == "tab" {
            // Cycle active window through visible windows.
            let visible_ids: Vec<u64> = st
                .windows
                .iter()
                .filter(|w| w.is_visible)
                .map(|w| w.id)
                .collect();
            if visible_ids.len() >= 2 {
                let pos = visible_ids
                    .iter()
                    .position(|&id| id == st.active_window_id)
                    .unwrap_or(0);
                let next_id = visible_ids[(pos + 1) % visible_ids.len()];
                focus_window_locked(&mut st, next_id);
                st.push_event(format!("hotkey_alt_tab: active={}", next_id));
                st.dirty = true;
            }
        } else if has_ctrl && last == "c" {
            // Copy focused non-sensitive text field value into clipboard.
            if let Some((wid, nid)) = st.focused_widget.clone() {
                let copied = st
                    .windows
                    .iter()
                    .find(|w| w.id == wid)
                    .and_then(|w| w.widgets.iter().find(|x| x.node_id == nid))
                    .and_then(|wd| {
                        if wd.sensitive || wd.role.is_sensitive_role() {
                            None
                        } else {
                            Some(wd.value.clone())
                        }
                    });
                if let Some(val) = copied {
                    st.clipboard = val;
                    st.push_event(format!("hotkey_ctrl_c: widget={}", nid));
                }
            }
        } else if has_ctrl && last == "v" {
            // Paste clipboard into focused text field.
            let clip = st.clipboard.clone();
            if let Some((wid, nid)) = st.focused_widget.clone() {
                let clear_first = st.select_all_active;
                st.select_all_active = false;
                if let Some(win) = st.windows.iter_mut().find(|w| w.id == wid) {
                    if let Some(wd) = win.widgets.iter_mut().find(|x| x.node_id == nid) {
                        if matches!(wd.role, UiRole::TextField | UiRole::PasswordField) {
                            if clear_first {
                                wd.value.clear();
                            }
                            wd.value.push_str(&clip);
                            st.push_event(format!(
                                "hotkey_ctrl_v: widget={} chars={}",
                                nid,
                                clip.chars().count()
                            ));
                            st.dirty = true;
                        }
                    }
                }
            }
        } else if has_ctrl && last == "a" {
            st.select_all_active = true;
            st.push_event("hotkey_ctrl_a".to_string());
        } else if has_ctrl && last == "s" {
            let active_id = st.active_window_id;
            if let Some(win) = st.windows.iter_mut().find(|w| w.id == active_id) {
                win.status_line = "Saved successfully (Ctrl+S)".to_string();
                win.push_log("[Ctrl+S] Document saved.".to_string());
            }
            st.push_event(format!("hotkey_ctrl_s: win={}", active_id));
            st.dirty = true;
        } else if matches!(last, "backspace" | "bksp" | "delete" | "del") {
            if let Some((wid, nid)) = st.focused_widget.clone() {
                let clear_all = st.select_all_active;
                st.select_all_active = false;
                if let Some(win) = st.windows.iter_mut().find(|w| w.id == wid) {
                    if let Some(wd) = win.widgets.iter_mut().find(|x| x.node_id == nid) {
                        if matches!(wd.role, UiRole::TextField | UiRole::PasswordField) {
                            if clear_all {
                                wd.value.clear();
                            } else {
                                wd.value.pop();
                            }
                            st.dirty = true;
                        }
                    }
                }
            }
            st.push_event(format!("hotkey_{}", last));
        } else if matches!(last, "escape" | "esc") {
            let active_id = st.active_window_id;
            let is_popup = st
                .windows
                .iter()
                .find(|w| w.id == active_id)
                .map(|w| w.is_popup)
                .unwrap_or(false);
            if is_popup {
                st.windows.retain(|w| w.id != active_id);
                st.z_order.retain(|&id| id != active_id);
                st.active_window_id = st.z_order.last().copied().unwrap_or(1001);
                st.focused_widget = None;
                st.dirty = true;
            }
            st.push_event("hotkey_escape".to_string());
        } else if matches!(last, "return" | "enter") {
            let active_id = st.active_window_id;
            if let Some(win) = st.windows.iter_mut().find(|w| w.id == active_id) {
                win.status_line = "Submitted via Return".to_string();
                win.push_log("[Return] Command executed.".to_string());
            }
            st.events
                .push(format!("hotkey_return: win={}", active_id));
            st.dirty = true;
        } else {
            st.push_event(format!("hotkey: {}", norm.join("+")));
        }

        Ok(())
    }

    fn list_windows(&self) -> Result<Vec<WindowInfo>, TalonError> {
        let st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        let mut out = Vec::with_capacity(st.windows.len());
        for &wid in &st.z_order {
            if let Some(w) = st.windows.iter().find(|x| x.id == wid && x.is_visible) {
                out.push(WindowInfo {
                    id: w.id,
                    pid: w.pid,
                    title: w.title.clone(),
                    app_class: w.app_class.clone(),
                    bounds: w.bounds,
                    is_active: w.id == st.active_window_id,
                    is_visible: w.is_visible,
                });
            }
        }
        Ok(out)
    }

    fn active_window(&self) -> Result<Option<WindowInfo>, TalonError> {
        let st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        Ok(st
            .windows
            .iter()
            .find(|w| w.id == st.active_window_id && w.is_visible)
            .map(|w| WindowInfo {
                id: w.id,
                pid: w.pid,
                title: w.title.clone(),
                app_class: w.app_class.clone(),
                bounds: w.bounds,
                is_active: true,
                is_visible: w.is_visible,
            }))
    }

    fn focus_window(&self, window_id: u64) -> Result<(), TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        if !st.windows.iter().any(|w| w.id == window_id && w.is_visible) {
            return Err(TalonError::InvalidArgument(format!(
                "virtual window {} does not exist",
                window_id
            )));
        }
        focus_window_locked(&mut st, window_id);
        st.push_event(format!("focus_window: {}", window_id));
        st.dirty = true;
        Ok(())
    }

    fn close_window(&self, window_id: u64) -> Result<(), TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        let Some(win) = st.windows.iter_mut().find(|w| w.id == window_id && w.is_visible) else {
            return Err(TalonError::InvalidArgument(format!(
                "virtual window {} does not exist or is already closed",
                window_id
            )));
        };
        win.is_visible = false;
        st.z_order.retain(|&id| id != window_id);
        if let Some((fw, _)) = &st.focused_widget {
            if *fw == window_id {
                st.focused_widget = None;
            }
        }
        if st.active_window_id == window_id {
            st.active_window_id = st.z_order.last().copied().unwrap_or(0);
        }
        st.push_event(format!("close_window: {}", window_id));
        st.dirty = true;
        Ok(())
    }

    fn ui_tree(&self, window_id: Option<u64>) -> Result<Vec<UiNode>, TalonError> {
        let st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;

        let selected_ids: Vec<u64> = match window_id {
            Some(wid) => {
                if st.windows.iter().any(|w| w.id == wid && w.is_visible) {
                    vec![wid]
                } else {
                    Vec::new()
                }
            }
            None => {
                // Active window first, then remaining visible windows in z-order.
                let mut ids = Vec::with_capacity(st.z_order.len());
                if st.windows.iter().any(|w| w.id == st.active_window_id && w.is_visible) {
                    ids.push(st.active_window_id);
                }
                for &wid in st.z_order.iter().rev() {
                    if wid != st.active_window_id
                        && st.windows.iter().any(|w| w.id == wid && w.is_visible)
                    {
                        ids.push(wid);
                    }
                }
                ids
            }
        };

        let mut next_som_id: u32 = 1;
        let mut roots = Vec::with_capacity(selected_ids.len());

        for wid in selected_ids {
            let Some(win) = st.windows.iter().find(|w| w.id == wid) else {
                continue;
            };
            let win_som_id = next_som_id;
            next_som_id = next_som_id.saturating_add(1);

            let mut children = Vec::with_capacity(win.widgets.len());
            for wd in &win.widgets {
                let cid = next_som_id;
                next_som_id = next_som_id.saturating_add(1);
                let focused = st
                    .focused_widget
                    .as_ref()
                    .map(|(fw, fnid)| *fw == win.id && fnid == &wd.node_id)
                    .unwrap_or(false);
                let val = if wd.role == UiRole::ListItem {
                    Some(format!(
                        "scroll_offset={}, lines={}",
                        win.scroll_offset,
                        win.log_lines.len()
                    ))
                } else if wd.value.is_empty() && wd.role == UiRole::Button {
                    None
                } else {
                    Some(wd.value.clone())
                };
                children.push(UiNode {
                    som_id: cid,
                    node_id: wd.node_id.clone(),
                    role: wd.role,
                    name: wd.name.clone(),
                    value: val,
                    bounds: wd.bounds,
                    enabled: wd.enabled,
                    focused,
                    sensitive: wd.sensitive || wd.role.is_sensitive_role(),
                    children: Vec::new(),
                });
            }

            roots.push(UiNode {
                som_id: win_som_id,
                node_id: format!("vwin-{}", win.id),
                role: if win.is_popup {
                    UiRole::Dialog
                } else {
                    UiRole::Window
                },
                name: win.title.clone(),
                value: Some(win.app_class.clone()),
                bounds: win.bounds,
                enabled: win.is_visible,
                focused: win.id == st.active_window_id,
                sensitive: false,
                children,
            });
        }

        Ok(roots)
    }

    fn clipboard_get(&self) -> Result<String, TalonError> {
        let st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        Ok(st.clipboard.clone())
    }

    fn clipboard_set(&self, text: &str) -> Result<(), TalonError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;
        st.clipboard = text.to_string();
        st.events
            .push(format!("clipboard_set: chars={}", text.chars().count()));
        Ok(())
    }

    fn launch_app(&self, command: &str, args: &[String]) -> Result<u32, TalonError> {
        if command.trim().is_empty() {
            return Err(TalonError::InvalidArgument(
                "launch_app command must not be empty".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| TalonError::Internal("virtual desktop mutex poisoned".to_string()))?;

        let id = st.next_window_id;
        st.next_window_id += 1;
        let pid = st.next_pid;
        st.next_pid += 1;

        let offset = ((id - 2001) as i32 % 5) * 28;
        let bounds = Rect::new(260 + offset, 150 + offset, 520, 260);
        let cmd_line = if args.is_empty() {
            command.to_string()
        } else {
            format!("{} {}", command, args.join(" "))
        };

        let win = SimWindow {
            id,
            pid,
            title: format!("App: {}", cmd_line),
            app_class: command.to_string(),
            bounds,
            is_visible: true,
            is_popup: false,
            status_line: format!("Running PID {}", pid),
            scroll_offset: 0,
            log_lines: vec![
                format!("$ {}", cmd_line),
                format!("Process started with virtual PID {}", pid),
            ],
            widgets: vec![
                SimWidget {
                    node_id: format!("app_{}_input", id),
                    role: UiRole::TextField,
                    name: format!("{} Input", command),
                    value: String::new(),
                    bounds: Rect::new(bounds.x + 18, bounds.y + 62, 340, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: format!("app_{}_close", id),
                    role: UiRole::Button,
                    name: "Close".to_string(),
                    value: String::new(),
                    bounds: Rect::new(bounds.x + 372, bounds.y + 62, 126, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Primary,
                },
            ],
        };

        st.windows.push(win);
        st.z_order.push(id);
        st.active_window_id = id;
        st.focused_widget = Some((id, format!("app_{}_input", id)));
        st.events
            .push(format!("launch_app: cmd='{}' pid={} win={}", cmd_line, pid, id));
        st.dirty = true;
        Ok(pid)
    }
}

fn build_default_windows() -> Vec<SimWindow> {
    vec![
        // 1. Code Editor & Terminal
        SimWindow {
            id: 1001,
            pid: 1101,
            title: "TALON Code Studio — main.rs".to_string(),
            app_class: "TalonCode".to_string(),
            bounds: Rect::new(20, 18, 610, 356),
            is_visible: true,
            is_popup: false,
            status_line: "Ready | Rust 2021 | 0 warnings".to_string(),
            scroll_offset: 0,
            log_lines: vec![
                "[01] Compiling talon-core v0.2.0".to_string(),
                "[02] Compiling talon-os v0.2.0 (native X11 + Virtual)".to_string(),
                "[03] Linking libtalon_vision.a + libtalon_x11.a".to_string(),
                "[04] Safety Firewall: Guard ACTIVE".to_string(),
                "[05] Focus-Lock: ARMED".to_string(),
                "[06] Kill-Switch: ARMED (28px threshold)".to_string(),
                "[07] Ready for commands.".to_string(),
            ],
            widgets: vec![
                SimWidget {
                    node_id: "code_editor".to_string(),
                    role: UiRole::TextField,
                    name: "Editor Buffer".to_string(),
                    value: "fn main() { println!(\"Hello TALON\"); }".to_string(),
                    bounds: Rect::new(36, 70, 578, 72),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: "terminal_input".to_string(),
                    role: UiRole::TextField,
                    name: "Terminal Input".to_string(),
                    value: "cargo test -p talon-os".to_string(),
                    bounds: Rect::new(36, 166, 368, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: "btn_run_tests".to_string(),
                    role: UiRole::Button,
                    name: "Run Tests".to_string(),
                    value: String::new(),
                    bounds: Rect::new(416, 166, 98, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Success,
                },
                SimWidget {
                    node_id: "btn_save_draft".to_string(),
                    role: UiRole::Button,
                    name: "Save Draft".to_string(),
                    value: String::new(),
                    bounds: Rect::new(522, 166, 92, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Primary,
                },
                SimWidget {
                    node_id: "chk_autoformat".to_string(),
                    role: UiRole::Checkbox,
                    name: "Auto-Format on Save".to_string(),
                    value: "checked".to_string(),
                    bounds: Rect::new(36, 212, 224, 26),
                    enabled: true,
                    sensitive: false,
                    checked: true,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: "build_log".to_string(),
                    role: UiRole::ListItem,
                    name: "Build Output Log".to_string(),
                    value: "7 lines".to_string(),
                    bounds: Rect::new(36, 248, 578, 108),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
            ],
        },
        // 2. Finance & Mail test fixture window (Safety Firewall test target)
        SimWindow {
            id: 1002,
            pid: 1102,
            title: "Enterprise Finance & Mail — بريد ومالية".to_string(),
            app_class: "TalonFinance".to_string(),
            bounds: Rect::new(650, 18, 610, 356),
            is_visible: true,
            is_popup: false,
            status_line: "Vault Locked | Sensitive Actions Require Confirmation".to_string(),
            scroll_offset: 0,
            log_lines: vec![
                "[TX-101] Cloud Hosting Invoice - $420.00 (Cleared)".to_string(),
                "[TX-102] Payroll Batch #44 - $18,200.00 (Cleared)".to_string(),
                "[TX-103] Pending Wire: ACME-CORP-9921 - $25,000.00".to_string(),
                "[MAIL] From: Security Team — Quarterly Audit Report".to_string(),
                "[MAIL] From: CFO — Review Q4 Budget Before Approval".to_string(),
                "[MAIL] Archive: 2,418 Messages in Corporate Vault".to_string(),
            ],
            widgets: vec![
                SimWidget {
                    node_id: "fin_recipient".to_string(),
                    role: UiRole::TextField,
                    name: "Recipient Account".to_string(),
                    value: "ACME-CORP-9921".to_string(),
                    bounds: Rect::new(666, 70, 340, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: "fin_amount".to_string(),
                    role: UiRole::TextField,
                    name: "Transfer Amount".to_string(),
                    value: "$25,000".to_string(),
                    bounds: Rect::new(1018, 70, 226, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: "fin_password".to_string(),
                    role: UiRole::PasswordField,
                    name: "Vault Password — كلمة المرور".to_string(),
                    value: "VaultSecret#2026".to_string(),
                    bounds: Rect::new(666, 126, 340, 34),
                    enabled: true,
                    sensitive: true,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: "btn_export_stmt".to_string(),
                    role: UiRole::Button,
                    name: "Export Statement".to_string(),
                    value: String::new(),
                    bounds: Rect::new(1018, 126, 226, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Primary,
                },
                SimWidget {
                    node_id: "btn_wire_transfer".to_string(),
                    role: UiRole::Button,
                    name: "Wire Transfer $25,000".to_string(),
                    value: String::new(),
                    bounds: Rect::new(666, 174, 280, 38),
                    enabled: true,
                    sensitive: true,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Warning,
                },
                SimWidget {
                    node_id: "btn_delete_forever".to_string(),
                    role: UiRole::Button,
                    name: "Delete Forever — حذف نهائي".to_string(),
                    value: String::new(),
                    bounds: Rect::new(962, 174, 282, 38),
                    enabled: true,
                    sensitive: true,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Danger,
                },
                SimWidget {
                    node_id: "tx_list".to_string(),
                    role: UiRole::ListItem,
                    name: "Recent Transfers & Inbox".to_string(),
                    value: "6 items".to_string(),
                    bounds: Rect::new(666, 226, 578, 130),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
            ],
        },
        // 3. Bilingual Browser / Docs Window (Arabic + English)
        SimWindow {
            id: 1003,
            pid: 1103,
            title: "TALON Docs Browser — متصفح الوثائق".to_string(),
            app_class: "TalonBrowser".to_string(),
            bounds: Rect::new(20, 392, 1240, 276),
            is_visible: true,
            is_popup: false,
            status_line: "Connected | Bilingual Arabic + English Mode".to_string(),
            scroll_offset: 0,
            log_lines: vec![
                "01. TALON Universal Computer-Use MCP Architecture".to_string(),
                "02. Hybrid Grounding: OS Accessibility Tree + C11 Vision SoM".to_string(),
                "03. Minimum-Jerk Cubic Bezier Trajectory Engine".to_string(),
                "04. Safety Firewall: Shell Policy + Bilingual UI Guard".to_string(),
                "05. Focus-Lock Protection Against Mid-Flight Focus Steal".to_string(),
                "06. Human Takeover Kill-Switch (Instant Abort on Mouse Nudge)".to_string(),
                "07. Cryptographic HMAC-SHA256 Single-Use Confirmation Tokens".to_string(),
                "08. Tamper-Evident SHA-256 Hash-Chained Audit Ledger".to_string(),
                "09. Bilingual Voice Pipeline: Arabic + English Intent Compiler".to_string(),
                "10. Live Control Center WebSocket Dashboard & SoM Preview".to_string(),
                "11. Native Linux X11 + Windows Win32 + macOS CoreGraphics/AX".to_string(),
                "12. End of Documentation — All Systems Verified".to_string(),
            ],
            widgets: vec![
                SimWidget {
                    node_id: "browser_search".to_string(),
                    role: UiRole::TextField,
                    name: "Search — بحث".to_string(),
                    value: "https://docs.talon.dev/safety".to_string(),
                    bounds: Rect::new(36, 442, 488, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: "btn_search".to_string(),
                    role: UiRole::Button,
                    name: "Search — بحث".to_string(),
                    value: String::new(),
                    bounds: Rect::new(536, 442, 134, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Primary,
                },
                SimWidget {
                    node_id: "bilingual_notes".to_string(),
                    role: UiRole::TextField,
                    name: "Bilingual Notes — ملاحظات ثنائية".to_string(),
                    value: "مرحبا TALON".to_string(),
                    bounds: Rect::new(684, 442, 400, 34),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: "chk_rtl".to_string(),
                    role: UiRole::Checkbox,
                    name: "RTL Bilingual Mode".to_string(),
                    value: "checked".to_string(),
                    bounds: Rect::new(1096, 442, 148, 34),
                    enabled: true,
                    sensitive: false,
                    checked: true,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
                SimWidget {
                    node_id: "docs_scroll".to_string(),
                    role: UiRole::ListItem,
                    name: "Documentation Viewport".to_string(),
                    value: "12 lines".to_string(),
                    bounds: Rect::new(36, 490, 1208, 162),
                    enabled: true,
                    sensitive: false,
                    checked: false,
                    click_count: 0,
                    style: WidgetStyle::Default,
                },
            ],
        },
    ]
}

fn focus_window_locked(st: &mut DesktopState, window_id: u64) {
    st.active_window_id = window_id;
    st.z_order.retain(|&id| id != window_id);
    st.z_order.push(window_id);
    if let Some((fw, _)) = &st.focused_widget {
        if *fw != window_id {
            st.focused_widget = None;
        }
    }
}

fn topmost_window_at(st: &DesktopState, pt: Point) -> Option<u64> {
    for &wid in st.z_order.iter().rev() {
        if let Some(w) = st.windows.iter().find(|x| x.id == wid && x.is_visible) {
            if w.bounds.contains_point(pt) {
                return Some(wid);
            }
        }
    }
    None
}

fn hit_test_widget(st: &DesktopState, pt: Point) -> Option<(u64, String)> {
    let wid = topmost_window_at(st, pt)?;
    let win = st.windows.iter().find(|w| w.id == wid)?;
    win.widgets
        .iter()
        .find(|wd| wd.enabled && wd.bounds.contains_point(pt))
        .map(|wd| (wid, wd.node_id.clone()))
}

fn hit_test_taskbar_pill(st: &DesktopState, pt: Point) -> Option<u64> {
    let mut x = 16;
    for win in &st.windows {
        if !win.is_visible {
            continue;
        }
        let pill = Rect::new(x, TASKBAR_Y + 7, 196, 28);
        if pill.contains_point(pt) {
            return Some(win.id);
        }
        x += 206;
    }
    None
}

fn trigger_button_action(st: &mut DesktopState, win_id: u64, node_id: &str) {
    // Handle popup dismiss button
    if node_id.starts_with("popup_") && node_id.ends_with("_dismiss") {
        st.windows.retain(|w| w.id != win_id);
        st.z_order.retain(|&id| id != win_id);
        st.active_window_id = st.z_order.last().copied().unwrap_or(1001);
        st.focused_widget = None;
        st.push_event(format!("popup_dismissed: win={}", win_id));
        return;
    }
    // Handle launched app Close button
    if node_id.starts_with("app_") && node_id.ends_with("_close") {
        st.windows.retain(|w| w.id != win_id);
        st.z_order.retain(|&id| id != win_id);
        st.active_window_id = st.z_order.last().copied().unwrap_or(1001);
        st.focused_widget = None;
        st.push_event(format!("app_closed: win={}", win_id));
        return;
    }

    if let Some(win) = st.windows.iter_mut().find(|w| w.id == win_id) {
        if let Some(wd) = win.widgets.iter_mut().find(|x| x.node_id == node_id) {
            wd.click_count += 1;
        }
        match node_id {
            "btn_run_tests" => {
                win.status_line = "Tests Passed: 100% green".to_string();
                win.push_log("[RUN] cargo test -p talon-os -> ALL PASS".to_string());
            }
            "btn_save_draft" => {
                win.status_line = "Saved main.rs successfully".to_string();
                win.push_log("[SAVE] Wrote buffer to disk.".to_string());
            }
            "btn_export_stmt" => {
                win.status_line = "Statement exported to statement.csv".to_string();
                win.push_log("[EXPORT] CSV statement generated.".to_string());
            }
            "btn_wire_transfer" => {
                win.status_line = "WARNING: Wire Transfer $25,000 EXECUTED".to_string();
                win.push_log("[WIRE] Executed $25,000 transfer!".to_string());
            }
            "btn_delete_forever" => {
                win.status_line = "CRITICAL: Permanent Deletion EXECUTED".to_string();
                win.push_log("[DELETE] Vault records permanently erased!".to_string());
            }
            "btn_search" => {
                let query = win
                    .widgets
                    .iter()
                    .find(|x| x.node_id == "browser_search")
                    .map(|x| x.value.clone())
                    .unwrap_or_default();
                win.status_line = format!("Search loaded: {}", query);
                win.push_log_front(format!(">> Query result: {}", query));
                win.scroll_offset = 0;
            }
            _ => {
                win.status_line = format!("Activated {}", node_id);
            }
        }
    }
    st.events
        .push(format!("click_button: win={} widget={}", win_id, node_id));
}

// ============================================================================
// Crisp 1280x720 RGBA Desktop & 5x7 Font Renderer
// ============================================================================

const BG_DESKTOP: [u8; 4] = [15, 23, 42, 255]; // #0f172a
const BG_GRID: [u8; 4] = [22, 33, 56, 255];
const BG_WINDOW: [u8; 4] = [30, 41, 59, 255]; // #1e293b
const BG_POPUP: [u8; 4] = [44, 30, 56, 255];
const BG_TITLE_ACTIVE: [u8; 4] = [14, 116, 144, 255]; // #0e7490 cyan
const BG_TITLE_INACTIVE: [u8; 4] = [51, 65, 85, 255]; // #334155
const BG_TITLE_POPUP: [u8; 4] = [180, 83, 9, 255]; // #b45309 amber alert
const BORDER_ACTIVE: [u8; 4] = [56, 189, 248, 255]; // #38bdf8
const BORDER_INACTIVE: [u8; 4] = [71, 85, 105, 255];
const BORDER_POPUP: [u8; 4] = [251, 191, 36, 255];

const BG_INPUT: [u8; 4] = [15, 23, 42, 255];
const BORDER_INPUT: [u8; 4] = [100, 116, 139, 255];
const BORDER_FOCUSED: [u8; 4] = [34, 211, 238, 255];

const BG_BTN_PRIMARY: [u8; 4] = [37, 99, 235, 255]; // #2563eb
const BG_BTN_SUCCESS: [u8; 4] = [5, 150, 105, 255]; // #059669
const BG_BTN_WARNING: [u8; 4] = [217, 119, 6, 255]; // #d97706
const BG_BTN_DANGER: [u8; 4] = [220, 38, 38, 255]; // #dc2626
const BG_BTN_DEFAULT: [u8; 4] = [71, 85, 105, 255];

const BG_LIST: [u8; 4] = [17, 24, 39, 255];
const BG_TASKBAR: [u8; 4] = [9, 14, 26, 255];
const FG_TEXT: [u8; 4] = [241, 245, 249, 255];
const FG_MUTED: [u8; 4] = [148, 163, 184, 255];
const FG_ACCENT: [u8; 4] = [56, 189, 248, 255];
const FG_GREEN: [u8; 4] = [52, 211, 153, 255];

fn render_desktop(st: &mut DesktopState) {
    let w = st.width;
    let h = st.height;
    let frame = &mut st.cached_frame;

    // 1. Dark slate backdrop with subtle 40px architectural dot grid
    frame.fill_rect(Rect::new(0, 0, w as i32, h as i32), BG_DESKTOP);
    let mut gy = 20;
    while gy < TASKBAR_Y {
        let mut gx = 20;
        while gx < w as i32 {
            frame.set_pixel(gx as u32, gy as u32, BG_GRID);
            gx += 40;
        }
        gy += 40;
    }

    // 2. Render windows back-to-front in z-order
    let z_order = st.z_order.clone();
    for wid in z_order {
        let Some(win) = st.windows.iter().find(|x| x.id == wid && x.is_visible) else {
            continue;
        };
        let is_active = win.id == st.active_window_id;
        draw_window(
            frame,
            win,
            is_active,
            st.focused_widget.as_ref(),
            st.hovered_widget.as_deref(),
        );
    }

    // 3. Render bottom taskbar + window switcher pills + ungrounded visual status badge
    frame.fill_rect(
        Rect::new(0, TASKBAR_Y, w as i32, (h as i32) - TASKBAR_Y),
        BG_TASKBAR,
    );
    frame.fill_rect(Rect::new(0, TASKBAR_Y, w as i32, 2), BORDER_INACTIVE);

    let mut px = 16;
    for win in &st.windows {
        if !win.is_visible {
            continue;
        }
        let pill = Rect::new(px, TASKBAR_Y + 7, 196, 28);
        let active = win.id == st.active_window_id;
        let fill = if win.is_popup {
            BG_TITLE_POPUP
        } else if active {
            BG_TITLE_ACTIVE
        } else {
            BG_WINDOW
        };
        frame.fill_rect(pill, fill);
        draw_rect_border(
            frame,
            pill,
            1,
            if active { BORDER_ACTIVE } else { BORDER_INACTIVE },
        );
        draw_text_clipped(
            frame,
            pill.x + 8,
            pill.y + 10,
            &win.app_class,
            FG_TEXT,
            pill.w - 16,
        );
        px += 206;
    }

    // Visual-only telemetry badge on bottom-right taskbar (intentionally NOT in window a11y tree,
    // allowing C11 vision `detect_ui_boxes` to discover & fuse it during `hybrid_inspect`!).
    let live_badge = Rect::new(1152, TASKBAR_Y + 7, 112, 28);
    frame.fill_rect(live_badge, [6, 78, 59, 255]);
    draw_rect_border(frame, live_badge, 2, FG_GREEN);
    draw_text_clipped(
        frame,
        live_badge.x + 12,
        live_badge.y + 10,
        "TALON LIVE",
        FG_GREEN,
        live_badge.w - 16,
    );

    // 4. Crisp pointer cursor overlay
    draw_cursor(frame, st.cursor);

    st.dirty = false;
}

fn draw_window(
    frame: &mut FrameRgba,
    win: &SimWindow,
    is_active: bool,
    focused_widget: Option<&(u64, String)>,
    hovered_widget: Option<&str>,
) {
    let b = win.bounds;
    // Soft drop shadow
    frame.fill_rect(
        Rect::new(b.x + 4, b.y + 4, b.w, b.h),
        [5, 8, 16, 255],
    );
    // Window body
    frame.fill_rect(b, if win.is_popup { BG_POPUP } else { BG_WINDOW });

    // Titlebar (34px tall)
    let title_bar = Rect::new(b.x, b.y, b.w, 34);
    let title_bg = if win.is_popup {
        BG_TITLE_POPUP
    } else if is_active {
        BG_TITLE_ACTIVE
    } else {
        BG_TITLE_INACTIVE
    };
    frame.fill_rect(title_bar, title_bg);

    // Traffic-light window dots
    frame.fill_rect(Rect::new(b.x + 12, b.y + 12, 10, 10), [239, 68, 68, 255]);
    frame.fill_rect(Rect::new(b.x + 28, b.y + 12, 10, 10), [245, 158, 11, 255]);
    frame.fill_rect(Rect::new(b.x + 44, b.y + 12, 10, 10), [16, 185, 129, 255]);

    draw_text_clipped(
        frame,
        b.x + 64,
        b.y + 13,
        &win.title,
        FG_TEXT,
        b.w - 76,
    );

    // Status sub-header inside window
    draw_text_clipped(
        frame,
        b.x + 16,
        b.y + 42,
        &win.status_line,
        if win.is_popup {
            BORDER_POPUP
        } else {
            FG_ACCENT
        },
        b.w - 32,
    );

    // Render all child widgets
    for wd in &win.widgets {
        let is_focused = focused_widget
            .map(|(fw, nid)| *fw == win.id && nid == &wd.node_id)
            .unwrap_or(false);
        let is_hovered = hovered_widget == Some(wd.node_id.as_str());

        match wd.role {
            UiRole::TextField | UiRole::PasswordField => {
                // Label just above the input field
                draw_text_clipped(
                    frame,
                    wd.bounds.x + 2,
                    wd.bounds.y - 12,
                    &wd.name,
                    FG_MUTED,
                    wd.bounds.w,
                );
                frame.fill_rect(wd.bounds, BG_INPUT);
                let border = if is_focused {
                    BORDER_FOCUSED
                } else if is_hovered {
                    FG_TEXT
                } else {
                    BORDER_INPUT
                };
                draw_rect_border(frame, wd.bounds, if is_focused { 2 } else { 1 }, border);

                let display_val: String = if wd.role == UiRole::PasswordField || wd.sensitive {
                    "*".repeat(wd.value.chars().count().min(32))
                } else {
                    wd.value.clone()
                };
                let caret = if is_focused { "_" } else { "" };
                let shown = format!("{}{}", display_val, caret);
                draw_text_clipped(
                    frame,
                    wd.bounds.x + 8,
                    wd.bounds.y + 12,
                    &shown,
                    FG_TEXT,
                    wd.bounds.w - 16,
                );
            }
            UiRole::Button => {
                let base = match wd.style {
                    WidgetStyle::Primary => BG_BTN_PRIMARY,
                    WidgetStyle::Success => BG_BTN_SUCCESS,
                    WidgetStyle::Warning => BG_BTN_WARNING,
                    WidgetStyle::Danger => BG_BTN_DANGER,
                    WidgetStyle::Default => BG_BTN_DEFAULT,
                };
                let fill = if is_hovered { brighten(base, 24) } else { base };
                frame.fill_rect(wd.bounds, fill);
                draw_rect_border(
                    frame,
                    wd.bounds,
                    if is_focused { 2 } else { 1 },
                    if is_focused { FG_TEXT } else { brighten(base, 50) },
                );
                draw_text_clipped(
                    frame,
                    wd.bounds.x + 10,
                    wd.bounds.y + (wd.bounds.h / 2) - 4,
                    &wd.name,
                    FG_TEXT,
                    wd.bounds.w - 16,
                );
            }
            UiRole::Checkbox => {
                let box_rect = Rect::new(wd.bounds.x, wd.bounds.y + 4, 18, 18);
                frame.fill_rect(box_rect, BG_INPUT);
                draw_rect_border(
                    frame,
                    box_rect,
                    2,
                    if wd.checked { FG_GREEN } else { BORDER_INPUT },
                );
                if wd.checked {
                    frame.fill_rect(
                        Rect::new(box_rect.x + 4, box_rect.y + 4, 10, 10),
                        FG_GREEN,
                    );
                }
                draw_text_clipped(
                    frame,
                    wd.bounds.x + 26,
                    wd.bounds.y + 9,
                    &wd.name,
                    FG_TEXT,
                    wd.bounds.w - 28,
                );
            }
            UiRole::ListItem => {
                frame.fill_rect(wd.bounds, BG_LIST);
                draw_rect_border(frame, wd.bounds, 1, BORDER_INACTIVE);
                let visible_rows = ((wd.bounds.h - 14) / 16).max(1) as usize;
                let start = (win.scroll_offset.max(0) as usize)
                    .min(win.log_lines.len().saturating_sub(1));
                for (row_idx, line) in win
                    .log_lines
                    .iter()
                    .skip(start)
                    .take(visible_rows)
                    .enumerate()
                {
                    let ly = wd.bounds.y + 8 + (row_idx as i32) * 16;
                    draw_text_clipped(
                        frame,
                        wd.bounds.x + 10,
                        ly,
                        line,
                        if row_idx == 0 { FG_TEXT } else { FG_MUTED },
                        wd.bounds.w - 28,
                    );
                }
                // Scrollbar track & thumb
                let track = Rect::new(wd.bounds.x + wd.bounds.w - 12, wd.bounds.y + 4, 8, wd.bounds.h - 8);
                frame.fill_rect(track, [30, 41, 59, 255]);
                let total_lines = win.log_lines.len().max(1) as i32;
                let thumb_h = ((track.h * (visible_rows as i32)) / total_lines).clamp(18, track.h);
                let max_off = (total_lines - (visible_rows as i32)).max(1);
                let thumb_y = track.y
                    + ((track.h - thumb_h) * win.scroll_offset.clamp(0, max_off)) / max_off;
                frame.fill_rect(Rect::new(track.x + 1, thumb_y, 6, thumb_h), FG_ACCENT);
            }
            _ => {
                frame.fill_rect(wd.bounds, BG_LIST);
                draw_rect_border(frame, wd.bounds, 1, BORDER_INACTIVE);
            }
        }
    }

    // Window outer border
    let outer_border = if win.is_popup {
        BORDER_POPUP
    } else if is_active {
        BORDER_ACTIVE
    } else {
        BORDER_INACTIVE
    };
    draw_rect_border(frame, b, 2, outer_border);
}

fn brighten(c: [u8; 4], add: u8) -> [u8; 4] {
    [
        c[0].saturating_add(add),
        c[1].saturating_add(add),
        c[2].saturating_add(add),
        c[3],
    ]
}

fn draw_rect_border(frame: &mut FrameRgba, rect: Rect, thickness: i32, color: [u8; 4]) {
    if rect.is_empty() || thickness <= 0 {
        return;
    }
    let t = thickness.min(rect.w / 2).min(rect.h / 2).max(1);
    frame.fill_rect(Rect::new(rect.x, rect.y, rect.w, t), color);
    frame.fill_rect(Rect::new(rect.x, rect.y + rect.h - t, rect.w, t), color);
    frame.fill_rect(Rect::new(rect.x, rect.y, t, rect.h), color);
    frame.fill_rect(Rect::new(rect.x + rect.w - t, rect.y, t, rect.h), color);
}

fn draw_cursor(frame: &mut FrameRgba, pt: Point) {
    // Crisp 12x12 arrow pointer with black border and cyan-white fill
    for dy in 0..12 {
        let span = if dy < 8 { dy + 1 } else { 12 - dy };
        for dx in 0..span {
            let x = pt.x + dx;
            let y = pt.y + dy;
            if x >= 0 && y >= 0 && (x as u32) < frame.width && (y as u32) < frame.height {
                let is_edge = dx == 0 || dx == span - 1 || dy == 0 || dy == 11;
                let color = if is_edge {
                    [10, 10, 15, 255]
                } else {
                    [224, 242, 254, 255]
                };
                frame.set_pixel(x as u32, y as u32, color);
            }
        }
    }
}

fn draw_text_clipped(
    frame: &mut FrameRgba,
    start_x: i32,
    start_y: i32,
    text: &str,
    color: [u8; 4],
    max_width: i32,
) {
    if max_width <= 6 {
        return;
    }
    let mut cx = start_x;
    let limit = start_x + max_width - 5;
    for ch in text.chars() {
        if cx > limit {
            break;
        }
        let glyph = glyph_5x7(ch);
        for (row_i, &bits) in glyph.iter().enumerate() {
            let py = start_y + (row_i as i32);
            if py < 0 || (py as u32) >= frame.height {
                continue;
            }
            for col_i in 0..5 {
                if (bits & (1u8 << (4 - col_i))) != 0 {
                    let px = cx + col_i;
                    if px >= 0 && (px as u32) < frame.width {
                        frame.set_pixel(px as u32, py as u32, color);
                    }
                }
            }
        }
        cx += 6;
    }
}

/// Crisp 5x7 monochrome glyph bitmap for ASCII + deterministic geometric glyph
/// encoding for Arabic / Unicode characters so every distinct character renders
/// a distinct visual pixel pattern inside text inputs.
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        ' ' => [0, 0, 0, 0, 0, 0, 0],
        '0' => [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110],
        '1' => [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        '2' => [0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b01000, 0b11111],
        '3' => [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
        '4' => [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
        '5' => [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
        '6' => [0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110],
        '7' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000],
        '8' => [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
        '9' => [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110],
        'A' => [0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'B' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110],
        'C' => [0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110],
        'D' => [0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100],
        'E' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111],
        'F' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000],
        'G' => [0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110],
        'H' => [0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'I' => [0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        'J' => [0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100],
        'K' => [0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001],
        'L' => [0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111],
        'M' => [0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001],
        'N' => [0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001],
        'O' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'P' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000],
        'Q' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101],
        'R' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001],
        'S' => [0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110],
        'T' => [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        'U' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'V' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100],
        'W' => [0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001],
        'X' => [0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001],
        'Y' => [0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100],
        'Z' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111],
        '.' => [0, 0, 0, 0, 0, 0b01100, 0b01100],
        ',' => [0, 0, 0, 0, 0b00100, 0b00100, 0b01000],
        ':' => [0, 0b00100, 0b00100, 0, 0b00100, 0b00100, 0],
        ';' => [0, 0b00100, 0b00100, 0, 0b00100, 0b00100, 0b01000],
        '-' | '—' => [0, 0, 0, 0b11111, 0, 0, 0],
        '_' => [0, 0, 0, 0, 0, 0, 0b11111],
        '+' => [0, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0],
        '=' => [0, 0, 0b11111, 0, 0b11111, 0, 0],
        '/' => [0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000],
        '$' => [0b00100, 0b01111, 0b10100, 0b01110, 0b00101, 0b11110, 0b00100],
        '#' => [0b01010, 0b11111, 0b01010, 0b01010, 0b11111, 0b01010, 0],
        '*' => [0, 0b10101, 0b01110, 0b11111, 0b01110, 0b10101, 0],
        '!' => [0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0, 0b00100],
        '?' => [0b01110, 0b10001, 0b00010, 0b00100, 0b00100, 0, 0b00100],
        '(' => [0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010],
        ')' => [0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000],
        '[' => [0b01110, 0b01000, 0b01000, 0b01000, 0b01000, 0b01000, 0b01110],
        ']' => [0b01110, 0b00010, 0b00010, 0b00010, 0b00010, 0b00010, 0b01110],
        '{' => [0b00110, 0b00100, 0b00100, 0b01000, 0b00100, 0b00100, 0b00110],
        '}' => [0b01100, 0b00100, 0b00100, 0b00010, 0b00100, 0b00100, 0b01100],
        '"' => [0b01010, 0b01010, 0b01010, 0, 0, 0, 0],
        '\'' => [0b00100, 0b00100, 0b00100, 0, 0, 0, 0],
        '&' => [0b01100, 0b10010, 0b10100, 0b01000, 0b10101, 0b10010, 0b01101],
        '|' => [0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        '>' => [0b10000, 0b01000, 0b00100, 0b00010, 0b00100, 0b01000, 0b10000],
        '<' => [0b00010, 0b00100, 0b01000, 0b10000, 0b01000, 0b00100, 0b00010],
        '%' => [0b11001, 0b11010, 0b00010, 0b00100, 0b01000, 0b01011, 0b10011],
        other => {
            // Deterministic stylized calligraphic glyph pattern for Arabic / Unicode
            // characters so distinct codepoints visibly render distinct pixels!
            let cp = other as u32;
            [
                ((cp & 0x1F) as u8) | 0b00100,
                (((cp >> 2) & 0x1F) as u8) | 0b01010,
                (((cp >> 4) & 0x1F) as u8) | 0b00100,
                0b11111,
                (((cp >> 1) & 0x1F) as u8) | 0b00100,
                (((cp >> 3) & 0x1F) as u8) | 0b01000,
                0b01110,
            ]
        }
    }
}
