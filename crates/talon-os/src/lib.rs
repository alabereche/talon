//! # `talon-os`
//!
//! Cross-platform OS desktop automation drivers and interactive Virtual Desktop
//! simulator for **TALON**.
//!
//! ## Backends
//! - [`virtual_desktop::VirtualDesktopDriver`] — Cross-platform interactive 1280×720 RGBA
//!   synthetic desktop simulator with 3 applications, bilingual Arabic+English text fields,
//!   sensitive password/financial widgets, and Focus-Lock / Human-Takeover chaos hooks.
//! - [`linux_x11::LinuxX11Driver`] (`#[cfg(target_os = "linux")]`) — Native X11 automation
//!   backed by `libtalon_x11.a` (`native/talon_x11/talon_x11.c`), supporting live framebuffer
//!   capture, XTest input, Arabic + English Unicode KeySym synthesis, `xclip` clipboard with
//!   fallback, and hybrid EWMH + C11 Vision `ui_tree()`.
//! - `windows_win32::WindowsWin32Driver` (`#[cfg(target_os = "windows")]`) — Native Win32
//!   `user32`/`gdi32` automation driver.
//! - `macos_ax::MacOsAxDriver` (`#[cfg(target_os = "macos")]`) — Native macOS CoreGraphics +
//!   `AXUIElement` automation driver.

pub mod driver;
#[cfg(target_os = "linux")]
pub mod linux_x11;
#[cfg(target_os = "macos")]
pub mod macos_ax;
pub mod virtual_desktop;
#[cfg(target_os = "windows")]
pub mod windows_win32;

use std::sync::Arc;

use talon_core::TalonError;

pub use driver::{
    ui_role_to_som_kind, DesktopController, DesktopDriver, InspectSnapshot, MotionStep,
    StableWaitReport, HYBRID_IOU_DEDUP_THRESHOLD, STABLE_MAX_CHANGED_RATIO,
};
#[cfg(target_os = "linux")]
pub use linux_x11::{
    char_to_keysym, is_native_x11_linked, key_name_to_keysym, LinuxX11Driver,
};
#[cfg(target_os = "macos")]
pub use macos_ax::MacOsAxDriver;
pub use virtual_desktop::{
    VirtualDesktopDriver, VIRTUAL_SCREEN_HEIGHT, VIRTUAL_SCREEN_WIDTH,
};
#[cfg(target_os = "windows")]
pub use windows_win32::WindowsWin32Driver;

/// Selects which desktop automation backend [`create_driver`] instantiates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendMode {
    /// Connects to the native OS desktop backend for the current platform, returning an
    /// explicit error if no live GUI session is available (use [`BackendMode::Virtual`]
    /// explicitly for headless testing or simulation).
    Auto,
    /// Explicitly connects to a Linux X11 display (`None` uses `$DISPLAY`, `Some(":99")`
    /// targets a specific display).
    LinuxX11(Option<String>),
    /// Uses the cross-platform 1280×720 interactive [`VirtualDesktopDriver`].
    Virtual,
}

impl BackendMode {
    /// Parses a CLI/config backend string such as `"auto"`, `"virtual"`, `"x11"`,
    /// `"linux-x11"`, or `"x11::99"` / `"linux-x11::99"`.
    pub fn from_str_name(raw: &str) -> Result<Self, TalonError> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "" | "auto" => Ok(BackendMode::Auto),
            "virtual" | "sim" | "simulator" | "virtual-desktop" => Ok(BackendMode::Virtual),
            "x11" | "linux-x11" | "linux_x11" => Ok(BackendMode::LinuxX11(None)),
            _ => {
                if let Some(rest) = trimmed
                    .strip_prefix("x11:")
                    .or_else(|| trimmed.strip_prefix("X11:"))
                    .or_else(|| trimmed.strip_prefix("linux-x11:"))
                    .or_else(|| trimmed.strip_prefix("linux_x11:"))
                {
                    let disp = rest.trim();
                    if disp.is_empty() {
                        Ok(BackendMode::LinuxX11(None))
                    } else {
                        Ok(BackendMode::LinuxX11(Some(disp.to_string())))
                    }
                } else {
                    Err(TalonError::InvalidArgument(format!(
                        "unknown backend mode '{}' (expected auto, virtual, x11, or x11:<DISPLAY>)",
                        raw
                    )))
                }
            }
        }
    }
}

/// Returns `true` when the native C11 Linux X11 library (`libtalon_x11.a`) is compiled
/// and linked into this binary.
pub const fn is_native_x11_enabled() -> bool {
    cfg!(has_native_x11)
}

/// Instantiates a thread-safe [`DesktopDriver`] for the requested [`BackendMode`].
pub fn create_driver(mode: BackendMode) -> Result<Arc<dyn DesktopDriver>, TalonError> {
    match mode {
        BackendMode::Virtual => Ok(Arc::new(VirtualDesktopDriver::new())),
        BackendMode::LinuxX11(display) => {
            #[cfg(target_os = "linux")]
            {
                let drv = LinuxX11Driver::open(display.as_deref())?;
                Ok(Arc::new(drv))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = display;
                Err(TalonError::InvalidArgument(
                    "BackendMode::LinuxX11 is only supported on Linux targets".to_string(),
                ))
            }
        }
        BackendMode::Auto => {
            #[cfg(target_os = "linux")]
            {
                let drv = LinuxX11Driver::open(None).map_err(|e| {
                    TalonError::Io(format!(
                        "native Linux X11 backend unavailable ({e}); set DISPLAY for a live X11 session or pass `--backend virtual` explicitly for simulation"
                    ))
                })?;
                Ok(Arc::new(drv))
            }
            #[cfg(target_os = "windows")]
            {
                let drv = WindowsWin32Driver::new().map_err(|e| {
                    TalonError::Io(format!(
                        "native Windows Win32 backend unavailable ({e}); pass `--backend virtual` explicitly for simulation"
                    ))
                })?;
                Ok(Arc::new(drv))
            }
            #[cfg(target_os = "macos")]
            {
                let drv = MacOsAxDriver::new().map_err(|e| {
                    TalonError::Io(format!(
                        "native macOS backend unavailable ({e}); pass `--backend virtual` explicitly for simulation"
                    ))
                })?;
                Ok(Arc::new(drv))
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
            {
                Err(TalonError::Io(
                    "no native desktop backend for this OS; pass `--backend virtual` explicitly for simulation"
                        .to_string(),
                ))
            }
        }
    }
}

/// Convenience factory that constructs a [`DesktopController`] directly from [`BackendMode`].
pub fn create_controller(mode: BackendMode) -> Result<DesktopController, TalonError> {
    Ok(DesktopController::new(create_driver(mode)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;
    use talon_core::{
        decode_png, frame_diff, MouseButton, Point, ScrollDirection, TalonError, TrajectoryConfig,
        UiRole,
    };

    #[test]
    fn backend_mode_parsing_and_virtual_factory() {
        assert_eq!(BackendMode::from_str_name("auto").unwrap(), BackendMode::Auto);
        assert_eq!(
            BackendMode::from_str_name("virtual").unwrap(),
            BackendMode::Virtual
        );
        assert_eq!(
            BackendMode::from_str_name("x11").unwrap(),
            BackendMode::LinuxX11(None)
        );
        assert_eq!(
            BackendMode::from_str_name("x11::99").unwrap(),
            BackendMode::LinuxX11(Some(":99".to_string()))
        );
        assert!(BackendMode::from_str_name("unknown_os").is_err());

        let drv = create_driver(BackendMode::Virtual).unwrap();
        assert_eq!(drv.backend_name(), "virtual-desktop");
        assert_eq!(drv.screen_size().unwrap(), (1280, 720));
    }

    #[test]
    fn virtual_desktop_click_type_checkbox_scroll_and_pixel_mutations() {
        let vdrv = Arc::new(VirtualDesktopDriver::new());
        let before = vdrv.capture_screen(None).unwrap();
        assert_eq!((before.width, before.height), (1280, 720));

        // 1. Click terminal_input and append English + Arabic text.
        let term_rect = vdrv.widget_bounds("terminal_input").unwrap();
        vdrv.mouse_move_raw(term_rect.center()).unwrap();
        vdrv.mouse_button(MouseButton::Left, true).unwrap();
        vdrv.mouse_button(MouseButton::Left, false).unwrap();
        vdrv.type_text(" --nocapture مرحبا").unwrap();
        assert_eq!(
            vdrv.widget_value("terminal_input").as_deref(),
            Some("cargo test -p talon-os --nocapture مرحبا")
        );

        let after_type = vdrv.capture_screen(None).unwrap();
        let diff_type = frame_diff(&before, &after_type, 2).unwrap();
        assert!(
            diff_type.changed_ratio > 0.0,
            "typing into terminal_input must visibly update rendered pixels"
        );

        // 2. Click "Run Tests" button and verify click counter + visual log update.
        let btn_rect = vdrv.widget_bounds("btn_run_tests").unwrap();
        vdrv.mouse_move_raw(btn_rect.center()).unwrap();
        vdrv.mouse_button(MouseButton::Left, true).unwrap();
        vdrv.mouse_button(MouseButton::Left, false).unwrap();
        assert_eq!(vdrv.button_click_count("btn_run_tests"), 1);

        // 3. Toggle Auto-Format checkbox ON -> OFF -> ON.
        assert_eq!(vdrv.checkbox_checked("chk_autoformat"), Some(true));
        let chk_rect = vdrv.widget_bounds("chk_autoformat").unwrap();
        vdrv.mouse_move_raw(chk_rect.center()).unwrap();
        vdrv.mouse_button(MouseButton::Left, true).unwrap();
        vdrv.mouse_button(MouseButton::Left, false).unwrap();
        assert_eq!(vdrv.checkbox_checked("chk_autoformat"), Some(false));

        // 4. Scroll docs browser viewport down and up.
        let browser_id = vdrv.window_id_by_class("TalonBrowser").unwrap();
        let docs_rect = vdrv.widget_bounds("docs_scroll").unwrap();
        vdrv.mouse_move_raw(docs_rect.center()).unwrap();
        assert_eq!(vdrv.scroll_offset(browser_id), 0);
        vdrv.mouse_scroll(ScrollDirection::Down, 4).unwrap();
        assert_eq!(vdrv.scroll_offset(browser_id), 4);
        vdrv.mouse_scroll(ScrollDirection::Up, 2).unwrap();
        assert_eq!(vdrv.scroll_offset(browser_id), 2);

        // 5. Region capture matches cropped dimensions.
        let crop = vdrv.capture_screen(Some(docs_rect)).unwrap();
        assert_eq!(crop.width, docs_rect.w as u32);
        assert_eq!(crop.height, docs_rect.h as u32);
    }

    #[test]
    fn virtual_desktop_hotkeys_clipboard_bilingual_arabic_and_password_protection() {
        let vdrv = VirtualDesktopDriver::new();

        // Focus bilingual notes in Browser, select all, type Arabic + English, copy via Ctrl+C.
        let notes_rect = vdrv.widget_bounds("bilingual_notes").unwrap();
        vdrv.mouse_move_raw(notes_rect.center()).unwrap();
        vdrv.mouse_button(MouseButton::Left, true).unwrap();
        vdrv.mouse_button(MouseButton::Left, false).unwrap();
        vdrv.press_hotkey(&["ctrl".into(), "a".into()]).unwrap();
        vdrv.type_text("أهلاً بتالون TALON 2026!").unwrap();
        assert_eq!(
            vdrv.widget_value("bilingual_notes").as_deref(),
            Some("أهلاً بتالون TALON 2026!")
        );

        vdrv.press_hotkey(&["ctrl".into(), "c".into()]).unwrap();
        assert_eq!(vdrv.clipboard_get().unwrap(), "أهلاً بتالون TALON 2026!");

        // Paste into browser_search via Ctrl+A + Ctrl+V.
        let search_rect = vdrv.widget_bounds("browser_search").unwrap();
        vdrv.mouse_move_raw(search_rect.center()).unwrap();
        vdrv.mouse_button(MouseButton::Left, true).unwrap();
        vdrv.mouse_button(MouseButton::Left, false).unwrap();
        vdrv.press_hotkey(&["ctrl".into(), "a".into()]).unwrap();
        vdrv.press_hotkey(&["ctrl".into(), "v".into()]).unwrap();
        assert_eq!(
            vdrv.widget_value("browser_search").as_deref(),
            Some("أهلاً بتالون TALON 2026!")
        );

        // Password field must NEVER allow Ctrl+C to overwrite clipboard with secrets.
        vdrv.clipboard_set("safe-public-clip").unwrap();
        let pw_rect = vdrv.widget_bounds("fin_password").unwrap();
        vdrv.mouse_move_raw(pw_rect.center()).unwrap();
        vdrv.mouse_button(MouseButton::Left, true).unwrap();
        vdrv.mouse_button(MouseButton::Left, false).unwrap();
        vdrv.press_hotkey(&["ctrl".into(), "c".into()]).unwrap();
        assert_eq!(vdrv.clipboard_get().unwrap(), "safe-public-clip");

        // Alt+Tab cycles active window cleanly.
        let win_before = vdrv.active_window().unwrap().unwrap().id;
        vdrv.press_hotkey(&["alt".into(), "tab".into()]).unwrap();
        let win_after = vdrv.active_window().unwrap().unwrap().id;
        assert_ne!(win_before, win_after);

        // Ctrl+S saves active window.
        vdrv.press_hotkey(&["ctrl".into(), "s".into()]).unwrap();
        assert!(vdrv
            .last_events()
            .iter()
            .any(|e| e.starts_with("hotkey_ctrl_s")));

        // launch_app creates a new virtual window and returns synthetic PID.
        let pid = vdrv
            .launch_app("talon-notes", &["--rtl".into()])
            .unwrap();
        assert!(pid >= 50000);
        let active = vdrv.active_window().unwrap().unwrap();
        assert_eq!(active.pid, pid);
        assert!(active.title.contains("talon-notes"));
    }

    #[test]
    fn virtual_desktop_focus_steal_and_human_takeover_kill_switch_mid_flight() {
        let vdrv = Arc::new(VirtualDesktopDriver::new());
        let ctrl = DesktopController::new(vdrv.clone());

        // Focus-Lock chaos hook: inject sudden popup stealing focus.
        let code_id = vdrv.window_id_by_class("TalonCode").unwrap();
        vdrv.focus_window(code_id).unwrap();
        assert_eq!(vdrv.active_window().unwrap().unwrap().id, code_id);

        let before_popup = vdrv.capture_screen(None).unwrap();
        let popup = vdrv
            .inject_focus_steal("Urgent Chat — رسالة عاجلة", "ChatPopup")
            .unwrap();
        assert_eq!(vdrv.active_window().unwrap().unwrap().id, popup.id);
        let after_popup = vdrv.capture_screen(None).unwrap();
        assert!(
            frame_diff(&before_popup, &after_popup, 4)
                .unwrap()
                .changed_ratio
                > 0.05
        );

        assert_eq!(vdrv.dismiss_injected_popups().unwrap(), 1);
        assert_eq!(vdrv.active_window().unwrap().unwrap().id, code_id);

        // Human Takeover Kill-Switch mid-flight: a human grabs the mouse while TALON is
        // smoothly gliding along the minimum-jerk trajectory; motion must abort immediately!
        vdrv.mouse_move_raw(Point::new(100, 100)).unwrap();
        let target = Point::new(1050, 580);
        let cfg = TrajectoryConfig {
            instant: false,
            steps: Some(20),
            duration_us: Some(300_000), // 15ms per step
            curvature: 0.10,
            overshoot: 0.0,
            seed: Some(42),
        };

        let drv_for_nudge = vdrv.clone();
        let mut nudge_handle: Option<thread::JoinHandle<()>> = None;
        let mut steps_seen = 0usize;
        let res = ctrl.move_mouse_human(target, cfg, |step| {
            steps_seen += 1;
            if step.expected.distance_to(step.actual) > 28.0 {
                return Err(TalonError::SafetyBlocked {
                    rule_id: "KILL_SWITCH_HUMAN_TAKEOVER".to_string(),
                    reason: format!(
                        "human moved cursor from ({},{}) to ({},{})",
                        step.expected.x, step.expected.y, step.actual.x, step.actual.y
                    ),
                });
            }
            if step.index == 4 {
                // Spawn concurrent human nudge 4ms later (squarely inside step 5's 15ms sleep).
                let d = drv_for_nudge.clone();
                nudge_handle = Some(thread::spawn(move || {
                    thread::sleep(Duration::from_millis(4));
                    d.inject_human_cursor_move(95, -45).unwrap();
                }));
            }
            Ok(())
        });
        if let Some(h) = nudge_handle {
            h.join().unwrap();
        }

        match res {
            Err(TalonError::SafetyBlocked { rule_id, .. }) => {
                assert_eq!(rule_id, "KILL_SWITCH_HUMAN_TAKEOVER");
            }
            other => panic!("expected SafetyBlocked kill-switch abort, got {:?}", other),
        }
        assert!(
            (6..15).contains(&steps_seen),
            "expected immediate mid-flight abort right after nudge, saw {} steps",
            steps_seen
        );
        // Cursor must NOT have reached target because motion aborted mid-flight.
        assert_ne!(vdrv.get_cursor_position().unwrap(), target);
    }

    #[test]
    fn desktop_controller_click_double_click_drag_and_virtual_taskbar_and_escape() {
        let vdrv = Arc::new(VirtualDesktopDriver::new());
        let ctrl = DesktopController::new(vdrv.clone());

        // 1. click_at activates Save Draft button via human trajectory.
        let save_rect = vdrv.widget_bounds("btn_save_draft").unwrap();
        ctrl.click_at(
            save_rect.center(),
            MouseButton::Left,
            TrajectoryConfig::instant(),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(vdrv.button_click_count("btn_save_draft"), 1);

        // 2. double_click_at increments Run Tests click count by 2.
        let run_rect = vdrv.widget_bounds("btn_run_tests").unwrap();
        ctrl.double_click_at(
            run_rect.center(),
            MouseButton::Left,
            TrajectoryConfig::instant(),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(vdrv.button_click_count("btn_run_tests"), 2);

        // 3. drag_between moves pointer cleanly from start to end.
        ctrl.drag_between(
            Point::new(120, 120),
            Point::new(420, 300),
            MouseButton::Left,
            TrajectoryConfig::instant(),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(vdrv.get_cursor_position().unwrap(), Point::new(420, 300));

        // 4. Clicking taskbar pill #2 activates Enterprise Finance & Mail.
        let fin_id = vdrv.window_id_by_class("TalonFinance").unwrap();
        ctrl.click_at(
            Point::new(280, 695),
            MouseButton::Left,
            TrajectoryConfig::instant(),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(vdrv.active_window().unwrap().unwrap().id, fin_id);

        // 5. Scoped ui_tree(Some(fin_id)) returns ONLY Finance window + its 7 child widgets.
        let fin_tree = vdrv.ui_tree(Some(fin_id)).unwrap();
        assert_eq!(fin_tree.len(), 1);
        assert_eq!(fin_tree[0].children.len(), 7);
        assert!(fin_tree[0]
            .children
            .iter()
            .any(|c| c.name.contains("Wire Transfer $25,000")));
        assert!(fin_tree[0]
            .children
            .iter()
            .any(|c| c.name.contains("حذف نهائي")));

        // 6. Pressing Escape dismisses an injected focus-steal popup.
        let popup = vdrv
            .inject_focus_steal("Security Alert", "PopupGuard")
            .unwrap();
        assert_eq!(vdrv.active_window().unwrap().unwrap().id, popup.id);
        vdrv.press_hotkey(&["escape".into()]).unwrap();
        assert_ne!(vdrv.active_window().unwrap().unwrap().id, popup.id);

        // 7. BackSpace and Ctrl+A + Delete edit focused text fields cleanly.
        let rec_rect = vdrv.widget_bounds("fin_recipient").unwrap();
        ctrl.click_at(
            rec_rect.center(),
            MouseButton::Left,
            TrajectoryConfig::instant(),
            |_| Ok(()),
        )
        .unwrap();
        vdrv.press_hotkey(&["backspace".into()]).unwrap();
        assert_eq!(
            vdrv.widget_value("fin_recipient").as_deref(),
            Some("ACME-CORP-992")
        );
        vdrv.press_hotkey(&["ctrl".into(), "a".into()]).unwrap();
        vdrv.press_hotkey(&["delete".into()]).unwrap();
        assert_eq!(vdrv.widget_value("fin_recipient").as_deref(), Some(""));
    }

    #[test]
    fn desktop_controller_wait_screen_stable_and_hybrid_inspect_fusion() {
        let vdrv = Arc::new(VirtualDesktopDriver::new());
        let ctrl = DesktopController::new(vdrv.clone());

        // 1. Static screen stabilizes immediately.
        let stable = ctrl.wait_screen_stable(500, 30, 10, 0.99).unwrap();
        assert!(stable.ssim >= 0.999);
        assert!(stable.changed_ratio <= STABLE_MAX_CHANGED_RATIO);

        // 2. Continuously mutating screen times out cleanly (toggles once every 15ms,
        //    faster than required 60ms stability window in both debug and release builds).
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let bg_drv = vdrv.clone();
        let handle = thread::spawn(move || {
            let mut tick = 0i32;
            while !stop_bg.load(Ordering::Relaxed) {
                if tick % 2 == 0 {
                    let _ = bg_drv.inject_focus_steal(&format!("Alert {}", tick), "SpamPopup");
                } else {
                    let _ = bg_drv.dismiss_injected_popups();
                }
                tick += 1;
                thread::sleep(Duration::from_millis(15));
            }
        });
        let timeout_res = ctrl.wait_screen_stable(140, 60, 10, 0.995);
        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        assert!(
            timeout_res.is_err(),
            "mutating desktop must time out wait_screen_stable"
        );
        let _ = vdrv.dismiss_injected_popups();

        // 3. Hybrid inspect fuses Accessibility Tree + C11 Vision boxes, redacts passwords,
        //    and renders a valid resized Set-of-Mark PNG.
        let snap = ctrl.hybrid_inspect(true, Some(640)).unwrap();
        assert_eq!(snap.backend, "virtual-desktop");
        assert_eq!((snap.screen_width, snap.screen_height), (1280, 720));
        assert_eq!((snap.image_width, snap.image_height), (640, 360));
        assert_eq!(snap.windows.len(), 3);
        assert!(snap.a11y_node_count >= 18);
        assert!(
            snap.vision_fused_count >= 1,
            "expected C11 vision to fuse ungrounded visual elements (e.g. taskbar badge), got {}",
            snap.vision_fused_count
        );

        // Verify password field value is strictly redacted in InspectSnapshot!
        let pw_node = snap
            .flattened_nodes()
            .into_iter()
            .find(|n| n.node_id == "fin_password")
            .expect("fin_password node must exist in snapshot");
        assert_eq!(pw_node.role, UiRole::PasswordField);
        assert!(pw_node.sensitive);
        assert_eq!(pw_node.value.as_deref(), Some("[REDACTED]"));

        // Verify every SomBox ID resolves cleanly via both `find_som_box` and `find_ui_node`.
        for b in &snap.som_boxes {
            assert!(snap.find_som_box(b.id).is_some());
            assert!(
                snap.find_ui_node(b.id).is_some(),
                "som_id {} must exist in fused ui_tree",
                b.id
            );
        }

        // Verify SoM PNG decodes cleanly at exact scaled 640x360 dimensions.
        let png = snap.som_png.as_ref().expect("som_png must be present");
        let decoded = decode_png(png).unwrap();
        assert_eq!((decoded.width, decoded.height), (640, 360));

        // Verify JSON serialization produces valid structured JSON.
        let json = snap.to_json();
        assert_eq!(json.get_str("backend"), Some("virtual-desktop"));
        assert_eq!(json.get_u64("image_width"), Some(640));
        assert!(json.get_str("som_png_b64").unwrap().len() > 200);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_x11_keysym_mapping_ascii_special_and_arabic_unicode() {
        assert_eq!(is_native_x11_enabled(), cfg!(has_native_x11));

        // ASCII & control characters
        assert_eq!(char_to_keysym('a').unwrap(), 0x0061);
        assert_eq!(char_to_keysym('Z').unwrap(), 0x005A);
        assert_eq!(char_to_keysym('!').unwrap(), 0x0021);
        assert_eq!(char_to_keysym(' ').unwrap(), 0x0020);
        assert_eq!(char_to_keysym('\n').unwrap(), 0xFF0D);
        assert_eq!(char_to_keysym('\t').unwrap(), 0xFF09);

        // Latin-1 Supplement (U+00A0..=U+00FF) maps directly to Unicode scalar per keysymdef.h
        assert_eq!(char_to_keysym('\u{00A0}').unwrap(), 0x00A0); // XK_nobreakspace
        assert_eq!(char_to_keysym('£').unwrap(), 0x00A3); // XK_sterling
        assert_eq!(char_to_keysym('é').unwrap(), 0x00E9); // XK_eacute
        assert_eq!(char_to_keysym('ÿ').unwrap(), 0x00FF); // XK_ydiaeresis
        assert_eq!(key_name_to_keysym("é").unwrap(), 0x00E9);
        assert_eq!(key_name_to_keysym("£").unwrap(), 0x00A3);

        // C1 control characters (U+0080..=U+009F) remain rejected
        assert!(char_to_keysym('\u{0085}').is_err());

        // Unicode >= U+0100 (including full Arabic U+0600..U+06FF) uses 0x01000000 | codepoint
        assert_eq!(char_to_keysym('\u{0100}').unwrap(), 0x0100_0100);
        assert_eq!(char_to_keysym('م').unwrap(), 0x0100_0645);
        assert_eq!(char_to_keysym('ر').unwrap(), 0x0100_0631);
        assert_eq!(char_to_keysym('ح').unwrap(), 0x0100_062D);
        assert_eq!(char_to_keysym('ب').unwrap(), 0x0100_0628);
        assert_eq!(char_to_keysym('ا').unwrap(), 0x0100_0627);

        // Named special keys & modifiers
        assert_eq!(key_name_to_keysym("ctrl").unwrap(), 0xFFE3);
        assert_eq!(key_name_to_keysym("Control_L").unwrap(), 0xFFE3);
        assert_eq!(key_name_to_keysym("alt").unwrap(), 0xFFE9);
        assert_eq!(key_name_to_keysym("shift").unwrap(), 0xFFE1);
        assert_eq!(key_name_to_keysym("super").unwrap(), 0xFFEB);
        assert_eq!(key_name_to_keysym("return").unwrap(), 0xFF0D);
        assert_eq!(key_name_to_keysym("Escape").unwrap(), 0xFF1B);
        assert_eq!(key_name_to_keysym("BackSpace").unwrap(), 0xFF08);
        assert_eq!(key_name_to_keysym("Delete").unwrap(), 0xFFFF);
        assert_eq!(key_name_to_keysym("Page_Up").unwrap(), 0xFF55);
        assert_eq!(key_name_to_keysym("Page_Down").unwrap(), 0xFF56);
        assert_eq!(key_name_to_keysym("Home").unwrap(), 0xFF50);
        assert_eq!(key_name_to_keysym("End").unwrap(), 0xFF57);
        assert_eq!(key_name_to_keysym("F1").unwrap(), 0xFFBE);
        assert_eq!(key_name_to_keysym("F12").unwrap(), 0xFFC9);
        assert_eq!(key_name_to_keysym("م").unwrap(), 0x0100_0645);

        assert!(key_name_to_keysym("nonexistent_key_xyz").is_err());
        assert!(key_name_to_keysym("").is_err());

        // Bogus X11 display fails cleanly without aborting.
        assert!(LinuxX11Driver::open(Some(":59999")).is_err());
    }

    #[cfg(all(target_os = "linux", has_native_x11))]
    #[test]
    fn linux_x11_live_xvfb_end_to_end_integration() {
        use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CString};
        use std::path::Path;
        use std::process::{Child, Command, Stdio};
        use talon_core::Rect;

        // Minimal direct Xlib bindings purely for spawning a real colored GUI test window
        // inside our isolated Xvfb display to prove live window enumeration, focus, pixel
        // capture, and C11 vision ui_tree() end-to-end!
        extern "C" {
            fn XOpenDisplay(display_name: *const c_char) -> *mut c_void;
            fn XCloseDisplay(display: *mut c_void) -> c_int;
            fn XDefaultRootWindow(display: *mut c_void) -> c_ulong;
            fn XCreateSimpleWindow(
                display: *mut c_void,
                parent: c_ulong,
                x: c_int,
                y: c_int,
                width: c_uint,
                height: c_uint,
                border_width: c_uint,
                border: c_ulong,
                background: c_ulong,
            ) -> c_ulong;
            fn XStoreName(display: *mut c_void, w: c_ulong, window_name: *const c_char) -> c_int;
            fn XMapWindow(display: *mut c_void, w: c_ulong) -> c_int;
            fn XCreateGC(
                display: *mut c_void,
                d: c_ulong,
                valuemask: c_ulong,
                values: *const c_void,
            ) -> *mut c_void;
            fn XFreeGC(display: *mut c_void, gc: *mut c_void) -> c_int;
            fn XSetForeground(display: *mut c_void, gc: *mut c_void, fg: c_ulong) -> c_int;
            fn XFillRectangle(
                display: *mut c_void,
                d: c_ulong,
                gc: *mut c_void,
                x: c_int,
                y: c_int,
                width: c_uint,
                height: c_uint,
            ) -> c_int;
            fn XSync(display: *mut c_void, discard: c_int) -> c_int;
            fn XDestroyWindow(display: *mut c_void, w: c_ulong) -> c_int;
        }

        if Command::new("Xvfb")
            .arg("-help")
            .stderr(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .is_err()
        {
            return;
        }

        extern "C" {
            fn kill(pid: c_int, sig: c_int) -> c_int;
        }

        // Find a free display number between :100 and :199 (ignoring stale lock files whose PID exited).
        let is_display_busy = |n: u32| -> bool {
            let lock = format!("/tmp/.X{}-lock", n);
            if !Path::new(&lock).exists() {
                return false;
            }
            if let Ok(contents) = std::fs::read_to_string(&lock) {
                if let Ok(pid) = contents.trim().parse::<u32>() {
                    if Path::new(&format!("/proc/{}", pid)).exists() {
                        return true;
                    }
                }
            }
            // Stale lock file from an already-dead server: remove it cleanly.
            let _ = std::fs::remove_file(&lock);
            let _ = std::fs::remove_file(format!("/tmp/.X11-unix/X{}", n));
            false
        };

        let display_num = (100u32..=199)
            .find(|&n| !is_display_busy(n))
            .expect("no free Xvfb display slot found in :100..:199");
        let display = format!(":{}", display_num);

        struct XvfbGuard {
            child: Child,
            display_num: u32,
        }
        impl Drop for XvfbGuard {
            fn drop(&mut self) {
                // Send SIGTERM first so Xvfb cleanly removes its lockfile and UNIX socket.
                let pid = self.child.id() as c_int;
                unsafe {
                    kill(pid, 15);
                }
                let mut exited = false;
                for _ in 0..25 {
                    if let Ok(Some(_)) = self.child.try_wait() {
                        exited = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                if !exited {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                }
                let _ = std::fs::remove_file(format!("/tmp/.X{}-lock", self.display_num));
                let _ = std::fs::remove_file(format!("/tmp/.X11-unix/X{}", self.display_num));
            }
        }

        let child = Command::new("Xvfb")
            .args([
                &display,
                "-screen",
                "0",
                "1024x640x24",
                "-ac",
                "-nolisten",
                "tcp",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn Xvfb");
        let _xvfb = XvfbGuard { child, display_num };

        // Wait up to 3 seconds for Xvfb socket readiness.
        let mut connected = None;
        for _ in 0..60 {
            if let Ok(drv) = LinuxX11Driver::open(Some(&display)) {
                connected = Some(drv);
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let x11 = connected.expect("failed to connect LinuxX11Driver to live Xvfb");
        assert_eq!(x11.backend_name(), "linux-x11");
        assert_eq!(x11.display_name(), display);
        assert_eq!(x11.screen_size().unwrap(), (1024, 640));

        // Create a real live X11 GUI window on this Xvfb with a high-contrast emerald button.
        let c_disp = CString::new(display.as_str()).unwrap();
        let test_dpy = unsafe { XOpenDisplay(c_disp.as_ptr()) };
        assert!(!test_dpy.is_null(), "XOpenDisplay failed on live Xvfb");
        let root = unsafe { XDefaultRootWindow(test_dpy) };
        let win = unsafe {
            XCreateSimpleWindow(test_dpy, root, 80, 60, 480, 320, 0, 0x38BDF8, 0x1E293B)
        };
        let title = CString::new("TALON Live X11 Window").unwrap();
        unsafe {
            XStoreName(test_dpy, win, title.as_ptr());
            XMapWindow(test_dpy, win);
            XSync(test_dpy, 0);
        }
        let gc = unsafe { XCreateGC(test_dpy, win, 0, std::ptr::null()) };
        unsafe {
            // Paint a bright emerald button at (40, 50, 140x40) inside the window -> screen (120, 110).
            XSetForeground(test_dpy, gc, 0x10B981);
            XFillRectangle(test_dpy, win, gc, 40, 50, 140, 40);
            XSync(test_dpy, 0);
        }

        // Verify live window enumeration, focus_window, and active_window!
        let wins = x11.list_windows().unwrap();
        assert!(
            wins.iter()
                .any(|w| w.id == (win as u64) && w.title == "TALON Live X11 Window"),
            "expected live X11 window in list_windows(), got {:?}",
            wins
        );
        x11.focus_window(win as u64).unwrap();
        let active = x11.active_window().unwrap().expect("active window must be set");
        assert_eq!(active.id, win as u64);
        assert_eq!(active.title, "TALON Live X11 Window");

        // Capture full display and verify exact emerald button pixel at screen (150, 130)!
        let full = x11.capture_screen(None).unwrap();
        assert_eq!((full.width, full.height), (1024, 640));
        assert_eq!(
            full.pixel_at(150, 130),
            Some([0x10, 0xB9, 0x81, 255]),
            "live Xvfb framebuffer must capture exact emerald RGB pixel"
        );
        let sub = x11.capture_screen(Some(Rect::new(120, 110, 140, 40))).unwrap();
        assert_eq!((sub.width, sub.height), (140, 40));
        assert_eq!(sub.pixel_at(10, 10), Some([0x10, 0xB9, 0x81, 255]));

        // Verify ui_tree() discovers our live X11 window AND its vision-detected emerald button!
        let tree = x11.ui_tree(Some(win as u64)).unwrap();
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].name, "TALON Live X11 Window");
        assert!(
            !tree[0].children.is_empty(),
            "hybrid X11 ui_tree must detect the drawn emerald button via C11 vision"
        );

        // Raw mouse move + live cursor verification.
        x11.mouse_move_raw(Point::new(240, 180)).unwrap();
        assert_eq!(x11.get_cursor_position().unwrap(), Point::new(240, 180));

        // Human minimum-jerk trajectory on live Xvfb.
        let x11_arc: Arc<dyn DesktopDriver> = Arc::new(x11);
        let ctrl = DesktopController::new(x11_arc.clone());
        let cfg = TrajectoryConfig {
            instant: false,
            steps: Some(14),
            duration_us: Some(25_000),
            curvature: 0.08,
            overshoot: 0.0,
            seed: Some(99),
        };
        let visited = ctrl
            .move_mouse_human(Point::new(680, 420), cfg, |step| {
                assert_eq!(step.actual, step.expected);
                Ok(())
            })
            .unwrap();
        assert_eq!(visited.len(), 15);
        assert_eq!(x11_arc.get_cursor_position().unwrap(), Point::new(680, 420));

        // Mouse buttons & scroll wheels.
        x11_arc.mouse_button(MouseButton::Left, true).unwrap();
        x11_arc.mouse_button(MouseButton::Left, false).unwrap();
        x11_arc.mouse_scroll(ScrollDirection::Down, 2).unwrap();
        x11_arc.mouse_scroll(ScrollDirection::Up, 1).unwrap();

        // Multilingual typing (ASCII + Latin-1 é/£ + Arabic) & hotkeys.
        x11_arc.type_text("Talon X11! café £99 مرحبا\n").unwrap();
        x11_arc.press_hotkey(&["ctrl".into(), "s".into()]).unwrap();
        x11_arc.press_hotkey(&["alt".into(), "tab".into()]).unwrap();
        x11_arc.press_hotkey(&["super".into(), "l".into()]).unwrap();

        // Clipboard round-trip (via xclip or seamless fallback).
        x11_arc.clipboard_set("TALON clipboard مرحبا").unwrap();
        assert_eq!(x11_arc.clipboard_get().unwrap(), "TALON clipboard مرحبا");

        // wait_screen_stable & hybrid_inspect on live Xvfb.
        let stable = ctrl.wait_screen_stable(1000, 35, 15, 0.99).unwrap();
        assert!(stable.ssim >= 0.99);

        let snap = ctrl.hybrid_inspect(true, Some(512)).unwrap();
        assert_eq!(snap.backend, "linux-x11");
        assert_eq!((snap.image_width, snap.image_height), (512, 320));
        assert!(!snap.som_boxes.is_empty());
        let decoded = decode_png(snap.som_png.as_ref().unwrap()).unwrap();
        assert_eq!((decoded.width, decoded.height), (512, 320));

        // Launch a short-lived process on this Xvfb display.
        let pid = x11_arc.launch_app("/bin/true", &[]).unwrap();
        assert!(pid > 0);

        // Factory create_driver(BackendMode::LinuxX11(Some(display))) also works live.
        let drv2 = create_driver(BackendMode::LinuxX11(Some(display))).unwrap();
        assert_eq!(drv2.backend_name(), "linux-x11");
        assert_eq!(drv2.screen_size().unwrap(), (1024, 640));

        // Clean up X11 test client resources.
        unsafe {
            XFreeGC(test_dpy, gc);
            XDestroyWindow(test_dpy, win);
            XCloseDisplay(test_dpy);
        }
    }
}
