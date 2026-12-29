//! Native Linux X11 desktop automation driver backed by `libtalon_x11.a`
//! (`native/talon_x11/talon_x11.c`), with full Unicode (Arabic + English) KeySym
//! mapping, safe timeout-guarded `xclip` clipboard integration with in-memory
//! fallback, and hybrid EWMH + C11 Vision accessibility tree introspection.

#![cfg(target_os = "linux")]

use std::env;
#[cfg(has_native_x11)]
use std::ffi::{c_char, CStr, CString};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
#[cfg(has_native_x11)]
use std::ptr;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use talon_core::{
    detect_ui_boxes, FrameRgba, MouseButton, Point, Rect, ScrollDirection, SomBox, TalonError,
    UiNode, UiRole, WindowInfo,
};

use crate::driver::DesktopDriver;

/// Returns `true` if `libtalon_x11.a` was compiled and linked by `build.rs`.
pub const fn is_native_x11_linked() -> bool {
    cfg!(has_native_x11)
}

#[cfg(has_native_x11)]
mod ffi {
    use std::ffi::{c_char, c_int};

    #[repr(C)]
    pub struct talon_x11_ctx_t {
        _private: [u8; 0],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct talon_x11_window_t {
        pub id: u64,
        pub pid: u32,
        pub x: i32,
        pub y: i32,
        pub w: i32,
        pub h: i32,
        pub is_active: i32,
        pub is_visible: i32,
        pub title: [c_char; 256],
        pub wm_class: [c_char; 128],
    }

    impl Default for talon_x11_window_t {
        fn default() -> Self {
            Self {
                id: 0,
                pid: 0,
                x: 0,
                y: 0,
                w: 0,
                h: 0,
                is_active: 0,
                is_visible: 0,
                title: [0; 256],
                wm_class: [0; 128],
            }
        }
    }

    extern "C" {
        pub fn talon_x11_open(display_name: *const c_char) -> *mut talon_x11_ctx_t;
        pub fn talon_x11_close(ctx: *mut talon_x11_ctx_t);
        pub fn talon_x11_screen_size(
            ctx: *mut talon_x11_ctx_t,
            out_w: *mut u32,
            out_h: *mut u32,
        ) -> c_int;
        pub fn talon_x11_capture_rgba(
            ctx: *mut talon_x11_ctx_t,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
            out_rgba: *mut u8,
        ) -> c_int;
        pub fn talon_x11_get_cursor(
            ctx: *mut talon_x11_ctx_t,
            out_x: *mut i32,
            out_y: *mut i32,
            out_mask: *mut u32,
        ) -> c_int;
        pub fn talon_x11_mouse_move(ctx: *mut talon_x11_ctx_t, x: i32, y: i32) -> c_int;
        pub fn talon_x11_mouse_button(
            ctx: *mut talon_x11_ctx_t,
            button: u32,
            is_press: i32,
        ) -> c_int;
        pub fn talon_x11_key_sym(ctx: *mut talon_x11_ctx_t, keysym: u32, is_press: i32) -> c_int;
        pub fn talon_x11_list_windows(
            ctx: *mut talon_x11_ctx_t,
            out_wins: *mut talon_x11_window_t,
            max_wins: usize,
        ) -> usize;
        pub fn talon_x11_active_window(
            ctx: *mut talon_x11_ctx_t,
            out_win: *mut talon_x11_window_t,
        ) -> c_int;
        pub fn talon_x11_focus_window(ctx: *mut talon_x11_ctx_t, win_id: u64) -> c_int;
    }
}

#[cfg(has_native_x11)]
struct RawX11Ctx(*mut ffi::talon_x11_ctx_t);

// SAFETY: `talon_x11_ctx_t` is exclusively accessed while holding the outer `Mutex`,
// and `talon_x11.c` guards its X11 error handler with a process-wide pthread mutex
// plus thread-local context pointers around every API entry point.
#[cfg(has_native_x11)]
unsafe impl Send for RawX11Ctx {}

#[cfg(has_native_x11)]
impl Drop for RawX11Ctx {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer was allocated by `talon_x11_open` and owned uniquely here.
            unsafe { ffi::talon_x11_close(self.0) };
            self.0 = ptr::null_mut();
        }
    }
}

#[cfg(has_native_x11)]
fn c_buf_to_string(buf: &[c_char]) -> String {
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    // SAFETY: `buf[..nul_pos]` contains valid initialized bytes (same layout as u8).
    let bytes: Vec<u8> = buf[..nul_pos].iter().map(|&c| c as u8).collect();
    if let Ok(s) = String::from_utf8(bytes.clone()) {
        s
    } else if nul_pos < buf.len() {
        // SAFETY: NUL terminator exists at `nul_pos`.
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

#[cfg(has_native_x11)]
fn raw_window_to_info(w: &ffi::talon_x11_window_t) -> WindowInfo {
    WindowInfo {
        id: w.id,
        pid: w.pid,
        title: c_buf_to_string(&w.title),
        app_class: c_buf_to_string(&w.wm_class),
        bounds: Rect::new(w.x, w.y, w.w, w.h),
        is_active: w.is_active != 0,
        is_visible: w.is_visible != 0,
    }
}

/// Maps any printable Unicode character (ASCII, Latin-1, Arabic, symbols, newlines)
/// to an X11 KeySym value accepted by `talon_x11_key_sym`.
///
/// Per `/usr/include/X11/keysymdef.h`:
/// - Printable ASCII (`U+0020..=U+007E`) and Latin-1 Supplement (`U+00A0..=U+00FF`,
///   e.g. `'é'`, `'£'`) map directly to their Unicode scalar value (`ch as u32`).
/// - Unicode codepoints `>= U+0100` (including full Arabic `U+0600..U+06FF`) encode
///   as the standard X11 Unicode KeySym `0x0100_0000 | (ch as u32)` so `talon_x11.c`
///   binds and synthesizes them natively via its dynamic spare-keycode pool.
pub fn char_to_keysym(ch: char) -> Result<u32, TalonError> {
    match ch {
        '\n' | '\r' => Ok(0xFF0D), // XK_Return
        '\t' => Ok(0xFF09),        // XK_Tab
        '\x08' => Ok(0xFF08),      // XK_BackSpace
        '\x1B' => Ok(0xFF1B),      // XK_Escape
        '\x7F' => Ok(0xFFFF),      // XK_Delete
        c if (0x20..=0x7E).contains(&(c as u32)) => Ok(c as u32),
        c if (0x00A0..=0x00FF).contains(&(c as u32)) => Ok(c as u32),
        c if (c as u32) >= 0x0100 => Ok(0x0100_0000 | (c as u32)),
        other => Err(TalonError::InvalidArgument(format!(
            "unsupported control character U+{:04X} for X11 typing",
            other as u32
        ))),
    }
}

/// Maps a human-friendly key name (e.g. `"ctrl"`, `"alt"`, `"shift"`, `"super"`,
/// `"return"`, `"tab"`, `"backspace"`, `"escape"`, `"delete"`, `"up"`, `"f12"`,
/// `"page_up"`, `"s"`, `"م"`) to its exact X11 KeySym code.
pub fn key_name_to_keysym(name: &str) -> Result<u32, TalonError> {
    if name == " " {
        return Ok(0x0020);
    }
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(TalonError::InvalidArgument(
            "empty key name cannot be mapped to an X11 KeySym".to_string(),
        ));
    }

    // Single character (ASCII letter/digit/punctuation or any Unicode/Arabic scalar)
    let mut chars = trimmed.chars();
    if let (Some(ch), None) = (chars.next(), chars.next()) {
        return char_to_keysym(ch);
    }

    let lower = trimmed.to_ascii_lowercase();
    let sym = match lower.as_str() {
        // Modifiers
        "ctrl" | "control" | "control_l" | "lctrl" | "lcontrol" => 0xFFE3,
        "rctrl" | "control_r" | "rcontrol" => 0xFFE4,
        "shift" | "shift_l" | "lshift" => 0xFFE1,
        "rshift" | "shift_r" => 0xFFE2,
        "alt" | "alt_l" | "lalt" | "option" => 0xFFE9,
        "ralt" | "alt_r" | "altgr" => 0xFFEA,
        "super" | "super_l" | "lsuper" | "meta" | "meta_l" | "win" | "windows" | "cmd"
        | "command" => 0xFFEB,
        "super_r" | "rsuper" | "meta_r" => 0xFFEC,
        "caps_lock" | "capslock" => 0xFFE5,
        "num_lock" | "numlock" => 0xFF7F,
        "scroll_lock" | "scrolllock" => 0xFF14,

        // Editing & whitespace
        "return" | "enter" | "kp_enter" => 0xFF0D,
        "tab" => 0xFF09,
        "iso_left_tab" | "backtab" => 0xFE20,
        "backspace" | "bksp" => 0xFF08,
        "escape" | "esc" => 0xFF1B,
        "delete" | "del" => 0xFFFF,
        "insert" | "ins" => 0xFF63,
        "space" | "spacebar" => 0x0020,

        // Navigation
        "home" => 0xFF50,
        "left" | "arrowleft" => 0xFF51,
        "up" | "arrowup" => 0xFF52,
        "right" | "arrowright" => 0xFF53,
        "down" | "arrowdown" => 0xFF54,
        "page_up" | "pageup" | "pgup" | "prior" => 0xFF55,
        "page_down" | "pagedown" | "pgdn" | "next" => 0xFF56,
        "end" => 0xFF57,

        // System keys
        "print" | "printscreen" | "prtsc" | "sys_req" => 0xFF61,
        "pause" | "break" => 0xFF13,
        "menu" | "apps" => 0xFF67,

        // Function keys F1..F24
        "f1" => 0xFFBE,
        "f2" => 0xFFBF,
        "f3" => 0xFFC0,
        "f4" => 0xFFC1,
        "f5" => 0xFFC2,
        "f6" => 0xFFC3,
        "f7" => 0xFFC4,
        "f8" => 0xFFC5,
        "f9" => 0xFFC6,
        "f10" => 0xFFC7,
        "f11" => 0xFFC8,
        "f12" => 0xFFC9,
        "f13" => 0xFFCA,
        "f14" => 0xFFCB,
        "f15" => 0xFFCC,
        "f16" => 0xFFCD,
        "f17" => 0xFFCE,
        "f18" => 0xFFCF,
        "f19" => 0xFFD0,
        "f20" => 0xFFD1,
        "f21" => 0xFFD2,
        "f22" => 0xFFD3,
        "f23" => 0xFFD4,
        "f24" => 0xFFD5,

        // Common symbolic names
        "plus" => 0x002B,
        "minus" | "hyphen" => 0x002D,
        "equal" | "equals" => 0x003D,
        "slash" => 0x002F,
        "backslash" => 0x005C,
        "comma" => 0x002C,
        "period" | "dot" => 0x002E,
        "semicolon" => 0x003B,
        "colon" => 0x003A,
        "quote" | "apostrophe" => 0x0027,
        "quotedbl" => 0x0022,
        "grave" | "backtick" => 0x0060,
        "bracketleft" => 0x005B,
        "bracketright" => 0x005D,

        other => {
            return Err(TalonError::InvalidArgument(format!(
                "unknown X11 key name '{}'",
                other
            )));
        }
    };
    Ok(sym)
}

/// Checks whether a desktop AT-SPI2 accessibility bus address is advertised in the environment.
pub fn detect_atspi_bus() -> Option<String> {
    env::var("AT_SPI_BUS_ADDRESS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env::var("DBUS_SESSION_BUS_ADDRESS")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
}

/// Thread-safe native Linux X11 desktop automation driver.
pub struct LinuxX11Driver {
    #[cfg(has_native_x11)]
    ctx: Mutex<RawX11Ctx>,
    display: String,
    clipboard_fallback: Mutex<String>,
}

impl LinuxX11Driver {
    /// Connects to an X11 display (e.g. `Some(":99")` or `None` to use `$DISPLAY`).
    pub fn open(display: Option<&str>) -> Result<Self, TalonError> {
        let display_str = match display {
            Some(d) if !d.trim().is_empty() => d.trim().to_string(),
            _ => env::var("DISPLAY").unwrap_or_default(),
        };

        #[cfg(not(has_native_x11))]
        {
            let _ = display_str;
            Err(TalonError::Internal(
                "libtalon_x11 was not compiled into this build (has_native_x11 cfg is disabled)"
                    .to_string(),
            ))
        }

        #[cfg(has_native_x11)]
        {
            let c_display = if display_str.is_empty() {
                None
            } else {
                Some(CString::new(display_str.as_str()).map_err(|_| {
                    TalonError::InvalidArgument(
                        "X11 display name contains interior NUL byte".to_string(),
                    )
                })?)
            };

            let ptr = match &c_display {
                Some(cs) => {
                    // SAFETY: `cs.as_ptr()` is a valid NUL-terminated C string.
                    unsafe { ffi::talon_x11_open(cs.as_ptr()) }
                }
                None => {
                    // SAFETY: NULL asks `XOpenDisplay` to inspect `$DISPLAY`.
                    unsafe { ffi::talon_x11_open(ptr::null()) }
                }
            };

            if ptr.is_null() {
                return Err(TalonError::Io(format!(
                    "failed to open X11 display '{}'",
                    if display_str.is_empty() {
                        "<$DISPLAY unset>"
                    } else {
                        display_str.as_str()
                    }
                )));
            }

            Ok(Self {
                ctx: Mutex::new(RawX11Ctx(ptr)),
                display: display_str,
                clipboard_fallback: Mutex::new(String::new()),
            })
        }
    }

    /// Returns the X11 display string used by this driver (e.g. `":99"`).
    pub fn display_name(&self) -> &str {
        &self.display
    }

    /// Reads the raw X11 pointer state including modifier/button mask.
    #[cfg(has_native_x11)]
    pub fn cursor_with_mask(&self) -> Result<(Point, u32), TalonError> {
        let guard = self
            .ctx
            .lock()
            .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;
        let mut x: i32 = 0;
        let mut y: i32 = 0;
        let mut mask: u32 = 0;
        // SAFETY: `guard.0` is non-null and out pointers are valid stack references.
        let rc = unsafe { ffi::talon_x11_get_cursor(guard.0, &mut x, &mut y, &mut mask) };
        if rc != 0 {
            return Err(TalonError::Io("talon_x11_get_cursor failed".to_string()));
        }
        Ok((Point::new(x, y), mask))
    }

    fn run_xclip_set(&self, text: &str) -> bool {
        let mut cmd = Command::new("xclip");
        cmd.args(["-selection", "clipboard", "-i"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !self.display.is_empty() {
            cmd.env("DISPLAY", &self.display);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => return false,
        };

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }

        // Parent `xclip -i` exits quickly once stdin closes (forking background selection owner).
        wait_child_timeout(&mut child, Duration::from_millis(400))
            .map(|status| status.success())
            .unwrap_or(false)
    }

    fn run_xclip_get(&self) -> Option<String> {
        let mut cmd = Command::new("xclip");
        cmd.args(["-selection", "clipboard", "-o"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if !self.display.is_empty() {
            cmd.env("DISPLAY", &self.display);
        }

        let mut child = cmd.spawn().ok()?;
        let mut stdout = child.stdout.take()?;

        // Drain stdout on a short-lived reader thread so large clipboard contents never fill the pipe.
        let reader = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            buf
        });

        let status = wait_child_timeout(&mut child, Duration::from_millis(400))?;
        let bytes = reader.join().ok()?;
        if status.success() {
            Some(String::from_utf8_lossy(&bytes).into_owned())
        } else {
            None
        }
    }
}

fn wait_child_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

impl DesktopDriver for LinuxX11Driver {
    fn backend_name(&self) -> &'static str {
        "linux-x11"
    }

    fn screen_size(&self) -> Result<(u32, u32), TalonError> {
        #[cfg(not(has_native_x11))]
        {
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;
            let mut w: u32 = 0;
            let mut h: u32 = 0;
            // SAFETY: `guard.0` is open and out pointers are valid.
            let rc = unsafe { ffi::talon_x11_screen_size(guard.0, &mut w, &mut h) };
            if rc != 0 || w == 0 || h == 0 {
                return Err(TalonError::Io("talon_x11_screen_size failed".to_string()));
            }
            Ok((w, h))
        }
    }

    fn capture_screen(&self, region: Option<Rect>) -> Result<FrameRgba, TalonError> {
        #[cfg(not(has_native_x11))]
        {
            let _ = region;
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;

            let (x, y, w, h) = match region {
                Some(r) => {
                    if r.is_empty() {
                        return Err(TalonError::InvalidArgument(
                            "capture region must have positive width and height".to_string(),
                        ));
                    }
                    (r.x, r.y, r.w as u32, r.h as u32)
                }
                None => {
                    let mut sw: u32 = 0;
                    let mut sh: u32 = 0;
                    // SAFETY: `guard.0` is open.
                    let rc = unsafe { ffi::talon_x11_screen_size(guard.0, &mut sw, &mut sh) };
                    if rc != 0 || sw == 0 || sh == 0 {
                        return Err(TalonError::Io(
                            "talon_x11_screen_size failed during capture".to_string(),
                        ));
                    }
                    (0, 0, sw, sh)
                }
            };

            let byte_len = FrameRgba::expected_byte_len(w, h)?;
            let mut data = vec![0u8; byte_len];
            // SAFETY: `data` has exact capacity `w * h * 4` bytes.
            let rc = unsafe {
                ffi::talon_x11_capture_rgba(guard.0, x, y, w, h, data.as_mut_ptr())
            };
            if rc != 0 {
                return Err(TalonError::Io(format!(
                    "talon_x11_capture_rgba({}, {}, {}x{}) failed",
                    x, y, w, h
                )));
            }
            FrameRgba::new(w, h, data)
        }
    }

    fn get_cursor_position(&self) -> Result<Point, TalonError> {
        #[cfg(not(has_native_x11))]
        {
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let (pt, _) = self.cursor_with_mask()?;
            Ok(pt)
        }
    }

    fn mouse_move_raw(&self, pt: Point) -> Result<(), TalonError> {
        #[cfg(not(has_native_x11))]
        {
            let _ = pt;
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;
            // SAFETY: `guard.0` is valid.
            let rc = unsafe { ffi::talon_x11_mouse_move(guard.0, pt.x, pt.y) };
            if rc != 0 {
                return Err(TalonError::Io(format!(
                    "talon_x11_mouse_move({}, {}) failed",
                    pt.x, pt.y
                )));
            }
            Ok(())
        }
    }

    fn mouse_button(&self, button: MouseButton, press: bool) -> Result<(), TalonError> {
        #[cfg(not(has_native_x11))]
        {
            let _ = (button, press);
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;
            // SAFETY: `guard.0` is valid and `button.x11_code()` is in 1..=3.
            let rc = unsafe {
                ffi::talon_x11_mouse_button(guard.0, button.x11_code(), if press { 1 } else { 0 })
            };
            if rc != 0 {
                return Err(TalonError::Io(format!(
                    "talon_x11_mouse_button({}, press={}) failed",
                    button, press
                )));
            }
            Ok(())
        }
    }

    fn mouse_scroll(&self, dir: ScrollDirection, clicks: u32) -> Result<(), TalonError> {
        #[cfg(not(has_native_x11))]
        {
            let _ = (dir, clicks);
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            if clicks == 0 {
                return Ok(());
            }
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;
            let code = dir.x11_code();
            for _ in 0..clicks {
                // SAFETY: `code` is in 4..=7.
                let rc_down = unsafe { ffi::talon_x11_mouse_button(guard.0, code, 1) };
                let rc_up = unsafe { ffi::talon_x11_mouse_button(guard.0, code, 0) };
                if rc_down != 0 || rc_up != 0 {
                    return Err(TalonError::Io(format!(
                        "talon_x11_mouse_scroll({}) failed",
                        dir
                    )));
                }
            }
            Ok(())
        }
    }

    fn type_text(&self, text: &str) -> Result<(), TalonError> {
        #[cfg(not(has_native_x11))]
        {
            let _ = text;
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let mut syms = Vec::with_capacity(text.chars().count());
            for ch in text.chars() {
                syms.push(char_to_keysym(ch)?);
            }
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;
            for sym in syms {
                // SAFETY: `guard.0` is valid and `sym` is a non-zero X11 KeySym.
                let rc_down = unsafe { ffi::talon_x11_key_sym(guard.0, sym, 1) };
                let rc_up = unsafe { ffi::talon_x11_key_sym(guard.0, sym, 0) };
                if rc_down != 0 || rc_up != 0 {
                    return Err(TalonError::Io(format!(
                        "talon_x11_key_sym(0x{:X}) failed while typing",
                        sym
                    )));
                }
            }
            Ok(())
        }
    }

    fn press_hotkey(&self, keys: &[String]) -> Result<(), TalonError> {
        if keys.is_empty() {
            return Err(TalonError::InvalidArgument(
                "press_hotkey requires at least one key".to_string(),
            ));
        }

        let mut syms = Vec::with_capacity(keys.len());
        for k in keys {
            syms.push(key_name_to_keysym(k)?);
        }

        #[cfg(not(has_native_x11))]
        {
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;

            let mut pressed: Vec<u32> = Vec::with_capacity(syms.len());
            let mut first_err: Option<TalonError> = None;

            for &sym in &syms {
                // SAFETY: `guard.0` is valid.
                let rc = unsafe { ffi::talon_x11_key_sym(guard.0, sym, 1) };
                if rc != 0 {
                    first_err = Some(TalonError::Io(format!(
                        "talon_x11_key_sym press failed for 0x{:X}",
                        sym
                    )));
                    break;
                }
                pressed.push(sym);
            }

            // Always release pressed keys in LIFO order to prevent stuck modifiers.
            for &sym in pressed.iter().rev() {
                // SAFETY: `guard.0` is valid.
                let rc = unsafe { ffi::talon_x11_key_sym(guard.0, sym, 0) };
                if rc != 0 && first_err.is_none() {
                    first_err = Some(TalonError::Io(format!(
                        "talon_x11_key_sym release failed for 0x{:X}",
                        sym
                    )));
                }
            }

            if let Some(err) = first_err {
                Err(err)
            } else {
                Ok(())
            }
        }
    }

    fn list_windows(&self) -> Result<Vec<WindowInfo>, TalonError> {
        #[cfg(not(has_native_x11))]
        {
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;
            let mut raw = vec![ffi::talon_x11_window_t::default(); 256];
            // SAFETY: `raw` has length 256.
            let count = unsafe { ffi::talon_x11_list_windows(guard.0, raw.as_mut_ptr(), raw.len()) };
            let count = count.min(raw.len());
            Ok(raw[..count].iter().map(raw_window_to_info).collect())
        }
    }

    fn active_window(&self) -> Result<Option<WindowInfo>, TalonError> {
        #[cfg(not(has_native_x11))]
        {
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;
            let mut raw = ffi::talon_x11_window_t::default();
            // SAFETY: `raw` is initialized.
            let rc = unsafe { ffi::talon_x11_active_window(guard.0, &mut raw) };
            if rc != 0 || raw.id == 0 {
                Ok(None)
            } else {
                Ok(Some(raw_window_to_info(&raw)))
            }
        }
    }

    fn focus_window(&self, window_id: u64) -> Result<(), TalonError> {
        #[cfg(not(has_native_x11))]
        {
            let _ = window_id;
            Err(TalonError::Internal("native X11 not enabled".to_string()))
        }
        #[cfg(has_native_x11)]
        {
            let guard = self
                .ctx
                .lock()
                .map_err(|_| TalonError::Internal("X11 context mutex poisoned".to_string()))?;
            // SAFETY: `guard.0` is valid.
            let rc = unsafe { ffi::talon_x11_focus_window(guard.0, window_id) };
            if rc != 0 {
                return Err(TalonError::Io(format!(
                    "talon_x11_focus_window(0x{:X}) failed",
                    window_id
                )));
            }
            Ok(())
        }
    }

    fn ui_tree(&self, window_id: Option<u64>) -> Result<Vec<UiNode>, TalonError> {
        // Live EWMH windows + C11 vision-box hybrid introspection so `ui_tree()`
        // always yields structured `UiNode` elements even on bare Xvfb without AT-SPI2.
        let _atspi_bus = detect_atspi_bus();
        let (sw, sh) = self.screen_size()?;
        let screen_rect = Rect::new(0, 0, sw as i32, sh as i32);

        let all_windows = self.list_windows()?;
        let active = self.active_window()?;
        let active_id = active.as_ref().map(|w| w.id);

        let selected: Vec<WindowInfo> = match window_id {
            Some(wid) => all_windows
                .into_iter()
                .filter(|w| w.id == wid)
                .collect(),
            None => {
                if all_windows.is_empty() {
                    active.into_iter().collect()
                } else {
                    all_windows
                }
            }
        };

        let mut next_som_id: u32 = 1;
        let mut roots = Vec::with_capacity(selected.len());

        for win in selected {
            let win_som_id = next_som_id;
            next_som_id = next_som_id.saturating_add(1);

            let mut children = Vec::new();
            if win.is_visible {
                if let Some(clipped) = screen_rect.intersection(&win.bounds) {
                    if clipped.w >= 24 && clipped.h >= 24 {
                        if let Ok(frame) = self.capture_screen(Some(clipped)) {
                            if let Ok(boxes) = detect_ui_boxes(&frame, 48) {
                                for b in boxes {
                                    let child_id = next_som_id;
                                    next_som_id = next_som_id.saturating_add(1);
                                    let role = SomBox::kind_to_role(b.kind);
                                    children.push(UiNode {
                                        som_id: child_id,
                                        node_id: format!("x11-{:x}-vis-{}", win.id, child_id),
                                        role,
                                        name: format!("{} #{}", b.kind_name(), child_id),
                                        value: None,
                                        bounds: Rect::new(
                                            clipped.x + b.bounds.x,
                                            clipped.y + b.bounds.y,
                                            b.bounds.w,
                                            b.bounds.h,
                                        ),
                                        enabled: true,
                                        focused: false,
                                        sensitive: false,
                                        children: Vec::new(),
                                    });
                                }
                            }
                        }
                    }
                }
            }

            let is_focused = win.is_active || active_id == Some(win.id);
            let title = if win.title.is_empty() {
                if win.app_class.is_empty() {
                    format!("X11 Window 0x{:X}", win.id)
                } else {
                    win.app_class.clone()
                }
            } else {
                win.title.clone()
            };

            roots.push(UiNode {
                som_id: win_som_id,
                node_id: format!("x11-win-{:x}", win.id),
                role: UiRole::Window,
                name: title,
                value: if win.app_class.is_empty() {
                    None
                } else {
                    Some(win.app_class)
                },
                bounds: win.bounds,
                enabled: win.is_visible,
                focused: is_focused,
                sensitive: false,
                children,
            });
        }

        // If no top-level windows exist (e.g., blank root display), inspect full screen via vision.
        if roots.is_empty() && window_id.is_none() {
            if let Ok(frame) = self.capture_screen(None) {
                if let Ok(boxes) = detect_ui_boxes(&frame, 48) {
                    let mut children = Vec::with_capacity(boxes.len());
                    for b in boxes {
                        let cid = next_som_id;
                        next_som_id = next_som_id.saturating_add(1);
                        children.push(UiNode {
                            som_id: cid,
                            node_id: format!("x11-root-vis-{}", cid),
                            role: SomBox::kind_to_role(b.kind),
                            name: format!("{} #{}", b.kind_name(), cid),
                            value: None,
                            bounds: b.bounds,
                            enabled: true,
                            focused: false,
                            sensitive: false,
                            children: Vec::new(),
                        });
                    }
                    if !children.is_empty() {
                        roots.push(UiNode {
                            som_id: 0,
                            node_id: "x11-root".to_string(),
                            role: UiRole::Window,
                            name: "X11 Root Display".to_string(),
                            value: None,
                            bounds: screen_rect,
                            enabled: true,
                            focused: true,
                            sensitive: false,
                            children,
                        });
                    }
                }
            }
        }

        Ok(roots)
    }

    fn clipboard_get(&self) -> Result<String, TalonError> {
        if let Some(live) = self.run_xclip_get() {
            if let Ok(mut fb) = self.clipboard_fallback.lock() {
                *fb = live.clone();
            }
            return Ok(live);
        }
        let fb = self
            .clipboard_fallback
            .lock()
            .map_err(|_| TalonError::Internal("clipboard mutex poisoned".to_string()))?;
        Ok(fb.clone())
    }

    fn clipboard_set(&self, text: &str) -> Result<(), TalonError> {
        {
            let mut fb = self
                .clipboard_fallback
                .lock()
                .map_err(|_| TalonError::Internal("clipboard mutex poisoned".to_string()))?;
            *fb = text.to_string();
        }
        let _ = self.run_xclip_set(text);
        Ok(())
    }

    fn launch_app(&self, command: &str, args: &[String]) -> Result<u32, TalonError> {
        if command.trim().is_empty() {
            return Err(TalonError::InvalidArgument(
                "launch_app command must not be empty".to_string(),
            ));
        }
        let mut cmd = Command::new(command);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !self.display.is_empty() {
            cmd.env("DISPLAY", &self.display);
        }
        let child = cmd.spawn().map_err(|e| {
            TalonError::Io(format!("failed to launch '{}': {}", command, e))
        })?;
        Ok(child.id())
    }
}
