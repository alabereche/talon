//! Native macOS CoreGraphics + Accessibility (`AXUIElement`) desktop automation
//! driver for TALON.
//!
//! Uses direct FFI to `CoreGraphics.framework`, `ApplicationServices.framework`,
//! and `CoreFoundation.framework` (`CGDisplayCreateImage`, `CGEventCreateMouseEvent`,
//! `CGEventCreateKeyboardEvent`, `CGEventKeyboardSetUnicodeString`,
//! `CGWindowListCopyWindowInfo`, `AXUIElementCreateApplication`) with zero external
//! crate dependencies.

#![cfg(target_os = "macos")]

use std::ffi::c_void;
use std::io::Write;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::Mutex;

use talon_core::{
    detect_ui_boxes, FrameRgba, MouseButton, Point, Rect, ScrollDirection, SomBox, TalonError,
    UiNode, UiRole, WindowInfo,
};

use crate::driver::DesktopDriver;

type CGDirectDisplayID = u32;
type CGEventRef = *mut c_void;
type CGEventSourceRef = *mut c_void;
type CGImageRef = *mut c_void;
type CGDataProviderRef = *mut c_void;
type CFDataRef = *const c_void;
type CFArrayRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFStringRef = *const c_void;
type CFNumberRef = *const c_void;
type CFTypeRef = *const c_void;
type AXUIElementRef = *mut c_void;
type CGEventTapLocation = u32;
type CGEventType = u32;
type CGMouseButton = u32;
type CGScrollEventUnit = u32;
type CGWindowListOption = u32;

const K_CG_HID_EVENT_TAP: CGEventTapLocation = 0;
const K_CG_EVENT_LEFT_MOUSE_DOWN: CGEventType = 1;
const K_CG_EVENT_LEFT_MOUSE_UP: CGEventType = 2;
const K_CG_EVENT_RIGHT_MOUSE_DOWN: CGEventType = 3;
const K_CG_EVENT_RIGHT_MOUSE_UP: CGEventType = 4;
const K_CG_EVENT_MOUSE_MOVED: CGEventType = 5;
const K_CG_EVENT_OTHER_MOUSE_DOWN: CGEventType = 25;
const K_CG_EVENT_OTHER_MOUSE_UP: CGEventType = 26;
const K_CG_SCROLL_EVENT_UNIT_LINE: CGScrollEventUnit = 1;
const K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: CGWindowListOption = 1 << 0;
const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: CGWindowListOption = 1 << 4;
const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT64_TYPE: i32 = 4;
const K_CF_NUMBER_FLOAT64_TYPE: i32 = 6;
const K_AX_ERROR_SUCCESS: i32 = 0;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGMainDisplayID() -> CGDirectDisplayID;
    fn CGDisplayPixelsWide(display: CGDirectDisplayID) -> usize;
    fn CGDisplayPixelsHigh(display: CGDirectDisplayID) -> usize;
    fn CGDisplayCreateImage(display: CGDirectDisplayID) -> CGImageRef;
    fn CGDisplayCreateImageForRect(display: CGDirectDisplayID, rect: CGRect) -> CGImageRef;
    fn CGImageGetWidth(image: CGImageRef) -> usize;
    fn CGImageGetHeight(image: CGImageRef) -> usize;
    fn CGImageGetBytesPerRow(image: CGImageRef) -> usize;
    fn CGImageGetDataProvider(image: CGImageRef) -> CGDataProviderRef;
    fn CGDataProviderCopyData(provider: CGDataProviderRef) -> CFDataRef;
    fn CGImageRelease(image: CGImageRef);

    fn CGEventCreate(source: CGEventSourceRef) -> CGEventRef;
    fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
    fn CGEventCreateMouseEvent(
        source: CGEventSourceRef,
        mouse_type: CGEventType,
        mouse_cursor_position: CGPoint,
        mouse_button: CGMouseButton,
    ) -> CGEventRef;
    fn CGEventCreateScrollWheelEvent2(
        source: CGEventSourceRef,
        units: CGScrollEventUnit,
        wheel_count: u32,
        wheel1: i32,
        wheel2: i32,
        wheel3: i32,
    ) -> CGEventRef;
    fn CGEventCreateKeyboardEvent(
        source: CGEventSourceRef,
        virtual_key: u16,
        key_down: bool,
    ) -> CGEventRef;
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventKeyboardSetUnicodeString(
        event: CGEventRef,
        string_length: usize,
        unicode_string: *const u16,
    );
    fn CGEventPost(tap: CGEventTapLocation, event: CGEventRef);
    fn CGWindowListCopyWindowInfo(option: CGWindowListOption, relative_to: u32) -> CFArrayRef;
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXUIElementCreateApplication(pid: i32) -> AXUIElementRef;
    fn AXUIElementCopyAttributeValue(
        element: AXUIElementRef,
        attribute: CFStringRef,
        value: *mut CFTypeRef,
    ) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(cf: CFTypeRef);
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFArrayGetTypeID() -> usize;
    fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
    fn CFDataGetLength(the_data: CFDataRef) -> isize;
    fn CFArrayGetCount(the_array: CFArrayRef) -> isize;
    fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: isize) -> CFTypeRef;
    fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
    fn CFStringCreateWithBytes(
        alloc: CFTypeRef,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external: bool,
    ) -> CFStringRef;
    fn CFStringGetLength(the_string: CFStringRef) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut u8,
        buffer_size: isize,
        encoding: u32,
    ) -> bool;
    fn CFNumberGetValue(number: CFNumberRef, the_type: i32, value_ptr: *mut c_void) -> bool;
}

unsafe fn cf_release_if_non_null(cf: CFTypeRef) {
    if !cf.is_null() {
        CFRelease(cf);
    }
}

fn cf_str(s: &str) -> CFStringRef {
    unsafe {
        CFStringCreateWithBytes(
            ptr::null(),
            s.as_ptr(),
            s.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
            false,
        )
    }
}

fn cf_string_to_rust(s: CFStringRef) -> String {
    if s.is_null() || unsafe { CFGetTypeID(s) != CFStringGetTypeID() } {
        return String::new();
    }
    let utf16_len = unsafe { CFStringGetLength(s) };
    if utf16_len <= 0 {
        return String::new();
    }
    let max_bytes =
        unsafe { CFStringGetMaximumSizeForEncoding(utf16_len, K_CF_STRING_ENCODING_UTF8) };
    if max_bytes <= 0 || max_bytes > 1024 * 1024 {
        return String::new();
    }
    let mut buf = vec![0u8; (max_bytes as usize) + 1];
    let ok = unsafe {
        CFStringGetCString(
            s,
            buf.as_mut_ptr(),
            buf.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
        )
    };
    if !ok {
        return String::new();
    }
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..nul]).into_owned()
}

fn dict_get_i64(dict: CFDictionaryRef, key: &str) -> Option<i64> {
    if dict.is_null() || unsafe { CFGetTypeID(dict) != CFDictionaryGetTypeID() } {
        return None;
    }
    let k = cf_str(key);
    if k.is_null() {
        return None;
    }
    let val = unsafe { CFDictionaryGetValue(dict, k) };
    unsafe { cf_release_if_non_null(k) };
    if val.is_null() || unsafe { CFGetTypeID(val) != CFNumberGetTypeID() } {
        return None;
    }
    let mut out: i64 = 0;
    let ok = unsafe {
        CFNumberGetValue(
            val as CFNumberRef,
            K_CF_NUMBER_SINT64_TYPE,
            (&mut out as *mut i64) as *mut c_void,
        )
    };
    if ok {
        Some(out)
    } else {
        None
    }
}

fn dict_get_f64(dict: CFDictionaryRef, key: &str) -> Option<f64> {
    if dict.is_null() || unsafe { CFGetTypeID(dict) != CFDictionaryGetTypeID() } {
        return None;
    }
    let k = cf_str(key);
    if k.is_null() {
        return None;
    }
    let val = unsafe { CFDictionaryGetValue(dict, k) };
    unsafe { cf_release_if_non_null(k) };
    if val.is_null() || unsafe { CFGetTypeID(val) != CFNumberGetTypeID() } {
        return None;
    }
    let mut out: f64 = 0.0;
    let ok = unsafe {
        CFNumberGetValue(
            val as CFNumberRef,
            K_CF_NUMBER_FLOAT64_TYPE,
            (&mut out as *mut f64) as *mut c_void,
        )
    };
    if ok {
        Some(out)
    } else {
        None
    }
}

fn dict_get_string(dict: CFDictionaryRef, key: &str) -> String {
    if dict.is_null() || unsafe { CFGetTypeID(dict) != CFDictionaryGetTypeID() } {
        return String::new();
    }
    let k = cf_str(key);
    if k.is_null() {
        return String::new();
    }
    let val = unsafe { CFDictionaryGetValue(dict, k) };
    unsafe { cf_release_if_non_null(k) };
    if val.is_null() {
        String::new()
    } else {
        cf_string_to_rust(val as CFStringRef)
    }
}

fn key_name_to_macos_keycode(name: &str) -> Result<u16, TalonError> {
    if name == " " {
        return Ok(49);
    }
    let lower = name.trim().to_ascii_lowercase();
    let code = match lower.as_str() {
        "a" => 0,
        "s" => 1,
        "d" => 2,
        "f" => 3,
        "h" => 4,
        "g" => 5,
        "z" => 6,
        "x" => 7,
        "c" => 8,
        "v" => 9,
        "b" => 11,
        "q" => 12,
        "w" => 13,
        "e" => 14,
        "r" => 15,
        "y" => 16,
        "t" => 17,
        "1" => 18,
        "2" => 19,
        "3" => 20,
        "4" => 21,
        "6" => 22,
        "5" => 23,
        "9" => 25,
        "7" => 26,
        "8" => 28,
        "0" => 29,
        "o" => 31,
        "u" => 32,
        "i" => 34,
        "p" => 35,
        "return" | "enter" => 36,
        "l" => 37,
        "j" => 38,
        "k" => 40,
        "n" => 45,
        "m" => 46,
        "tab" => 48,
        "space" => 49,
        "backspace" | "bksp" => 51,
        "escape" | "esc" => 53,
        "cmd" | "command" | "super" | "super_l" | "meta" => 55,
        "shift" | "shift_l" => 56,
        "alt" | "alt_l" | "option" => 58,
        "ctrl" | "control" | "control_l" => 59,
        "f1" => 122,
        "f2" => 120,
        "f3" => 99,
        "f4" => 118,
        "f5" => 96,
        "f6" => 97,
        "f7" => 98,
        "f8" => 100,
        "f9" => 101,
        "f10" => 109,
        "f11" => 103,
        "f12" => 111,
        "home" => 115,
        "page_up" | "pageup" => 116,
        "delete" | "del" => 117,
        "end" => 119,
        "page_down" | "pagedown" => 121,
        "left" => 123,
        "right" => 124,
        "down" => 125,
        "up" => 126,
        other => {
            return Err(TalonError::InvalidArgument(format!(
                "unsupported macOS key name '{}'",
                other
            )));
        }
    };
    Ok(code)
}

fn ax_role_to_ui_role(role: &str) -> (UiRole, bool) {
    match role {
        "AXWindow" => (UiRole::Window, false),
        "AXButton" => (UiRole::Button, false),
        "AXTextField" | "AXTextArea" | "AXComboBox" => (UiRole::TextField, false),
        "AXSecureTextField" => (UiRole::PasswordField, true),
        "AXLink" => (UiRole::Link, false),
        "AXMenuItem" => (UiRole::MenuItem, false),
        "AXCheckBox" => (UiRole::Checkbox, false),
        "AXTabGroup" | "AXRadioButton" => (UiRole::Tab, false),
        "AXRow" | "AXCell" => (UiRole::ListItem, false),
        "AXSheet" | "AXDialog" => (UiRole::Dialog, false),
        "AXImage" => (UiRole::Image, false),
        "AXStaticText" => (UiRole::Text, false),
        "AXToolbar" => (UiRole::Toolbar, false),
        _ => (UiRole::Panel, false),
    }
}

/// Native macOS CoreGraphics + AXUIElement desktop automation driver.
pub struct MacOsAxDriver {
    input_lock: Mutex<()>,
}

impl MacOsAxDriver {
    /// Initializes the native macOS CoreGraphics/AX driver.
    pub fn new() -> Result<Self, TalonError> {
        Ok(Self {
            input_lock: Mutex::new(()),
        })
    }
}

impl DesktopDriver for MacOsAxDriver {
    fn backend_name(&self) -> &'static str {
        "macos-ax"
    }

    fn screen_size(&self) -> Result<(u32, u32), TalonError> {
        let display = unsafe { CGMainDisplayID() };
        let w = unsafe { CGDisplayPixelsWide(display) };
        let h = unsafe { CGDisplayPixelsHigh(display) };
        if w == 0 || h == 0 {
            return Err(TalonError::Io(
                "CoreGraphics reported zero display dimensions".to_string(),
            ));
        }
        Ok((w as u32, h as u32))
    }

    fn capture_screen(&self, region: Option<Rect>) -> Result<FrameRgba, TalonError> {
        let display = unsafe { CGMainDisplayID() };
        let image = match region {
            Some(r) => {
                if r.is_empty() {
                    return Err(TalonError::InvalidArgument(
                        "capture region must be non-empty".to_string(),
                    ));
                }
                let cg_rect = CGRect {
                    origin: CGPoint {
                        x: f64::from(r.x),
                        y: f64::from(r.y),
                    },
                    size: CGSize {
                        width: f64::from(r.w),
                        height: f64::from(r.h),
                    },
                };
                unsafe { CGDisplayCreateImageForRect(display, cg_rect) }
            }
            None => unsafe { CGDisplayCreateImage(display) },
        };
        if image.is_null() {
            return Err(TalonError::Io(
                "CGDisplayCreateImage returned NULL (check macOS Screen Recording permission)"
                    .to_string(),
            ));
        }

        let w = unsafe { CGImageGetWidth(image) } as u32;
        let h = unsafe { CGImageGetHeight(image) } as u32;
        let stride = unsafe { CGImageGetBytesPerRow(image) };
        let provider = unsafe { CGImageGetDataProvider(image) };
        if provider.is_null() || w == 0 || h == 0 {
            unsafe { CGImageRelease(image) };
            return Err(TalonError::Io("CGImageGetDataProvider returned NULL".to_string()));
        }
        let cf_data = unsafe { CGDataProviderCopyData(provider) };

        if cf_data.is_null() {
            unsafe { CGImageRelease(image) };
            return Err(TalonError::Io("failed to read CGImage pixel data".to_string()));
        }

        let raw_ptr = unsafe { CFDataGetBytePtr(cf_data) };
        let raw_len_isize = unsafe { CFDataGetLength(cf_data) };
        if raw_ptr.is_null() || raw_len_isize <= 0 {
            unsafe {
                CFRelease(cf_data);
                CGImageRelease(image);
            }
            return Err(TalonError::Io("empty or null CGImage pixel buffer".to_string()));
        }
        let raw_len = raw_len_isize as usize;
        let raw = unsafe { std::slice::from_raw_parts(raw_ptr, raw_len) };

        let byte_len = FrameRgba::expected_byte_len(w, h)?;
        let mut out = vec![0u8; byte_len];
        for row in 0..(h as usize) {
            let src_row = row.saturating_mul(stride);
            let dst_row = row * (w as usize) * 4;
            for col in 0..(w as usize) {
                let s = src_row.saturating_add(col * 4);
                let d = dst_row + col * 4;
                if s + 3 < raw.len() {
                    // CGDisplayCreateImage yields BGRA on little-endian macOS.
                    out[d] = raw[s + 2];
                    out[d + 1] = raw[s + 1];
                    out[d + 2] = raw[s];
                    out[d + 3] = 255;
                }
            }
        }

        unsafe {
            CFRelease(cf_data);
            CGImageRelease(image);
        }
        FrameRgba::new(w, h, out)
    }

    fn get_cursor_position(&self) -> Result<Point, TalonError> {
        let ev = unsafe { CGEventCreate(ptr::null_mut()) };
        if ev.is_null() {
            return Err(TalonError::Io("CGEventCreate failed".to_string()));
        }
        let loc = unsafe { CGEventGetLocation(ev) };
        unsafe { CFRelease(ev as CFTypeRef) };
        Ok(Point::new(loc.x.round() as i32, loc.y.round() as i32))
    }

    fn mouse_move_raw(&self, pt: Point) -> Result<(), TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("macOS input lock poisoned".to_string()))?;
        let cg_pt = CGPoint {
            x: f64::from(pt.x),
            y: f64::from(pt.y),
        };
        let ev = unsafe {
            CGEventCreateMouseEvent(ptr::null_mut(), K_CG_EVENT_MOUSE_MOVED, cg_pt, 0)
        };
        if ev.is_null() {
            return Err(TalonError::Io("CGEventCreateMouseEvent failed".to_string()));
        }
        unsafe {
            CGEventPost(K_CG_HID_EVENT_TAP, ev);
            CFRelease(ev as CFTypeRef);
        }
        Ok(())
    }

    fn mouse_button(&self, button: MouseButton, press: bool) -> Result<(), TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("macOS input lock poisoned".to_string()))?;
        let cur = self.get_cursor_position()?;
        let cg_pt = CGPoint {
            x: f64::from(cur.x),
            y: f64::from(cur.y),
        };
        let (ev_type, cg_btn) = match (button, press) {
            (MouseButton::Left, true) => (K_CG_EVENT_LEFT_MOUSE_DOWN, 0),
            (MouseButton::Left, false) => (K_CG_EVENT_LEFT_MOUSE_UP, 0),
            (MouseButton::Right, true) => (K_CG_EVENT_RIGHT_MOUSE_DOWN, 1),
            (MouseButton::Right, false) => (K_CG_EVENT_RIGHT_MOUSE_UP, 1),
            (MouseButton::Middle, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 2),
            (MouseButton::Middle, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 2),
        };
        let ev = unsafe { CGEventCreateMouseEvent(ptr::null_mut(), ev_type, cg_pt, cg_btn) };
        if ev.is_null() {
            return Err(TalonError::Io("CGEventCreateMouseEvent failed".to_string()));
        }
        unsafe {
            CGEventPost(K_CG_HID_EVENT_TAP, ev);
            CFRelease(ev as CFTypeRef);
        }
        Ok(())
    }

    fn mouse_scroll(&self, dir: ScrollDirection, clicks: u32) -> Result<(), TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("macOS input lock poisoned".to_string()))?;
        if clicks == 0 {
            return Ok(());
        }
        let amount = (clicks.min(1000) as i32).saturating_mul(3);
        let (v, h) = match dir {
            ScrollDirection::Up => (amount, 0),
            ScrollDirection::Down => (-amount, 0),
            ScrollDirection::Left => (0, amount),
            ScrollDirection::Right => (0, -amount),
        };
        let ev = unsafe {
            CGEventCreateScrollWheelEvent2(ptr::null_mut(), K_CG_SCROLL_EVENT_UNIT_LINE, 2, v, h, 0)
        };
        if ev.is_null() {
            return Err(TalonError::Io(
                "CGEventCreateScrollWheelEvent2 failed".to_string(),
            ));
        }
        unsafe {
            CGEventPost(K_CG_HID_EVENT_TAP, ev);
            CFRelease(ev as CFTypeRef);
        }
        Ok(())
    }

    fn type_text(&self, text: &str) -> Result<(), TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("macOS input lock poisoned".to_string()))?;
        // Emit per Unicode scalar value so UTF-16 surrogate pairs are never split across events.
        let mut buf = [0u16; 2];
        for ch in text.chars() {
            let encoded = ch.encode_utf16(&mut buf);
            let down = unsafe { CGEventCreateKeyboardEvent(ptr::null_mut(), 0, true) };
            let up = unsafe { CGEventCreateKeyboardEvent(ptr::null_mut(), 0, false) };
            if down.is_null() || up.is_null() {
                unsafe {
                    cf_release_if_non_null(down as CFTypeRef);
                    cf_release_if_non_null(up as CFTypeRef);
                }
                return Err(TalonError::Io(
                    "CGEventCreateKeyboardEvent failed".to_string(),
                ));
            }
            unsafe {
                CGEventKeyboardSetUnicodeString(down, encoded.len(), encoded.as_ptr());
                CGEventPost(K_CG_HID_EVENT_TAP, down);
                CGEventPost(K_CG_HID_EVENT_TAP, up);
                CFRelease(down as CFTypeRef);
                CFRelease(up as CFTypeRef);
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
        const K_CG_EVENT_FLAG_MASK_SHIFT: u64 = 0x0002_0000;
        const K_CG_EVENT_FLAG_MASK_CONTROL: u64 = 0x0004_0000;
        const K_CG_EVENT_FLAG_MASK_ALTERNATE: u64 = 0x0008_0000;
        const K_CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;

        let mut mod_flags: u64 = 0;
        let mut codes = Vec::with_capacity(keys.len());
        for k in keys {
            match k.trim().to_ascii_lowercase().as_str() {
                "shift" | "lshift" | "rshift" => mod_flags |= K_CG_EVENT_FLAG_MASK_SHIFT,
                "ctrl" | "control" | "lctrl" | "rctrl" => mod_flags |= K_CG_EVENT_FLAG_MASK_CONTROL,
                "alt" | "lalt" | "ralt" | "option" => mod_flags |= K_CG_EVENT_FLAG_MASK_ALTERNATE,
                "cmd" | "command" | "super" | "meta" => mod_flags |= K_CG_EVENT_FLAG_MASK_COMMAND,
                _ => {}
            }
            codes.push(key_name_to_macos_keycode(k)?);
        }
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("macOS input lock poisoned".to_string()))?;

        for &code in &codes {
            let ev = unsafe { CGEventCreateKeyboardEvent(ptr::null_mut(), code, true) };
            if !ev.is_null() {
                unsafe {
                    if mod_flags != 0 {
                        CGEventSetFlags(ev, mod_flags);
                    }
                    CGEventPost(K_CG_HID_EVENT_TAP, ev);
                    CFRelease(ev as CFTypeRef);
                }
            }
        }
        for &code in codes.iter().rev() {
            let ev = unsafe { CGEventCreateKeyboardEvent(ptr::null_mut(), code, false) };
            if !ev.is_null() {
                unsafe {
                    if mod_flags != 0 {
                        CGEventSetFlags(ev, mod_flags);
                    }
                    CGEventPost(K_CG_HID_EVENT_TAP, ev);
                    CFRelease(ev as CFTypeRef);
                }
            }
        }
        Ok(())
    }

    fn list_windows(&self) -> Result<Vec<WindowInfo>, TalonError> {
        let arr = unsafe {
            CGWindowListCopyWindowInfo(
                K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                0,
            )
        };
        if arr.is_null() {
            return Ok(Vec::new());
        }
        let count = unsafe { CFArrayGetCount(arr) };
        let mut out = Vec::new();
        for idx in 0..count {
            let dict = unsafe { CFArrayGetValueAtIndex(arr, idx) } as CFDictionaryRef;
            if dict.is_null() {
                continue;
            }
            let layer = dict_get_i64(dict, "kCGWindowLayer").unwrap_or(0);
            if layer != 0 {
                continue;
            }
            let id = dict_get_i64(dict, "kCGWindowNumber").unwrap_or(0) as u64;
            let pid = dict_get_i64(dict, "kCGWindowOwnerPID").unwrap_or(0) as u32;
            let title = dict_get_string(dict, "kCGWindowName");
            let app_class = dict_get_string(dict, "kCGWindowOwnerName");

            let bounds_key = cf_str("kCGWindowBounds");
            let bounds_dict = if bounds_key.is_null() {
                ptr::null()
            } else {
                let v = unsafe { CFDictionaryGetValue(dict, bounds_key) } as CFDictionaryRef;
                unsafe { cf_release_if_non_null(bounds_key) };
                v
            };
            let bounds = if !bounds_dict.is_null() {
                Rect::new(
                    dict_get_f64(bounds_dict, "X").unwrap_or(0.0).round() as i32,
                    dict_get_f64(bounds_dict, "Y").unwrap_or(0.0).round() as i32,
                    dict_get_f64(bounds_dict, "Width").unwrap_or(0.0).round() as i32,
                    dict_get_f64(bounds_dict, "Height").unwrap_or(0.0).round() as i32,
                )
            } else {
                Rect::default()
            };

            if bounds.is_empty() {
                continue;
            }
            out.push(WindowInfo {
                id,
                pid,
                title: if title.is_empty() {
                    app_class.clone()
                } else {
                    title
                },
                app_class,
                bounds,
                is_active: out.is_empty(), // CGWindowList returns front-to-back order.
                is_visible: true,
            });
        }
        unsafe { CFRelease(arr as CFTypeRef) };
        Ok(out)
    }

    fn active_window(&self) -> Result<Option<WindowInfo>, TalonError> {
        Ok(self.list_windows()?.into_iter().next())
    }

    fn focus_window(&self, window_id: u64) -> Result<(), TalonError> {
        let wins = self.list_windows()?;
        let target = wins.into_iter().find(|w| w.id == window_id).ok_or_else(|| {
            TalonError::InvalidArgument(format!("macOS window {} not found", window_id))
        })?;
        // Activate owning application via absolute `/usr/bin/osascript` (requires Accessibility grant).
        let script = format!(
            "tell application \"System Events\" to set frontmost of (first process whose unix id is {}) to true",
            target.pid
        );
        let status = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .status()
            .map_err(|e| TalonError::Io(format!("osascript focus failed: {}", e)))?;
        if !status.success() {
            return Err(TalonError::Io(format!(
                "failed to focus macOS pid {} (window {})",
                target.pid, window_id
            )));
        }
        Ok(())
    }

    fn ui_tree(&self, window_id: Option<u64>) -> Result<Vec<UiNode>, TalonError> {
        let wins = self.list_windows()?;
        let selected: Vec<WindowInfo> = match window_id {
            Some(wid) => wins.into_iter().filter(|w| w.id == wid).collect(),
            None => wins.into_iter().take(1).collect(),
        };

        let mut next_id = 1u32;
        let mut roots = Vec::new();
        for win in selected {
            let root_id = next_id;
            next_id = next_id.saturating_add(1);
            let mut children = Vec::new();

            // Query top-level AXChildren via AXUIElementCreateApplication.
            let app_ax = unsafe { AXUIElementCreateApplication(win.pid as i32) };
            if !app_ax.is_null() {
                let k_children = cf_str("AXChildren");
                let mut children_ref: CFTypeRef = ptr::null();
                let rc = if k_children.is_null() {
                    -1
                } else {
                    let r = unsafe {
                        AXUIElementCopyAttributeValue(app_ax, k_children, &mut children_ref)
                    };
                    unsafe { cf_release_if_non_null(k_children) };
                    r
                };
                if rc == K_AX_ERROR_SUCCESS
                    && !children_ref.is_null()
                    && unsafe { CFGetTypeID(children_ref) == CFArrayGetTypeID() }
                {
                    let arr = children_ref as CFArrayRef;
                    let cnt = unsafe { CFArrayGetCount(arr) }.min(64);
                    for i in 0..cnt {
                        let elem = unsafe { CFArrayGetValueAtIndex(arr, i) } as AXUIElementRef;
                        if elem.is_null() {
                            continue;
                        }
                        let k_role = cf_str("AXRole");
                        let k_title = cf_str("AXTitle");
                        let mut role_val: CFTypeRef = ptr::null();
                        let mut title_val: CFTypeRef = ptr::null();
                        unsafe {
                            if !k_role.is_null() {
                                let _ = AXUIElementCopyAttributeValue(elem, k_role, &mut role_val);
                                cf_release_if_non_null(k_role);
                            }
                            if !k_title.is_null() {
                                let _ =
                                    AXUIElementCopyAttributeValue(elem, k_title, &mut title_val);
                                cf_release_if_non_null(k_title);
                            }
                        }
                        let role_s = cf_string_to_rust(role_val as CFStringRef);
                        let title_s = cf_string_to_rust(title_val as CFStringRef);
                        unsafe {
                            cf_release_if_non_null(role_val);
                            cf_release_if_non_null(title_val);
                        }
                        let (role, sensitive) = ax_role_to_ui_role(&role_s);
                        let cid = next_id;
                        next_id = next_id.saturating_add(1);
                        children.push(UiNode {
                            som_id: cid,
                            node_id: format!("ax-{}-{}", win.pid, cid),
                            role,
                            name: if title_s.is_empty() { role_s } else { title_s },
                            value: None,
                            bounds: win.bounds,
                            enabled: true,
                            focused: false,
                            sensitive,
                            children: Vec::new(),
                        });
                    }
                    unsafe { cf_release_if_non_null(children_ref) };
                } else {
                    unsafe { cf_release_if_non_null(children_ref) };
                }
                unsafe { cf_release_if_non_null(app_ax as CFTypeRef) };
            }

            if children.is_empty() {
                if let Ok(frame) = self.capture_screen(Some(win.bounds)) {
                    if let Ok(boxes) = detect_ui_boxes(&frame, 48) {
                        for b in boxes {
                            let cid = next_id;
                            next_id = next_id.saturating_add(1);
                            children.push(UiNode {
                                som_id: cid,
                                node_id: format!("macos-vis-{}", cid),
                                role: SomBox::kind_to_role(b.kind),
                                name: format!("{} #{}", b.kind_name(), cid),
                                value: None,
                                bounds: Rect::new(
                                    win.bounds.x + b.bounds.x,
                                    win.bounds.y + b.bounds.y,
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

            roots.push(UiNode {
                som_id: root_id,
                node_id: format!("cgwin-{}", win.id),
                role: UiRole::Window,
                name: win.title,
                value: Some(win.app_class),
                bounds: win.bounds,
                enabled: win.is_visible,
                focused: win.is_active,
                sensitive: false,
                children,
            });
        }
        Ok(roots)
    }

    fn clipboard_get(&self) -> Result<String, TalonError> {
        let out = Command::new("/usr/bin/pbpaste")
            .output()
            .map_err(|e| TalonError::Io(format!("pbpaste failed: {}", e)))?;
        if !out.status.success() {
            return Err(TalonError::Io("pbpaste exited non-zero".to_string()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn clipboard_set(&self, text: &str) -> Result<(), TalonError> {
        let mut child = Command::new("/usr/bin/pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| TalonError::Io(format!("pbcopy spawn failed: {}", e)))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| TalonError::Io(format!("pbcopy write failed: {}", e)))?;
        }
        let status = child
            .wait()
            .map_err(|e| TalonError::Io(format!("pbcopy wait failed: {}", e)))?;
        if !status.success() {
            return Err(TalonError::Io("pbcopy exited non-zero".to_string()));
        }
        Ok(())
    }

    fn launch_app(&self, command: &str, args: &[String]) -> Result<u32, TalonError> {
        if command.trim().is_empty() {
            return Err(TalonError::InvalidArgument(
                "launch_app command must not be empty".to_string(),
            ));
        }
        let mut child = Command::new(command)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| TalonError::Io(format!("failed to launch '{}': {}", command, e)))?;
        let pid = child.id();
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(pid)
    }
}
