//! Native Windows Win32 (`user32.dll`, `gdi32.dll`, `kernel32.dll`) desktop
//! automation driver for TALON.
//!
//! Uses direct FFI to Win32 APIs (`SendInput`, `EnumWindows`, `GetForegroundWindow`,
//! `SetForegroundWindow`, `GetCursorPos`, `OpenClipboard`, `BitBlt`, `GetDIBits`)
//! with zero external crate dependencies, plus child-window/control UI Automation
//! bridge enumeration and native UTF-16 `KEYEVENTF_UNICODE` typing (full Arabic &
//! English support).

#![cfg(target_os = "windows")]

use std::ffi::c_void;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::Mutex;

use talon_core::{
    detect_ui_boxes, FrameRgba, MouseButton, Point, Rect, ScrollDirection, SomBox, TalonError,
    UiNode, UiRole, WindowInfo,
};

use crate::driver::DesktopDriver;

type HWND = *mut c_void;
type HDC = *mut c_void;
type HBITMAP = *mut c_void;
type HGDIOBJ = *mut c_void;
type HGLOBAL = *mut c_void;
type BOOL = i32;
type DWORD = u32;
type UINT = u32;
type WORD = u16;
type LONG = i32;
type LPARAM = isize;

const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SRCCOPY: DWORD = 0x00CC_0020;
const DIB_RGB_COLORS: UINT = 0;
const BI_RGB: DWORD = 0;
const CF_UNICODETEXT: UINT = 13;
const GMEM_MOVEABLE: UINT = 0x0002;
const SW_RESTORE: i32 = 9;

const INPUT_MOUSE: DWORD = 0;
const INPUT_KEYBOARD: DWORD = 1;

const MOUSEEVENTF_MOVE: DWORD = 0x0001;
const MOUSEEVENTF_LEFTDOWN: DWORD = 0x0002;
const MOUSEEVENTF_LEFTUP: DWORD = 0x0004;
const MOUSEEVENTF_RIGHTDOWN: DWORD = 0x0008;
const MOUSEEVENTF_RIGHTUP: DWORD = 0x0010;
const MOUSEEVENTF_MIDDLEDOWN: DWORD = 0x0020;
const MOUSEEVENTF_MIDDLEUP: DWORD = 0x0040;
const MOUSEEVENTF_WHEEL: DWORD = 0x0800;
const MOUSEEVENTF_HWHEEL: DWORD = 0x1000;
const MOUSEEVENTF_ABSOLUTE: DWORD = 0x8000;
const WHEEL_DELTA: i32 = 120;

const KEYEVENTF_KEYUP: DWORD = 0x0002;
const KEYEVENTF_UNICODE: DWORD = 0x0004;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct POINT {
    x: LONG,
    y: LONG,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RECT {
    left: LONG,
    top: LONG,
    right: LONG,
    bottom: LONG,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MOUSEINPUT {
    dx: LONG,
    dy: LONG,
    mouse_data: DWORD,
    dw_flags: DWORD,
    time: DWORD,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KEYBDINPUT {
    w_vk: WORD,
    w_scan: WORD,
    dw_flags: DWORD,
    time: DWORD,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HARDWAREINPUT {
    u_msg: DWORD,
    w_param_l: WORD,
    w_param_h: WORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
union INPUT_UNION {
    mi: MOUSEINPUT,
    ki: KEYBDINPUT,
    hi: HARDWAREINPUT,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct INPUT {
    r#type: DWORD,
    u: INPUT_UNION,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BITMAPINFOHEADER {
    bi_size: DWORD,
    bi_width: LONG,
    bi_height: LONG,
    bi_planes: WORD,
    bi_bit_count: WORD,
    bi_compression: DWORD,
    bi_size_image: DWORD,
    bi_x_pels_per_meter: LONG,
    bi_y_pels_per_meter: LONG,
    bi_clr_used: DWORD,
    bi_clr_important: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BITMAPINFO {
    bmi_header: BITMAPINFOHEADER,
    bmi_colors: [DWORD; 1],
}

type EnumWindowsProc = unsafe extern "system" fn(HWND, LPARAM) -> BOOL;

#[link(name = "user32")]
extern "system" {
    fn GetSystemMetrics(n_index: i32) -> i32;
    fn GetDC(hwnd: HWND) -> HDC;
    fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
    fn GetCursorPos(lp_point: *mut POINT) -> BOOL;
    fn SendInput(c_inputs: UINT, p_inputs: *const INPUT, cb_size: i32) -> UINT;
    fn EnumWindows(lp_enum_func: EnumWindowsProc, l_param: LPARAM) -> BOOL;
    fn EnumChildWindows(hwnd_parent: HWND, lp_enum_func: EnumWindowsProc, l_param: LPARAM) -> BOOL;
    fn IsWindowVisible(hwnd: HWND) -> BOOL;
    fn IsWindowEnabled(hwnd: HWND) -> BOOL;
    fn GetWindowTextLengthW(hwnd: HWND) -> i32;
    fn GetWindowTextW(hwnd: HWND, lp_string: *mut u16, n_max_count: i32) -> i32;
    fn GetClassNameW(hwnd: HWND, lp_class_name: *mut u16, n_max_count: i32) -> i32;
    fn GetWindowRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
    fn GetWindowThreadProcessId(hwnd: HWND, lpdw_process_id: *mut DWORD) -> DWORD;
    fn GetForegroundWindow() -> HWND;
    fn SetForegroundWindow(hwnd: HWND) -> BOOL;
    fn ShowWindow(hwnd: HWND, n_cmd_show: i32) -> BOOL;
    fn OpenClipboard(hwnd_new_owner: HWND) -> BOOL;
    fn CloseClipboard() -> BOOL;
    fn EmptyClipboard() -> BOOL;
    fn GetClipboardData(u_format: UINT) -> HGLOBAL;
    fn SetClipboardData(u_format: UINT, h_mem: HGLOBAL) -> HGLOBAL;
    fn SetProcessDPIAware() -> BOOL;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateCompatibleDC(hdc: HDC) -> HDC;
    fn DeleteDC(hdc: HDC) -> BOOL;
    fn CreateCompatibleBitmap(hdc: HDC, cx: i32, cy: i32) -> HBITMAP;
    fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
    fn DeleteObject(ho: HGDIOBJ) -> BOOL;
    fn BitBlt(
        hdc: HDC,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdc_src: HDC,
        x1: i32,
        y1: i32,
        rop: DWORD,
    ) -> BOOL;
    fn GetDIBits(
        hdc: HDC,
        hbm: HBITMAP,
        start: UINT,
        c_lines: UINT,
        lpv_bits: *mut c_void,
        lpbmi: *mut BITMAPINFO,
        usage: UINT,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalAlloc(u_flags: UINT, dw_bytes: usize) -> HGLOBAL;
    fn GlobalFree(h_mem: HGLOBAL) -> HGLOBAL;
    fn GlobalLock(h_mem: HGLOBAL) -> *mut c_void;
    fn GlobalUnlock(h_mem: HGLOBAL) -> BOOL;
}

fn read_hwnd_text(hwnd: HWND) -> String {
    // SAFETY: `hwnd` is a Win32 window handle obtained from enumeration or foreground query.
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if copied <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..(copied as usize)])
}

fn read_hwnd_class(hwnd: HWND) -> String {
    let mut buf = [0u16; 256];
    let copied = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if copied <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..(copied as usize)])
}

fn hwnd_to_window_info(hwnd: HWND, fg: HWND) -> Option<WindowInfo> {
    if hwnd.is_null() {
        return None;
    }
    let visible = unsafe { IsWindowVisible(hwnd) } != 0;
    let mut rc = RECT::default();
    if unsafe { GetWindowRect(hwnd, &mut rc) } == 0 {
        return None;
    }
    let w = rc.right - rc.left;
    let h = rc.bottom - rc.top;
    if w <= 0 || h <= 0 {
        return None;
    }
    let mut pid: DWORD = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    Some(WindowInfo {
        id: hwnd as usize as u64,
        pid,
        title: read_hwnd_text(hwnd),
        app_class: read_hwnd_class(hwnd),
        bounds: Rect::new(rc.left, rc.top, w, h),
        is_active: hwnd == fg,
        is_visible: visible,
    })
}

fn key_name_to_vk(name: &str) -> Result<WORD, TalonError> {
    if name == " " {
        return Ok(0x20);
    }
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(TalonError::InvalidArgument(
            "empty key name for Win32 hotkey".to_string(),
        ));
    }
    let mut chars = trimmed.chars();
    if let (Some(ch), None) = (chars.next(), chars.next()) {
        if ch.is_ascii_alphanumeric() {
            return Ok(ch.to_ascii_uppercase() as WORD);
        }
    }
    let vk = match trimmed.to_ascii_lowercase().as_str() {
        "ctrl" | "control" | "control_l" | "lctrl" => 0x11, // VK_CONTROL
        "rctrl" | "control_r" => 0xA3,
        "shift" | "shift_l" | "lshift" => 0x10,             // VK_SHIFT
        "rshift" | "shift_r" => 0xA1,
        "alt" | "alt_l" | "lalt" | "option" => 0x12,        // VK_MENU
        "ralt" | "alt_r" => 0xA5,
        "super" | "super_l" | "win" | "windows" | "meta" | "cmd" => 0x5B, // VK_LWIN
        "super_r" => 0x5C,
        "return" | "enter" => 0x0D,
        "tab" => 0x09,
        "backspace" | "bksp" => 0x08,
        "escape" | "esc" => 0x1B,
        "delete" | "del" => 0x2E,
        "insert" | "ins" => 0x2D,
        "space" => 0x20,
        "home" => 0x24,
        "end" => 0x23,
        "page_up" | "pageup" | "pgup" => 0x21,
        "page_down" | "pagedown" | "pgdn" => 0x22,
        "left" => 0x25,
        "up" => 0x26,
        "right" => 0x27,
        "down" => 0x28,
        "f1" => 0x70,
        "f2" => 0x71,
        "f3" => 0x72,
        "f4" => 0x73,
        "f5" => 0x74,
        "f6" => 0x75,
        "f7" => 0x76,
        "f8" => 0x77,
        "f9" => 0x78,
        "f10" => 0x79,
        "f11" => 0x7A,
        "f12" => 0x7B,
        other => {
            return Err(TalonError::InvalidArgument(format!(
                "unsupported Win32 virtual key '{}'",
                other
            )));
        }
    };
    Ok(vk)
}

fn win32_class_to_role(cls: &str, name: &str) -> (UiRole, bool) {
    let lower_cls = cls.to_ascii_lowercase();
    let lower_name = name.to_ascii_lowercase();
    if lower_name.contains("password") || lower_name.contains("كلمة المرور") {
        return (UiRole::PasswordField, true);
    }
    if lower_cls.contains("button") {
        (UiRole::Button, false)
    } else if lower_cls.contains("edit") || lower_cls.contains("richedit") {
        (UiRole::TextField, false)
    } else if lower_cls.contains("static") {
        (UiRole::Text, false)
    } else if lower_cls.contains("listbox") || lower_cls.contains("listview") {
        (UiRole::ListItem, false)
    } else if lower_cls.contains("toolbar") {
        (UiRole::Toolbar, false)
    } else if lower_cls.contains("tab") {
        (UiRole::Tab, false)
    } else {
        (UiRole::Panel, false)
    }
}

/// Native Windows desktop automation driver using Win32 `user32`/`gdi32` FFI.
pub struct WindowsWin32Driver {
    input_lock: Mutex<()>,
}

impl WindowsWin32Driver {
    /// Initializes the native Windows Win32 desktop driver and enables DPI awareness
    /// so screen coordinates and BitBlt captures align 1:1 on HiDPI displays.
    pub fn new() -> Result<Self, TalonError> {
        unsafe {
            let _ = SetProcessDPIAware();
        }
        Ok(Self {
            input_lock: Mutex::new(()),
        })
    }

    fn clipboard_get_unlocked(&self) -> Result<Option<String>, TalonError> {
        if unsafe { OpenClipboard(ptr::null_mut()) } == 0 {
            return Err(TalonError::Io("Win32 OpenClipboard failed".to_string()));
        }
        let result = unsafe {
            let h = GetClipboardData(CF_UNICODETEXT);
            if h.is_null() {
                Ok(None)
            } else {
                let ptr = GlobalLock(h) as *const u16;
                if ptr.is_null() {
                    Ok(None)
                } else {
                    let mut len = 0usize;
                    while *ptr.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(ptr, len);
                    let text = String::from_utf16_lossy(slice);
                    GlobalUnlock(h);
                    Ok(Some(text))
                }
            }
        };
        unsafe { CloseClipboard() };
        result
    }

    fn clipboard_set_unlocked(&self, text: &str) -> Result<(), TalonError> {
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        wide.push(0);
        let bytes = wide.len() * std::mem::size_of::<u16>();

        if unsafe { OpenClipboard(ptr::null_mut()) } == 0 {
            return Err(TalonError::Io("Win32 OpenClipboard failed".to_string()));
        }
        let res = unsafe {
            EmptyClipboard();
            let h = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if h.is_null() {
                Err(TalonError::Io("Win32 GlobalAlloc failed".to_string()))
            } else {
                let dst = GlobalLock(h) as *mut u16;
                if dst.is_null() {
                    GlobalFree(h);
                    Err(TalonError::Io("Win32 GlobalLock failed".to_string()))
                } else {
                    ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                    GlobalUnlock(h);
                    if SetClipboardData(CF_UNICODETEXT, h).is_null() {
                        GlobalFree(h);
                        Err(TalonError::Io("Win32 SetClipboardData failed".to_string()))
                    } else {
                        Ok(())
                    }
                }
            }
        };
        unsafe { CloseClipboard() };
        res
    }

    /// Fast, 100%-lossless Unicode paste for long texts (> 48 chars), preserving the user's
    /// previous clipboard text automatically.
    fn try_paste_text_unlocked(&self, text: &str) -> Result<(), TalonError> {
        let saved = self.clipboard_get_unlocked().ok().flatten();
        self.clipboard_set_unlocked(text)?;
        std::thread::sleep(std::time::Duration::from_millis(10));

        // Send Ctrl+V
        let inputs = [
            INPUT {
                r#type: INPUT_KEYBOARD,
                u: INPUT_UNION {
                    ki: KEYBDINPUT {
                        w_vk: 0x11, // VK_CONTROL
                        w_scan: 0,
                        dw_flags: 0,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                u: INPUT_UNION {
                    ki: KEYBDINPUT {
                        w_vk: 0x56, // 'V'
                        w_scan: 0,
                        dw_flags: 0,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                u: INPUT_UNION {
                    ki: KEYBDINPUT {
                        w_vk: 0x56,
                        w_scan: 0,
                        dw_flags: KEYEVENTF_KEYUP,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                u: INPUT_UNION {
                    ki: KEYBDINPUT {
                        w_vk: 0x11,
                        w_scan: 0,
                        dw_flags: KEYEVENTF_KEYUP,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            },
        ];
        let sent = unsafe {
            SendInput(
                inputs.len() as UINT,
                inputs.as_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            )
        };
        // Give the target app time to read CF_UNICODETEXT before restoring the prior clipboard.
        std::thread::sleep(std::time::Duration::from_millis(45));
        if let Some(prev) = saved {
            let _ = self.clipboard_set_unlocked(&prev);
        }
        if sent as usize != inputs.len() {
            return Err(TalonError::Io("Win32 SendInput Ctrl+V failed".to_string()));
        }
        Ok(())
    }
}

impl DesktopDriver for WindowsWin32Driver {
    fn backend_name(&self) -> &'static str {
        "windows-win32"
    }

    fn screen_size(&self) -> Result<(u32, u32), TalonError> {
        let w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
        let h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
        if w <= 0 || h <= 0 {
            return Err(TalonError::Io(
                "Win32 GetSystemMetrics returned non-positive screen size".to_string(),
            ));
        }
        Ok((w as u32, h as u32))
    }

    fn capture_screen(&self, region: Option<Rect>) -> Result<FrameRgba, TalonError> {
        let (sw, sh) = self.screen_size()?;
        let rect = region.unwrap_or_else(|| Rect::new(0, 0, sw as i32, sh as i32));
        if rect.is_empty() {
            return Err(TalonError::InvalidArgument(
                "capture region must be non-empty".to_string(),
            ));
        }
        let w = rect.w as u32;
        let h = rect.h as u32;
        let byte_len = FrameRgba::expected_byte_len(w, h)?;

        let screen_dc = unsafe { GetDC(ptr::null_mut()) };
        if screen_dc.is_null() {
            return Err(TalonError::Io("Win32 GetDC(NULL) failed".to_string()));
        }

        let mem_dc = unsafe { CreateCompatibleDC(screen_dc) };
        if mem_dc.is_null() {
            unsafe { ReleaseDC(ptr::null_mut(), screen_dc) };
            return Err(TalonError::Io("Win32 CreateCompatibleDC failed".to_string()));
        }

        let bmp = unsafe { CreateCompatibleBitmap(screen_dc, rect.w, rect.h) };
        if bmp.is_null() {
            unsafe {
                DeleteDC(mem_dc);
                ReleaseDC(ptr::null_mut(), screen_dc);
            }
            return Err(TalonError::Io(
                "Win32 CreateCompatibleBitmap failed".to_string(),
            ));
        }

        let old = unsafe { SelectObject(mem_dc, bmp) };
        let ok = unsafe {
            BitBlt(
                mem_dc,
                0,
                0,
                rect.w,
                rect.h,
                screen_dc,
                rect.x,
                rect.y,
                SRCCOPY,
            )
        };

        let mut bmi = BITMAPINFO::default();
        bmi.bmi_header.bi_size = std::mem::size_of::<BITMAPINFOHEADER>() as DWORD;
        bmi.bmi_header.bi_width = rect.w;
        bmi.bmi_header.bi_height = -rect.h; // top-down DIB
        bmi.bmi_header.bi_planes = 1;
        bmi.bmi_header.bi_bit_count = 32;
        bmi.bmi_header.bi_compression = BI_RGB;

        let mut bgra = vec![0u8; byte_len];
        let lines = if ok != 0 {
            unsafe {
                GetDIBits(
                    mem_dc,
                    bmp,
                    0,
                    h,
                    bgra.as_mut_ptr() as *mut c_void,
                    &mut bmi,
                    DIB_RGB_COLORS,
                )
            }
        } else {
            0
        };

        unsafe {
            SelectObject(mem_dc, old);
            DeleteObject(bmp);
            DeleteDC(mem_dc);
            ReleaseDC(ptr::null_mut(), screen_dc);
        }

        if ok == 0 || lines == 0 {
            return Err(TalonError::Io("Win32 BitBlt/GetDIBits capture failed".to_string()));
        }

        // Convert BGRA -> tightly-packed opaque RGBA.
        for px in bgra.as_chunks_mut::<4>().0 {
            px.swap(0, 2);
            px[3] = 255;
        }
        FrameRgba::new(w, h, bgra)
    }

    fn get_cursor_position(&self) -> Result<Point, TalonError> {
        let mut pt = POINT::default();
        if unsafe { GetCursorPos(&mut pt) } == 0 {
            return Err(TalonError::Io("Win32 GetCursorPos failed".to_string()));
        }
        Ok(Point::new(pt.x, pt.y))
    }

    fn mouse_move_raw(&self, pt: Point) -> Result<(), TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("Win32 input lock poisoned".to_string()))?;
        let (sw, sh) = self.screen_size()?;
        let nx = (((pt.x.clamp(0, sw as i32 - 1) as i64) * 65535) / ((sw as i64 - 1).max(1))) as i32;
        let ny = (((pt.y.clamp(0, sh as i32 - 1) as i64) * 65535) / ((sh as i64 - 1).max(1))) as i32;

        let input = INPUT {
            r#type: INPUT_MOUSE,
            u: INPUT_UNION {
                mi: MOUSEINPUT {
                    dx: nx,
                    dy: ny,
                    mouse_data: 0,
                    dw_flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        };
        let sent = unsafe { SendInput(1, &input, std::mem::size_of::<INPUT>() as i32) };
        if sent != 1 {
            return Err(TalonError::Io("Win32 SendInput mouse_move failed".to_string()));
        }
        Ok(())
    }

    fn mouse_button(&self, button: MouseButton, press: bool) -> Result<(), TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("Win32 input lock poisoned".to_string()))?;
        let flags = match (button, press) {
            (MouseButton::Left, true) => MOUSEEVENTF_LEFTDOWN,
            (MouseButton::Left, false) => MOUSEEVENTF_LEFTUP,
            (MouseButton::Right, true) => MOUSEEVENTF_RIGHTDOWN,
            (MouseButton::Right, false) => MOUSEEVENTF_RIGHTUP,
            (MouseButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
            (MouseButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
        };
        let input = INPUT {
            r#type: INPUT_MOUSE,
            u: INPUT_UNION {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouse_data: 0,
                    dw_flags: flags,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        };
        let sent = unsafe { SendInput(1, &input, std::mem::size_of::<INPUT>() as i32) };
        if sent != 1 {
            return Err(TalonError::Io("Win32 SendInput mouse_button failed".to_string()));
        }
        Ok(())
    }

    fn mouse_scroll(&self, dir: ScrollDirection, clicks: u32) -> Result<(), TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("Win32 input lock poisoned".to_string()))?;
        if clicks == 0 {
            return Ok(());
        }
        let (flags, delta) = match dir {
            ScrollDirection::Up => (MOUSEEVENTF_WHEEL, WHEEL_DELTA * (clicks as i32)),
            ScrollDirection::Down => (MOUSEEVENTF_WHEEL, -WHEEL_DELTA * (clicks as i32)),
            ScrollDirection::Right => (MOUSEEVENTF_HWHEEL, WHEEL_DELTA * (clicks as i32)),
            ScrollDirection::Left => (MOUSEEVENTF_HWHEEL, -WHEEL_DELTA * (clicks as i32)),
        };
        let input = INPUT {
            r#type: INPUT_MOUSE,
            u: INPUT_UNION {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouse_data: delta as DWORD,
                    dw_flags: flags,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        };
        let sent = unsafe { SendInput(1, &input, std::mem::size_of::<INPUT>() as i32) };
        if sent != 1 {
            return Err(TalonError::Io("Win32 SendInput mouse_scroll failed".to_string()));
        }
        Ok(())
    }

    fn type_text(&self, text: &str) -> Result<(), TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("Win32 input lock poisoned".to_string()))?;
        if text.is_empty() {
            return Ok(());
        }

        // Smart hybrid typing: long strings (> 48 chars) paste instantaneously via UTF-16
        // clipboard (saving & restoring the user's previous clipboard), while short strings
        // type character-by-character naturally with lossless pacing.
        const HYBRID_PASTE_THRESHOLD_CHARS: usize = 48;
        if text.chars().count() > HYBRID_PASTE_THRESHOLD_CHARS
            && self.try_paste_text_unlocked(text).is_ok()
        {
            return Ok(());
        }

        let input_size = std::mem::size_of::<INPUT>() as i32;
        let send_vk = |vk: WORD| -> Result<(), TalonError> {
            let pair = [
                INPUT {
                    r#type: INPUT_KEYBOARD,
                    u: INPUT_UNION {
                        ki: KEYBDINPUT {
                            w_vk: vk,
                            w_scan: 0,
                            dw_flags: 0,
                            time: 0,
                            dw_extra_info: 0,
                        },
                    },
                },
                INPUT {
                    r#type: INPUT_KEYBOARD,
                    u: INPUT_UNION {
                        ki: KEYBDINPUT {
                            w_vk: vk,
                            w_scan: 0,
                            dw_flags: KEYEVENTF_KEYUP,
                            time: 0,
                            dw_extra_info: 0,
                        },
                    },
                },
            ];
            let sent = unsafe { SendInput(pair.len() as UINT, pair.as_ptr(), input_size) };
            if sent as usize != pair.len() {
                return Err(TalonError::Io(
                    "Win32 SendInput type_text incomplete".to_string(),
                ));
            }
            Ok(())
        };

        let mut utf16_buf = [0u16; 2];
        for ch in text.chars() {
            match ch {
                '\r' => continue,
                '\n' => {
                    send_vk(0x0D)?; // VK_RETURN
                    std::thread::sleep(std::time::Duration::from_millis(24));
                }
                '\t' => {
                    send_vk(0x09)?; // VK_TAB
                    std::thread::sleep(std::time::Duration::from_millis(14));
                }
                _ => {
                    let units = ch.encode_utf16(&mut utf16_buf);
                    let mut inputs = [INPUT {
                        r#type: INPUT_KEYBOARD,
                        u: INPUT_UNION {
                            ki: KEYBDINPUT {
                                w_vk: 0,
                                w_scan: 0,
                                dw_flags: 0,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    }; 4];
                    let mut n = 0usize;
                    for &unit in units.iter() {
                        inputs[n] = INPUT {
                            r#type: INPUT_KEYBOARD,
                            u: INPUT_UNION {
                                ki: KEYBDINPUT {
                                    w_vk: 0,
                                    w_scan: unit,
                                    dw_flags: KEYEVENTF_UNICODE,
                                    time: 0,
                                    dw_extra_info: 0,
                                },
                            },
                        };
                        n += 1;
                    }
                    for &unit in units.iter() {
                        inputs[n] = INPUT {
                            r#type: INPUT_KEYBOARD,
                            u: INPUT_UNION {
                                ki: KEYBDINPUT {
                                    w_vk: 0,
                                    w_scan: unit,
                                    dw_flags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                                    time: 0,
                                    dw_extra_info: 0,
                                },
                            },
                        };
                        n += 1;
                    }
                    let sent = unsafe { SendInput(n as UINT, inputs.as_ptr(), input_size) };
                    if sent as usize != n {
                        return Err(TalonError::Io(
                            "Win32 SendInput type_text incomplete".to_string(),
                        ));
                    }
                    // Give Win11 WinUI 3 / RichEditD2DPT / Electron UI threads enough time to
                    // drain each Unicode WM_CHAR before the next event arrives (4ms causes
                    // character coalescing/duplication in Windows 11 Notepad).
                    std::thread::sleep(std::time::Duration::from_millis(14));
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
        let mut vks = Vec::with_capacity(keys.len());
        for k in keys {
            vks.push(key_name_to_vk(k)?);
        }
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("Win32 input lock poisoned".to_string()))?;

        let mut inputs = Vec::with_capacity(vks.len() * 2);
        for &vk in &vks {
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                u: INPUT_UNION {
                    ki: KEYBDINPUT {
                        w_vk: vk,
                        w_scan: 0,
                        dw_flags: 0,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            });
        }
        for &vk in vks.iter().rev() {
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                u: INPUT_UNION {
                    ki: KEYBDINPUT {
                        w_vk: vk,
                        w_scan: 0,
                        dw_flags: KEYEVENTF_KEYUP,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            });
        }
        let sent = unsafe {
            SendInput(
                inputs.len() as UINT,
                inputs.as_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            )
        };
        if sent as usize != inputs.len() {
            return Err(TalonError::Io("Win32 SendInput press_hotkey failed".to_string()));
        }
        Ok(())
    }

    fn list_windows(&self) -> Result<Vec<WindowInfo>, TalonError> {
        struct EnumState {
            fg: HWND,
            out: Vec<WindowInfo>,
        }
        unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let state = &mut *(lparam as *mut EnumState);
            if IsWindowVisible(hwnd) != 0 {
                if let Some(info) = hwnd_to_window_info(hwnd, state.fg) {
                    if !info.title.is_empty() {
                        state.out.push(info);
                    }
                }
            }
            1
        }
        let mut state = EnumState {
            fg: unsafe { GetForegroundWindow() },
            out: Vec::new(),
        };
        unsafe {
            EnumWindows(cb, (&mut state as *mut EnumState) as LPARAM);
        }
        Ok(state.out)
    }

    fn active_window(&self) -> Result<Option<WindowInfo>, TalonError> {
        let fg = unsafe { GetForegroundWindow() };
        Ok(hwnd_to_window_info(fg, fg))
    }

    fn focus_window(&self, window_id: u64) -> Result<(), TalonError> {
        let hwnd = window_id as usize as HWND;
        if hwnd.is_null() {
            return Err(TalonError::InvalidArgument("invalid HWND 0".to_string()));
        }
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            if SetForegroundWindow(hwnd) == 0 {
                return Err(TalonError::Io(format!(
                    "Win32 SetForegroundWindow(0x{:X}) failed",
                    window_id
                )));
            }
        }
        Ok(())
    }

    fn ui_tree(&self, window_id: Option<u64>) -> Result<Vec<UiNode>, TalonError> {
        struct ChildEnum {
            next_id: u32,
            children: Vec<UiNode>,
        }
        unsafe extern "system" fn child_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let state = &mut *(lparam as *mut ChildEnum);
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let mut rc = RECT::default();
            if GetWindowRect(hwnd, &mut rc) == 0 {
                return 1;
            }
            let w = rc.right - rc.left;
            let h = rc.bottom - rc.top;
            if w <= 0 || h <= 0 {
                return 1;
            }
            let name = read_hwnd_text(hwnd);
            let cls = read_hwnd_class(hwnd);
            let (role, sensitive) = win32_class_to_role(&cls, &name);
            let id = state.next_id;
            state.next_id = state.next_id.saturating_add(1);
            state.children.push(UiNode {
                som_id: id,
                node_id: format!("hwnd-{:x}", hwnd as usize),
                role,
                name: if name.is_empty() { cls } else { name },
                value: None,
                bounds: Rect::new(rc.left, rc.top, w, h),
                enabled: IsWindowEnabled(hwnd) != 0,
                focused: false,
                sensitive,
                children: Vec::new(),
            });
            1
        }

        let target_wins: Vec<WindowInfo> = match window_id {
            Some(wid) => self
                .list_windows()?
                .into_iter()
                .filter(|w| w.id == wid)
                .collect(),
            None => self.active_window()?.into_iter().collect(),
        };

        let mut next_id = 1u32;
        let mut roots = Vec::new();
        for win in target_wins {
            let root_id = next_id;
            next_id = next_id.saturating_add(1);
            let mut state = ChildEnum {
                next_id,
                children: Vec::new(),
            };
            unsafe {
                EnumChildWindows(
                    win.id as usize as HWND,
                    child_cb,
                    (&mut state as *mut ChildEnum) as LPARAM,
                );
            }
            next_id = state.next_id;

            // Vision fallback for owner-drawn / Chromium / Electron windows with no child HWNDs.
            if state.children.is_empty() {
                if let Ok(frame) = self.capture_screen(Some(win.bounds)) {
                    if let Ok(boxes) = detect_ui_boxes(&frame, 48) {
                        for b in boxes {
                            let cid = next_id;
                            next_id = next_id.saturating_add(1);
                            state.children.push(UiNode {
                                som_id: cid,
                                node_id: format!("win32-vis-{}", cid),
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
                node_id: format!("hwnd-{:x}", win.id),
                role: UiRole::Window,
                name: win.title,
                value: Some(win.app_class),
                bounds: win.bounds,
                enabled: win.is_visible,
                focused: win.is_active,
                sensitive: false,
                children: state.children,
            });
        }
        Ok(roots)
    }

    fn clipboard_get(&self) -> Result<String, TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("Win32 clipboard lock poisoned".to_string()))?;
        Ok(self.clipboard_get_unlocked()?.unwrap_or_default())
    }

    fn clipboard_set(&self, text: &str) -> Result<(), TalonError> {
        let _guard = self
            .input_lock
            .lock()
            .map_err(|_| TalonError::Internal("Win32 clipboard lock poisoned".to_string()))?;
        self.clipboard_set_unlocked(text)
    }

    fn launch_app(&self, command: &str, args: &[String]) -> Result<u32, TalonError> {
        if command.trim().is_empty() {
            return Err(TalonError::InvalidArgument(
                "launch_app command must not be empty".to_string(),
            ));
        }
        let child = Command::new(command)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| TalonError::Io(format!("failed to launch '{}': {}", command, e)))?;
        Ok(child.id())
    }
}
