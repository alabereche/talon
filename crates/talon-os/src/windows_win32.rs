//! Native Windows Win32 (`user32.dll`, `gdi32.dll`, `kernel32.dll`) desktop
//! automation driver for TALON.
//!
//! Uses direct FFI to Win32 APIs (`SendInput`, `EnumWindows`, `GetForegroundWindow`,
//! `SetForegroundWindow`, `GetCursorPos`, `OpenClipboard`, `BitBlt`, `GetDIBits`)
//! with zero external crate dependencies, plus child-window/control UI Automation
//! bridge enumeration and native UTF-16 `KEYEVENTF_UNICODE` typing (full Arabic &
//! English support).

#![cfg(target_os = "windows")]
#![allow(clippy::upper_case_acronyms)]

use std::ffi::c_void;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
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
    fn PostMessageW(hwnd: HWND, msg: UINT, w_param: usize, l_param: LPARAM) -> BOOL;
    fn IsWindow(hwnd: HWND) -> BOOL;
    fn OpenClipboard(hwnd_new_owner: HWND) -> BOOL;
    fn CloseClipboard() -> BOOL;
    fn EmptyClipboard() -> BOOL;
    fn GetClipboardData(u_format: UINT) -> HGLOBAL;
    fn SetClipboardData(u_format: UINT, h_mem: HGLOBAL) -> HGLOBAL;
    fn SetProcessDPIAware() -> BOOL;
    fn FindWindowExW(
        hwnd_parent: HWND,
        hwnd_child_after: HWND,
        lpsz_class: *const u16,
        lpsz_window: *const u16,
    ) -> HWND;
    fn CreateWindowExW(
        dw_ex_style: DWORD,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: DWORD,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        hwnd_parent: HWND,
        h_menu: *mut c_void,
        h_instance: *mut c_void,
        lp_param: *mut c_void,
    ) -> HWND;
    fn DestroyWindow(hwnd: HWND) -> BOOL;
    fn SetLayeredWindowAttributes(
        hwnd: HWND,
        cr_key: DWORD,
        b_alpha: u8,
        dw_flags: DWORD,
    ) -> BOOL;
    fn FillRect(hdc: HDC, lprc: *const RECT, hbr: *mut c_void) -> i32;
    fn UpdateWindow(hwnd: HWND) -> BOOL;
}

type HKEY = *mut c_void;
const HKEY_CURRENT_USER: HKEY = 0x8000_0001usize as HKEY;
const HKEY_LOCAL_MACHINE: HKEY = 0x8000_0002usize as HKEY;
const KEY_READ: DWORD = 0x0002_0019;
const WM_CLOSE: UINT = 0x0010;
const SW_SHOWNORMAL: i32 = 1;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        h_key: HKEY,
        lp_sub_key: *const u16,
        ul_options: DWORD,
        sam_desired: DWORD,
        phk_result: *mut HKEY,
    ) -> i32;
    fn RegQueryValueExW(
        h_key: HKEY,
        lp_value_name: *const u16,
        lp_reserved: *mut DWORD,
        lp_type: *mut DWORD,
        lp_data: *mut u8,
        lpcb_data: *mut DWORD,
    ) -> i32;
    fn RegCloseKey(h_key: HKEY) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: HWND,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GUID {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const COINIT_MULTITHREADED: DWORD = 0x0;
const CLSCTX_INPROC_SERVER: DWORD = 0x1;
const S_OK: i32 = 0;
const S_FALSE: i32 = 1;

// CLSID_CUIAutomation: {FF48DBA4-60EF-4201-AA87-54103EEF594E}
const CLSID_CUI_AUTOMATION: GUID = GUID {
    data1: 0xFF48_DBA4,
    data2: 0x60EF,
    data3: 0x4201,
    data4: [0xAA, 0x87, 0x54, 0x10, 0x3E, 0xEF, 0x59, 0x4E],
};

// IID_IUIAutomation: {30CBE57D-D9D0-452A-AB13-7AC5AC4825EE}
const IID_IUI_AUTOMATION: GUID = GUID {
    data1: 0x30CB_E57D,
    data2: 0xD9D0,
    data3: 0x452A,
    data4: [0xAB, 0x13, 0x7A, 0xC5, 0xAC, 0x48, 0x25, 0xEE],
};

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: DWORD) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        rclsid: *const GUID,
        p_unk_outer: *mut c_void,
        dw_cls_context: DWORD,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> i32;
}

#[link(name = "oleaut32")]
extern "system" {
    fn SysFreeString(bstr: *mut u16);
    fn SysStringLen(bstr: *mut u16) -> UINT;
}

/// Minimal RAII wrapper around a raw COM interface pointer that invokes `IUnknown::Release`
/// (vtable slot 2) automatically on drop.
struct ComPtr(*mut c_void);

impl ComPtr {
    #[inline]
    fn as_ptr(&self) -> *mut c_void {
        self.0
    }

    #[inline]
    unsafe fn vtable(&self) -> *const *const c_void {
        *(self.0 as *const *const *const c_void)
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let vt = self.vtable();
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*vt.add(2));
                let _ = release(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct ComScope {
    should_uninit: bool,
}

impl ComScope {
    fn enter() -> Self {
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        Self {
            should_uninit: hr == S_OK || hr == S_FALSE,
        }
    }
}

impl Drop for ComScope {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { CoUninitialize() };
        }
    }
}

fn uia_control_type_to_role(ctrl_type: i32, is_password: bool, name: &str) -> (UiRole, bool) {
    let lower = name.to_ascii_lowercase();
    if is_password || lower.contains("password") || lower.contains("كلمة المرور") {
        return (UiRole::PasswordField, true);
    }
    let role = match ctrl_type {
        50000 => UiRole::Button,       // UIA_ButtonControlTypeId
        50002 => UiRole::Checkbox,     // UIA_CheckBoxControlTypeId
        50003 => UiRole::Button,       // UIA_ComboBoxControlTypeId
        50004 => UiRole::TextField,    // UIA_EditControlTypeId
        50005 => UiRole::Link,         // UIA_HyperlinkControlTypeId
        50007 => UiRole::ListItem,     // UIA_ListItemControlTypeId
        50011 => UiRole::MenuItem,     // UIA_MenuItemControlTypeId
        50015 => UiRole::Button,       // UIA_SliderControlTypeId
        50019 => UiRole::Tab,          // UIA_TabItemControlTypeId
        50020 => UiRole::Text,         // UIA_TextControlTypeId
        50021 => UiRole::Toolbar,      // UIA_ToolBarControlTypeId
        50032 => UiRole::Window,       // UIA_WindowControlTypeId
        _ => UiRole::Panel,
    };
    (role, false)
}

fn is_interactive_uia_control(ctrl_type: i32) -> bool {
    matches!(
        ctrl_type,
        50000 // Button
            | 50002 // CheckBox
            | 50003 // ComboBox
            | 50004 // Edit
            | 50005 // Hyperlink
            | 50007 // ListItem (includes Desktop icons!)
            | 50011 // MenuItem
            | 50015 // Slider
            | 50019 // TabItem
    )
}

fn find_desktop_listview_hwnd(progman: HWND) -> HWND {
    let defview_w: Vec<u16> = "SHELLDLL_DefView\0".encode_utf16().collect();
    let worker_w: Vec<u16> = "WorkerW\0".encode_utf16().collect();
    let listview_w: Vec<u16> = "SysListView32\0".encode_utf16().collect();
    let prog_w: Vec<u16> = "Progman\0".encode_utf16().collect();

    let base_prog = if progman.is_null() {
        unsafe { FindWindowExW(ptr::null_mut(), ptr::null_mut(), prog_w.as_ptr(), ptr::null()) }
    } else {
        progman
    };

    let mut defview = if !base_prog.is_null() {
        unsafe { FindWindowExW(base_prog, ptr::null_mut(), defview_w.as_ptr(), ptr::null()) }
    } else {
        ptr::null_mut()
    };

    if defview.is_null() {
        let mut worker = ptr::null_mut();
        loop {
            worker =
                unsafe { FindWindowExW(ptr::null_mut(), worker, worker_w.as_ptr(), ptr::null()) };
            if worker.is_null() {
                break;
            }
            let child =
                unsafe { FindWindowExW(worker, ptr::null_mut(), defview_w.as_ptr(), ptr::null()) };
            if !child.is_null() {
                defview = child;
                break;
            }
        }
    }

    if !defview.is_null() {
        let lv = unsafe { FindWindowExW(defview, ptr::null_mut(), listview_w.as_ptr(), ptr::null()) };
        if !lv.is_null() {
            return lv;
        }
        return defview;
    }
    base_prog
}

/// Walks a window's real Windows UI Automation tree (zero external dependencies) with strict
/// node, depth, and time budgets so Chrome/Edge/WinUI 3/Desktop icons are discovered with
/// exact pixel bounding boxes in < 200 ms.
fn uia_collect_window_children(hwnd: HWND, next_id: &mut u32) -> Vec<UiNode> {
    const MAX_COLLECTED: usize = 200;
    const MAX_VISITED: usize = 800;
    const MAX_DEPTH: usize = 12;
    const TIME_BUDGET_MS: u128 = 200;

    if hwnd.is_null() {
        return Vec::new();
    }

    let _com = ComScope::enter();
    let mut uia_raw: *mut c_void = ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_CUI_AUTOMATION,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IUI_AUTOMATION,
            &mut uia_raw,
        )
    };
    if hr < 0 || uia_raw.is_null() {
        return Vec::new();
    }
    let uia = ComPtr(uia_raw);

    // IUIAutomation::ElementFromHandle (vtable slot 6)
    let mut root_raw: *mut c_void = ptr::null_mut();
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, HWND, *mut *mut c_void) -> i32 =
            std::mem::transmute(*uia.vtable().add(6));
        f(uia.as_ptr(), hwnd, &mut root_raw)
    };
    if hr < 0 || root_raw.is_null() {
        return Vec::new();
    }
    let root = ComPtr(root_raw);

    // IUIAutomation::get_ControlViewWalker (vtable slot 14)
    let mut walker_raw: *mut c_void = ptr::null_mut();
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(*uia.vtable().add(14));
        f(uia.as_ptr(), &mut walker_raw)
    };
    if hr < 0 || walker_raw.is_null() {
        return Vec::new();
    }
    let walker = ComPtr(walker_raw);

    let first_child_fn: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32 =
        unsafe { std::mem::transmute(*walker.vtable().add(4)) };
    let next_sib_fn: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32 =
        unsafe { std::mem::transmute(*walker.vtable().add(6)) };

    let started = std::time::Instant::now();
    let mut out = Vec::new();
    let mut visited = 0usize;
    let mut queue: std::collections::VecDeque<(ComPtr, usize)> = std::collections::VecDeque::new();
    queue.push_back((root, 0));

    while let Some((el, depth)) = queue.pop_front() {
        if out.len() >= MAX_COLLECTED
            || visited >= MAX_VISITED
            || started.elapsed().as_millis() >= TIME_BUDGET_MS
        {
            break;
        }
        visited += 1;

        if depth > 0 {
            let mut offscreen: BOOL = 0;
            let _ = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> i32 =
                    std::mem::transmute(*el.vtable().add(38));
                f(el.as_ptr(), &mut offscreen)
            };

            // Only emit visible on-screen controls, but NEVER skip traversing children
            // because wrapper panes in Chromium/Electron/WinUI 3 may report offscreen=1
            // while holding visible interactive descendants.
            if offscreen == 0 {
                let mut rc = RECT::default();
                let hr_rc = unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, *mut RECT) -> i32 =
                        std::mem::transmute(*el.vtable().add(43));
                    f(el.as_ptr(), &mut rc)
                };
                let w = rc.right.saturating_sub(rc.left);
                let h = rc.bottom.saturating_sub(rc.top);
                if hr_rc >= 0 && w >= 6 && h >= 6 {
                    let mut ctrl_type: i32 = 0;
                    let hr_ct = unsafe {
                        let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                            std::mem::transmute(*el.vtable().add(21));
                        f(el.as_ptr(), &mut ctrl_type)
                    };
                    if hr_ct < 0 {
                        ctrl_type = 0;
                    }

                    let mut bstr: *mut u16 = ptr::null_mut();
                    let hr_name = unsafe {
                        let f: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                            std::mem::transmute(*el.vtable().add(23));
                        f(el.as_ptr(), &mut bstr)
                    };
                    let name = if hr_name >= 0 && !bstr.is_null() {
                        let len = unsafe { SysStringLen(bstr) } as usize;
                        let s = if len > 0 {
                            let slice = unsafe { std::slice::from_raw_parts(bstr, len) };
                            String::from_utf16_lossy(slice)
                        } else {
                            String::new()
                        };
                        unsafe { SysFreeString(bstr) };
                        s
                    } else {
                        String::new()
                    };

                    let interactive = is_interactive_uia_control(ctrl_type);
                    if interactive || (!name.trim().is_empty() && w <= 1600 && h <= 400) {
                        let mut enabled: BOOL = 1;
                        let hr_en = unsafe {
                            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> i32 =
                                std::mem::transmute(*el.vtable().add(28));
                            f(el.as_ptr(), &mut enabled)
                        };
                        if hr_en < 0 {
                            enabled = 1;
                        }
                        let mut focused: BOOL = 0;
                        let hr_foc = unsafe {
                            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> i32 =
                                std::mem::transmute(*el.vtable().add(26));
                            f(el.as_ptr(), &mut focused)
                        };
                        if hr_foc < 0 {
                            focused = 0;
                        }
                        let mut is_pwd: BOOL = 0;
                        let hr_pwd = unsafe {
                            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> i32 =
                                std::mem::transmute(*el.vtable().add(35));
                            f(el.as_ptr(), &mut is_pwd)
                        };
                        if hr_pwd < 0 {
                            is_pwd = 0;
                        }

                        let (role, sensitive) =
                            uia_control_type_to_role(ctrl_type, is_pwd != 0, &name);
                        let cid = *next_id;
                        *next_id = next_id.saturating_add(1);
                        out.push(UiNode {
                            som_id: cid,
                            node_id: format!("uia-{}", cid),
                            role,
                            name: name.trim().to_string(),
                            value: None,
                            bounds: Rect::new(rc.left, rc.top, w, h),
                            enabled: enabled != 0,
                            focused: focused != 0,
                            sensitive,
                            children: Vec::new(),
                        });
                    }
                }
            }
        }

        if depth < MAX_DEPTH {
            let mut child_raw: *mut c_void = ptr::null_mut();
            let hr_c = unsafe { first_child_fn(walker.as_ptr(), el.as_ptr(), &mut child_raw) };
            if hr_c >= 0 && !child_raw.is_null() {
                let mut cur = ComPtr(child_raw);
                let mut siblings = 0usize;
                while siblings < 120 && visited + queue.len() < MAX_VISITED {
                    let mut next_raw: *mut c_void = ptr::null_mut();
                    let hr_n = unsafe { next_sib_fn(walker.as_ptr(), cur.as_ptr(), &mut next_raw) };
                    queue.push_back((cur, depth + 1));
                    siblings += 1;
                    if hr_n < 0 || next_raw.is_null() {
                        break;
                    }
                    cur = ComPtr(next_raw);
                }
            }
        }
    }

    out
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
    fn CreateSolidBrush(color: DWORD) -> *mut c_void;
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalAlloc(u_flags: UINT, dw_bytes: usize) -> HGLOBAL;
    fn GlobalFree(h_mem: HGLOBAL) -> HGLOBAL;
    fn GlobalLock(h_mem: HGLOBAL) -> *mut c_void;
    fn GlobalSize(h_mem: HGLOBAL) -> usize;
    fn GlobalUnlock(h_mem: HGLOBAL) -> BOOL;
    fn ExpandEnvironmentStringsW(lp_src: *const u16, lp_dst: *mut u16, n_size: DWORD) -> DWORD;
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
    let w = rc.right.saturating_sub(rc.left);
    let h = rc.bottom.saturating_sub(rc.top);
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
        const MAX_CLIPBOARD_UTF16_UNITS: usize = 2 * 1024 * 1024; // 4 MiB UTF-16 cap
        if unsafe { OpenClipboard(ptr::null_mut()) } == 0 {
            return Err(TalonError::Io("Win32 OpenClipboard failed".to_string()));
        }
        let result = unsafe {
            let h = GetClipboardData(CF_UNICODETEXT);
            if h.is_null() {
                Ok(None)
            } else {
                let byte_size = GlobalSize(h);
                let max_units = (byte_size / std::mem::size_of::<u16>())
                    .min(MAX_CLIPBOARD_UTF16_UNITS);
                let ptr = GlobalLock(h) as *const u16;
                if ptr.is_null() || max_units == 0 {
                    if !ptr.is_null() {
                        GlobalUnlock(h);
                    }
                    Ok(None)
                } else {
                    let raw = std::slice::from_raw_parts(ptr, max_units);
                    let len = raw.iter().position(|&u| u == 0).unwrap_or(max_units);
                    let text = String::from_utf16_lossy(&raw[..len]);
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
        // Per Win32 GDI rules, a bitmap must not be selected into a DC when passed to GetDIBits.
        unsafe {
            SelectObject(mem_dc, old);
        }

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
        let clamped_clicks = clicks.min(1_000) as i32;
        let (flags, delta) = match dir {
            ScrollDirection::Up => (MOUSEEVENTF_WHEEL, WHEEL_DELTA.saturating_mul(clamped_clicks)),
            ScrollDirection::Down => (
                MOUSEEVENTF_WHEEL,
                (-WHEEL_DELTA).saturating_mul(clamped_clicks),
            ),
            ScrollDirection::Right => {
                (MOUSEEVENTF_HWHEEL, WHEEL_DELTA.saturating_mul(clamped_clicks))
            }
            ScrollDirection::Left => (
                MOUSEEVENTF_HWHEEL,
                (-WHEEL_DELTA).saturating_mul(clamped_clicks),
            ),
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

        // Always inject text directly via KEYEVENTF_UNICODE SendInput without touching the
        // system clipboard (preventing secrets or typed input from leaking to clipboard history).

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
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let state = &mut *(lparam as *mut EnumState);
                if IsWindowVisible(hwnd) != 0 {
                    if let Some(info) = hwnd_to_window_info(hwnd, state.fg) {
                        if !info.title.is_empty() {
                            state.out.push(info);
                        }
                    }
                }
            }));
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
        if hwnd.is_null() || unsafe { IsWindow(hwnd) } == 0 {
            return Err(TalonError::InvalidArgument(format!(
                "invalid or closed HWND 0x{:X}",
                window_id
            )));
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

    fn close_window(&self, window_id: u64) -> Result<(), TalonError> {
        let hwnd = window_id as usize as HWND;
        if hwnd.is_null() || unsafe { IsWindow(hwnd) } == 0 {
            return Err(TalonError::InvalidArgument(format!(
                "invalid or already closed HWND 0x{:X}",
                window_id
            )));
        }
        let posted = unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
        if posted == 0 {
            return Err(TalonError::Io(format!(
                "Win32 PostMessageW(0x{:X}, WM_CLOSE) failed",
                window_id
            )));
        }
        Ok(())
    }

    fn ui_tree(&self, window_id: Option<u64>) -> Result<Vec<UiNode>, TalonError> {
        struct ChildEnum {
            next_id: u32,
            children: Vec<UiNode>,
        }
        unsafe extern "system" fn child_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let state = &mut *(lparam as *mut ChildEnum);
                if IsWindowVisible(hwnd) == 0 {
                    return;
                }
                let mut rc = RECT::default();
                if GetWindowRect(hwnd, &mut rc) == 0 {
                    return;
                }
                let w = rc.right.saturating_sub(rc.left);
                let h = rc.bottom.saturating_sub(rc.top);
                if w <= 0 || h <= 0 {
                    return;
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
            }));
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

        let (sw, sh) = self.screen_size().unwrap_or((1920, 1080));
        let screen_area = (sw as i64) * (sh as i64);
        let mut next_id = 1u32;
        let mut roots = Vec::new();
        let mut include_uncovered_desktop = false;
        let mut active_rect_opt: Option<Rect> = None;

        for win in target_wins {
            let root_id = next_id;
            next_id = next_id.saturating_add(1);

            // 1. Prefer native Windows UI Automation (IUIAutomation) for exact element names
            //    and pixel bounding boxes across Chrome/Edge/WinUI 3/Electron AND Desktop icons.
            let is_desktop = win.app_class == "Progman" || win.app_class == "WorkerW";
            let uia_hwnd = if is_desktop {
                find_desktop_listview_hwnd(win.id as usize as HWND)
            } else {
                win.id as usize as HWND
            };
            let mut children = uia_collect_window_children(uia_hwnd, &mut next_id);

            if window_id.is_none() && !is_desktop {
                let win_area = (win.bounds.w as i64) * (win.bounds.h as i64);
                if screen_area > 0 && win_area * 10 < screen_area * 9 {
                    include_uncovered_desktop = true;
                    active_rect_opt = Some(win.bounds);
                }
            }

            // 2. Fallback to Win32 EnumChildWindows if UIA yielded no controls.
            if children.is_empty() {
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
                children = state.children;
            }

            // 3. Vision fallback for owner-drawn canvases with neither UIA nor child HWNDs.
            if children.is_empty() {
                if let Ok(frame) = self.capture_screen(Some(win.bounds)) {
                    if let Ok(boxes) = detect_ui_boxes(&frame, 48) {
                        for b in boxes {
                            let cid = next_id;
                            next_id = next_id.saturating_add(1);
                            children.push(UiNode {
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
                children,
            });
        }

        // When the active window does not cover the full screen, also expose uncovered Desktop
        // shortcut icons via UIA so queries like `find_template(query="GIMP")` resolve exact
        // 0px-error coordinates without clicking neighboring icons.
        if include_uncovered_desktop {
            let lv = find_desktop_listview_hwnd(ptr::null_mut());
            if !lv.is_null() {
                let mut desktop_icons = uia_collect_window_children(lv, &mut next_id);
                if let Some(ar) = active_rect_opt {
                    desktop_icons.retain(|n| {
                        let c = n.bounds.center();
                        !ar.contains_point(c)
                    });
                }
                if !desktop_icons.is_empty() {
                    let desk_root_id = next_id;
                    roots.push(UiNode {
                        som_id: desk_root_id,
                        node_id: "uia-desktop-icons".to_string(),
                        role: UiRole::Window,
                        name: "Desktop".to_string(),
                        value: Some("SysListView32".to_string()),
                        bounds: Rect::new(0, 0, sw as i32, sh as i32),
                        enabled: true,
                        focused: false,
                        sensitive: false,
                        children: desktop_icons,
                    });
                }
            }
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
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return Err(TalonError::InvalidArgument(
                "launch_app command must not be empty".to_string(),
            ));
        }

        // 1. Direct URL / safe app-protocol launch via Win32 ShellExecuteW (bypasses cmd.exe so
        //    query strings with `&` never break or risk shell injection).
        if let Some(scheme) = extract_uri_scheme(trimmed) {
            if !is_safe_launch_uri_scheme(&scheme) {
                return Err(TalonError::SafetyBlocked {
                    rule_id: "LAUNCH-UNSAFE-SCHEME".to_string(),
                    reason: format!(
                        "blocked launching potentially unsafe URI scheme '{scheme}:' via app_launch"
                    ),
                });
            }
            shell_execute_open(trimmed, args)?;
            return Ok(0);
        }

        // 2. Try spawning directly via PATH / explicit filesystem path.
        match Command::new(trimmed)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => Ok(child.id()),
            Err(first_err) if first_err.kind() == std::io::ErrorKind::NotFound => {
                // 3. Resolve registered GUI apps (chrome.exe, msedge.exe, firefox.exe, etc.)
                //    from Windows Registry App Paths (HKCU then HKLM) so we preserve the real PID!
                if let Some(resolved_path) = resolve_windows_app_path(trimmed) {
                    let child = Command::new(&resolved_path)
                        .args(args)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .map_err(|e| {
                            TalonError::Io(format!(
                                "failed to launch '{}' (resolved to '{}'): {}",
                                trimmed, resolved_path, e
                            ))
                        })?;
                    return Ok(child.id());
                }
                Err(TalonError::Io(format!(
                    "failed to launch '{}': {} (checked PATH and Windows App Paths registry)",
                    trimmed, first_err
                )))
            }
            Err(e) => Err(TalonError::Io(format!(
                "failed to launch '{}': {}",
                trimmed, e
            ))),
        }
    }

    fn highlight_rect(&self, rect: Rect, duration_ms: u64) {
        const MAX_ACTIVE_HIGHLIGHTS: usize = 2;
        static ACTIVE_HIGHLIGHTS: AtomicUsize = AtomicUsize::new(0);

        if rect.w < 4 || rect.h < 4 || duration_ms == 0 {
            return;
        }
        // Cap concurrent highlight threads to prevent thread/GDI exhaustion.
        let mut prev = ACTIVE_HIGHLIGHTS.load(Ordering::Relaxed);
        loop {
            if prev >= MAX_ACTIVE_HIGHLIGHTS {
                return;
            }
            match ACTIVE_HIGHLIGHTS.compare_exchange_weak(
                prev,
                prev + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(cur) => prev = cur,
            }
        }

        struct HighlightGuard;
        impl Drop for HighlightGuard {
            fn drop(&mut self) {
                ACTIVE_HIGHLIGHTS.fetch_sub(1, Ordering::AcqRel);
            }
        }

        let dur = duration_ms.clamp(80, 1500);
        // Draw 4 thin click-through border edge strips strictly OUTSIDE the target rect so
        // no overlay HWND overlaps the interior of the target element.
        let pad = 3i32;
        let t = 3i32;
        let x = rect.x.saturating_sub(pad);
        let y = rect.y.saturating_sub(pad);
        let w = rect.w.saturating_add(pad * 2);
        let h = rect.h.saturating_add(pad * 2);

        let strips = [
            (x, y, w, t),                                 // top
            (x, y.saturating_add(h - t), w, t),           // bottom
            (x, y.saturating_add(t), t, (h - t * 2).max(1)), // left
            (x.saturating_add(w - t), y.saturating_add(t), t, (h - t * 2).max(1)), // right
        ];

        std::thread::spawn(move || {
            let _slot = HighlightGuard;
            const WS_POPUP: DWORD = 0x8000_0000;
            const WS_EX_TOPMOST: DWORD = 0x0000_0008;
            const WS_EX_TRANSPARENT: DWORD = 0x0000_0020;
            const WS_EX_TOOLWINDOW: DWORD = 0x0000_0080;
            const WS_EX_LAYERED: DWORD = 0x0008_0000;
            const WS_EX_NOACTIVATE: DWORD = 0x0800_0000;
            const SW_SHOWNOACTIVATE: i32 = 4;
            const LWA_ALPHA: DWORD = 0x0000_0002;
            // Vivid electric cyan (RGB 0, 229, 255 -> BGR 0x00FFE500).
            const BORDER_CYAN: DWORD = 0x00FF_E500;

            let static_cls: Vec<u16> = "STATIC\0".encode_utf16().collect();
            let title_w: Vec<u16> = "\0".encode_utf16().collect();
            let mut hwnds: Vec<HWND> = Vec::with_capacity(4);
            let border_brush = unsafe { CreateSolidBrush(BORDER_CYAN) };
            if border_brush.is_null() {
                return;
            }

            for (sx, sy, sw, sh) in strips {
                let hwnd = unsafe {
                    CreateWindowExW(
                        WS_EX_TOPMOST
                            | WS_EX_TRANSPARENT
                            | WS_EX_TOOLWINDOW
                            | WS_EX_LAYERED
                            | WS_EX_NOACTIVATE,
                        static_cls.as_ptr(),
                        title_w.as_ptr(),
                        WS_POPUP,
                        sx,
                        sy,
                        sw,
                        sh,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                };
                if hwnd.is_null() {
                    continue;
                }
                unsafe {
                    let _ = SetLayeredWindowAttributes(hwnd, 0, 225, LWA_ALPHA);
                    let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                    let _ = UpdateWindow(hwnd);
                    let hdc = GetDC(hwnd);
                    if !hdc.is_null() {
                        let rc = RECT {
                            left: 0,
                            top: 0,
                            right: sw,
                            bottom: sh,
                        };
                        let _ = FillRect(hdc, &rc, border_brush);
                        let _ = ReleaseDC(hwnd, hdc);
                    }
                }
                hwnds.push(hwnd);
            }

            unsafe {
                let _ = DeleteObject(border_brush);
            }
            if hwnds.is_empty() {
                return;
            }

            std::thread::sleep(std::time::Duration::from_millis(dur));
            for hwnd in hwnds {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
        });
    }
}

fn extract_uri_scheme(s: &str) -> Option<String> {
    let colon = s.find(':')?;
    // Ignore Windows drive letters like `C:\...` or `D:/...`.
    if colon <= 1 {
        return None;
    }
    let prefix = &s[..colon];
    if prefix
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        Some(prefix.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_safe_launch_uri_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "mailto")
}

fn shell_execute_open(target: &str, args: &[String]) -> Result<(), TalonError> {
    if target.contains('\0') {
        return Err(TalonError::InvalidArgument(
            "launch target must not contain NUL bytes".to_string(),
        ));
    }
    if !args.is_empty() {
        return Err(TalonError::InvalidArgument(
            "extra arguments are not permitted when launching a URI".to_string(),
        ));
    }
    let op_w: Vec<u16> = "open\0".encode_utf16().collect();
    let file_w: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let res = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            op_w.as_ptr(),
            file_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // Per Win32 documentation, ShellExecuteW returns > 32 on success.
    if res > 32 {
        Ok(())
    } else {
        Err(TalonError::Io(format!(
            "Win32 ShellExecuteW('open', '{}') failed with code {}",
            target, res
        )))
    }
}

fn resolve_windows_app_path(command: &str) -> Option<String> {
    // Only resolve bare filenames without directory separators or NUL bytes.
    if command.contains('\\') || command.contains('/') || command.contains('\0') {
        return None;
    }
    let mut candidates = Vec::with_capacity(2);
    candidates.push(command.to_string());
    if !command.to_ascii_lowercase().ends_with(".exe") {
        candidates.push(format!("{command}.exe"));
    }

    for exe in &candidates {
        let subkey = format!(
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{}",
            exe
        );
        // Prefer machine-wide HKLM registrations over per-user HKCU to avoid user-writable shadowing.
        for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            if let Some(val) = read_reg_default_string(root, &subkey) {
                let cleaned = val.trim().trim_matches('"').to_string();
                if !cleaned.is_empty() && std::path::Path::new(&cleaned).exists() {
                    return Some(cleaned);
                }
            }
        }
    }
    None
}

fn read_reg_default_string(root: HKEY, subkey: &str) -> Option<String> {
    const REG_SZ: DWORD = 1;
    const REG_EXPAND_SZ: DWORD = 2;

    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = ptr::null_mut();
    let status = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != 0 || hkey.is_null() {
        return None;
    }
    let mut reg_type: DWORD = 0;
    let mut byte_len: DWORD = 0;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            ptr::null(),
            ptr::null_mut(),
            &mut reg_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if q1 != 0 || byte_len == 0 || byte_len > 32_768 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            ptr::null(),
            ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr(),
            &mut byte_len,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if q2 != 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }
    let u16s: Vec<u16> = buf[..(byte_len as usize)]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&w| w != 0)
        .collect();
    if u16s.is_empty() {
        return None;
    }
    if reg_type == REG_EXPAND_SZ {
        let mut src = u16s;
        src.push(0);
        let needed = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), ptr::null_mut(), 0) };
        if needed == 0 || needed > 32_768 {
            return None;
        }
        let mut dst = vec![0u16; needed as usize];
        let written = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), dst.as_mut_ptr(), needed) };
        if written == 0 || written > needed {
            return None;
        }
        let len = dst.iter().position(|&c| c == 0).unwrap_or(dst.len());
        Some(String::from_utf16_lossy(&dst[..len]))
    } else {
        Some(String::from_utf16_lossy(&u16s))
    }
}
