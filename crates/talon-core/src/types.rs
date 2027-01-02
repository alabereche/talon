//! Canonical Computer-Use and Desktop Automation data model for TALON.
//!
//! All domain structures support deterministic `to_json()` and validated `from_json()`
//! round-tripping with zero external dependencies.

use std::fmt;

use crate::crypto::{base64_decode, base64_encode, sha256_hex};
use crate::json::JsonValue;

/// Unified error type across TALON crates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TalonError {
    /// RFC 8259 JSON syntax or nesting error with 1-based line/column coordinates.
    JsonParse {
        message: String,
        line: usize,
        col: usize,
    },
    /// Schema/type mismatch while decoding a [`JsonValue`] into a typed structure.
    JsonType {
        expected: &'static str,
        field: String,
    },
    /// Invalid Base64, Hex, UTF-8, or binary payload encoding.
    InvalidEncoding(String),
    /// Invalid function argument or out-of-bounds dimensions.
    InvalidArgument(String),
    /// Filesystem or OS I/O error.
    Io(String),
    /// Tamper-evident audit ledger verification failure at a specific sequence number.
    AuditIntegrity {
        seq: u64,
        reason: String,
    },
    /// Computer-vision / PNG / FFI processing error.
    Vision(String),
    /// Action blocked by TALON safety policy.
    SafetyBlocked {
        rule_id: String,
        reason: String,
    },
    /// Generic internal failure.
    Internal(String),
}

impl fmt::Display for TalonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TalonError::JsonParse { message, line, col } => {
                write!(f, "JSON parse error at line {}, col {}: {}", line, col, message)
            }
            TalonError::JsonType { expected, field } => {
                write!(f, "JSON field '{}' expected {}", field, expected)
            }
            TalonError::InvalidEncoding(msg) => write!(f, "invalid encoding: {}", msg),
            TalonError::InvalidArgument(msg) => write!(f, "invalid argument: {}", msg),
            TalonError::Io(msg) => write!(f, "I/O error: {}", msg),
            TalonError::AuditIntegrity { seq, reason } => {
                write!(f, "audit integrity failure at seq {}: {}", seq, reason)
            }
            TalonError::Vision(msg) => write!(f, "vision error: {}", msg),
            TalonError::SafetyBlocked { rule_id, reason } => {
                write!(f, "blocked by safety rule '{}': {}", rule_id, reason)
            }
            TalonError::Internal(msg) => write!(f, "internal error: {}", msg),
        }
    }
}

impl std::error::Error for TalonError {}

impl From<std::io::Error> for TalonError {
    fn from(err: std::io::Error) -> Self {
        TalonError::Io(err.to_string())
    }
}

fn req_i32(v: &JsonValue, field: &str) -> Result<i32, TalonError> {
    let n = v.get_i64(field).ok_or_else(|| TalonError::JsonType {
        expected: "i32",
        field: field.to_string(),
    })?;
    i32::try_from(n).map_err(|_| TalonError::JsonType {
        expected: "i32 in range",
        field: field.to_string(),
    })
}

fn req_u32(v: &JsonValue, field: &str) -> Result<u32, TalonError> {
    let n = v.get_u64(field).ok_or_else(|| TalonError::JsonType {
        expected: "u32",
        field: field.to_string(),
    })?;
    u32::try_from(n).map_err(|_| TalonError::JsonType {
        expected: "u32 in range",
        field: field.to_string(),
    })
}

fn req_u64(v: &JsonValue, field: &str) -> Result<u64, TalonError> {
    v.get_u64(field).ok_or_else(|| TalonError::JsonType {
        expected: "u64",
        field: field.to_string(),
    })
}

fn req_f64(v: &JsonValue, field: &str) -> Result<f64, TalonError> {
    v.get_f64(field).ok_or_else(|| TalonError::JsonType {
        expected: "number",
        field: field.to_string(),
    })
}

fn req_bool(v: &JsonValue, field: &str) -> Result<bool, TalonError> {
    v.get_bool(field).ok_or_else(|| TalonError::JsonType {
        expected: "bool",
        field: field.to_string(),
    })
}

fn req_str<'a>(v: &'a JsonValue, field: &str) -> Result<&'a str, TalonError> {
    v.get_str(field).ok_or_else(|| TalonError::JsonType {
        expected: "string",
        field: field.to_string(),
    })
}

fn opt_str(v: &JsonValue, field: &str) -> Result<Option<String>, TalonError> {
    match v.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(TalonError::JsonType {
            expected: "string or null",
            field: field.to_string(),
        }),
    }
}

/// 2D integer screen coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

impl Point {
    pub const fn new(x: i32, y: i32) -> Self {
        Self { x, y }
    }

    /// Euclidean distance to another point.
    pub fn distance_to(self, other: Point) -> f64 {
        let dx = f64::from(other.x) - f64::from(self.x);
        let dy = f64::from(other.y) - f64::from(self.y);
        (dx * dx + dy * dy).sqrt()
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([("x", JsonValue::from(self.x)), ("y", JsonValue::from(self.y))])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        Ok(Self {
            x: req_i32(v, "x")?,
            y: req_i32(v, "y")?,
        })
    }
}

/// Axis-aligned screen rectangle (`x, y` top-left corner, `w, h` dimensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    /// Returns `true` if width or height is non-positive.
    pub const fn is_empty(&self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    /// Right edge (`x + w`) in `i64` to avoid overflow.
    pub const fn right(&self) -> i64 {
        (self.x as i64) + (self.w as i64)
    }

    /// Bottom edge (`y + h`) in `i64` to avoid overflow.
    pub const fn bottom(&self) -> i64 {
        (self.y as i64) + (self.h as i64)
    }

    /// Area in square pixels (0 if empty).
    pub const fn area(&self) -> i64 {
        if self.is_empty() {
            0
        } else {
            (self.w as i64) * (self.h as i64)
        }
    }

    /// Center point of the rectangle.
    pub fn center(&self) -> Point {
        let cx = (self.x as i64) + (self.w as i64) / 2;
        let cy = (self.y as i64) + (self.h as i64) / 2;
        Point {
            x: cx.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
            y: cy.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        }
    }

    /// Returns `true` if `(x, y)` lies within `[self.x, self.x + self.w) x [self.y, self.y + self.h)`.
    pub fn contains(&self, x: i32, y: i32) -> bool {
        if self.is_empty() {
            return false;
        }
        let xi = x as i64;
        let yi = y as i64;
        xi >= (self.x as i64) && xi < self.right() && yi >= (self.y as i64) && yi < self.bottom()
    }

    /// Returns `true` if `point` lies inside this rectangle.
    pub fn contains_point(&self, point: Point) -> bool {
        self.contains(point.x, point.y)
    }

    /// Computes the overlapping rectangle, if any.
    pub fn intersection(&self, other: &Rect) -> Option<Rect> {
        if self.is_empty() || other.is_empty() {
            return None;
        }
        let x0 = (self.x as i64).max(other.x as i64);
        let y0 = (self.y as i64).max(other.y as i64);
        let x1 = self.right().min(other.right());
        let y1 = self.bottom().min(other.bottom());
        if x1 > x0 && y1 > y0 {
            let w = (x1 - x0).min(i32::MAX as i64) as i32;
            let h = (y1 - y0).min(i32::MAX as i64) as i32;
            Some(Rect {
                x: x0.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
                y: y0.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
                w,
                h,
            })
        } else {
            None
        }
    }

    /// Returns `true` if the two rectangles have a non-empty area overlap.
    pub fn intersects(&self, other: &Rect) -> bool {
        self.intersection(other).is_some()
    }

    /// Computes Intersection-over-Union (IoU) in `[0.0, 1.0]`.
    pub fn iou(&self, other: &Rect) -> f64 {
        let inter_area = self.intersection(other).map_or(0i128, |r| r.area() as i128);
        if inter_area == 0 {
            return 0.0;
        }
        let union_area = (self.area() as i128) + (other.area() as i128) - inter_area;
        if union_area <= 0 {
            0.0
        } else {
            (inter_area as f64) / (union_area as f64)
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("x", JsonValue::from(self.x)),
            ("y", JsonValue::from(self.y)),
            ("w", JsonValue::from(self.w)),
            ("h", JsonValue::from(self.h)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        Ok(Self {
            x: req_i32(v, "x")?,
            y: req_i32(v, "y")?,
            w: req_i32(v, "w")?,
            h: req_i32(v, "h")?,
        })
    }
}

/// Standard mouse buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
}

impl MouseButton {
    pub const fn as_str(&self) -> &'static str {
        match self {
            MouseButton::Left => "left",
            MouseButton::Middle => "middle",
            MouseButton::Right => "right",
        }
    }

    /// Corresponding X11 button code (1 = left, 2 = middle, 3 = right).
    pub const fn x11_code(&self) -> u32 {
        match self {
            MouseButton::Left => 1,
            MouseButton::Middle => 2,
            MouseButton::Right => 3,
        }
    }

    pub fn from_str_name(s: &str) -> Result<Self, TalonError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "left" | "primary" | "1" => Ok(MouseButton::Left),
            "middle" | "wheel" | "2" => Ok(MouseButton::Middle),
            "right" | "secondary" | "3" => Ok(MouseButton::Right),
            other => Err(TalonError::InvalidArgument(format!(
                "unknown mouse button '{}'",
                other
            ))),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::String(self.as_str().to_string())
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let s = v.as_str().ok_or_else(|| TalonError::JsonType {
            expected: "mouse button string",
            field: "mouse_button".to_string(),
        })?;
        Self::from_str_name(s)
    }
}

impl fmt::Display for MouseButton {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Mouse wheel scroll directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScrollDirection {
    Up,
    Down,
    Left,
    Right,
}

impl ScrollDirection {
    pub const fn as_str(&self) -> &'static str {
        match self {
            ScrollDirection::Up => "up",
            ScrollDirection::Down => "down",
            ScrollDirection::Left => "left",
            ScrollDirection::Right => "right",
        }
    }

    /// Corresponding X11 scroll button code (4=up, 5=down, 6=left, 7=right).
    pub const fn x11_code(&self) -> u32 {
        match self {
            ScrollDirection::Up => 4,
            ScrollDirection::Down => 5,
            ScrollDirection::Left => 6,
            ScrollDirection::Right => 7,
        }
    }

    pub fn from_str_name(s: &str) -> Result<Self, TalonError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "up" => Ok(ScrollDirection::Up),
            "down" => Ok(ScrollDirection::Down),
            "left" => Ok(ScrollDirection::Left),
            "right" => Ok(ScrollDirection::Right),
            other => Err(TalonError::InvalidArgument(format!(
                "unknown scroll direction '{}'",
                other
            ))),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::String(self.as_str().to_string())
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let s = v.as_str().ok_or_else(|| TalonError::JsonType {
            expected: "scroll direction string",
            field: "scroll_direction".to_string(),
        })?;
        Self::from_str_name(s)
    }
}

impl fmt::Display for ScrollDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Desktop window metadata reported by the native OS/X11 bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowInfo {
    pub id: u64,
    pub pid: u32,
    pub title: String,
    pub app_class: String,
    pub bounds: Rect,
    pub is_active: bool,
    pub is_visible: bool,
}

impl WindowInfo {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("id", JsonValue::from(self.id)),
            ("pid", JsonValue::from(self.pid)),
            ("title", JsonValue::from(self.title.as_str())),
            ("app_class", JsonValue::from(self.app_class.as_str())),
            ("bounds", self.bounds.to_json()),
            ("is_active", JsonValue::from(self.is_active)),
            ("is_visible", JsonValue::from(self.is_visible)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let bounds_v = v.get("bounds").ok_or_else(|| TalonError::JsonType {
            expected: "Rect object",
            field: "bounds".to_string(),
        })?;
        Ok(Self {
            id: req_u64(v, "id")?,
            pid: req_u32(v, "pid")?,
            title: req_str(v, "title")?.to_string(),
            app_class: req_str(v, "app_class")?.to_string(),
            bounds: Rect::from_json(bounds_v)?,
            is_active: req_bool(v, "is_active")?,
            is_visible: req_bool(v, "is_visible")?,
        })
    }
}

/// Accessibility / UI widget role taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UiRole {
    Window,
    Button,
    TextField,
    PasswordField,
    Link,
    MenuItem,
    Checkbox,
    Tab,
    ListItem,
    Dialog,
    Image,
    Panel,
    Text,
    Toolbar,
    Unknown,
}

impl UiRole {
    pub const fn as_str(&self) -> &'static str {
        match self {
            UiRole::Window => "window",
            UiRole::Button => "button",
            UiRole::TextField => "text_field",
            UiRole::PasswordField => "password_field",
            UiRole::Link => "link",
            UiRole::MenuItem => "menu_item",
            UiRole::Checkbox => "checkbox",
            UiRole::Tab => "tab",
            UiRole::ListItem => "list_item",
            UiRole::Dialog => "dialog",
            UiRole::Image => "image",
            UiRole::Panel => "panel",
            UiRole::Text => "text",
            UiRole::Toolbar => "toolbar",
            UiRole::Unknown => "unknown",
        }
    }

    pub fn from_str_name(s: &str) -> Result<Self, TalonError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "window" => Ok(UiRole::Window),
            "button" | "pushbutton" | "push_button" => Ok(UiRole::Button),
            "text_field" | "textfield" | "input" | "entry" => Ok(UiRole::TextField),
            "password_field" | "passwordfield" | "password" => Ok(UiRole::PasswordField),
            "link" | "hyperlink" => Ok(UiRole::Link),
            "menu_item" | "menuitem" => Ok(UiRole::MenuItem),
            "checkbox" | "check_box" => Ok(UiRole::Checkbox),
            "tab" | "page_tab" => Ok(UiRole::Tab),
            "list_item" | "listitem" => Ok(UiRole::ListItem),
            "dialog" | "alert" => Ok(UiRole::Dialog),
            "image" | "icon" => Ok(UiRole::Image),
            "panel" | "pane" | "frame" => Ok(UiRole::Panel),
            "text" | "label" | "text_line" => Ok(UiRole::Text),
            "toolbar" | "tool_bar" => Ok(UiRole::Toolbar),
            "unknown" => Ok(UiRole::Unknown),
            other => Err(TalonError::InvalidArgument(format!(
                "unknown UiRole '{}'",
                other
            ))),
        }
    }

    /// Returns `true` if this role inherently holds secret/sensitive content.
    pub const fn is_sensitive_role(&self) -> bool {
        matches!(self, UiRole::PasswordField)
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::String(self.as_str().to_string())
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let s = v.as_str().ok_or_else(|| TalonError::JsonType {
            expected: "UiRole string",
            field: "role".to_string(),
        })?;
        Self::from_str_name(s)
    }
}

impl fmt::Display for UiRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Hierarchical accessibility / grounded UI tree node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiNode {
    pub som_id: u32,
    pub node_id: String,
    pub role: UiRole,
    pub name: String,
    pub value: Option<String>,
    pub bounds: Rect,
    pub enabled: bool,
    pub focused: bool,
    pub sensitive: bool,
    pub children: Vec<UiNode>,
}

impl UiNode {
    /// Finds a node in this subtree by its Set-of-Mark ID.
    pub fn find_by_som_id(&self, som_id: u32) -> Option<&UiNode> {
        if self.som_id == som_id {
            return Some(self);
        }
        for child in &self.children {
            if let Some(found) = child.find_by_som_id(som_id) {
                return Some(found);
            }
        }
        None
    }

    /// Flattens this subtree in pre-order traversal.
    pub fn flatten(&self) -> Vec<&UiNode> {
        let mut out = Vec::new();
        self.collect_preorder(&mut out);
        out
    }

    fn collect_preorder<'a>(&'a self, out: &mut Vec<&'a UiNode>) {
        out.push(self);
        for child in &self.children {
            child.collect_preorder(out);
        }
    }

    /// Returns a privacy-safe clone with sensitive/password field values masked.
    pub fn redacted_clone(&self) -> UiNode {
        let is_secret = self.sensitive || self.role.is_sensitive_role();
        UiNode {
            som_id: self.som_id,
            node_id: self.node_id.clone(),
            role: self.role,
            name: self.name.clone(),
            value: if is_secret {
                self.value.as_ref().map(|_| "[REDACTED]".to_string())
            } else {
                self.value.clone()
            },
            bounds: self.bounds,
            enabled: self.enabled,
            focused: self.focused,
            sensitive: is_secret,
            children: self.children.iter().map(UiNode::redacted_clone).collect(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("som_id", JsonValue::from(self.som_id)),
            ("node_id", JsonValue::from(self.node_id.as_str())),
            ("role", self.role.to_json()),
            ("name", JsonValue::from(self.name.as_str())),
            ("value", JsonValue::from(self.value.clone())),
            ("bounds", self.bounds.to_json()),
            ("enabled", JsonValue::from(self.enabled)),
            ("focused", JsonValue::from(self.focused)),
            ("sensitive", JsonValue::from(self.sensitive)),
            (
                "children",
                JsonValue::arr(self.children.iter().map(UiNode::to_json)),
            ),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let role_v = v.get("role").ok_or_else(|| TalonError::JsonType {
            expected: "UiRole string",
            field: "role".to_string(),
        })?;
        let bounds_v = v.get("bounds").ok_or_else(|| TalonError::JsonType {
            expected: "Rect object",
            field: "bounds".to_string(),
        })?;
        let children_arr = v.get_arr("children").ok_or_else(|| TalonError::JsonType {
            expected: "array of UiNode",
            field: "children".to_string(),
        })?;
        let mut children = Vec::with_capacity(children_arr.len());
        for c in children_arr {
            children.push(UiNode::from_json(c)?);
        }
        Ok(Self {
            som_id: req_u32(v, "som_id")?,
            node_id: req_str(v, "node_id")?.to_string(),
            role: UiRole::from_json(role_v)?,
            name: req_str(v, "name")?.to_string(),
            value: opt_str(v, "value")?,
            bounds: Rect::from_json(bounds_v)?,
            enabled: req_bool(v, "enabled")?,
            focused: req_bool(v, "focused")?,
            sensitive: req_bool(v, "sensitive")?,
            children,
        })
    }
}

/// Set-of-Mark (SoM) visually grounded UI element bounding box.
#[derive(Debug, Clone, PartialEq)]
pub struct SomBox {
    pub id: u32,
    pub bounds: Rect,
    pub score: f32,
    /// Native vision kind code: `0=unknown, 1=button, 2=input, 3=panel, 4=icon, 5=text_line`.
    pub kind: u32,
    pub label: Option<String>,
    pub role: Option<UiRole>,
}

impl SomBox {
    /// Human-readable name for the C vision `kind` enum.
    pub const fn kind_name(&self) -> &'static str {
        match self.kind {
            1 => "button",
            2 => "input",
            3 => "panel",
            4 => "icon",
            5 => "text_line",
            _ => "unknown",
        }
    }

    /// Maps a native vision `kind` code into a [`UiRole`].
    pub const fn kind_to_role(kind: u32) -> UiRole {
        match kind {
            1 => UiRole::Button,
            2 => UiRole::TextField,
            3 => UiRole::Panel,
            4 => UiRole::Image,
            5 => UiRole::Text,
            _ => UiRole::Unknown,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("id", JsonValue::from(self.id)),
            ("bounds", self.bounds.to_json()),
            ("score", JsonValue::from(self.score)),
            ("kind", JsonValue::from(self.kind)),
            ("label", JsonValue::from(self.label.clone())),
            (
                "role",
                match self.role {
                    Some(r) => r.to_json(),
                    None => JsonValue::Null,
                },
            ),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let bounds_v = v.get("bounds").ok_or_else(|| TalonError::JsonType {
            expected: "Rect object",
            field: "bounds".to_string(),
        })?;
        let role = match v.get("role") {
            None | Some(JsonValue::Null) => None,
            Some(rv) => Some(UiRole::from_json(rv)?),
        };
        Ok(Self {
            id: req_u32(v, "id")?,
            bounds: Rect::from_json(bounds_v)?,
            score: req_f64(v, "score")? as f32,
            kind: req_u32(v, "kind")?,
            label: opt_str(v, "label")?,
            role,
        })
    }
}

/// Visual difference metrics between two RGBA screen frames.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FrameDiff {
    pub mad: f64,
    pub ssim: f64,
    pub changed_ratio: f64,
    pub diff_rect: Rect,
}

impl FrameDiff {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("mad", JsonValue::from(self.mad)),
            ("ssim", JsonValue::from(self.ssim)),
            ("changed_ratio", JsonValue::from(self.changed_ratio)),
            ("diff_rect", self.diff_rect.to_json()),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let rect_v = v.get("diff_rect").ok_or_else(|| TalonError::JsonType {
            expected: "Rect object",
            field: "diff_rect".to_string(),
        })?;
        Ok(Self {
            mad: req_f64(v, "mad")?,
            ssim: req_f64(v, "ssim")?,
            changed_ratio: req_f64(v, "changed_ratio")?,
            diff_rect: Rect::from_json(rect_v)?,
        })
    }
}

/// Result of template/icon matching inside a frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TemplateMatch {
    pub found: bool,
    pub x: i32,
    pub y: i32,
    pub score: f64,
}

impl TemplateMatch {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("found", JsonValue::from(self.found)),
            ("x", JsonValue::from(self.x)),
            ("y", JsonValue::from(self.y)),
            ("score", JsonValue::from(self.score)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        Ok(Self {
            found: req_bool(v, "found")?,
            x: req_i32(v, "x")?,
            y: req_i32(v, "y")?,
            score: req_f64(v, "score")?,
        })
    }
}

/// Tightly-packed 8-bit RGBA screen frame (`data.len() == width * height * 4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameRgba {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

impl FrameRgba {
    /// Creates a validated `FrameRgba`, ensuring `data.len() == width * height * 4`.
    pub fn new(width: u32, height: u32, data: Vec<u8>) -> Result<Self, TalonError> {
        let expected = Self::expected_byte_len(width, height)?;
        if data.len() != expected {
            return Err(TalonError::InvalidArgument(format!(
                "FrameRgba buffer length mismatch: got {}, expected {} for {}x{}",
                data.len(),
                expected,
                width,
                height
            )));
        }
        Ok(Self {
            width,
            height,
            data,
        })
    }

    /// Creates a frame filled with a uniform RGBA pixel color.
    pub fn filled(width: u32, height: u32, rgba: [u8; 4]) -> Result<Self, TalonError> {
        let len = Self::expected_byte_len(width, height)?;
        let mut data = Vec::with_capacity(len);
        let pixel_count = (width as usize) * (height as usize);
        for _ in 0..pixel_count {
            data.extend_from_slice(&rgba);
        }
        Ok(Self {
            width,
            height,
            data,
        })
    }

    /// Creates a zeroed (transparent black) frame.
    pub fn blank(width: u32, height: u32) -> Result<Self, TalonError> {
        let len = Self::expected_byte_len(width, height)?;
        Ok(Self {
            width,
            height,
            data: vec![0u8; len],
        })
    }

    /// Maximum width or height permitted for a single frame (matches C11 `TALON_MAX_IMAGE_DIM`).
    pub const MAX_DIM: u32 = 16_384;
    /// Maximum total pixel count permitted for a single frame (64M pixels = 256 MiB RGBA).
    pub const MAX_PIXELS: u64 = 67_108_864;

    /// Computes checked byte size `width * height * 4`, enforcing [`Self::MAX_DIM`] and [`Self::MAX_PIXELS`].
    pub fn expected_byte_len(width: u32, height: u32) -> Result<usize, TalonError> {
        if width > Self::MAX_DIM || height > Self::MAX_DIM {
            return Err(TalonError::InvalidArgument(format!(
                "frame dimensions {}x{} exceed maximum side length {}",
                width,
                height,
                Self::MAX_DIM
            )));
        }
        let pixels = (width as u64).saturating_mul(height as u64);
        if pixels > Self::MAX_PIXELS {
            return Err(TalonError::InvalidArgument(format!(
                "frame pixel count {} ({}x{}) exceeds maximum {}",
                pixels,
                width,
                height,
                Self::MAX_PIXELS
            )));
        }
        (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| {
                TalonError::InvalidArgument(format!(
                    "frame dimensions {}x{} overflow buffer length",
                    width, height
                ))
            })
    }

    /// Validates that `self.data.len() == self.width * self.height * 4` and within dimension caps.
    pub fn validate(&self) -> Result<(), TalonError> {
        let expected = Self::expected_byte_len(self.width, self.height)?;
        if self.data.len() != expected {
            return Err(TalonError::InvalidArgument(format!(
                "FrameRgba data length {} does not match {}x{}*4={}",
                self.data.len(),
                self.width,
                self.height,
                expected
            )));
        }
        Ok(())
    }

    /// Returns the `[R, G, B, A]` pixel at `(x, y)`, or `None` if out of bounds.
    pub fn pixel_at(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = (y as usize)
            .checked_mul(self.width as usize)?
            .checked_add(x as usize)?
            .checked_mul(4)?;
        let slice = self.data.get(idx..idx.checked_add(4)?)?;
        Some([slice[0], slice[1], slice[2], slice[3]])
    }

    /// Sets the `[R, G, B, A]` pixel at `(x, y)`. Returns `false` if out of bounds.
    pub fn set_pixel(&mut self, x: u32, y: u32, rgba: [u8; 4]) -> bool {
        if x >= self.width || y >= self.height {
            return false;
        }
        let Some(idx) = (y as usize)
            .checked_mul(self.width as usize)
            .and_then(|v| v.checked_add(x as usize))
            .and_then(|v| v.checked_mul(4))
        else {
            return false;
        };
        let Some(end) = idx.checked_add(4) else {
            return false;
        };
        if let Some(dst) = self.data.get_mut(idx..end) {
            dst.copy_from_slice(&rgba);
            true
        } else {
            false
        }
    }

    /// Fills a rectangle (clamped to frame bounds) with an RGBA color.
    pub fn fill_rect(&mut self, rect: Rect, rgba: [u8; 4]) {
        if rect.is_empty() || self.width == 0 || self.height == 0 {
            return;
        }
        let x0 = rect.x.max(0) as u32;
        let y0 = rect.y.max(0) as u32;
        let x1 = rect.right().clamp(0, self.width as i64) as u32;
        let y1 = rect.bottom().clamp(0, self.height as i64) as u32;
        for y in y0..y1 {
            for x in x0..x1 {
                self.set_pixel(x, y, rgba);
            }
        }
    }

    /// Crops the intersection of `rect` with this frame.
    ///
    /// Returns an error if `rect` is empty or does not intersect the frame bounds.
    pub fn crop(&self, rect: Rect) -> Result<FrameRgba, TalonError> {
        self.validate()?;
        if rect.is_empty() {
            return Err(TalonError::InvalidArgument(
                "crop rectangle must have positive width and height".to_string(),
            ));
        }
        let frame_rect = Rect::new(
            0,
            0,
            i32::try_from(self.width).unwrap_or(i32::MAX),
            i32::try_from(self.height).unwrap_or(i32::MAX),
        );
        let inter = frame_rect.intersection(&rect).ok_or_else(|| {
            TalonError::InvalidArgument(format!(
                "crop rectangle ({},{},{}x{}) does not intersect frame {}x{}",
                rect.x, rect.y, rect.w, rect.h, self.width, self.height
            ))
        })?;

        let cw = inter.w as u32;
        let ch = inter.h as u32;
        let mut out = vec![0u8; (cw as usize) * (ch as usize) * 4];
        let src_stride = (self.width as usize) * 4;
        let dst_stride = (cw as usize) * 4;
        for row in 0..(ch as usize) {
            let sy = (inter.y as usize) + row;
            let src_start = sy * src_stride + (inter.x as usize) * 4;
            let dst_start = row * dst_stride;
            out[dst_start..dst_start + dst_stride]
                .copy_from_slice(&self.data[src_start..src_start + dst_stride]);
        }
        Ok(FrameRgba {
            width: cw,
            height: ch,
            data: out,
        })
    }

    /// Computes the lowercase SHA-256 hex digest of the raw RGBA pixel buffer.
    pub fn sha256_hex(&self) -> String {
        sha256_hex(&self.data)
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("width", JsonValue::from(self.width)),
            ("height", JsonValue::from(self.height)),
            ("data_b64", JsonValue::from(base64_encode(&self.data))),
            ("sha256", JsonValue::from(self.sha256_hex())),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let width = req_u32(v, "width")?;
        let height = req_u32(v, "height")?;
        let b64 = req_str(v, "data_b64")?;
        let data = base64_decode(b64)?;
        let frame = Self::new(width, height, data)?;
        if let Some(expected_sha) = v.get_str("sha256") {
            let actual = frame.sha256_hex();
            if !crate::crypto::ct_eq(actual.as_bytes(), expected_sha.as_bytes()) {
                return Err(TalonError::InvalidArgument(
                    "FrameRgba sha256 digest does not match decoded pixel buffer".to_string(),
                ));
            }
        }
        Ok(frame)
    }
}

/// Risk classification assigned by the TALON Safety & Policy Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RiskLevel {
    Safe,
    Caution,
    High,
    CriticalBlocked,
}

impl RiskLevel {
    pub const fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "safe",
            RiskLevel::Caution => "caution",
            RiskLevel::High => "high",
            RiskLevel::CriticalBlocked => "critical_blocked",
        }
    }

    pub fn from_str_name(s: &str) -> Result<Self, TalonError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "safe" => Ok(RiskLevel::Safe),
            "caution" => Ok(RiskLevel::Caution),
            "high" => Ok(RiskLevel::High),
            "critical_blocked" | "criticalblocked" | "blocked" | "critical" => {
                Ok(RiskLevel::CriticalBlocked)
            }
            other => Err(TalonError::InvalidArgument(format!(
                "unknown RiskLevel '{}'",
                other
            ))),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::String(self.as_str().to_string())
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let s = v.as_str().ok_or_else(|| TalonError::JsonType {
            expected: "RiskLevel string",
            field: "level".to_string(),
        })?;
        Self::from_str_name(s)
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured policy evaluation decision returned before executing any desktop action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyVerdict {
    pub level: RiskLevel,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub confirmation_token: Option<String>,
    pub rule_id: String,
    pub reason: String,
    pub hints: Vec<String>,
}

impl SafetyVerdict {
    /// Convenience constructor for an unconditionally allowed safe action.
    pub fn allow(rule_id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            level: RiskLevel::Safe,
            allowed: true,
            requires_confirmation: false,
            confirmation_token: None,
            rule_id: rule_id.into(),
            reason: reason.into(),
            hints: Vec::new(),
        }
    }

    /// Convenience constructor for a hard-blocked critical action.
    pub fn block(
        rule_id: impl Into<String>,
        reason: impl Into<String>,
        hints: Vec<String>,
    ) -> Self {
        Self {
            level: RiskLevel::CriticalBlocked,
            allowed: false,
            requires_confirmation: false,
            confirmation_token: None,
            rule_id: rule_id.into(),
            reason: reason.into(),
            hints,
        }
    }

    /// Convenience constructor for an action gated on explicit human confirmation.
    pub fn require_confirmation(
        level: RiskLevel,
        rule_id: impl Into<String>,
        reason: impl Into<String>,
        token: impl Into<String>,
        hints: Vec<String>,
    ) -> Self {
        Self {
            level,
            allowed: false,
            requires_confirmation: true,
            confirmation_token: Some(token.into()),
            rule_id: rule_id.into(),
            reason: reason.into(),
            hints,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("level", self.level.to_json()),
            ("allowed", JsonValue::from(self.allowed)),
            (
                "requires_confirmation",
                JsonValue::from(self.requires_confirmation),
            ),
            (
                "confirmation_token",
                JsonValue::from(self.confirmation_token.clone()),
            ),
            ("rule_id", JsonValue::from(self.rule_id.as_str())),
            ("reason", JsonValue::from(self.reason.as_str())),
            (
                "hints",
                JsonValue::arr(self.hints.iter().map(|h| JsonValue::from(h.as_str()))),
            ),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let level_v = v.get("level").ok_or_else(|| TalonError::JsonType {
            expected: "RiskLevel string",
            field: "level".to_string(),
        })?;
        let hints_arr = v.get_arr("hints").ok_or_else(|| TalonError::JsonType {
            expected: "array of hint strings",
            field: "hints".to_string(),
        })?;
        let mut hints = Vec::with_capacity(hints_arr.len());
        for h in hints_arr {
            let s = h.as_str().ok_or_else(|| TalonError::JsonType {
                expected: "string",
                field: "hints[]".to_string(),
            })?;
            hints.push(s.to_string());
        }
        Ok(Self {
            level: RiskLevel::from_json(level_v)?,
            allowed: req_bool(v, "allowed")?,
            requires_confirmation: req_bool(v, "requires_confirmation")?,
            confirmation_token: opt_str(v, "confirmation_token")?,
            rule_id: req_str(v, "rule_id")?.to_string(),
            reason: req_str(v, "reason")?.to_string(),
            hints,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rect_geometry_operations() {
        let a = Rect::new(10, 20, 100, 50);
        assert_eq!(a.center(), Point::new(60, 45));
        assert!(a.contains(10, 20));
        assert!(a.contains(109, 69));
        assert!(!a.contains(110, 20));
        assert!(!a.contains(10, 70));

        let b = Rect::new(60, 20, 100, 50);
        assert!(a.intersects(&b));
        // Overlap is 50x50 = 2500; union is 5000 + 5000 - 2500 = 7500 -> IoU = 1/3.
        assert!((a.iou(&b) - (1.0 / 3.0)).abs() < 1e-12);
        assert!((a.iou(&a) - 1.0).abs() < 1e-12);

        let disjoint = Rect::new(200, 200, 10, 10);
        assert!(!a.intersects(&disjoint));
        assert_eq!(a.iou(&disjoint), 0.0);
    }

    #[test]
    fn types_json_round_trip() {
        let win = WindowInfo {
            id: 0x0040_0007,
            pid: 4242,
            title: "TALON Terminal — طرفية".to_string(),
            app_class: "Alacritty".to_string(),
            bounds: Rect::new(0, 0, 1280, 720),
            is_active: true,
            is_visible: true,
        };
        assert_eq!(WindowInfo::from_json(&win.to_json()).unwrap(), win);

        let tree = UiNode {
            som_id: 1,
            node_id: "root".into(),
            role: UiRole::Window,
            name: "Login".into(),
            value: None,
            bounds: Rect::new(0, 0, 400, 300),
            enabled: true,
            focused: true,
            sensitive: false,
            children: vec![UiNode {
                som_id: 2,
                node_id: "pw".into(),
                role: UiRole::PasswordField,
                name: "Password".into(),
                value: Some("hunter2".into()),
                bounds: Rect::new(20, 80, 200, 32),
                enabled: true,
                focused: false,
                sensitive: true,
                children: vec![],
            }],
        };
        assert_eq!(UiNode::from_json(&tree.to_json()).unwrap(), tree);
        let redacted = tree.redacted_clone();
        assert_eq!(
            redacted.find_by_som_id(2).unwrap().value.as_deref(),
            Some("[REDACTED]")
        );

        let som = SomBox {
            id: 7,
            bounds: Rect::new(12, 34, 80, 28),
            score: 0.95,
            kind: 1,
            label: Some("Submit".into()),
            role: Some(UiRole::Button),
        };
        assert_eq!(SomBox::from_json(&som.to_json()).unwrap(), som);

        let diff = FrameDiff {
            mad: 4.5,
            ssim: 0.91,
            changed_ratio: 0.125,
            diff_rect: Rect::new(5, 6, 40, 20),
        };
        assert_eq!(FrameDiff::from_json(&diff.to_json()).unwrap(), diff);

        let verdict = SafetyVerdict::require_confirmation(
            RiskLevel::High,
            "RULE-PAY-01",
            "Checkout button clicked",
            "tok_1234",
            vec!["Verify total amount before confirming".into()],
        );
        assert_eq!(SafetyVerdict::from_json(&verdict.to_json()).unwrap(), verdict);

        assert_eq!(
            MouseButton::from_json(&MouseButton::Right.to_json()).unwrap(),
            MouseButton::Right
        );
        assert_eq!(
            ScrollDirection::from_json(&ScrollDirection::Down.to_json()).unwrap(),
            ScrollDirection::Down
        );
    }

    #[test]
    fn frame_rgba_pixel_crop_hash_and_json() {
        let mut frame = FrameRgba::filled(16, 12, [10, 20, 30, 255]).unwrap();
        assert_eq!(frame.pixel_at(0, 0), Some([10, 20, 30, 255]));
        assert_eq!(frame.pixel_at(16, 0), None);
        assert!(frame.set_pixel(5, 4, [200, 100, 50, 255]));
        assert_eq!(frame.pixel_at(5, 4), Some([200, 100, 50, 255]));

        let cropped = frame.crop(Rect::new(4, 3, 4, 4)).unwrap();
        assert_eq!(cropped.width, 4);
        assert_eq!(cropped.height, 4);
        assert_eq!(cropped.pixel_at(1, 1), Some([200, 100, 50, 255]));
        assert_eq!(cropped.pixel_at(0, 0), Some([10, 20, 30, 255]));

        assert_eq!(frame.sha256_hex(), sha256_hex(&frame.data));
        let reparsed = FrameRgba::from_json(&frame.to_json()).unwrap();
        assert_eq!(reparsed, frame);
    }
}
