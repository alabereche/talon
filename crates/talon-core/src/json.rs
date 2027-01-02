//! Zero-dependency RFC 8259 JSON parser and deterministic serializer.

use std::collections::BTreeMap;
use std::fmt;

use crate::types::TalonError;

///// Maximum nesting depth permitted by the JSON parser and serializer (RFC 8259 DoS guard).
pub const MAX_JSON_DEPTH: usize = 128;

/// Maximum input document size in bytes accepted by [`JsonValue::parse`] (32 MiB DoS guard).
pub const MAX_JSON_BYTES: usize = 32 * 1024 * 1024;

/// Maximum total JSON values/entries permitted in a single parsed document (DoS guard).
pub const MAX_JSON_NODES: usize = 250_000;

/// Canonical JSON value representation with deterministic object key ordering (`BTreeMap`).
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl Drop for JsonValue {
    fn drop(&mut self) {
        if !matches!(self, JsonValue::Array(_) | JsonValue::Object(_)) {
            return;
        }
        let mut stack = Vec::new();
        match self {
            JsonValue::Array(arr) => stack.append(arr),
            JsonValue::Object(map) => {
                for (_, v) in std::mem::take(map) {
                    stack.push(v);
                }
            }
            _ => {}
        }
        while let Some(mut node) = stack.pop() {
            match &mut node {
                JsonValue::Array(arr) => stack.append(arr),
                JsonValue::Object(map) => {
                    for (_, v) in std::mem::take(map) {
                        stack.push(v);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Parses an RFC 8259 JSON document into a [`JsonValue`].
pub fn parse_json(input: &str) -> Result<JsonValue, TalonError> {
    JsonValue::parse(input)
}

impl JsonValue {
    /// Parses an RFC 8259 JSON string into a [`JsonValue`].
    pub fn parse(input: &str) -> Result<Self, TalonError> {
        if input.len() > MAX_JSON_BYTES {
            return Err(TalonError::JsonParse {
                message: format!(
                    "JSON document exceeds maximum size of {} bytes",
                    MAX_JSON_BYTES
                ),
                line: 1,
                col: 1,
            });
        }
        let mut parser = Parser::new(input);
        let value = parser.parse_value(0)?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(parser.err("unexpected trailing characters after JSON value"));
        }
        Ok(value)
    }

    /// Creates `JsonValue::Null`.
    pub fn null() -> Self {
        JsonValue::Null
    }

    /// Creates an empty JSON object.
    pub fn object() -> Self {
        JsonValue::Object(BTreeMap::new())
    }

    /// Creates a JSON object from an iterator of `(key, value)` pairs.
    pub fn obj<I, K>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, JsonValue)>,
        K: Into<String>,
    {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert(k.into(), v);
        }
        JsonValue::Object(map)
    }

    /// Creates a JSON array from an iterator of [`JsonValue`] items.
    pub fn arr<I>(items: I) -> Self
    where
        I: IntoIterator<Item = JsonValue>,
    {
        JsonValue::Array(items.into_iter().collect())
    }

    /// Inserts a key/value pair if `self` is an `Object`, returning any replaced value.
    pub fn insert(&mut self, key: impl Into<String>, value: JsonValue) -> Option<JsonValue> {
        if let JsonValue::Object(map) = self {
            map.insert(key.into(), value)
        } else {
            None
        }
    }

    /// Builder-style field insertion for `Object` values.
    pub fn with_field(mut self, key: impl Into<String>, value: JsonValue) -> Self {
        self.insert(key, value);
        self
    }

    /// Appends an element if `self` is an `Array`.
    pub fn push(&mut self, value: JsonValue) {
        if let JsonValue::Array(arr) = self {
            arr.push(value);
        }
    }

    /// Returns a reference to an object field by key.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(map) => map.get(key),
            _ => None,
        }
    }

    /// Returns a mutable reference to an object field by key.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut JsonValue> {
        match self {
            JsonValue::Object(map) => map.get_mut(key),
            _ => None,
        }
    }

    /// Returns an array element by index.
    pub fn get_index(&self, idx: usize) -> Option<&JsonValue> {
        match self {
            JsonValue::Array(arr) => arr.get(idx),
            _ => None,
        }
    }

    /// Returns `true` if the value is `JsonValue::Null`.
    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }

    /// Returns a string slice if `self` is `JsonValue::String`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns an `i64` if `self` is `JsonValue::Int` or a `JsonValue::Uint` within `i64::MAX`.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(n) => Some(*n),
            JsonValue::Uint(u) => i64::try_from(*u).ok(),
            _ => None,
        }
    }

    /// Returns a `u64` if `self` is a non-negative integer (`Int >= 0` or `Uint`).
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Int(n) if *n >= 0 => Some(*n as u64),
            JsonValue::Uint(u) => Some(*u),
            _ => None,
        }
    }

    /// Returns an `f64` if `self` is a JSON number (`Float`, `Int`, or `Uint`).
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Float(f) => Some(*f),
            JsonValue::Int(n) => Some(*n as f64),
            JsonValue::Uint(u) => Some(*u as f64),
            _ => None,
        }
    }

    /// Returns a `bool` if `self` is `JsonValue::Bool`.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns a slice of elements if `self` is `JsonValue::Array`.
    pub fn as_arr(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    /// Returns the backing `BTreeMap` if `self` is `JsonValue::Object`.
    pub fn as_obj(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Gets a string field from an object.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(JsonValue::as_str)
    }

    /// Gets an `i64` field from an object.
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(JsonValue::as_i64)
    }

    /// Gets a `u64` field from an object.
    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(JsonValue::as_u64)
    }

    /// Gets an `f64` field from an object (accepts both JSON integers and floats).
    pub fn get_f64(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(JsonValue::as_f64)
    }

    /// Gets a `bool` field from an object.
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(JsonValue::as_bool)
    }

    /// Gets an array field from an object.
    pub fn get_arr(&self, key: &str) -> Option<&[JsonValue]> {
        self.get(key).and_then(JsonValue::as_arr)
    }

    /// Gets an object field from an object.
    pub fn get_obj(&self, key: &str) -> Option<&BTreeMap<String, JsonValue>> {
        self.get(key).and_then(JsonValue::as_obj)
    }

    /// Serializes to deterministic compact RFC 8259 JSON (sorted object keys, no whitespace).
    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        self.write_compact(&mut out, 0);
        out
    }

    /// Serializes to deterministic pretty-printed RFC 8259 JSON (2-space indent).
    pub fn to_pretty_string(&self) -> String {
        self.to_pretty_string_indent(2)
    }

    /// Serializes to deterministic pretty-printed JSON with a custom indentation width.
    pub fn to_pretty_string_indent(&self, indent: usize) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, indent.min(16), 0);
        out
    }

    fn write_compact(&self, out: &mut String, depth: usize) {
        if depth > MAX_JSON_DEPTH {
            out.push_str("null");
            return;
        }
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(true) => out.push_str("true"),
            JsonValue::Bool(false) => out.push_str("false"),
            JsonValue::Int(n) => {
                use fmt::Write;
                let _ = write!(out, "{}", n);
            }
            JsonValue::Uint(u) => {
                use fmt::Write;
                let _ = write!(out, "{}", u);
            }
            JsonValue::Float(f) => write_json_float(*f, out),
            JsonValue::String(s) => write_escaped_string(s, out),
            JsonValue::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_compact(out, depth + 1);
                }
                out.push(']');
            }
            JsonValue::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_string(k, out);
                    out.push(':');
                    v.write_compact(out, depth + 1);
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, indent: usize, level: usize) {
        if level > MAX_JSON_DEPTH {
            out.push_str("null");
            return;
        }
        match self {
            JsonValue::Null
            | JsonValue::Bool(_)
            | JsonValue::Int(_)
            | JsonValue::Uint(_)
            | JsonValue::Float(_)
            | JsonValue::String(_) => self.write_compact(out, level),
            JsonValue::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                let child_pad = level.saturating_add(1).saturating_mul(indent);
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    push_spaces(out, child_pad);
                    item.write_pretty(out, indent, level + 1);
                }
                out.push('\n');
                push_spaces(out, level.saturating_mul(indent));
                out.push(']');
            }
            JsonValue::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let child_pad = level.saturating_add(1).saturating_mul(indent);
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    push_spaces(out, child_pad);
                    write_escaped_string(k, out);
                    out.push_str(": ");
                    v.write_pretty(out, indent, level + 1);
                }
                out.push('\n');
                push_spaces(out, level.saturating_mul(indent));
                out.push('}');
            }
        }
    }
}

impl fmt::Display for JsonValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_compact_string())
    }
}

impl From<bool> for JsonValue {
    fn from(v: bool) -> Self {
        JsonValue::Bool(v)
    }
}

impl From<i32> for JsonValue {
    fn from(v: i32) -> Self {
        JsonValue::Int(i64::from(v))
    }
}

impl From<i64> for JsonValue {
    fn from(v: i64) -> Self {
        JsonValue::Int(v)
    }
}

impl From<u32> for JsonValue {
    fn from(v: u32) -> Self {
        JsonValue::Int(i64::from(v))
    }
}

impl From<u64> for JsonValue {
    fn from(v: u64) -> Self {
        if v <= i64::MAX as u64 {
            JsonValue::Int(v as i64)
        } else {
            JsonValue::Uint(v)
        }
    }
}

impl From<usize> for JsonValue {
    fn from(v: usize) -> Self {
        JsonValue::from(v as u64)
    }
}

impl From<f32> for JsonValue {
    fn from(v: f32) -> Self {
        JsonValue::Float(f64::from(v))
    }
}

impl From<f64> for JsonValue {
    fn from(v: f64) -> Self {
        JsonValue::Float(v)
    }
}

impl From<&str> for JsonValue {
    fn from(v: &str) -> Self {
        JsonValue::String(v.to_string())
    }
}

impl From<String> for JsonValue {
    fn from(v: String) -> Self {
        JsonValue::String(v)
    }
}

impl From<Vec<JsonValue>> for JsonValue {
    fn from(v: Vec<JsonValue>) -> Self {
        JsonValue::Array(v)
    }
}

impl From<BTreeMap<String, JsonValue>> for JsonValue {
    fn from(v: BTreeMap<String, JsonValue>) -> Self {
        JsonValue::Object(v)
    }
}

impl<T: Into<JsonValue>> From<Option<T>> for JsonValue {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(inner) => inner.into(),
            None => JsonValue::Null,
        }
    }
}

fn push_spaces(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

fn write_json_float(f: f64, out: &mut String) {
    if !f.is_finite() {
        out.push_str("null");
        return;
    }
    let formatted = format!("{}", f);
    out.push_str(&formatted);
    if !formatted.contains('.') && !formatted.contains('e') && !formatted.contains('E') {
        out.push_str(".0");
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn format_byte(b: u8) -> String {
    if b.is_ascii_graphic() || b == b' ' {
        format!("'{}'", b as char)
    } else {
        format!("0x{:02X}", b)
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
            nodes: 0,
        }
    }

    fn count_node(&mut self) -> Result<(), TalonError> {
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(self.err(format!(
                "JSON document exceeds maximum of {} nodes",
                MAX_JSON_NODES
            )));
        }
        Ok(())
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else if (b & 0xC0) != 0x80 {
            // Advance column once per UTF-8 scalar value, not per continuation byte.
            self.col += 1;
        }
        Some(b)
    }

    fn err(&self, message: impl Into<String>) -> TalonError {
        TalonError::JsonParse {
            message: message.into(),
            line: self.line,
            col: self.col,
        }
    }

    fn err_at(&self, line: usize, col: usize, message: impl Into<String>) -> TalonError {
        TalonError::JsonParse {
            message: message.into(),
            line,
            col,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => {
                    self.bump();
                }
                _ => break,
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, TalonError> {
        self.count_node()?;
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| self.err("unexpected end of JSON input"))?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.err(format!("unexpected byte {}", format_byte(b)))),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, TalonError> {
        let start_line = self.line;
        let start_col = self.col;
        for &eb in expected {
            match self.bump() {
                Some(b) if b == eb => {}
                _ => {
                    return Err(self.err_at(
                        start_line,
                        start_col,
                        format!(
                            "invalid literal, expected '{}'",
                            std::str::from_utf8(expected).unwrap_or("?")
                        ),
                    ));
                }
            }
        }
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, TalonError> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.err(format!(
                "JSON nesting depth exceeds maximum of {}",
                MAX_JSON_DEPTH
            )));
        }
        self.bump(); // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(next_depth)?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                }
                Some(b']') => {
                    self.bump();
                    return Ok(JsonValue::Array(items));
                }
                Some(other) => {
                    return Err(self.err(format!(
                        "expected ',' or ']' in array, found {}",
                        format_byte(other)
                    )));
                }
                None => return Err(self.err("unterminated JSON array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, TalonError> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.err(format!(
                "JSON nesting depth exceeds maximum of {}",
                MAX_JSON_DEPTH
            )));
        }
        self.bump(); // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in JSON object"));
            }
            let key_line = self.line;
            let key_col = self.col;
            let key = self.parse_string()?;
            self.skip_ws();
            match self.peek() {
                Some(b':') => {
                    self.bump();
                }
                _ => return Err(self.err("expected ':' after object key")),
            }
            let value = self.parse_value(next_depth)?;
            if map.contains_key(&key) {
                return Err(self.err_at(
                    key_line,
                    key_col,
                    format!("duplicate JSON object key '{}'", key),
                ));
            }
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                }
                Some(b'}') => {
                    self.bump();
                    return Ok(JsonValue::Object(map));
                }
                Some(other) => {
                    return Err(self.err(format!(
                        "expected ',' or '}}' in object, found {}",
                        format_byte(other)
                    )));
                }
                None => return Err(self.err("unterminated JSON object")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, TalonError> {
        let open_line = self.line;
        let open_col = self.col;
        self.bump(); // opening '"'
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.bump();
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.bump(); // '\'
                    let esc_line = self.line;
                    let esc_col = self.col;
                    let esc = self
                        .bump()
                        .ok_or_else(|| self.err("unterminated escape sequence in string"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0C'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code1 = self.parse_hex4(esc_line, esc_col)?;
                            if (0xD800..=0xDBFF).contains(&code1) {
                                // Must be followed by \uXXXX low surrogate.
                                let sur_line = self.line;
                                let sur_col = self.col;
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err(self.err_at(
                                        sur_line,
                                        sur_col,
                                        "high UTF-16 surrogate must be followed by low surrogate escape",
                                    ));
                                }
                                let code2 = self.parse_hex4(sur_line, sur_col)?;
                                if !(0xDC00..=0xDFFF).contains(&code2) {
                                    return Err(self.err_at(
                                        sur_line,
                                        sur_col,
                                        format!(
                                            "invalid low UTF-16 surrogate \\u{:04x}",
                                            code2
                                        ),
                                    ));
                                }
                                let combined = 0x10000
                                    + (((u32::from(code1) - 0xD800) << 10)
                                        | (u32::from(code2) - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    self.err_at(
                                        esc_line,
                                        esc_col,
                                        "decoded surrogate pair is not a valid Unicode scalar",
                                    )
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code1) {
                                return Err(self.err_at(
                                    esc_line,
                                    esc_col,
                                    format!("unexpected lone low UTF-16 surrogate \\u{:04x}", code1),
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code1)).ok_or_else(|| {
                                    self.err_at(esc_line, esc_col, "invalid Unicode escape")
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(self.err_at(
                                esc_line,
                                esc_col,
                                format!("invalid escape character '\\{}'", other as char),
                            ));
                        }
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(self.err(format!(
                        "unescaped control character 0x{:02x} in JSON string",
                        b
                    )));
                }
                _ => {
                    self.bump();
                }
            }
        }
        Err(self.err_at(open_line, open_col, "unterminated JSON string"))
    }

    fn parse_hex4(&mut self, err_line: usize, err_col: usize) -> Result<u16, TalonError> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bump().ok_or_else(|| {
                self.err_at(err_line, err_col, "truncated \\uXXXX escape sequence")
            })?;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(self.err_at(
                        err_line,
                        err_col,
                        format!("invalid hex digit '{}' in \\uXXXX escape", b as char),
                    ));
                }
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, TalonError> {
        let start = self.pos;
        let start_line = self.line;
        let start_col = self.col;

        if self.peek() == Some(b'-') {
            self.bump();
        }

        match self.peek() {
            Some(b'0') => {
                self.bump();
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err_at(
                        start_line,
                        start_col,
                        "leading zeros are not allowed in JSON numbers",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.bump();
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.bump();
                }
            }
            _ => {
                return Err(self.err_at(start_line, start_col, "invalid JSON number"));
            }
        }

        let mut is_float = false;

        if self.peek() == Some(b'.') {
            is_float = true;
            self.bump();
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }

        let slice = &self.src[start..self.pos];
        if !is_float {
            if let Ok(i) = slice.parse::<i64>() {
                return Ok(JsonValue::Int(i));
            }
            if !slice.starts_with('-') {
                if let Ok(u) = slice.parse::<u64>() {
                    return Ok(JsonValue::Uint(u));
                }
            }
        }

        let f = slice
            .parse::<f64>()
            .map_err(|_| self.err_at(start_line, start_col, "invalid floating-point number"))?;
        if !f.is_finite() {
            return Err(self.err_at(start_line, start_col, "JSON number overflowed f64"));
        }
        Ok(JsonValue::Float(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_primitives_and_nested_structures() {
        let raw = r#"
        {
            "null_v": null,
            "bool_t": true,
            "bool_f": false,
            "int_neg": -42,
            "int_max": 9223372036854775807,
            "float_sci": 1.25e-3,
            "arabic": "مرحبا بالعالم",
            "arr": [1, "two", {"three": 3.0}, []]
        }
        "#;
        let v = JsonValue::parse(raw).expect("parse nested");
        assert!(v.get("null_v").unwrap().is_null());
        assert_eq!(v.get_bool("bool_t"), Some(true));
        assert_eq!(v.get_bool("bool_f"), Some(false));
        assert_eq!(v.get_i64("int_neg"), Some(-42));
        assert_eq!(v.get_i64("int_max"), Some(i64::MAX));
        assert!((v.get_f64("float_sci").unwrap() - 0.00125).abs() < 1e-12);
        assert_eq!(v.get_str("arabic"), Some("مرحبا بالعالم"));
        assert_eq!(v.get_arr("arr").unwrap().len(), 4);
    }

    #[test]
    fn decodes_utf16_surrogate_pairs_and_escapes() {
        let raw = r#""\uD83D\uDE80 \u0645\u0631\u062D\u0628\u0627 \"\\\/\b\f\n\r\t""#;
        let v = JsonValue::parse(raw).expect("parse surrogate");
        assert_eq!(
            v.as_str(),
            Some("🚀 مرحبا \"\\/\x08\x0C\n\r\t")
        );

        // Round-trip via compact serialization.
        let compact = v.to_compact_string();
        let reparsed = JsonValue::parse(&compact).expect("reparse");
        assert_eq!(v, reparsed);
    }

    #[test]
    fn rejects_invalid_surrogates_and_rfc8259_violations() {
        // Lone high surrogate
        assert!(JsonValue::parse(r#""\uD83D""#).is_err());
        // High surrogate followed by non-low surrogate
        assert!(JsonValue::parse(r#""\uD83D\u0041""#).is_err());
        // Lone low surrogate
        assert!(JsonValue::parse(r#""\uDE80""#).is_err());
        // Leading zero
        assert!(JsonValue::parse("01").is_err());
        assert!(JsonValue::parse("-01").is_err());
        // Leading plus
        assert!(JsonValue::parse("+1").is_err());
        // Trailing comma
        assert!(JsonValue::parse("[1, 2,]").is_err());
        assert!(JsonValue::parse(r#"{"a": 1,}"#).is_err());
        // Unescaped control char
        assert!(JsonValue::parse("\"hello\nworld\"").is_err());
        // Trailing garbage
        assert!(JsonValue::parse("true false").is_err());
    }

    #[test]
    fn enforces_max_nesting_depth_128() {
        let ok = format!("{}{}", "[".repeat(MAX_JSON_DEPTH), "]".repeat(MAX_JSON_DEPTH));
        assert!(JsonValue::parse(&ok).is_ok());

        let too_deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        let err = JsonValue::parse(&too_deep).unwrap_err();
        match err {
            TalonError::JsonParse { message, line, col } => {
                assert!(message.contains("depth"));
                assert_eq!(line, 1);
                assert_eq!(col, MAX_JSON_DEPTH + 1);
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn reports_accurate_line_and_column_on_error() {
        let raw = "{\n  \"ok\": 1,\n  \"bad\": truX\n}";
        let err = JsonValue::parse(raw).unwrap_err();
        match err {
            TalonError::JsonParse { line, col, .. } => {
                assert_eq!(line, 3);
                assert_eq!(col, 10);
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn deterministic_key_order_and_pretty_print() {
        let mut obj = JsonValue::obj([
            ("z", JsonValue::from(1)),
            ("a", JsonValue::from("first")),
        ]);
        obj.insert("m", JsonValue::arr([JsonValue::from(true), JsonValue::null()]));
        assert_eq!(
            obj.to_compact_string(),
            r#"{"a":"first","m":[true,null],"z":1}"#
        );

        let pretty = obj.to_pretty_string();
        assert!(pretty.contains('\n'));
        assert_eq!(JsonValue::parse(&pretty).unwrap(), obj);
    }

    #[test]
    fn float_round_trip_and_non_finite_handling() {
        assert_eq!(JsonValue::Float(1.0).to_compact_string(), "1.0");
        assert_eq!(JsonValue::Float(f64::NAN).to_compact_string(), "null");
        assert_eq!(JsonValue::Float(f64::INFINITY).to_compact_string(), "null");
    }
}
