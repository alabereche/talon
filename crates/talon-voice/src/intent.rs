//! Bilingual Arabic + English Voice-to-MCP Intent Compiler.
//!
//! Features:
//! - Arabic orthographic normalization (strips tashkeel/diacritics & tatweel, unifies alef
//!   `أ/إ/آ/ٱ -> ا`, taa marbuta `ة -> ه`, alif maqsura `ى -> ي`, Arabic-Indic digits `٠-٩ -> 0-9`)
//! - Highest-priority instant vocal Emergency Kill-Switch detector (`is_emergency_stop`)
//! - Compound multi-step command splitting on Arabic (`ثم`, `وبعدها`, `بعد ذلك`) and English
//!   (`and then`, `then`) connectors while preserving original payload text casing & Unicode
//! - Deterministic compilation to structured MCP `PlannedToolCall` steps with fallback to
//!   `VoiceIntent::DelegateToAgent` for complex free-form natural language requests

use std::collections::BTreeMap;
use std::fmt;

/// Detected language of a spoken utterance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Arabic,
    English,
    Mixed,
    Unknown,
}

impl Language {
    /// Returns the short canonical BCP-47 / identifier string.
    pub fn as_str(self) -> &'static str {
        match self {
            Language::Arabic => "ar",
            Language::English => "en",
            Language::Mixed => "ar-en",
            Language::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lightweight zero-dependency JSON value used for MCP tool call arguments.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonArg {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<JsonArg>),
}

impl JsonArg {
    /// Formats this argument value as compact RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        match self {
            JsonArg::Null => "null".to_string(),
            JsonArg::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            JsonArg::Int(v) => v.to_string(),
            JsonArg::Float(v) => {
                if v.is_finite() {
                    format!("{v}")
                } else {
                    "0".to_string()
                }
            }
            JsonArg::String(s) => format!("\"{}\"", json_escape(s)),
            JsonArg::Array(items) => {
                let mut out = String::from("[");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&item.to_json());
                }
                out.push(']');
                out
            }
        }
    }
}

/// High-level semantic intent compiled from a spoken clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceIntent {
    /// Highest-priority safety kill-switch halting all active desktop automation immediately.
    EmergencyStop,
    /// Launch or focus a desktop application.
    LaunchApp { app: String },
    /// Click (or double-click) a named UI element label.
    ClickTarget { target: String, double_click: bool },
    /// Click (or double-click) a Set-of-Mark numbered overlay box ID.
    ClickSomId { som_id: u32, double_click: bool },
    /// Type literal Unicode text into the focused input.
    TypeText { text: String },
    /// Press a single named keyboard key (e.g. `Return`, `Escape`, `Tab`).
    PressKey { key: String },
    /// Trigger a keyboard shortcut chord (e.g. `["ctrl", "c"]`).
    Hotkey { keys: Vec<String> },
    /// Scroll the active viewport.
    Scroll { direction: String, amount: i32 },
    /// Switch to the next window or a named target window.
    SwitchWindow { target: Option<String> },
    /// Close the currently active window.
    CloseWindow,
    /// Read and analyze the current screen / accessibility tree / SoM overlays.
    InspectScreen,
    /// Capture an annotated desktop screenshot.
    Screenshot,
    /// Verify the tamper-evident SHA-256 audit ledger.
    VerifyAudit,
    /// Free-form complex instruction delegated directly to the Antigravity LLM agent via MCP.
    DelegateToAgent { instruction: String },
}

impl VoiceIntent {
    /// Canonical string kind tag for JSON output.
    pub fn kind_name(&self) -> &'static str {
        match self {
            VoiceIntent::EmergencyStop => "emergency_stop",
            VoiceIntent::LaunchApp { .. } => "launch_app",
            VoiceIntent::ClickTarget { .. } => "click_target",
            VoiceIntent::ClickSomId { .. } => "click_som_id",
            VoiceIntent::TypeText { .. } => "type_text",
            VoiceIntent::PressKey { .. } => "press_key",
            VoiceIntent::Hotkey { .. } => "hotkey",
            VoiceIntent::Scroll { .. } => "scroll",
            VoiceIntent::SwitchWindow { .. } => "switch_window",
            VoiceIntent::CloseWindow => "close_window",
            VoiceIntent::InspectScreen => "inspect_screen",
            VoiceIntent::Screenshot => "screenshot",
            VoiceIntent::VerifyAudit => "verify_audit",
            VoiceIntent::DelegateToAgent { .. } => "delegate_to_agent",
        }
    }
}

/// A single ordered MCP tool invocation emitted by the voice compiler.
#[derive(Debug, Clone, PartialEq)]
pub struct PlannedToolCall {
    pub step_index: usize,
    pub tool: String,
    pub arguments: BTreeMap<String, JsonArg>,
    pub intent: VoiceIntent,
    pub confidence: f32,
    pub description: String,
}

impl PlannedToolCall {
    /// Serializes this planned tool call to compact RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let mut args_json = String::from("{");
        for (i, (k, v)) in self.arguments.iter().enumerate() {
            if i > 0 {
                args_json.push(',');
            }
            args_json.push('"');
            args_json.push_str(&json_escape(k));
            args_json.push_str("\":");
            args_json.push_str(&v.to_json());
        }
        args_json.push('}');

        format!(
            "{{\"step_index\":{},\"tool\":\"{}\",\"intent\":\"{}\",\"confidence\":{:.2},\"description\":\"{}\",\"arguments\":{}}}",
            self.step_index,
            json_escape(&self.tool),
            self.intent.kind_name(),
            self.confidence,
            json_escape(&self.description),
            args_json
        )
    }
}

/// Complete compiled execution plan for a spoken Arabic, English, or mixed utterance.
#[derive(Debug, Clone, PartialEq)]
pub struct VoiceCommandPlan {
    pub raw_text: String,
    pub normalized_text: String,
    pub language: Language,
    pub is_emergency_stop: bool,
    pub confidence: f32,
    pub steps: Vec<PlannedToolCall>,
}

impl VoiceCommandPlan {
    /// Serializes the full `VoiceCommandPlan` to compact RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let mut steps_json = String::from("[");
        for (i, step) in self.steps.iter().enumerate() {
            if i > 0 {
                steps_json.push(',');
            }
            steps_json.push_str(&step.to_json());
        }
        steps_json.push(']');

        format!(
            "{{\"raw_text\":\"{}\",\"normalized_text\":\"{}\",\"language\":\"{}\",\"is_emergency_stop\":{},\"confidence\":{:.2},\"steps\":{}}}",
            json_escape(&self.raw_text),
            json_escape(&self.normalized_text),
            self.language.as_str(),
            if self.is_emergency_stop {
                "true"
            } else {
                "false"
            },
            self.confidence,
            steps_json
        )
    }
}

// ---------------------------------------------------------------------------
// Text Normalization & Language Detection
// ---------------------------------------------------------------------------

/// Normalizes Arabic orthography for deterministic intent matching:
/// - Strips tashkeel/diacritics (`U+064B..=U+065F`, `U+0670`, `U+0610..=U+061A`, `U+06D6..=U+06ED`)
/// - Strips tatweel/kashida (`U+0640`), soft hyphen (`U+00AD`), Arabic Letter Mark (`U+061C`),
///   zero-width & BiDi directional controls (`U+200B..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`, `U+FEFF`)
/// - Unifies alef variants (`أ`, `إ`, `آ`, `ٱ` -> `ا`), taa marbuta (`ة` -> `ه`),
///   alif maqsura & hamza-on-ya (`ى`, `ئ` -> `ي`), and hamza-on-waw (`ؤ` -> `و`)
/// - Maps Arabic-Indic (`٠-٩`) and Extended Arabic-Indic (`۰-۹`) digits to ASCII `0-9`
pub fn normalize_arabic(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            // Tashkeel, Quranic marks, tatweel, soft hyphen, ALM, zero-width & BiDi controls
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
            | '\u{FEFF}' => continue,
            // Alef variants -> bare Alef
            'أ' | 'إ' | 'آ' | 'ٱ' => out.push('ا'),
            // Taa marbuta -> Haa
            'ة' => out.push('ه'),
            // Alif maqsura and hamza-on-ya -> Yaa
            'ى' | 'ئ' => out.push('ي'),
            // Hamza-on-waw -> Waw
            'ؤ' => out.push('و'),
            // Arabic-Indic digits -> ASCII
            '٠'..='٩' => {
                let d = (ch as u32) - ('٠' as u32);
                out.push(char::from(b'0' + d as u8));
            }
            // Extended Arabic-Indic (Persian/Urdu) digits -> ASCII
            '۰'..='۹' => {
                let d = (ch as u32) - ('۰' as u32);
                out.push(char::from(b'0' + d as u8));
            }
            // Normalize Arabic comma/semicolon/question mark spacing-friendly equivalents
            '،' => out.push(','),
            '؛' => out.push(';'),
            '؟' => out.push('?'),
            other => out.push(other),
        }
    }
    out
}

/// Normalizes both Arabic and English text: applies [`normalize_arabic`], lowercases,
/// and collapses consecutive whitespace.
pub fn normalize_text(input: &str) -> String {
    let ar_norm = normalize_arabic(input).to_lowercase();
    let mut out = String::with_capacity(ar_norm.len());
    let mut prev_space = true;
    for ch in ar_norm.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Detects whether an utterance is Arabic, English, Mixed, or Unknown.
pub fn detect_language(input: &str) -> Language {
    let mut ar_count = 0usize;
    let mut en_count = 0usize;
    for ch in input.chars() {
        if ('\u{0600}'..='\u{06FF}').contains(&ch) || ('\u{0750}'..='\u{077F}').contains(&ch) {
            if !matches!(ch, '،' | '؛' | '؟' | '٠'..='٩' | '۰'..='۹') {
                ar_count += 1;
            }
        } else if ch.is_ascii_alphabetic() {
            en_count += 1;
        }
    }
    match (ar_count > 0, en_count > 0) {
        (true, true) => Language::Mixed,
        (true, false) => Language::Arabic,
        (false, true) => Language::English,
        (false, false) => Language::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Instant Vocal Emergency Kill-Switch Detector
// ---------------------------------------------------------------------------

/// Instant highest-priority vocal emergency kill-switch detector.
///
/// Recognizes Arabic (`توقف`, `توقفي`, `قف`, `اوقف`, `إيقاف`, `الغاء`, `بس`, `وقف`,
/// `ستوب`, `طوارئ`, plus diacritized and BiDi/zero-width-wrapped variants) and English
/// (`stop`, `halt`, `abort`, `cancel now`, `kill switch`, `kill-switch`, `emergency stop`,
/// `freeze`) across whitespace, punctuation, and hyphen boundaries while avoiding substring
/// false positives like `"desktop"`, `"stopwatch"`, or `"بسيط"`.
pub fn is_emergency_stop(text: &str) -> bool {
    let norm = normalize_text(text);
    // Split on all non-alphanumeric separators (whitespace, commas, hyphens, underscores,
    // slashes, ASCII & Arabic punctuation) so attached forms like "توقف،افتح", "stop,wait",
    // and "kill-switch" tokenize cleanly on exact word boundaries.
    let tokens: Vec<&str> = norm
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return false;
    }

    const SINGLE_WORD_TRIGGERS: &[&str] = &[
        // Arabic (normalized: أ/إ/آ -> ا, ة -> ه, ى/ئ -> ي, ؤ -> و)
        "توقف",
        "توقفي",
        "توقفوا",
        "قف",
        "اوقف",
        "ايقاف",
        "الغاء",
        "بس",
        "وقف",
        "ستوب",
        "طواري",
        "الغي",
        // English
        "stop",
        "halt",
        "abort",
        "killswitch",
        "freeze",
    ];

    for &tok in &tokens {
        if SINGLE_WORD_TRIGGERS.contains(&tok) {
            return true;
        }
    }

    const TWO_WORD_TRIGGERS: &[(&str, &str)] = &[
        ("cancel", "now"),
        ("kill", "switch"),
        ("emergency", "stop"),
        ("stop", "now"),
        ("stop", "everything"),
        ("abort", "now"),
        ("halt", "now"),
        ("cancel", "all"),
        ("ايقاف", "طاري"),
        ("ايقاف", "فوري"),
        ("توقف", "فورا"),
        ("توقف", "الان"),
        ("اوقف", "الكل"),
    ];

    for pair in tokens.windows(2) {
        if TWO_WORD_TRIGGERS.contains(&(pair[0], pair[1])) {
            return true;
        }
    }

    false
}

// ---------------------------------------------------------------------------
// Voice Command Compiler
// ---------------------------------------------------------------------------

/// Compiles a natural spoken Arabic, English, or mixed instruction into a
/// structured [`VoiceCommandPlan`] of ordered MCP [`PlannedToolCall`] steps.
pub fn compile_voice_command(raw_text: &str) -> VoiceCommandPlan {
    let trimmed = raw_text.trim();
    let normalized = normalize_text(trimmed);
    let language = detect_language(trimmed);

    if trimmed.is_empty() {
        return VoiceCommandPlan {
            raw_text: String::new(),
            normalized_text: String::new(),
            language: Language::Unknown,
            is_emergency_stop: false,
            confidence: 0.0,
            steps: Vec::new(),
        };
    }

    // Split compound clauses first, protecting typing payloads from false splits unless the
    // token following a connector starts a recognized command clause.
    let clauses = split_compound_clauses(trimmed);

    // Priority 0: Instant vocal emergency kill-switch overrides ALL other intents,
    // EXCEPT when a clause is explicitly typing literal text (e.g. "type stop sign").
    let emergency_triggered = clauses.iter().any(|clause| {
        let norm_c = normalize_text(clause);
        let c_words: Vec<&str> = strip_edge_punct(&norm_c)
            .split_whitespace()
            .map(strip_edge_punct)
            .filter(|w| !w.is_empty())
            .collect();
        if parse_type_command(clause, &c_words).is_some() {
            return false;
        }
        is_emergency_stop(clause)
    });

    if emergency_triggered {
        let mut args = BTreeMap::new();
        args.insert("action".to_string(), JsonArg::String("trip".to_string()));
        args.insert(
            "reason".to_string(),
            JsonArg::String("vocal_kill_switch".to_string()),
        );
        args.insert("raw_text".to_string(), JsonArg::String(trimmed.to_string()));
        args.insert(
            "language".to_string(),
            JsonArg::String(language.as_str().to_string()),
        );

        let step = PlannedToolCall {
            step_index: 0,
            tool: "kill_switch".to_string(),
            arguments: args,
            intent: VoiceIntent::EmergencyStop,
            confidence: 1.0,
            description: "Immediate vocal emergency kill-switch triggered".to_string(),
        };

        return VoiceCommandPlan {
            raw_text: trimmed.to_string(),
            normalized_text: normalized,
            language,
            is_emergency_stop: true,
            confidence: 1.0,
            steps: vec![step],
        };
    }

    let mut steps = Vec::with_capacity(clauses.len());
    let mut conf_sum = 0.0f32;

    for (idx, clause_raw) in clauses.into_iter().enumerate() {
        let step = compile_single_clause(idx, &clause_raw);
        conf_sum += step.confidence;
        steps.push(step);
    }

    let avg_conf = if steps.is_empty() {
        0.0
    } else {
        conf_sum / (steps.len() as f32)
    };

    VoiceCommandPlan {
        raw_text: trimmed.to_string(),
        normalized_text: normalized,
        language,
        is_emergency_stop: false,
        confidence: avg_conf,
        steps,
    }
}

/// Returns `true` if `word` can open a standalone voice command clause (used to avoid splitting
/// literal text inside `type ...` on English `"then"` or Arabic `"ثم"`).
fn is_command_opener(word: &str) -> bool {
    matches!(
        word,
        // Emergency stop
        "توقف" | "توقفي" | "توقفوا" | "قف" | "اوقف" | "ايقاف" | "الغاء" | "بس" | "وقف" | "ستوب"
        | "طواري" | "الغي" | "stop" | "halt" | "abort" | "killswitch" | "freeze" | "cancel"
        | "kill" | "emergency"
        // Typing
        | "اكتب" | "ادخل" | "type" | "write" | "input" | "enter"
        // App launch
        | "افتح" | "شغل" | "ابدا" | "open" | "launch" | "start" | "run"
        // Click / press
        | "اضغط" | "انقر" | "نقر" | "نقرتين" | "دبل" | "اختر" | "click" | "double"
        | "double-click" | "doubleclick" | "tap" | "press" | "hit"
        // Hotkeys / window / scroll / inspect / audit
        | "انسخ" | "نسخ" | "الصق" | "لصق" | "قص" | "اقطع" | "احفظ" | "حفظ" | "تراجع" | "اعد"
        | "اعاده" | "حدد" | "تحديد" | "ابحث" | "اغلق" | "اقفل" | "سكر" | "بدل" | "انتقل"
        | "غير" | "انزل" | "مرر" | "اصعد" | "اطلع" | "اقرا" | "صف" | "افحص" | "شوف" | "خذ"
        | "التقط" | "صور" | "تصوير" | "تحقق" | "فحص"
        | "copy" | "paste" | "cut" | "save" | "undo" | "redo" | "select" | "find" | "close"
        | "new" | "refresh" | "reload" | "switch" | "next" | "alt" | "scroll" | "page"
        | "inspect" | "read" | "describe" | "analyze" | "screenshot" | "take" | "capture"
        | "screen" | "snap" | "verify" | "check" | "audit"
    )
}

/// Splits a compound utterance into ordered raw clauses on bilingual connectors:
/// `"ثم"`, `"وبعدها"`, `"بعدها"`, `"وبعد ذلك"`, `"بعد ذلك"`, `"and then"`, `"then"`.
fn split_compound_clauses(raw: &str) -> Vec<String> {
    struct SpanTok {
        start: usize,
        norm: String,
    }

    let mut toks = Vec::new();
    let mut in_tok = false;
    let mut tok_start = 0usize;
    for (byte_idx, ch) in raw.char_indices() {
        if ch.is_whitespace() {
            if in_tok {
                let slice = &raw[tok_start..byte_idx];
                let norm = strip_edge_punct(&normalize_text(slice)).to_string();
                toks.push(SpanTok {
                    start: tok_start,
                    norm,
                });
                in_tok = false;
            }
        } else if !in_tok {
            tok_start = byte_idx;
            in_tok = true;
        }
    }
    if in_tok {
        let slice = &raw[tok_start..raw.len()];
        let norm = strip_edge_punct(&normalize_text(slice)).to_string();
        toks.push(SpanTok {
            start: tok_start,
            norm,
        });
    }

    if toks.is_empty() {
        return Vec::new();
    }

    let mut clauses = Vec::new();
    let mut clause_byte_start = 0usize;
    let mut clause_first_tok = 0usize;
    let mut i = 0usize;
    while i < toks.len() {
        let connector_len = match_connector_at(&toks, i, |t| t.norm.as_str());
        if connector_len > 0 {
            let next_idx = i + connector_len;
            let in_type_clause = clause_first_tok < toks.len()
                && matches!(
                    toks[clause_first_tok].norm.as_str(),
                    "اكتب" | "type" | "write" | "input"
                );
            // If we are inside a `type ...` payload, only split when the connector is followed
            // by a recognized command opener (so "type if x then y" stays intact, while
            // "type cargo test then press enter" still chains cleanly).
            let should_split = if in_type_clause {
                next_idx < toks.len() && is_command_opener(&toks[next_idx].norm)
            } else {
                true
            };
            if should_split {
                let segment = clean_clause_edges(&raw[clause_byte_start..toks[i].start]);
                if !segment.is_empty() {
                    clauses.push(segment.to_string());
                }
                clause_byte_start = if next_idx < toks.len() {
                    toks[next_idx].start
                } else {
                    raw.len()
                };
                clause_first_tok = next_idx;
                i = next_idx;
                continue;
            }
        }
        i += 1;
    }

    if clause_byte_start < raw.len() {
        let tail = clean_clause_edges(&raw[clause_byte_start..]);
        if !tail.is_empty() {
            clauses.push(tail.to_string());
        }
    }

    if clauses.is_empty() {
        let cleaned = clean_clause_edges(raw);
        if !cleaned.is_empty() {
            clauses.push(cleaned.to_string());
        }
    }
    clauses
}

fn match_connector_at<T, F>(toks: &[T], idx: usize, norm_of: F) -> usize
where
    F: Fn(&T) -> &str,
{
    let t0 = norm_of(&toks[idx]);
    if idx + 2 < toks.len() {
        let t1 = norm_of(&toks[idx + 1]);
        let t2 = norm_of(&toks[idx + 2]);
        if t0 == "و" && t1 == "بعد" && t2 == "ذلك" {
            return 3;
        }
    }
    if idx + 1 < toks.len() {
        let t1 = norm_of(&toks[idx + 1]);
        if (t0 == "and" && t1 == "then")
            || (t0 == "و" && t1 == "بعدها")
            || (t0 == "وبعد" && t1 == "ذلك")
            || (t0 == "بعد" && t1 == "ذلك")
        {
            return 2;
        }
    }
    if matches!(t0, "then" | "ثم" | "وثم" | "وبعدها" | "بعدها") {
        return 1;
    }
    0
}

fn compile_single_clause(step_index: usize, raw_clause: &str) -> PlannedToolCall {
    let raw_clean = clean_clause_edges(raw_clause);
    let norm = normalize_text(raw_clean);
    let norm_clean = strip_edge_punct(&norm);
    let words: Vec<&str> = norm_clean
        .split_whitespace()
        .map(strip_edge_punct)
        .filter(|w| !w.is_empty())
        .collect();

    if words.is_empty() {
        return make_delegate(step_index, raw_clean, &norm);
    }

    // 1. Typing commands (matched first so typed payload isn't misinterpreted as commands).
    if let Some(text) = parse_type_command(raw_clean, &words) {
        let mut args = BTreeMap::new();
        args.insert("text".to_string(), JsonArg::String(text.clone()));
        return PlannedToolCall {
            step_index,
            tool: "keyboard_type".to_string(),
            arguments: args,
            intent: VoiceIntent::TypeText { text: text.clone() },
            confidence: 0.96,
            description: format!("Type text: \"{text}\""),
        };
    }

    // 2. Safety & Screen Inspection commands.
    if is_verify_audit(&words) {
        return PlannedToolCall {
            step_index,
            tool: "audit_verify".to_string(),
            arguments: BTreeMap::new(),
            intent: VoiceIntent::VerifyAudit,
            confidence: 0.97,
            description: "Verify cryptographic audit ledger integrity".to_string(),
        };
    }

    if is_screenshot(&words) {
        let mut args = BTreeMap::new();
        args.insert("som_overlay".to_string(), JsonArg::Bool(true));
        return PlannedToolCall {
            step_index,
            tool: "screen_capture".to_string(),
            arguments: args,
            intent: VoiceIntent::Screenshot,
            confidence: 0.97,
            description: "Capture annotated desktop screenshot".to_string(),
        };
    }

    if is_inspect_screen(&words) {
        let mut args = BTreeMap::new();
        args.insert("include_som_png".to_string(), JsonArg::Bool(true));
        return PlannedToolCall {
            step_index,
            tool: "desktop_inspect".to_string(),
            arguments: args,
            intent: VoiceIntent::InspectScreen,
            confidence: 0.96,
            description: "Inspect active screen and Set-of-Mark UI elements".to_string(),
        };
    }

    // 3. Window management, scrolling, and standard keyboard hotkeys.
    if is_close_window(&words) {
        let mut args = BTreeMap::new();
        args.insert(
            "keys".to_string(),
            JsonArg::Array(vec![
                JsonArg::String("alt".to_string()),
                JsonArg::String("F4".to_string()),
            ]),
        );
        return PlannedToolCall {
            step_index,
            tool: "keyboard_hotkey".to_string(),
            arguments: args,
            intent: VoiceIntent::CloseWindow,
            confidence: 0.96,
            description: "Close active window (Alt+F4)".to_string(),
        };
    }

    if let Some(target) = parse_switch_window(raw_clean, &words) {
        let mut args = BTreeMap::new();
        let (tool, desc) = match &target {
            Some(t) => {
                args.insert("title_contains".to_string(), JsonArg::String(t.clone()));
                ("window_focus", format!("Switch window to \"{t}\""))
            }
            None => {
                args.insert(
                    "keys".to_string(),
                    JsonArg::Array(vec![
                        JsonArg::String("alt".to_string()),
                        JsonArg::String("Tab".to_string()),
                    ]),
                );
                ("keyboard_hotkey", "Switch to next window (Alt+Tab)".to_string())
            }
        };
        return PlannedToolCall {
            step_index,
            tool: tool.to_string(),
            arguments: args,
            intent: VoiceIntent::SwitchWindow { target },
            confidence: 0.95,
            description: desc,
        };
    }

    if let Some((direction, amount)) = parse_scroll(&words) {
        let mut args = BTreeMap::new();
        args.insert("direction".to_string(), JsonArg::String(direction.clone()));
        args.insert("clicks".to_string(), JsonArg::Int(amount as i64));
        return PlannedToolCall {
            step_index,
            tool: "mouse_scroll".to_string(),
            arguments: args,
            intent: VoiceIntent::Scroll {
                direction: direction.clone(),
                amount,
            },
            confidence: 0.96,
            description: format!("Scroll {direction} by {amount}"),
        };
    }

    if let Some((keys, label)) = parse_hotkey(&words) {
        let mut args = BTreeMap::new();
        args.insert(
            "keys".to_string(),
            JsonArg::Array(keys.iter().cloned().map(JsonArg::String).collect()),
        );
        return PlannedToolCall {
            step_index,
            tool: "keyboard_hotkey".to_string(),
            arguments: args,
            intent: VoiceIntent::Hotkey { keys: keys.clone() },
            confidence: 0.97,
            description: format!("Trigger hotkey {label} ({})", keys.join("+")),
        };
    }

    // 4. App launching (`افتح المتصفح`, `open firefox`, `launch terminal`, ...).
    if let Some(app) = parse_launch_app(&words) {
        let mut args = BTreeMap::new();
        args.insert("command".to_string(), JsonArg::String(app.clone()));
        return PlannedToolCall {
            step_index,
            tool: "app_launch".to_string(),
            arguments: args,
            intent: VoiceIntent::LaunchApp { app: app.clone() },
            confidence: 0.95,
            description: format!("Launch application \"{app}\""),
        };
    }

    // 5. Key presses & UI clicking (Set-of-Mark numeric ID or text target).
    if let Some(step) = parse_click_or_key(step_index, raw_clean, &words) {
        return step;
    }

    // 6. Fallback: delegate complex free-form natural language to the calling LLM agent.
    make_delegate(step_index, raw_clean, &norm)
}

fn make_delegate(step_index: usize, raw_clean: &str, norm: &str) -> PlannedToolCall {
    let lang = detect_language(raw_clean);
    let mut args = BTreeMap::new();
    args.insert(
        "instruction".to_string(),
        JsonArg::String(raw_clean.to_string()),
    );
    args.insert("normalized".to_string(), JsonArg::String(norm.to_string()));
    args.insert(
        "language".to_string(),
        JsonArg::String(lang.as_str().to_string()),
    );
    PlannedToolCall {
        step_index,
        tool: "delegate_to_agent".to_string(),
        arguments: args,
        intent: VoiceIntent::DelegateToAgent {
            instruction: raw_clean.to_string(),
        },
        confidence: 0.65,
        description: format!("Delegate complex voice instruction to agent: \"{raw_clean}\""),
    }
}

// ---------------------------------------------------------------------------
// Command Category Parsers
// ---------------------------------------------------------------------------

fn parse_type_command(raw_clean: &str, words: &[&str]) -> Option<String> {
    let first = *words.first()?;
    let skip_tokens = if matches!(first, "اكتب" | "type" | "write" | "input") {
        if words.len() >= 3 && matches!((first, words[1]), ("اكتب", "النص") | ("type", "text")) {
            2
        } else {
            1
        }
    } else if words.len() >= 3
        && matches!((first, words[1]), ("enter", "text") | ("ادخل", "النص") | ("ادخل", "نص"))
    {
        2
    } else {
        return None;
    };

    let payload = slice_after_n_raw_tokens(raw_clean, skip_tokens)?;
    let unquoted = strip_matching_quotes(payload.trim());
    if unquoted.is_empty() {
        None
    } else {
        Some(unquoted.to_string())
    }
}

fn is_verify_audit(words: &[&str]) -> bool {
    let joined = words.join(" ");
    matches!(
        joined.as_str(),
        "verify audit"
            | "check audit"
            | "audit log"
            | "verify audit log"
            | "verify ledger"
            | "verify audit chain"
            | "check audit log"
            | "تحقق من السجل"
            | "فحص السجل"
            | "افحص السجل"
            | "تحقق من التدقيق"
            | "افحص التدقيق"
            | "سجل التدقيق"
    )
}

fn is_screenshot(words: &[&str]) -> bool {
    let joined = words.join(" ");
    matches!(
        joined.as_str(),
        "screenshot"
            | "take screenshot"
            | "take a screenshot"
            | "capture screen"
            | "screen capture"
            | "snap screen"
            | "خذ لقطه شاشه"
            | "لقطه شاشه"
            | "التقط الشاشه"
            | "صور الشاشه"
            | "تصوير الشاشه"
            | "خذ صوره للشاشه"
    )
}

fn is_inspect_screen(words: &[&str]) -> bool {
    let joined = words.join(" ");
    matches!(
        joined.as_str(),
        "inspect screen"
            | "read screen"
            | "describe screen"
            | "analyze screen"
            | "what is on screen"
            | "what is on the screen"
            | "whats on screen"
            | "whats on the screen"
            | "what's on screen"
            | "what's on the screen"
            | "look at screen"
            | "اقرا الشاشه"
            | "ماذا علي الشاشه"
            | "ما علي الشاشه"
            | "ايش علي الشاشه"
            | "وش علي الشاشه"
            | "صف الشاشه"
            | "افحص الشاشه"
            | "شوف الشاشه"
    )
}

fn is_close_window(words: &[&str]) -> bool {
    let joined = words.join(" ");
    matches!(
        joined.as_str(),
        "close window"
            | "close this window"
            | "close app"
            | "close application"
            | "اغلق النافذه"
            | "اقفل النافذه"
            | "سكر النافذه"
            | "اغلق التطبيق"
            | "اقفل التطبيق"
    )
}

fn parse_switch_window(raw_clean: &str, words: &[&str]) -> Option<Option<String>> {
    let joined = words.join(" ");
    if matches!(
        joined.as_str(),
        "switch window"
            | "next window"
            | "alt tab"
            | "switch windows"
            | "بدل النافذه"
            | "غير النافذه"
            | "النافذه التاليه"
            | "التبديل بين النوافذ"
    ) {
        return Some(None);
    }

    if words.len() >= 3 && words.len() <= 5 {
        if words[0] == "switch" && words[1] == "to" {
            let target = slice_after_n_raw_tokens(raw_clean, 2)?.trim();
            if !target.is_empty() {
                return Some(Some(target.to_string()));
            }
        }
        if matches!(words[0], "بدل" | "انتقل") && words[1] == "الي" {
            let target = slice_after_n_raw_tokens(raw_clean, 2)?.trim();
            if !target.is_empty() {
                return Some(Some(target.to_string()));
            }
        }
    }

    None
}

fn parse_scroll(words: &[&str]) -> Option<(String, i32)> {
    let joined = words.join(" ");
    match joined.as_str() {
        "scroll down" | "انزل للاسفل" | "انزل اسفل" | "انزل تحت" | "مرر للاسفل" | "انزل"
        | "للاسفل" => return Some(("down".to_string(), 5)),
        "page down" | "الصفحه التاليه" => return Some(("down".to_string(), 10)),
        "scroll up" | "اصعد للاعلي" | "اصعد اعلي" | "اطلع فوق" | "مرر للاعلي" | "اصعد"
        | "للاعلي" => return Some(("up".to_string(), 5)),
        "page up" | "الصفحه السابقه" => return Some(("up".to_string(), 10)),
        "scroll left" | "مرر لليسار" => return Some(("left".to_string(), 5)),
        "scroll right" | "مرر لليمين" => return Some(("right".to_string(), 5)),
        _ => {}
    }

    // Handle parameterized scroll like "scroll down 3" or "انزل للاسفل 3"
    if words.len() == 3 {
        if let Ok(n) = words[2].parse::<i32>() {
            let amount = n.clamp(1, 50);
            if words[0] == "scroll" && matches!(words[1], "up" | "down" | "left" | "right") {
                return Some((words[1].to_string(), amount));
            }
            if matches!(words[0], "انزل" | "مرر") && matches!(words[1], "للاسفل" | "تحت") {
                return Some(("down".to_string(), amount));
            }
            if matches!(words[0], "اصعد" | "اطلع" | "مرر") && matches!(words[1], "للاعلي" | "فوق")
            {
                return Some(("up".to_string(), amount));
            }
        }
    }

    None
}

fn parse_hotkey(words: &[&str]) -> Option<(Vec<String>, &'static str)> {
    let joined = words.join(" ");
    let (keys, label): (&[&str], &'static str) = match joined.as_str() {
        "copy" | "copy that" | "copy selection" | "انسخ" | "نسخ" => (&["ctrl", "c"], "copy"),
        "paste" | "paste here" | "الصق" | "لصق" => (&["ctrl", "v"], "paste"),
        "cut" | "قص" | "اقطع" => (&["ctrl", "x"], "cut"),
        "save" | "save file" | "save document" | "احفظ" | "حفظ" | "احفظ الملف" => {
            (&["ctrl", "s"], "save")
        }
        "undo" | "undo that" | "تراجع" => (&["ctrl", "z"], "undo"),
        "redo" | "اعد" | "اعاده" => (&["ctrl", "shift", "z"], "redo"),
        "select all" | "حدد الكل" | "تحديد الكل" => (&["ctrl", "a"], "select_all"),
        "find" | "search page" | "ابحث" => (&["ctrl", "f"], "find"),
        "close tab" | "اغلق التبويب" | "اقفل التبويب" => (&["ctrl", "w"], "close_tab"),
        "new tab" | "تبويب جديد" => (&["ctrl", "t"], "new_tab"),
        "refresh" | "reload" | "حدث الصفحه" | "اعاده تحميل" => (&["ctrl", "r"], "refresh"),
        _ => return None,
    };
    Some((keys.iter().map(|s| (*s).to_string()).collect(), label))
}

fn parse_launch_app(words: &[&str]) -> Option<String> {
    if words.len() < 2 || words.len() > 4 {
        return None;
    }
    let verb = words[0];
    if !matches!(verb, "open" | "launch" | "start" | "run" | "افتح" | "شغل" | "ابدا") {
        return None;
    }
    // Avoid hijacking multi-clause/conjunction requests like "open email and reply".
    if words[1..].contains(&"and") || words[1..].contains(&"و") {
        return None;
    }

    let mut rest = &words[1..];
    if rest.len() >= 2 && matches!(rest[0], "the" | "app" | "application" | "برنامج" | "تطبيق") {
        rest = &rest[1..];
    }

    let joined = rest.join(" ");
    let canonical = match joined.as_str() {
        "المتصفح" | "متصفح" | "browser" | "web browser" => "browser",
        "فايرفوكس" | "firefox" => "firefox",
        "كروم" | "جوجل كروم" | "chrome" | "chromium" => "chrome",
        "الطرفيه" | "طرفيه" | "تيرمنال" | "التيرمنال" | "سطر الاوامر" | "terminal" | "console"
        | "shell" => "terminal",
        "الملفات" | "مدير الملفات" | "files" | "file manager" | "nautilus" => "files",
        "الحاسبه" | "الاله الحاسبه" | "اله حاسبه" | "calculator" | "calc" => "calculator",
        "الاعدادات" | "settings" => "settings",
        "المفكره" | "المحرر" | "editor" | "notepad" | "text editor" => "editor",
        "كود" | "في اس كود" | "vscode" | "vs code" | "code" => "code",
        "البريد" | "الايميل" | "mail" | "email" => "mail",
        "التقويم" | "calendar" => "calendar",
        other => other,
    };

    Some(canonical.to_string())
}

fn parse_click_or_key(
    step_index: usize,
    raw_clean: &str,
    words: &[&str],
) -> Option<PlannedToolCall> {
    if words.len() < 2 {
        return None;
    }

    // Detect double-click vs single-click/press and how many prefix verb tokens to consume.
    let (double_click, is_press_verb, mut consumed) = if words.len() >= 3
        && ((words[0] == "double" && words[1] == "click")
            || (matches!(words[0], "اضغط" | "انقر" | "نقر") && words[1] == "مرتين")
            || (words[0] == "دبل" && words[1] == "كليك"))
    {
        (true, false, 2usize)
    } else if matches!(words[0], "double-click" | "doubleclick" | "نقرتين") {
        (true, false, 1usize)
    } else if matches!(words[0], "click" | "tap")
        || (words[0] == "اختر" && words.len() >= 3 && words[1] == "رقم")
    {
        (false, false, 1usize)
    } else if matches!(words[0], "press" | "hit" | "اضغط" | "انقر" | "نقر") {
        (false, true, 1usize)
    } else {
        return None;
    };

    // Check keyboard key press first (only for single press/click verbs like "اضغط Enter" / "press enter").
    if !double_click && is_press_verb {
        let mut key_slice = &words[consumed..];
        if key_slice.len() >= 2 && matches!(key_slice[0], "key" | "the" | "مفتاح" | "زر") {
            key_slice = &key_slice[1..];
        }
        if key_slice.len() == 1 {
            if let Some(keysym) = match_keyboard_key(key_slice[0]) {
                let mut args = BTreeMap::new();
                args.insert(
                    "keys".to_string(),
                    JsonArg::Array(vec![JsonArg::String(keysym.to_string())]),
                );
                return Some(PlannedToolCall {
                    step_index,
                    tool: "keyboard_hotkey".to_string(),
                    arguments: args,
                    intent: VoiceIntent::PressKey {
                        key: keysym.to_string(),
                    },
                    confidence: 0.96,
                    description: format!("Press keyboard key {keysym}"),
                });
            }
        }
    }

    // Consume optional prepositions (`على`/`علي`, `on`, `the`).
    while consumed < words.len() && matches!(words[consumed], "علي" | "في" | "on" | "the") {
        consumed += 1;
    }
    if consumed >= words.len() {
        return None;
    }

    // Check Set-of-Mark numeric ID targeting (`رقم 5`, `#12`, `number 12`, `id 12`, `12`).
    let rest_norm = &words[consumed..];
    if let Some(som_id) = parse_som_id_tokens(rest_norm) {
        let mut args = BTreeMap::new();
        args.insert("som_id".to_string(), JsonArg::Int(som_id as i64));
        args.insert("double_click".to_string(), JsonArg::Bool(double_click));
        return Some(PlannedToolCall {
            step_index,
            tool: "click_element".to_string(),
            arguments: args,
            intent: VoiceIntent::ClickSomId {
                som_id,
                double_click,
            },
            confidence: 0.97,
            description: format!(
                "{} Set-of-Mark element #{som_id}",
                if double_click { "Double-click" } else { "Click" }
            ),
        });
    }

    // Consume optional UI widget noun wrappers (`زر`, `ايقونه`, `خيار`, `button`).
    if consumed + 1 < words.len()
        && matches!(
            words[consumed],
            "زر" | "ايقونه" | "خيار" | "رابط" | "button" | "icon"
        )
    {
        consumed += 1;
    }

    let raw_target = slice_after_n_raw_tokens(raw_clean, consumed)?;
    let mut target_clean = clean_clause_edges(raw_target).to_string();

    // Strip trailing English generic widget word like " button" if target has multiple words.
    let lower_target = target_clean.to_lowercase();
    for suffix in [" button", " icon", " link"] {
        if lower_target.ends_with(suffix) && target_clean.len() > suffix.len() {
            let new_len = target_clean.len() - suffix.len();
            target_clean.truncate(new_len);
            target_clean = target_clean.trim().to_string();
            break;
        }
    }

    if target_clean.is_empty() {
        return None;
    }

    let mut args = BTreeMap::new();
    args.insert("query".to_string(), JsonArg::String(target_clean.clone()));
    args.insert("double_click".to_string(), JsonArg::Bool(double_click));

    Some(PlannedToolCall {
        step_index,
        tool: "click_element".to_string(),
        arguments: args,
        intent: VoiceIntent::ClickTarget {
            target: target_clean.clone(),
            double_click,
        },
        confidence: 0.93,
        description: format!(
            "{} UI target \"{target_clean}\"",
            if double_click { "Double-click" } else { "Click" }
        ),
    })
}

fn match_keyboard_key(norm_tok: &str) -> Option<&'static str> {
    match norm_tok {
        "enter" | "return" | "انتر" | "ادخال" | "الادخال" => Some("Return"),
        "escape" | "esc" | "هروب" | "الهروب" | "سكيب" => Some("Escape"),
        "tab" | "تاب" | "التاب" => Some("Tab"),
        "space" | "spacebar" | "مسافه" | "المسافه" => Some("space"),
        "backspace" | "مسح" | "المسح" => Some("BackSpace"),
        "delete" | "del" | "حذف" | "الحذف" => Some("Delete"),
        "home" => Some("Home"),
        "end" => Some("End"),
        "f1" => Some("F1"),
        "f2" => Some("F2"),
        "f3" => Some("F3"),
        "f4" => Some("F4"),
        "f5" => Some("F5"),
        "f6" => Some("F6"),
        "f7" => Some("F7"),
        "f8" => Some("F8"),
        "f9" => Some("F9"),
        "f10" => Some("F10"),
        "f11" => Some("F11"),
        "f12" => Some("F12"),
        _ => None,
    }
}

fn parse_som_id_tokens(tokens: &[&str]) -> Option<u32> {
    if tokens.is_empty() || tokens.len() > 2 {
        return None;
    }
    if tokens.len() == 1 {
        let s = tokens[0].strip_prefix('#').unwrap_or(tokens[0]);
        return s.parse::<u32>().ok().filter(|&id| id > 0);
    }
    if matches!(
        tokens[0],
        "رقم" | "عنصر" | "العنصر" | "الرقم" | "number" | "no" | "id" | "element" | "box" | "item" | "mark"
    ) {
        let s = tokens[1].strip_prefix('#').unwrap_or(tokens[1]);
        return s.parse::<u32>().ok().filter(|&id| id > 0);
    }
    None
}

// ---------------------------------------------------------------------------
// String & JSON Helpers
// ---------------------------------------------------------------------------

fn strip_edge_punct(s: &str) -> &str {
    s.trim_matches(|c: char| {
        matches!(
            c,
            '!' | '?' | '؟' | '.' | ',' | '،' | ';' | '؛' | ':' | '"' | '\'' | '(' | ')' | '[' | ']'
        )
    })
}

fn clean_clause_edges(s: &str) -> &str {
    s.trim().trim_matches(|c: char| {
        matches!(c, ',' | '،' | ';' | '؛' | '.' | '!' | '?' | '؟')
    }).trim()
}

fn strip_matching_quotes(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Returns the raw substring of `s` immediately following the first `n` whitespace-separated tokens.
fn slice_after_n_raw_tokens(s: &str, n: usize) -> Option<&str> {
    if n == 0 {
        return Some(s.trim());
    }
    let mut seen = 0usize;
    let mut in_tok = false;
    let mut end_of_nth = None;

    for (idx, ch) in s.char_indices() {
        if ch.is_whitespace() {
            if in_tok {
                in_tok = false;
                seen += 1;
                if seen == n {
                    end_of_nth = Some(idx);
                    break;
                }
            }
        } else if !in_tok {
            in_tok = true;
        }
    }

    let cut = end_of_nth?;
    let rem = s[cut..].trim();
    if rem.is_empty() { None } else { Some(rem) }
}

/// Escapes a UTF-8 string for inclusion inside an RFC 8259 JSON string literal.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arabic_normalization_strips_diacritics_and_unifies_letters_and_digits() {
        assert_eq!(normalize_arabic("تَوَقَّف"), "توقف");
        assert_eq!(normalize_arabic("أَوْقِف"), "اوقف");
        assert_eq!(normalize_arabic("إِلْغَاء"), "الغاء");
        assert_eq!(normalize_arabic("آلَة حَاسِبَة"), "اله حاسبه");
        assert_eq!(normalize_arabic("انقر على زر الإرسال"), "انقر علي زر الارسال");
        assert_eq!(normalize_arabic("انزل للأسفل"), "انزل للاسفل");
        assert_eq!(normalize_arabic("اصعد للأعلى"), "اصعد للاعلي");
        assert_eq!(normalize_arabic("اضغط رقم ٥"), "اضغط رقم 5");
        assert_eq!(normalize_arabic("تـطـويـل"), "تطويل");
    }

    #[test]
    fn emergency_stop_detects_all_arabic_and_english_kill_switches_without_false_positives() {
        let triggers = [
            "توقف",
            "تَوَقَّف!",
            "قف",
            "قِف!",
            "اوقف",
            "أَوْقِف الآن",
            "الغاء",
            "إِلْغَاء!",
            "بس",
            "stop",
            "STOP!!!",
            "halt",
            "abort",
            "cancel now",
            "kill switch",
            "please emergency stop right now",
            // Compound utterance containing stop MUST still trigger immediate emergency stop!
            "افتح المتصفح ثم توقف",
        ];
        for phrase in triggers {
            assert!(
                is_emergency_stop(phrase),
                "expected emergency stop for '{phrase}'"
            );
            let plan = compile_voice_command(phrase);
            assert!(plan.is_emergency_stop);
            assert_eq!(plan.steps.len(), 1);
            assert_eq!(plan.steps[0].intent, VoiceIntent::EmergencyStop);
            assert_eq!(plan.steps[0].tool, "kill_switch");
            assert!((plan.confidence - 1.0).abs() < 1e-6);
        }

        // Benign words that contain substrings like "stop" or "بس" must NOT false-trigger.
        let safe_phrases = [
            "open desktop folder",
            "click stopwatch",
            "اكتب نص بسيط",
            "click cancel",
            "افتح المتصفح",
            "انزل للأسفل",
        ];
        for phrase in safe_phrases {
            assert!(
                !is_emergency_stop(phrase),
                "unexpected emergency stop false positive on '{phrase}'"
            );
        }

        // Typing literal "stop" or "then" payload must NOT trip kill-switch or split wrongly.
        let type_stop = compile_voice_command("type stop sign");
        assert!(!type_stop.is_emergency_stop);
        assert_eq!(type_stop.steps.len(), 1);
        assert_eq!(type_stop.steps[0].tool, "keyboard_type");
        assert_eq!(
            type_stop.steps[0].intent,
            VoiceIntent::TypeText {
                text: "stop sign".to_string()
            }
        );

        let type_then = compile_voice_command("type if x then y");
        assert!(!type_then.is_emergency_stop);
        assert_eq!(type_then.steps.len(), 1);
        assert_eq!(
            type_then.steps[0].intent,
            VoiceIntent::TypeText {
                text: "if x then y".to_string()
            }
        );
    }

    #[test]
    fn bilingual_app_launching_commands() {
        let cases = [
            ("افتح المتصفح", "browser", Language::Arabic),
            ("افتح الطرفية", "terminal", Language::Arabic),
            ("افتح الملفات", "files", Language::Arabic),
            ("افتح الحاسبة", "calculator", Language::Arabic),
            ("open firefox", "firefox", Language::English),
            ("launch terminal", "terminal", Language::English),
            ("open calculator", "calculator", Language::English),
            ("start files", "files", Language::English),
        ];
        for (phrase, expected_app, expected_lang) in cases {
            let plan = compile_voice_command(phrase);
            assert!(!plan.is_emergency_stop);
            assert_eq!(plan.language, expected_lang, "phrase='{phrase}'");
            assert_eq!(plan.steps.len(), 1, "phrase='{phrase}'");
            assert_eq!(plan.steps[0].tool, "app_launch");
            assert_eq!(
                plan.steps[0].intent,
                VoiceIntent::LaunchApp {
                    app: expected_app.to_string()
                },
                "phrase='{phrase}'"
            );
        }
    }

    #[test]
    fn bilingual_clicking_and_som_targeting_commands() {
        let p1 = compile_voice_command("اضغط على حفظ");
        assert_eq!(
            p1.steps[0].intent,
            VoiceIntent::ClickTarget {
                target: "حفظ".to_string(),
                double_click: false
            }
        );

        let p2 = compile_voice_command("انقر على زر الإرسال");
        assert_eq!(
            p2.steps[0].intent,
            VoiceIntent::ClickTarget {
                target: "الإرسال".to_string(),
                double_click: false
            }
        );

        let p3 = compile_voice_command("اضغط رقم 5");
        assert_eq!(
            p3.steps[0].intent,
            VoiceIntent::ClickSomId {
                som_id: 5,
                double_click: false
            }
        );

        let p4 = compile_voice_command("اضغط رقم ٥");
        assert_eq!(
            p4.steps[0].intent,
            VoiceIntent::ClickSomId {
                som_id: 5,
                double_click: false
            }
        );

        let p5 = compile_voice_command("click submit");
        assert_eq!(
            p5.steps[0].intent,
            VoiceIntent::ClickTarget {
                target: "submit".to_string(),
                double_click: false
            }
        );

        let p6 = compile_voice_command("click #12");
        assert_eq!(
            p6.steps[0].intent,
            VoiceIntent::ClickSomId {
                som_id: 12,
                double_click: false
            }
        );

        let p7 = compile_voice_command("double click file");
        assert_eq!(
            p7.steps[0].intent,
            VoiceIntent::ClickTarget {
                target: "file".to_string(),
                double_click: true
            }
        );

        let p8 = compile_voice_command("انقر مرتين على رقم 7");
        assert_eq!(
            p8.steps[0].intent,
            VoiceIntent::ClickSomId {
                som_id: 7,
                double_click: true
            }
        );
    }

    #[test]
    fn bilingual_typing_hotkeys_navigation_and_inspection() {
        assert_eq!(
            compile_voice_command("اكتب مرحبا بالعالم").steps[0].intent,
            VoiceIntent::TypeText {
                text: "مرحبا بالعالم".to_string()
            }
        );
        assert_eq!(
            compile_voice_command("type Hello World").steps[0].intent,
            VoiceIntent::TypeText {
                text: "Hello World".to_string()
            }
        );

        // Hotkeys
        let hotkey_cases: &[(&str, &[&str])] = &[
            ("انسخ", &["ctrl", "c"]),
            ("الصق", &["ctrl", "v"]),
            ("احفظ", &["ctrl", "s"]),
            ("تراجع", &["ctrl", "z"]),
            ("copy", &["ctrl", "c"]),
            ("paste", &["ctrl", "v"]),
            ("save", &["ctrl", "s"]),
            ("undo", &["ctrl", "z"]),
        ];
        for &(phrase, expected_keys) in hotkey_cases {
            let plan = compile_voice_command(phrase);
            assert_eq!(
                plan.steps[0].intent,
                VoiceIntent::Hotkey {
                    keys: expected_keys.iter().map(|s| s.to_string()).collect()
                },
                "phrase='{phrase}'"
            );
        }

        // Window & scroll
        assert_eq!(
            compile_voice_command("اغلق النافذة").steps[0].intent,
            VoiceIntent::CloseWindow
        );
        assert_eq!(
            compile_voice_command("انزل للأسفل").steps[0].intent,
            VoiceIntent::Scroll {
                direction: "down".to_string(),
                amount: 5
            }
        );
        assert_eq!(
            compile_voice_command("اصعد للأعلى").steps[0].intent,
            VoiceIntent::Scroll {
                direction: "up".to_string(),
                amount: 5
            }
        );
        assert_eq!(
            compile_voice_command("scroll down").steps[0].intent,
            VoiceIntent::Scroll {
                direction: "down".to_string(),
                amount: 5
            }
        );
        assert_eq!(
            compile_voice_command("scroll up").steps[0].intent,
            VoiceIntent::Scroll {
                direction: "up".to_string(),
                amount: 5
            }
        );
        assert_eq!(
            compile_voice_command("switch window").steps[0].intent,
            VoiceIntent::SwitchWindow { target: None }
        );

        // Screen inspection & safety
        assert_eq!(
            compile_voice_command("اقرأ الشاشة").steps[0].intent,
            VoiceIntent::InspectScreen
        );
        assert_eq!(
            compile_voice_command("ماذا على الشاشة").steps[0].intent,
            VoiceIntent::InspectScreen
        );
        assert_eq!(
            compile_voice_command("خذ لقطة شاشة").steps[0].intent,
            VoiceIntent::Screenshot
        );
        assert_eq!(
            compile_voice_command("inspect screen").steps[0].intent,
            VoiceIntent::InspectScreen
        );
        assert_eq!(
            compile_voice_command("screenshot").steps[0].intent,
            VoiceIntent::Screenshot
        );
        assert_eq!(
            compile_voice_command("verify audit").steps[0].intent,
            VoiceIntent::VerifyAudit
        );
    }

    #[test]
    fn compound_multi_step_arabic_mixed_and_english_chains() {
        let plan = compile_voice_command("افتح المتصفح ثم اكتب rust lang ثم اضغط Enter");
        assert!(!plan.is_emergency_stop);
        assert_eq!(plan.language, Language::Mixed);
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(
            plan.steps[0].intent,
            VoiceIntent::LaunchApp {
                app: "browser".to_string()
            }
        );
        assert_eq!(plan.steps[0].step_index, 0);
        assert_eq!(
            plan.steps[1].intent,
            VoiceIntent::TypeText {
                text: "rust lang".to_string()
            }
        );
        assert_eq!(plan.steps[1].step_index, 1);
        assert_eq!(
            plan.steps[2].intent,
            VoiceIntent::PressKey {
                key: "Return".to_string()
            }
        );
        assert_eq!(plan.steps[2].step_index, 2);

        let en_plan = compile_voice_command(
            "open terminal and then type cargo test then press enter",
        );
        assert_eq!(en_plan.language, Language::English);
        assert_eq!(en_plan.steps.len(), 3);
        assert_eq!(
            en_plan.steps[0].intent,
            VoiceIntent::LaunchApp {
                app: "terminal".to_string()
            }
        );
        assert_eq!(
            en_plan.steps[1].intent,
            VoiceIntent::TypeText {
                text: "cargo test".to_string()
            }
        );
        assert_eq!(
            en_plan.steps[2].intent,
            VoiceIntent::PressKey {
                key: "Return".to_string()
            }
        );

        let ar_chain = compile_voice_command("افتح الملفات ثُمَّ اضغط رقم ٣ وبعدها احفظ");
        assert_eq!(ar_chain.steps.len(), 3);
        assert_eq!(
            ar_chain.steps[0].intent,
            VoiceIntent::LaunchApp {
                app: "files".to_string()
            }
        );
        assert_eq!(
            ar_chain.steps[1].intent,
            VoiceIntent::ClickSomId {
                som_id: 3,
                double_click: false
            }
        );
        assert_eq!(
            ar_chain.steps[2].intent,
            VoiceIntent::Hotkey {
                keys: vec!["ctrl".to_string(), "s".to_string()]
            }
        );
    }

    #[test]
    fn free_form_complex_instructions_delegate_to_agent_and_serialize_json() {
        let ar_free = "لخص لي التقرير المالي في النافذة المفتوحة واكتب ملاحظاتك";
        let p_ar = compile_voice_command(ar_free);
        assert!(!p_ar.is_emergency_stop);
        assert_eq!(p_ar.steps.len(), 1);
        assert_eq!(p_ar.steps[0].tool, "delegate_to_agent");
        assert_eq!(
            p_ar.steps[0].intent,
            VoiceIntent::DelegateToAgent {
                instruction: ar_free.to_string()
            }
        );

        let en_free = "compare the pricing tables on both tabs and highlight the cheapest plan";
        let p_en = compile_voice_command(en_free);
        assert_eq!(p_en.steps.len(), 1);
        assert_eq!(
            p_en.steps[0].intent,
            VoiceIntent::DelegateToAgent {
                instruction: en_free.to_string()
            }
        );

        let json = p_ar.to_json();
        assert!(json.contains("\"tool\":\"delegate_to_agent\""));
        assert!(json.contains("\"is_emergency_stop\":false"));
        assert!(json.contains("\"language\":\"ar\""));
    }

    #[test]
    fn bilingual_edge_cases_keys_window_targets_and_json_escaping() {
        assert_eq!(
            compile_voice_command("اضغط مفتاح الهروب").steps[0].intent,
            VoiceIntent::PressKey {
                key: "Escape".to_string()
            }
        );
        assert_eq!(
            compile_voice_command("اضغط المسافة").steps[0].intent,
            VoiceIntent::PressKey {
                key: "space".to_string()
            }
        );
        assert_eq!(
            compile_voice_command("switch to Firefox").steps[0].intent,
            VoiceIntent::SwitchWindow {
                target: Some("Firefox".to_string())
            }
        );
        assert_eq!(
            compile_voice_command("بدل إلى الطرفية").steps[0].intent,
            VoiceIntent::SwitchWindow {
                target: Some("الطرفية".to_string())
            }
        );
        let chain = compile_voice_command("حدد الكل ثم انسخ ثم الصق");
        assert_eq!(chain.steps.len(), 3);
        assert_eq!(
            chain.steps[0].intent,
            VoiceIntent::Hotkey {
                keys: vec!["ctrl".to_string(), "a".to_string()]
            }
        );
        assert_eq!(
            chain.steps[1].intent,
            VoiceIntent::Hotkey {
                keys: vec!["ctrl".to_string(), "c".to_string()]
            }
        );
        assert_eq!(
            chain.steps[2].intent,
            VoiceIntent::Hotkey {
                keys: vec!["ctrl".to_string(), "v".to_string()]
            }
        );

        let typed = compile_voice_command("type a \"quoted\" \\ line\nnext");
        let json = typed.to_json();
        assert!(json.contains("\\\"quoted\\\""));
        assert!(json.contains("\\\\"));
        assert!(json.contains("\\n"));
    }
}
