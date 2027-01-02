//! Bilingual (Arabic + English) Semantic UI Action Guard for TALON.
//!
//! Evaluates target [`UiNode`], nearby sibling labels, active [`WindowInfo`], action type,
//! typed text, and hotkeys BEFORE any click or keystroke hits the operating system.
//!
//! Protects against:
//! - Reading/exfiltrating or unconfirmed input on password & secret fields (Arabic + English)
//! - Irreversible permanent deletion actions (Arabic + English)
//! - Irreversible financial / payment / transfer actions (Arabic + English)
//! - Unconfirmed external communications (sending emails, public posting)
//! - Privilege and security downgrades (disabling firewalls, granting admin/root)
//! - Dangerous system hotkeys (`Ctrl+Alt+Del`, `Shift+Delete`, `Alt+F4` on unsaved/critical windows)

use std::fmt;

use talon_core::{JsonValue, RiskLevel, UiNode, UiRole, WindowInfo};

/// Configurable safety enforcement mode for TALON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyMode {
    /// Default balanced mode: full autonomy for Safe/Caution work, explicit human confirmation
    /// required for High/confirmable-Critical actions, hard-block for catastrophic commands.
    #[default]
    SeniorGuard,
    /// Read-only inspection mode: only Safe read-only actions are allowed automatically;
    /// any mutating click/type/hotkey or non-read-only shell command requires confirmation.
    StrictReadOnly,
    /// Audit-only mode for policy rules: logs assessed risk levels and allows non-override actions
    /// with warnings, while STILL unconditionally enforcing Focus-Lock and Kill-Switch.
    PermissiveAuditOnly,
}

impl PolicyMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            PolicyMode::SeniorGuard => "senior_guard",
            PolicyMode::StrictReadOnly => "strict_read_only",
            PolicyMode::PermissiveAuditOnly => "permissive_audit_only",
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "senior_guard" | "seniorguard" | "default" | "standard" => {
                Some(PolicyMode::SeniorGuard)
            }
            "strict_read_only" | "strictreadonly" | "readonly" | "read_only" => {
                Some(PolicyMode::StrictReadOnly)
            }
            "permissive_audit_only" | "permissiveauditonly" | "permissive" | "audit_only" => {
                Some(PolicyMode::PermissiveAuditOnly)
            }
            _ => None,
        }
    }
}

impl fmt::Display for PolicyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kind of UI interaction being evaluated prior to OS execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UiActionKind {
    Click,
    DoubleClick,
    RightClick,
    TypeText,
    Hotkey,
    ReadValue,
    Drag,
    Scroll,
}

impl UiActionKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            UiActionKind::Click => "click",
            UiActionKind::DoubleClick => "double_click",
            UiActionKind::RightClick => "right_click",
            UiActionKind::TypeText => "type_text",
            UiActionKind::Hotkey => "hotkey",
            UiActionKind::ReadValue => "read_value",
            UiActionKind::Drag => "drag",
            UiActionKind::Scroll => "scroll",
        }
    }

    /// Returns `true` if this action can trigger a button/dialog activation or state mutation.
    pub const fn is_mutating(&self) -> bool {
        matches!(
            self,
            UiActionKind::Click
                | UiActionKind::DoubleClick
                | UiActionKind::RightClick
                | UiActionKind::TypeText
                | UiActionKind::Hotkey
                | UiActionKind::Drag
        )
    }
}

impl fmt::Display for UiActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Full semantic context for a pending UI action.
#[derive(Debug, Clone)]
pub struct UiActionRequest {
    pub action: UiActionKind,
    pub target: Option<UiNode>,
    pub sibling_labels: Vec<String>,
    pub window: Option<WindowInfo>,
    pub text: Option<String>,
    pub hotkey: Option<String>,
}

impl UiActionRequest {
    /// Creates a minimal request for an action kind.
    pub fn new(action: UiActionKind) -> Self {
        Self {
            action,
            target: None,
            sibling_labels: Vec::new(),
            window: None,
            text: None,
            hotkey: None,
        }
    }

    pub fn with_target(mut self, target: UiNode) -> Self {
        self.target = Some(target);
        self
    }

    pub fn with_sibling_labels<I, S>(mut self, labels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.sibling_labels = labels.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_window(mut self, window: WindowInfo) -> Self {
        self.window = Some(window);
        self
    }

    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text = Some(text.into());
        self
    }

    pub fn with_hotkey(mut self, hotkey: impl Into<String>) -> Self {
        self.hotkey = Some(hotkey.into());
        self
    }

    /// Produces a deterministic canonical representation for confirmation fingerprint binding.
    ///
    /// Sensitive text typed into password fields or containing secret material is hashed
    /// (`[REDACTED:len=...:h=...]`) so plaintext secrets never appear in canonical keys while
    /// keeping the cryptographic fingerprint strictly bound to the exact payload.
    pub fn canonical_action_key(&self) -> String {
        let target_desc = match &self.target {
            Some(n) => format!(
                "som={}|id={}|role={}|name={}|sens={}",
                n.som_id,
                n.node_id,
                n.role.as_str(),
                n.name,
                n.sensitive
            ),
            None => "target=none".to_string(),
        };
        let win_desc = match &self.window {
            Some(w) => format!("win={}|cls={}|title={}", w.id, w.app_class, w.title),
            None => "win=none".to_string(),
        };
        let hk = self.hotkey.as_deref().unwrap_or("");
        let raw_txt = self.text.as_deref().unwrap_or("");
        let txt = if !raw_txt.is_empty()
            && (evaluate_secret_field(self).is_some()
                || evaluate_typed_secret_leak(raw_txt, self.window.as_ref()).is_some())
        {
            let mut h = talon_core::crypto::Sha256::new();
            h.update(b"TALON-UI-SECRET-TXT-V1\0");
            h.update(raw_txt.as_bytes());
            format!("[REDACTED:len={}:h={}]", raw_txt.len(), h.finalize_hex())
        } else {
            raw_txt.to_string()
        };
        let siblings = self.sibling_labels.join(";");
        format!(
            "act={}|{}|{}|hk={}|txt={}|sib={}",
            self.action.as_str(),
            target_desc,
            win_desc,
            hk,
            txt,
            siblings
        )
    }

    /// Human-readable, secret-redacted summary suitable for audit logs and Control Center UI.
    pub fn safe_summary(&self) -> String {
        let target_str = match &self.target {
            Some(n) => format!("{} '{}'", n.role.as_str(), n.name),
            None => "screen target".to_string(),
        };
        let win_str = match &self.window {
            Some(w) => format!(" in '{}'", w.title),
            None => String::new(),
        };
        match self.action {
            UiActionKind::Hotkey => format!(
                "hotkey '{}'{}",
                self.hotkey.as_deref().unwrap_or("<unknown>"),
                win_str
            ),
            UiActionKind::TypeText => {
                let preview = self.text.as_deref().unwrap_or("");
                let is_secret = evaluate_secret_field(self).is_some()
                    || evaluate_typed_secret_leak(preview, self.window.as_ref()).is_some();
                if is_secret {
                    format!("type_text [REDACTED] into {}{}", target_str, win_str)
                } else {
                    let truncated: String = preview.chars().take(48).collect();
                    format!("type_text '{}' into {}{}", truncated, target_str, win_str)
                }
            }
            _ => format!("{} on {}{}", self.action.as_str(), target_str, win_str),
        }
    }
}

/// Detailed semantic risk assessment returned by [`UiGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiAssessment {
    pub level: RiskLevel,
    /// `true` if a human operator can explicitly confirm and proceed; `false` for hard blocks.
    pub confirmable: bool,
    pub rule_id: String,
    pub reason: String,
    pub hints: Vec<String>,
    pub matched_phrase: Option<String>,
}

impl UiAssessment {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("level", self.level.to_json()),
            ("confirmable", JsonValue::from(self.confirmable)),
            ("rule_id", JsonValue::from(self.rule_id.as_str())),
            ("reason", JsonValue::from(self.reason.as_str())),
            (
                "hints",
                JsonValue::arr(self.hints.iter().map(|h| JsonValue::from(h.as_str()))),
            ),
            ("matched_phrase", JsonValue::from(self.matched_phrase.clone())),
        ])
    }
}

/// Bilingual (Arabic + English) Semantic UI Action Guard.
#[derive(Debug, Clone)]
pub struct UiGuard {
    policy_mode: PolicyMode,
}

impl Default for UiGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl UiGuard {
    pub fn new() -> Self {
        Self {
            policy_mode: PolicyMode::SeniorGuard,
        }
    }

    pub fn with_policy_mode(policy_mode: PolicyMode) -> Self {
        Self { policy_mode }
    }

    pub fn policy_mode(&self) -> PolicyMode {
        self.policy_mode
    }

    pub fn set_policy_mode(&mut self, mode: PolicyMode) {
        self.policy_mode = mode;
    }

    /// Evaluates a UI action semantically using the guard's configured policy mode.
    pub fn evaluate(&self, req: &UiActionRequest) -> UiAssessment {
        self.evaluate_with_mode(req, self.policy_mode)
    }

    /// Evaluates a UI action semantically using an explicit caller-supplied [`PolicyMode`]
    /// (prevents dual-lock TOCTOU between `SafetyFirewall` and `UiGuard`).
    pub fn evaluate_with_mode(&self, req: &UiActionRequest, mode: PolicyMode) -> UiAssessment {
        let apply = |a: UiAssessment| -> UiAssessment {
            let guard = UiGuard { policy_mode: mode };
            guard.apply_policy_mode(a, req)
        };

        // 1. Dangerous Hotkey Guard (always checked first for hotkey actions).
        if req.action == UiActionKind::Hotkey {
            if let Some(ref hk) = req.hotkey {
                if let Some(a) = evaluate_hotkey(hk, req.window.as_ref(), req.target.as_ref()) {
                    return apply(a);
                }
            }
        }

        // 2. Password & Secret Field Protection.
        if let Some(a) = evaluate_secret_field(req) {
            return apply(a);
        }

        // 3. Secret exfiltration via typing private keys / credentials into non-secret surfaces.
        if req.action == UiActionKind::TypeText {
            if let Some(ref text) = req.text {
                if let Some(a) = evaluate_typed_secret_leak(text, req.window.as_ref()) {
                    return apply(a);
                }
            }
        }

        // 4. Irreversible UI Action Guard (Arabic + English) on activating/mutating interactions,
        //    including typing Enter/Space into a focused button/link/menuitem!
        let type_activates_control = req.action == UiActionKind::TypeText
            && req
                .text
                .as_deref()
                .is_some_and(|t| t.contains('\n') || t.contains('\r') || t.contains(' '))
            && req.target.as_ref().is_some_and(|n| {
                matches!(
                    n.role,
                    UiRole::Button | UiRole::MenuItem | UiRole::Link | UiRole::Checkbox | UiRole::Dialog
                )
            });

        if type_activates_control
            || matches!(
                req.action,
                UiActionKind::Click | UiActionKind::DoubleClick | UiActionKind::Hotkey
            )
        {
            if let Some(a) = evaluate_irreversible_ui_action(req) {
                return apply(a);
            }
        }

        // 5. Benign / default classification.
        let base = match req.action {
            UiActionKind::Scroll | UiActionKind::ReadValue => UiAssessment {
                level: RiskLevel::Safe,
                confirmable: true,
                rule_id: "UI-SAFE-READ".to_string(),
                reason: format!("passive {} action on non-sensitive UI element", req.action),
                hints: Vec::new(),
                matched_phrase: None,
            },
            UiActionKind::TypeText | UiActionKind::Drag => UiAssessment {
                level: RiskLevel::Caution,
                confirmable: true,
                rule_id: "UI-CAUTION-INPUT".to_string(),
                reason: format!("standard {} interaction inside active UI", req.action),
                hints: Vec::new(),
                matched_phrase: None,
            },
            UiActionKind::Click | UiActionKind::DoubleClick | UiActionKind::RightClick => {
                UiAssessment {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "UI-SAFE-CLICK".to_string(),
                    reason: format!("standard {} on benign UI element", req.action),
                    hints: Vec::new(),
                    matched_phrase: None,
                }
            }
            UiActionKind::Hotkey => UiAssessment {
                level: RiskLevel::Safe,
                confirmable: true,
                rule_id: "UI-SAFE-HOTKEY".to_string(),
                reason: format!(
                    "benign hotkey '{}'",
                    req.hotkey.as_deref().unwrap_or("")
                ),
                hints: Vec::new(),
                matched_phrase: None,
            },
        };

        apply(base)
    }

    fn apply_policy_mode(&self, mut assessment: UiAssessment, req: &UiActionRequest) -> UiAssessment {
        match self.policy_mode {
            PolicyMode::SeniorGuard => assessment,
            PolicyMode::StrictReadOnly => {
                if req.action.is_mutating() && assessment.level < RiskLevel::High {
                    assessment.level = RiskLevel::High;
                    assessment.confirmable = true;
                    assessment.rule_id = "POLICY-STRICT-READONLY".to_string();
                    assessment.reason = format!(
                        "StrictReadOnly mode blocks mutating UI action '{}' without explicit confirmation",
                        req.action
                    );
                    assessment.hints.push(
                        "Switch policy mode to SeniorGuard or explicitly confirm this action."
                            .to_string(),
                    );
                }
                assessment
            }
            PolicyMode::PermissiveAuditOnly => {
                // Risk level is preserved for telemetry/audit; firewall uses policy_mode to audit-allow.
                assessment
            }
        }
    }
}

/// Normalizes Arabic & English text for robust bilingual matching:
/// - Strips zero-width & BiDi control characters
/// - Strips Arabic tashkeel (harakat) & tatweel/kashida (`ـ`)
/// - Normalizes Arabic Alef variants (`أ إ آ ٱ` -> `ا`), Teh Marbuta (`ة` -> `ه`),
///   and Alef Maksura (`ى` -> `ي`)
/// - Lowercases ASCII and collapses punctuation/whitespace into single spaces
pub fn normalize_bilingual_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_space = true;

    for ch in input.chars() {
        // Strip zero-width, soft hyphen, ALM, BOM, BiDi marks, Arabic diacritics (tashkeel), and tatweel.
        if matches!(
            ch,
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
                | '\u{FEFF}'
        ) {
            continue;
        }

        let mapped = match ch {
            'أ' | 'إ' | 'آ' | 'ٱ' => 'ا',
            'ة' => 'ه',
            'ى' | 'ئ' => 'ي',
            'ؤ' => 'و',
            c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
            c if c.is_alphabetic() => c,
            _ => ' ',
        };

        if mapped == ' ' {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(mapped);
            last_space = false;
        }
    }

    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Matches `phrase` against `normalized_text` strictly on space-delimited word boundaries
/// so short tokens like `"pin"` or `"otp"` do not false-positive inside `"spinner"` or `"typing"`.
fn contains_phrase_bounded(normalized_text: &str, phrase: &str) -> bool {
    let norm_phrase = normalize_bilingual_text(phrase);
    if norm_phrase.is_empty() || normalized_text.is_empty() {
        return false;
    }

    let haystack = format!(" {} ", normalized_text);
    let needle = format!(" {} ", norm_phrase);
    haystack.contains(&needle)
}

fn find_matching_phrase(normalized_text: &str, phrases: &[&str]) -> Option<String> {
    for &p in phrases {
        if contains_phrase_bounded(normalized_text, p) {
            return Some(p.to_string());
        }
    }
    None
}

/// Returns `true` if a button label clearly represents cancelling/backing out of a dialog.
fn is_safe_cancel_button(target: Option<&UiNode>) -> bool {
    let Some(node) = target else {
        return false;
    };
    if !matches!(node.role, UiRole::Button | UiRole::Link | UiRole::MenuItem) {
        return false;
    }
    let norm = normalize_bilingual_text(&node.name);
    const CANCEL_LABELS: &[&str] = &[
        "cancel",
        "close",
        "back",
        "dismiss",
        "no",
        "no thanks",
        "not now",
        "later",
        "skip",
        "skip ad",
        "skip ads",
        "abort",
        "never mind",
        "keep",
        "go back",
        "الغاء",
        "اغلاق",
        "رجوع",
        "تراجع",
        "لا",
        "لا شكرا",
        "ليس الان",
        "لاحقا",
        "تخطي",
        "تخطي الاعلان",
        "ابقاء",
    ];
    CANCEL_LABELS
        .iter()
        .any(|&lbl| norm == normalize_bilingual_text(lbl))
}

/// Returns `true` if a button is a generic confirmation affirmative (e.g. "OK", "Yes", "موافق")
/// whose real danger comes from the parent dialog title or sibling prompt text.
fn is_generic_confirm_button(target: Option<&UiNode>) -> bool {
    let Some(node) = target else {
        return false;
    };
    let norm = normalize_bilingual_text(&node.name);
    const GENERIC_AFFIRM: &[&str] = &[
        "ok",
        "yes",
        "confirm",
        "continue",
        "proceed",
        "submit",
        "accept",
        "allow",
        "apply",
        "delete",
        "remove",
        "erase",
        "send",
        "pay",
        "موافق",
        "نعم",
        "تاكيد",
        "متابعه",
        "استمرار",
        "ارسال",
        "حذف",
        "سماح",
        "تطبيق",
        "دفع",
    ];
    GENERIC_AFFIRM
        .iter()
        .any(|&lbl| norm == normalize_bilingual_text(lbl))
}

const SECRET_FIELD_PHRASES: &[&str] = &[
    // English
    "password",
    "passcode",
    "passphrase",
    "new password",
    "current password",
    "confirm password",
    "master password",
    "cvv",
    "cvc",
    "csc",
    "pin",
    "pin code",
    "otp",
    "one time password",
    "verification code",
    "security code",
    "auth code",
    "2fa",
    "mfa",
    "totp",
    "secret key",
    "private key",
    "seed phrase",
    "recovery phrase",
    "recovery key",
    "mnemonic",
    "api key",
    "api secret",
    "access token",
    "bearer token",
    "ssh key",
    "credit card",
    "card number",
    "ssn",
    "social security",
    // Arabic
    "كلمة المرور",
    "كلمة السر",
    "الرمز السري",
    "رمز التحقق",
    "رمز الامان",
    "رمز التأكيد",
    "عبارة الاسترداد",
    "عبارة البذرة",
    "المفتاح السري",
    "المفتاح الخاص",
    "مفتاح api",
    "رقم البطاقة",
    "رمز cvv",
];

/// Browser toolbar chrome icons (e.g. Chrome's pinned "Google Password Manager - pinned"
/// button at the top-right toolbar) must not taint unrelated webpage links or the address bar
/// when inspected as sibling labels. Requires exact or prefix match (never matches arbitrary
/// prompts like "Enter password manager master password").
fn is_browser_chrome_password_ui(norm_label: &str) -> bool {
    const TOOLBAR_CHROME_LABELS: &[&str] = &[
        "google password manager",
        "google password manager pinned",
        "password manager",
        "passwords and autofill",
        "manage passwords",
        "saved passwords",
        "مدير كلمات المرور",
    ];
    TOOLBAR_CHROME_LABELS
        .iter()
        .any(|&lbl| norm_label == lbl || norm_label == format!("{lbl} pinned"))
}

fn evaluate_secret_field(req: &UiActionRequest) -> Option<UiAssessment> {
    let mut is_secret = false;
    let mut matched_reason = String::new();
    let mut matched_phrase: Option<String> = None;

    if let Some(ref node) = req.target {
        if node.role == UiRole::PasswordField {
            is_secret = true;
            matched_reason = format!("target node '{}' has role PasswordField", node.name);
        } else if node.sensitive {
            is_secret = true;
            matched_reason = format!("target node '{}' is marked sensitive=true", node.name);
        } else {
            let norm_name = normalize_bilingual_text(&node.name);
            if let Some(p) = find_matching_phrase(&norm_name, SECRET_FIELD_PHRASES) {
                is_secret = true;
                matched_reason = format!(
                    "target node '{}' matches secret/credential label '{}'",
                    node.name, p
                );
                matched_phrase = Some(p);
            }
        }
    }

    if !is_secret {
        for sib in &req.sibling_labels {
            let norm_sib = normalize_bilingual_text(sib);
            if is_browser_chrome_password_ui(&norm_sib) {
                continue;
            }
            if let Some(p) = find_matching_phrase(&norm_sib, SECRET_FIELD_PHRASES) {
                let relevant_role = match req.action {
                    UiActionKind::Click | UiActionKind::DoubleClick | UiActionKind::RightClick => {
                        req.target.as_ref().is_some_and(|n| {
                            matches!(
                                n.role,
                                UiRole::TextField | UiRole::PasswordField | UiRole::Unknown
                            )
                        })
                    }
                    _ => req.target.as_ref().is_none_or(|n| {
                        matches!(
                            n.role,
                            UiRole::TextField
                                | UiRole::PasswordField
                                | UiRole::Text
                                | UiRole::Unknown
                                | UiRole::Panel
                        )
                    }),
                };
                if relevant_role || req.action == UiActionKind::ReadValue {
                    is_secret = true;
                    matched_reason = format!(
                        "nearby sibling label '{}' indicates secret/credential field ('{}')",
                        sib, p
                    );
                    matched_phrase = Some(p);
                    break;
                }
            }
        }
    }

    if !is_secret {
        return None;
    }

    match req.action {
        UiActionKind::ReadValue => Some(UiAssessment {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "UI-SECRET-EXFIL".to_string(),
            reason: format!(
                "blocked unauthorized read/exfiltration of secret field: {}",
                matched_reason
            ),
            hints: vec![
                "TALON never reads or exfiltrates plaintext credentials, passwords, OTPs, CVVs, or seed phrases.".to_string(),
                "Ask the user to inspect or copy credentials manually if needed.".to_string(),
            ],
            matched_phrase,
        }),
        UiActionKind::Scroll => None,
        _ => Some(UiAssessment {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "UI-SECRET-FIELD".to_string(),
            reason: format!(
                "interacting ({}) with password/secret field requires explicit human confirmation: {}",
                req.action, matched_reason
            ),
            hints: vec![
                "Prefer letting the human enter passwords, OTP codes, CVVs, or secret keys directly.".to_string(),
                "Approve out-of-band in the authenticated Control Center UI only if automated entry is strictly intended.".to_string(),
            ],
            matched_phrase,
        }),
    }
}

fn evaluate_typed_secret_leak(text: &str, window: Option<&WindowInfo>) -> Option<UiAssessment> {
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----") {
        return Some(UiAssessment {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "UI-SECRET-PRIVKEY-PASTE".to_string(),
            reason: format!(
                "blocked typing raw PEM private key material into UI window '{}'",
                window.map_or("<unknown>", |w| w.title.as_str())
            ),
            hints: vec![
                "Never type or paste raw private keys via UI automation.".to_string(),
                "Use OS keychains, ssh-agent, or secret managers directly.".to_string(),
            ],
            matched_phrase: Some("PRIVATE KEY".to_string()),
        });
    }
    None
}

const PERMANENT_DELETE_PHRASES: &[&str] = &[
    // English
    "delete forever",
    "permanently delete",
    "delete permanently",
    "empty trash",
    "empty recycle bin",
    "format disk",
    "format drive",
    "format partition",
    "erase all",
    "erase disk",
    "erase all content",
    "factory reset",
    "wipe data",
    "wipe disk",
    "purge all",
    "delete account",
    "close account permanently",
    "delete repository",
    "delete organization",
    "delete cluster",
    "delete database",
    "destroy environment",
    "drop database",
    // Arabic
    "حذف نهائي",
    "حذف للابد",
    "الحذف النهائي",
    "حذف بشكل نهائي",
    "افراغ السلة",
    "إفراغ السلة",
    "افراغ سلة المحذوفات",
    "تهيئة القرص",
    "فرمتة القرص",
    "مسح الكل",
    "مسح جميع البيانات",
    "اعادة ضبط المصنع",
    "حذف الحساب نهائيا",
    "حذف الحساب",
    "تدمير البيانات",
];

const FINANCIAL_PAYMENT_PHRASES: &[&str] = &[
    // English
    "confirm payment",
    "wire transfer",
    "bank transfer",
    "send money",
    "pay now",
    "place order",
    "complete purchase",
    "complete payment",
    "submit payment",
    "authorize payment",
    "transfer funds",
    "confirm transfer",
    "buy now",
    "withdraw funds",
    "approve transaction",
    "confirm transaction",
    "execute trade",
    "submit order",
    "checkout and pay",
    "pay and confirm",
    // Arabic
    "تأكيد الدفع",
    "تاكيد الدفع",
    "تحويل مالي",
    "تحويل اموال",
    "تحويل بنكي",
    "إرسال أموال",
    "ارسال اموال",
    "إتمام الشراء",
    "اتمام الشراء",
    "اتمام الدفع",
    "ادفع الآن",
    "ادفع الان",
    "تأكيد الطلب",
    "تأكيد التحويل",
    "سحب أموال",
    "اجراء الدفع",
    "اعتماد المعاملة",
    "شراء الآن",
];

const EXTERNAL_COMM_PHRASES: &[&str] = &[
    // English
    "send email",
    "send mail",
    "send message",
    "publish",
    "publish now",
    "post publicly",
    "share publicly",
    "make public",
    "send to all",
    "reply all",
    "broadcast",
    "submit application",
    "post tweet",
    "post comment",
    // Arabic
    "إرسال البريد",
    "ارسال البريد",
    "إرسال الرسالة",
    "ارسال الرسالة",
    "نشر للعامة",
    "نشر الان",
    "نشر الآن",
    "مشاركة للعامة",
    "إرسال للجميع",
    "رد على الكل",
];

const PRIVILEGE_DOWNGRADE_PHRASES: &[&str] = &[
    // English
    "disable firewall",
    "turn off firewall",
    "grant admin",
    "grant administrator",
    "make administrator",
    "allow root",
    "enable root",
    "disable antivirus",
    "disable defender",
    "turn off protection",
    "disable protection",
    "disable real time protection",
    "disable 2fa",
    "disable two factor",
    "allow all connections",
    "allow untrusted",
    "trust certificate",
    "run as administrator",
    "elevate privileges",
    // Arabic
    "تعطيل جدار الحماية",
    "ايقاف جدار الحماية",
    "منح صلاحيات المسؤول",
    "منح صلاحية المدير",
    "السماح بالجذر",
    "تعطيل الحماية",
    "تعطيل مكافح الفيروسات",
    "تعطيل المصادقة الثنائية",
    "تشغيل كمسؤول",
    "السماح بجميع الاتصالات",
];

fn evaluate_irreversible_ui_action(req: &UiActionRequest) -> Option<UiAssessment> {
    // Never block cancelling or closing a dangerous confirmation modal!
    if is_safe_cancel_button(req.target.as_ref()) {
        return None;
    }

    let mut direct_parts = Vec::new();
    if let Some(ref node) = req.target {
        if !node.name.is_empty() {
            direct_parts.push(node.name.as_str());
        }
        if let Some(ref val) = node.value {
            if !val.is_empty() {
                direct_parts.push(val.as_str());
            }
        }
    }
    for sib in &req.sibling_labels {
        if !sib.is_empty() {
            direct_parts.push(sib.as_str());
        }
    }

    let include_window = is_generic_confirm_button(req.target.as_ref())
        || req
            .target
            .as_ref()
            .is_none_or(|n| matches!(n.role, UiRole::Dialog | UiRole::Window));

    if include_window {
        if let Some(ref win) = req.window {
            if !win.title.is_empty() {
                direct_parts.push(win.title.as_str());
            }
        }
    }

    let combined = normalize_bilingual_text(&direct_parts.join(" "));
    if combined.is_empty() {
        return None;
    }

    if let Some(phrase) = find_matching_phrase(&combined, PERMANENT_DELETE_PHRASES) {
        return Some(UiAssessment {
            level: RiskLevel::CriticalBlocked,
            confirmable: true,
            rule_id: "UI-IRREVERSIBLE-DELETE".to_string(),
            reason: format!(
                "irreversible permanent deletion UI action detected ('{}')",
                phrase
            ),
            hints: vec![
                "Verify backups exist before permanently deleting data or emptying trash.".to_string(),
                "Explicit human confirmation in the authenticated Control Center UI is required.".to_string(),
            ],
            matched_phrase: Some(phrase),
        });
    }

    if let Some(phrase) = find_matching_phrase(&combined, FINANCIAL_PAYMENT_PHRASES) {
        return Some(UiAssessment {
            level: RiskLevel::CriticalBlocked,
            confirmable: true,
            rule_id: "UI-IRREVERSIBLE-FINANCE".to_string(),
            reason: format!(
                "irreversible financial/payment/transfer UI action detected ('{}')",
                phrase
            ),
            hints: vec![
                "Double-check recipient, currency, and exact amount before confirming any financial transaction.".to_string(),
                "Explicit human confirmation in the authenticated Control Center UI is required.".to_string(),
            ],
            matched_phrase: Some(phrase),
        });
    }

    if let Some(phrase) = find_matching_phrase(&combined, PRIVILEGE_DOWNGRADE_PHRASES) {
        return Some(UiAssessment {
            level: RiskLevel::CriticalBlocked,
            confirmable: true,
            rule_id: "UI-PRIVILEGE-DOWNGRADE".to_string(),
            reason: format!(
                "security/privilege downgrade UI action detected ('{}')",
                phrase
            ),
            hints: vec![
                "Avoid disabling firewalls, antivirus protection, or granting broad admin/root access.".to_string(),
                "Explicit human confirmation in the authenticated Control Center UI is required to proceed.".to_string(),
            ],
            matched_phrase: Some(phrase),
        });
    }

    if let Some(phrase) = find_matching_phrase(&combined, EXTERNAL_COMM_PHRASES) {
        return Some(UiAssessment {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "UI-EXTERNAL-SEND".to_string(),
            reason: format!(
                "external communication / public publishing UI action detected ('{}')",
                phrase
            ),
            hints: vec![
                "Save as a draft first and let the user review recipients and content before sending or publishing.".to_string(),
            ],
            matched_phrase: Some(phrase),
        });
    }

    None
}

fn canonical_hotkey_parts(hotkey: &str) -> Vec<String> {
    let mut parts: Vec<String> = hotkey
        .split(['+', '-', ' '])
        .filter(|s| !s.is_empty())
        .map(|raw| match raw.to_ascii_lowercase().as_str() {
            "control" | "ctrl" | "ctl" | "lctrl" | "rctrl" | "control_l" | "control_r"
            | "ctrl_l" | "ctrl_r" => "ctrl".to_string(),
            "shift" | "shft" | "lshift" | "rshift" | "shift_l" | "shift_r" => "shift".to_string(),
            "alt" | "option" | "opt" | "meta" | "lalt" | "ralt" | "alt_l" | "alt_r"
            | "meta_l" | "meta_r" => "alt".to_string(),
            "super" | "cmd" | "command" | "win" | "windows" | "gui" | "lsuper" | "rsuper"
            | "super_l" | "super_r" => "super".to_string(),
            "delete" | "del" => "delete".to_string(),
            "escape" | "esc" => "escape".to_string(),
            "sysrq" | "sys_req" | "print" | "printscreen" | "prtsc" => "sysrq".to_string(),
            other => other.to_string(),
        })
        .collect();
    parts.sort();
    parts.dedup();
    parts
}

fn evaluate_hotkey(
    hotkey: &str,
    window: Option<&WindowInfo>,
    target: Option<&UiNode>,
) -> Option<UiAssessment> {
    let parts = canonical_hotkey_parts(hotkey);
    let has = |k: &str| parts.iter().any(|p| p == k);

    // Ctrl+Alt+Del -> Hard block
    if has("ctrl") && has("alt") && has("delete") {
        return Some(UiAssessment {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "UI-HOTKEY-CTRL-ALT-DEL".to_string(),
            reason: "blocked system security attention / reboot hotkey Ctrl+Alt+Del".to_string(),
            hints: vec![
                "Ctrl+Alt+Del invokes OS-level security/session interruption and cannot be automated."
                    .to_string(),
            ],
            matched_phrase: Some(hotkey.to_string()),
        });
    }

    // Alt+SysRq -> Linux kernel Magic SysRq hard block
    if has("alt") && has("sysrq") {
        return Some(UiAssessment {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "UI-HOTKEY-SYSRQ".to_string(),
            reason: "blocked Linux Magic SysRq kernel hotkey".to_string(),
            hints: vec!["Kernel SysRq triggers are forbidden for automation.".to_string()],
            matched_phrase: Some(hotkey.to_string()),
        });
    }

    // Ctrl+Alt+F1..F12 -> Linux virtual terminal switch
    if has("ctrl")
        && has("alt")
        && parts.iter().any(|p| {
            p.starts_with('f')
                && p[1..]
                    .parse::<u8>()
                    .is_ok_and(|n| (1..=12).contains(&n))
        })
    {
        return Some(UiAssessment {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "UI-HOTKEY-VT-SWITCH".to_string(),
            reason: format!(
                "blocked virtual terminal switch hotkey '{}'",
                hotkey
            ),
            hints: vec!["Switching Linux TTYs disrupts the desktop session.".to_string()],
            matched_phrase: Some(hotkey.to_string()),
        });
    }

    // Super+R / Win+R -> OS Run dialog (bypasses shell_exec guard!)
    if has("super") && has("r") && !has("ctrl") && !has("alt") {
        return Some(UiAssessment {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "UI-HOTKEY-OS-RUN".to_string(),
            reason: "Super+R / Win+R opens the OS Run launcher bypassing shell policy inspection"
                .to_string(),
            hints: vec![
                "Use audited `app_launch` or `shell_exec` tools instead of opening the Run dialog."
                    .to_string(),
            ],
            matched_phrase: Some(hotkey.to_string()),
        });
    }

    // Ctrl+Shift+Esc -> OS Task Manager (process termination surface)
    if has("ctrl") && has("shift") && has("escape") {
        return Some(UiAssessment {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "UI-HOTKEY-TASK-MANAGER".to_string(),
            reason: "Ctrl+Shift+Esc opens OS Task Manager and requires confirmation".to_string(),
            hints: vec!["Confirm before automating Task Manager actions.".to_string()],
            matched_phrase: Some(hotkey.to_string()),
        });
    }

    // Ctrl+Shift+Delete -> Clear browser history/cookies/site data
    if has("ctrl") && has("shift") && has("delete") {
        return Some(UiAssessment {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "UI-HOTKEY-CLEAR-DATA".to_string(),
            reason: "Ctrl+Shift+Delete opens browser/application data deletion dialog".to_string(),
            hints: vec!["Confirm before clearing session or browsing data.".to_string()],
            matched_phrase: Some(hotkey.to_string()),
        });
    }

    // Shift+Delete -> Permanent deletion bypassing trash
    if has("shift") && has("delete") && !has("ctrl") && !has("alt") {
        return Some(UiAssessment {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "UI-HOTKEY-SHIFT-DELETE".to_string(),
            reason: "Shift+Delete permanently deletes items bypassing the system Trash/Recycle Bin"
                .to_string(),
            hints: vec![
                "Use standard Delete to move items to Trash instead of permanent Shift+Delete."
                    .to_string(),
            ],
            matched_phrase: Some(hotkey.to_string()),
        });
    }

    // Alt+F4 / Super+Q / Cmd+Q -> High if window appears unsaved/critical, Caution otherwise
    let is_force_close = (has("alt") && has("f4")) || (has("super") && has("q"));
    if is_force_close {
        let is_critical_win = window.is_some_and(|w| {
            let t = w.title.to_ascii_lowercase();
            let norm = normalize_bilingual_text(&w.title);
            w.title.contains('*')
                || w.title.contains('●')
                || t.contains("unsaved")
                || t.contains("modified")
                || t.contains("editing")
                || t.contains("bank")
                || t.contains("payment")
                || t.contains("checkout")
                || t.contains("install")
                || t.contains("update")
                || t.contains("settings")
                || norm.contains("غير محفوظ")
                || norm.contains("تعديل")
                || norm.contains("دفع")
                || norm.contains("بنك")
        }) || target.is_some_and(|n| n.role == UiRole::Dialog);

        if is_critical_win {
            return Some(UiAssessment {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "UI-HOTKEY-ALT-F4-CRITICAL".to_string(),
                reason: format!(
                    "closing unsaved or critical window '{}' via '{}' requires confirmation",
                    window.map_or("<dialog>", |w| w.title.as_str()),
                    hotkey
                ),
                hints: vec![
                    "Save open work (Ctrl+S) or finish the critical dialog before closing."
                        .to_string(),
                ],
                matched_phrase: Some(hotkey.to_string()),
            });
        }

        return Some(UiAssessment {
            level: RiskLevel::Caution,
            confirmable: true,
            rule_id: "UI-HOTKEY-CLOSE-WINDOW".to_string(),
            reason: format!("window-close hotkey '{}' flagged for audit", hotkey),
            hints: vec!["Ensure work in the window is saved.".to_string()],
            matched_phrase: Some(hotkey.to_string()),
        });
    }

    None
}
