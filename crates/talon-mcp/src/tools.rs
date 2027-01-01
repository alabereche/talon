//! Complete 22-Tool Computer-Use MCP Registry, JSON Schemas, and Tool Outcome Models.

use talon_core::{JsonValue, RiskLevel, SafetyVerdict, TalonError};

/// Canonical list of all 26 TALON MCP tool names.
pub const ALL_TOOL_NAMES: &[&str] = &[
    "desktop_inspect",
    "screen_capture",
    "wait_screen_stable",
    "find_template",
    "mouse_move",
    "mouse_click",
    "mouse_drag",
    "mouse_scroll",
    "keyboard_type",
    "keyboard_hotkey",
    "window_list",
    "window_focus",
    "window_close",
    "window_lock",
    "clipboard_get",
    "clipboard_set",
    "app_launch",
    "shell_exec",
    "voice_command",
    "safety_status",
    "safety_confirm",
    "kill_switch",
    "audit_verify",
    "action_sequence",
    "click_element",
    "wait_for_element",
];

/// Binary image payload returned alongside text in MCP `tools/call` responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpImageBlock {
    pub data_base64: String,
    pub mime_type: String,
}

impl McpImageBlock {
    pub fn png(data_base64: String) -> Self {
        Self {
            data_base64,
            mime_type: "image/png".to_string(),
        }
    }

    pub fn to_mcp_content_json(&self) -> JsonValue {
        JsonValue::obj([
            ("type", JsonValue::from("image")),
            ("data", JsonValue::from(self.data_base64.as_str())),
            ("mimeType", JsonValue::from(self.mime_type.as_str())),
        ])
    }
}

/// Structured result of executing a TALON MCP tool through [`crate::engine::TalonEngine`].
#[derive(Debug, Clone)]
pub struct ToolCallOutcome {
    pub ok: bool,
    pub tool: String,
    pub latency_us: u64,
    pub result: JsonValue,
    pub safety: Option<SafetyVerdict>,
    pub images: Vec<McpImageBlock>,
    pub error_message: Option<String>,
}

impl ToolCallOutcome {
    /// Serializes to the exact REST API shape expected by `POST /api/mcp/call`:
    /// `{ ok, tool, latency_us, result, safety, error }`.
    pub fn to_api_json(&self) -> JsonValue {
        JsonValue::obj([
            ("ok", JsonValue::from(self.ok)),
            ("tool", JsonValue::from(self.tool.as_str())),
            ("latency_us", JsonValue::from(self.latency_us)),
            ("result", self.result.clone()),
            (
                "safety",
                match &self.safety {
                    Some(v) => v.to_json(),
                    None => JsonValue::Null,
                },
            ),
            ("error", JsonValue::from(self.error_message.clone())),
        ])
    }

    /// Serializes to an MCP `CallToolResult` object (`content` + `isError` + `structuredContent`).
    ///
    /// When binary PNG image blocks are present, strips bulky `image_png_base64` fields from
    /// the text JSON block so LLM clients receive crisp metadata + dedicated MCP `image` blocks
    /// without duplicating base64 payload bytes.
    pub fn to_mcp_result(&self) -> JsonValue {
        let mut text_result = self.result.clone();
        if !self.images.is_empty() {
            if let JsonValue::Object(ref mut map) = text_result {
                if map.contains_key("image_png_base64") {
                    map.insert(
                        "image_png_base64".to_string(),
                        JsonValue::from("[attached as MCP image content block]"),
                    );
                }
            }
        }

        let payload = JsonValue::obj([
            ("ok", JsonValue::from(self.ok)),
            ("tool", JsonValue::from(self.tool.as_str())),
            ("latency_us", JsonValue::from(self.latency_us)),
            ("result", text_result),
            (
                "safety",
                match &self.safety {
                    Some(v) => v.to_json(),
                    None => JsonValue::Null,
                },
            ),
            ("error", JsonValue::from(self.error_message.clone())),
        ]);

        let mut content = Vec::with_capacity(1 + self.images.len());
        content.push(JsonValue::obj([
            ("type", JsonValue::from("text")),
            ("text", JsonValue::from(payload.to_compact_string())),
        ]));
        for img in &self.images {
            content.push(img.to_mcp_content_json());
        }

        JsonValue::obj([
            ("content", JsonValue::Array(content)),
            ("structuredContent", payload),
            ("isError", JsonValue::from(!self.ok)),
        ])
    }

    /// Returns the effective [`RiskLevel`] associated with this invocation.
    pub fn effective_risk(&self) -> RiskLevel {
        self.safety
            .as_ref()
            .map(|v| v.level)
            .unwrap_or(RiskLevel::Safe)
    }

    /// Produces a compact human-readable summary for the live MCP call history feed.
    pub fn summary(&self) -> String {
        if let Some(ref v) = self.safety {
            if !v.allowed {
                return format!("[{}] {}", v.rule_id, v.reason);
            }
        }
        if let Some(ref err) = self.error_message {
            return err.clone();
        }
        format!("{} succeeded ({} us)", self.tool, self.latency_us)
    }
}

/// Returns `true` if `name` is one of the 22 registered TALON MCP tools.
pub fn is_known_tool(name: &str) -> bool {
    ALL_TOOL_NAMES.contains(&name)
}

/// Builds the full MCP `tools/list` tool descriptor array containing all 22 tools and their
/// complete JSON Schemas.
pub fn tool_definitions_json() -> Vec<JsonValue> {
    vec![
        tool_def(
            "desktop_inspect",
            "Inspect the desktop using hybrid OS Accessibility Tree + C11 computer-vision Set-of-Mark (SoM) bounding boxes, active/visible windows, cursor position, and optional SoM-annotated PNG screenshot. Password and sensitive fields are automatically redacted.",
            schema_obj(
                [
                    (
                        "include_som_png",
                        prop_bool("Render and attach a Set-of-Mark annotated PNG screenshot (default: true)."),
                    ),
                    (
                        "max_width",
                        prop_int_min(
                            "Optional maximum width in pixels to resize the screenshot before rendering crisp SoM badges (e.g. 1280 or 640).",
                            64,
                        ),
                    ),
                    (
                        "include_vision_boxes",
                        prop_bool("Fuse unlabeled C11 computer-vision boxes alongside OS Accessibility nodes (default: true; set false for compact pure-UIA output)."),
                    ),
                ],
                &[],
            ),
            true,
            false,
        ),
        tool_def(
            "screen_capture",
            "Capture a full-screen or cropped-region PNG screenshot, with optional Set-of-Mark overlay and downscaling.",
            schema_obj(
                [
                    (
                        "region",
                        JsonValue::obj([
                            ("type", JsonValue::from("object")),
                            (
                                "description",
                                JsonValue::from("Optional screen rectangle {x, y, w, h} to crop."),
                            ),
                            (
                                "properties",
                                JsonValue::obj([
                                    ("x", prop_int("Left X coordinate in pixels.")),
                                    ("y", prop_int("Top Y coordinate in pixels.")),
                                    ("w", prop_int_min("Width in pixels (> 0).", 1)),
                                    ("h", prop_int_min("Height in pixels (> 0).", 1)),
                                ]),
                            ),
                            (
                                "required",
                                JsonValue::arr([
                                    JsonValue::from("x"),
                                    JsonValue::from("y"),
                                    JsonValue::from("w"),
                                    JsonValue::from("h"),
                                ]),
                            ),
                        ]),
                    ),
                    (
                        "som_overlay",
                        prop_bool("Overlay detected Set-of-Mark boxes onto the captured image (default: false)."),
                    ),
                    (
                        "max_width",
                        prop_int_min("Optional maximum output image width in pixels.", 64),
                    ),
                ],
                &[],
            ),
            true,
            false,
        ),
        tool_def(
            "wait_screen_stable",
            "Wait until the screen (or a specific window/region) stops changing (SSIM >= min_ssim and changed_ratio <= 0.002 continuously for stable_ms). Scoping to `window_id` or `region` prevents background clocks/animations from resetting stability.",
            schema_obj(
                [
                    (
                        "timeout_ms",
                        prop_int_min("Maximum total time to wait in milliseconds (default: 3000).", 50),
                    ),
                    (
                        "stable_ms",
                        prop_int_min("Continuous visual stability duration required in milliseconds (default: 250).", 10),
                    ),
                    (
                        "poll_ms",
                        prop_int_min("Polling interval between screen captures in milliseconds (default: 50).", 5),
                    ),
                    (
                        "min_ssim",
                        prop_number("Minimum structural similarity threshold in [0.0, 1.0] (default: 0.99)."),
                    ),
                    (
                        "window_id",
                        prop_int_min("Optional window ID from `window_list` to monitor only that window's bounds.", 1),
                    ),
                    (
                        "region",
                        JsonValue::obj([
                            ("type", JsonValue::from("object")),
                            (
                                "description",
                                JsonValue::from("Optional screen rectangle {x, y, w, h} to monitor instead of the entire screen."),
                            ),
                            (
                                "properties",
                                JsonValue::obj([
                                    ("x", prop_int("Left X coordinate in pixels.")),
                                    ("y", prop_int("Top Y coordinate in pixels.")),
                                    ("w", prop_int_min("Width in pixels (> 0).", 1)),
                                    ("h", prop_int_min("Height in pixels (> 0).", 1)),
                                ]),
                            ),
                            (
                                "required",
                                JsonValue::arr([
                                    JsonValue::from("x"),
                                    JsonValue::from("y"),
                                    JsonValue::from("w"),
                                    JsonValue::from("h"),
                                ]),
                            ),
                        ]),
                    ),
                ],
                &[],
            ),
            true,
            false,
        ),
        tool_def(
            "find_template",
            "Locate a visual icon/template PNG on screen using C11 template matching (NCC), or search for a UI element by bilingual Arabic/English label query.",
            schema_obj(
                [
                    (
                        "template_png_base64",
                        prop_str("Base64-encoded PNG image of the icon/template to locate on screen."),
                    ),
                    (
                        "query",
                        prop_str("Bilingual Arabic or English UI element label/ID substring to search in the hybrid UI tree."),
                    ),
                    (
                        "threshold",
                        prop_number("Minimum normalized correlation score in [0.0, 1.0] for pixel template matching (default: 0.85)."),
                    ),
                    (
                        "region",
                        JsonValue::obj([
                            ("type", JsonValue::from("object")),
                            ("description", JsonValue::from("Optional search region {x, y, w, h}.")),
                            (
                                "properties",
                                JsonValue::obj([
                                    ("x", prop_int("Left X coordinate.")),
                                    ("y", prop_int("Top Y coordinate.")),
                                    ("w", prop_int_min("Width in pixels.", 1)),
                                    ("h", prop_int_min("Height in pixels.", 1)),
                                ]),
                            ),
                        ]),
                    ),
                ],
                &[],
            ),
            true,
            false,
        ),
        tool_def(
            "mouse_move",
            "Move the mouse pointer smoothly along a human-like minimum-jerk cubic Bezier curve (or instant jump), aborting mid-flight if the Human Takeover Kill-Switch detects physical mouse displacement.",
            schema_obj(
                [
                    ("x", prop_int("Target screen X coordinate in pixels.")),
                    ("y", prop_int("Target screen Y coordinate in pixels.")),
                    ("instant", prop_bool("Move immediately without curved trajectory animation (default: false).")),
                    ("duration_ms", prop_int_min("Optional total motion duration in milliseconds.", 10)),
                    ("steps", prop_int_min("Optional number of trajectory interpolation waypoints.", 2)),
                ],
                &["x", "y"],
            ),
            false,
            false,
        ),
        tool_def(
            "mouse_click",
            "Click or double-click a target UI element by Set-of-Mark `som_id` (preferred) or screen `(x, y)` coordinates. Enforces Kill-Switch, Focus-Lock, Bilingual UI Semantic Guard, and HMAC Confirmation Gate before touching the OS.",
            schema_obj(
                [
                    ("som_id", prop_int_min("Set-of-Mark numeric element ID from `desktop_inspect`.", 1)),
                    ("snapshot_id", prop_str("Optional `snapshot_id` returned by `desktop_inspect` to guarantee `som_id` has not drifted.")),
                    ("x", prop_int("Screen X coordinate (used when `som_id` is omitted).")),
                    ("y", prop_int("Screen Y coordinate (used when `som_id` is omitted).")),
                    ("button", prop_enum("Mouse button to click (default: left).", &["left", "right", "middle"])),
                    ("double_click", prop_bool("Perform a double-click instead of a single click (default: false).")),
                    ("instant", prop_bool("Skip smooth human Bezier approach motion (default: false).")),
                    ("confirmation_token", prop_str("Approved single-use HMAC confirmation token from `safety_confirm` for gated high-risk buttons.")),
                ],
                &[],
            ),
            false,
            true,
        ),
        tool_def(
            "mouse_drag",
            "Smoothly drag from `(x1, y1)` to `(x2, y2)` while holding a mouse button, enforcing Kill-Switch, Focus-Lock, and UI Safety Guard with guaranteed button release on abort.",
            schema_obj(
                [
                    ("x1", prop_int("Start X coordinate in pixels.")),
                    ("y1", prop_int("Start Y coordinate in pixels.")),
                    ("x2", prop_int("End X coordinate in pixels.")),
                    ("y2", prop_int("End Y coordinate in pixels.")),
                    ("button", prop_enum("Mouse button to hold during drag (default: left).", &["left", "right", "middle"])),
                    ("instant", prop_bool("Use instant trajectory instead of smooth Bezier drag (default: false).")),
                    ("confirmation_token", prop_str("Optional approved single-use confirmation token.")),
                ],
                &["x1", "y1", "x2", "y2"],
            ),
            false,
            true,
        ),
        tool_def(
            "mouse_scroll",
            "Scroll the mouse wheel up, down, left, or right at the current cursor location or optional `(x, y)` coordinates.",
            schema_obj(
                [
                    ("direction", prop_enum("Scroll direction (default: down).", &["up", "down", "left", "right"])),
                    ("clicks", prop_int_min("Number of scroll wheel ticks (default: 3).", 1)),
                    ("x", prop_int("Optional X coordinate to move cursor to before scrolling.")),
                    ("y", prop_int("Optional Y coordinate to move cursor to before scrolling.")),
                    ("instant", prop_bool("Move immediately when (x, y) is specified (default: false).")),
                    ("confirmation_token", prop_str("Optional approved confirmation token.")),
                ],
                &[],
            ),
            false,
            false,
        ),
        tool_def(
            "keyboard_type",
            "Type arbitrary UTF-8 text (full Arabic + English + symbols, or multi-row/column TSV tables for spreadsheets) into the focused UI element using fast zero-screenshot UIA focus checks. Optionally presses Tab or Enter right after typing. Enforces Focus-Lock, Kill-Switch, password/secret field confirmation gating, and PEM private key paste blocking.",
            schema_obj(
                [
                    ("text", prop_str("UTF-8 text to type (Arabic, English, formulas, or TSV multi-cell text with \\t and \\n fully supported).")),
                    ("press_enter", prop_bool("Press Enter/Return immediately after typing (default: false; saves a separate hotkey tool call).")),
                    ("press_tab", prop_bool("Press Tab immediately after typing to advance to the next field/cell (default: false; saves a separate hotkey tool call).")),
                    ("som_id", prop_int_min("Optional Set-of-Mark ID of the intended target input element for semantic verification.", 1)),
                    ("confirmation_token", prop_str("Optional approved single-use confirmation token for sensitive fields.")),
                ],
                &["text"],
            ),
            false,
            true,
        ),
        tool_def(
            "keyboard_hotkey",
            "Press a keyboard shortcut chord (e.g. `[\"ctrl\", \"s\"]`, `[\"alt\", \"tab\"]`). Enforces Focus-Lock, Kill-Switch, and blocks/gates dangerous hotkeys (`Shift+Delete`, `Ctrl+Alt+Del`, unsaved `Alt+F4`).",
            schema_obj(
                [
                    (
                        "keys",
                        JsonValue::obj([
                            ("type", JsonValue::from("array")),
                            ("description", JsonValue::from("Ordered list of key names in the chord (e.g. [\"ctrl\", \"s\"]).")),
                            ("items", JsonValue::obj([("type", JsonValue::from("string"))])),
                            ("minItems", JsonValue::from(1)),
                        ]),
                    ),
                    ("confirmation_token", prop_str("Optional approved single-use confirmation token for gated hotkeys.")),
                ],
                &["keys"],
            ),
            false,
            true,
        ),
        tool_def(
            "window_list",
            "List all visible desktop windows with window ID, PID, title, application class, bounding rectangle, active flag, and current Focus-Lock status.",
            schema_obj([], &[]),
            true,
            false,
        ),
        tool_def(
            "window_focus",
            "Focus and raise a desktop window by numeric `window_id` or case-insensitive `title` / `app_class` substring match.",
            schema_obj(
                [
                    ("window_id", prop_int_min("Numeric window ID from `window_list`.", 1)),
                    ("title", prop_str("Case-insensitive substring matching window title or application class.")),
                    ("update_lock", prop_bool("If Focus-Lock is currently engaged, re-lock to the newly focused window (default: false).")),
                ],
                &[],
            ),
            false,
            false,
        ),
        tool_def(
            "window_close",
            "Gracefully close a desktop window by `window_id` or `title` substring (sends Win32 WM_CLOSE, respecting save prompts rather than force-killing the process). Automatically releases Focus-Lock if the closed window was locked.",
            schema_obj(
                [
                    ("window_id", prop_int_min("Numeric window ID from `window_list`.", 1)),
                    ("title", prop_str("Case-insensitive substring matching window title or application class.")),
                ],
                &[],
            ),
            false,
            true,
        ),
        tool_def(
            "window_lock",
            "Engage, release, or inspect TALON's Focus-Lock guard. While locked, any unexpected focus steal or popup immediately aborts mutating clicks/typing/hotkeys.",
            schema_obj(
                [
                    ("action", prop_enum("Focus-Lock operation (default: lock).", &["lock", "unlock", "status"])),
                    ("window_id", prop_int_min("Optional window ID to lock (defaults to currently active window).", 1)),
                    ("title_policy", prop_enum("How window titles are matched during focus checks.", &["exact", "prefix", "ignore_title"])),
                    ("require_lock", prop_bool("Require an active Focus-Lock before every mutating UI action.")),
                ],
                &[],
            ),
            false,
            false,
        ),
        tool_def(
            "clipboard_get",
            "Read current system clipboard text. Automatically blocks exfiltration of raw PEM private keys.",
            schema_obj(
                [(
                    "confirmation_token",
                    prop_str("Optional approved confirmation token."),
                )],
                &[],
            ),
            true,
            false,
        ),
        tool_def(
            "clipboard_set",
            "Write UTF-8 text to the system clipboard, guarded against raw private key leaks and enforced under active policy mode and Kill-Switch.",
            schema_obj(
                [
                    ("text", prop_str("Text content to place into the clipboard.")),
                    ("confirmation_token", prop_str("Optional approved confirmation token.")),
                ],
                &["text"],
            ),
            false,
            false,
        ),
        tool_def(
            "app_launch",
            "Launch a desktop application (automatically resolving Windows Registry App Paths such as chrome.exe / msedge.exe) or open a safe URL/protocol directly (https://, whatsapp:, mailto:) without cmd.exe shell escaping issues, after routing through the Senior Safety Firewall.",
            schema_obj(
                [
                    ("command", prop_str("Executable name/path (e.g. 'chrome.exe', 'mspaint.exe') or safe URL/URI (e.g. 'https://youtube.com', 'whatsapp:').")),
                    (
                        "args",
                        JsonValue::obj([
                            ("type", JsonValue::from("array")),
                            ("description", JsonValue::from("Optional list of command-line arguments.")),
                            ("items", JsonValue::obj([("type", JsonValue::from("string"))])),
                        ]),
                    ),
                    ("confirmation_token", prop_str("Optional approved single-use confirmation token.")),
                ],
                &["command"],
            ),
            false,
            true,
        ),
        tool_def(
            "shell_exec",
            "Execute a shell command ONLY after passing TALON's deep Shell AST/Token Risk Analyzer (`ShellGuard`) and cryptographic Confirmation Gate. Hard-blocks catastrophic attacks (`rm -rf /`, Base64-obfuscated pipes, fork bombs, credential exfiltration).",
            schema_obj(
                [
                    ("command", prop_str("Shell command string to analyze and execute.")),
                    ("cwd", prop_str("Optional working directory for command execution.")),
                    ("timeout_ms", prop_int_min("Execution timeout in milliseconds (default: 10000, max: 120000).", 100)),
                    ("confirmation_token", prop_str("Approved single-use HMAC confirmation token returned by a previous gated call.")),
                ],
                &["command"],
            ),
            false,
            true,
        ),
        tool_def(
            "voice_command",
            "Process a bilingual Arabic + English spoken transcript or base64 PCM16 WAV clip through TALON's Voice DSP/VAD/Intent compiler. Emergency stop phrases (`توقف`, `قف`, `stop`, `halt`, `abort`) IMMEDIATELY trip the Human Takeover Kill-Switch.",
            schema_obj(
                [
                    ("text", prop_str("Spoken Arabic, English, or mixed voice transcript.")),
                    ("wav_base64", prop_str("Optional base64-encoded RIFF/WAVE PCM16 audio clip for DSP/VAD/STT processing.")),
                    ("execute", prop_bool("Execute compiled MCP steps immediately through the safety firewall (default: false; emergency stop ALWAYS trips Kill-Switch).")),
                ],
                &[],
            ),
            false,
            true,
        ),
        tool_def(
            "safety_status",
            "Retrieve live Senior Safety Firewall telemetry: policy mode, Human Takeover Kill-Switch state, Focus-Lock window, pending HMAC confirmations, and real-time block/allow metrics.",
            schema_obj([], &[]),
            true,
            false,
        ),
        tool_def(
            "safety_confirm",
            "Approve or reject a pending cryptographic HMAC-SHA256 confirmation token issued by the Safety Firewall.",
            schema_obj(
                [
                    ("token", prop_str("Pending confirmation token (`talon_cfm_...`) to approve or reject.")),
                    ("approve", prop_bool("Set `true` to approve or `false` to explicitly reject the pending action (default: true).")),
                ],
                &["token"],
            ),
            false,
            false,
        ),
        tool_def(
            "kill_switch",
            "Inspect, trip, or explicitly reset TALON's Human Takeover Kill-Switch. When tripped, all mutating desktop and shell automation is unconditionally halted.",
            schema_obj(
                [
                    ("action", prop_enum("Kill-switch action: `trip`, `reset`, or `status` (default: status).", &["trip", "reset", "status"])),
                    ("reason", prop_str("Optional human-readable reason when tripping the kill-switch.")),
                ],
                &[],
            ),
            false,
            false,
        ),
        tool_def(
            "audit_verify",
            "Cryptographically verify the entire SHA-256 hash-chained TALON Audit Ledger and return recent tamper-evident entries.",
            schema_obj(
                [(
                    "limit",
                    prop_int_min("Maximum number of most recent audit entries to include (default: 25, max: 500).", 0),
                )],
                &[],
            ),
            true,
            false,
        ),
        tool_def(
            "action_sequence",
            "Execute a multi-step desktop workflow (up to 128 steps) locally in a single MCP round-trip for 5x-10x faster human-like execution and minimal tool-call quota usage. Every step runs through the full 5-Layer Senior Safety Firewall (Kill-Switch, Focus-Lock, ShellGuard/UiGuard, HMAC Confirmation Gate, SHA-256 Audit Ledger) and halts immediately on error or safety block.",
            schema_obj(
                [
                    (
                        "steps",
                        JsonValue::obj([
                            ("type", JsonValue::from("array")),
                            (
                                "description",
                                JsonValue::from("Ordered list of tool invocations: [{tool, args?, delay_after_ms?}]. Nested action_sequence calls are disallowed."),
                            ),
                            ("minItems", JsonValue::from(1)),
                            ("maxItems", JsonValue::from(128)),
                            (
                                "items",
                                JsonValue::obj([
                                    ("type", JsonValue::from("object")),
                                    (
                                        "properties",
                                        JsonValue::obj([
                                            ("tool", prop_str("Name of the TALON MCP tool to execute.")),
                                            (
                                                "args",
                                                JsonValue::obj([
                                                    ("type", JsonValue::from("object")),
                                                    ("description", JsonValue::from("Optional arguments object for the tool.")),
                                                ]),
                                            ),
                                            (
                                                "delay_after_ms",
                                                prop_int_min("Optional pause in milliseconds after this step completes (0..=5000).", 0),
                                            ),
                                        ]),
                                    ),
                                    ("required", JsonValue::arr([JsonValue::from("tool")])),
                                ]),
                            ),
                        ]),
                    ),
                    (
                        "stop_on_error",
                        prop_bool("Stop executing remaining steps if any step fails or is blocked by the Safety Firewall (default: true)."),
                    ),
                ],
                &["steps"],
            ),
            false,
            true,
        ),
        tool_def(
            "click_element",
            "Locate a UI element or Desktop icon by bilingual Arabic/English label via fast native OS Accessibility / Windows UI Automation (no screenshot required), flash a non-intrusive visual target highlight overlay, and click or double-click its exact center with full Senior Safety Firewall enforcement.",
            schema_obj(
                [
                    ("query", prop_str("Bilingual Arabic or English UI element label or node_id (e.g. 'GIMP 3.2.4', 'تخطي', 'Skip', 'Maximize', 'Don’t save'). Exact matches are prioritized over substring matches.")),
                    ("button", prop_enum("Mouse button to click (default: left).", &["left", "right", "middle"])),
                    ("double_click", prop_bool("Perform a double-click instead of a single click (default: false).")),
                    ("instant", prop_bool("Skip smooth human Bezier approach motion (default: false).")),
                    ("confirmation_token", prop_str("Optional approved single-use HMAC confirmation token for gated UI elements.")),
                ],
                &["query"],
            ),
            false,
            true,
        ),
        tool_def(
            "wait_for_element",
            "Poll native OS Accessibility / Windows UI Automation locally until a matching bilingual Arabic/English UI element appears (or timeout expires), eliminating blind sleeps and extra screenshot round-trips. Optionally clicks the element immediately upon appearance (ideal for 'Skip Ad' / 'تخطي' or slow-loading pages).",
            schema_obj(
                [
                    ("query", prop_str("Bilingual Arabic or English element label or node_id to wait for.")),
                    ("timeout_ms", prop_int_min("Maximum total time to wait in milliseconds (default: 5000, max: 30000).", 50)),
                    ("poll_ms", prop_int_min("Polling interval in milliseconds (default: 120, min: 30).", 30)),
                    ("click_when_found", prop_bool("Immediately click the element once it appears (default: false).")),
                    ("double_click", prop_bool("Double-click when `click_when_found` is true (default: false).")),
                    ("button", prop_enum("Mouse button when `click_when_found` is true (default: left).", &["left", "right", "middle"])),
                    ("instant", prop_bool("Skip smooth Bezier motion when `click_when_found` is true (default: false).")),
                    ("confirmation_token", prop_str("Optional approved HMAC confirmation token when `click_when_found` is true.")),
                ],
                &["query"],
            ),
            false,
            true,
        ),
    ]
}

// ---------------------------------------------------------------------------
// Schema Builders
// ---------------------------------------------------------------------------

fn tool_def(
    name: &str,
    description: &str,
    input_schema: JsonValue,
    read_only: bool,
    destructive: bool,
) -> JsonValue {
    JsonValue::obj([
        ("name", JsonValue::from(name)),
        ("description", JsonValue::from(description)),
        ("inputSchema", input_schema),
        (
            "annotations",
            JsonValue::obj([
                ("readOnlyHint", JsonValue::from(read_only)),
                ("destructiveHint", JsonValue::from(destructive)),
            ]),
        ),
    ])
}

fn schema_obj<const N: usize>(properties: [(&str, JsonValue); N], required: &[&str]) -> JsonValue {
    let mut obj = JsonValue::obj([
        ("type", JsonValue::from("object")),
        ("properties", JsonValue::obj(properties)),
    ]);
    if !required.is_empty() {
        obj.insert(
            "required",
            JsonValue::arr(required.iter().map(|s| JsonValue::from(*s))),
        );
    }
    obj
}

fn prop_str(description: &str) -> JsonValue {
    JsonValue::obj([
        ("type", JsonValue::from("string")),
        ("description", JsonValue::from(description)),
    ])
}

fn prop_bool(description: &str) -> JsonValue {
    JsonValue::obj([
        ("type", JsonValue::from("boolean")),
        ("description", JsonValue::from(description)),
    ])
}

fn prop_int(description: &str) -> JsonValue {
    JsonValue::obj([
        ("type", JsonValue::from("integer")),
        ("description", JsonValue::from(description)),
    ])
}

fn prop_int_min(description: &str, minimum: i64) -> JsonValue {
    JsonValue::obj([
        ("type", JsonValue::from("integer")),
        ("description", JsonValue::from(description)),
        ("minimum", JsonValue::from(minimum)),
    ])
}

fn prop_number(description: &str) -> JsonValue {
    JsonValue::obj([
        ("type", JsonValue::from("number")),
        ("description", JsonValue::from(description)),
    ])
}

fn prop_enum(description: &str, values: &[&str]) -> JsonValue {
    JsonValue::obj([
        ("type", JsonValue::from("string")),
        ("description", JsonValue::from(description)),
        (
            "enum",
            JsonValue::arr(values.iter().map(|v| JsonValue::from(*v))),
        ),
    ])
}

// ---------------------------------------------------------------------------
// Strict Argument Validation Helpers
// ---------------------------------------------------------------------------

pub(crate) fn req_str_arg<'a>(args: &'a JsonValue, field: &str) -> Result<&'a str, TalonError> {
    args.get_str(field).ok_or_else(|| {
        TalonError::InvalidArgument(format!("missing or invalid string parameter '{}'", field))
    })
}

pub(crate) fn opt_str_arg<'a>(
    args: &'a JsonValue,
    field: &str,
) -> Result<Option<&'a str>, TalonError> {
    match args.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(TalonError::InvalidArgument(format!(
            "parameter '{}' must be a string",
            field
        ))),
    }
}

pub(crate) fn opt_bool_arg(args: &JsonValue, field: &str) -> Result<Option<bool>, TalonError> {
    match args.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(TalonError::InvalidArgument(format!(
            "parameter '{}' must be a boolean",
            field
        ))),
    }
}

pub(crate) fn req_i32_arg(args: &JsonValue, field: &str) -> Result<i32, TalonError> {
    opt_i32_arg(args, field)?.ok_or_else(|| {
        TalonError::InvalidArgument(format!("missing required integer parameter '{}'", field))
    })
}

pub(crate) fn opt_i32_arg(args: &JsonValue, field: &str) -> Result<Option<i32>, TalonError> {
    match args.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let n = v.as_i64().or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && f.fract() == 0.0)
                    .map(|f| f as i64)
            });
            match n.and_then(|x| i32::try_from(x).ok()) {
                Some(i) => Ok(Some(i)),
                None => Err(TalonError::InvalidArgument(format!(
                    "parameter '{}' must be a 32-bit integer",
                    field
                ))),
            }
        }
    }
}

pub(crate) fn opt_u32_arg(args: &JsonValue, field: &str) -> Result<Option<u32>, TalonError> {
    match args.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => match v.as_u64().and_then(|x| u32::try_from(x).ok()) {
            Some(u) => Ok(Some(u)),
            None => Err(TalonError::InvalidArgument(format!(
                "parameter '{}' must be a non-negative 32-bit integer",
                field
            ))),
        },
    }
}

pub(crate) fn opt_u64_arg(args: &JsonValue, field: &str) -> Result<Option<u64>, TalonError> {
    match args.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            TalonError::InvalidArgument(format!(
                "parameter '{}' must be a non-negative integer",
                field
            ))
        }),
    }
}

pub(crate) fn opt_f64_arg(args: &JsonValue, field: &str) -> Result<Option<f64>, TalonError> {
    match args.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => match v.as_f64().filter(|f| f.is_finite()) {
            Some(f) => Ok(Some(f)),
            None => Err(TalonError::InvalidArgument(format!(
                "parameter '{}' must be a finite number",
                field
            ))),
        },
    }
}

pub(crate) fn opt_str_list_arg(
    args: &JsonValue,
    field: &str,
) -> Result<Option<Vec<String>>, TalonError> {
    match args.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    TalonError::InvalidArgument(format!(
                        "all items in '{}' must be strings",
                        field
                    ))
                })?;
                out.push(s.to_string());
            }
            Ok(Some(out))
        }
        Some(_) => Err(TalonError::InvalidArgument(format!(
            "parameter '{}' must be an array of strings",
            field
        ))),
    }
}

/// Ensures `args` is either a JSON object or null (normalizing null to empty `{}`).
pub(crate) fn normalize_args_object(args: &JsonValue) -> Result<JsonValue, TalonError> {
    match args {
        JsonValue::Null => Ok(JsonValue::object()),
        JsonValue::Object(_) => Ok(args.clone()),
        _ => Err(TalonError::InvalidArgument(
            "tool arguments must be a JSON object".to_string(),
        )),
    }
}
