//! Full MCP JSON-RPC 2.0 Protocol Handler supporting protocol versions
//! `"2024-11-05"` and `"2025-03-26"`, all 22 TALON tools, live `talon://` resources,
//! and the `senior_desktop_operator` workflow prompt.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use talon_core::{parse_json, JsonValue};

use crate::engine::{policy_mode_pascal, TalonEngine, TALON_VERSION};
use crate::tools::{is_known_tool, tool_definitions_json};

/// Server name announced in MCP `initialize`.
pub const MCP_SERVER_NAME: &str = "talon-mcp";

/// Supported MCP protocol revision identifiers (newest first).
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];

/// Default protocol revision echoed when the client omits or requests an unrecognized version.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// Standard JSON-RPC 2.0 error codes.
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// Stateful, thread-safe (`Send + Sync`) MCP JSON-RPC 2.0 server wrapping a [`TalonEngine`].
pub struct McpServer {
    engine: Arc<TalonEngine>,
    initialized: AtomicBool,
    protocol_version: RwLock<String>,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<McpServer>();
};

impl McpServer {
    /// Creates a new MCP server bound to `engine`.
    pub fn new(engine: Arc<TalonEngine>) -> Self {
        Self {
            engine,
            initialized: AtomicBool::new(false),
            protocol_version: RwLock::new(DEFAULT_PROTOCOL_VERSION.to_string()),
        }
    }

    /// Returns a reference to the backing [`TalonEngine`].
    pub fn engine(&self) -> &Arc<TalonEngine> {
        &self.engine
    }

    /// Returns `true` after the client completes the `notifications/initialized` handshake.
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Returns the protocol version negotiated during `initialize`.
    pub fn negotiated_protocol_version(&self) -> String {
        self.protocol_version
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Parses and dispatches a raw JSON-RPC 2.0 message (single object or batch array).
    ///
    /// Returns `None` for notifications (which must produce no response per JSON-RPC 2.0),
    /// or `Some(compact_json)` for requests and protocol errors.
    pub fn handle_raw_message(&self, raw: &str) -> Option<String> {
        let parsed = match parse_json(raw) {
            Ok(v) => v,
            Err(e) => {
                let err = jsonrpc_error(
                    JsonValue::Null,
                    JSONRPC_PARSE_ERROR,
                    &format!("parse error: {}", e),
                    None,
                );
                return Some(err.to_compact_string());
            }
        };

        if let JsonValue::Array(items) = parsed {
            if items.is_empty() {
                let err = jsonrpc_error(
                    JsonValue::Null,
                    JSONRPC_INVALID_REQUEST,
                    "invalid request: empty JSON-RPC batch",
                    None,
                );
                return Some(err.to_compact_string());
            }
            let mut responses = Vec::new();
            for item in &items {
                if let Some(resp) = self.handle_value(item) {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                None
            } else {
                Some(JsonValue::Array(responses).to_compact_string())
            }
        } else {
            self.handle_value(&parsed)
                .map(|resp| resp.to_compact_string())
        }
    }

    /// Dispatches a parsed JSON-RPC 2.0 message object.
    pub fn handle_value(&self, msg: &JsonValue) -> Option<JsonValue> {
        let Some(obj) = msg.as_obj() else {
            return Some(jsonrpc_error(
                JsonValue::Null,
                JSONRPC_INVALID_REQUEST,
                "invalid request: message must be a JSON object",
                None,
            ));
        };

        let id_opt = obj.get("id").cloned();
        let is_notification = id_opt.is_none();

        if let Some(ref id) = id_opt {
            if !is_valid_jsonrpc_id(id) {
                return Some(jsonrpc_error(
                    JsonValue::Null,
                    JSONRPC_INVALID_REQUEST,
                    "invalid request: 'id' must be a string, number, or null",
                    None,
                ));
            }
        }
        let resp_id = id_opt.unwrap_or(JsonValue::Null);

        if obj.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
            return Some(jsonrpc_error(
                resp_id,
                JSONRPC_INVALID_REQUEST,
                "invalid request: 'jsonrpc' must be \"2.0\"",
                None,
            ));
        }

        let Some(method) = obj
            .get("method")
            .and_then(JsonValue::as_str)
            .filter(|m| !m.is_empty())
        else {
            return Some(jsonrpc_error(
                resp_id,
                JSONRPC_INVALID_REQUEST,
                "invalid request: missing non-empty string 'method'",
                None,
            ));
        };

        let params = obj.get("params").cloned().unwrap_or_else(JsonValue::object);

        match method {
            "initialize" => {
                let res = self.handle_initialize(&params);
                if is_notification {
                    None
                } else {
                    Some(match res {
                        Ok(val) => jsonrpc_ok(resp_id, val),
                        Err((code, msg)) => jsonrpc_error(resp_id, code, &msg, None),
                    })
                }
            }
            "notifications/initialized" | "initialized" => {
                self.initialized.store(true, Ordering::SeqCst);
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_ok(resp_id, JsonValue::object()))
                }
            }
            "notifications/cancelled" | "notifications/roots/list_changed" => {
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_ok(resp_id, JsonValue::object()))
                }
            }
            "ping" => {
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_ok(resp_id, JsonValue::object()))
                }
            }
            "logging/setLevel" => {
                if let Some(lvl) = params.get("level") {
                    if lvl.as_str().is_none() {
                        if is_notification {
                            return None;
                        }
                        return Some(jsonrpc_error(
                            resp_id,
                            JSONRPC_INVALID_PARAMS,
                            "invalid params: 'level' must be a string",
                            None,
                        ));
                    }
                }
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_ok(resp_id, JsonValue::object()))
                }
            }
            "tools/list" => {
                if is_notification {
                    return None;
                }
                let result = JsonValue::obj([(
                    "tools",
                    JsonValue::Array(tool_definitions_json()),
                )]);
                Some(jsonrpc_ok(resp_id, result))
            }
            "tools/call" => {
                let res = self.handle_tools_call(&params);
                if is_notification {
                    None
                } else {
                    Some(match res {
                        Ok(val) => jsonrpc_ok(resp_id, val),
                        Err((code, msg)) => jsonrpc_error(resp_id, code, &msg, None),
                    })
                }
            }
            "resources/list" => {
                if is_notification {
                    return None;
                }
                let result = JsonValue::obj([(
                    "resources",
                    JsonValue::Array(resource_definitions_json()),
                )]);
                Some(jsonrpc_ok(resp_id, result))
            }
            "resources/read" => {
                let res = self.handle_resources_read(&params);
                if is_notification {
                    None
                } else {
                    Some(match res {
                        Ok(val) => jsonrpc_ok(resp_id, val),
                        Err((code, msg)) => jsonrpc_error(resp_id, code, &msg, None),
                    })
                }
            }
            "prompts/list" => {
                if is_notification {
                    return None;
                }
                let result = JsonValue::obj([(
                    "prompts",
                    JsonValue::Array(prompt_definitions_json()),
                )]);
                Some(jsonrpc_ok(resp_id, result))
            }
            "prompts/get" => {
                let res = self.handle_prompts_get(&params);
                if is_notification {
                    None
                } else {
                    Some(match res {
                        Ok(val) => jsonrpc_ok(resp_id, val),
                        Err((code, msg)) => jsonrpc_error(resp_id, code, &msg, None),
                    })
                }
            }
            unknown => {
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_error(
                        resp_id,
                        JSONRPC_METHOD_NOT_FOUND,
                        &format!("method not found: '{}'", unknown),
                        None,
                    ))
                }
            }
        }
    }

    fn handle_initialize(&self, params: &JsonValue) -> Result<JsonValue, (i64, String)> {
        if !matches!(params, JsonValue::Object(_) | JsonValue::Null) {
            return Err((
                JSONRPC_INVALID_PARAMS,
                "initialize params must be an object".to_string(),
            ));
        }

        let negotiated = match params.get_str("protocolVersion") {
            Some(ver) if SUPPORTED_PROTOCOL_VERSIONS.contains(&ver) => ver.to_string(),
            Some(_) | None => DEFAULT_PROTOCOL_VERSION.to_string(),
        };
        {
            let mut guard = self
                .protocol_version
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = negotiated.clone();
        }

        Ok(JsonValue::obj([
            ("protocolVersion", JsonValue::from(negotiated.as_str())),
            (
                "capabilities",
                JsonValue::obj([
                    (
                        "tools",
                        JsonValue::obj([("listChanged", JsonValue::from(false))]),
                    ),
                    (
                        "resources",
                        JsonValue::obj([
                            ("subscribe", JsonValue::from(false)),
                            ("listChanged", JsonValue::from(false)),
                        ]),
                    ),
                    (
                        "prompts",
                        JsonValue::obj([("listChanged", JsonValue::from(false))]),
                    ),
                    ("logging", JsonValue::object()),
                ]),
            ),
            (
                "serverInfo",
                JsonValue::obj([
                    ("name", JsonValue::from(MCP_SERVER_NAME)),
                    ("version", JsonValue::from(TALON_VERSION)),
                ]),
            ),
            (
                "instructions",
                JsonValue::from(
                    "TALON Senior Engineer Computer-Use MCP Server (26 tools): (1) Prefer click_element(query) and wait_for_element(query, click_when_found=true) over coordinate guessing, batch multi-step click/type/hotkey workflows (including whole tables/forms, up to 128 steps) in a single action_sequence call, and use keyboard_type(press_enter=true / press_tab=true) or TSV paste to minimize tool-call overhead. (2) Use window_close for graceful window closing and app_launch for apps or direct safe URLs. (3) Honor authentic GUI execution — when asked to draw, browse, click, or type inside an app, perform real mouse/keyboard actions instead of substituting hidden scripts unless explicitly requested. (4) NEVER claim a task is complete until you verify every requested sub-goal via screen_capture, window_list, or wait_for_element; report any unfinished step honestly. (5) Proactively handle benign UX friction (Skip Ad / تخطي, dismiss 'Restore pages?' / 'Not now' / 'لا شكراً') while strictly honoring Focus-Lock, Human Takeover Kill-Switch, and Safety Firewall HMAC confirmations. Read resource `talon://operator/playbook` for the complete operator discipline.",
                ),
            ),
        ]))
    }

    fn handle_tools_call(&self, params: &JsonValue) -> Result<JsonValue, (i64, String)> {
        if !matches!(params, JsonValue::Object(_)) {
            return Err((
                JSONRPC_INVALID_PARAMS,
                "tools/call params must be a JSON object".to_string(),
            ));
        }

        let name = params
            .get_str("name")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                (
                    JSONRPC_INVALID_PARAMS,
                    "tools/call requires non-empty string 'name'".to_string(),
                )
            })?;

        if !is_known_tool(name) {
            return Err((
                JSONRPC_INVALID_PARAMS,
                format!("unknown tool '{}'", name),
            ));
        }

        let args = match params.get("arguments") {
            None | Some(JsonValue::Null) => JsonValue::object(),
            Some(obj @ JsonValue::Object(_)) => obj.clone(),
            Some(_) => {
                return Err((
                    JSONRPC_INVALID_PARAMS,
                    "tools/call 'arguments' must be a JSON object".to_string(),
                ));
            }
        };

        let outcome = self.engine.call_tool(name, &args);
        Ok(outcome.to_mcp_result())
    }

    fn handle_resources_read(&self, params: &JsonValue) -> Result<JsonValue, (i64, String)> {
        let uri = params
            .get_str("uri")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                (
                    JSONRPC_INVALID_PARAMS,
                    "resources/read requires non-empty string 'uri'".to_string(),
                )
            })?;

        if uri == "talon://operator/playbook" {
            return Ok(JsonValue::obj([(
                "contents",
                JsonValue::arr([JsonValue::obj([
                    ("uri", JsonValue::from(uri)),
                    ("mimeType", JsonValue::from("text/markdown")),
                    ("text", JsonValue::from(OPERATOR_PLAYBOOK_MD)),
                ])]),
            )]));
        }

        let data = match uri {
            "talon://desktop/status" => self.engine.status_json(),
            "talon://desktop/ui-tree" => self
                .engine
                .inspect_json(false, None)
                .map_err(|e| (JSONRPC_INTERNAL_ERROR, e.to_string()))?,
            "talon://safety/status" => {
                let mut status = self.engine.firewall().status_json();
                let mode = self.engine.firewall().policy_mode();
                status.insert("policy_mode", JsonValue::from(policy_mode_pascal(mode)));
                status.insert("policy_mode_id", JsonValue::from(mode.as_str()));
                status
            }
            "talon://audit/ledger" => self.engine.audit_snapshot_json(100),
            other => {
                return Err((
                    JSONRPC_INVALID_PARAMS,
                    format!("unknown resource URI '{}'", other),
                ));
            }
        };

        Ok(JsonValue::obj([(
            "contents",
            JsonValue::arr([JsonValue::obj([
                ("uri", JsonValue::from(uri)),
                ("mimeType", JsonValue::from("application/json")),
                ("text", JsonValue::from(data.to_pretty_string())),
            ])]),
        )]))
    }

    fn handle_prompts_get(&self, params: &JsonValue) -> Result<JsonValue, (i64, String)> {
        let name = params
            .get_str("name")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                (
                    JSONRPC_INVALID_PARAMS,
                    "prompts/get requires non-empty string 'name'".to_string(),
                )
            })?;

        if name != "senior_desktop_operator" {
            return Err((
                JSONRPC_INVALID_PARAMS,
                format!("unknown prompt '{}'", name),
            ));
        }

        let prompt_args = params.get("arguments");
        let task = prompt_args
            .and_then(|a| a.get_str("task"))
            .unwrap_or("Execute the requested desktop task safely and deterministically.");
        let language = prompt_args
            .and_then(|a| a.get_str("language"))
            .unwrap_or("bilingual (English + Arabic)");

        let text = format!(
            "You are operating TALON as a Senior Engineer Desktop Operator ({language}).\n\
             \n\
             {OPERATOR_PLAYBOOK_MD}\n\
             \n\
             Assigned Task: {task}"
        );

        Ok(JsonValue::obj([
            (
                "description",
                JsonValue::from(
                    "Senior Engineer workflow prompt teaching safe Focus-Lock, desktop_inspect, wait_screen_stable, HMAC confirmation, and audit_verify discipline.",
                ),
            ),
            (
                "messages",
                JsonValue::arr([JsonValue::obj([
                    ("role", JsonValue::from("user")),
                    (
                        "content",
                        JsonValue::obj([
                            ("type", JsonValue::from("text")),
                            ("text", JsonValue::from(text)),
                        ]),
                    ),
                ])]),
            ),
        ]))
    }
}

fn resource_definitions_json() -> Vec<JsonValue> {
    vec![
        JsonValue::obj([
            ("uri", JsonValue::from("talon://desktop/status")),
            ("name", JsonValue::from("TALON Desktop & Engine Status")),
            (
                "description",
                JsonValue::from("Live backend info, screen geometry, cursor position, policy mode, Focus-Lock, Kill-Switch, and safety telemetry."),
            ),
            ("mimeType", JsonValue::from("application/json")),
        ]),
        JsonValue::obj([
            ("uri", JsonValue::from("talon://desktop/ui-tree")),
            ("name", JsonValue::from("Hybrid Accessibility Tree & SoM Boxes")),
            (
                "description",
                JsonValue::from("Live redacted OS Accessibility Tree fused with C11 vision Set-of-Mark bounding boxes."),
            ),
            ("mimeType", JsonValue::from("application/json")),
        ]),
        JsonValue::obj([
            ("uri", JsonValue::from("talon://safety/status")),
            ("name", JsonValue::from("Senior Safety Firewall Status")),
            (
                "description",
                JsonValue::from("Live policy mode, Focus-Lock state, Kill-Switch state, pending HMAC confirmations, and recent safety events."),
            ),
            ("mimeType", JsonValue::from("application/json")),
        ]),
        JsonValue::obj([
            ("uri", JsonValue::from("talon://audit/ledger")),
            ("name", JsonValue::from("Cryptographic SHA-256 Audit Ledger")),
            (
                "description",
                JsonValue::from("Verification proof and recent entries of TALON's tamper-evident SHA-256 hash-chained audit ledger."),
            ),
            ("mimeType", JsonValue::from("application/json")),
        ]),
        JsonValue::obj([
            ("uri", JsonValue::from("talon://operator/playbook")),
            ("name", JsonValue::from("TALON Senior Desktop Operator Playbook")),
            (
                "description",
                JsonValue::from("Universal production rules for zero-hallucination verification, authentic GUI execution, fast UIA targeting, benign UX handling, and 5-layer safety discipline."),
            ),
            ("mimeType", JsonValue::from("text/markdown")),
        ]),
    ]
}

/// Universal, client-agnostic Senior Desktop Operator Playbook compiled directly into TALON.
pub const OPERATOR_PLAYBOOK_MD: &str = "\
# TALON Senior Desktop Operator Playbook

1. **ZERO-HALLUCINATION VERIFICATION (MANDATORY)**:
   - NEVER claim a task or sub-step is complete until you verify the live result via `screen_capture`, `window_list`, or `wait_for_element`.
   - Complete EVERY part of a multi-step request before replying. If any part could not be completed, state that honestly and specifically.

2. **AUTHENTIC GUI EXECUTION (NO HIDDEN WORKAROUNDS)**:
   - When the user asks to perform an action inside a desktop application (e.g. drawing in Paint, clicking/typing in a browser, adjusting volume, switching tabs), execute it genuinely using TALON's mouse and keyboard tools.
   - Do NOT substitute hidden scripts or generated files unless the user explicitly asks for a scripted/programmatic approach.

3. **FAST ZERO-SCREENSHOT TARGETING & BATCHING**:
   - Prefer `click_element(query)` and `wait_for_element(query, click_when_found=true)` (backed by native OS Accessibility / Windows UI Automation) over guessing coordinates from scaled screenshots.
   - Use `action_sequence` (up to 128 steps) to batch purely local sequences (focus + click + type + navigate, or entire tables/forms) into a single round-trip, and use `keyboard_type(press_enter=true)` / `keyboard_type(press_tab=true)` or TSV multi-cell text (`\\t` / `\\n`) to avoid dozens of single-cell tool calls.
   - Use `window_close(window_id)` to close windows gracefully (WM_CLOSE) and `app_launch` to launch apps (Windows App Paths resolved automatically) or open `https://` URLs directly without `cmd.exe`.
   - After network navigation or app launch, wait for actual readiness (`wait_for_element` or `wait_screen_stable(window_id=...)`) rather than blind short sleeps.

4. **BROWSER PROFILES & MULTI-WINDOW AWARENESS**:
   - When the user asks to open a named browser account/profile (e.g. Chrome profile), launch Chrome (`--new-window`) and inspect its profile picker window rather than assuming it is a Desktop shortcut.

5. **INTUITIVE BENIGN HUMAN UX**:
   - Proactively resolve obvious, non-dangerous friction blocking the user's goal: click `Skip` / `Skip Ad` / `تخطي` / `تخطي الإعلان` when an ad interrupts requested media, or dismiss harmless `Restore pages?`, `Not now`, `لا شكراً`, or `What's new` popups.
   - NEVER auto-approve payments, installs, downloads, account/security changes, or destructive confirmations.

6. **5-LAYER SENIOR SAFETY DISCIPLINE**:
   - Engage `window_lock` (`action: \"lock\"`) on the target window before mutating UI actions, and release it (`action: \"unlock\"`) when finished.
   - Honor `requires_confirmation: true` HMAC tokens via `safety_confirm` and halt immediately if the Human Takeover Kill-Switch trips.
   - Conclude critical workflows with `audit_verify` to confirm an unbroken SHA-256 hash chain.";

fn prompt_definitions_json() -> Vec<JsonValue> {
    vec![JsonValue::obj([
        ("name", JsonValue::from("senior_desktop_operator")),
        (
            "description",
            JsonValue::from("Senior Engineer desktop automation workflow enforcing desktop_inspect, Focus-Lock, wait_screen_stable, HMAC confirmation discipline, and audit_verify."),
        ),
        (
            "arguments",
            JsonValue::arr([
                JsonValue::obj([
                    ("name", JsonValue::from("task")),
                    (
                        "description",
                        JsonValue::from("Optional description of the desktop automation objective."),
                    ),
                    ("required", JsonValue::from(false)),
                ]),
                JsonValue::obj([
                    ("name", JsonValue::from("language")),
                    (
                        "description",
                        JsonValue::from("Preferred operator language (e.g. Arabic, English, or bilingual)."),
                    ),
                    ("required", JsonValue::from(false)),
                ]),
            ]),
        ),
    ])]
}

fn is_valid_jsonrpc_id(v: &JsonValue) -> bool {
    matches!(
        v,
        JsonValue::Null | JsonValue::Int(_) | JsonValue::Float(_) | JsonValue::String(_)
    )
}

fn jsonrpc_ok(id: JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::obj([
        ("jsonrpc", JsonValue::from("2.0")),
        ("id", id),
        ("result", result),
    ])
}

fn jsonrpc_error(
    id: JsonValue,
    code: i64,
    message: &str,
    data: Option<JsonValue>,
) -> JsonValue {
    let mut err_obj = JsonValue::obj([
        ("code", JsonValue::from(code)),
        ("message", JsonValue::from(message)),
    ]);
    if let Some(d) = data {
        err_obj.insert("data", d);
    }
    JsonValue::obj([
        ("jsonrpc", JsonValue::from("2.0")),
        ("id", id),
        ("error", err_obj),
    ])
}
