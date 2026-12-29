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
                    "TALON Senior Engineer Computer-Use MCP Server: always start with desktop_inspect or find_template(query=...) (backed by native OS Accessibility / Windows UI Automation) to target exact verified element coordinates rather than guessing from scaled screenshots, engage window_lock (Focus-Lock) before mutating UI input, batch local click/type/hotkey steps with action_sequence, wait for page loads with wait_screen_stable, proactively handle obvious benign UX friction (such as clicking Skip Ad / تخطي الإعلان on media or dismissing harmless 'Not now' / 'لا شكراً' popups without ever approving payments, installs, or destructive actions), honor Safety Firewall HMAC confirmation tokens via safety_confirm, and stop immediately if the Human Takeover Kill-Switch trips.",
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
             Mandatory Safe Computer-Use Protocol:\n\
             1. INSPECT FIRST: Call `desktop_inspect` (hybrid OS Accessibility Tree + C11 Set-of-Mark boxes) before any click or keystroke. Prefer targeting elements by `som_id` rather than brittle hardcoded coordinates.\n\
             2. LOCK FOCUS: Call `window_lock` (`action: \"lock\"`) on the intended target window before mutating actions so unexpected popups or focus-stealing notifications abort input instantaneously.\n\
             3. WAIT FOR STABILITY & BATCH LOCAL STEPS: After launching apps, navigating pages, or clicking dialogs, call `wait_screen_stable` before issuing follow-up clicks so you never click a shifting button. Use `action_sequence` to batch purely local sequences (click + type + Enter) into a single round-trip.\n\
             4. INTUITIVE SAFE HUMAN UX: Proactively resolve obvious, non-dangerous friction during a workflow so the user enjoys a seamless experience — for example, click 'Skip' / 'Skip Ad' / 'تخطي' when an ad interrupts a requested video, or dismiss harmless 'Not now' / 'لا شكراً' / 'What's new' banners blocking the requested app. NEVER auto-approve payments, installs, account changes, or destructive prompts.\n\
             5. RESPECT SENIOR SAFETY FIREWALL: Never bypass password redaction, irreversible deletion (`Delete Forever` / `حذف نهائي`), financial transfers (`Wire Transfer`), or shell safety rules. When the firewall returns `requires_confirmation: true` with an HMAC `confirmation_token`, pause and ask the human operator to approve via `safety_confirm` or the Live Control Center UI before retrying with that token.\n\
             6. HONOR HUMAN TAKEOVER KILL-SWITCH: If the human nudges the mouse or speaks an emergency stop (`توقف` / `stop`), automation halts unconditionally; never attempt to continue until the operator explicitly resets `kill_switch`.\n\
             7. VERIFY AUDIT INTEGRITY: Conclude critical workflows with `audit_verify` to confirm an unbroken SHA-256 hash chain.\n\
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
    ]
}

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
