//! Zero-dependency HTTP/1.1, MCP HTTP/SSE, WebSocket Upgrade, and Embedded Mission
//! Control Studio Server for TALON.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use talon_core::{parse_json, JsonValue};
use talon_mcp::engine::TalonEngine;
use talon_mcp::protocol::McpServer;

use crate::ws::WsHub;

const INDEX_HTML: &str = include_str!("../../../web/index.html");
const STYLES_CSS: &str = include_str!("../../../web/styles.css");
const APP_JS: &str = include_str!("../../../web/app.js");
const FAVICON_ICO: &[u8] = include_bytes!("../../../web/favicon.ico");

const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_ACTIVE_CONNECTIONS: usize = 128;

struct ConnPermit(Arc<AtomicUsize>);
impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Running background HTTP/WS/SSE server handle with clean graceful shutdown.
pub struct ServerHandle {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    join_handle: Option<thread::JoinHandle<()>>,
}

impl ServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // Wake blocking/polling accept loop quickly if needed.
        let _ = TcpStream::connect(self.local_addr);
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Embedded TALON Mission Control HTTP/1.1 + WebSocket + MCP HTTP/SSE server.
pub struct TalonHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    engine: Arc<TalonEngine>,
    mcp: Arc<McpServer>,
    ws_hub: Arc<WsHub>,
    shutdown: Arc<AtomicBool>,
}

impl TalonHttpServer {
    /// Binds to `addr` (e.g. `"127.0.0.1:7788"` or `"127.0.0.1:0"` for ephemeral test port)
    /// and wires [`TalonEngine`] live events into the [`WsHub`].
    pub fn bind(addr: &str, engine: Arc<TalonEngine>) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;

        let ws_hub = Arc::new(WsHub::new());
        let hub_clone = Arc::clone(&ws_hub);
        engine.subscribe(Arc::new(move |ev| {
            hub_clone.broadcast_text(&ev.to_json().to_compact_string());
        }));

        let mcp = Arc::new(McpServer::new(Arc::clone(&engine)));

        Ok(Self {
            listener,
            local_addr,
            engine,
            mcp,
            ws_hub,
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn ws_hub(&self) -> &Arc<WsHub> {
        &self.ws_hub
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// Runs the accept loop synchronously on the current thread until shutdown is signaled.
    pub fn run(self) -> io::Result<()> {
        run_accept_loop(
            self.listener,
            self.engine,
            self.mcp,
            self.ws_hub,
            self.shutdown,
        );
        Ok(())
    }

    /// Spawns the server accept loop onto a background thread and returns a [`ServerHandle`].
    pub fn spawn_background(self) -> ServerHandle {
        let local_addr = self.local_addr;
        let shutdown = Arc::clone(&self.shutdown);
        let listener = self.listener;
        let engine = self.engine;
        let mcp = self.mcp;
        let ws_hub = self.ws_hub;
        let join_handle = thread::spawn(move || {
            run_accept_loop(listener, engine, mcp, ws_hub, shutdown);
        });
        ServerHandle {
            local_addr,
            shutdown: self.shutdown,
            join_handle: Some(join_handle),
        }
    }
}

fn run_accept_loop(
    listener: TcpListener,
    engine: Arc<TalonEngine>,
    mcp: Arc<McpServer>,
    ws_hub: Arc<WsHub>,
    shutdown: Arc<AtomicBool>,
) {
    let active_conns = Arc::new(AtomicUsize::new(0));
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_ACTIVE_CONNECTIONS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    let _ = write_json_error(
                        &mut stream,
                        503,
                        "too many concurrent connections; try again shortly",
                    );
                    continue;
                }
                let permit = ConnPermit(Arc::clone(&active_conns));
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let eng = Arc::clone(&engine);
                let mcp_s = Arc::clone(&mcp);
                let hub = Arc::clone(&ws_hub);
                let sd = Arc::clone(&shutdown);
                thread::spawn(move || {
                    let _permit = permit;
                    let _ = handle_connection(stream, eng, mcp_s, hub, sd);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn parse_http_request(stream: &mut TcpStream) -> io::Result<Option<HttpRequest>> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Ok(None);
    }
    let line = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP target"))?;

    let (path, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q)),
        None => (raw_target.to_string(), None),
    };
    let query = parse_query_string(query_str.unwrap_or(""));

    let mut headers = BTreeMap::new();
    for _ in 0..MAX_HTTP_HEADERS {
        let mut hline = String::new();
        let hn = reader.read_line(&mut hline)?;
        if hn == 0 {
            break;
        }
        let trimmed = hline.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP request body exceeds 16 MiB limit",
        ));
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn parse_query_string(q: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if q.is_empty() {
        return map;
    }
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        map.insert(k, v);
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    if let Some(rest) = h.strip_prefix('[') {
        return rest == "::1]" || rest.starts_with("::1]:");
    }
    let name = h.split(':').next().unwrap_or("");
    matches!(name, "localhost" | "127.0.0.1" | "::1")
}

fn is_loopback_origin(origin: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    let after_scheme = o
        .strip_prefix("http://")
        .or_else(|| o.strip_prefix("https://"));
    let Some(host_port) = after_scheme else {
        return false;
    };
    let authority = host_port.split('/').next().unwrap_or("");
    is_loopback_host(authority)
}

fn handle_connection(
    mut stream: TcpStream,
    engine: Arc<TalonEngine>,
    mcp: Arc<McpServer>,
    ws_hub: Arc<WsHub>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    let Some(req) = parse_http_request(&mut stream)? else {
        return Ok(());
    };

    // Anti-DNS-Rebinding guard: reject requests whose Host header is not a loopback address
    // when the server is bound to a loopback interface.
    let bound_loopback = stream
        .local_addr()
        .is_ok_and(|a| a.ip().is_loopback());
    if bound_loopback {
        if let Some(host) = req.headers.get("host") {
            if !is_loopback_host(host) {
                return write_json_error(
                    &mut stream,
                    403,
                    "forbidden: non-loopback Host header rejected (DNS rebinding protection)",
                );
            }
        }
    }

    // Anti-CSRF / Cross-Site WebSocket Hijacking guard: whenever a browser supplies an Origin
    // header, require it to be a loopback origin (never allow arbitrary websites to invoke
    // local desktop/shell MCP actions!).
    let allowed_origin = match req.headers.get("origin") {
        Some(origin) => {
            if !is_loopback_origin(origin) {
                return write_json_error(
                    &mut stream,
                    403,
                    "forbidden: cross-origin browser requests are blocked by TALON security policy",
                );
            }
            Some(origin.as_str())
        }
        None => None,
    };

    // CORS preflight support strictly for validated loopback origins
    if req.method == "OPTIONS" {
        let mut hdrs = vec![
            ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
            ("Access-Control-Allow-Headers", "Content-Type, Authorization"),
        ];
        if let Some(orig) = allowed_origin {
            hdrs.push(("Access-Control-Allow-Origin", orig));
            hdrs.push(("Vary", "Origin"));
        }
        return write_response(&mut stream, 204, "No Content", "text/plain", b"", &hdrs);
    }

    // RFC 6455 WebSocket Upgrade: GET /ws
    if req.method == "GET" && req.path == "/ws" {
        let is_ws = req
            .headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        if let (true, Some(ws_key)) = (is_ws, req.headers.get("sec-websocket-key")) {
            let welcome = JsonValue::obj([
                ("type", JsonValue::from("status")),
                ("data", engine.status_json()),
            ])
            .to_compact_string();
            return ws_hub.handle_upgrade(stream, ws_key, Some(&welcome));
        }
        return write_json_error(&mut stream, 400, "missing WebSocket upgrade headers");
    }

    // MCP SSE endpoint: GET /sse
    if req.method == "GET" && req.path == "/sse" {
        return handle_mcp_sse(stream, engine, shutdown);
    }

    // Embedded Mission Control UI static assets
    if req.method == "GET" {
        match req.path.as_str() {
            "/" | "/index.html" => {
                return write_response(
                    &mut stream,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    INDEX_HTML.as_bytes(),
                    &[("Cache-Control", "no-cache")],
                );
            }
            "/styles.css" => {
                return write_response(
                    &mut stream,
                    200,
                    "OK",
                    "text/css; charset=utf-8",
                    STYLES_CSS.as_bytes(),
                    &[("Cache-Control", "no-cache")],
                );
            }
            "/app.js" => {
                return write_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/javascript; charset=utf-8",
                    APP_JS.as_bytes(),
                    &[("Cache-Control", "no-cache")],
                );
            }
            "/favicon.ico" => {
                return write_response(
                    &mut stream,
                    200,
                    "OK",
                    "image/x-icon",
                    FAVICON_ICO,
                    &[("Cache-Control", "public, max-age=86400")],
                );
            }
            "/health" | "/api/health" => {
                let body = JsonValue::obj([
                    ("ok", JsonValue::from(true)),
                    ("service", JsonValue::from("talon-mcp")),
                ]);
                return write_json(&mut stream, 200, &body);
            }
            "/api/status" => {
                return write_json(&mut stream, 200, &engine.status_json());
            }
            "/api/inspect" => {
                let som = req
                    .query
                    .get("som")
                    .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(true);
                let max_width = req
                    .query
                    .get("max_width")
                    .and_then(|v| v.parse::<u32>().ok());
                match engine.inspect_json_with_options(true, som, max_width) {
                    Ok(v) => return write_json(&mut stream, 200, &v),
                    Err(e) => return write_json_error(&mut stream, 500, &e.to_string()),
                }
            }
            "/api/safety/pending" => {
                return write_json(&mut stream, 200, &engine.pending_confirmations_json());
            }
            "/api/audit" => {
                let limit = req
                    .query
                    .get("limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(50)
                    .min(500);
                return write_json(&mut stream, 200, &engine.audit_snapshot_json(limit));
            }
            "/api/mcp/config" => {
                let exe = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.to_str().map(String::from));
                return write_json(
                    &mut stream,
                    200,
                    &engine.mcp_config_snippets_json(exe.as_deref()),
                );
            }
            "/api/mcp/history" => {
                let limit = req
                    .query
                    .get("limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(40)
                    .min(256);
                return write_json(&mut stream, 200, &engine.mcp_history_json(limit));
            }
            _ => {
                return write_json_error(&mut stream, 404, "not found");
            }
        }
    }

    // POST endpoints
    if req.method == "POST" {
        let body_str = match std::str::from_utf8(&req.body) {
            Ok(s) => s,
            Err(_) => return write_json_error(&mut stream, 400, "request body must be valid UTF-8"),
        };

        // Direct MCP JSON-RPC 2.0 Streamable HTTP endpoint
        if req.path == "/mcp" || req.path == "/message" {
            return match mcp.handle_raw_message(body_str) {
                Some(resp_json) => write_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    resp_json.as_bytes(),
                    &[("Cache-Control", "no-store")],
                ),
                None => write_response(
                    &mut stream,
                    202,
                    "Accepted",
                    "application/json; charset=utf-8",
                    b"{}",
                    &[("Cache-Control", "no-store")],
                ),
            };
        }

        let payload = if body_str.trim().is_empty() {
            JsonValue::Object(BTreeMap::new())
        } else {
            match parse_json(body_str) {
                Ok(v) => v,
                Err(e) => {
                    return write_json_error(
                        &mut stream,
                        400,
                        &format!("invalid JSON body: {e}"),
                    );
                }
            }
        };

        match req.path.as_str() {
            "/api/mcp/call" => {
                let Some(tool) = payload.get_str("tool") else {
                    return write_json_error(&mut stream, 400, "missing required string field 'tool'");
                };
                let args = payload
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));
                let outcome = engine.call_tool(tool, &args);
                return write_json(&mut stream, 200, &outcome.to_api_json());
            }
            "/api/safety/mode" => {
                let Some(mode) = payload.get_str("mode") else {
                    return write_json_error(&mut stream, 400, "missing required string field 'mode'");
                };
                match engine.set_policy_mode(mode) {
                    Ok(v) => return write_json(&mut stream, 200, &v),
                    Err(e) => return write_json_error(&mut stream, 400, &e.to_string()),
                }
            }
            "/api/safety/confirm" => {
                let Some(token) = payload.get_str("token") else {
                    return write_json_error(&mut stream, 400, "missing required string field 'token'");
                };
                let approve = payload.get_bool("approve").unwrap_or(false);
                match engine.resolve_confirmation(token, approve) {
                    Ok(v) => return write_json(&mut stream, 200, &v),
                    Err(e) => return write_json_error(&mut stream, 400, &e.to_string()),
                }
            }
            "/api/safety/test-attack" => {
                let Some(scenario) = payload.get_str("scenario") else {
                    return write_json_error(
                        &mut stream,
                        400,
                        "missing required string field 'scenario'",
                    );
                };
                match engine.run_attack_scenario(scenario) {
                    Ok(v) => return write_json(&mut stream, 200, &v),
                    Err(e) => return write_json_error(&mut stream, 400, &e.to_string()),
                }
            }
            "/api/kill-switch" => {
                let action = payload.get_str("action").unwrap_or("trip");
                let reason = payload.get_str("reason");
                let trip = match action.to_ascii_lowercase().as_str() {
                    "trip" | "engage" | "stop" => true,
                    "reset" | "release" | "clear" => false,
                    other => {
                        return write_json_error(
                            &mut stream,
                            400,
                            &format!("unknown kill-switch action '{other}'; expected 'trip' or 'reset'"),
                        );
                    }
                };
                let v = engine.trip_or_reset_kill_switch(trip, reason);
                return write_json(&mut stream, 200, &v);
            }
            "/api/voice/command" => {
                let Some(text) = payload.get_str("text") else {
                    return write_json_error(&mut stream, 400, "missing required string field 'text'");
                };
                let execute = payload.get_bool("execute").unwrap_or(true);
                let v = engine.run_voice_command(text, execute);
                return write_json(&mut stream, 200, &v);
            }
            "/api/audit/verify" => {
                return write_json(&mut stream, 200, &engine.verify_audit_json());
            }
            _ => {
                return write_json_error(&mut stream, 404, "not found");
            }
        }
    }

    write_json_error(&mut stream, 405, "method not allowed")
}

fn handle_mcp_sse(
    mut stream: TcpStream,
    engine: Arc<TalonEngine>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    let hdrs = "HTTP/1.1 200 OK\r\n\
                Content-Type: text/event-stream; charset=utf-8\r\n\
                Cache-Control: no-cache\r\n\
                Connection: keep-alive\r\n\
                X-Content-Type-Options: nosniff\r\n\r\n";
    stream.write_all(hdrs.as_bytes())?;
    stream.write_all(b"event: endpoint\ndata: /mcp\n\n")?;
    let status = engine.status_json().to_compact_string();
    stream.write_all(format!("event: status\ndata: {status}\n\n").as_bytes())?;
    stream.flush()?;

    // Keep SSE channel alive with periodic heartbeats until client disconnects or server shuts down.
    while !shutdown.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_secs(5));
        if stream.write_all(b": ping\n\n").and_then(|()| stream.flush()).is_err() {
            break;
        }
    }
    Ok(())
}

fn write_json(stream: &mut TcpStream, status_code: u16, value: &JsonValue) -> io::Result<()> {
    let body = value.to_compact_string();
    write_response(
        stream,
        status_code,
        reason_phrase(status_code),
        "application/json; charset=utf-8",
        body.as_bytes(),
        &[("Cache-Control", "no-store")],
    )
}

fn write_json_error(stream: &mut TcpStream, status_code: u16, message: &str) -> io::Result<()> {
    let body = JsonValue::obj([
        ("ok", JsonValue::from(false)),
        ("error", JsonValue::from(message)),
    ]);
    write_json(stream, status_code, &body)
}

fn write_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut header = format!(
        "HTTP/1.1 {status_code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

const fn reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}
