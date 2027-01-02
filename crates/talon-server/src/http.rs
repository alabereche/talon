//! Zero-dependency HTTP/1.1, MCP HTTP/SSE, WebSocket Upgrade, and Embedded Control Center
//! Server for TALON.
//!
//! Security model:
//! - Generates a per-session 256-bit OS-CSPRNG bearer token (`auth_token()`).
//! - All `/api/*` (except `/api/health`), `/mcp`, `/message`, and `/sse` require
//!   `Authorization: Bearer <token>` verified in constant time (`ct_eq`).
//! - `/ws` requires either `Authorization: Bearer <token>` or
//!   `Sec-WebSocket-Protocol: talon-auth.<token>`.
//! - Strictly validates `Host` and `Origin` (loopback host, no `@` userinfo, exact port match).
//! - Enforces bounded header lines, header count (`431`), strict `Content-Length` (`400`/`413`),
//!   JSON `Content-Type` (`415`), incremental body reading, and `Content-Security-Policy`.
//! - Disallows runtime policy downgrade to `PermissiveAuditOnly` (`403`).

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use talon_core::crypto::{ct_eq, hex_encode, os_random_bytes, zeroize_bytes};
use talon_core::{parse_json, JsonValue};
use talon_mcp::engine::TalonEngine;
use talon_mcp::protocol::McpServer;

use crate::ws::WsHub;

const INDEX_HTML: &str = include_str!("../../../web/index.html");
const STYLES_CSS: &str = include_str!("../../../web/styles.css");
const APP_JS: &str = include_str!("../../../web/app.js");
const FAVICON_ICO: &[u8] = include_bytes!("../../../web/favicon.ico");

const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_LINE_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_ACTIVE_HTTP_CONNECTIONS: usize = 128;
const MAX_LONG_LIVED_CONNECTIONS: usize = 32;

const WS_AUTH_SUBPROTOCOL_PREFIX: &str = "talon-auth.";

const HTML_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

struct ConnPermit(Arc<AtomicUsize>);
impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Running background HTTP/WS/SSE server handle with clean graceful shutdown.
pub struct ServerHandle {
    local_addr: SocketAddr,
    auth_token: Arc<String>,
    shutdown: Arc<AtomicBool>,
    join_handle: Option<thread::JoinHandle<()>>,
}

impl ServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the per-session 256-bit hex bearer token required for API/MCP/WS requests.
    pub fn auth_token(&self) -> &str {
        self.auth_token.as_str()
    }

    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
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

/// Embedded TALON Control Center HTTP/1.1 + WebSocket + MCP HTTP/SSE server.
pub struct TalonHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    auth_token: Arc<String>,
    engine: Arc<TalonEngine>,
    mcp: Arc<McpServer>,
    ws_hub: Arc<WsHub>,
    shutdown: Arc<AtomicBool>,
}

impl TalonHttpServer {
    /// Binds to `addr` (e.g. `"127.0.0.1:7788"` or `"127.0.0.1:0"` for ephemeral test port),
    /// generates a fresh 256-bit OS-CSPRNG session bearer token, and wires [`TalonEngine`]
    /// live events into the [`WsHub`].
    pub fn bind(addr: &str, engine: Arc<TalonEngine>) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;

        let mut token_bytes = os_random_bytes::<32>();
        let auth_token = Arc::new(hex_encode(&token_bytes));
        zeroize_bytes(&mut token_bytes);

        let ws_hub = Arc::new(WsHub::new());
        let hub_clone = Arc::clone(&ws_hub);
        engine.subscribe(Arc::new(move |ev| {
            hub_clone.broadcast_text(&ev.to_json().to_compact_string());
        }));

        let mcp = Arc::new(McpServer::new(Arc::clone(&engine)));

        Ok(Self {
            listener,
            local_addr,
            auth_token,
            engine,
            mcp,
            ws_hub,
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the per-session 256-bit hex bearer token required for API/MCP/WS requests.
    pub fn auth_token(&self) -> &str {
        self.auth_token.as_str()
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
            self.auth_token,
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
        let auth_token = Arc::clone(&self.auth_token);
        let shutdown = Arc::clone(&self.shutdown);
        let listener = self.listener;
        let engine = self.engine;
        let mcp = self.mcp;
        let ws_hub = self.ws_hub;
        let token_for_loop = Arc::clone(&self.auth_token);
        let join_handle = thread::spawn(move || {
            run_accept_loop(listener, token_for_loop, engine, mcp, ws_hub, shutdown);
        });
        ServerHandle {
            local_addr,
            auth_token,
            shutdown: self.shutdown,
            join_handle: Some(join_handle),
        }
    }
}

fn run_accept_loop(
    listener: TcpListener,
    auth_token: Arc<String>,
    engine: Arc<TalonEngine>,
    mcp: Arc<McpServer>,
    ws_hub: Arc<WsHub>,
    shutdown: Arc<AtomicBool>,
) {
    let active_http_conns = Arc::new(AtomicUsize::new(0));
    let long_lived_conns = Arc::new(AtomicUsize::new(0));

    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let prev = active_http_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_ACTIVE_HTTP_CONNECTIONS {
                    active_http_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    let _ = write_json_error(
                        &mut stream,
                        503,
                        "too many concurrent connections; try again shortly",
                    );
                    continue;
                }
                let permit = ConnPermit(Arc::clone(&active_http_conns));
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let tok = Arc::clone(&auth_token);
                let eng = Arc::clone(&engine);
                let mcp_s = Arc::clone(&mcp);
                let hub = Arc::clone(&ws_hub);
                let ll = Arc::clone(&long_lived_conns);
                let sd = Arc::clone(&shutdown);
                thread::spawn(move || {
                    let _ = handle_connection(stream, permit, ll, tok, eng, mcp_s, hub, sd);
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
    prefetched: Vec<u8>,
}

enum ParseError {
    Eof,
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
    Io(io::Error),
}

impl From<io::Error> for ParseError {
    fn from(e: io::Error) -> Self {
        ParseError::Io(e)
    }
}

/// Reads a single `\n`-terminated line up to `max_bytes`, preventing unbounded memory DoS.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Option<String>, ParseError> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len() + take > max_bytes {
                return Err(ParseError::HeadersTooLarge);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len() + len > max_bytes {
                return Err(ParseError::HeadersTooLarge);
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    let s = String::from_utf8(buf)
        .map_err(|_| ParseError::BadRequest("HTTP headers must be valid UTF-8"))?;
    Ok(Some(s))
}

fn parse_http_request(stream: &mut TcpStream) -> Result<HttpRequest, ParseError> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let Some(request_line) = read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES)? else {
        return Err(ParseError::Eof);
    };

    let line = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = line.split_whitespace();
    let method = parts
        .next()
        .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphabetic()))
        .ok_or(ParseError::BadRequest("invalid HTTP method"))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .filter(|t| t.starts_with('/'))
        .ok_or(ParseError::BadRequest("invalid HTTP request target"))?;
    let version = parts
        .next()
        .ok_or(ParseError::BadRequest("missing HTTP version"))?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") || parts.next().is_some() {
        return Err(ParseError::BadRequest("unsupported or malformed HTTP version"));
    }

    let (path, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q)),
        None => (raw_target.to_string(), None),
    };
    let query = parse_query_string(query_str.unwrap_or(""));

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut header_count = 0usize;
    let mut content_len_seen: Option<usize> = None;

    while let Some(hline) = read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES)? {
        let trimmed = hline.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(ParseError::HeadersTooLarge);
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(ParseError::BadRequest("malformed HTTP header line"));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key.is_empty() || key.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err(ParseError::BadRequest("invalid HTTP header name"));
        }

        if key == "transfer-encoding" {
            return Err(ParseError::BadRequest(
                "Transfer-Encoding is not supported; send explicit Content-Length",
            ));
        }
        if key == "content-length" {
            if content_len_seen.is_some() {
                return Err(ParseError::BadRequest("duplicate Content-Length header"));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError::BadRequest("invalid Content-Length header"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ParseError::PayloadTooLarge)?;
            if parsed > MAX_HTTP_BODY_BYTES {
                return Err(ParseError::PayloadTooLarge);
            }
            content_len_seen = Some(parsed);
        }
        if key == "host" && headers.contains_key("host") {
            return Err(ParseError::BadRequest("duplicate Host header"));
        }

        // Preserve comma-joined values for Sec-WebSocket-Protocol if repeated.
        if key == "sec-websocket-protocol" {
            headers
                .entry(key)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else {
            headers.insert(key, val);
        }
    }

    let content_len = content_len_seen.unwrap_or(0);
    // Read body incrementally so a lying Content-Length never pre-allocates 16 MiB upfront.
    let mut body = Vec::with_capacity(content_len.min(64 * 1024));
    if content_len > 0 {
        let mut limited = (&mut reader).take(content_len as u64);
        let read_n = limited.read_to_end(&mut body)?;
        if read_n != content_len {
            return Err(ParseError::BadRequest("incomplete HTTP request body"));
        }
    }

    let prefetched = reader.buffer().to_vec();

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
        prefetched,
    })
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

/// Parses a strict `host[:port]` authority (rejecting empty host, `@` userinfo, slashes,
/// whitespace, or non-numeric ports) and verifies it is a loopback host.
fn parse_loopback_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    let a = authority.trim();
    if a.is_empty()
        || a.contains('@')
        || a.contains('/')
        || a.contains('\\')
        || a.bytes().any(|b| b <= 0x20 || b >= 0x7F)
    {
        return None;
    }

    let (host, port_str) = if let Some(rest) = a.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        if after.is_empty() {
            (ip, None)
        } else {
            let p = after.strip_prefix(':')?;
            (ip, Some(p))
        }
    } else if let Some((h, p)) = a.split_once(':') {
        if p.contains(':') {
            return None;
        }
        (h, Some(p))
    } else {
        (a, None)
    };

    let is_loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    if !is_loopback {
        return None;
    }

    let port = match port_str {
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p.parse::<u16>().ok()?)
        }
        None => None,
    };

    Some((host, port))
}

fn is_valid_loopback_host(host_header: &str, expected_port: u16) -> bool {
    let Some((_host, port)) = parse_loopback_authority(host_header) else {
        return false;
    };
    match port {
        Some(p) => p == expected_port,
        None => true,
    }
}

fn is_valid_loopback_origin(origin: &str, expected_port: u16) -> bool {
    let o = origin.trim();
    let (default_port, after_scheme) = if let Some(rest) = o.strip_prefix("http://") {
        (80u16, rest)
    } else if let Some(rest) = o.strip_prefix("https://") {
        (443u16, rest)
    } else {
        return false;
    };
    // An Origin header must be strictly `scheme://host[:port]` with no path/query/userinfo.
    let Some((_host, port)) = parse_loopback_authority(after_scheme) else {
        return false;
    };
    port.unwrap_or(default_port) == expected_port
}

fn verify_bearer_header(req: &HttpRequest, expected_token: &str) -> bool {
    let Some(auth) = req.headers.get("authorization") else {
        return false;
    };
    let mut parts = auth.split_whitespace();
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(token) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    ct_eq(token.as_bytes(), expected_token.as_bytes())
}

/// Validates WebSocket authentication via `Authorization: Bearer <token>` OR
/// `Sec-WebSocket-Protocol: talon-auth.<token>`, returning the matched subprotocol to echo
/// in the `101 Switching Protocols` response when subprotocol auth was used.
fn verify_ws_auth(req: &HttpRequest, expected_token: &str) -> Result<Option<String>, ()> {
    if verify_bearer_header(req, expected_token) {
        return Ok(None);
    }
    if let Some(proto_hdr) = req.headers.get("sec-websocket-protocol") {
        for raw_proto in proto_hdr.split(',') {
            let proto = raw_proto.trim();
            if let Some(tok) = proto.strip_prefix(WS_AUTH_SUBPROTOCOL_PREFIX) {
                if ct_eq(tok.as_bytes(), expected_token.as_bytes()) {
                    return Ok(Some(proto.to_string()));
                }
            }
        }
    }
    Err(())
}

fn is_json_content_type(req: &HttpRequest) -> bool {
    let Some(ct) = req.headers.get("content-type") else {
        return false;
    };
    let media_type = ct.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
        || media_type
            .to_ascii_lowercase()
            .ends_with("+json")
}

#[allow(clippy::too_many_arguments)]
fn handle_connection(
    mut stream: TcpStream,
    http_permit: ConnPermit,
    long_lived_conns: Arc<AtomicUsize>,
    auth_token: Arc<String>,
    engine: Arc<TalonEngine>,
    mcp: Arc<McpServer>,
    ws_hub: Arc<WsHub>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    let req = match parse_http_request(&mut stream) {
        Ok(r) => r,
        Err(ParseError::Eof) => return Ok(()),
        Err(ParseError::BadRequest(msg)) => return write_json_error(&mut stream, 400, msg),
        Err(ParseError::HeadersTooLarge) => {
            return write_json_error(
                &mut stream,
                431,
                "request header fields too large or too many headers",
            );
        }
        Err(ParseError::PayloadTooLarge) => {
            return write_json_error(&mut stream, 413, "HTTP request body exceeds 16 MiB limit");
        }
        Err(ParseError::Io(e)) => return Err(e),
    };

    let local_addr = stream.local_addr().ok();
    let bound_loopback = local_addr.is_some_and(|a| a.ip().is_loopback());
    let local_port = local_addr.map(|a| a.port()).unwrap_or(0);

    // Anti-DNS-Rebinding guard: require a valid loopback Host header matching our port.
    if bound_loopback {
        match req.headers.get("host") {
            Some(host) if is_valid_loopback_host(host, local_port) => {}
            _ => {
                return write_json_error(
                    &mut stream,
                    403,
                    "forbidden: missing or invalid loopback Host header (DNS rebinding protection)",
                );
            }
        }
    }

    // Anti-CSRF / Cross-Site WebSocket Hijacking guard: whenever a browser supplies an Origin
    // header, require it to be an exact loopback origin matching our bound port.
    let allowed_origin = match req.headers.get("origin") {
        Some(origin) => {
            if bound_loopback && !is_valid_loopback_origin(origin, local_port) {
                return write_json_error(
                    &mut stream,
                    403,
                    "forbidden: cross-origin or port-mismatched browser requests are blocked",
                );
            }
            Some(origin.as_str())
        }
        None => None,
    };

    // CORS preflight support strictly for validated same-port loopback origins.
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

    // Public unauthenticated static UI assets + liveness check.
    if req.method == "GET" {
        match req.path.as_str() {
            "/" | "/index.html" => {
                return write_response(
                    &mut stream,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    INDEX_HTML.as_bytes(),
                    &[
                        ("Cache-Control", "no-cache"),
                        ("Content-Security-Policy", HTML_CSP_HEADER),
                    ],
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
            _ => {}
        }
    }

    // RFC 6455 WebSocket Upgrade: GET /ws (authenticated via Bearer or Sec-WebSocket-Protocol).
    if req.method == "GET" && req.path == "/ws" {
        let Ok(echo_proto) = verify_ws_auth(&req, &auth_token) else {
            return write_unauthorized(&mut stream);
        };
        let is_ws = req
            .headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        let Some(ws_key) = req.headers.get("sec-websocket-key") else {
            return write_json_error(&mut stream, 400, "missing WebSocket upgrade headers");
        };
        if !is_ws {
            return write_json_error(&mut stream, 400, "missing WebSocket upgrade headers");
        }
        let Some(ll_permit) = acquire_long_lived_permit(&long_lived_conns) else {
            return write_json_error(&mut stream, 503, "too many active WebSocket/SSE connections");
        };
        // Release short-lived HTTP slot now that the connection has transitioned to long-lived WS.
        drop(http_permit);
        let _ll_permit = ll_permit;
        let welcome = JsonValue::obj([
            ("type", JsonValue::from("status")),
            ("data", engine.status_json()),
        ])
        .to_compact_string();
        return ws_hub.handle_upgrade(
            stream,
            ws_key,
            echo_proto.as_deref(),
            &req.prefetched,
            Some(&welcome),
            shutdown,
        );
    }

    // All remaining endpoints (/api/*, /mcp, /message, /sse) require constant-time Bearer auth.
    if !verify_bearer_header(&req, &auth_token) {
        return write_unauthorized(&mut stream);
    }

    // MCP SSE endpoint: GET /sse
    if req.method == "GET" && req.path == "/sse" {
        let Some(ll_permit) = acquire_long_lived_permit(&long_lived_conns) else {
            return write_json_error(&mut stream, 503, "too many active WebSocket/SSE connections");
        };
        drop(http_permit);
        let _ll_permit = ll_permit;
        return handle_mcp_sse(stream, engine, shutdown);
    }

    // Authenticated GET API endpoints
    if req.method == "GET" {
        match req.path.as_str() {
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

    // Authenticated POST endpoints
    if req.method == "POST" {
        if !req.body.is_empty() && !is_json_content_type(&req) {
            return write_json_error(
                &mut stream,
                415,
                "unsupported media type: Content-Type must be application/json",
            );
        }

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
                let norm = mode.trim().to_ascii_lowercase().replace(['_', '-'], "");
                if matches!(norm.as_str(), "permissiveauditonly" | "permissive" | "auditonly") {
                    return write_json_error(
                        &mut stream,
                        403,
                        "forbidden: downgrading to PermissiveAuditOnly via HTTP API is prohibited",
                    );
                }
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
            "/api/focus-lock" => {
                let action = payload.get_str("action").unwrap_or("lock").to_ascii_lowercase();
                match action.as_str() {
                    "lock" | "engage" => {
                        let win_id = payload.get_u64("window_id");
                        match engine.operator_lock_window(win_id) {
                            Ok(v) => return write_json(&mut stream, 200, &v),
                            Err(e) => return write_json_error(&mut stream, 400, &e.to_string()),
                        }
                    }
                    "unlock" | "release" | "clear" => {
                        let v = engine.operator_unlock_window();
                        return write_json(&mut stream, 200, &v);
                    }
                    other => {
                        return write_json_error(
                            &mut stream,
                            400,
                            &format!("unknown focus-lock action '{other}'; expected 'lock' or 'unlock'"),
                        );
                    }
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

fn acquire_long_lived_permit(counter: &Arc<AtomicUsize>) -> Option<ConnPermit> {
    let prev = counter.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_LONG_LIVED_CONNECTIONS {
        counter.fetch_sub(1, Ordering::AcqRel);
        None
    } else {
        Some(ConnPermit(Arc::clone(counter)))
    }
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

    while !shutdown.load(Ordering::SeqCst) {
        for _ in 0..50 {
            if shutdown.load(Ordering::SeqCst) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
        if stream.write_all(b": ping\n\n").and_then(|()| stream.flush()).is_err() {
            break;
        }
    }
    Ok(())
}

fn write_unauthorized(stream: &mut TcpStream) -> io::Result<()> {
    let body = JsonValue::obj([
        ("ok", JsonValue::from(false)),
        (
            "error",
            JsonValue::from("unauthorized: missing or invalid TALON session bearer token"),
        ),
    ])
    .to_compact_string();
    write_response(
        stream,
        401,
        reason_phrase(401),
        "application/json; charset=utf-8",
        body.as_bytes(),
        &[
            ("Cache-Control", "no-store"),
            ("WWW-Authenticate", "Bearer realm=\"talon\""),
        ],
    )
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
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}
