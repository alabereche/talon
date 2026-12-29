//! TALON Embedded HTTP/1.1, RFC 6455 WebSocket, MCP Streamable HTTP/SSE, and
//! Mission Control Studio Server.

pub mod http;
pub mod ws;

pub use http::{ServerHandle, TalonHttpServer};
pub use ws::{encode_ws_frame, read_ws_frame, WsHub};

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::Duration;

    use talon_core::parse_json;
    use talon_mcp::engine::TalonEngine;

    use super::*;

    fn http_request(addr: std::net::SocketAddr, req: &str) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).expect("connect to test server");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (hdr, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code: u16 = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), body.to_string())
    }

    #[test]
    fn http_static_assets_rest_api_mcp_and_websocket_e2e() {
        let engine = Arc::new(TalonEngine::new_virtual());
        let server = TalonHttpServer::bind("127.0.0.1:0", Arc::clone(&engine)).unwrap();
        let mut handle = server.spawn_background();
        let addr = handle.local_addr();

        // 1. Static Mission Control Studio assets
        let (code, hdr, html) = http_request(addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(code, 200);
        assert!(hdr.contains("text/html"));
        assert!(html.contains("TALON"));

        let (code, _, css) = http_request(addr, "GET /styles.css HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(code, 200);
        assert!(css.len() > 1000);

        let (code, _, js) = http_request(addr, "GET /app.js HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(code, 200);
        assert!(js.len() > 1000);

        // 2. REST /api/status and /api/inspect?som=1
        let (code, _, status_body) =
            http_request(addr, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(code, 200);
        let status = parse_json(&status_body).unwrap();
        assert_eq!(status.get_str("policy_mode"), Some("SeniorGuard"));

        let (code, _, inspect_body) =
            http_request(addr, "GET /api/inspect?som=1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(code, 200);
        let inspect = parse_json(&inspect_body).unwrap();
        assert_eq!(inspect.get_u64("width"), Some(1280));
        assert!(inspect
            .get_str("image_png_base64")
            .is_some_and(|s| s.len() > 500));

        // 3. Red-Team attack simulation over REST
        let atk_payload = r#"{"scenario":"rm_rf"}"#;
        let atk_req = format!(
            "POST /api/safety/test-attack HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            atk_payload.len(),
            atk_payload
        );
        let (code, _, atk_body) = http_request(addr, &atk_req);
        assert_eq!(code, 200);
        let atk = parse_json(&atk_body).unwrap();
        assert_eq!(atk.get_bool("blocked"), Some(true));

        // 4. MCP JSON-RPC 2.0 over HTTP (`POST /mcp`)
        let mcp_init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
        let mcp_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            mcp_init.len(),
            mcp_init
        );
        let (code, _, mcp_body) = http_request(addr, &mcp_req);
        assert_eq!(code, 200);
        let mcp_val = parse_json(&mcp_body).unwrap();
        assert_eq!(
            mcp_val
                .get("result")
                .and_then(|r| r.get("serverInfo"))
                .and_then(|s| s.get_str("name")),
            Some("talon-mcp")
        );

        // 5. Bilingual Voice Command Kill-Switch over REST + Reset
        let voice_payload = r#"{"text":"توقف فوراً","execute":true}"#;
        let voice_req = format!(
            "POST /api/voice/command HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            voice_payload.len(),
            voice_payload
        );
        let (code, _, voice_body) = http_request(addr, &voice_req);
        assert_eq!(code, 200);
        let voice_val = parse_json(&voice_body).unwrap();
        assert_eq!(voice_val.get_bool("kill_switch_tripped"), Some(true));

        // 6. Live RFC 6455 WebSocket handshake + initial status frame + live broadcast
        let mut ws_stream = TcpStream::connect(addr).unwrap();
        ws_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let upgrade = format!(
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws_stream.write_all(upgrade.as_bytes()).unwrap();
        ws_stream.flush().unwrap();

        // Read HTTP 101 headers byte-by-byte until \r\n\r\n so we don't over-read WS frame bytes!
        let mut hdr_buf = Vec::new();
        let mut b = [0u8; 1];
        while !hdr_buf.ends_with(b"\r\n\r\n") {
            ws_stream.read_exact(&mut b).unwrap();
            hdr_buf.push(b[0]);
        }
        let hdr_str = String::from_utf8_lossy(&hdr_buf);
        assert!(hdr_str.contains("101 Switching Protocols"));
        assert!(hdr_str.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        // Receive welcome status frame
        let (op, data) = read_ws_frame(&mut ws_stream).unwrap().unwrap();
        assert_eq!(op, 0x1);
        let welcome_json = parse_json(std::str::from_utf8(&data).unwrap()).unwrap();
        assert_eq!(welcome_json.get_str("type"), Some("status"));

        // Trigger kill-switch reset and verify live WebSocket broadcasts arrive (audit_entry + kill_switch)!
        let _ = engine.trip_or_reset_kill_switch(false, None);
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (op_n, data_n) = read_ws_frame(&mut ws_stream).unwrap().unwrap();
            assert_eq!(op_n, 0x1);
            let ev_json = parse_json(std::str::from_utf8(&data_n).unwrap()).unwrap();
            if let Some(t) = ev_json.get_str("type") {
                seen.push(t.to_string());
            }
        }
        assert!(seen.iter().any(|t| t == "kill_switch"), "expected kill_switch event, got {:?}", seen);
        assert!(seen.iter().any(|t| t == "audit_entry"), "expected audit_entry event, got {:?}", seen);

        // 7. Cryptographic audit chain verification
        let (code, _, verify_body) =
            http_request(addr, "POST /api/audit/verify HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(code, 200);
        let v = parse_json(&verify_body).unwrap();
        assert_eq!(v.get_bool("valid"), Some(true));

        drop(ws_stream);
        handle.shutdown();
    }

    #[test]
    fn security_csrf_dns_rebinding_fuzz_and_concurrency_stress() {
        let engine = Arc::new(TalonEngine::new_virtual());
        let server = TalonHttpServer::bind("127.0.0.1:0", Arc::clone(&engine)).unwrap();
        let mut handle = server.spawn_background();
        let addr = handle.local_addr();

        // 1. Cross-Origin CSRF attack against /api/mcp/call MUST be blocked with 403!
        let csrf_body = r#"{"tool":"shell_exec","arguments":{"command":"echo pwned"}}"#;
        let csrf_req = format!(
            "POST /api/mcp/call HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.attacker.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            csrf_body.len(),
            csrf_body
        );
        let (code, _, body) = http_request(addr, &csrf_req);
        assert_eq!(code, 403, "cross-origin CSRF must be blocked: {body}");

        // 2. Cross-Site WebSocket Hijacking (evil Origin) MUST be blocked with 403!
        let cswh_req = "GET /ws HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.site\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let (code, _, _) = http_request(addr, cswh_req);
        assert_eq!(code, 403, "cross-site WebSocket hijack must be blocked");

        // 3. DNS Rebinding (non-loopback Host header) MUST be blocked with 403!
        let rebind_req = "GET /api/status HTTP/1.1\r\nHost: rebind.attacker.com:7788\r\n\r\n";
        let (code, _, _) = http_request(addr, rebind_req);
        assert_eq!(code, 403, "DNS rebinding Host must be blocked");

        // 4. Legitimate loopback Origin MUST succeed (200)!
        let good_orig_req = "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:7788\r\nOrigin: http://127.0.0.1:7788\r\n\r\n";
        let (code, _, _) = http_request(addr, good_orig_req);
        assert_eq!(code, 200);

        // 5. Malformed HTTP, invalid UTF-8, invalid JSON, huge Content-Length -> ZERO crashes!
        for raw_garbage in [
            "GARBAGE\r\n\r\n",
            "POST /api/mcp/call HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999\r\n\r\n",
            "POST /api/mcp/call HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n{bad!",
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nnull",
            "GET /../../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ] {
            let _ = http_request(addr, raw_garbage);
        }

        // 6. 32-thread concurrent stress test across /api/status, /api/audit, /api/mcp/call, /mcp
        let mut threads = Vec::new();
        for t in 0..32usize {
            threads.push(std::thread::spawn(move || {
                let req = match t % 4 {
                    0 => "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
                    1 => "GET /api/audit?limit=10 HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
                    2 => {
                        let b = r#"{"tool":"safety_status","arguments":{}}"#;
                        format!(
                            "POST /api/mcp/call HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                            b.len(),
                            b
                        )
                    }
                    _ => {
                        let b = r#"{"jsonrpc":"2.0","id":9,"method":"ping","params":{}}"#;
                        format!(
                            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                            b.len(),
                            b
                        )
                    }
                };
                let (c, _, _) = http_request(addr, &req);
                assert_eq!(c, 200, "thread {t} expected 200, got {c}");
            }));
        }
        for th in threads {
            th.join().expect("stress worker thread panicked");
        }

        // 7. Server still healthy & audit chain 100% intact after fuzz + 32-thread storm!
        let (code, _, vbody) = http_request(
            addr,
            "POST /api/audit/verify HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(code, 200);
        let v = parse_json(&vbody).unwrap();
        assert_eq!(v.get_bool("valid"), Some(true));

        handle.shutdown();
    }
}
