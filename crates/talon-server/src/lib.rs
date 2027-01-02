//! TALON Embedded HTTP/1.1, RFC 6455 WebSocket, MCP Streamable HTTP/SSE, and
//! Control Center Server.

pub mod http;
pub mod ws;

pub use http::{ServerHandle, TalonHttpServer};
pub use ws::{encode_ws_frame, read_ws_frame, read_ws_frame_strict, WsHub};

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};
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
        let tok = handle.auth_token().to_string();
        let host = format!("127.0.0.1:{}", addr.port());

        // 1. Static Control Center assets (public, with CSP on HTML)
        let (code, hdr, html) = http_request(addr, &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert_eq!(code, 200);
        assert!(hdr.contains("text/html"));
        assert!(hdr.contains("Content-Security-Policy:"));
        assert!(html.contains("TALON"));

        let (code, _, css) =
            http_request(addr, &format!("GET /styles.css HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert_eq!(code, 200);
        assert!(css.len() > 1000);

        let (code, _, js) =
            http_request(addr, &format!("GET /app.js HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert_eq!(code, 200);
        assert!(js.len() > 1000);

        // 2. REST /api/status and /api/inspect?som=1 with Bearer auth
        let (code, _, status_body) = http_request(
            addr,
            &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\n\r\n"),
        );
        assert_eq!(code, 200);
        let status = parse_json(&status_body).unwrap();
        assert_eq!(status.get_str("policy_mode"), Some("SeniorGuard"));

        let (code, _, inspect_body) = http_request(
            addr,
            &format!("GET /api/inspect?som=1 HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\n\r\n"),
        );
        assert_eq!(code, 200);
        let inspect = parse_json(&inspect_body).unwrap();
        assert_eq!(inspect.get_u64("width"), Some(1280));
        assert!(inspect
            .get_str("image_png_base64")
            .is_some_and(|s| s.len() > 500));

        // 3. Safety attack verification over REST
        let atk_payload = r#"{"scenario":"rm_rf"}"#;
        let atk_req = format!(
            "POST /api/safety/test-attack HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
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
            "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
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

        // 5. Bilingual Voice Command Kill-Switch over REST + Operator Focus-Lock
        let voice_payload = r#"{"text":"توقف فوراً","execute":true}"#;
        let voice_req = format!(
            "POST /api/voice/command HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            voice_payload.len(),
            voice_payload
        );
        let (code, _, voice_body) = http_request(addr, &voice_req);
        assert_eq!(code, 200);
        let voice_val = parse_json(&voice_body).unwrap();
        assert_eq!(voice_val.get_bool("kill_switch_tripped"), Some(true));

        // 6. Live RFC 6455 WebSocket handshake with Sec-WebSocket-Protocol subprotocol auth
        let mut ws_stream = TcpStream::connect(addr).unwrap();
        ws_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let subproto = format!("talon-auth.{tok}");
        let upgrade = format!(
            "GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {subproto}\r\n\r\n"
        );
        ws_stream.write_all(upgrade.as_bytes()).unwrap();
        ws_stream.flush().unwrap();

        let mut hdr_buf = Vec::new();
        let mut b = [0u8; 1];
        while !hdr_buf.ends_with(b"\r\n\r\n") {
            ws_stream.read_exact(&mut b).unwrap();
            hdr_buf.push(b[0]);
        }
        let hdr_str = String::from_utf8_lossy(&hdr_buf);
        assert!(hdr_str.contains("101 Switching Protocols"));
        assert!(hdr_str.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(hdr_str.contains(&format!("Sec-WebSocket-Protocol: {subproto}")));

        // Receive welcome status frame
        let (op, data) = read_ws_frame(&mut ws_stream).unwrap().unwrap();
        assert_eq!(op, 0x1);
        let welcome_json = parse_json(std::str::from_utf8(&data).unwrap()).unwrap();
        assert_eq!(welcome_json.get_str("type"), Some("status"));

        // Trigger kill-switch reset and verify live WebSocket broadcasts arrive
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
        let (code, _, verify_body) = http_request(
            addr,
            &format!("POST /api/audit/verify HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\nContent-Length: 0\r\n\r\n"),
        );
        assert_eq!(code, 200);
        let v = parse_json(&verify_body).unwrap();
        assert_eq!(v.get_bool("valid"), Some(true));

        drop(ws_stream);
        handle.shutdown();
    }

    #[test]
    fn security_auth_csrf_dns_rebinding_framing_and_concurrency_stress() {
        let engine = Arc::new(TalonEngine::new_virtual());
        let server = TalonHttpServer::bind("127.0.0.1:0", Arc::clone(&engine)).unwrap();
        let mut handle = server.spawn_background();
        let addr = handle.local_addr();
        let tok = handle.auth_token().to_string();
        let host = format!("127.0.0.1:{}", addr.port());

        // 1. Missing/invalid Bearer auth on API, MCP, and WS MUST return 401
        let (code, hdr, _) =
            http_request(addr, &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert_eq!(code, 401);
        assert!(hdr.contains("WWW-Authenticate: Bearer"));

        let (code, _, _) = http_request(
            addr,
            &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer deadbeef\r\n\r\n"),
        );
        assert_eq!(code, 401);

        let unauth_ws = format!(
            "GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        let (code, _, _) = http_request(addr, &unauth_ws);
        assert_eq!(code, 401);

        // 2. Cross-Origin CSRF & `@` userinfo bypass & port mismatch MUST return 403
        for bad_origin in [
            "https://evil.attacker.example",
            &format!("http://localhost@evil.com:{}", addr.port()),
            "http://127.0.0.1:9999",
        ] {
            let req = format!(
                "GET /api/status HTTP/1.1\r\nHost: {host}\r\nOrigin: {bad_origin}\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let (code, _, body) = http_request(addr, &req);
            assert_eq!(code, 403, "origin '{bad_origin}' must be blocked: {body}");
        }

        // 3. DNS Rebinding (missing, empty, non-loopback, or `@` Host) MUST return 403
        for bad_host in [
            "rebind.attacker.com:7788",
            "localhost@evil.com",
            "",
        ] {
            let req = format!("GET /api/status HTTP/1.1\r\nHost: {bad_host}\r\nAuthorization: Bearer {tok}\r\n\r\n");
            let (code, _, _) = http_request(addr, &req);
            assert_eq!(code, 403, "Host '{bad_host}' must be blocked");
        }

        // 4. Legitimate exact-port loopback Origin MUST succeed (200)
        let good_orig_req = format!(
            "GET /api/status HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nAuthorization: Bearer {tok}\r\n\r\n"
        );
        let (code, _, _) = http_request(addr, &good_orig_req);
        assert_eq!(code, 200);

        // 5. Runtime policy downgrade to PermissiveAuditOnly MUST return 403
        let downgrade_body = r#"{"mode":"PermissiveAuditOnly"}"#;
        let downgrade_req = format!(
            "POST /api/safety/mode HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            downgrade_body.len(),
            downgrade_body
        );
        let (code, _, _) = http_request(addr, &downgrade_req);
        assert_eq!(code, 403);

        // 6. Header count > 64 MUST return 431
        let mut many_hdrs = format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\n");
        for i in 0..70 {
            many_hdrs.push_str(&format!("X-Pad-{i}: val\r\n"));
        }
        many_hdrs.push_str("\r\n");
        let (code, _, _) = http_request(addr, &many_hdrs);
        assert_eq!(code, 431);

        // 7. Non-JSON Content-Type on JSON POST MUST return 415
        let text_body = r#"{"tool":"safety_status"}"#;
        let text_req = format!(
            "POST /api/mcp/call HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            text_body.len(),
            text_body
        );
        let (code, _, _) = http_request(addr, &text_req);
        assert_eq!(code, 415);

        // 8. Duplicate Content-Length / Transfer-Encoding MUST return 400; huge body -> 413
        let dup_cl = format!(
            "POST /api/mcp/call HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert_eq!(http_request(addr, &dup_cl).0, 400);

        let te_req = format!(
            "POST /api/mcp/call HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        );
        assert_eq!(http_request(addr, &te_req).0, 400);

        let huge_cl = format!(
            "POST /api/mcp/call HTTP/1.1\r\nHost: {host}\r\nContent-Length: 999999999\r\n\r\n"
        );
        assert_eq!(http_request(addr, &huge_cl).0, 413);

        // 9. Strict RFC 6455 frame validation rejects unmasked client frames & >125B control frames
        let unmasked_client_frame = encode_ws_frame(0x1, b"hello");
        assert!(read_ws_frame_strict(&mut Cursor::new(&unmasked_client_frame), true).is_err());

        let big_ping = vec![0x89, 126, 0x00, 126]; // opcode 0x9 (Ping) with len 126 (> 125)
        assert!(read_ws_frame_strict(&mut Cursor::new(&big_ping), false).is_err());

        // 10. 32-thread concurrent stress test
        let mut threads = Vec::new();
        for t in 0..32usize {
            let h = host.clone();
            let tk = tok.clone();
            threads.push(std::thread::spawn(move || {
                let req = match t % 4 {
                    0 => format!("GET /api/status HTTP/1.1\r\nHost: {h}\r\nAuthorization: Bearer {tk}\r\n\r\n"),
                    1 => format!("GET /api/audit?limit=10 HTTP/1.1\r\nHost: {h}\r\nAuthorization: Bearer {tk}\r\n\r\n"),
                    2 => {
                        let b = r#"{"tool":"safety_status","arguments":{}}"#;
                        format!(
                            "POST /api/mcp/call HTTP/1.1\r\nHost: {h}\r\nAuthorization: Bearer {tk}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            b.len(),
                            b
                        )
                    }
                    _ => {
                        let b = r#"{"jsonrpc":"2.0","id":9,"method":"ping","params":{}}"#;
                        format!(
                            "POST /mcp HTTP/1.1\r\nHost: {h}\r\nAuthorization: Bearer {tk}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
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

        handle.shutdown();
    }
}
