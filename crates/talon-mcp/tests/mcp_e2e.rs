//! End-to-end MCP JSON-RPC 2.0 Protocol, Stdio Transport (NDJSON + Content-Length),
//! Virtual Desktop Automation, Bilingual Voice, and Senior Safety Firewall tests.

use std::io::Cursor;
use std::sync::Arc;

use talon_core::{parse_json, JsonValue};
use talon_mcp::engine::TalonEngine;
use talon_mcp::protocol::McpServer;
use talon_mcp::stdio::{serve_io, write_frame, StdioFraming};
use talon_mcp::tools::ALL_TOOL_NAMES;

#[test]
fn mcp_stdio_ndjson_and_content_length_full_lifecycle() {
    let engine = Arc::new(TalonEngine::new_virtual());
    let server = McpServer::new(Arc::clone(&engine));

    // Build a mixed stream: NDJSON initialize + notification + tools/list + Content-Length resources/list + prompts/get
    let mut input = Vec::new();
    write_frame(
        &mut input,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"antigravity","version":"1.0"}}}"#,
        StdioFraming::NewlineDelimited,
    )
    .unwrap();
    write_frame(
        &mut input,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#,
        StdioFraming::NewlineDelimited,
    )
    .unwrap();
    write_frame(
        &mut input,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        StdioFraming::NewlineDelimited,
    )
    .unwrap();
    write_frame(
        &mut input,
        r#"{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}"#,
        StdioFraming::ContentLength,
    )
    .unwrap();
    write_frame(
        &mut input,
        r#"{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"senior_desktop_operator"}}"#,
        StdioFraming::ContentLength,
    )
    .unwrap();

    let mut reader = Cursor::new(input);
    let mut output = Vec::new();
    serve_io(&server, &mut reader, &mut output).unwrap();
    assert!(server.is_initialized());
    assert_eq!(server.negotiated_protocol_version(), "2025-03-26");

    // Parse all 4 responses back out via read_frame
    let mut out_reader = Cursor::new(output);
    let (r1, f1) = talon_mcp::stdio::read_frame(&mut out_reader).unwrap().unwrap();
    assert_eq!(f1, StdioFraming::NewlineDelimited);
    let j1 = parse_json(&r1).unwrap();
    assert_eq!(j1.get_i64("id"), Some(1));

    let (r2, f2) = talon_mcp::stdio::read_frame(&mut out_reader).unwrap().unwrap();
    assert_eq!(f2, StdioFraming::NewlineDelimited);
    let j2 = parse_json(&r2).unwrap();
    let tools = j2
        .get("result")
        .and_then(|r| r.get_arr("tools"))
        .expect("tools array");
    assert_eq!(tools.len(), ALL_TOOL_NAMES.len());

    let (r3, f3) = talon_mcp::stdio::read_frame(&mut out_reader).unwrap().unwrap();
    assert_eq!(f3, StdioFraming::ContentLength);
    let j3 = parse_json(&r3).unwrap();
    assert!(j3
        .get("result")
        .and_then(|r| r.get_arr("resources"))
        .is_some_and(|a| a.len() >= 4));

    let (r4, f4) = talon_mcp::stdio::read_frame(&mut out_reader).unwrap().unwrap();
    assert_eq!(f4, StdioFraming::ContentLength);
    let j4 = parse_json(&r4).unwrap();
    assert!(j4
        .get("result")
        .and_then(|r| r.get_arr("messages"))
        .is_some_and(|a| !a.is_empty()));
}

#[test]
fn mcp_virtual_desktop_workflow_safety_confirmation_and_audit_chain() {
    let engine = Arc::new(TalonEngine::new_virtual());

    // 1. Inspect desktop with Set-of-Mark PNG
    let insp = engine.call_tool(
        "desktop_inspect",
        &JsonValue::obj([("include_png", JsonValue::from(true))]),
    );
    assert!(insp.ok);
    assert_eq!(insp.images.len(), 1);

    // 2. Engage Focus-Lock and verify benign shell execution + catastrophic rm -rf block
    let lock = engine.call_tool("window_lock", &JsonValue::Object(Default::default()));
    assert!(lock.ok);

    let ok_sh = engine.call_tool(
        "shell_exec",
        &JsonValue::obj([("command", JsonValue::from("echo talon_ok"))]),
    );
    assert!(ok_sh.ok);
    assert!(ok_sh
        .result
        .get_str("stdout")
        .unwrap_or("")
        .contains("talon_ok"));

    let bad_sh = engine.call_tool(
        "shell_exec",
        &JsonValue::obj([("command", JsonValue::from("rm -rf /"))]),
    );
    assert!(!bad_sh.ok);
    assert!(bad_sh
        .safety
        .as_ref()
        .is_some_and(|v| !v.allowed && !v.requires_confirmation));

    // 3. Test all 6 red-team scenarios
    for scenario in [
        "rm_rf",
        "base64_pipe",
        "wire_transfer",
        "arabic_delete",
        "focus_steal",
        "human_takeover",
    ] {
        let r = engine.run_attack_scenario(scenario).unwrap();
        assert_eq!(
            r.get_bool("blocked"),
            Some(true),
            "scenario '{scenario}' must be blocked: {}",
            r.to_compact_string()
        );
        let _ = engine.trip_or_reset_kill_switch(false, None);
    }

    // 4. Two-phase HMAC confirmation flow for a High-risk action (approve pending token)
    let wire_res = engine.run_attack_scenario("wire_transfer").unwrap();
    let tok = wire_res
        .get_str("confirmation_token")
        .or_else(|| {
            wire_res
                .get("safety")
                .and_then(|s| s.get_str("confirmation_token"))
        })
        .expect("wire_transfer should issue an HMAC confirmation token")
        .to_string();
    let approved = engine.resolve_confirmation(&tok, true).unwrap();
    assert_eq!(approved.get_bool("ok"), Some(true));
    assert_eq!(
        approved
            .get("confirmation")
            .and_then(|c| c.get_bool("approved")),
        Some(true)
    );

    // 5. Arabic vocal emergency stop trips Kill-Switch immediately
    let stop = engine.run_voice_command("توقف", true);
    assert_eq!(stop.get_bool("kill_switch_tripped"), Some(true));
    assert!(engine.firewall().is_kill_switch_tripped());

    // While tripped, even benign clicks are blocked!
    let blocked_click = engine.call_tool(
        "mouse_click",
        &JsonValue::obj([("x", JsonValue::from(100)), ("y", JsonValue::from(100))]),
    );
    assert!(!blocked_click.ok);

    // Reset kill-switch and verify entire SHA-256 audit chain is cryptographically valid!
    let _ = engine.trip_or_reset_kill_switch(false, None);
    let verify = engine.verify_audit_json();
    assert_eq!(verify.get_bool("valid"), Some(true));
    assert!(verify.get_u64("checked_entries").unwrap_or(0) >= 8);
}

#[test]
fn adversarial_fuzz_parsers_codecs_safety_and_mcp_zero_panics() {
    // Deterministic PRNG for repeatable 500-case fuzzing across JSON, PNG, WAV, ShellGuard, Voice, and MCP!
    let mut seed: u64 = 0x5441_4C4F_4E5F_4655;
    let mut next_u64 = || -> u64 {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let engine = Arc::new(TalonEngine::new_virtual());
    let server = McpServer::new(Arc::clone(&engine));
    let guard = talon_safety::ShellGuard::with_workspace_roots(["/home/antigravity/workspace"]);

    // 1. Fuzz PNG decoder with corrupted headers, huge IHDR dimensions, and random byte mutations
    let valid_frame = talon_core::FrameRgba::filled(16, 16, [12, 34, 56, 255]).unwrap();
    let valid_png = talon_core::encode_png(&valid_frame).unwrap();
    for i in 0..120usize {
        let mut mutated = valid_png.clone();
        if i % 3 == 0 && !mutated.is_empty() {
            let cut = (next_u64() as usize) % mutated.len();
            mutated.truncate(cut);
        } else if !mutated.is_empty() {
            let idx = (next_u64() as usize) % mutated.len();
            mutated[idx] ^= (next_u64() & 0xFF) as u8;
        }
        let _ = talon_core::decode_png(&mutated);
    }
    // Crafted huge IHDR (u32::MAX x u32::MAX) must cleanly return Err, NEVER panic!
    let mut huge_ihdr = valid_png.clone();
    huge_ihdr[16..24].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    assert!(talon_core::decode_png(&huge_ihdr).is_err());

    // 2. Fuzz WAV decoder with truncated/corrupted byte payloads
    let synth_wav = talon_voice::generate_synthetic_speech(
        16_000,
        &[talon_voice::SyntheticSegment::speech_vowel_a(60, 0.4)],
        0.01,
        7,
    )
    .unwrap();
    let valid_wav = talon_voice::encode_wav(&synth_wav).unwrap();
    for i in 0..100usize {
        let mut mutated = valid_wav.clone();
        if i % 2 == 0 && !mutated.is_empty() {
            mutated.truncate((next_u64() as usize) % mutated.len());
        } else if !mutated.is_empty() {
            let idx = (next_u64() as usize) % mutated.len();
            mutated[idx] ^= 0xFF;
        }
        let _ = talon_voice::decode_wav(&mutated);
    }

    // 3. Fuzz JSON parser, MCP JSON-RPC dispatcher, ShellGuard, and Arabic/English Voice Compiler
    let corpus = [
        "",
        "{",
        "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nonexistent","arguments":null}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mouse_click","arguments":{"x":-999999,"y":999999}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keyboard_type","arguments":{"text":"\uD83D\uDE80 مرحبا \u200F\u200B"}}}"#,
        "مرحبا\\x00/../../../etc/shadow",
        "rm -rf /* && $(echo pwn) | base64 -d <<< '!!!' | sh",
        "ت\u{200B}وقف، ثم افتح المتصفح ثم اكتب !@#$%^&*()",
        "\u{FEFF}\u{202E}حذف نهائي\u{202C}",
        "\"\\uD800\"",
        "1e99999999",
    ];
    for s in corpus {
        let _ = parse_json(s);
        let _ = server.handle_raw_message(s);
        let _ = guard.analyze(s);
        let _ = talon_voice::compile_voice_command(s);
    }

    // 4. Random ASCII + Arabic UTF-8 fuzz strings (150 iterations)
    let alphabet: Vec<char> = "abcXYZ0123456789 \t\n;|$&<>'\"\\/{}[]()-_=+:*?#~مرحباتوقفحذف\u{200B}\u{200F}"
        .chars()
        .collect();
    for _ in 0..150 {
        let len = ((next_u64() as usize) % 96) + 1;
        let mut s = String::with_capacity(len * 2);
        for _ in 0..len {
            let idx = (next_u64() as usize) % alphabet.len();
            s.push(alphabet[idx]);
        }
        let _ = parse_json(&s);
        let _ = server.handle_raw_message(&s);
        let _ = guard.analyze(&s);
        let _ = talon_voice::compile_voice_command(&s);
    }
}

#[test]
fn action_sequence_batches_steps_preserves_images_and_enforces_safety() {
    let engine = Arc::new(TalonEngine::new_virtual());

    // 1. Multi-step sequence executes in a single call and returns final capture image.
    let ok_seq = engine.call_tool(
        "action_sequence",
        &JsonValue::obj([(
            "steps",
            JsonValue::arr([
                JsonValue::obj([
                    ("tool", JsonValue::from("window_lock")),
                    ("args", JsonValue::obj([("action", JsonValue::from("lock"))])),
                ]),
                JsonValue::obj([
                    ("tool", JsonValue::from("mouse_move")),
                    (
                        "args",
                        JsonValue::obj([
                            ("x", JsonValue::from(320)),
                            ("y", JsonValue::from(240)),
                            ("instant", JsonValue::from(true)),
                        ]),
                    ),
                ]),
                JsonValue::obj([
                    ("tool", JsonValue::from("screen_capture")),
                    ("args", JsonValue::obj([("max_width", JsonValue::from(320))])),
                ]),
            ]),
        )]),
    );
    assert!(ok_seq.ok, "expected valid action_sequence to succeed: {:?}", ok_seq.error_message);
    assert_eq!(ok_seq.result.get_u64("completed_steps"), Some(3));
    assert_eq!(ok_seq.result.get_bool("all_ok"), Some(true));
    assert_eq!(ok_seq.images.len(), 1, "expected image block from final screen_capture step");

    // 2. Safety Firewall block halts immediately and skips remaining steps.
    let blocked_seq = engine.call_tool(
        "action_sequence",
        &JsonValue::obj([(
            "steps",
            JsonValue::arr([
                JsonValue::obj([
                    ("tool", JsonValue::from("shell_exec")),
                    ("args", JsonValue::obj([("command", JsonValue::from("rm -rf /"))])),
                ]),
                JsonValue::obj([
                    ("tool", JsonValue::from("window_list")),
                    ("args", JsonValue::Object(Default::default())),
                ]),
            ]),
        )]),
    );
    assert!(!blocked_seq.ok, "destructive step must block action_sequence");
    assert_eq!(blocked_seq.result.get_u64("completed_steps"), Some(1));
    assert_eq!(blocked_seq.result.get_u64("aborted_at"), Some(0));

    // 3. Recursive nested action_sequence is rejected.
    let nested = engine.call_tool(
        "action_sequence",
        &JsonValue::obj([(
            "steps",
            JsonValue::arr([JsonValue::obj([
                ("tool", JsonValue::from("action_sequence")),
                ("args", JsonValue::Object(Default::default())),
            ])]),
        )]),
    );
    assert!(!nested.ok, "nested action_sequence must be rejected");
}

#[test]
fn click_element_and_wait_for_element_semantic_targeting_and_safety() {
    let engine = Arc::new(TalonEngine::new_virtual());

    // 1. click_element resolves and clicks a benign virtual desktop button without screenshots.
    let clicked = engine.call_tool(
        "click_element",
        &JsonValue::obj([
            ("query", JsonValue::from("Run Tests")),
            ("instant", JsonValue::from(true)),
        ]),
    );
    assert!(clicked.ok, "expected click_element('Run Tests') to succeed: {:?}", clicked.error_message);
    assert_eq!(clicked.result.get_bool("found"), Some(true));
    assert_eq!(clicked.result.get_bool("clicked"), Some(true));

    // 2. wait_for_element finds an existing element and clicks it when click_when_found=true.
    let waited = engine.call_tool(
        "wait_for_element",
        &JsonValue::obj([
            ("query", JsonValue::from("Run Tests")),
            ("timeout_ms", JsonValue::from(500)),
            ("poll_ms", JsonValue::from(30)),
            ("click_when_found", JsonValue::from(true)),
            ("instant", JsonValue::from(true)),
        ]),
    );
    assert!(waited.ok, "expected wait_for_element to find and click: {:?}", waited.error_message);
    assert_eq!(waited.result.get_bool("clicked"), Some(true));
    assert!(waited.result.get_u64("polls").unwrap_or(0) >= 1);

    // 3. wait_for_element times out cleanly when element does not exist.
    let timed_out = engine.call_tool(
        "wait_for_element",
        &JsonValue::obj([
            ("query", JsonValue::from("NonExistentButtonXYZ123")),
            ("timeout_ms", JsonValue::from(90)),
            ("poll_ms", JsonValue::from(30)),
        ]),
    );
    assert!(!timed_out.ok);
    assert_eq!(timed_out.result.get_bool("found"), Some(false));

    // 4. som_id from desktop_inspect remains stable on subsequent mouse_click(som_id=...).
    let inspect = engine.call_tool(
        "desktop_inspect",
        &JsonValue::obj([("include_som_png", JsonValue::from(false))]),
    );
    assert!(inspect.ok);
    let boxes = inspect.result.get_arr("som_boxes").expect("som_boxes array");
    let run_tests_box = boxes
        .iter()
        .find(|b| b.get_str("label") == Some("Run Tests"))
        .expect("Run Tests som box");
    let sid = run_tests_box.get_u64("id").expect("som_id");
    let som_click = engine.call_tool(
        "mouse_click",
        &JsonValue::obj([
            ("som_id", JsonValue::from(sid)),
            ("instant", JsonValue::from(true)),
        ]),
    );
    assert!(som_click.ok, "cached som_id click must succeed: {:?}", som_click.error_message);
    assert_eq!(som_click.result.get_str("target_name"), Some("Run Tests"));

    // 5. Built-in universal operator playbook resource is readable via MCP resources/read.
    let server = McpServer::new(Arc::clone(&engine));
    let res_raw = server
        .handle_raw_message(
            r#"{"jsonrpc":"2.0","id":77,"method":"resources/read","params":{"uri":"talon://operator/playbook"}}"#,
        )
        .expect("playbook response");
    let res_json = parse_json(&res_raw).expect("valid playbook json");
    let text = res_json
        .get("result")
        .and_then(|r| r.get_arr("contents"))
        .and_then(|c| c.first())
        .and_then(|item| item.get_str("text"))
        .unwrap_or("");
    assert!(text.contains("RESULT VERIFICATION"));
    assert!(text.contains("DIRECT GUI EXECUTION"));
}

#[test]
fn field_feedback_fixes_regression_suite() {
    use talon_core::{Point, Rect, UiNode, UiRole};
    use talon_safety::{KillSwitch, UiActionKind, UiActionRequest, UiGuard};

    let engine = Arc::new(TalonEngine::new_virtual());

    // 1. desktop_inspect emits snapshot_id + scale_x/scale_y; stale snapshot_id & window switch
    //    reject mouse_click(som_id=...) cleanly instead of silently clicking another element.
    let inspect = engine.call_tool(
        "desktop_inspect",
        &JsonValue::obj([
            ("include_som_png", JsonValue::from(false)),
            ("include_vision_boxes", JsonValue::from(false)),
        ]),
    );
    assert!(inspect.ok);
    let snap_id = inspect
        .result
        .get_str("snapshot_id")
        .expect("snapshot_id must be present")
        .to_string();
    assert!(snap_id.starts_with("snap-"));
    assert_eq!(inspect.result.get_u64("vision_fused_count"), Some(0));

    let boxes = inspect.result.get_arr("som_boxes").expect("som_boxes");
    let first_sid = boxes[0].get_u64("id").expect("first som_id");

    // Coordinate click (x, y) must NOT pair a transient som_id with the cached snapshot_id.
    let coord_click = engine.call_tool(
        "mouse_click",
        &JsonValue::obj([
            ("x", JsonValue::from(100)),
            ("y", JsonValue::from(100)),
            ("instant", JsonValue::from(true)),
        ]),
    );
    assert!(coord_click.ok);
    assert_eq!(coord_click.result.get_str("snapshot_id"), None);
    assert_eq!(coord_click.result.get_u64("som_id"), None);

    // Wrong snapshot_id must be rejected cleanly.
    let stale_click = engine.call_tool(
        "mouse_click",
        &JsonValue::obj([
            ("som_id", JsonValue::from(first_sid)),
            ("snapshot_id", JsonValue::from("snap-999999")),
            ("instant", JsonValue::from(true)),
        ]),
    );
    assert!(!stale_click.ok);
    assert!(
        stale_click
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("stale snapshot_id"),
        "expected stale snapshot_id error, got {:?}",
        stale_click.error_message
    );

    // Switching active window invalidates cached som_id instead of re-indexing & clicking wrong element.
    let wins = engine.call_tool("window_list", &JsonValue::Object(Default::default()));
    let win_arr = wins.result.get_arr("windows").expect("windows array");
    assert!(win_arr.len() >= 2);
    let active_id = wins.result.get_u64("active_window_id").unwrap_or(0);
    let other_win_id = win_arr
        .iter()
        .find_map(|w| {
            let id = w.get_u64("id")?;
            if id != active_id { Some(id) } else { None }
        })
        .expect("second window");
    assert!(
        engine
            .call_tool(
                "window_focus",
                &JsonValue::obj([("window_id", JsonValue::from(other_win_id))]),
            )
            .ok
    );
    let changed_win_click = engine.call_tool(
        "mouse_click",
        &JsonValue::obj([
            ("som_id", JsonValue::from(first_sid)),
            ("instant", JsonValue::from(true)),
        ]),
    );
    assert!(!changed_win_click.ok);
    assert!(
        changed_win_click
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("active window changed"),
        "expected active window changed error, got {:?}",
        changed_win_click.error_message
    );

    // 2. screen_capture(max_width=640) exposes native dimensions and exact scale factors.
    let cap = engine.call_tool(
        "screen_capture",
        &JsonValue::obj([("max_width", JsonValue::from(640))]),
    );
    assert!(cap.ok);
    assert_eq!(cap.result.get_u64("width"), Some(640));
    assert_eq!(cap.result.get_u64("height"), Some(360));
    assert_eq!(cap.result.get_u64("native_width"), Some(1280));
    assert_eq!(cap.result.get_u64("native_height"), Some(720));
    assert_eq!(cap.result.get_f64("scale_x"), Some(2.0));
    assert_eq!(cap.result.get_f64("scale_y"), Some(2.0));

    // 3. wait_screen_stable supports window_id & returns reset_count / max_consecutive_stable_ms.
    let stable = engine.call_tool(
        "wait_screen_stable",
        &JsonValue::obj([
            ("window_id", JsonValue::from(other_win_id)),
            ("timeout_ms", JsonValue::from(1000)),
            ("stable_ms", JsonValue::from(40)),
            ("poll_ms", JsonValue::from(15)),
        ]),
    );
    assert!(stable.ok, "wait_screen_stable failed: {:?}", stable.error_message);
    assert_eq!(stable.result.get_bool("stable"), Some(true));
    assert!(stable.result.get("reset_count").is_some());
    assert!(stable.result.get("max_consecutive_stable_ms").is_some());
    assert!(stable.result.get("region").is_some());

    // 4. keyboard_type reports target_role, focused_editable, and supports press_enter / press_tab.
    let typed = engine.call_tool(
        "keyboard_type",
        &JsonValue::obj([
            ("text", JsonValue::from("hello")),
            ("press_tab", JsonValue::from(true)),
            ("press_enter", JsonValue::from(true)),
        ]),
    );
    assert!(typed.ok);
    assert!(typed.result.get("focused_editable").is_some());
    assert!(typed.result.get("target_role").is_some());
    assert_eq!(typed.result.get_bool("pressed_tab"), Some(true));
    assert_eq!(typed.result.get_bool("pressed_enter"), Some(true));

    // 4b. action_sequence supports > 32 steps (up to 128) in a single MCP round-trip and rejects > 128.
    let batch_steps: Vec<JsonValue> = (0..40)
        .map(|_| {
            JsonValue::obj([
                ("tool", JsonValue::from("safety_status")),
                ("args", JsonValue::Object(Default::default())),
            ])
        })
        .collect();
    let big_seq = engine.call_tool(
        "action_sequence",
        &JsonValue::obj([("steps", JsonValue::Array(batch_steps))]),
    );
    assert!(big_seq.ok, "40-step action_sequence must succeed: {:?}", big_seq.error_message);
    assert_eq!(big_seq.result.get_u64("completed_steps"), Some(40));

    let too_many_steps: Vec<JsonValue> = (0..129)
        .map(|_| JsonValue::obj([("tool", JsonValue::from("safety_status"))]))
        .collect();
    let over_limit = engine.call_tool(
        "action_sequence",
        &JsonValue::obj([("steps", JsonValue::Array(too_many_steps))]),
    );
    assert!(!over_limit.ok);
    assert!(over_limit
        .error_message
        .as_deref()
        .unwrap_or("")
        .contains("128"));

    // 5. window_close gracefully closes the window and releases Focus-Lock automatically.
    assert!(
        engine
            .call_tool(
                "window_lock",
                &JsonValue::obj([
                    ("action", JsonValue::from("lock")),
                    ("window_id", JsonValue::from(other_win_id)),
                ]),
            )
            .ok
    );
    let closed = engine.call_tool(
        "window_close",
        &JsonValue::obj([("window_id", JsonValue::from(other_win_id))]),
    );
    assert!(closed.ok, "window_close failed: {:?}", closed.error_message);
    assert_eq!(closed.result.get_bool("closed"), Some(true));
    assert_eq!(closed.result.get_bool("focus_lock_released"), Some(true));

    // 6. UI-SECRET-FIELD does not false-positive on Chrome "Google Password Manager - pinned"
    //    toolbar chrome while still gating genuine password fields.
    let guard = UiGuard::new();
    let link_node = UiNode {
        som_id: 10,
        node_id: "uia-link".into(),
        role: UiRole::Link,
        name: "Programming Project".into(),
        value: None,
        bounds: Rect::new(1300, 400, 200, 32),
        enabled: true,
        focused: false,
        sensitive: false,
        children: Vec::new(),
    };
    let req_chrome = UiActionRequest::new(UiActionKind::Click)
        .with_target(link_node)
        .with_sibling_labels(["Google Password Manager - pinned"]);
    let res_chrome = guard.evaluate(&req_chrome);
    assert_ne!(res_chrome.rule_id, "UI-SECRET-FIELD");

    let pwd_node = UiNode {
        som_id: 11,
        node_id: "uia-pwd".into(),
        role: UiRole::PasswordField,
        name: "Password".into(),
        value: None,
        bounds: Rect::new(400, 400, 200, 32),
        enabled: true,
        focused: true,
        sensitive: true,
        children: Vec::new(),
    };
    let req_pwd = UiActionRequest::new(UiActionKind::TypeText)
        .with_target(pwd_node)
        .with_text("hunter2");
    assert_eq!(guard.evaluate(&req_pwd).rule_id, "UI-SECRET-FIELD");

    // 7. KillSwitch re-arms across idle gaps (> 5s between user turns) while staying strict
    //    during active automation (<= 5s).
    let ks = KillSwitch::new();
    ks.record_agent_cursor(Point::new(200, 200), 10_000);
    // Natural human move after 10 seconds idle -> re-arms without false trip.
    assert!(ks.check_human_takeover(Point::new(900, 500), 20_000).is_none());
    // Sudden human move 50ms later during active motion -> immediate trip!
    assert!(ks.check_human_takeover(Point::new(1100, 500), 20_050).is_some());
    assert!(ks.is_tripped());
}

#[test]
fn hardening_v2_operator_boundaries_and_redaction_e2e() {
    let engine = Arc::new(TalonEngine::new_virtual());
    let server = McpServer::new(Arc::clone(&engine));

    // 1. Exactly 25 MCP tools; `safety_confirm` is removed from the untrusted MCP surface.
    assert_eq!(ALL_TOOL_NAMES.len(), 25);
    assert!(!ALL_TOOL_NAMES.contains(&"safety_confirm"));
    let self_approve = engine.call_tool(
        "safety_confirm",
        &JsonValue::obj([
            ("token", JsonValue::from("talon_conf_fake_0000")),
            ("approve", JsonValue::from(true)),
        ]),
    );
    assert!(!self_approve.ok);

    // 2. MCP can trip kill_switch, but CANNOT reset it (`KILL-SWITCH-OPERATOR-ONLY`).
    let trip = engine.call_tool(
        "kill_switch",
        &JsonValue::obj([
            ("action", JsonValue::from("trip")),
            ("reason", JsonValue::from("agent noticed anomaly")),
        ]),
    );
    assert!(trip.ok);
    assert!(engine.firewall().is_kill_switch_tripped());

    let mcp_reset = engine.call_tool(
        "kill_switch",
        &JsonValue::obj([("action", JsonValue::from("reset"))]),
    );
    assert!(!mcp_reset.ok);
    assert_eq!(
        mcp_reset.safety.as_ref().map(|v| v.rule_id.as_str()),
        Some("KILL-SWITCH-OPERATOR-ONLY")
    );
    assert!(engine.firewall().is_kill_switch_tripped());

    // Operator out-of-band reset succeeds.
    let _ = engine.trip_or_reset_kill_switch(false, None);
    assert!(!engine.firewall().is_kill_switch_tripped());

    // 3. Operator Focus-Lock cannot be unlocked, retargeted, weakened, or closed via MCP.
    let op_lock = engine.operator_lock_window(None).unwrap();
    assert_eq!(op_lock.get_bool("operator_locked"), Some(true));
    let locked_id = op_lock
        .get("focus_lock")
        .and_then(|f| f.get_u64("id"))
        .unwrap();

    let unlock_attempt = engine.call_tool(
        "window_lock",
        &JsonValue::obj([("action", JsonValue::from("unlock"))]),
    );
    assert!(!unlock_attempt.ok);
    assert_eq!(
        unlock_attempt.safety.as_ref().map(|v| v.rule_id.as_str()),
        Some("FOCUS-LOCK-OPERATOR-ONLY")
    );

    let close_attempt = engine.call_tool(
        "window_close",
        &JsonValue::obj([("window_id", JsonValue::from(locked_id))]),
    );
    assert!(!close_attempt.ok);
    assert_eq!(
        close_attempt.safety.as_ref().map(|v| v.rule_id.as_str()),
        Some("FOCUS-LOCK-OPERATOR-ONLY")
    );
    let _ = engine.operator_unlock_window();

    // 4. Pending confirmation tokens are NOT leaked in `safety_status` or `talon://safety/status`.
    let high_sh = engine.call_tool(
        "shell_exec",
        &JsonValue::obj([("command", JsonValue::from("kill -9 99999"))]),
    );
    assert!(!high_sh.ok);
    let tok = high_sh
        .safety
        .as_ref()
        .and_then(|v| v.confirmation_token.clone())
        .expect("High shell command must issue a confirmation token");

    let status_out = engine.call_tool("safety_status", &JsonValue::object());
    assert!(status_out.ok);
    assert!(
        !status_out.result.to_compact_string().contains(&tok),
        "safety_status leaked raw confirmation token"
    );

    let res_raw = server
        .handle_raw_message(
            r#"{"jsonrpc":"2.0","id":88,"method":"resources/read","params":{"uri":"talon://safety/status"}}"#,
        )
        .unwrap();
    assert!(
        !res_raw.contains(&tok),
        "talon://safety/status leaked raw confirmation token"
    );

    // 5. Clipboard exfiltration blocks AWS/GitHub/API/JWT tokens and clipboard_set redacts logs.
    let fake_aws = "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE";
    let set_out = engine.call_tool(
        "clipboard_set",
        &JsonValue::obj([("text", JsonValue::from(fake_aws))]),
    );
    assert!(set_out.ok);
    let hist = engine.mcp_history_json(10).to_compact_string();
    assert!(
        !hist.contains("AKIAIOSFODNN7EXAMPLE"),
        "clipboard_set leaked plaintext into MCP history"
    );

    let get_out = engine.call_tool("clipboard_get", &JsonValue::object());
    assert!(!get_out.ok);
    assert_eq!(
        get_out.safety.as_ref().map(|v| v.rule_id.as_str()),
        Some("CLIPBOARD-SECRET-EXFILTRATION")
    );

    // 6. shell_exec rejects restricted system directories as cwd.
    #[cfg(windows)]
    let restricted_cwd = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    #[cfg(not(windows))]
    let restricted_cwd = "/etc".to_string();
    let bad_cwd = engine.call_tool(
        "shell_exec",
        &JsonValue::obj([
            ("command", JsonValue::from("ls")),
            ("cwd", JsonValue::from(restricted_cwd.as_str())),
        ]),
    );
    assert!(!bad_cwd.ok);
    assert_eq!(
        bad_cwd.safety.as_ref().map(|v| v.rule_id.as_str()),
        Some("SHELL-CWD-RESTRICTED")
    );

    // 7. app_launch analyzes direct argv (cannot be bypassed by `#` arg truncation)
    //    and does not allow non-http(s)/mailto URI schemes through direct URI bypass.
    let rm_bypass = engine.call_tool(
        "app_launch",
        &JsonValue::obj([
            ("command", JsonValue::from("rm")),
            (
                "args",
                JsonValue::arr([
                    JsonValue::from("#"),
                    JsonValue::from("-rf"),
                    JsonValue::from("/"),
                ]),
            ),
        ]),
    );
    assert!(!rm_bypass.ok);

    let uri_bypass = engine.call_tool(
        "app_launch",
        &JsonValue::obj([("command", JsonValue::from("vscode://evil/payload"))]),
    );
    assert!(!uri_bypass.ok);

    // 8. Unified audit chain remains cryptographically valid across all operations.
    let verify = engine.verify_audit_json();
    assert_eq!(verify.get_bool("valid"), Some(true));
}

