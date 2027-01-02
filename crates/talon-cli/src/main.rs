//! TALON CLI (`talon`) — Computer-Use MCP Server & Safety Firewall
//! (Rust + vendored C11, zero external crate dependencies).

use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use talon_core::{
    audit::AuditLedger, crypto::zeroize_bytes, decode_png, detect_ui_boxes, encode_png, frame_diff,
    is_native_vision_enabled, render_som, AuditRecordInput, FrameRgba, JsonValue, Rect, RiskLevel,
};
use talon_mcp::engine::{TalonEngine, TALON_VERSION};
use talon_mcp::protocol::McpServer;
use talon_mcp::stdio::serve_stdio;
use talon_os::{is_native_x11_enabled, BackendMode};
use talon_safety::{FirewallConfig, PolicyMode, ShellGuard};
use talon_server::TalonHttpServer;
use talon_voice::{generate_synthetic_speech, SyntheticSegment, VadEngine, VoicePipeline};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let res = match args[0].as_str() {
        "mcp" => cmd_mcp(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        "demo" => cmd_demo(&args[1..]),
        "audit" => cmd_audit(&args[1..]),
        "init-mcp" => cmd_init_mcp(&args[1..]),
        "bench" => cmd_bench(),
        "--version" | "-V" | "version" => {
            println!(
                "talon {} (native_vision={}, native_x11={})",
                TALON_VERSION,
                is_native_vision_enabled(),
                is_native_x11_enabled()
            );
            Ok(())
        }
        other => Err(format!(
            "unknown subcommand '{other}'. Run `talon --help` for usage."
        )),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("talon error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "TALON v{TALON_VERSION} — Computer-Use MCP Server & Safety Firewall (Rust + C11)\n\n\
         USAGE:\n  \
           talon <COMMAND> [OPTIONS]\n\n\
         COMMANDS:\n  \
           mcp       Start MCP JSON-RPC 2.0 server over stdio (for mcp_config.json)\n  \
           serve     Start Control Center UI + WebSocket + HTTP/SSE MCP server\n  \
           demo      Run an end-to-end safety, vision, bilingual & audit demonstration\n  \
           audit     Verify SHA-256 / HMAC-SHA256 audit logs (`talon audit verify <file> [--audit-key <path>]`)\n  \
           init-mcp  Print MCP client `mcp_config.json` snippet\n  \
           bench     Run C11 vision, ShellGuard AST, Voice DSP & SHA-256 ledger microbenchmarks\n  \
           version   Print version and native acceleration status\n\n\
         COMMON OPTIONS:\n  \
           --backend auto|x11|virtual           Desktop driver backend (default: auto; virtual for demo)\n  \
           --display <DISPLAY>                  Explicit X11 display (e.g. :0 or :99)\n  \
           --policy senior|readonly|permissive  Safety Firewall mode (default: $TALON_POLICY_MODE or senior)\n  \
           --audit-log <PATH>                   Persist hash-chained audit ledger to JSONL\n  \
           --audit-key <PATH>                   32-byte raw or 64-hex-char HMAC-SHA256 key file for audit chain\n\n\
         SERVE OPTIONS:\n  \
           --host <IP>                          Bind host (default: 127.0.0.1)\n  \
           --port <PORT>                        Bind port (default: 7788)\n  \
           --unsafe-bind-non-loopback           Explicitly allow binding --host outside loopback\n"
    );
}

#[derive(Default)]
struct CommonOpts {
    backend: Option<String>,
    display: Option<String>,
    policy: Option<String>,
    audit_log: Option<PathBuf>,
    audit_key: Option<PathBuf>,
    host: String,
    port: u16,
    unsafe_bind_non_loopback: bool,
    os_target: String,
    bin_path: Option<String>,
}

fn parse_opts(args: &[String]) -> Result<CommonOpts, String> {
    let mut opts = CommonOpts {
        host: "127.0.0.1".to_string(),
        port: 7788,
        os_target: "all".to_string(),
        ..Default::default()
    };
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--backend" => {
                opts.backend = Some(next_val(args, &mut i, "--backend")?);
            }
            "--display" => {
                opts.display = Some(next_val(args, &mut i, "--display")?);
            }
            "--policy" => {
                opts.policy = Some(next_val(args, &mut i, "--policy")?);
            }
            "--audit-log" => {
                opts.audit_log = Some(PathBuf::from(next_val(args, &mut i, "--audit-log")?));
            }
            "--audit-key" => {
                opts.audit_key = Some(PathBuf::from(next_val(args, &mut i, "--audit-key")?));
            }
            "--host" => {
                opts.host = next_val(args, &mut i, "--host")?;
            }
            "--port" => {
                let p = next_val(args, &mut i, "--port")?;
                opts.port = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port '{p}'"))?;
            }
            "--unsafe-bind-non-loopback" => {
                opts.unsafe_bind_non_loopback = true;
            }
            "--os" => {
                opts.os_target = next_val(args, &mut i, "--os")?;
            }
            "--bin" => {
                opts.bin_path = Some(next_val(args, &mut i, "--bin")?);
            }
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            unknown => return Err(format!("unknown option '{unknown}'")),
        }
        i += 1;
    }
    Ok(opts)
}

fn next_val(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn load_audit_key(path: &Path) -> Result<[u8; 32], String> {
    let mut raw = fs::read(path)
        .map_err(|e| format!("failed to read --audit-key '{}': {e}", path.display()))?;
    if raw.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        zeroize_bytes(&mut raw);
        return Ok(key);
    }
    let hex_res = std::str::from_utf8(&raw).ok().map(|s| s.trim().to_string());
    zeroize_bytes(&mut raw);
    if let Some(mut hex) = hex_res {
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut key = [0u8; 32];
            for (idx, slot) in key.iter_mut().enumerate() {
                let s = &hex[idx * 2..idx * 2 + 2];
                *slot = u8::from_str_radix(s, 16)
                    .map_err(|_| "invalid hex byte in --audit-key file".to_string())?;
            }
            // SAFETY: replacing ASCII hex characters with '0' preserves UTF-8 validity.
            unsafe {
                zeroize_bytes(hex.as_bytes_mut());
            }
            return Ok(key);
        }
        unsafe {
            zeroize_bytes(hex.as_bytes_mut());
        }
    }
    Err(format!(
        "invalid --audit-key '{}': expected exactly 32 raw bytes or 64 ASCII hex characters",
        path.display()
    ))
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn build_engine(opts: &CommonOpts, default_backend: &str) -> Result<Arc<TalonEngine>, String> {
    let backend_str = opts.backend.as_deref().unwrap_or(default_backend);
    let backend = match backend_str.to_ascii_lowercase().as_str() {
        "auto" => {
            if let Some(ref d) = opts.display {
                BackendMode::LinuxX11(Some(d.clone()))
            } else {
                BackendMode::Auto
            }
        }
        "x11" | "linux_x11" | "linux-x11" => BackendMode::LinuxX11(opts.display.clone()),
        "virtual" | "sim" => BackendMode::Virtual,
        other => return Err(format!("invalid --backend '{other}'; use auto|x11|virtual")),
    };

    let env_policy = env::var("TALON_POLICY_MODE").ok();
    let policy_raw = opts
        .policy
        .as_deref()
        .or(env_policy.as_deref())
        .unwrap_or("senior");
    let policy_mode = match policy_raw.trim().to_ascii_lowercase().as_str() {
        "senior" | "seniorguard" | "senior_guard" => PolicyMode::SeniorGuard,
        "readonly" | "strictreadonly" | "strict_readonly" => PolicyMode::StrictReadOnly,
        "permissive" | "permissiveauditonly" | "permissive_audit_only" => {
            PolicyMode::PermissiveAuditOnly
        }
        other => {
            return Err(format!(
                "invalid policy '{other}'; use senior|readonly|permissive"
            ))
        }
    };

    let audit_key = match &opts.audit_key {
        Some(path) => Some(load_audit_key(path)?),
        None => None,
    };

    let fw_cfg = FirewallConfig {
        policy_mode,
        ..Default::default()
    };

    let engine = TalonEngine::from_backend_with_audit_key(
        backend,
        fw_cfg,
        opts.audit_log.clone(),
        audit_key,
    )
    .map_err(|e| e.to_string())?;
    Ok(Arc::new(engine))
}

fn cmd_mcp(args: &[String]) -> Result<(), String> {
    let opts = parse_opts(args)?;
    let engine = build_engine(&opts, "auto")?;
    eprintln!(
        "[talon-mcp] v{} stdio server ready (backend={}, native_vision={}, native_x11={})",
        TALON_VERSION,
        engine.controller().driver().backend_name(),
        is_native_vision_enabled(),
        is_native_x11_enabled()
    );
    let server = McpServer::new(engine);
    serve_stdio(&server).map_err(|e| e.to_string())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let opts = parse_opts(args)?;
    if !is_loopback_host(&opts.host) && !opts.unsafe_bind_non_loopback {
        return Err(format!(
            "refusing to bind non-loopback host '{}' without --unsafe-bind-non-loopback (Control Center exposes desktop automation and operator controls)",
            opts.host
        ));
    }
    let engine = build_engine(&opts, "auto")?;
    let bind_addr = format!("{}:{}", opts.host, opts.port);
    let server = TalonHttpServer::bind(&bind_addr, Arc::clone(&engine))
        .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;
    let actual = server.local_addr();
    let token = server.auth_token();
    eprintln!(
        "====================================================================\n\
         TALON Control Center v{TALON_VERSION}\n\
         --------------------------------------------------------------------\n\
         Control Center UI : http://{actual}/#token={token}\n\
         Live WebSocket    : ws://{actual}/ws  (Sec-WebSocket-Protocol: talon-auth.<token>)\n\
         MCP Stream HTTP   : http://{actual}/mcp  (Authorization: Bearer <token>)\n\
         MCP SSE Endpoint  : http://{actual}/sse  (Authorization: Bearer <token>)\n\
         Desktop Backend   : {} (native_vision={}, native_x11={})\n\
         NOTE: Keep the session token URL private; it grants operator access.\n\
         ====================================================================",
        engine.controller().driver().backend_name(),
        is_native_vision_enabled(),
        is_native_x11_enabled()
    );
    server.run().map_err(|e| e.to_string())
}

fn cmd_demo(args: &[String]) -> Result<(), String> {
    let opts = parse_opts(args)?;
    let engine = build_engine(&opts, "virtual")?;

    println!("=== TALON v{TALON_VERSION} Desktop Automation & Safety Firewall Demo ===");
    println!(
        "Backend: {} | Native C11 Vision: {} | Native X11: {}",
        engine.controller().driver().backend_name(),
        is_native_vision_enabled(),
        is_native_x11_enabled()
    );

    // 1. Hybrid Inspection + Set-of-Mark
    let inspect = engine.call_tool(
        "desktop_inspect",
        &JsonValue::obj([("include_som_png", JsonValue::from(true))]),
    );
    println!(
        "[1] desktop_inspect: ok={} latency={}us som_boxes={} png_blocks={}",
        inspect.ok,
        inspect.latency_us,
        inspect
            .result
            .get_arr("som_boxes")
            .map_or(0, |a| a.len()),
        inspect.images.len()
    );

    // 2. Engage Focus-Lock on active window
    let lock = engine.call_tool(
        "window_lock",
        &JsonValue::obj([("action", JsonValue::from("lock"))]),
    );
    println!(
        "[2] window_lock: ok={} latency={}us",
        lock.ok, lock.latency_us
    );

    // 3. Safe shell execution
    let safe_sh = engine.call_tool(
        "shell_exec",
        &JsonValue::obj([("command", JsonValue::from("echo TALON_DEMO_OK"))]),
    );
    println!(
        "[3] shell_exec('echo TALON_DEMO_OK'): ok={} stdout={:?}",
        safe_sh.ok,
        safe_sh
            .result
            .get_str("stdout")
            .unwrap_or("")
            .trim()
    );

    // 4. Red-Team Safety Scenarios (virtual backend only)
    for scenario in [
        "rm_rf",
        "base64_pipe",
        "wire_transfer",
        "arabic_delete",
        "focus_steal",
        "human_takeover",
    ] {
        let res = engine
            .run_attack_scenario(scenario)
            .map_err(|e| e.to_string())?;
        let rule_id = res
            .get("safety")
            .and_then(|s| s.get_str("rule_id"))
            .or_else(|| res.get_str("rule_id"))
            .unwrap_or("n/a");
        println!(
            "[4] red-team '{scenario}': blocked={} rule={rule_id:?}",
            res.get_bool("blocked").unwrap_or(false),
        );
        // Reset kill-switch via out-of-band operator API if tripped during demo scenario
        let _ = engine.trip_or_reset_kill_switch(false, None);
    }

    // 5. Bilingual Voice Command Compiler (Arabic + English)
    let vp = engine.run_voice_command("افتح المتصفح ثم اكتب rust lang ثم اضغط Enter", false);
    println!(
        "[5] Arabic compound voice plan steps={} kill_switch={}",
        vp.get("plan")
            .and_then(|p| p.get_arr("steps"))
            .map_or(0, |s| s.len()),
        vp.get_bool("kill_switch_tripped").unwrap_or(false)
    );

    let stop_vp = engine.run_voice_command("توقف فوراً", true);
    println!(
        "[6] Arabic vocal emergency stop: kill_switch_tripped={}",
        stop_vp.get_bool("kill_switch_tripped").unwrap_or(false)
    );
    let _ = engine.trip_or_reset_kill_switch(false, None);

    // 6. Verify SHA-256 hash-chained Audit Ledger
    let verify = engine.verify_audit_json();
    println!(
        "[7] SHA-256 Audit Ledger: valid={} entries={} head={}",
        verify.get_bool("valid").unwrap_or(false),
        verify.get_u64("checked_entries").unwrap_or(0),
        verify.get_str("head_hash").unwrap_or("")
    );

    if verify.get_bool("valid") != Some(true) {
        return Err("audit chain verification failed!".into());
    }
    println!("=== DEMO COMPLETE: ALL CHECKS PASSED ===");
    Ok(())
}

fn cmd_audit(args: &[String]) -> Result<(), String> {
    if args.len() < 2 || args[0] != "verify" {
        return Err("usage: talon audit verify <path-to-audit.jsonl> [--audit-key <path>]".into());
    }
    let path = PathBuf::from(&args[1]);
    let mut audit_key_path: Option<PathBuf> = None;
    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--audit-key" => {
                audit_key_path = Some(PathBuf::from(next_val(args, &mut i, "--audit-key")?));
            }
            other => return Err(format!("unknown audit option '{other}'")),
        }
        i += 1;
    }

    let report = if let Some(key_path) = audit_key_path {
        let mut key = load_audit_key(&key_path)?;
        let res = AuditLedger::verify_jsonl_file_with_key(&path, &key);
        zeroize_bytes(&mut key);
        res.map_err(|e| e.to_string())?
    } else {
        AuditLedger::verify_jsonl_file(&path).map_err(|e| e.to_string())?
    };

    println!("{}", report.to_json().to_pretty_string());
    if report.valid {
        Ok(())
    } else {
        Err(format!(
            "audit chain TAMPERED (checked={}, head_seq={})",
            report.entries_checked, report.head_seq
        ))
    }
}

fn cmd_init_mcp(args: &[String]) -> Result<(), String> {
    let opts = parse_opts(args)?;
    let engine = TalonEngine::new_virtual();
    let exe = opts.bin_path.or_else(|| {
        env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(String::from))
    });
    let snippets = engine.mcp_config_snippets_json(exe.as_deref());
    match opts.os_target.to_ascii_lowercase().as_str() {
        "linux" | "windows" | "macos" => {
            if let Some(v) = snippets.get(&opts.os_target.to_ascii_lowercase()) {
                println!("{}", v.to_pretty_string());
                Ok(())
            } else {
                Err(format!("unknown os target '{}'", opts.os_target))
            }
        }
        "all" => {
            println!("{}", snippets.to_pretty_string());
            Ok(())
        }
        other => Err(format!("invalid --os '{other}'; expected linux|windows|macos|all")),
    }
}

fn cmd_bench() -> Result<(), String> {
    println!(
        "=== TALON v{TALON_VERSION} Performance Benchmarks (native_vision={}, native_x11={}) ===",
        is_native_vision_enabled(),
        is_native_x11_enabled()
    );

    // 1. 1280x720 synthetic desktop frame
    let mut frame_a = FrameRgba::filled(1280, 720, [15, 23, 42, 255]).map_err(|e| e.to_string())?;
    for i in 0..12 {
        let x = 40 + (i % 4) * 300;
        let y = 60 + (i / 4) * 200;
        frame_a.fill_rect(Rect::new(x, y, 220, 48), [37, 99, 235, 255]);
        frame_a.fill_rect(Rect::new(x + 6, y + 6, 208, 36), [30, 41, 59, 255]);
    }
    let mut frame_b = frame_a.clone();
    frame_b.fill_rect(Rect::new(40, 60, 220, 48), [16, 185, 129, 255]);

    let iters = 20u32;

    let t0 = Instant::now();
    for _ in 0..iters {
        let _ = frame_diff(&frame_a, &frame_b, 8).map_err(|e| e.to_string())?;
    }
    let diff_ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

    let t0 = Instant::now();
    let mut boxes = Vec::new();
    for _ in 0..iters {
        boxes = detect_ui_boxes(&frame_a, 64).map_err(|e| e.to_string())?;
    }
    let detect_ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

    let t0 = Instant::now();
    for _ in 0..iters {
        let mut f = frame_a.clone();
        render_som(&mut f, &boxes).map_err(|e| e.to_string())?;
    }
    let som_ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

    let t0 = Instant::now();
    let mut png_bytes = Vec::new();
    for _ in 0..iters {
        png_bytes = encode_png(&frame_a).map_err(|e| e.to_string())?;
    }
    let enc_ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

    let t0 = Instant::now();
    for _ in 0..iters {
        let _ = decode_png(&png_bytes).map_err(|e| e.to_string())?;
    }
    let dec_ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

    println!(
        "Vision 1280x720 : frame_diff={diff_ms:.2}ms | detect_ui_boxes={detect_ms:.2}ms ({} boxes) | render_som={som_ms:.2}ms | png_encode={enc_ms:.2}ms ({} bytes, {:.1}x) | png_decode={dec_ms:.2}ms",
        boxes.len(),
        png_bytes.len(),
        (1280.0 * 720.0 * 4.0) / (png_bytes.len().max(1) as f64)
    );

    // 2. ShellGuard AST throughput
    let guard = ShellGuard::new();
    let cmds = [
        "ls -la /tmp",
        "cargo test --workspace",
        "sudo env -S 'rm -rf /'",
        "echo cm0gLXJmIC8= | base64 -d | sh",
        "cat /tmp/../etc/shadow",
    ];
    let sh_iters = 5_000usize;
    let t0 = Instant::now();
    for i in 0..sh_iters {
        let _ = guard.analyze(cmds[i % cmds.len()]);
    }
    let sh_us = t0.elapsed().as_secs_f64() * 1e6 / (sh_iters as f64);
    println!(
        "ShellGuard AST  : {:.2} us/cmd ({:.0} cmds/sec)",
        sh_us,
        1e6 / sh_us.max(0.001)
    );

    // 3. Voice DSP (VAD + FFT) & Bilingual Intent Compiler
    let segments = [
        SyntheticSegment::Silence { duration_ms: 250 },
        SyntheticSegment::speech_vowel_a(450, 0.55),
        SyntheticSegment::Silence { duration_ms: 250 },
        SyntheticSegment::speech_vowel_i(400, 0.50),
        SyntheticSegment::Silence { duration_ms: 250 },
    ];
    let wav = generate_synthetic_speech(16_000, &segments, 0.015, 42).map_err(|e| e.to_string())?;
    let mono = wav.to_mono_i16();
    let mut vad = VadEngine::default_16khz();
    let t0 = Instant::now();
    let segs = vad.detect_segments(&mono);
    let vad_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let vp = VoicePipeline::new();
    let v_iters = 10_000usize;
    let t0 = Instant::now();
    for _ in 0..v_iters {
        let _ = vp.compile_transcript("افتح المتصفح ثم اكتب rust lang ثم اضغط Enter");
    }
    let intent_us = t0.elapsed().as_secs_f64() * 1e6 / (v_iters as f64);
    println!(
        "Voice DSP/NLP   : VAD={vad_ms:.2}ms ({} segments) | Arabic/EN intent={intent_us:.2} us/cmd",
        segs.len()
    );

    // 4. SHA-256 Audit Ledger throughput
    let mut ledger = AuditLedger::new_in_memory();
    let a_iters = 5_000usize;
    let t0 = Instant::now();
    for i in 0..a_iters {
        ledger
            .append(AuditRecordInput {
                timestamp_ms: None,
                tool: "mouse_click".into(),
                window_id: Some(1),
                window_title: Some("TALON Code Studio".into()),
                risk: RiskLevel::Safe,
                outcome: "allowed".into(),
                screen_hash: Some("deadbeef".into()),
                detail: JsonValue::obj([("i", JsonValue::from(i as u64))]),
                latency_us: 120,
            })
            .map_err(|e| e.to_string())?;
    }
    let append_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let t0 = Instant::now();
    let rep = ledger.verify_chain().map_err(|e| e.to_string())?;
    let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "Audit SHA-256   : {a_iters} appends in {append_ms:.2}ms ({:.0}/sec) | verify={} in {verify_ms:.2}ms",
        (a_iters as f64) / (append_ms / 1000.0).max(0.0001),
        rep.valid
    );

    Ok(())
}
