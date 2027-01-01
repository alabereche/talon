# TALON (`talon-mcp`) — Universal Computer-Use MCP Engine & Senior Safety Firewall

**TALON** is a zero-external-dependency **Rust + C11** native Computer-Use Model Context Protocol (**MCP**) server and desktop automation engine engineered to give **Antigravity** (or any MCP client) **eyes, hands, ears, and senior-engineer safety discipline** on your machine — with **zero separate API billing** and **100% offline builds**.

---

## Key Highlights

- **Zero External Crate Dependencies**: Compiles 100% offline with pure Rust `std` + optional native C11 acceleration.
- **26 Computer-Use MCP Tools**: Hybrid visual + accessibility inspection (`Set-of-Mark` with `snapshot_id` pinning), zero-screenshot semantic targeting (`click_element`, `wait_for_element`), graceful window closing (`window_close` via `WM_CLOSE`), Skydive-style non-intrusive hollow-border Win32 highlight overlay, snappy Fitts's Law `180Hz` mouse motion with WinUI 3 hold pacing, smart hybrid bilingual Unicode typing (**Arabic + English**) with focus-editability feedback, Windows Registry `App Paths` + direct safe URL launching (`app_launch`), single-round-trip multi-step batching (`action_sequence`), window-scoped `wait_screen_stable`, clipboard, guarded shell execution, voice intent compilation, and tamper-evident audit verification.
- **5-Layer Senior Safety Firewall**:
  1. **Human Takeover Kill-Switch**: Halts automation immediately on physical mouse displacement, panic corner, or vocal stop (`توقف` / `stop`).
  2. **Focus-Lock**: Locks mutating UI actions to a verified target window (ID/PID/class/title) to stop focus-stealing popups.
  3. **Deep Shell AST/Token Guard (`ShellGuard`)**: Blocks catastrophic commands across Linux & Windows (`rm -rf /`, `del`/`rmdir`/`Remove-Item -Recurse -Force`, `powershell -EncodedCommand`, `base64 | sh`, `diskpart`, `format`, fork bombs, path traversal).
  4. **Bilingual UI Semantic Guard (Arabic + English)**: Intercepts destructive buttons, financial actions, password/secret fields, and PEM private key pastes.
  5. **Cryptographic Confirmation Gate + SHA-256 Audit Ledger**: Single-use HMAC-SHA256 tokens (`safety_confirm`) and tamper-evident hash-chained JSONL logs (`talon audit verify`).
- **Embedded Mission Control Studio**: Built-in HTTP/1.1 + WebSocket + MCP Streamable HTTP (`POST /mcp`) + SSE dashboard (`http://127.0.0.1:7788/`) with DNS-rebinding & loopback-only CORS protection.
- **First-Class Windows x64 Support**: Direct Win32 FFI (`SendInput`, `BitBlt`, `GetDIBits`, `EnumWindows`, native zero-dep COM `IUIAutomation` element & Desktop icon discovery, 1 ms `winmm` high-resolution timer for silky 144–180Hz pointer motion, smart hybrid UTF-16 typing), UTF-8 nested `cmd.exe` shell execution, MSVC C11 vision acceleration, embedded multi-res `.ico`, and `PerMonitorV2` HiDPI manifest.

---

## Architecture (7 Rust Crates + 2 Native C11 Libraries)

| Component | Path | Responsibility |
|---|---|---|
| **Native C11 Vision & PNG** | `native/talon_vision/` | Zero-`libm` 1280×720 SSIM/MAD frame-diff (~1.85 ms), Sobel + Union-Find UI box detector (~3.6 ms), 5×7 bitmap Set-of-Mark (`SoM`) renderer, coarse-to-fine NCC template matcher, bilinear/area resizer, pure-C11 LZ77/Huffman PNG encoder & RFC 1951 decoder (~134× compression). |
| **Native C11 Linux X11** | `native/talon_x11/` | Direct `Xlib` + dynamic `libXtst.so.6` (`dlopen`) screen capture, mouse/keyboard synthesis, EWMH window control, and 32-slot LRU Unicode keycode pool for live Arabic + English typing. |
| **`talon-core`** | `crates/talon-core/` | Zero-dep RFC 8259 JSON parser/serializer, FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, SHA-1 WebSocket handshake, Base64/Hex, minimum-jerk cubic Bezier trajectory planner, hash-chained `AuditLedger`, and C11 Vision FFI with pure-Rust fallback. |
| **`talon-os`** | `crates/talon-os/` | Unified `DesktopDriver` & `DesktopController` across Windows Win32, Linux X11, macOS (`CoreGraphics`/`AXUIElement`), and an interactive 1280×720 Virtual Desktop simulator. |
| **`talon-safety`** | `crates/talon-safety/` | 5-Layer Senior Safety Firewall (`ShellGuard`, bilingual `UiGuard`, `FocusLock`, `KillSwitch`, `ConfirmationGate`) with an adversarial test suite. |
| **`talon-voice`** | `crates/talon-voice/` | Pure-Rust RIFF/WAVE codec, Radix-2 FFT, adaptive VAD, Berouti Spectral Subtraction denoiser, pluggable offline STT (`whisper-cli`/`vosk`), and Bilingual Arabic+English Voice-to-MCP Intent Compiler. |
| **`talon-mcp`** | `crates/talon-mcp/` | MCP JSON-RPC 2.0 (`2024-11-05` & `2025-03-26`) protocol handler, 22 Computer-Use tools with image blocks, live `talon://` resources, and dual-framing stdio transport (NDJSON + `Content-Length`). |
| **`talon-server`** | `crates/talon-server/` | Multi-threaded HTTP/1.1 + RFC 6455 WebSocket + MCP HTTP/SSE server embedding the **TALON Mission Control Studio** (`web/`). |
| **`talon-cli`** | `crates/talon-cli/` | Single-binary CLI (`talon mcp`, `talon serve`, `talon demo`, `talon audit verify`, `talon init-mcp`, `talon bench`, `talon version`). |

---

## Building & Running

### Windows x64 (Automated Pipeline)

Requires [Rust (MSVC toolchain)](https://win.rustup.rs/x86_64). Visual Studio Build Tools (`cl.exe`, `lib.exe`, `rc.exe`) are discovered automatically via `vswhere.exe` to enable native C11 acceleration, `.ico`, and `PerMonitorV2` manifest embedding (falls back cleanly to pure Rust if absent).

```powershell
# Build release binary, run full workspace test suite, demo, benchmarks, and package portable bundle
.\build-windows.bat

# Or invoke PowerShell directly (with optional Antigravity MCP auto-registration)
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1 -InstallMcp
```

Output bundle is generated in `dist\TALON-v0.1.0-win64\` (including `talon.exe`, `Start-Mission-Control.bat`, `Install-Antigravity-MCP.bat`, and `dist\TALON-v0.1.0-win64.zip`).

### Linux / macOS / Manual Cargo Build

```bash
# Build release binary (zero internet required)
cargo build --release --bin talon

# Run full workspace test suite (114 tests)
cargo test --workspace --release

# Start MCP stdio server
./target/release/talon mcp --backend auto --policy senior

# Launch Live Mission Control Studio UI + HTTP/SSE MCP + WebSocket
./target/release/talon serve --host 127.0.0.1 --port 7788

# Run autonomous safety, vision, bilingual & SHA-256 audit demo
./target/release/talon demo --backend virtual

# Run microbenchmarks
./target/release/talon bench

# Verify a SHA-256 JSONL audit log
./target/release/talon audit verify path/to/talon_audit.jsonl
```

---

## Connect to Antigravity (`mcp_config.json`)

Register TALON in Antigravity's global MCP configuration (`~/.gemini/config/mcp_config.json`):

```json
{
  "mcpServers": {
    "talon": {
      "command": "C:\\path\\to\\talon.exe",
      "args": [
        "mcp",
        "--backend",
        "auto",
        "--policy",
        "senior",
        "--audit-log",
        "C:\\Users\\<YOU>\\.gemini\\config\\talon_audit.jsonl"
      ],
      "env": {}
    }
  }
}
```

On Windows, you can also run `scripts\install-antigravity-mcp.ps1` (it backs up your existing `mcp_config.json` and merges the `talon` entry safely).

---

## 26 MCP Tools

- **Vision & Inspection**: `desktop_inspect` (returns `snapshot_id`, `scale_x`/`scale_y`), `screen_capture` (returns `native_width`/`native_height`/`scale_x`/`scale_y`), `wait_screen_stable` (supports `window_id` & `region` scoping + diagnostics), `find_template`
- **Mouse & Keyboard**: `mouse_move`, `mouse_click` (`snapshot_id` + live visual staleness protection), `mouse_drag`, `mouse_scroll`, `keyboard_type` (zero-screenshot fast UIA focus check, `press_enter`/`press_tab`, `focused_editable` + `target_role` reporting, TSV spreadsheet paste), `keyboard_hotkey`
- **High-Speed Semantic & Batching**: `click_element`, `wait_for_element`, `action_sequence` (zero-screenshot UIA targeting, conditional local waits, hollow-border visual highlight overlay, and up to 128 guarded steps in one MCP round-trip)
- **Window & Desktop**: `window_list`, `window_focus`, `window_close` (graceful `WM_CLOSE`), `window_lock`, `clipboard_get`, `clipboard_set`, `app_launch` (Windows `App Paths` + direct safe URL/URI launch)
- **Shell & Voice**: `shell_exec`, `voice_command`
- **Safety & Audit**: `safety_status`, `safety_confirm`, `kill_switch`, `audit_verify`

---

## Measured Windows x64 Benchmarks (`native_vision=true`)

| Subsystem | Measured Performance |
|---|---|
| `frame_diff` (1280×720) | ~1.85 ms |
| `detect_ui_boxes` (1280×720) | ~3.6 ms |
| `render_som` (1280×720) | ~0.65 ms |
| `png_encode` (1280×720) | ~3.6 ms (~134× compression) |
| `ShellGuard` AST Analyzer | ~6.8 µs/cmd (~147k cmds/sec) |
| Bilingual Arabic/EN Voice Intent | ~7.0 µs/cmd |
| SHA-256 Audit Ledger | ~260k appends/sec |

---

## License

MIT
