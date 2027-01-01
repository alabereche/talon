<p align="center">
  <img src="assets/talon-hero.jpg" alt="TALON — Computer-Use MCP Engine" width="100%" />
</p>

# TALON (`talon-mcp`)

TALON is a local Model Context Protocol (**MCP**) server and desktop automation engine written in **Rust + C11** with zero external crate dependencies. It gives MCP-compatible AI clients (Antigravity, Claude Code, Codex, Cursor, VS Code) structured screen inspection, mouse and keyboard control, window management, and guarded shell execution under a local safety firewall.

---

## Demo


https://github.com/user-attachments/assets/1d961006-7dca-49ac-8797-f9539fdb94a4

Continuous end-to-end Windows run (sped up for brevity, taskbar cropped) triggered by a single natural-language prompt — pasting the prompt, opening Chrome, building and styling a monthly sales & expenses report in Google Sheets with live formulas and a bar chart, verifying the net profit (`15,200`) in Windows Calculator, exporting the report as a PDF, closing Chrome and Calculator gracefully, and opening the finished PDF.

---

## Quick Install

### Windows x64 (One-Line PowerShell, No Rust Required)

```powershell
irm https://raw.githubusercontent.com/alabereche/talon/main/scripts/install.ps1 | iex
```

This downloads the latest GitHub Release, verifies its SHA-256 checksum, extracts `talon.exe` to `%LOCALAPPDATA%\TALON` (no administrator privileges required), adds it to your user `PATH`, and registers it automatically if Antigravity is installed.

### Linux x86_64 (One-Line Shell, No Rust Required)

```bash
curl -fsSL https://raw.githubusercontent.com/alabereche/talon/main/scripts/install.sh | sh
```

Downloads the latest Linux release tarball, verifies its SHA-256 checksum, and installs `talon` into `~/.local/bin` (no root required).

### Install Using Your AI Assistant

Paste this into Antigravity, Claude Code, or Cursor:

> Install TALON from `https://github.com/alabereche/talon` by running `irm https://raw.githubusercontent.com/alabereche/talon/main/scripts/install.ps1 | iex`, then verify `talon version` and confirm the `talon` MCP server is registered.

### Build From Source (Offline, Zero External Crates)

Requires [Rust](https://rustup.rs/). On Windows, Visual Studio Build Tools (`cl.exe`, `lib.exe`, `rc.exe`) are detected automatically to enable native C11 vision acceleration; if absent, TALON compiles with its pure-Rust fallback.

```powershell
# Windows x64 (builds talon.exe, runs all 117 tests, and creates dist\TALON-v0.1.0-win64.zip)
git clone https://github.com/alabereche/talon.git
cd talon
.\build-windows.bat

# Optional: register in Antigravity MCP config
powershell -ExecutionPolicy Bypass -File .\scripts\install-antigravity-mcp.ps1
```

```bash
# Linux / macOS
git clone https://github.com/alabereche/talon.git
cd talon
cargo build --release --bin talon
cargo test --workspace --release
```

---

## MCP Client Configuration

After installing, add TALON to your MCP client's configuration file (replace the binary path if you installed elsewhere):

### Antigravity (`~/.gemini/config/mcp_config.json`)

Use full expanded paths (MCP clients do not expand `%LOCALAPPDATA%` / `%USERPROFILE%`), or let `scripts\install-antigravity-mcp.ps1` generate the entry automatically:

```json
{
  "mcpServers": {
    "talon": {
      "command": "C:\\Users\\<YOU>\\AppData\\Local\\TALON\\talon.exe",
      "args": [
        "mcp",
        "--backend", "auto",
        "--policy", "senior",
        "--audit-log", "C:\\Users\\<YOU>\\.gemini\\config\\talon_audit.jsonl"
      ],
      "env": {}
    }
  }
}
```

### Claude Desktop (`%APPDATA%\Claude\claude_desktop_config.json`) / Cursor (`~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "talon": {
      "command": "talon",
      "args": ["mcp", "--backend", "auto", "--policy", "senior"]
    }
  }
}
```

Restart your client (or reload MCP servers) to expose all 26 tools.

---

## Capabilities & Safety Model

### 26 MCP Tools

| Category | Tools | Notes |
|---|---|---|
| **Inspection & Wait** | `desktop_inspect`, `screen_capture`, `wait_screen_stable`, `find_template` | Returns `snapshot_id`, native dimensions, `scale_x`/`scale_y`, and `window_id`/`region`-scoped stability checks with `reset_count` and `last_diff_rect`. |
| **Semantic & Batching** | `click_element`, `wait_for_element`, `action_sequence` | Fast OS Accessibility / Windows UI Automation lookup, non-intrusive hollow-border highlight overlay, and up to **128 guarded steps** in a single MCP round-trip. |
| **Mouse & Keyboard** | `mouse_move`, `mouse_click`, `mouse_drag`, `mouse_scroll`, `keyboard_type`, `keyboard_hotkey` | Minimum-jerk Bezier motion with 1 ms Windows timer pacing, WinUI 3 click hold pacing, `snapshot_id` + live visual staleness checks, zero-screenshot UIA focus checks (`focused_editable`, `press_enter`, `press_tab`), and lossless UTF-16 Arabic + English typing. |
| **Windows & Apps** | `window_list`, `window_focus`, `window_close`, `window_lock`, `app_launch`, `clipboard_get`, `clipboard_set` | Graceful `WM_CLOSE` closing, Windows Registry `App Paths` resolution (`chrome.exe`, `msedge.exe`), and direct `ShellExecuteW` launch for allowlisted URLs/protocols (`https://`, `whatsapp:`, `mailto:`) without `cmd.exe`. |
| **Shell, Voice & Audit** | `shell_exec`, `voice_command`, `safety_status`, `safety_confirm`, `kill_switch`, `audit_verify` | AST-inspected shell execution, bilingual Arabic + English voice intent compiler, and SHA-256 hash-chained JSONL audit log verification. |

### 5-Layer Safety Firewall

1. **Human Takeover Kill-Switch**: Halts automation when physical mouse movement diverges by `> 28 px` during active motion (with automatic idle re-arm between separate user turns), enters the `(0, 0)` panic corner, or receives a vocal stop (`stop` / `توقف`).
2. **Focus-Lock**: Optionally locks mutating actions to a specific window ID/PID/class/title to prevent acting on unexpected popups.
3. **ShellGuard (AST/Token Analyzer)**: Blocks destructive shell patterns on Linux and Windows (`rm -rf /`, recursive `del`/`rmdir`/`Remove-Item`, `powershell -EncodedCommand`, `base64 | sh`, `diskpart`, `format`, fork bombs).
4. **Bilingual UI Semantic Guard**: Gates password/secret fields, destructive confirmations, financial actions, and raw PEM private key pastes in English and Arabic, using spatial proximity filtering to avoid false positives from distant browser toolbar icons.
5. **HMAC Confirmation Gate & Audit Ledger**: High-risk actions require a single-use HMAC-SHA256 confirmation token (`safety_confirm`), and every decision can be logged to a tamper-evident JSONL file verified with `talon audit verify <path>`.

---

## Architecture

| Component | Path | Role |
|---|---|---|
| **Native C11 Vision & PNG** | `native/talon_vision/` | Frame diff (SSIM/MAD), Sobel + Union-Find UI box detection, 5×7 bitmap Set-of-Mark renderer, NCC template matching, RGBA resizer, and LZ77/Huffman PNG encoder/decoder. |
| **Native C11 Linux X11** | `native/talon_x11/` | Direct `Xlib` + `libXtst` screen capture, input synthesis, EWMH window control, and Unicode keycode pool. |
| **`talon-core`** | `crates/talon-core/` | Zero-dep JSON parser/serializer, SHA-256, HMAC-SHA256, SHA-1, Base64/Hex, Bezier trajectory planner, hash-chained `AuditLedger`, and C11 Vision FFI with pure-Rust fallback. |
| **`talon-os`** | `crates/talon-os/` | `DesktopDriver` implementations for Windows Win32 (`SendInput`, `BitBlt`, COM `IUIAutomation`, `App Paths`, `WM_CLOSE`), Linux X11, macOS, and a deterministic 1280×720 Virtual Desktop for testing. |
| **`talon-safety`** | `crates/talon-safety/` | `SafetyFirewall`, `ShellGuard`, `UiGuard`, `FocusLock`, `KillSwitch`, and `ConfirmationGate`. |
| **`talon-voice`** | `crates/talon-voice/` | RIFF/WAVE codec, Radix-2 FFT, VAD, spectral subtraction denoiser, optional local STT wrapper (`whisper-cli`/`vosk`), and bilingual intent compiler. |
| **`talon-mcp`** | `crates/talon-mcp/` | MCP JSON-RPC 2.0 (`2024-11-05` & `2025-03-26`) server, 26 tools, `talon://` resources, and stdio transport. |
| **`talon-server`** | `crates/talon-server/` | Embedded HTTP/1.1 + WebSocket + MCP HTTP/SSE Mission Control UI (`web/`), bound to loopback by default. |
| **`talon-cli`** | `crates/talon-cli/` | Single binary (`mcp`, `serve`, `demo`, `audit`, `init-mcp`, `bench`, `version`). |

---

## CLI Usage

```bash
talon mcp --backend auto --policy senior          # Start MCP stdio server
talon serve --host 127.0.0.1 --port 7788          # Start local Mission Control UI + HTTP/SSE MCP
talon demo --backend virtual                      # Run self-contained safety & vision smoke test
talon bench                                       # Run local microbenchmarks
talon audit verify path/to/talon_audit.jsonl      # Verify SHA-256 audit log integrity
talon version                                     # Show version and native C11 status
```

---

## Measured Benchmarks (Windows x64, `native_vision=true`)

Measured locally via `talon bench` on a 1280×720 RGBA frame:

| Operation | Measured Result |
|---|---|
| `frame_diff` (SSIM + MAD) | ~1.9 ms |
| `detect_ui_boxes` | ~3.7 ms |
| `render_som` | ~0.7 ms |
| `encode_png` | ~3.6 ms (~134× compression on synthetic UI) |
| `ShellGuard` AST analysis | ~6.7 µs/command (~150k cmds/s) |
| `AuditLedger` SHA-256 append | 5,000 entries in ~18 ms (~280k/s); full verify in ~14 ms |

---

## Security & Privacy

- Runs **100% locally**; TALON makes no outbound network requests and collects no telemetry.
- Password field values are redacted before leaving the OS driver; PEM private key pastes are blocked.
- The Mission Control HTTP/WebSocket server (`talon serve`) binds to `127.0.0.1` by default with loopback CORS and DNS-rebinding checks.
- Every release artifact ships with a `SHA256SUMS.txt` file for integrity verification.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026-2027 Alaeddine Bereche.
