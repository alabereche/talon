<p align="center">
  <img src="assets/talon-hero.jpg" alt="TALON — Computer-Use MCP Server" width="100%" />
</p>

# TALON (`talon-mcp`)

TALON is a local Model Context Protocol (**MCP**) server and desktop automation engine written in **Rust (`std` only) and vendored C11** with zero external crate dependencies. It exposes screen inspection, mouse and keyboard input, window management, and guarded shell execution to MCP-compatible clients (Antigravity, Claude Desktop, Cursor, VS Code) behind a local safety firewall and out-of-band operator Control Center.

---

## Demo


https://github.com/user-attachments/assets/1d961006-7dca-49ac-8797-f9539fdb94a4

End-to-end Windows run (sped up, taskbar cropped) driven by a single natural-language prompt: opening Chrome, creating a monthly sales and expenses table in Google Sheets with formulas and a chart, checking net profit (`15,200`) in Windows Calculator, exporting to PDF, closing Chrome and Calculator via `WM_CLOSE`, and opening the exported PDF.

---

## Quick Install

Both installers download the release archive and `SHA256SUMS.txt` directly from GitHub Releases and verify the SHA-256 checksum **fail-closed** (aborting if `SHA256SUMS.txt` is missing or mismatched).

### Windows x64 (PowerShell, No Rust Required)

```powershell
irm https://raw.githubusercontent.com/alabereche/talon/main/scripts/install.ps1 | iex
```

Extracts `talon.exe` to `%LOCALAPPDATA%\TALON` (no administrator privileges required), appends it to the user `Path` while preserving `REG_EXPAND_SZ` entries, and registers the `talon` MCP entry if Antigravity is detected (pass `-SkipMcp` or `-SkipPath` to opt out).

### Linux x86_64 (POSIX `sh`, No Rust Required)

```sh
curl -fsSL https://raw.githubusercontent.com/alabereche/talon/main/scripts/install.sh | sh
```

Installs `talon` into `~/.local/bin` (override with `TALON_INSTALL_DIR`).

### Build From Source (Offline, Zero External Crates)

Requires [Rust](https://rustup.rs/). On Windows, Visual Studio Build Tools (`cl.exe`, `lib.exe`, `rc.exe`) are detected automatically to compile the C11 vision library and embed the icon/DPI manifest; without a C compiler, TALON falls back to its pure-Rust vision implementation. On Linux, install `libx11-dev` and `libxext-dev` for native X11 support.

```powershell
# Windows x64 (builds talon.exe, runs the full workspace test suite, and packages dist\TALON-v0.2.0-win64.zip)
git clone https://github.com/alabereche/talon.git
cd talon
.\build-windows.bat

# Optional: register in Antigravity MCP config (add -InstallRule to also copy assets\talon-operator-rule.md)
powershell -ExecutionPolicy Bypass -File .\scripts\install-antigravity-mcp.ps1
```

```bash
# Linux
git clone https://github.com/alabereche/talon.git
cd talon
cargo build --release --bin talon
cargo test --workspace --release
```

---

## MCP Client Configuration

### Antigravity (`~/.gemini/config/mcp_config.json`)

Use expanded absolute paths (MCP clients do not expand `%LOCALAPPDATA%` or `~`), or run `scripts\install-antigravity-mcp.ps1`:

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

### Claude Desktop / Cursor / VS Code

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

Restart the client (or reload MCP servers) to load all **25 MCP tools**.

---

## Capabilities & Security Model

### 25 MCP Tools

| Category | Tools | Details |
|---|---|---|
| **Inspection & Wait** | `desktop_inspect`, `screen_capture`, `wait_screen_stable`, `find_template` | Returns `snapshot_id`, native dimensions, `scale_x`/`scale_y`, real measured `capture_ms`/`detect_ms`, and `window_id`/`region`-scoped stability checks (`reset_count`, `last_diff_rect`). |
| **Semantic & Batching** | `click_element`, `wait_for_element`, `action_sequence` | OS Accessibility / Windows UI Automation element lookup, hollow-border highlight overlay, and up to **128 guarded steps** per MCP call. |
| **Mouse & Keyboard** | `mouse_move`, `mouse_click`, `mouse_drag`, `mouse_scroll`, `keyboard_type`, `keyboard_hotkey` | Minimum-jerk Bezier motion with 1 ms Windows timer pacing, WinUI 3 click hold pacing, `snapshot_id` + live visual staleness checks, UIA focus checks (`focused_editable`, `press_enter`, `press_tab`), and UTF-16 Arabic + English input. |
| **Windows & Apps** | `window_list`, `window_focus`, `window_close`, `window_lock`, `app_launch`, `clipboard_get`, `clipboard_set` | Graceful `WM_CLOSE` closing, Windows Registry `App Paths` lookup, `ShellExecuteW` launch strictly for `http://`, `https://`, and `mailto:` URIs, and `ShellGuard` argv checks on executable launches. |
| **Shell, Voice & Audit** | `shell_exec`, `voice_command`, `safety_status`, `kill_switch`, `audit_verify` | AST/token-analyzed shell execution with `cwd` validation and Unix process-group timeout kills, bilingual Arabic + English voice command compiler, read/trip kill-switch status, and hash-chained audit verification. |

### Out-of-Band Operator Trust Boundary

Untrusted MCP clients cannot self-approve high-risk actions or override human controls:

- **High-risk confirmations**: `safety_confirm` is not exposed on the MCP surface. When an action returns `requires_confirmation: true`, its confirmation token is resolved only by the human operator via the authenticated Control Center (`POST /api/safety/confirm`).
- **Kill-Switch reset**: MCP clients can query `kill_switch(action="status")` or halt automation via `kill_switch(action="trip")`, but `reset` is rejected on MCP (`KILL-SWITCH-OPERATOR-ONLY`) and must be performed by the operator in the Control Center (`POST /api/kill-switch`).
- **Operator Focus-Lock**: Windows locked by the operator via Control Center (`POST /api/focus-lock`) cannot be unlocked, unfocused, or closed by MCP calls.
- **Per-session Bearer Authentication**: `talon serve` generates a 256-bit OS-CSPRNG session token on startup and prints `http://127.0.0.1:<port>/#token=<token>`. Protected HTTP/SSE/MCP endpoints require `Authorization: Bearer <token>`, `/ws` requires `Sec-WebSocket-Protocol: talon-auth.<token>`, and `Host`/`Origin` headers are strictly validated against the bound loopback host and port.

### 5-Layer Safety Firewall

1. **Human Takeover Kill-Switch**: Halts automation when physical mouse movement diverges by `> 28 px` during active motion, enters the `(0, 0)` panic corner, or receives a vocal stop (`stop` / `توقف`).
2. **Focus-Lock**: Verifies active window ID, PID, class, and title before and during mutating actions to abort on unexpected focus changes.
3. **ShellGuard (AST/Token Analyzer)**: Default-confirm policy for unclassified commands (`SHELL-UNCLASSIFIED` -> `High`), blocking destructive operations, obfuscated pipes (`base64 | sh`, PowerShell `-EncodedCommand`), credential path reads, and globbed command bypasses on POSIX and Windows.
4. **Bilingual UI Guard**: Redacts password/secret fields before leaving the OS driver, detects clipboard secrets (PEM keys, AWS keys, PATs, JWTs), blocks PEM private key pastes, and gates destructive or financial UI controls in English and Arabic using spatial proximity filtering.
5. **HMAC-SHA256 Confirmation Gate & Audit Ledger**: Single-use nonce-bound tokens with constant-time verification, plus a hash-chained JSONL audit log (SHA-256 or optional `--audit-key` HMAC-SHA256 with Unix `0o600` permissions and `flock` locking) verified via `talon audit verify`.

---

## Platform Support

| Platform | Backend | Status |
|---|---|---|
| **Windows x64** | Win32 (`SendInput`, `BitBlt`, COM `IUIAutomation`, `App Paths`, `WM_CLOSE`) + MSVC C11 vision | Primary, tested in CI (`windows-latest`) |
| **Linux x86_64** | X11 (`Xlib` + `libXtst`, EWMH) + GCC/Clang C11 vision | Supported, tested in CI (`ubuntu-latest`) |
| **Headless / Testing** | Virtual Desktop (`--backend virtual`, deterministic 1280×720) | Supported, cross-platform |
| **macOS** | CoreGraphics + Accessibility (`AXUIElement`) | Experimental (not tested on Apple hardware in CI) |

---

## Architecture

| Component | Path | Role |
|---|---|---|
| **Native C11 Vision & PNG** | `native/talon_vision/` | Frame diff (SSIM/MAD), Sobel + Union-Find UI box detection, 5×7 bitmap Set-of-Mark renderer, NCC template matching, RGBA resizer, and LZ77/Huffman PNG codec. |
| **Native C11 Linux X11** | `native/talon_x11/` | Direct `Xlib` + `libXtst` screen capture, input synthesis, EWMH window control, and dynamic Unicode keycode pool. |
| **`talon-core`** | `crates/talon-core/` | Zero-dep JSON parser/serializer, SHA-256, HMAC-SHA256, SHA-1, Base64/Hex, Bezier trajectory planner, hash-chained `AuditLedger`, and C11 Vision FFI with pure-Rust fallback. |
| **`talon-os`** | `crates/talon-os/` | `DesktopDriver` implementations for Windows Win32, Linux X11, experimental macOS AX, and the Virtual Desktop simulator. |
| **`talon-safety`** | `crates/talon-safety/` | `SafetyFirewall`, `ShellGuard`, `UiGuard`, `FocusLock`, `KillSwitch`, and `ConfirmationGate`. |
| **`talon-voice`** | `crates/talon-voice/` | RIFF/WAVE codec, streaming Radix-2 FFT, VAD, spectral subtraction denoiser, optional local STT wrapper (`whisper-cli`/`vosk`), and bilingual intent compiler. |
| **`talon-mcp`** | `crates/talon-mcp/` | MCP JSON-RPC 2.0 (`2024-11-05` & `2025-03-26`) server, 25 tools, `talon://` resources, and stdio transport. |
| **`talon-server`** | `crates/talon-server/` | Embedded HTTP/1.1 + RFC 6455 WebSocket + MCP HTTP/SSE Control Center (`web/`), authenticated with a per-session bearer token. |
| **`talon-cli`** | `crates/talon-cli/` | Single binary (`mcp`, `serve`, `demo`, `audit`, `init-mcp`, `bench`, `version`). |

---

## CLI Usage

```bash
talon mcp --backend auto --policy senior                        # Start MCP stdio server
talon serve --host 127.0.0.1 --port 7788                        # Start Control Center UI + HTTP/SSE MCP (prints #token URL)
talon demo                                                      # Run virtual desktop safety & vision verification
talon bench                                                     # Run local microbenchmarks
talon audit verify path/to/talon_audit.jsonl                    # Verify SHA-256 audit chain
talon audit verify path/to/talon_audit.jsonl --audit-key k.hex  # Verify HMAC-SHA256 keyed audit chain
talon version                                                   # Print version and native C11 status
```

Binding `talon serve` outside loopback requires explicitly passing `--unsafe-bind-non-loopback`. The default policy mode can also be set via `TALON_POLICY_MODE`.

---

## Reference Benchmarks (Windows x64, `native_vision=true`)

Measured locally via `talon bench` on a synthetic 1280×720 RGBA frame:

| Operation | Measured Result |
|---|---|
| `frame_diff` (SSIM + MAD) | ~1.9 ms |
| `detect_ui_boxes` | ~3.7 ms |
| `render_som` | ~0.7 ms |
| `encode_png` | ~3.6 ms |
| `ShellGuard` AST analysis | ~6.7 µs/command |
| `AuditLedger` SHA-256 append | 5,000 entries in ~18 ms; full verify in ~14 ms |

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026-2027 Alaeddine Bereche.
