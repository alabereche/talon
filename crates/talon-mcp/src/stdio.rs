//! Production Stdio MCP Transport with seamless auto-detection of BOTH:
//! - **Newline-delimited JSON-RPC (NDJSON)** (MCP 2024-11-05 / Antigravity / Claude Desktop standard)
//! - **`Content-Length: N\r\n\r\n` LSP-style framing**
//!
//! Diagnostics are strictly emitted to `stderr` only; `stdout` carries exclusively
//! framed JSON-RPC 2.0 messages.

use std::io::{self, BufRead, Write};

use crate::protocol::McpServer;

/// Maximum permitted single JSON-RPC message payload size (32 MiB DoS guard).
pub const MAX_STDIO_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Maximum permitted single header line length in bytes.
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;

/// Wire framing style detected on an incoming stdio MCP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioFraming {
    /// One compact JSON-RPC message per `\n`-terminated line (standard MCP stdio).
    NewlineDelimited,
    /// HTTP/LSP-style `Content-Length: <bytes>\r\n\r\n<body>` framing.
    ContentLength,
}

/// Reads the next framed JSON-RPC message from `reader`, automatically detecting whether
/// the message uses NDJSON or `Content-Length` framing.
///
/// Returns `Ok(None)` on clean EOF.
pub fn read_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<(String, StdioFraming)>> {
    // 1. Skip blank lines until the first non-empty line or EOF.
    let first_line = loop {
        match read_bounded_line(reader, MAX_STDIO_FRAME_BYTES)? {
            None => return Ok(None),
            Some(line) => {
                if !line.trim().is_empty() {
                    break line;
                }
            }
        }
    };

    let trimmed = first_line.trim();

    // 2. If the line starts with `{` or `[`, treat directly as newline-delimited JSON-RPC.
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Ok(Some((trimmed.to_string(), StdioFraming::NewlineDelimited)));
    }

    // 3. Check for LSP/HTTP header framing (`Content-Length: ...` or `Content-Type: ...`).
    if is_lsp_header_line(trimmed) {
        let mut content_length: Option<usize> = parse_content_length_header(trimmed)?;
        let mut header_count: usize = 1;

        loop {
            let line = match read_bounded_line(reader, MAX_HEADER_LINE_BYTES)? {
                Some(l) => l,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF inside Content-Length header block",
                    ));
                }
            };
            let h = line.trim();
            if h.is_empty() {
                break;
            }
            header_count += 1;
            if header_count > 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many headers before JSON-RPC body",
                ));
            }
            if let Some(len) = parse_content_length_header(h)? {
                content_length = Some(len);
            }
        }

        let len = content_length.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing Content-Length header in framed message",
            )
        })?;
        if len > MAX_STDIO_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Content-Length {} exceeds maximum allowed {} bytes",
                    len, MAX_STDIO_FRAME_BYTES
                ),
            ));
        }

        let mut body = vec![0u8; len];
        reader.read_exact(&mut body)?;
        let text = String::from_utf8(body).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("framed body is not valid UTF-8: {}", e),
            )
        })?;
        return Ok(Some((text, StdioFraming::ContentLength)));
    }

    // 4. Otherwise pass raw line through as NDJSON so the JSON-RPC layer can emit a clean
    //    `-32700` Parse Error without breaking the transport loop.
    Ok(Some((trimmed.to_string(), StdioFraming::NewlineDelimited)))
}

/// Writes a JSON-RPC response payload to `writer` using the specified [`StdioFraming`].
pub fn write_frame<W: Write>(
    writer: &mut W,
    payload: &str,
    framing: StdioFraming,
) -> io::Result<()> {
    match framing {
        StdioFraming::NewlineDelimited => {
            writer.write_all(payload.as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()
        }
        StdioFraming::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n{}", payload.len(), payload)?;
            writer.flush()
        }
    }
}

/// Runs the MCP JSON-RPC serve loop over arbitrary `BufRead` + `Write` streams.
///
/// Echoes each response using the exact same framing style (NDJSON or `Content-Length`)
/// detected on the corresponding request.
pub fn serve_io<R: BufRead, W: Write>(
    server: &McpServer,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<()> {
    while let Some((raw_msg, framing)) = read_frame(reader)? {
        if let Some(response) = server.handle_raw_message(&raw_msg) {
            write_frame(writer, &response, framing)?;
        }
    }
    Ok(())
}

/// Runs the production TALON MCP stdio transport on process `stdin` / `stdout`.
///
/// All diagnostic logs are written strictly to `stderr`.
pub fn serve_stdio(server: &McpServer) -> io::Result<()> {
    eprintln!(
        "[talon-mcp] stdio transport listening (backend={}, protocol=2024-11-05/2025-03-26, framing=auto)",
        server.engine().controller().driver().backend_name()
    );
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let res = serve_io(server, &mut reader, &mut writer);
    if let Err(ref e) = res {
        eprintln!("[talon-mcp] stdio transport exited with error: {}", e);
    } else {
        eprintln!("[talon-mcp] stdio transport closed cleanly (EOF)");
    }
    res
}

fn is_lsp_header_line(trimmed: &str) -> bool {
    let Some((name, _val)) = trimmed.split_once(':') else {
        return false;
    };
    let lower = name.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "content-length" | "content-type")
}

fn parse_content_length_header(line: &str) -> io::Result<Option<usize>> {
    let Some((name, val)) = line.split_once(':') else {
        return Ok(None);
    };
    if name.trim().eq_ignore_ascii_case("content-length") {
        let parsed = val.trim().parse::<usize>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid Content-Length value '{}'", val.trim()),
            )
        })?;
        Ok(Some(parsed))
    } else {
        Ok(None)
    }
}

/// Reads a single `\n`-delimited UTF-8 line with a hard upper byte bound to prevent OOM DoS.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("incoming line exceeds maximum {} bytes", max_bytes),
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let take = available.len();
            if buf.len().saturating_add(take) > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("incoming line exceeds maximum {} bytes", max_bytes),
                ));
            }
            buf.extend_from_slice(available);
            reader.consume(take);
        }
    }
    let s = String::from_utf8(buf).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming line is not valid UTF-8: {}", e),
        )
    })?;
    Ok(Some(s))
}
