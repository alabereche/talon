//! Zero-dependency RFC 6455 WebSocket Server & Real-Time Broadcast Hub.
//!
//! Uses `talon_core::crypto::websocket_accept_key` for standards-compliant handshake
//! negotiation and fans out live [`EngineEvent`] JSON payloads to all connected
//! Mission Control Studio browser tabs.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use talon_core::crypto::websocket_accept_key;

/// Maximum incoming WebSocket frame payload accepted from a browser client (1 MiB).
const MAX_WS_INCOMING_PAYLOAD: usize = 1024 * 1024;

struct WsClient {
    id: u64,
    writer: Mutex<TcpStream>,
}

/// Thread-safe WebSocket client registry & real-time broadcast hub.
pub struct WsHub {
    next_id: AtomicU64,
    clients: Mutex<Vec<Arc<WsClient>>>,
}

impl Default for WsHub {
    fn default() -> Self {
        Self::new()
    }
}

impl WsHub {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            clients: Mutex::new(Vec::new()),
        }
    }

    /// Number of currently connected WebSocket clients.
    pub fn client_count(&self) -> usize {
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Broadcasts a UTF-8 text frame to every connected client, pruning broken sockets.
    pub fn broadcast_text(&self, text: &str) {
        let frame = encode_ws_frame(0x1, text.as_bytes());
        let snapshot: Vec<Arc<WsClient>> = {
            self.clients
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        };
        if snapshot.is_empty() {
            return;
        }
        let mut dead_ids = Vec::new();
        for client in snapshot {
            let ok = match client.writer.lock() {
                Ok(mut stream) => stream.write_all(&frame).and_then(|()| stream.flush()).is_ok(),
                Err(_) => false,
            };
            if !ok {
                dead_ids.push(client.id);
            }
        }
        if !dead_ids.is_empty() {
            let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|c| !dead_ids.contains(&c.id));
        }
    }

    /// Completes an RFC 6455 handshake on `stream`, registers the client, and runs the
    /// read/ping/close loop until the client disconnects or `shutdown` is signaled.
    pub fn handle_upgrade(
        &self,
        mut stream: TcpStream,
        sec_websocket_key: &str,
        initial_message: Option<&str>,
    ) -> io::Result<()> {
        let accept = websocket_accept_key(sec_websocket_key.trim());
        let handshake = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(handshake.as_bytes())?;
        stream.flush()?;

        if let Some(msg) = initial_message {
            let frame = encode_ws_frame(0x1, msg.as_bytes());
            stream.write_all(&frame)?;
            stream.flush()?;
        }

        let writer_clone = stream.try_clone()?;
        let _ = writer_clone.set_write_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let client = Arc::new(WsClient {
            id,
            writer: Mutex::new(writer_clone),
        });
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::clone(&client));

        // Read loop: respond to Ping with Pong, exit cleanly on Close/EOF.
        loop {
            match read_ws_frame(&mut stream) {
                Ok(Some((opcode, payload))) => match opcode {
                    0x8 => {
                        // Close frame: echo close and break.
                        let close_frame = encode_ws_frame(0x8, &[]);
                        if let Ok(mut w) = client.writer.lock() {
                            let _ = w.write_all(&close_frame);
                            let _ = w.flush();
                        }
                        break;
                    }
                    0x9 => {
                        // Ping -> Pong with identical payload.
                        let pong = encode_ws_frame(0xA, &payload);
                        if let Ok(mut w) = client.writer.lock() {
                            if w.write_all(&pong).and_then(|()| w.flush()).is_err() {
                                break;
                            }
                        }
                    }
                    0x1 | 0x2 | 0xA => {
                        // Text/Binary/Pong from client: tolerate cleanly.
                    }
                    _ => {}
                },
                Ok(None) => break,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    // Send a lightweight server ping to detect half-open connections.
                    let ping = encode_ws_frame(0x9, b"talon");
                    if let Ok(mut w) = client.writer.lock() {
                        if w.write_all(&ping).and_then(|()| w.flush()).is_err() {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }

        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|c| c.id != id);
        Ok(())
    }
}

/// Encodes an unmasked server-to-client RFC 6455 WebSocket frame (`FIN=1`).
pub fn encode_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Reads a single RFC 6455 frame from `reader`, unmasking client frames if `MASK=1`.
/// Returns `Ok(None)` on clean EOF.
pub fn read_ws_frame<R: Read>(reader: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    match reader.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len7 = (hdr[1] & 0x7F) as usize;

    let payload_len: usize = match len7 {
        0..=125 => len7,
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext)?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext)?;
            u64::from_be_bytes(ext) as usize
        }
        _ => unreachable!(),
    };

    if payload_len > MAX_WS_INCOMING_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket frame payload exceeds limit",
        ));
    }

    let mask_key = if masked {
        let mut mk = [0u8; 4];
        reader.read_exact(&mut mk)?;
        Some(mk)
    } else {
        None
    };

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload)?;
    }

    if let Some(mk) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mk[i & 3];
        }
    }

    Ok(Some((opcode, payload)))
}
