//! Zero-dependency RFC 6455 WebSocket Server & Real-Time Broadcast Hub.
//!
//! Uses `talon_core::crypto::websocket_accept_key` for standards-compliant handshake
//! negotiation and fans out live `EngineEvent` JSON payloads to connected Control Center
//! browser tabs over bounded non-blocking per-client channels.

use std::io::{self, Cursor, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use talon_core::crypto::websocket_accept_key;

/// Maximum incoming WebSocket frame payload accepted from a client (1 MiB).
const MAX_WS_INCOMING_PAYLOAD: usize = 1024 * 1024;
/// Maximum RFC 6455 control frame payload length (125 bytes).
const MAX_WS_CONTROL_PAYLOAD: usize = 125;
/// Bounded per-client outbound message queue depth so a slow client cannot stall the engine.
const WS_CLIENT_QUEUE_CAPACITY: usize = 64;

struct WsClient {
    id: u64,
    tx: SyncSender<Vec<u8>>,
}

/// Thread-safe WebSocket client registry & non-blocking real-time broadcast hub.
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

    /// Broadcasts a UTF-8 text frame to every connected client without blocking the caller.
    /// Disconnected clients are pruned immediately; full slow-client queues drop the frame
    /// instead of stalling desktop automation or other clients.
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
            if let Err(TrySendError::Disconnected(_)) = client.tx.try_send(frame.clone()) {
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
        subprotocol: Option<&str>,
        prefetched: &[u8],
        initial_message: Option<&str>,
        shutdown: Arc<AtomicBool>,
    ) -> io::Result<()> {
        let accept = websocket_accept_key(sec_websocket_key.trim());
        let mut handshake = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n"
        );
        if let Some(proto) = subprotocol {
            if !proto.is_empty()
                && !proto
                    .bytes()
                    .any(|b| !(0x21..=0x7E).contains(&b))
            {
                handshake.push_str("Sec-WebSocket-Protocol: ");
                handshake.push_str(proto);
                handshake.push_str("\r\n");
            }
        }
        handshake.push_str("\r\n");
        stream.write_all(handshake.as_bytes())?;
        stream.flush()?;

        if let Some(msg) = initial_message {
            let frame = encode_ws_frame(0x1, msg.as_bytes());
            stream.write_all(&frame)?;
            stream.flush()?;
        }

        let mut writer_stream = stream.try_clone()?;
        let _ = writer_stream.set_write_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(WS_CLIENT_QUEUE_CAPACITY);
        let writer_handle = thread::spawn(move || {
            while let Ok(frame) = rx.recv() {
                if writer_stream
                    .write_all(&frame)
                    .and_then(|()| writer_stream.flush())
                    .is_err()
                {
                    break;
                }
            }
        });

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let client = Arc::new(WsClient { id, tx: tx.clone() });
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::clone(&client));

        let mut reader = Cursor::new(prefetched.to_vec()).chain(stream);
        let mut idle_ticks: u32 = 0;

        // Read loop: enforce RFC 6455 client masking, respond to Ping with Pong,
        // exit promptly on Close, protocol error, EOF, or server shutdown.
        while !shutdown.load(Ordering::SeqCst) {
            match read_ws_frame_strict(&mut reader, true) {
                Ok(Some((opcode, payload))) => {
                    idle_ticks = 0;
                    match opcode {
                        0x8 => {
                            let _ = tx.try_send(encode_ws_frame(0x8, &[]));
                            break;
                        }
                        0x9 => {
                            if tx.try_send(encode_ws_frame(0xA, &payload)).is_err() {
                                break;
                            }
                        }
                        0x1 | 0x2 | 0xA => {}
                        _ => {
                            // Unknown/unsupported opcode -> close with protocol error (1002).
                            let _ = tx.try_send(encode_ws_frame(0x8, &1002u16.to_be_bytes()));
                            break;
                        }
                    }
                }
                Ok(None) => break,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    idle_ticks = idle_ticks.saturating_add(1);
                    if idle_ticks >= 15 {
                        idle_ticks = 0;
                        if tx.try_send(encode_ws_frame(0x9, b"talon")).is_err() {
                            break;
                        }
                    }
                }
                Err(_) => {
                    let _ = tx.try_send(encode_ws_frame(0x8, &1002u16.to_be_bytes()));
                    break;
                }
            }
        }

        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|c| c.id != id);
        drop(client);
        drop(tx);
        let _ = writer_handle.join();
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

/// Reads a single RFC 6455 frame from `reader`, unmasking if `MASK=1`.
/// Returns `Ok(None)` on clean EOF.
pub fn read_ws_frame<R: Read>(reader: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    read_ws_frame_strict(reader, false)
}

/// Reads a single RFC 6455 frame with strict protocol validation:
/// - When `require_masked` is `true` (client-to-server frames per RFC 6455 Section 5.1),
///   rejects unmasked frames.
/// - Rejects control frames (`opcode >= 0x8`) that are fragmented (`FIN == 0`) or exceed 125 bytes.
/// - Reads payloads incrementally (never pre-allocating untrusted lengths).
pub fn read_ws_frame_strict<R: Read>(
    reader: &mut R,
    require_masked: bool,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    match reader.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    let fin = (hdr[0] & 0x80) != 0;
    let rsv = hdr[0] & 0x70;
    if rsv != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-zero WebSocket RSV bits without negotiated extension",
        ));
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    if require_masked && !masked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client-to-server WebSocket frames must be masked (RFC 6455 Section 5.1)",
        ));
    }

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
            let raw = u64::from_be_bytes(ext);
            if (raw & 0x8000_0000_0000_0000) != 0 || raw > MAX_WS_INCOMING_PAYLOAD as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WebSocket frame payload exceeds limit",
                ));
            }
            raw as usize
        }
        _ => unreachable!(),
    };

    if opcode >= 0x8 && (!fin || payload_len > MAX_WS_CONTROL_PAYLOAD) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid WebSocket control frame (must be unfragmented and <= 125 bytes)",
        ));
    }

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

    // Read incrementally so malformed/truncated frames never pre-allocate 1 MiB upfront.
    let mut payload = Vec::with_capacity(payload_len.min(64 * 1024));
    if payload_len > 0 {
        let mut limited = reader.take(payload_len as u64);
        let read_n = limited.read_to_end(&mut payload)?;
        if read_n != payload_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated WebSocket frame payload",
            ));
        }
    }

    if let Some(mk) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mk[i & 3];
        }
    }

    Ok(Some((opcode, payload)))
}
