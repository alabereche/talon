//! Hash-chained audit ledger with optional JSONL persistence and optional HMAC-SHA256 keying.
//!
//! Integrity scope:
//! - In unkeyed SHA-256 mode, the chain detects accidental corruption and in-place edits,
//!   reordering, or middle deletions; an adversary with local write access to the log file
//!   can still rewrite the file from genesis or truncate trailing entries unless keyed
//!   HMAC-SHA256 mode (with an externally protected key) and an external head anchor are used.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{ct_eq, hmac_sha256_hex, zeroize_bytes, Sha256};
use crate::json::JsonValue;
use crate::types::{RiskLevel, TalonError};

/// Genesis `prev_hash` value (64 lowercase hex zeros) for sequence #1.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const AUDIT_HASH_DOMAIN: &[u8] = b"TALON-AUDIT-V1\0";
const AUDIT_HMAC_DOMAIN: &[u8] = b"TALON-AUDIT-HMAC-V1\0";

/// Maximum audit entries held in memory when loading/appending to avoid unbounded RAM growth.
const MAX_IN_MEMORY_ENTRIES: usize = 50_000;

const EXPECTED_AUDIT_FIELDS: &[&str] = &[
    "seq",
    "timestamp_ms",
    "tool",
    "window_id",
    "window_title",
    "risk",
    "outcome",
    "screen_hash",
    "detail",
    "latency_us",
    "prev_hash",
    "entry_hash",
];

#[cfg(unix)]
struct UnixFileLock(std::os::unix::io::RawFd);

#[cfg(unix)]
impl UnixFileLock {
    fn lock_exclusive(file: &fs::File) -> Result<Self, TalonError> {
        extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        const LOCK_EX: i32 = 2;
        let fd = file.as_raw_fd();
        // SAFETY: `fd` is a valid open file descriptor borrowed for the lifetime of `file`.
        let rc = unsafe { flock(fd, LOCK_EX) };
        if rc != 0 {
            return Err(TalonError::Io(format!(
                "failed to acquire exclusive flock on audit ledger: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self(fd))
    }
}

#[cfg(unix)]
impl Drop for UnixFileLock {
    fn drop(&mut self) {
        extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        const LOCK_UN: i32 = 8;
        // SAFETY: `self.0` was locked by `lock_exclusive` while `file` is still alive.
        let _ = unsafe { flock(self.0, LOCK_UN) };
    }
}

/// Returns current UNIX epoch time in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Input parameters for appending a new entry to an [`AuditLedger`].
#[derive(Debug, Clone)]
pub struct AuditRecordInput {
    pub tool: String,
    pub window_id: Option<u64>,
    pub window_title: Option<String>,
    pub risk: RiskLevel,
    pub outcome: String,
    pub screen_hash: Option<String>,
    pub detail: JsonValue,
    pub latency_us: u64,
    /// Optional explicit UNIX timestamp in ms; when `None`, uses current wall-clock time.
    pub timestamp_ms: Option<u64>,
}

/// Single immutable entry in the hash-chained audit ledger.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub tool: String,
    pub window_id: Option<u64>,
    pub window_title: Option<String>,
    pub risk: RiskLevel,
    pub outcome: String,
    pub screen_hash: Option<String>,
    pub detail: JsonValue,
    pub latency_us: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    /// Deterministic canonical body JSON (every field except `entry_hash`).
    fn canonical_body_json(&self) -> JsonValue {
        JsonValue::obj([
            ("seq", JsonValue::from(self.seq)),
            ("timestamp_ms", JsonValue::from(self.timestamp_ms)),
            ("tool", JsonValue::from(self.tool.as_str())),
            ("window_id", JsonValue::from(self.window_id)),
            ("window_title", JsonValue::from(self.window_title.clone())),
            ("risk", self.risk.to_json()),
            ("outcome", JsonValue::from(self.outcome.as_str())),
            ("screen_hash", JsonValue::from(self.screen_hash.clone())),
            ("detail", self.detail.clone()),
            ("latency_us", JsonValue::from(self.latency_us)),
            ("prev_hash", JsonValue::from(self.prev_hash.as_str())),
        ])
    }

    /// Recomputes the domain-separated SHA-256 hash over all fields except `entry_hash`.
    pub fn compute_hash(&self) -> String {
        let canonical = self.canonical_body_json().to_compact_string();
        let mut h = Sha256::new();
        h.update(AUDIT_HASH_DOMAIN);
        h.update(canonical.as_bytes());
        h.finalize_hex()
    }

    /// Recomputes the domain-separated HMAC-SHA256 tag over all fields except `entry_hash`.
    pub fn compute_hmac(&self, key: &[u8; 32]) -> String {
        let canonical = self.canonical_body_json().to_compact_string();
        let mut msg = Vec::with_capacity(AUDIT_HMAC_DOMAIN.len() + canonical.len());
        msg.extend_from_slice(AUDIT_HMAC_DOMAIN);
        msg.extend_from_slice(canonical.as_bytes());
        hmac_sha256_hex(key, &msg)
    }

    /// Serializes the full entry (including `entry_hash`) to [`JsonValue`].
    pub fn to_json(&self) -> JsonValue {
        let mut obj = self.canonical_body_json();
        obj.insert("entry_hash", JsonValue::from(self.entry_hash.as_str()));
        obj
    }

    /// Deserializes an [`AuditEntry`] from [`JsonValue`], rejecting unknown smuggled fields.
    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
        let map = v.as_obj().ok_or_else(|| TalonError::JsonType {
            expected: "object",
            field: "audit_entry".to_string(),
        })?;
        for key in map.keys() {
            if !EXPECTED_AUDIT_FIELDS.contains(&key.as_str()) {
                return Err(TalonError::JsonType {
                    expected: "known AuditEntry field",
                    field: format!("unexpected field '{}'", key),
                });
            }
        }
        let seq = v.get_u64("seq").ok_or_else(|| TalonError::JsonType {
            expected: "u64",
            field: "seq".to_string(),
        })?;
        let timestamp_ms = v
            .get_u64("timestamp_ms")
            .ok_or_else(|| TalonError::JsonType {
                expected: "u64",
                field: "timestamp_ms".to_string(),
            })?;
        let tool = v
            .get_str("tool")
            .ok_or_else(|| TalonError::JsonType {
                expected: "string",
                field: "tool".to_string(),
            })?
            .to_string();
        let window_id = match v.get("window_id") {
            None | Some(JsonValue::Null) => None,
            Some(wv) => Some(wv.as_u64().ok_or_else(|| TalonError::JsonType {
                expected: "u64 or null",
                field: "window_id".to_string(),
            })?),
        };
        let window_title = match v.get("window_title") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(TalonError::JsonType {
                    expected: "string or null",
                    field: "window_title".to_string(),
                });
            }
        };
        let risk_v = v.get("risk").ok_or_else(|| TalonError::JsonType {
            expected: "RiskLevel string",
            field: "risk".to_string(),
        })?;
        let risk = RiskLevel::from_json(risk_v)?;
        let outcome = v
            .get_str("outcome")
            .ok_or_else(|| TalonError::JsonType {
                expected: "string",
                field: "outcome".to_string(),
            })?
            .to_string();
        let screen_hash = match v.get("screen_hash") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(TalonError::JsonType {
                    expected: "string or null",
                    field: "screen_hash".to_string(),
                });
            }
        };
        let detail = v.get("detail").cloned().unwrap_or(JsonValue::Null);
        let latency_us = v
            .get_u64("latency_us")
            .ok_or_else(|| TalonError::JsonType {
                expected: "u64",
                field: "latency_us".to_string(),
            })?;
        let prev_hash = v
            .get_str("prev_hash")
            .ok_or_else(|| TalonError::JsonType {
                expected: "string",
                field: "prev_hash".to_string(),
            })?
            .to_string();
        let entry_hash = v
            .get_str("entry_hash")
            .ok_or_else(|| TalonError::JsonType {
                expected: "string",
                field: "entry_hash".to_string(),
            })?
            .to_string();

        Ok(Self {
            seq,
            timestamp_ms,
            tool,
            window_id,
            window_title,
            risk,
            outcome,
            screen_hash,
            detail,
            latency_us,
            prev_hash,
            entry_hash,
        })
    }
}

/// Summary returned by [`AuditLedger::verify_chain`] on a valid chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerifyReport {
    pub valid: bool,
    pub entries_checked: usize,
    pub head_seq: u64,
    pub head_hash: String,
    pub hmac_authenticated: bool,
}

impl AuditVerifyReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("valid", JsonValue::from(self.valid)),
            ("entries_checked", JsonValue::from(self.entries_checked)),
            ("head_seq", JsonValue::from(self.head_seq)),
            ("head_hash", JsonValue::from(self.head_hash.as_str())),
            (
                "hmac_authenticated",
                JsonValue::from(self.hmac_authenticated),
            ),
        ])
    }
}

/// Append-only hash-chained audit log with optional JSONL persistence and HMAC-SHA256 keying.
#[derive(Clone)]
pub struct AuditLedger {
    entries: Vec<AuditEntry>,
    path: Option<PathBuf>,
    hmac_key: Option<[u8; 32]>,
    total_count: u64,
    head_hash_cache: String,
}

impl std::fmt::Debug for AuditLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLedger")
            .field("entries_len", &self.entries.len())
            .field("total_count", &self.total_count)
            .field("path", &self.path)
            .field("hmac_key", &self.hmac_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for AuditLedger {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.hmac_key {
            zeroize_bytes(k);
        }
    }
}

impl Default for AuditLedger {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl AuditLedger {
    /// Creates an in-memory audit ledger without disk backing.
    pub fn new_in_memory() -> Self {
        Self {
            entries: Vec::new(),
            path: None,
            hmac_key: None,
            total_count: 0,
            head_hash_cache: GENESIS_HASH.to_string(),
        }
    }

    /// Creates an in-memory audit ledger authenticated with a 32-byte HMAC-SHA256 key.
    pub fn new_in_memory_keyed(key: [u8; 32]) -> Self {
        Self {
            entries: Vec::new(),
            path: None,
            hmac_key: Some(key),
            total_count: 0,
            head_hash_cache: GENESIS_HASH.to_string(),
        }
    }

    /// Opens (or creates on first append) a JSONL-backed audit ledger at `path`.
    ///
    /// Existing lines are parsed without halting on hash mismatches so callers can
    /// invoke [`Self::verify_chain`] to obtain the exact failing sequence number.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TalonError> {
        Self::open_internal(path, None)
    }

    /// Opens a JSONL-backed audit ledger configured with a 32-byte HMAC-SHA256 key.
    pub fn open_with_key(path: impl AsRef<Path>, key: [u8; 32]) -> Result<Self, TalonError> {
        Self::open_internal(path, Some(key))
    }

    fn open_internal(
        path: impl AsRef<Path>,
        hmac_key: Option<[u8; 32]>,
    ) -> Result<Self, TalonError> {
        let path_buf = path.as_ref().to_path_buf();
        let mut entries = Vec::new();
        let mut total_count = 0u64;
        let mut head_hash_cache = GENESIS_HASH.to_string();

        if path_buf.exists() {
            let file = fs::File::open(&path_buf)?;
            let reader = BufReader::new(file);
            for (line_idx, line_res) in reader.lines().enumerate() {
                let line = line_res?;
                if line.is_empty() {
                    return Err(TalonError::AuditIntegrity {
                        seq: (line_idx as u64) + 1,
                        reason: format!("unexpected blank line at line {}", line_idx + 1),
                    });
                }
                let val = JsonValue::parse(&line).map_err(|e| TalonError::AuditIntegrity {
                    seq: (line_idx as u64) + 1,
                    reason: format!("corrupted JSON on line {}: {}", line_idx + 1, e),
                })?;
                let entry = AuditEntry::from_json(&val).map_err(|e| TalonError::AuditIntegrity {
                    seq: (line_idx as u64) + 1,
                    reason: format!("invalid audit entry schema on line {}: {}", line_idx + 1, e),
                })?;
                total_count += 1;
                head_hash_cache = entry.entry_hash.clone();
                if entries.len() >= MAX_IN_MEMORY_ENTRIES {
                    entries.remove(0);
                }
                entries.push(entry);
            }
        }

        Ok(Self {
            entries,
            path: Some(path_buf),
            hmac_key,
            total_count,
            head_hash_cache,
        })
    }

    /// Opens a JSONL-backed audit ledger and immediately verifies its chain.
    pub fn open_and_verify(path: impl AsRef<Path>) -> Result<Self, TalonError> {
        let ledger = Self::open(path)?;
        ledger.verify_chain()?;
        Ok(ledger)
    }

    /// Appends a new record to the ledger, chaining its hash/HMAC onto the previous head
    /// and durably syncing it to the JSONL file (with `0600` permissions and exclusive lock on Unix).
    pub fn append(&mut self, input: AuditRecordInput) -> Result<AuditEntry, TalonError> {
        let seq = self.total_count + 1;
        let prev_hash = self.head_hash_cache.clone();
        let timestamp_ms = input.timestamp_ms.unwrap_or_else(now_unix_ms);

        let mut entry = AuditEntry {
            seq,
            timestamp_ms,
            tool: input.tool,
            window_id: input.window_id,
            window_title: input.window_title,
            risk: input.risk,
            outcome: input.outcome,
            screen_hash: input.screen_hash,
            detail: input.detail,
            latency_us: input.latency_us,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = match self.hmac_key {
            Some(ref k) => entry.compute_hmac(k),
            None => entry.compute_hash(),
        };

        if let Some(ref path) = self.path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut file = opts.open(path)?;
            #[cfg(unix)]
            let _lock = UnixFileLock::lock_exclusive(&file)?;
            let serialized = entry.to_json().to_compact_string();
            writeln!(file, "{}", serialized)?;
            file.sync_all()?;
        }

        self.total_count = seq;
        self.head_hash_cache = entry.entry_hash.clone();
        if self.entries.len() >= MAX_IN_MEMORY_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Returns up to the most recent `n` entries in chronological order.
    pub fn recent(&self, n: usize) -> Vec<AuditEntry> {
        if n == 0 || self.entries.is_empty() {
            return Vec::new();
        }
        let start = self.entries.len().saturating_sub(n);
        self.entries[start..].to_vec()
    }

    /// Returns all entries currently retained in memory.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Total number of entries recorded in the ledger.
    pub fn len(&self) -> usize {
        self.total_count as usize
    }

    /// Returns `true` if no entries have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.total_count == 0
    }

    /// Current head sequence number (`0` when empty).
    pub fn head_seq(&self) -> u64 {
        self.total_count
    }

    /// Current head hash/HMAC (`GENESIS_HASH` when empty).
    pub fn head_hash(&self) -> &str {
        &self.head_hash_cache
    }

    /// Path to the JSONL backing file, if configured.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Verifies the full hash chain (streaming from disk when file-backed, or from memory).
    ///
    /// Detects modified, reordered, duplicated, or interior-deleted entries and reports the
    /// exact failing sequence number in [`TalonError::AuditIntegrity`].
    pub fn verify_chain(&self) -> Result<AuditVerifyReport, TalonError> {
        if let Some(ref path) = self.path {
            if path.exists() {
                return Self::verify_jsonl_file_internal(path, self.hmac_key.as_ref());
            }
        }
        Self::verify_entries_internal(&self.entries, self.hmac_key.as_ref())
    }

    /// Verifies an arbitrary slice of [`AuditEntry`] records in unkeyed SHA-256 mode.
    pub fn verify_entries(entries: &[AuditEntry]) -> Result<AuditVerifyReport, TalonError> {
        Self::verify_entries_internal(entries, None)
    }

    /// Verifies an arbitrary slice of [`AuditEntry`] records in keyed HMAC-SHA256 mode.
    pub fn verify_entries_with_key(
        entries: &[AuditEntry],
        key: &[u8; 32],
    ) -> Result<AuditVerifyReport, TalonError> {
        Self::verify_entries_internal(entries, Some(key))
    }

    fn verify_entries_internal(
        entries: &[AuditEntry],
        hmac_key: Option<&[u8; 32]>,
    ) -> Result<AuditVerifyReport, TalonError> {
        let mut expected_prev = GENESIS_HASH;
        for (idx, entry) in entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.seq != expected_seq {
                return Err(TalonError::AuditIntegrity {
                    seq: expected_seq,
                    reason: format!(
                        "sequence discontinuity or reorder: expected seq {}, found seq {}",
                        expected_seq, entry.seq
                    ),
                });
            }

            if !ct_eq(entry.prev_hash.as_bytes(), expected_prev.as_bytes()) {
                return Err(TalonError::AuditIntegrity {
                    seq: entry.seq,
                    reason: format!(
                        "prev_hash mismatch at seq {}: expected {}, found {}",
                        entry.seq, expected_prev, entry.prev_hash
                    ),
                });
            }

            let recomputed = match hmac_key {
                Some(k) => entry.compute_hmac(k),
                None => entry.compute_hash(),
            };
            if !ct_eq(entry.entry_hash.as_bytes(), recomputed.as_bytes()) {
                return Err(TalonError::AuditIntegrity {
                    seq: entry.seq,
                    reason: format!(
                        "entry_hash tamper mismatch at seq {}: expected {}, found {}",
                        entry.seq, recomputed, entry.entry_hash
                    ),
                });
            }

            expected_prev = entry.entry_hash.as_str();
        }

        Ok(AuditVerifyReport {
            valid: true,
            entries_checked: entries.len(),
            head_seq: entries.last().map_or(0, |e| e.seq),
            head_hash: expected_prev.to_string(),
            hmac_authenticated: hmac_key.is_some(),
        })
    }

    /// Streams and verifies a JSONL audit file directly from disk in unkeyed SHA-256 mode.
    pub fn verify_jsonl_file(path: impl AsRef<Path>) -> Result<AuditVerifyReport, TalonError> {
        Self::verify_jsonl_file_internal(path.as_ref(), None)
    }

    /// Streams and verifies a JSONL audit file directly from disk using a 32-byte HMAC-SHA256 key.
    pub fn verify_jsonl_file_with_key(
        path: impl AsRef<Path>,
        key: &[u8; 32],
    ) -> Result<AuditVerifyReport, TalonError> {
        Self::verify_jsonl_file_internal(path.as_ref(), Some(key))
    }

    fn verify_jsonl_file_internal(
        path: &Path,
        hmac_key: Option<&[u8; 32]>,
    ) -> Result<AuditVerifyReport, TalonError> {
        let file = fs::File::open(path)?;
        let reader = BufReader::new(file);
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut entries_checked = 0usize;

        for (line_idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            let expected_seq = (line_idx as u64) + 1;
            if line.is_empty() {
                return Err(TalonError::AuditIntegrity {
                    seq: expected_seq,
                    reason: format!("unexpected blank line at line {}", line_idx + 1),
                });
            }
            let val = JsonValue::parse(&line).map_err(|e| TalonError::AuditIntegrity {
                seq: expected_seq,
                reason: format!("corrupted JSON on line {}: {}", line_idx + 1, e),
            })?;
            let entry = AuditEntry::from_json(&val).map_err(|e| TalonError::AuditIntegrity {
                seq: expected_seq,
                reason: format!("invalid audit entry schema on line {}: {}", line_idx + 1, e),
            })?;
            if entry.seq != expected_seq {
                return Err(TalonError::AuditIntegrity {
                    seq: expected_seq,
                    reason: format!(
                        "sequence discontinuity or reorder: expected seq {}, found seq {}",
                        expected_seq, entry.seq
                    ),
                });
            }
            if !ct_eq(entry.prev_hash.as_bytes(), expected_prev.as_bytes()) {
                return Err(TalonError::AuditIntegrity {
                    seq: entry.seq,
                    reason: format!(
                        "prev_hash mismatch at seq {}: expected {}, found {}",
                        entry.seq, expected_prev, entry.prev_hash
                    ),
                });
            }
            let recomputed = match hmac_key {
                Some(k) => entry.compute_hmac(k),
                None => entry.compute_hash(),
            };
            if !ct_eq(entry.entry_hash.as_bytes(), recomputed.as_bytes()) {
                return Err(TalonError::AuditIntegrity {
                    seq: entry.seq,
                    reason: format!(
                        "entry_hash tamper mismatch at seq {}: expected {}, found {}",
                        entry.seq, recomputed, entry.entry_hash
                    ),
                });
            }
            expected_prev = entry.entry_hash;
            entries_checked += 1;
        }

        Ok(AuditVerifyReport {
            valid: true,
            entries_checked,
            head_seq: entries_checked as u64,
            head_hash: expected_prev,
            hmac_authenticated: hmac_key.is_some(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::os_random_bytes;

    fn sample_input(tool: &str, risk: RiskLevel, outcome: &str) -> AuditRecordInput {
        AuditRecordInput {
            tool: tool.to_string(),
            window_id: Some(0x2001),
            window_title: Some("Firefox".to_string()),
            risk,
            outcome: outcome.to_string(),
            screen_hash: Some("deadbeef".to_string()),
            detail: JsonValue::obj([("x", JsonValue::from(120)), ("y", JsonValue::from(240))]),
            latency_us: 1500,
            timestamp_ms: Some(1_735_400_000_000),
        }
    }

    #[test]
    fn valid_chain_and_recent_query() {
        let mut ledger = AuditLedger::new_in_memory();
        let empty = ledger.verify_chain().unwrap();
        assert!(empty.valid);
        assert_eq!(empty.entries_checked, 0);
        assert_eq!(empty.head_hash, GENESIS_HASH);

        let e1 = ledger
            .append(sample_input("screen_inspect", RiskLevel::Safe, "ok"))
            .unwrap();
        let e2 = ledger
            .append(sample_input("mouse_click", RiskLevel::Caution, "ok"))
            .unwrap();
        let e3 = ledger
            .append(sample_input("type_text", RiskLevel::High, "blocked"))
            .unwrap();

        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, GENESIS_HASH);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(e3.prev_hash, e2.entry_hash);

        let report = ledger.verify_chain().unwrap();
        assert!(report.valid);
        assert_eq!(report.entries_checked, 3);
        assert_eq!(report.head_seq, 3);
        assert_eq!(report.head_hash, e3.entry_hash);

        let recent = ledger.recent(2);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].seq, 2);
        assert_eq!(recent[1].seq, 3);
    }

    #[test]
    fn detects_modified_reordered_and_deleted_entries_with_exact_seq() {
        let mut ledger = AuditLedger::new_in_memory();
        for i in 1..=5 {
            ledger
                .append(sample_input(&format!("tool_{}", i), RiskLevel::Safe, "ok"))
                .unwrap();
        }
        assert!(ledger.verify_chain().is_ok());

        // 1. Modify payload field in entry #3.
        let mut tampered_mod = ledger.entries().to_vec();
        tampered_mod[2].outcome = "tampered".to_string();
        match AuditLedger::verify_entries(&tampered_mod).unwrap_err() {
            TalonError::AuditIntegrity { seq, reason } => {
                assert_eq!(seq, 3);
                assert!(reason.contains("tamper"));
            }
            other => panic!("expected AuditIntegrity, got {:?}", other),
        }

        // 2. Delete entry #2.
        let mut tampered_del = ledger.entries().to_vec();
        tampered_del.remove(1);
        match AuditLedger::verify_entries(&tampered_del).unwrap_err() {
            TalonError::AuditIntegrity { seq, .. } => {
                assert_eq!(seq, 2);
            }
            other => panic!("expected AuditIntegrity, got {:?}", other),
        }

        // 3. Reorder entries #4 and #5.
        let mut tampered_swap = ledger.entries().to_vec();
        tampered_swap.swap(3, 4);
        match AuditLedger::verify_entries(&tampered_swap).unwrap_err() {
            TalonError::AuditIntegrity { seq, .. } => {
                assert_eq!(seq, 4);
            }
            other => panic!("expected AuditIntegrity, got {:?}", other),
        }

        // 4. Recompute entry #2 hash without updating entry #3 prev_hash -> caught at seq #3.
        let mut tampered_rehash = ledger.entries().to_vec();
        tampered_rehash[1].tool = "evil_tool".to_string();
        tampered_rehash[1].entry_hash = tampered_rehash[1].compute_hash();
        match AuditLedger::verify_entries(&tampered_rehash).unwrap_err() {
            TalonError::AuditIntegrity { seq, reason } => {
                assert_eq!(seq, 3);
                assert!(reason.contains("prev_hash"));
            }
            other => panic!("expected AuditIntegrity, got {:?}", other),
        }
    }

    #[test]
    fn jsonl_persistence_reload_and_on_disk_tamper_detection() {
        let rand = crate::crypto::hex_encode(&os_random_bytes::<6>());
        let tmp_path = std::env::temp_dir().join(format!("talon_audit_test_{}.jsonl", rand));
        let _ = fs::remove_file(&tmp_path);

        {
            let mut ledger = AuditLedger::open(&tmp_path).unwrap();
            ledger
                .append(sample_input("screen_inspect", RiskLevel::Safe, "ok"))
                .unwrap();
            ledger
                .append(sample_input("mouse_click", RiskLevel::Caution, "ok"))
                .unwrap();
            ledger
                .append(sample_input("shell_exec", RiskLevel::CriticalBlocked, "denied"))
                .unwrap();
        }

        // Re-open and verify clean persistence.
        let report = AuditLedger::verify_jsonl_file(&tmp_path).unwrap();
        assert!(report.valid);
        assert_eq!(report.entries_checked, 3);
        assert_eq!(report.head_seq, 3);

        // Tamper with line 2 on disk.
        let content = fs::read_to_string(&tmp_path).unwrap();
        let mutated = content.replacen("\"mouse_click\"", "\"mouse_hack\"", 1);
        fs::write(&tmp_path, mutated).unwrap();

        match AuditLedger::verify_jsonl_file(&tmp_path).unwrap_err() {
            TalonError::AuditIntegrity { seq, .. } => assert_eq!(seq, 2),
            other => panic!("expected AuditIntegrity at seq 2, got {:?}", other),
        }

        let _ = fs::remove_file(&tmp_path);
    }
}
