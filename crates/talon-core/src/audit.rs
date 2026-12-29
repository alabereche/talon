//! Tamper-evident SHA-256 hash-chained audit ledger with optional JSONL persistence.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{ct_eq, Sha256};
use crate::json::JsonValue;
use crate::types::{RiskLevel, TalonError};

/// Genesis `prev_hash` value (64 lowercase hex zeros) for sequence #1.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const AUDIT_HASH_DOMAIN: &[u8] = b"TALON-AUDIT-V1\0";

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

/// Single immutable entry in the SHA-256 hash-chained audit ledger.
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

    /// Serializes the full entry (including `entry_hash`) to [`JsonValue`].
    pub fn to_json(&self) -> JsonValue {
        let mut obj = self.canonical_body_json();
        obj.insert("entry_hash", JsonValue::from(self.entry_hash.as_str()));
        obj
    }

    /// Deserializes an [`AuditEntry`] from [`JsonValue`].
    pub fn from_json(v: &JsonValue) -> Result<Self, TalonError> {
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
}

impl AuditVerifyReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("valid", JsonValue::from(self.valid)),
            ("entries_checked", JsonValue::from(self.entries_checked)),
            ("head_seq", JsonValue::from(self.head_seq)),
            ("head_hash", JsonValue::from(self.head_hash.as_str())),
        ])
    }
}

/// Append-only tamper-evident audit log with optional JSONL persistence on disk.
#[derive(Debug, Clone)]
pub struct AuditLedger {
    entries: Vec<AuditEntry>,
    path: Option<PathBuf>,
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
        }
    }

    /// Opens (or creates on first append) a JSONL-backed audit ledger at `path`.
    ///
    /// Existing lines are parsed into memory without halting on chain errors so
    /// callers can invoke [`Self::verify_chain`] to obtain the exact failing sequence number.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TalonError> {
        let path_buf = path.as_ref().to_path_buf();
        let mut entries = Vec::new();

        if path_buf.exists() {
            let file = fs::File::open(&path_buf)?;
            let reader = BufReader::new(file);
            for (line_idx, line_res) in reader.lines().enumerate() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val = JsonValue::parse(trimmed).map_err(|e| TalonError::AuditIntegrity {
                    seq: (line_idx as u64) + 1,
                    reason: format!("corrupted JSON on line {}: {}", line_idx + 1, e),
                })?;
                let entry = AuditEntry::from_json(&val).map_err(|e| TalonError::AuditIntegrity {
                    seq: (line_idx as u64) + 1,
                    reason: format!("invalid audit entry schema on line {}: {}", line_idx + 1, e),
                })?;
                entries.push(entry);
            }
        }

        Ok(Self {
            entries,
            path: Some(path_buf),
        })
    }

    /// Opens a JSONL-backed audit ledger and immediately verifies its hash chain.
    pub fn open_and_verify(path: impl AsRef<Path>) -> Result<Self, TalonError> {
        let ledger = Self::open(path)?;
        ledger.verify_chain()?;
        Ok(ledger)
    }

    /// Appends a new record to the ledger, chaining its SHA-256 hash onto the previous head
    /// and flushing it to the JSONL file if disk persistence is configured.
    pub fn append(&mut self, input: AuditRecordInput) -> Result<AuditEntry, TalonError> {
        let seq = (self.entries.len() as u64) + 1;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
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
        entry.entry_hash = entry.compute_hash();

        if let Some(ref path) = self.path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            let serialized = entry.to_json().to_compact_string();
            writeln!(file, "{}", serialized)?;
            file.flush()?;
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

    /// Returns all entries currently held by the ledger.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Number of entries in the ledger.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Current head sequence number (`0` when empty).
    pub fn head_seq(&self) -> u64 {
        self.entries.last().map_or(0, |e| e.seq)
    }

    /// Current head SHA-256 hash (`GENESIS_HASH` when empty).
    pub fn head_hash(&self) -> &str {
        self.entries
            .last()
            .map_or(GENESIS_HASH, |e| e.entry_hash.as_str())
    }

    /// Path to the JSONL backing file, if configured.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Verifies the full SHA-256 hash chain for sequential continuity, link integrity,
    /// and per-entry content integrity.
    ///
    /// Detects any modified, reordered, duplicated, or deleted entry and reports the exact
    /// failing sequence number in [`TalonError::AuditIntegrity`].
    pub fn verify_chain(&self) -> Result<AuditVerifyReport, TalonError> {
        Self::verify_entries(&self.entries)
    }

    /// Verifies an arbitrary slice of [`AuditEntry`] records.
    pub fn verify_entries(entries: &[AuditEntry]) -> Result<AuditVerifyReport, TalonError> {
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

            let recomputed = entry.compute_hash();
            if !ct_eq(entry.entry_hash.as_bytes(), recomputed.as_bytes()) {
                return Err(TalonError::AuditIntegrity {
                    seq: entry.seq,
                    reason: format!(
                        "entry_hash tamper detected at seq {}: expected {}, found {}",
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
        })
    }

    /// Convenience helper to load and verify a JSONL audit file directly from disk.
    pub fn verify_jsonl_file(path: impl AsRef<Path>) -> Result<AuditVerifyReport, TalonError> {
        let ledger = Self::open(path)?;
        ledger.verify_chain()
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
