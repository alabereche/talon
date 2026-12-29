//! Cryptographic Two-Phase Confirmation Gate for TALON.
//!
//! Uses a per-process 32-byte CSPRNG secret from [`talon_core::os_random_bytes`],
//! RFC 4231 [`talon_core::hmac_sha256`], and constant-time [`talon_core::ct_eq`]
//! verification to bind every confirmation token strictly to:
//! - The exact `(tool, canonical_action)` SHA-256 fingerprint
//! - A short-lived expiration timestamp (default 120 seconds)
//! - Single-use consumption (replay-proof!)
//! - Explicit out-of-band human approval (via MCP `safety_confirm` or Live Control Center UI)

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use talon_core::audit::now_unix_ms;
use talon_core::crypto::{ct_eq, hex_decode, hex_encode, hmac_sha256, os_random_bytes, Sha256};
use talon_core::{JsonValue, RiskLevel};

/// Default TTL for pending confirmation requests (120 seconds).
pub const DEFAULT_CONFIRMATION_TTL_MS: u64 = 120_000;

/// Maximum number of consumed/rejected token digests remembered for explicit replay diagnostics.
const MAX_REMEMBERED_TOKENS: usize = 2048;

const FINGERPRINT_DOMAIN: &[u8] = b"TALON-CONFIRM-FP-V1\0";
const TOKEN_MAC_DOMAIN: &[u8] = b"TALON-CONFIRM-HMAC-V1\0";
const TOKEN_PREFIX: &str = "talon_cfm_";

/// Computes a deterministic, domain-separated SHA-256 fingerprint strictly binding a tool name
/// and its canonical action payload.
pub fn compute_action_fingerprint(tool: &str, canonical_action: &str) -> String {
    let mut h = Sha256::new();
    h.update(FINGERPRINT_DOMAIN);
    h.update(&(tool.len() as u64).to_be_bytes());
    h.update(tool.as_bytes());
    h.update(&[0u8]);
    h.update(&(canonical_action.len() as u64).to_be_bytes());
    h.update(canonical_action.as_bytes());
    h.finalize_hex()
}

/// Request parameters for issuing a new pending confirmation.
#[derive(Debug, Clone)]
pub struct ConfirmationRequest {
    pub tool: String,
    pub canonical_action: String,
    pub action_summary: String,
    pub risk: RiskLevel,
    pub rule_id: String,
    pub window_title: Option<String>,
    /// Optional TTL override in ms; defaults to gate's configured TTL (120s).
    pub ttl_ms: Option<u64>,
}

/// Single pending confirmation item inspectable by both MCP clients and the Control Center UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingConfirmation {
    pub token: String,
    pub action_summary: String,
    pub tool: String,
    pub risk: RiskLevel,
    pub window_title: Option<String>,
    pub rule_id: String,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub approved: bool,
    pub rejected: bool,
    pub action_fingerprint: String,
}

impl PendingConfirmation {
    /// Returns `true` if `now_ms` is strictly past `expires_ms`.
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        now_ms > self.expires_ms
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("token", JsonValue::from(self.token.as_str())),
            ("action_summary", JsonValue::from(self.action_summary.as_str())),
            ("tool", JsonValue::from(self.tool.as_str())),
            ("risk", self.risk.to_json()),
            ("window_title", JsonValue::from(self.window_title.clone())),
            ("rule_id", JsonValue::from(self.rule_id.as_str())),
            ("created_ms", JsonValue::from(self.created_ms)),
            ("expires_ms", JsonValue::from(self.expires_ms)),
            ("approved", JsonValue::from(self.approved)),
            ("rejected", JsonValue::from(self.rejected)),
            (
                "action_fingerprint",
                JsonValue::from(self.action_fingerprint.as_str()),
            ),
        ])
    }
}

/// Structured validation failures returned by [`ConfirmationGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmationError {
    /// Token string is malformed or fails constant-time HMAC-SHA256 verification.
    InvalidToken(String),
    /// Token does not match any active pending confirmation.
    UnknownToken,
    /// Token was already consumed by an earlier execution (replay attack rejected).
    AlreadyConsumed,
    /// Token was explicitly rejected by the human operator.
    Rejected,
    /// Token has passed its expiration deadline.
    Expired { expires_ms: u64, now_ms: u64 },
    /// Token is bound to a different tool or action payload than the one being executed.
    ActionMismatch {
        expected_fingerprint: String,
        actual_fingerprint: String,
    },
    /// Token exists and is valid, but has not yet been approved by the human operator.
    NotApproved,
}

impl ConfirmationError {
    pub const fn rule_id(&self) -> &'static str {
        match self {
            ConfirmationError::InvalidToken(_) => "CONFIRM-INVALID",
            ConfirmationError::UnknownToken => "CONFIRM-UNKNOWN",
            ConfirmationError::AlreadyConsumed => "CONFIRM-REPLAY",
            ConfirmationError::Rejected => "CONFIRM-REJECTED",
            ConfirmationError::Expired { .. } => "CONFIRM-EXPIRED",
            ConfirmationError::ActionMismatch { .. } => "CONFIRM-ACTION-MISMATCH",
            ConfirmationError::NotApproved => "CONFIRM-NOT-APPROVED",
        }
    }
}

impl fmt::Display for ConfirmationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfirmationError::InvalidToken(msg) => write!(f, "invalid confirmation token: {}", msg),
            ConfirmationError::UnknownToken => write!(f, "unknown confirmation token"),
            ConfirmationError::AlreadyConsumed => {
                write!(f, "confirmation token was already consumed (replay rejected)")
            }
            ConfirmationError::Rejected => {
                write!(f, "confirmation token was explicitly rejected by operator")
            }
            ConfirmationError::Expired { expires_ms, now_ms } => write!(
                f,
                "confirmation token expired at {} ms (current {} ms)",
                expires_ms, now_ms
            ),
            ConfirmationError::ActionMismatch { .. } => write!(
                f,
                "confirmation token is cryptographically bound to a different action"
            ),
            ConfirmationError::NotApproved => write!(
                f,
                "confirmation token has not been approved yet; approve via safety_confirm or Control Center UI"
            ),
        }
    }
}

impl std::error::Error for ConfirmationError {}

#[derive(Debug, Clone)]
struct StoredEntry {
    nonce: [u8; 12],
    pending: PendingConfirmation,
}

/// Cryptographic two-phase confirmation manager with constant-time HMAC verification.
#[derive(Debug)]
pub struct ConfirmationGate {
    secret_key: [u8; 32],
    default_ttl_ms: u64,
    pending: BTreeMap<String, StoredEntry>,
    consumed_order: VecDeque<String>,
    rejected_order: VecDeque<String>,
}

impl Default for ConfirmationGate {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfirmationGate {
    /// Creates a new gate keyed with 32 bytes from the OS CSPRNG and a 120-second default TTL.
    pub fn new() -> Self {
        Self::with_ttl_ms(DEFAULT_CONFIRMATION_TTL_MS)
    }

    /// Creates a new gate with a custom default TTL in milliseconds.
    pub fn with_ttl_ms(default_ttl_ms: u64) -> Self {
        Self {
            secret_key: os_random_bytes::<32>(),
            default_ttl_ms: default_ttl_ms.max(1),
            pending: BTreeMap::new(),
            consumed_order: VecDeque::new(),
            rejected_order: VecDeque::new(),
        }
    }

    /// Returns the configured default TTL in milliseconds.
    pub fn default_ttl_ms(&self) -> u64 {
        self.default_ttl_ms
    }

    /// Updates the default TTL in milliseconds for newly issued confirmation tokens.
    pub fn set_default_ttl_ms(&mut self, ttl_ms: u64) {
        self.default_ttl_ms = ttl_ms.max(1);
    }

    fn compute_mac(&self, nonce: &[u8; 12], expires_ms: u64, fingerprint: &str) -> [u8; 32] {
        let mut msg = Vec::with_capacity(TOKEN_MAC_DOMAIN.len() + 12 + 8 + fingerprint.len());
        msg.extend_from_slice(TOKEN_MAC_DOMAIN);
        msg.extend_from_slice(nonce);
        msg.extend_from_slice(&expires_ms.to_be_bytes());
        msg.extend_from_slice(fingerprint.as_bytes());
        hmac_sha256(&self.secret_key, &msg)
    }

    fn parse_token(token: &str) -> Result<([u8; 12], [u8; 32]), ConfirmationError> {
        let rest = token
            .strip_prefix(TOKEN_PREFIX)
            .ok_or_else(|| ConfirmationError::InvalidToken("missing token prefix".to_string()))?;
        let (nonce_hex, mac_hex) = rest
            .split_once('_')
            .ok_or_else(|| ConfirmationError::InvalidToken("missing token separator".to_string()))?;
        let nonce_vec = hex_decode(nonce_hex)
            .map_err(|_| ConfirmationError::InvalidToken("malformed nonce hex".to_string()))?;
        let mac_vec = hex_decode(mac_hex)
            .map_err(|_| ConfirmationError::InvalidToken("malformed mac hex".to_string()))?;
        if nonce_vec.len() != 12 || mac_vec.len() != 32 {
            return Err(ConfirmationError::InvalidToken(
                "unexpected nonce or mac byte length".to_string(),
            ));
        }
        let mut nonce = [0u8; 12];
        let mut mac = [0u8; 32];
        nonce.copy_from_slice(&nonce_vec);
        mac.copy_from_slice(&mac_vec);
        Ok((nonce, mac))
    }

    fn record_history(queue: &mut VecDeque<String>, token: &str) {
        // Store SHA-256 of token to avoid keeping raw tokens around indefinitely.
        let mut h = Sha256::new();
        h.update(b"TALON-TOKEN-HIST\0");
        h.update(token.as_bytes());
        let digest = h.finalize_hex();
        if queue.len() >= MAX_REMEMBERED_TOKENS {
            queue.pop_front();
        }
        queue.push_back(digest);
    }

    fn history_contains(queue: &VecDeque<String>, token: &str) -> bool {
        let mut h = Sha256::new();
        h.update(b"TALON-TOKEN-HIST\0");
        h.update(token.as_bytes());
        let digest = h.finalize_hex();
        queue
            .iter()
            .any(|existing| ct_eq(existing.as_bytes(), digest.as_bytes()))
    }

    /// Removes expired pending entries as of `now_ms`.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let before = self.pending.len();
        self.pending.retain(|_, entry| !entry.pending.is_expired(now_ms));
        before.saturating_sub(self.pending.len())
    }

    /// Issues a new HMAC-SHA256-authenticated, action-bound single-use confirmation token.
    pub fn issue(&mut self, req: ConfirmationRequest) -> PendingConfirmation {
        self.issue_at(req, now_unix_ms())
    }

    /// Issues a new confirmation token using an explicit UNIX timestamp in milliseconds.
    pub fn issue_at(&mut self, req: ConfirmationRequest, now_ms: u64) -> PendingConfirmation {
        self.prune_expired(now_ms);

        let ttl = req.ttl_ms.unwrap_or(self.default_ttl_ms).max(1);
        let expires_ms = now_ms.saturating_add(ttl);
        let fingerprint = compute_action_fingerprint(&req.tool, &req.canonical_action);
        let nonce = os_random_bytes::<12>();
        let mac = self.compute_mac(&nonce, expires_ms, &fingerprint);
        let token = format!("{}{}_{}", TOKEN_PREFIX, hex_encode(&nonce), hex_encode(&mac));

        let pending = PendingConfirmation {
            token: token.clone(),
            action_summary: req.action_summary,
            tool: req.tool,
            risk: req.risk,
            window_title: req.window_title,
            rule_id: req.rule_id,
            created_ms: now_ms,
            expires_ms,
            approved: false,
            rejected: false,
            action_fingerprint: fingerprint,
        };

        self.pending.insert(
            token,
            StoredEntry {
                nonce,
                pending: pending.clone(),
            },
        );
        pending
    }

    /// Lists all active, non-expired pending confirmations in chronological order.
    pub fn list_pending(&mut self, now_ms: u64) -> Vec<PendingConfirmation> {
        self.prune_expired(now_ms);
        let mut items: Vec<PendingConfirmation> = self
            .pending
            .values()
            .filter(|e| !e.pending.rejected)
            .map(|e| e.pending.clone())
            .collect();
        items.sort_by_key(|p| (p.created_ms, p.token.clone()));
        items
    }

    /// Inspects a specific pending confirmation by token.
    pub fn get(&self, token: &str) -> Option<&PendingConfirmation> {
        self.pending.get(token).map(|e| &e.pending)
    }

    /// Marks an active pending confirmation as approved by the human operator
    /// (called by MCP `safety_confirm` or the Live Control Center UI "Approve" button).
    pub fn approve(
        &mut self,
        token: &str,
        now_ms: u64,
    ) -> Result<PendingConfirmation, ConfirmationError> {
        let (parsed_nonce, parsed_mac) = Self::parse_token(token)?;

        if Self::history_contains(&self.consumed_order, token) {
            return Err(ConfirmationError::AlreadyConsumed);
        }
        if Self::history_contains(&self.rejected_order, token) {
            return Err(ConfirmationError::Rejected);
        }

        let entry = match self.pending.get_mut(token) {
            Some(e) => e,
            None => return Err(ConfirmationError::UnknownToken),
        };

        // Constant-time cryptographic check against stored metadata.
        let expected_mac = {
            let nonce = entry.nonce;
            let expires_ms = entry.pending.expires_ms;
            let fp = entry.pending.action_fingerprint.clone();
            let mut msg = Vec::with_capacity(TOKEN_MAC_DOMAIN.len() + 12 + 8 + fp.len());
            msg.extend_from_slice(TOKEN_MAC_DOMAIN);
            msg.extend_from_slice(&nonce);
            msg.extend_from_slice(&expires_ms.to_be_bytes());
            msg.extend_from_slice(fp.as_bytes());
            hmac_sha256(&self.secret_key, &msg)
        };
        if !ct_eq(&parsed_nonce, &entry.nonce) || !ct_eq(&parsed_mac, &expected_mac) {
            return Err(ConfirmationError::InvalidToken(
                "HMAC verification failed".to_string(),
            ));
        }

        if entry.pending.rejected {
            return Err(ConfirmationError::Rejected);
        }

        if entry.pending.is_expired(now_ms) {
            let expires_ms = entry.pending.expires_ms;
            self.pending.remove(token);
            return Err(ConfirmationError::Expired { expires_ms, now_ms });
        }

        entry.pending.approved = true;
        Ok(entry.pending.clone())
    }

    /// Explicitly rejects and invalidates a pending confirmation
    /// (called by Control Center UI "Reject" button or MCP cancellation).
    pub fn reject(
        &mut self,
        token: &str,
        now_ms: u64,
    ) -> Result<PendingConfirmation, ConfirmationError> {
        let _ = Self::parse_token(token)?;

        if Self::history_contains(&self.consumed_order, token) {
            return Err(ConfirmationError::AlreadyConsumed);
        }
        if Self::history_contains(&self.rejected_order, token) {
            return Err(ConfirmationError::Rejected);
        }

        let mut entry = self
            .pending
            .remove(token)
            .ok_or(ConfirmationError::UnknownToken)?;

        if entry.pending.is_expired(now_ms) {
            return Err(ConfirmationError::Expired {
                expires_ms: entry.pending.expires_ms,
                now_ms,
            });
        }

        entry.pending.approved = false;
        entry.pending.rejected = true;
        Self::record_history(&mut self.rejected_order, token);
        Ok(entry.pending)
    }

    /// Verifies and consumes an approved single-use confirmation token for an exact
    /// `(tool, canonical_action)` execution.
    ///
    /// Enforces:
    /// 1. Structural & constant-time HMAC-SHA256 verification bound to `actual_fingerprint`
    /// 2. Replay protection (single-use; consumed tokens are permanently invalidated)
    /// 3. Rejection & TTL expiration checks
    /// 4. Exact action-fingerprint binding (cannot reuse token for another command/UI target)
    /// 5. Explicit human approval (`approved == true`)
    pub fn consume_approved(
        &mut self,
        token: &str,
        tool: &str,
        canonical_action: &str,
        now_ms: u64,
    ) -> Result<PendingConfirmation, ConfirmationError> {
        let (parsed_nonce, parsed_mac) = Self::parse_token(token)?;

        if Self::history_contains(&self.consumed_order, token) {
            return Err(ConfirmationError::AlreadyConsumed);
        }
        if Self::history_contains(&self.rejected_order, token) {
            return Err(ConfirmationError::Rejected);
        }

        let actual_fingerprint = compute_action_fingerprint(tool, canonical_action);

        let stored = match self.pending.get(token) {
            Some(s) => s,
            None => return Err(ConfirmationError::UnknownToken),
        };

        if stored.pending.rejected {
            return Err(ConfirmationError::Rejected);
        }

        if stored.pending.is_expired(now_ms) {
            let expires_ms = stored.pending.expires_ms;
            self.pending.remove(token);
            return Err(ConfirmationError::Expired { expires_ms, now_ms });
        }

        // First verify the token's own cryptographic authenticity against stored metadata.
        let stored_mac = self.compute_mac(
            &stored.nonce,
            stored.pending.expires_ms,
            &stored.pending.action_fingerprint,
        );
        if !ct_eq(&parsed_nonce, &stored.nonce) || !ct_eq(&parsed_mac, &stored_mac) {
            return Err(ConfirmationError::InvalidToken(
                "HMAC verification failed".to_string(),
            ));
        }

        // Verify strict cryptographic binding to the exact requested action.
        let bound_mac =
            self.compute_mac(&stored.nonce, stored.pending.expires_ms, &actual_fingerprint);
        if !ct_eq(
            stored.pending.action_fingerprint.as_bytes(),
            actual_fingerprint.as_bytes(),
        ) || !ct_eq(&parsed_mac, &bound_mac)
        {
            return Err(ConfirmationError::ActionMismatch {
                expected_fingerprint: stored.pending.action_fingerprint.clone(),
                actual_fingerprint,
            });
        }

        if !stored.pending.approved {
            return Err(ConfirmationError::NotApproved);
        }

        // Consume single-use token atomically so replay is impossible.
        let consumed = self
            .pending
            .remove(token)
            .ok_or(ConfirmationError::UnknownToken)?;
        Self::record_history(&mut self.consumed_order, token);
        Ok(consumed.pending)
    }

    /// Number of currently stored pending confirmations (including unpruned).
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}
