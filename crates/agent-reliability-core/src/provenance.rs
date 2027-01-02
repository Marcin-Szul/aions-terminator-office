//! Human/AI decision provenance, role separation, explicit operator overrides,
//! and chunk-level freshness verification.
//!
//! Zero external dependencies: reuses this crate's deterministic SHA-256 and
//! bounds-checked binary codec.
//!
//! Invariants enforced by this module:
//! * Every decision artifact is bound to a validated [`SeatEnvelope`] recording
//!   its seat, concrete actor, actor kind (`Human` or `AiAgent`), role, and
//!   subject SHA-256 digest.
//! * Builder and Inspector decisions on the same subject must come from
//!   distinct seats, distinct actors, and distinct envelopes.
//! * [`OperatorOverride`] records form an append-only linear `supersedes`
//!   chain inside [`OverrideChain`]. Existing entries can never be silently
//!   overwritten, forked, skipped, or backdated, and only a `Human` principal
//!   holding the `Operator` role may issue an override.
//! * [`ChunkManifest`] commits to fixed-size chunk SHA-256 digests plus a
//!   domain-separated root digest so stale, truncated, extended, corrupted, or
//!   reordered payloads are detected at chunk granularity.

use std::collections::BTreeSet;
use std::fmt;

use crate::codec::{BufReader, BufWriter};
use crate::error::{CoreError, CoreResult};
use crate::hash::{hex, sha256};

const SEAT_ENVELOPE_DOMAIN: &[u8] = b"ARC-SEAT-ENVELOPE-V1";
const CHUNK_MANIFEST_DOMAIN: &[u8] = b"ARC-CHUNK-MANIFEST-V1";
const MAX_CHUNKS_DECODE: usize = 1_000_000;
const MAX_OVERRIDES_DECODE: usize = 100_000;

/// Role held by the seat issuing a [`SeatEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeatRole {
    Builder,
    Inspector,
    Operator,
    Coordinator,
}

impl SeatRole {
    pub fn name(self) -> &'static str {
        match self {
            SeatRole::Builder => "builder",
            SeatRole::Inspector => "inspector",
            SeatRole::Operator => "operator",
            SeatRole::Coordinator => "coordinator",
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            SeatRole::Builder => 0,
            SeatRole::Inspector => 1,
            SeatRole::Operator => 2,
            SeatRole::Coordinator => 3,
        }
    }

    pub fn from_u8(v: u8) -> CoreResult<Self> {
        match v {
            0 => Ok(SeatRole::Builder),
            1 => Ok(SeatRole::Inspector),
            2 => Ok(SeatRole::Operator),
            3 => Ok(SeatRole::Coordinator),
            _ => Err(CoreError::Codec(format!("bad seat role tag {v}"))),
        }
    }
}

/// Whether the actor occupying a seat is a human or an AI agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActorKind {
    Human,
    AiAgent,
}

impl ActorKind {
    pub fn name(self) -> &'static str {
        match self {
            ActorKind::Human => "human",
            ActorKind::AiAgent => "ai_agent",
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            ActorKind::Human => 0,
            ActorKind::AiAgent => 1,
        }
    }

    pub fn from_u8(v: u8) -> CoreResult<Self> {
        match v {
            0 => Ok(ActorKind::Human),
            1 => Ok(ActorKind::AiAgent),
            _ => Err(CoreError::Codec(format!("bad actor kind tag {v}"))),
        }
    }
}

/// Typed provenance validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceError {
    /// A required field failed structural validation.
    InvalidEnvelope { field: &'static str, reason: String },
    /// A seat carried the wrong role for the operation.
    InvalidRole { expected: SeatRole, found: SeatRole },
    /// An override was attempted by a non-human actor.
    NonHumanOperator { actor_id: String },
    /// Builder and Inspector shared the same seat identifier.
    SameSeat { seat_id: String },
    /// Builder and Inspector shared the same underlying actor identifier.
    SameActor { actor_id: String },
    /// Builder and Inspector reused the same envelope identifier.
    SameEnvelope { envelope_id: String },
    /// Two linked records disagreed on the subject SHA-256 digest.
    SubjectHashMismatch { expected: [u8; 32], found: [u8; 32] },
    /// Attempted to supersede an older record rather than the current head.
    SilentOverwriteRejected { target_id: String, current_head_id: String },
    /// Attempted to reuse an existing override or base identifier.
    DuplicateId { id: String },
    /// The override references a `supersedes_id` that does not match the chain head.
    BrokenSupersedesChain { supersedes_id: String, expected_head_id: String },
    /// Override timestamp precedes the record it supersedes.
    NonMonotonicTimestamp { previous_ms: u64, found_ms: u64 },
    /// Invalid chunk configuration (e.g. `chunk_size == 0`).
    InvalidChunkConfig { reason: String },
    /// A chunk manifest failed internal consistency or root-hash verification.
    InvalidChunkManifest { reason: String },
    /// Requested chunk index does not exist in the manifest.
    ChunkOutOfBounds { index: u32, chunk_count: usize },
    /// Chunk byte length disagreed with the manifest entry.
    ChunkLengthMismatch { index: u32, expected: u32, found: usize },
    /// One or more chunks diverged from the manifest digests.
    StaleContent {
        stale_indices: Vec<u32>,
        missing_indices: Vec<u32>,
        extra_indices: Vec<u32>,
        expected_len: u64,
        found_len: u64,
        expected_root: [u8; 32],
        found_root: [u8; 32],
    },
}

impl ProvenanceError {
    /// Convert into [`CoreError`] without losing the structured explanation.
    pub fn into_core_error(self) -> CoreError {
        match &self {
            ProvenanceError::SubjectHashMismatch { expected, found } => CoreError::Conflict {
                path: "provenance".to_string(),
                expected: hex(expected),
                found: hex(found),
            },
            ProvenanceError::StaleContent { expected_root, found_root, .. } => {
                CoreError::Conflict {
                    path: "chunk-manifest".to_string(),
                    expected: hex(expected_root),
                    found: hex(found_root),
                }
            }
            _ => CoreError::PreconditionFailed { requirement: self.to_string() },
        }
    }
}

impl fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProvenanceError::InvalidEnvelope { field, reason } => {
                write!(f, "invalid envelope field `{field}`: {reason}")
            }
            ProvenanceError::InvalidRole { expected, found } => {
                write!(
                    f,
                    "invalid role: expected {}, found {}",
                    expected.name(),
                    found.name()
                )
            }
            ProvenanceError::NonHumanOperator { actor_id } => {
                write!(f, "operator override requires human actor, found `{actor_id}`")
            }
            ProvenanceError::SameSeat { seat_id } => {
                write!(f, "builder and inspector share seat `{seat_id}`")
            }
            ProvenanceError::SameActor { actor_id } => {
                write!(f, "builder and inspector share actor `{actor_id}`")
            }
            ProvenanceError::SameEnvelope { envelope_id } => {
                write!(f, "builder and inspector share envelope `{envelope_id}`")
            }
            ProvenanceError::SubjectHashMismatch { expected, found } => {
                write!(
                    f,
                    "subject sha256 mismatch: expected {}, found {}",
                    hex(expected),
                    hex(found)
                )
            }
            ProvenanceError::SilentOverwriteRejected { target_id, current_head_id } => {
                write!(
                    f,
                    "silent overwrite rejected: target `{target_id}` is already superseded by head `{current_head_id}`"
                )
            }
            ProvenanceError::DuplicateId { id } => {
                write!(f, "duplicate provenance id `{id}`")
            }
            ProvenanceError::BrokenSupersedesChain { supersedes_id, expected_head_id } => {
                write!(
                    f,
                    "broken supersedes chain: got `{supersedes_id}`, expected head `{expected_head_id}`"
                )
            }
            ProvenanceError::NonMonotonicTimestamp { previous_ms, found_ms } => {
                write!(
                    f,
                    "non-monotonic override timestamp: {found_ms}ms < previous {previous_ms}ms"
                )
            }
            ProvenanceError::InvalidChunkConfig { reason } => {
                write!(f, "invalid chunk config: {reason}")
            }
            ProvenanceError::InvalidChunkManifest { reason } => {
                write!(f, "invalid chunk manifest: {reason}")
            }
            ProvenanceError::ChunkOutOfBounds { index, chunk_count } => {
                write!(f, "chunk index {index} out of bounds (count {chunk_count})")
            }
            ProvenanceError::ChunkLengthMismatch { index, expected, found } => {
                write!(f, "chunk {index} length mismatch: expected {expected}, found {found}")
            }
            ProvenanceError::StaleContent {
                stale_indices,
                missing_indices,
                extra_indices,
                expected_len,
                found_len,
                expected_root,
                found_root,
            } => {
                write!(
                    f,
                    "stale content: len {found_len} (expected {expected_len}), stale={stale_indices:?}, missing={missing_indices:?}, extra={extra_indices:?}, root {} (expected {})",
                    hex(found_root),
                    hex(expected_root)
                )
            }
        }
    }
}

impl std::error::Error for ProvenanceError {}

fn require_non_blank(field: &'static str, value: &str) -> Result<(), ProvenanceError> {
    if value.trim().is_empty() {
        return Err(ProvenanceError::InvalidEnvelope {
            field,
            reason: "must not be empty or whitespace-only".to_string(),
        });
    }
    Ok(())
}

fn normalize_id(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

/// Signed-ready metadata envelope attaching seat/actor/role provenance to a
/// decision or artifact digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatEnvelope {
    pub envelope_id: String,
    pub seat_id: String,
    pub actor_id: String,
    pub actor_kind: ActorKind,
    pub role: SeatRole,
    pub model_or_tool: Option<String>,
    pub parent_envelope_id: Option<String>,
    pub subject_sha256: [u8; 32],
    pub issued_at_ms: u64,
}

impl SeatEnvelope {
    /// Validate structural invariants on the envelope.
    pub fn validate(&self) -> Result<(), ProvenanceError> {
        require_non_blank("envelope_id", &self.envelope_id)?;
        require_non_blank("seat_id", &self.seat_id)?;
        require_non_blank("actor_id", &self.actor_id)?;
        if let Some(tag) = &self.model_or_tool {
            require_non_blank("model_or_tool", tag)?;
        }
        if let Some(parent) = &self.parent_envelope_id {
            require_non_blank("parent_envelope_id", parent)?;
            if normalize_id(parent) == normalize_id(&self.envelope_id) {
                return Err(ProvenanceError::InvalidEnvelope {
                    field: "parent_envelope_id",
                    reason: "envelope cannot be its own parent".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Deterministic domain-separated SHA-256 digest of all envelope fields.
    pub fn digest(&self) -> [u8; 32] {
        let mut w = BufWriter::new();
        w.put_bytes(SEAT_ENVELOPE_DOMAIN);
        self.encode(&mut w);
        sha256(&w.into_vec())
    }

    pub fn encode(&self, w: &mut BufWriter) {
        w.put_str(&self.envelope_id);
        w.put_str(&self.seat_id);
        w.put_str(&self.actor_id);
        w.put_u8(self.actor_kind.to_u8());
        w.put_u8(self.role.to_u8());
        w.put_bool(self.model_or_tool.is_some());
        if let Some(tag) = &self.model_or_tool {
            w.put_str(tag);
        }
        w.put_bool(self.parent_envelope_id.is_some());
        if let Some(parent) = &self.parent_envelope_id {
            w.put_str(parent);
        }
        w.put_bytes(&self.subject_sha256);
        w.put_u64(self.issued_at_ms);
    }

    pub fn decode(r: &mut BufReader) -> CoreResult<Self> {
        let envelope_id = r.get_str()?;
        let seat_id = r.get_str()?;
        let actor_id = r.get_str()?;
        let actor_kind = ActorKind::from_u8(r.get_u8()?)?;
        let role = SeatRole::from_u8(r.get_u8()?)?;
        let model_or_tool = if r.get_bool()? { Some(r.get_str()?) } else { None };
        let parent_envelope_id = if r.get_bool()? { Some(r.get_str()?) } else { None };
        let b = r.get_bytes()?;
        if b.len() != 32 {
            return Err(CoreError::Codec("bad subject_sha256 length".to_string()));
        }
        let mut subject_sha256 = [0u8; 32];
        subject_sha256.copy_from_slice(b);
        let issued_at_ms = r.get_u64()?;
        let env = Self {
            envelope_id,
            seat_id,
            actor_id,
            actor_kind,
            role,
            model_or_tool,
            parent_envelope_id,
            subject_sha256,
            issued_at_ms,
        };
        env.validate().map_err(ProvenanceError::into_core_error)?;
        Ok(env)
    }
}

/// Enforce Builder-vs-Inspector separation of duties for the same subject.
///
/// Checks that:
/// 1. Both envelopes pass [`SeatEnvelope::validate`].
/// 2. `builder` has role [`SeatRole::Builder`] and `inspector` has role [`SeatRole::Inspector`].
/// 3. They come from distinct seats, distinct actors, and distinct envelopes
///    (compared case-insensitively after trimming).
/// 4. Both envelopes bind to the exact same `subject_sha256`.
pub fn verify_builder_inspector_separation(
    builder: &SeatEnvelope,
    inspector: &SeatEnvelope,
) -> Result<(), ProvenanceError> {
    builder.validate()?;
    inspector.validate()?;

    if builder.role != SeatRole::Builder {
        return Err(ProvenanceError::InvalidRole {
            expected: SeatRole::Builder,
            found: builder.role,
        });
    }
    if inspector.role != SeatRole::Inspector {
        return Err(ProvenanceError::InvalidRole {
            expected: SeatRole::Inspector,
            found: inspector.role,
        });
    }
    if normalize_id(&builder.seat_id) == normalize_id(&inspector.seat_id) {
        return Err(ProvenanceError::SameSeat { seat_id: builder.seat_id.clone() });
    }
    if normalize_id(&builder.actor_id) == normalize_id(&inspector.actor_id) {
        return Err(ProvenanceError::SameActor { actor_id: builder.actor_id.clone() });
    }
    if normalize_id(&builder.envelope_id) == normalize_id(&inspector.envelope_id) {
        return Err(ProvenanceError::SameEnvelope { envelope_id: builder.envelope_id.clone() });
    }
    if builder.subject_sha256 != inspector.subject_sha256 {
        return Err(ProvenanceError::SubjectHashMismatch {
            expected: builder.subject_sha256,
            found: inspector.subject_sha256,
        });
    }
    Ok(())
}

/// Explicit human-operator decision superseding a prior envelope or override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorOverride {
    pub override_id: String,
    pub operator: SeatEnvelope,
    pub supersedes_id: String,
    pub previous_subject_sha256: [u8; 32],
    pub new_subject_sha256: [u8; 32],
    pub reason: String,
}

impl OperatorOverride {
    pub fn validate(&self) -> Result<(), ProvenanceError> {
        require_non_blank("override_id", &self.override_id)?;
        require_non_blank("supersedes_id", &self.supersedes_id)?;
        require_non_blank("reason", &self.reason)?;
        self.operator.validate()?;

        if self.operator.role != SeatRole::Operator {
            return Err(ProvenanceError::InvalidRole {
                expected: SeatRole::Operator,
                found: self.operator.role,
            });
        }
        if self.operator.actor_kind != ActorKind::Human {
            return Err(ProvenanceError::NonHumanOperator {
                actor_id: self.operator.actor_id.clone(),
            });
        }
        if normalize_id(&self.override_id) == normalize_id(&self.supersedes_id) {
            return Err(ProvenanceError::InvalidEnvelope {
                field: "supersedes_id",
                reason: "override cannot supersede itself".to_string(),
            });
        }
        if self.operator.subject_sha256 != self.new_subject_sha256 {
            return Err(ProvenanceError::SubjectHashMismatch {
                expected: self.new_subject_sha256,
                found: self.operator.subject_sha256,
            });
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) {
        w.put_str(&self.override_id);
        self.operator.encode(w);
        w.put_str(&self.supersedes_id);
        w.put_bytes(&self.previous_subject_sha256);
        w.put_bytes(&self.new_subject_sha256);
        w.put_str(&self.reason);
    }

    pub fn decode(r: &mut BufReader) -> CoreResult<Self> {
        let override_id = r.get_str()?;
        let operator = SeatEnvelope::decode(r)?;
        let supersedes_id = r.get_str()?;
        let prev = r.get_bytes()?;
        if prev.len() != 32 {
            return Err(CoreError::Codec("bad previous_subject_sha256 length".to_string()));
        }
        let mut previous_subject_sha256 = [0u8; 32];
        previous_subject_sha256.copy_from_slice(prev);
        let next = r.get_bytes()?;
        if next.len() != 32 {
            return Err(CoreError::Codec("bad new_subject_sha256 length".to_string()));
        }
        let mut new_subject_sha256 = [0u8; 32];
        new_subject_sha256.copy_from_slice(next);
        let reason = r.get_str()?;
        let ov = Self {
            override_id,
            operator,
            supersedes_id,
            previous_subject_sha256,
            new_subject_sha256,
            reason,
        };
        ov.validate().map_err(ProvenanceError::into_core_error)?;
        Ok(ov)
    }
}

/// Append-only ledger of [`OperatorOverride`]s rooted at a base [`SeatEnvelope`].
///
/// Prior decisions are preserved verbatim; an override can only extend the
/// current head via an explicit `supersedes_id` matching the head identifier
/// and `previous_subject_sha256` matching the head digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideChain {
    base: SeatEnvelope,
    overrides: Vec<OperatorOverride>,
}

impl OverrideChain {
    pub fn new(base: SeatEnvelope) -> Result<Self, ProvenanceError> {
        base.validate()?;
        Ok(Self { base, overrides: Vec::new() })
    }

    pub fn base(&self) -> &SeatEnvelope {
        &self.base
    }

    pub fn overrides(&self) -> &[OperatorOverride] {
        &self.overrides
    }

    pub fn len(&self) -> usize {
        self.overrides.len()
    }

    pub fn is_empty(&self) -> bool {
        self.overrides.is_empty()
    }

    pub fn is_overridden(&self) -> bool {
        !self.overrides.is_empty()
    }

    pub fn head_id(&self) -> &str {
        self.overrides
            .last()
            .map(|o| o.override_id.as_str())
            .unwrap_or(self.base.envelope_id.as_str())
    }

    pub fn head_envelope(&self) -> &SeatEnvelope {
        self.overrides
            .last()
            .map(|o| &o.operator)
            .unwrap_or(&self.base)
    }

    pub fn head_subject_sha256(&self) -> [u8; 32] {
        self.overrides
            .last()
            .map(|o| o.new_subject_sha256)
            .unwrap_or(self.base.subject_sha256)
    }

    fn validate_next(
        &self,
        seen_ids: &BTreeSet<String>,
        head_id: &str,
        head_sha256: [u8; 32],
        head_ts_ms: u64,
        ov: &OperatorOverride,
    ) -> Result<(), ProvenanceError> {
        ov.validate()?;

        let ov_norm = normalize_id(&ov.override_id);
        if seen_ids.contains(&ov_norm) {
            return Err(ProvenanceError::DuplicateId { id: ov.override_id.clone() });
        }

        let target_norm = normalize_id(&ov.supersedes_id);
        let head_norm = normalize_id(head_id);
        if target_norm != head_norm {
            if seen_ids.contains(&target_norm) {
                return Err(ProvenanceError::SilentOverwriteRejected {
                    target_id: ov.supersedes_id.clone(),
                    current_head_id: head_id.to_string(),
                });
            }
            return Err(ProvenanceError::BrokenSupersedesChain {
                supersedes_id: ov.supersedes_id.clone(),
                expected_head_id: head_id.to_string(),
            });
        }

        if ov.previous_subject_sha256 != head_sha256 {
            return Err(ProvenanceError::SubjectHashMismatch {
                expected: head_sha256,
                found: ov.previous_subject_sha256,
            });
        }

        if ov.operator.issued_at_ms < head_ts_ms {
            return Err(ProvenanceError::NonMonotonicTimestamp {
                previous_ms: head_ts_ms,
                found_ms: ov.operator.issued_at_ms,
            });
        }

        Ok(())
    }

    /// Append a new override extending the current chain head.
    ///
    /// Fails without mutating the chain if the override would duplicate an id,
    /// target an already-superseded entry, leave a gap, disagree on the prior
    /// subject digest, or regress in timestamp.
    pub fn apply(&mut self, ov: OperatorOverride) -> Result<(), ProvenanceError> {
        let mut seen = BTreeSet::new();
        seen.insert(normalize_id(&self.base.envelope_id));
        for existing in &self.overrides {
            seen.insert(normalize_id(&existing.override_id));
        }

        let head_id = self.head_id();
        let head_sha256 = self.head_subject_sha256();
        let head_ts_ms = self.head_envelope().issued_at_ms;
        self.validate_next(&seen, head_id, head_sha256, head_ts_ms, &ov)?;
        self.overrides.push(ov);
        Ok(())
    }

    /// Re-verify the entire lineage from `base` through every recorded override.
    pub fn verify_chain(&self) -> Result<(), ProvenanceError> {
        self.base.validate()?;
        let mut seen = BTreeSet::new();
        seen.insert(normalize_id(&self.base.envelope_id));

        let mut head_id = self.base.envelope_id.as_str();
        let mut head_sha256 = self.base.subject_sha256;
        let mut head_ts_ms = self.base.issued_at_ms;

        for ov in &self.overrides {
            self.validate_next(&seen, head_id, head_sha256, head_ts_ms, ov)?;
            seen.insert(normalize_id(&ov.override_id));
            head_id = ov.override_id.as_str();
            head_sha256 = ov.new_subject_sha256;
            head_ts_ms = ov.operator.issued_at_ms;
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) {
        self.base.encode(w);
        w.put_u32(self.overrides.len() as u32);
        for ov in &self.overrides {
            ov.encode(w);
        }
    }

    pub fn decode(r: &mut BufReader) -> CoreResult<Self> {
        let base = SeatEnvelope::decode(r)?;
        let n = r.get_count()?;
        if n > MAX_OVERRIDES_DECODE {
            return Err(CoreError::CheckpointCorrupted {
                reason: "override chain exceeds cap".to_string(),
            });
        }
        let mut overrides = Vec::with_capacity(n.min(256));
        for _ in 0..n {
            overrides.push(OperatorOverride::decode(r)?);
        }
        let chain = Self { base, overrides };
        chain.verify_chain().map_err(ProvenanceError::into_core_error)?;
        Ok(chain)
    }
}

/// Digest record for a single contiguous byte chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkDigest {
    pub index: u32,
    pub offset: u64,
    pub len: u32,
    pub sha256: [u8; 32],
}

/// Result of comparing live payload bytes against a [`ChunkManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkFreshnessReport {
    pub is_fresh: bool,
    pub stale_indices: Vec<u32>,
    pub missing_indices: Vec<u32>,
    pub extra_indices: Vec<u32>,
    pub expected_len: u64,
    pub found_len: u64,
    pub expected_root: [u8; 32],
    pub found_root: [u8; 32],
}

/// Chunk-level hash manifest for freshness verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkManifest {
    pub chunk_size: u32,
    pub total_len: u64,
    pub chunks: Vec<ChunkDigest>,
    pub root_sha256: [u8; 32],
}

fn compute_chunk_root(chunk_size: u32, total_len: u64, chunks: &[ChunkDigest]) -> [u8; 32] {
    let mut w = BufWriter::new();
    w.put_bytes(CHUNK_MANIFEST_DOMAIN);
    w.put_u32(chunk_size);
    w.put_u64(total_len);
    w.put_u32(chunks.len() as u32);
    for c in chunks {
        w.put_u32(c.index);
        w.put_u64(c.offset);
        w.put_u32(c.len);
        w.put_bytes(&c.sha256);
    }
    sha256(&w.into_vec())
}

impl ChunkManifest {
    /// Build a manifest over `data` using fixed `chunk_size` slices.
    pub fn from_bytes(data: &[u8], chunk_size: usize) -> Result<Self, ProvenanceError> {
        if chunk_size == 0 {
            return Err(ProvenanceError::InvalidChunkConfig {
                reason: "chunk_size must be greater than zero".to_string(),
            });
        }
        if chunk_size > u32::MAX as usize {
            return Err(ProvenanceError::InvalidChunkConfig {
                reason: "chunk_size exceeds u32::MAX".to_string(),
            });
        }
        let chunk_count = if data.is_empty() {
            0usize
        } else {
            (data.len() - 1) / chunk_size + 1
        };
        if chunk_count > u32::MAX as usize {
            return Err(ProvenanceError::InvalidChunkConfig {
                reason: "chunk count exceeds u32::MAX".to_string(),
            });
        }

        let chunk_size_u32 = chunk_size as u32;
        let total_len = data.len() as u64;
        let mut chunks = Vec::with_capacity(chunk_count);

        let mut offset: u64 = 0;
        for (i, slice) in data.chunks(chunk_size).enumerate() {
            chunks.push(ChunkDigest {
                index: i as u32,
                offset,
                len: slice.len() as u32,
                sha256: sha256(slice),
            });
            offset = offset.saturating_add(slice.len() as u64);
        }

        let root_sha256 = compute_chunk_root(chunk_size_u32, total_len, &chunks);
        Ok(Self { chunk_size: chunk_size_u32, total_len, chunks, root_sha256 })
    }

    /// Verify internal layout invariants and the manifest's `root_sha256`.
    pub fn verify_manifest(&self) -> Result<(), ProvenanceError> {
        if self.chunk_size == 0 {
            return Err(ProvenanceError::InvalidChunkManifest {
                reason: "chunk_size must be greater than zero".to_string(),
            });
        }
        let mut expected_offset: u64 = 0;
        for (pos, chunk) in self.chunks.iter().enumerate() {
            if chunk.index as usize != pos {
                return Err(ProvenanceError::InvalidChunkManifest {
                    reason: format!("non-sequential chunk index {} at position {pos}", chunk.index),
                });
            }
            if chunk.offset != expected_offset {
                return Err(ProvenanceError::InvalidChunkManifest {
                    reason: format!(
                        "chunk {} offset {} != expected {expected_offset}",
                        chunk.index, chunk.offset
                    ),
                });
            }
            let is_last = pos + 1 == self.chunks.len();
            if chunk.len == 0 || chunk.len > self.chunk_size || (!is_last && chunk.len != self.chunk_size) {
                return Err(ProvenanceError::InvalidChunkManifest {
                    reason: format!(
                        "chunk {} has invalid length {} for chunk_size {}",
                        chunk.index, chunk.len, self.chunk_size
                    ),
                });
            }
            expected_offset = expected_offset.checked_add(chunk.len as u64).ok_or_else(|| {
                ProvenanceError::InvalidChunkManifest {
                    reason: "chunk offset overflow".to_string(),
                }
            })?;
        }
        if expected_offset != self.total_len {
            return Err(ProvenanceError::InvalidChunkManifest {
                reason: format!(
                    "chunk lengths sum to {expected_offset}, expected total_len {}",
                    self.total_len
                ),
            });
        }
        let recomputed = compute_chunk_root(self.chunk_size, self.total_len, &self.chunks);
        if recomputed != self.root_sha256 {
            return Err(ProvenanceError::InvalidChunkManifest {
                reason: format!(
                    "root sha256 mismatch: expected {}, recomputed {}",
                    hex(&self.root_sha256),
                    hex(&recomputed)
                ),
            });
        }
        Ok(())
    }

    /// Compare `current` bytes against this manifest and report exact stale,
    /// missing, and extra chunk indices.
    pub fn diff_chunks(&self, current: &[u8]) -> Result<ChunkFreshnessReport, ProvenanceError> {
        self.verify_manifest()?;
        let found = Self::from_bytes(current, self.chunk_size as usize)?;

        let mut stale_indices = Vec::new();
        let mut missing_indices = Vec::new();
        let mut extra_indices = Vec::new();

        let shared = self.chunks.len().min(found.chunks.len());
        for i in 0..shared {
            let exp = &self.chunks[i];
            let got = &found.chunks[i];
            if exp.len != got.len || exp.offset != got.offset || exp.sha256 != got.sha256 {
                stale_indices.push(exp.index);
            }
        }
        for exp in self.chunks.iter().skip(shared) {
            missing_indices.push(exp.index);
        }
        for got in found.chunks.iter().skip(shared) {
            extra_indices.push(got.index);
        }

        let is_fresh = stale_indices.is_empty()
            && missing_indices.is_empty()
            && extra_indices.is_empty()
            && self.total_len == found.total_len
            && self.root_sha256 == found.root_sha256;

        Ok(ChunkFreshnessReport {
            is_fresh,
            stale_indices,
            missing_indices,
            extra_indices,
            expected_len: self.total_len,
            found_len: found.total_len,
            expected_root: self.root_sha256,
            found_root: found.root_sha256,
        })
    }

    /// Verify that `current` matches every chunk and the manifest root hash.
    pub fn verify_freshness(&self, current: &[u8]) -> Result<(), ProvenanceError> {
        let report = self.diff_chunks(current)?;
        if report.is_fresh {
            Ok(())
        } else {
            Err(ProvenanceError::StaleContent {
                stale_indices: report.stale_indices,
                missing_indices: report.missing_indices,
                extra_indices: report.extra_indices,
                expected_len: report.expected_len,
                found_len: report.found_len,
                expected_root: report.expected_root,
                found_root: report.found_root,
            })
        }
    }

    /// Verify a single chunk slice at `index` against the manifest.
    pub fn verify_chunk(&self, index: u32, chunk_bytes: &[u8]) -> Result<(), ProvenanceError> {
        self.verify_manifest()?;
        let entry = self.chunks.get(index as usize).ok_or(ProvenanceError::ChunkOutOfBounds {
            index,
            chunk_count: self.chunks.len(),
        })?;
        if chunk_bytes.len() != entry.len as usize {
            return Err(ProvenanceError::ChunkLengthMismatch {
                index,
                expected: entry.len,
                found: chunk_bytes.len(),
            });
        }
        let found = sha256(chunk_bytes);
        if found != entry.sha256 {
            return Err(ProvenanceError::SubjectHashMismatch {
                expected: entry.sha256,
                found,
            });
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) {
        w.put_u32(self.chunk_size);
        w.put_u64(self.total_len);
        w.put_u32(self.chunks.len() as u32);
        for c in &self.chunks {
            w.put_u32(c.index);
            w.put_u64(c.offset);
            w.put_u32(c.len);
            w.put_bytes(&c.sha256);
        }
        w.put_bytes(&self.root_sha256);
    }

    pub fn decode(r: &mut BufReader) -> CoreResult<Self> {
        let chunk_size = r.get_u32()?;
        let total_len = r.get_u64()?;
        let n = r.get_count()?;
        if n > MAX_CHUNKS_DECODE {
            return Err(CoreError::CheckpointCorrupted {
                reason: "chunk manifest exceeds cap".to_string(),
            });
        }
        let mut chunks = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            let index = r.get_u32()?;
            let offset = r.get_u64()?;
            let len = r.get_u32()?;
            let b = r.get_bytes()?;
            if b.len() != 32 {
                return Err(CoreError::Codec("bad chunk sha256 length".to_string()));
            }
            let mut h = [0u8; 32];
            h.copy_from_slice(b);
            chunks.push(ChunkDigest { index, offset, len, sha256: h });
        }
        let root_bytes = r.get_bytes()?;
        if root_bytes.len() != 32 {
            return Err(CoreError::Codec("bad manifest root_sha256 length".to_string()));
        }
        let mut root_sha256 = [0u8; 32];
        root_sha256.copy_from_slice(root_bytes);
        let manifest = Self { chunk_size, total_len, chunks, root_sha256 };
        manifest.verify_manifest().map_err(ProvenanceError::into_core_error)?;
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(
        envelope_id: &str,
        seat_id: &str,
        actor_id: &str,
        actor_kind: ActorKind,
        role: SeatRole,
        subject: &[u8],
        issued_at_ms: u64,
    ) -> SeatEnvelope {
        SeatEnvelope {
            envelope_id: envelope_id.to_string(),
            seat_id: seat_id.to_string(),
            actor_id: actor_id.to_string(),
            actor_kind,
            role,
            model_or_tool: None,
            parent_envelope_id: None,
            subject_sha256: sha256(subject),
            issued_at_ms,
        }
    }

    #[test]
    fn seat_envelope_validate_digest_and_codec() {
        let mut e = env(
            "env-1",
            "builder-seat-1",
            "agent-alpha",
            ActorKind::AiAgent,
            SeatRole::Builder,
            b"artifact-v1",
            1000,
        );
        e.model_or_tool = Some("model-x".to_string());
        e.parent_envelope_id = Some("env-0".to_string());
        e.validate().unwrap();

        let d1 = e.digest();
        let d2 = e.digest();
        assert_eq!(d1, d2);

        let mut w = BufWriter::new();
        e.encode(&mut w);
        let bytes = w.into_vec();
        let mut r = BufReader::new(&bytes);
        let decoded = SeatEnvelope::decode(&mut r).unwrap();
        assert!(r.at_end());
        assert_eq!(decoded, e);
        assert_eq!(decoded.digest(), d1);

        // Changing any field changes the digest.
        let mut e_mod = e.clone();
        e_mod.issued_at_ms += 1;
        assert_ne!(e_mod.digest(), d1);

        // Validation rejects blank ids and self-parenting.
        let mut bad = e.clone();
        bad.envelope_id = "   ".to_string();
        assert!(matches!(
            bad.validate(),
            Err(ProvenanceError::InvalidEnvelope { field: "envelope_id", .. })
        ));

        let mut bad_parent = e.clone();
        bad_parent.parent_envelope_id = Some("env-1".to_string());
        assert!(matches!(
            bad_parent.validate(),
            Err(ProvenanceError::InvalidEnvelope { field: "parent_envelope_id", .. })
        ));
    }

    #[test]
    fn builder_inspector_separation_accepts_distinct_seats_and_actors() {
        let builder = env(
            "env-b1",
            "seat-builder",
            "actor-builder",
            ActorKind::AiAgent,
            SeatRole::Builder,
            b"payload-v1",
            100,
        );
        let inspector = env(
            "env-i1",
            "seat-inspector",
            "actor-inspector",
            ActorKind::AiAgent,
            SeatRole::Inspector,
            b"payload-v1",
            150,
        );
        verify_builder_inspector_separation(&builder, &inspector).unwrap();
    }

    #[test]
    fn builder_inspector_separation_rejects_violations() {
        let builder = env(
            "env-b1",
            "seat-builder",
            "actor-builder",
            ActorKind::AiAgent,
            SeatRole::Builder,
            b"payload-v1",
            100,
        );

        // Same seat (even with different casing/whitespace).
        let same_seat = env(
            "env-i1",
            " SEAT-BUILDER ",
            "actor-inspector",
            ActorKind::AiAgent,
            SeatRole::Inspector,
            b"payload-v1",
            150,
        );
        assert!(matches!(
            verify_builder_inspector_separation(&builder, &same_seat),
            Err(ProvenanceError::SameSeat { .. })
        ));

        // Same actor occupying a different seat.
        let same_actor = env(
            "env-i2",
            "seat-inspector",
            "Actor-Builder",
            ActorKind::AiAgent,
            SeatRole::Inspector,
            b"payload-v1",
            150,
        );
        assert!(matches!(
            verify_builder_inspector_separation(&builder, &same_actor),
            Err(ProvenanceError::SameActor { .. })
        ));

        // Same envelope id reused.
        let same_env = env(
            "ENV-B1",
            "seat-inspector",
            "actor-inspector",
            ActorKind::AiAgent,
            SeatRole::Inspector,
            b"payload-v1",
            150,
        );
        assert!(matches!(
            verify_builder_inspector_separation(&builder, &same_env),
            Err(ProvenanceError::SameEnvelope { .. })
        ));

        // Wrong roles.
        let inspector_as_builder = env(
            "env-x1",
            "seat-a",
            "actor-a",
            ActorKind::AiAgent,
            SeatRole::Inspector,
            b"payload-v1",
            100,
        );
        let valid_inspector = env(
            "env-x2",
            "seat-b",
            "actor-b",
            ActorKind::AiAgent,
            SeatRole::Inspector,
            b"payload-v1",
            150,
        );
        assert!(matches!(
            verify_builder_inspector_separation(&inspector_as_builder, &valid_inspector),
            Err(ProvenanceError::InvalidRole {
                expected: SeatRole::Builder,
                found: SeatRole::Inspector
            })
        ));

        let coord_as_inspector = env(
            "env-x3",
            "seat-c",
            "actor-c",
            ActorKind::Human,
            SeatRole::Coordinator,
            b"payload-v1",
            150,
        );
        assert!(matches!(
            verify_builder_inspector_separation(&builder, &coord_as_inspector),
            Err(ProvenanceError::InvalidRole {
                expected: SeatRole::Inspector,
                found: SeatRole::Coordinator
            })
        ));

        // Subject digest mismatch.
        let wrong_subject = env(
            "env-i3",
            "seat-inspector",
            "actor-inspector",
            ActorKind::AiAgent,
            SeatRole::Inspector,
            b"payload-v2",
            150,
        );
        assert!(matches!(
            verify_builder_inspector_separation(&builder, &wrong_subject),
            Err(ProvenanceError::SubjectHashMismatch { .. })
        ));
    }

    #[test]
    fn operator_override_explicit_supersedes_chain() {
        let base = env(
            "env-base",
            "seat-builder",
            "actor-builder",
            ActorKind::AiAgent,
            SeatRole::Builder,
            b"v1",
            100,
        );
        let mut chain = OverrideChain::new(base.clone()).unwrap();
        assert!(!chain.is_overridden());
        assert_eq!(chain.head_id(), "env-base");

        let ov1 = OperatorOverride {
            override_id: "ov-1".to_string(),
            operator: env(
                "env-op-1",
                "seat-operator",
                "human-op",
                ActorKind::Human,
                SeatRole::Operator,
                b"v2",
                200,
            ),
            supersedes_id: "env-base".to_string(),
            previous_subject_sha256: sha256(b"v1"),
            new_subject_sha256: sha256(b"v2"),
            reason: "adjust threshold".to_string(),
        };
        chain.apply(ov1.clone()).unwrap();
        assert!(chain.is_overridden());
        assert_eq!(chain.len(), 1);
        assert_eq!(chain.head_id(), "ov-1");
        assert_eq!(chain.head_subject_sha256(), sha256(b"v2"));
        assert_eq!(chain.base().subject_sha256, sha256(b"v1"));

        let ov2 = OperatorOverride {
            override_id: "ov-2".to_string(),
            operator: env(
                "env-op-2",
                "seat-operator",
                "human-op",
                ActorKind::Human,
                SeatRole::Operator,
                b"v3",
                300,
            ),
            supersedes_id: "ov-1".to_string(),
            previous_subject_sha256: sha256(b"v2"),
            new_subject_sha256: sha256(b"v3"),
            reason: "final sign-off".to_string(),
        };
        chain.apply(ov2).unwrap();
        chain.verify_chain().unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain.head_id(), "ov-2");
        assert_eq!(chain.head_subject_sha256(), sha256(b"v3"));

        // Codec roundtrip verifies chain on decode.
        let mut w = BufWriter::new();
        chain.encode(&mut w);
        let bytes = w.into_vec();
        let mut r = BufReader::new(&bytes);
        let decoded = OverrideChain::decode(&mut r).unwrap();
        assert!(r.at_end());
        assert_eq!(decoded, chain);
    }

    #[test]
    fn operator_override_rejects_silent_overwrite_and_invalid_links() {
        let base = env(
            "env-base",
            "seat-builder",
            "actor-builder",
            ActorKind::AiAgent,
            SeatRole::Builder,
            b"v1",
            100,
        );
        let mut chain = OverrideChain::new(base).unwrap();

        let ov1 = OperatorOverride {
            override_id: "ov-1".to_string(),
            operator: env(
                "env-op-1",
                "seat-op",
                "human-1",
                ActorKind::Human,
                SeatRole::Operator,
                b"v2",
                200,
            ),
            supersedes_id: "env-base".to_string(),
            previous_subject_sha256: sha256(b"v1"),
            new_subject_sha256: sha256(b"v2"),
            reason: "first override".to_string(),
        };
        chain.apply(ov1.clone()).unwrap();

        // Attempting to supersede base again (silent overwrite / fork).
        let fork = OperatorOverride {
            override_id: "ov-fork".to_string(),
            operator: env(
                "env-op-fork",
                "seat-op",
                "human-1",
                ActorKind::Human,
                SeatRole::Operator,
                b"v2-alt",
                250,
            ),
            supersedes_id: "env-base".to_string(),
            previous_subject_sha256: sha256(b"v1"),
            new_subject_sha256: sha256(b"v2-alt"),
            reason: "try fork".to_string(),
        };
        assert!(matches!(
            chain.apply(fork),
            Err(ProvenanceError::SilentOverwriteRejected { .. })
        ));

        // Duplicate override id (case-insensitive self-supersede caught on validate).
        let mut dup = ov1.clone();
        dup.supersedes_id = "ov-1".to_string();
        assert!(matches!(
            chain.apply(dup),
            Err(ProvenanceError::InvalidEnvelope { field: "supersedes_id", .. })
        ));

        // Reusing the base envelope id as an override id is rejected as DuplicateId.
        let dup_base = OperatorOverride {
            override_id: "ENV-BASE".to_string(),
            operator: env(
                "env-op-dup",
                "seat-op",
                "human-1",
                ActorKind::Human,
                SeatRole::Operator,
                b"v3",
                300,
            ),
            supersedes_id: "ov-1".to_string(),
            previous_subject_sha256: sha256(b"v2"),
            new_subject_sha256: sha256(b"v3"),
            reason: "reuse base id".to_string(),
        };
        assert!(matches!(
            chain.apply(dup_base),
            Err(ProvenanceError::DuplicateId { .. })
        ));

        // Broken supersedes target.
        let broken = OperatorOverride {
            override_id: "ov-2".to_string(),
            operator: env(
                "env-op-2",
                "seat-op",
                "human-1",
                ActorKind::Human,
                SeatRole::Operator,
                b"v3",
                300,
            ),
            supersedes_id: "nonexistent".to_string(),
            previous_subject_sha256: sha256(b"v2"),
            new_subject_sha256: sha256(b"v3"),
            reason: "missing parent".to_string(),
        };
        assert!(matches!(
            chain.apply(broken),
            Err(ProvenanceError::BrokenSupersedesChain { .. })
        ));

        // Stale previous subject hash.
        let stale_prev = OperatorOverride {
            override_id: "ov-2".to_string(),
            operator: env(
                "env-op-2",
                "seat-op",
                "human-1",
                ActorKind::Human,
                SeatRole::Operator,
                b"v3",
                300,
            ),
            supersedes_id: "ov-1".to_string(),
            previous_subject_sha256: sha256(b"v1"),
            new_subject_sha256: sha256(b"v3"),
            reason: "wrong base hash".to_string(),
        };
        assert!(matches!(
            chain.apply(stale_prev),
            Err(ProvenanceError::SubjectHashMismatch { .. })
        ));

        // AI agent cannot perform human operator override.
        let ai_op = OperatorOverride {
            override_id: "ov-2".to_string(),
            operator: env(
                "env-op-ai",
                "seat-op",
                "agent-op",
                ActorKind::AiAgent,
                SeatRole::Operator,
                b"v3",
                300,
            ),
            supersedes_id: "ov-1".to_string(),
            previous_subject_sha256: sha256(b"v2"),
            new_subject_sha256: sha256(b"v3"),
            reason: "ai override".to_string(),
        };
        assert!(matches!(
            chain.apply(ai_op),
            Err(ProvenanceError::NonHumanOperator { .. })
        ));

        // Non-Operator role rejected.
        let wrong_role = OperatorOverride {
            override_id: "ov-2".to_string(),
            operator: env(
                "env-op-role",
                "seat-insp",
                "human-1",
                ActorKind::Human,
                SeatRole::Inspector,
                b"v3",
                300,
            ),
            supersedes_id: "ov-1".to_string(),
            previous_subject_sha256: sha256(b"v2"),
            new_subject_sha256: sha256(b"v3"),
            reason: "wrong role".to_string(),
        };
        assert!(matches!(
            chain.apply(wrong_role),
            Err(ProvenanceError::InvalidRole {
                expected: SeatRole::Operator,
                found: SeatRole::Inspector
            })
        ));

        // Blank reason rejected.
        let blank_reason = OperatorOverride {
            override_id: "ov-2".to_string(),
            operator: env(
                "env-op-2",
                "seat-op",
                "human-1",
                ActorKind::Human,
                SeatRole::Operator,
                b"v3",
                300,
            ),
            supersedes_id: "ov-1".to_string(),
            previous_subject_sha256: sha256(b"v2"),
            new_subject_sha256: sha256(b"v3"),
            reason: "   ".to_string(),
        };
        assert!(matches!(
            chain.apply(blank_reason),
            Err(ProvenanceError::InvalidEnvelope { field: "reason", .. })
        ));

        // Backdated timestamp rejected.
        let backdated = OperatorOverride {
            override_id: "ov-2".to_string(),
            operator: env(
                "env-op-2",
                "seat-op",
                "human-1",
                ActorKind::Human,
                SeatRole::Operator,
                b"v3",
                199,
            ),
            supersedes_id: "ov-1".to_string(),
            previous_subject_sha256: sha256(b"v2"),
            new_subject_sha256: sha256(b"v3"),
            reason: "backdated".to_string(),
        };
        assert!(matches!(
            chain.apply(backdated),
            Err(ProvenanceError::NonMonotonicTimestamp { previous_ms: 200, found_ms: 199 })
        ));

        // Chain remains completely intact after all rejected attempts.
        assert_eq!(chain.len(), 1);
        assert_eq!(chain.head_id(), "ov-1");
        assert_eq!(chain.head_subject_sha256(), sha256(b"v2"));
    }

    #[test]
    fn chunk_manifest_freshness_detects_stale_missing_extra_and_reordered() {
        let data = b"aaaabbbbccccdd";
        let manifest = ChunkManifest::from_bytes(data, 4).unwrap();
        assert_eq!(manifest.chunks.len(), 4);
        assert_eq!(manifest.total_len, 14);
        manifest.verify_freshness(data).unwrap();
        manifest.verify_chunk(0, b"aaaa").unwrap();
        manifest.verify_chunk(3, b"dd").unwrap();

        // Single-chunk mutation pinpointed exactly.
        let mutated = b"aaaaXXXXccccdd";
        let report = manifest.diff_chunks(mutated).unwrap();
        assert!(!report.is_fresh);
        assert_eq!(report.stale_indices, vec![1]);
        assert!(report.missing_indices.is_empty());
        assert!(report.extra_indices.is_empty());
        assert!(matches!(
            manifest.verify_freshness(mutated),
            Err(ProvenanceError::StaleContent { .. })
        ));
        assert!(matches!(
            manifest.verify_chunk(1, b"XXXX"),
            Err(ProvenanceError::SubjectHashMismatch { .. })
        ));

        // Truncated payload reports missing chunks.
        let truncated = b"aaaabbbb";
        let report = manifest.diff_chunks(truncated).unwrap();
        assert!(!report.is_fresh);
        assert!(report.stale_indices.is_empty());
        assert_eq!(report.missing_indices, vec![2, 3]);
        assert!(report.extra_indices.is_empty());

        // Extended payload reports stale last chunk (2 -> 4 bytes) and extra chunk.
        let extended = b"aaaabbbbccccddeeee";
        let report = manifest.diff_chunks(extended).unwrap();
        assert!(!report.is_fresh);
        assert_eq!(report.stale_indices, vec![3]);
        assert!(report.missing_indices.is_empty());
        assert_eq!(report.extra_indices, vec![4]);

        // Reordered chunks fail verification.
        let reordered = b"bbbbaaaaccccdd";
        let report = manifest.diff_chunks(reordered).unwrap();
        assert!(!report.is_fresh);
        assert_eq!(report.stale_indices, vec![0, 1]);

        // Out-of-bounds and wrong-length single chunk checks.
        assert!(matches!(
            manifest.verify_chunk(9, b"aaaa"),
            Err(ProvenanceError::ChunkOutOfBounds { index: 9, chunk_count: 4 })
        ));
        assert!(matches!(
            manifest.verify_chunk(0, b"aa"),
            Err(ProvenanceError::ChunkLengthMismatch { index: 0, expected: 4, found: 2 })
        ));

        // Codec roundtrip and tampered-manifest rejection.
        let mut w = BufWriter::new();
        manifest.encode(&mut w);
        let bytes = w.into_vec();
        let mut r = BufReader::new(&bytes);
        let decoded = ChunkManifest::decode(&mut r).unwrap();
        assert!(r.at_end());
        assert_eq!(decoded, manifest);

        let mut tampered = manifest.clone();
        tampered.chunks[0].sha256[0] ^= 0xff;
        assert!(matches!(
            tampered.verify_manifest(),
            Err(ProvenanceError::InvalidChunkManifest { .. })
        ));
        let mut wt = BufWriter::new();
        tampered.encode(&mut wt);
        let tbytes = wt.into_vec();
        let mut rt = BufReader::new(&tbytes);
        assert!(ChunkManifest::decode(&mut rt).is_err());
    }

    #[test]
    fn chunk_manifest_empty_and_invalid_chunk_size() {
        assert!(matches!(
            ChunkManifest::from_bytes(b"abc", 0),
            Err(ProvenanceError::InvalidChunkConfig { .. })
        ));
        let empty = ChunkManifest::from_bytes(b"", 64).unwrap();
        assert_eq!(empty.total_len, 0);
        assert!(empty.chunks.is_empty());
        empty.verify_freshness(b"").unwrap();
        let report = empty.diff_chunks(b"a").unwrap();
        assert!(!report.is_fresh);
        assert_eq!(report.extra_indices, vec![0]);
    }
}
