//! Typed error surface. Every failure is explicit — the crate contains no code path
//! that silently swallows a persistence or integrity failure.

use std::fmt;
use std::io;

use crate::sys;

#[derive(Debug)]
pub enum CoreError {
    /// Unclassified I/O failure with context.
    Io { source: io::Error, context: String },
    /// The write could not complete: ENOSPC / EFBIG / EDQUOT.
    StorageFull { errno: i32, context: String },
    /// A path component (or the final entry) resolved to a symlink — refused.
    SymlinkDetected { path: String },
    /// Path failed structural validation (absolute, `..`, too long, NUL, ...).
    PathRejected { path: String, reason: String },
    /// Optimistic-concurrency violation: on-disk content does not match the
    /// expected previous hash the caller supplied.
    Conflict { path: String, expected: String, found: String },
    /// Create-exclusive operation hit an existing entry.
    AlreadyExists { path: String },
    /// Entry does not exist.
    NotFound { path: String },
    /// State machine refuses the transition (structural legality table).
    IllegalTransition { from: &'static str, kind: &'static str },
    /// Semantic precondition for a legal transition was not met
    /// (e.g. `Complete` requires an accepted evidence decision).
    PreconditionFailed { requirement: String },
    /// Checkpoint bytes failed integrity verification (magic/version/CRC/decode).
    CheckpointCorrupted { reason: String },
    /// Encoder/decoder failure.
    Codec(String),
    /// A tool call identical to a still-unresolved (or blocked) prior call.
    DuplicateCallBlocked { fingerprint: String, unresolved: bool },
    /// Execution budget exhausted (tool calls, bytes, retries, deadline).
    BudgetExhausted { resource: &'static str },
    /// An ambiguous external write exists for this target; reconcile first.
    ReconciliationRequired { obligation_id: u64 },
    /// Reconciliation could not determine the outcome; escalation required.
    ReconciliationUnresolvable { obligation_id: u64, detail: String },
    /// Operation was cancelled before or during execution.
    Cancelled,
    /// The trusted broker refused or failed; the operation is NOT confirmed.
    BrokerError(String),
    /// Directory fsync unsupported by the filesystem while strict mode requested.
    FsyncUnsupported { context: String },
    /// Invariant violation inside the crate (should be unreachable).
    Internal(String),
    /// 2026-12-01 Klaudia (review G4): the new content may have been published (the rename happened) but the
    /// write could not be confirmed (directory fsync or post-publish verification failed). The effect is UNKNOWN,
    /// never "failed": the obligation becomes Ambiguous and must be reconciled by content hash.
    PublishedUnverified { path: String, reason: String },
}

impl CoreError {
    /// Map an `io::Error` raised against `context` (a path) to a semantic variant.
    pub fn map_errno(e: io::Error, context: &str) -> CoreError {
        let errno = e.raw_os_error().unwrap_or(0);
        match errno {
            sys::ENOSPC | sys::EFBIG | sys::EDQUOT => CoreError::StorageFull {
                errno,
                context: context.to_string(),
            },
            sys::ELOOP => CoreError::SymlinkDetected { path: context.to_string() },
            sys::EEXIST => CoreError::AlreadyExists { path: context.to_string() },
            sys::ENOENT => CoreError::NotFound { path: context.to_string() },
            _ => CoreError::Io { source: e, context: context.to_string() },
        }
    }

    /// Short machine-readable kind tag (used by tests and event logs).
    pub fn kind(&self) -> &'static str {
        match self {
            CoreError::Io { .. } => "io",
            CoreError::StorageFull { .. } => "storage_full",
            CoreError::SymlinkDetected { .. } => "symlink_detected",
            CoreError::PathRejected { .. } => "path_rejected",
            CoreError::Conflict { .. } => "conflict",
            CoreError::AlreadyExists { .. } => "already_exists",
            CoreError::NotFound { .. } => "not_found",
            CoreError::IllegalTransition { .. } => "illegal_transition",
            CoreError::PreconditionFailed { .. } => "precondition_failed",
            CoreError::CheckpointCorrupted { .. } => "checkpoint_corrupted",
            CoreError::Codec(_) => "codec",
            CoreError::DuplicateCallBlocked { .. } => "duplicate_call_blocked",
            CoreError::BudgetExhausted { .. } => "budget_exhausted",
            CoreError::ReconciliationRequired { .. } => "reconciliation_required",
            CoreError::ReconciliationUnresolvable { .. } => "reconciliation_unresolvable",
            CoreError::Cancelled => "cancelled",
            CoreError::BrokerError(_) => "broker_error",
            CoreError::FsyncUnsupported { .. } => "fsync_unsupported",
            CoreError::Internal(_) => "internal",
            CoreError::PublishedUnverified { .. } => "published_unverified",
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Io { source, context } => write!(f, "io error at `{context}`: {source}"),
            CoreError::StorageFull { errno, context } => {
                write!(f, "storage full (errno {errno}) at `{context}`")
            }
            CoreError::SymlinkDetected { path } => write!(f, "symlink refused at `{path}`"),
            CoreError::PathRejected { path, reason } => {
                write!(f, "path rejected `{path}`: {reason}")
            }
            CoreError::Conflict { path, expected, found } => write!(
                f,
                "conflict at `{path}`: expected {expected}, found {found}"
            ),
            CoreError::AlreadyExists { path } => write!(f, "already exists: `{path}`"),
            CoreError::NotFound { path } => write!(f, "not found: `{path}`"),
            CoreError::IllegalTransition { from, kind } => {
                write!(f, "illegal transition {kind} from state {from}")
            }
            CoreError::PreconditionFailed { requirement } => {
                write!(f, "precondition failed: {requirement}")
            }
            CoreError::CheckpointCorrupted { reason } => {
                write!(f, "checkpoint corrupted: {reason}")
            }
            CoreError::Codec(m) => write!(f, "codec error: {m}"),
            CoreError::DuplicateCallBlocked { fingerprint, unresolved } => write!(
                f,
                "duplicate tool call blocked (fingerprint {fingerprint}, unresolved={unresolved})"
            ),
            CoreError::BudgetExhausted { resource } => {
                write!(f, "budget exhausted: {resource}")
            }
            CoreError::ReconciliationRequired { obligation_id } => {
                write!(f, "reconciliation required for obligation {obligation_id}")
            }
            CoreError::ReconciliationUnresolvable { obligation_id, detail } => {
                write!(f, "obligation {obligation_id} unresolvable: {detail}")
            }
            CoreError::Cancelled => write!(f, "cancelled"),
            CoreError::BrokerError(m) => write!(f, "broker error: {m}"),
            CoreError::FsyncUnsupported { context } => {
                write!(f, "fsync unsupported for {context}")
            }
            CoreError::Internal(m) => write!(f, "internal error: {m}"),
            CoreError::PublishedUnverified { path, reason } => {
                write!(f, "write to `{path}` may have been published but is unverified: {reason}")
            }
        }
    }
}

impl std::error::Error for CoreError {}

impl From<io::Error> for CoreError {
    fn from(e: io::Error) -> Self {
        CoreError::Io { source: e, context: String::new() }
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
