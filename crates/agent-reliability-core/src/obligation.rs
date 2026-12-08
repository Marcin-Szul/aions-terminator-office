//! Obligations: the unit of "we promised (or may have promised) an external
//! effect". Every side-effecting operation creates one, records an intent with
//! the trusted broker, and closes it with a broker-recorded outcome.
//!
//! Persisted states:
//! * `Registered`       — created, broker intent not yet recorded (transient).
//! * `IntentRecorded`   — broker has the intent; outcome pending. If a crash
//!   leaves this state on disk, restore maps it to `Ambiguous`.
//! * `ResolvedDone` / `ResolvedFailed` / `ResolvedCancelled` — outcome known.
//! * `Ambiguous`        — outcome unknown; must go through reconciliation.
//!   Retrying the same external write while an obligation is ambiguous is
//!   refused (no blind retries after ambiguous external writes).

use crate::codec::{BufReader, BufWriter};
use crate::error::{CoreError, CoreResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Failed,
    Cancelled,
}

impl Outcome {
    pub fn to_u8(self) -> u8 {
        self as u8
    }
    pub fn from_u8(v: u8) -> CoreResult<Self> {
        Ok(match v {
            0 => Outcome::Done,
            1 => Outcome::Failed,
            2 => Outcome::Cancelled,
            _ => return Err(CoreError::CheckpointCorrupted { reason: format!("bad outcome tag {v}") }),
        })
    }
    pub fn describe(&self) -> &'static str {
        match self {
            Outcome::Done => "done",
            Outcome::Failed => "failed",
            Outcome::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObligationKind {
    /// A write to `path` relative to the guarded work directory.
    /// 2026-12-01 Klaudia (review G3): the intended content hash and the content hash before the write are part
    /// of the obligation, so reconciliation can tell "my write happened" from "the file was already there".
    ExternalFileWrite { path: String, intended_sha256: Option<[u8; 32]>, prior_sha256: Option<[u8; 32]> },
    /// An agent tool invocation identified by its canonical fingerprint.
    ToolInvocation { fingerprint: u64 },
    /// Harness-defined side effect; reconciled via a registered custom probe.
    Custom { label: String },
    /// G5 broker-backed effect: reconciled via `EffectExecutor::fence_or_reconcile`.
    BrokerEffect { call_id: String, tool_id: String, arg_sha256: [u8; 32], fingerprint: u64 },
}

impl ObligationKind {
    pub fn label(&self) -> String {
        match self {
            ObligationKind::ExternalFileWrite { path, .. } => path.clone(),
            ObligationKind::ToolInvocation { fingerprint } => format!("tool:{fingerprint:016x}"),
            ObligationKind::Custom { label } => label.clone(),
            ObligationKind::BrokerEffect { call_id, tool_id, .. } => format!("broker:{tool_id}:{call_id}"),
        }
    }
    fn to_u8(&self) -> u8 {
        match self {
            ObligationKind::ExternalFileWrite { .. } => 0,
            ObligationKind::ToolInvocation { .. } => 1,
            ObligationKind::Custom { .. } => 2,
            ObligationKind::BrokerEffect { .. } => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObligationState {
    Registered,
    IntentRecorded,
    ResolvedDone,
    ResolvedFailed { reason: String },
    ResolvedCancelled,
    Ambiguous,
}

impl ObligationState {
    pub fn is_unresolved(&self) -> bool {
        matches!(self, ObligationState::IntentRecorded | ObligationState::Ambiguous)
    }
    pub fn describe(&self) -> String {
        match self {
            ObligationState::Registered => "registered".into(),
            ObligationState::IntentRecorded => "intent_recorded".into(),
            ObligationState::ResolvedDone => "resolved_done".into(),
            ObligationState::ResolvedFailed { reason } => format!("resolved_failed({reason})"),
            ObligationState::ResolvedCancelled => "resolved_cancelled".into(),
            ObligationState::Ambiguous => "ambiguous".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obligation {
    pub id: u64,
    pub kind: ObligationKind,
    pub state: ObligationState,
    /// Broker-assigned intent receipt (opaque token).
    pub receipt: Option<String>,
    /// State-machine seq at the last update (audit trail).
    pub updated_seq: u64,
}

const MAX_OBLIGATIONS_DECODE: usize = 100_000;

impl Obligation {
    pub fn unresolved(&self) -> bool {
        self.state.is_unresolved()
    }

    pub fn encode(&self, w: &mut BufWriter) {
        w.put_u64(self.id);
        w.put_u8(self.kind.to_u8());
        match &self.kind {
            ObligationKind::ExternalFileWrite { path, intended_sha256, prior_sha256 } => {
                w.put_str(path);
                for h in [intended_sha256, prior_sha256] {
                    w.put_bool(h.is_some());
                    if let Some(h) = h {
                        w.put_bytes(h);
                    }
                }
            }
            ObligationKind::ToolInvocation { fingerprint } => w.put_u64(*fingerprint),
            ObligationKind::Custom { label } => w.put_str(label),
            ObligationKind::BrokerEffect { call_id, tool_id, arg_sha256, fingerprint } => {
                w.put_str(call_id);
                w.put_str(tool_id);
                w.put_bytes(arg_sha256);
                w.put_u64(*fingerprint);
            }
        }
        let tag: u8 = match &self.state {
            ObligationState::Registered => 0,
            ObligationState::IntentRecorded => 1,
            ObligationState::ResolvedDone => 2,
            ObligationState::ResolvedFailed { .. } => 3,
            ObligationState::ResolvedCancelled => 4,
            ObligationState::Ambiguous => 5,
        };
        w.put_u8(tag);
        if let ObligationState::ResolvedFailed { reason } = &self.state {
            w.put_str(reason);
        }
        w.put_bool(self.receipt.is_some());
        if let Some(r) = &self.receipt {
            w.put_str(r);
        }
        w.put_u64(self.updated_seq);
    }

    pub fn decode(r: &mut BufReader) -> CoreResult<Obligation> {
        let id = r.get_u64()?;
        let kind = match r.get_u8()? {
            0 => {
                let path = r.get_str()?;
                let mut hashes = [None, None];
                for slot in hashes.iter_mut() {
                    if r.get_bool()? {
                        let b = r.get_bytes()?;
                        if b.len() != 32 {
                            return Err(crate::error::CoreError::Codec("bad content hash length".into()));
                        }
                        let mut h = [0u8; 32];
                        h.copy_from_slice(b);
                        *slot = Some(h);
                    }
                }
                ObligationKind::ExternalFileWrite { path, intended_sha256: hashes[0], prior_sha256: hashes[1] }
            }
            1 => ObligationKind::ToolInvocation { fingerprint: r.get_u64()? },
            2 => ObligationKind::Custom { label: r.get_str()? },
            3 => {
                let call_id = r.get_str()?;
                let tool_id = r.get_str()?;
                let b = r.get_bytes()?;
                if b.len() != 32 {
                    return Err(CoreError::Codec("bad arg_sha256 length".into()));
                }
                let mut arg_sha256 = [0u8; 32];
                arg_sha256.copy_from_slice(b);
                let fingerprint = r.get_u64()?;
                ObligationKind::BrokerEffect { call_id, tool_id, arg_sha256, fingerprint }
            }
            t => return Err(CoreError::CheckpointCorrupted { reason: format!("bad kind tag {t}") }),
        };
        let state = match r.get_u8()? {
            0 => ObligationState::Registered,
            1 => ObligationState::IntentRecorded,
            2 => ObligationState::ResolvedDone,
            3 => ObligationState::ResolvedFailed { reason: r.get_str()? },
            4 => ObligationState::ResolvedCancelled,
            5 => ObligationState::Ambiguous,
            t => return Err(CoreError::CheckpointCorrupted { reason: format!("bad state tag {t}") }),
        };
        let receipt = if r.get_bool()? { Some(r.get_str()?) } else { None };
        let updated_seq = r.get_u64()?;
        Ok(Obligation { id, kind, state, receipt, updated_seq })
    }
}

pub fn encode_all(obligations: &[Obligation], w: &mut BufWriter) {
    w.put_u32(obligations.len() as u32);
    for o in obligations {
        o.encode(w);
    }
}

pub fn decode_all(r: &mut BufReader) -> CoreResult<Vec<Obligation>> {
    let n = r.get_count()?;
    if n > MAX_OBLIGATIONS_DECODE {
        return Err(CoreError::CheckpointCorrupted { reason: "obligations exceed cap".into() });
    }
    let mut out = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        out.push(Obligation::decode(r)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obligation_roundtrip() {
        let cases = vec![
            Obligation {
                id: 1,
                kind: ObligationKind::ExternalFileWrite { path: "a/b.txt".into(), intended_sha256: Some([1u8; 32]), prior_sha256: None },
                state: ObligationState::Ambiguous,
                receipt: Some("r-1".into()),
                updated_seq: 9,
            },
            Obligation {
                id: 2,
                kind: ObligationKind::ToolInvocation { fingerprint: 0x1234_5678_9abc_def0 },
                state: ObligationState::ResolvedFailed { reason: "exit 1".into() },
                receipt: Some("r-2".into()),
                updated_seq: 10,
            },
            Obligation {
                id: 3,
                kind: ObligationKind::Custom { label: "deploy".into() },
                state: ObligationState::Registered,
                receipt: None,
                updated_seq: 11,
            },
        ];
        let mut w = BufWriter::new();
        encode_all(&cases, &mut w);
        let bytes = w.into_vec();
        let mut r = BufReader::new(&bytes);
        let back = decode_all(&mut r).unwrap();
        assert_eq!(back, cases);
    }

    #[test]
    fn labels_are_stable() {
        assert_eq!(
            ObligationKind::ToolInvocation { fingerprint: 1 }.label(),
            "tool:0000000000000001"
        );
    }
}
