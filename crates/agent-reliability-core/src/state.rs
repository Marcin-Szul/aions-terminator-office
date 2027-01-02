//! Durable task-state machine with transactional transitions.
//!
//! Transitions are **staged** (validated, no mutation), then the enclosing engine
//! persists a checkpoint that already includes the staged record, and only then is
//! the transition **committed** in memory. A crash between persist and commit is
//! harmless (the process dies and restore takes the durable state); a failed
//! persist leaves memory untouched — state and disk can never diverge silently.

use std::collections::VecDeque;

use crate::codec::{BufReader, BufWriter};
use crate::error::{CoreError, CoreResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Planned,
    InProgress,
    Verifying,
    Reconciling,
    Suspended,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn name(&self) -> &'static str {
        match self {
            TaskStatus::Planned => "Planned",
            TaskStatus::InProgress => "InProgress",
            TaskStatus::Verifying => "Verifying",
            TaskStatus::Reconciling => "Reconciling",
            TaskStatus::Suspended => "Suspended",
            TaskStatus::Completed => "Completed",
            TaskStatus::Failed => "Failed",
            TaskStatus::Cancelled => "Cancelled",
        }
    }
    pub fn to_u8(self) -> u8 {
        self as u8
    }
    pub fn from_u8(v: u8) -> CoreResult<Self> {
        Ok(match v {
            0 => TaskStatus::Planned,
            1 => TaskStatus::InProgress,
            2 => TaskStatus::Verifying,
            3 => TaskStatus::Reconciling,
            4 => TaskStatus::Suspended,
            5 => TaskStatus::Completed,
            6 => TaskStatus::Failed,
            7 => TaskStatus::Cancelled,
            _ => return Err(CoreError::CheckpointCorrupted { reason: format!("bad status tag {v}") }),
        })
    }
    pub fn is_terminal(self) -> bool {
        matches!(self, TaskStatus::Completed | TaskStatus::Failed | TaskStatus::Cancelled)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionKind {
    Start,
    BeginVerification,
    EnterReconciliation,
    ExitReconciliation,
    SuspendEscalate,
    Resume,
    Complete,
    Fail,
    Cancel,
}

impl TransitionKind {
    pub fn name(&self) -> &'static str {
        match self {
            TransitionKind::Start => "Start",
            TransitionKind::BeginVerification => "BeginVerification",
            TransitionKind::EnterReconciliation => "EnterReconciliation",
            TransitionKind::ExitReconciliation => "ExitReconciliation",
            TransitionKind::SuspendEscalate => "SuspendEscalate",
            TransitionKind::Resume => "Resume",
            TransitionKind::Complete => "Complete",
            TransitionKind::Fail => "Fail",
            TransitionKind::Cancel => "Cancel",
        }
    }
    pub fn to_u8(self) -> u8 {
        self as u8
    }
    pub fn from_u8(v: u8) -> CoreResult<Self> {
        Ok(match v {
            0 => TransitionKind::Start,
            1 => TransitionKind::BeginVerification,
            2 => TransitionKind::EnterReconciliation,
            3 => TransitionKind::ExitReconciliation,
            4 => TransitionKind::SuspendEscalate,
            5 => TransitionKind::Resume,
            6 => TransitionKind::Complete,
            7 => TransitionKind::Fail,
            8 => TransitionKind::Cancel,
            _ => return Err(CoreError::CheckpointCorrupted { reason: format!("bad transition tag {v}") }),
        })
    }
}

#[derive(Debug, Clone)]
pub struct TransitionRecord {
    pub seq: u64,
    pub from: TaskStatus,
    pub to: TaskStatus,
    pub kind: TransitionKind,
    pub reason: String,
    pub at_ms: u64,
}

/// Projected outcome of a staged transition (not yet applied).
#[derive(Debug, Clone)]
pub struct StagedTransition {
    pub record: TransitionRecord,
    pub next_status: TaskStatus,
    pub next_resume: Option<TaskStatus>,
}

/// Compute the legality table. Returns the target status and the new
/// resume-target bookkeeping.
pub fn project(
    from: TaskStatus,
    resume: Option<TaskStatus>,
    kind: TransitionKind,
) -> CoreResult<(TaskStatus, Option<TaskStatus>)> {
    use TaskStatus as S;
    use TransitionKind as K;
    let enter_inner = || -> Option<TaskStatus> {
        // When entering Suspended/Reconciling from an already inner state,
        // preserve the stored resume target; otherwise remember `from`.
        match from {
            S::Suspended | S::Reconciling => resume.or(Some(from)),
            _ => Some(from),
        }
    };
    let pair = match (from, kind) {
        (S::Planned, K::Start) => (S::InProgress, resume),
        (S::InProgress, K::BeginVerification) => (S::Verifying, resume),
        (S::InProgress | S::Verifying | S::Suspended, K::EnterReconciliation) => {
            (S::Reconciling, enter_inner())
        }
        (S::Reconciling, K::ExitReconciliation) => match resume {
            Some(t @ (S::InProgress | S::Verifying | S::Suspended)) => (t, None),
            _ => {
                return Err(illegal(from, kind));
            }
        },
        (S::InProgress | S::Verifying | S::Reconciling, K::SuspendEscalate) => {
            (S::Suspended, enter_inner())
        }
        (S::Suspended, K::Resume) => match resume {
            Some(t @ (S::InProgress | S::Verifying | S::Reconciling)) => (t, None),
            _ => {
                return Err(illegal(from, kind));
            }
        },
        (S::Verifying, K::Complete) => (S::Completed, None),
        (S::InProgress | S::Verifying | S::Reconciling | S::Suspended, K::Fail) => (S::Failed, None),
        (S::Planned | S::InProgress | S::Verifying | S::Reconciling | S::Suspended, K::Cancel) => {
            (S::Cancelled, None)
        }
        _ => return Err(illegal(from, kind)),
    };
    Ok(pair)
}

fn illegal(from: TaskStatus, kind: TransitionKind) -> CoreError {
    CoreError::IllegalTransition { from: from.name(), kind: kind.name() }
}

#[derive(Debug)]
pub struct StateMachine {
    task_id: String,
    status: TaskStatus,
    seq: u64,
    resume_target: Option<TaskStatus>,
    history: VecDeque<TransitionRecord>,
    max_history: usize,
}

const MAX_HISTORY_DECODE_CAP: usize = 10_000;

impl StateMachine {
    pub fn new(task_id: &str, max_history: usize) -> Self {
        Self {
            task_id: task_id.to_string(),
            status: TaskStatus::Planned,
            seq: 0,
            resume_target: None,
            history: VecDeque::new(),
            max_history: max_history.max(1),
        }
    }

    pub fn task_id(&self) -> &str {
        &self.task_id
    }
    pub fn status(&self) -> TaskStatus {
        self.status
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn resume_target(&self) -> Option<TaskStatus> {
        self.resume_target
    }
    pub fn history(&self) -> impl Iterator<Item = &TransitionRecord> {
        self.history.iter()
    }

    /// Validate a transition without mutating anything.
    pub fn stage(&self, kind: TransitionKind, reason: &str, at_ms: u64) -> CoreResult<StagedTransition> {
        let (next_status, next_resume) = project(self.status, self.resume_target, kind)?;
        Ok(StagedTransition {
            record: TransitionRecord {
                seq: self.seq + 1,
                from: self.status,
                to: next_status,
                kind,
                reason: reason.to_string(),
                at_ms,
            },
            next_status,
            next_resume,
        })
    }

    /// Apply an already-persisted staged transition.
    pub fn commit(&mut self, staged: StagedTransition) {
        self.status = staged.next_status;
        self.resume_target = staged.next_resume;
        self.seq = staged.record.seq;
        self.history.push_back(staged.record);
        while self.history.len() > self.max_history {
            self.history.pop_front();
        }
    }

    /// Encode current state; when `staged` is given, encode the projected
    /// post-commit state instead (used for persist-before-commit ordering).
    pub fn encode_with(&self, staged: Option<&StagedTransition>, w: &mut BufWriter) {
        let status = staged.map(|s| s.next_status).unwrap_or(self.status);
        let resume = staged.map(|s| s.next_resume).unwrap_or(self.resume_target);
        let seq = staged.map(|s| s.record.seq).unwrap_or(self.seq);
        w.put_str(&self.task_id);
        w.put_u64(seq);
        w.put_u8(status.to_u8());
        w.put_bool(resume.is_some());
        if let Some(t) = resume {
            w.put_u8(t.to_u8());
        }
        w.put_u32(self.history.len() as u32 + u32::from(staged.is_some()));
        for r in &self.history {
            encode_record(r, w);
        }
        if let Some(s) = staged {
            encode_record(&s.record, w);
        }
    }

    pub fn decode(r: &mut BufReader) -> CoreResult<StateMachine> {
        let task_id = r.get_str()?;
        let seq = r.get_u64()?;
        let status = TaskStatus::from_u8(r.get_u8()?)?;
        let resume = if r.get_bool()? { Some(TaskStatus::from_u8(r.get_u8()?)?) } else { None };
        let n = r.get_count()?;
        if n > MAX_HISTORY_DECODE_CAP {
            return Err(CoreError::CheckpointCorrupted { reason: "history exceeds cap".into() });
        }
        let mut history = VecDeque::with_capacity(n.min(1024));
        for _ in 0..n {
            history.push_back(decode_record(r)?);
        }
        Ok(StateMachine {
            task_id,
            status,
            seq,
            resume_target: resume,
            history,
            max_history: MAX_HISTORY_DECODE_CAP,
        })
    }

    pub fn set_max_history(&mut self, cap: usize) {
        self.max_history = cap.max(1);
        while self.history.len() > self.max_history {
            self.history.pop_front();
        }
    }
}

fn encode_record(r: &TransitionRecord, w: &mut BufWriter) {
    w.put_u64(r.seq);
    w.put_u8(r.from.to_u8());
    w.put_u8(r.to.to_u8());
    w.put_u8(r.kind.to_u8());
    w.put_str(&r.reason);
    w.put_u64(r.at_ms);
}

fn decode_record(r: &mut BufReader) -> CoreResult<TransitionRecord> {
    Ok(TransitionRecord {
        seq: r.get_u64()?,
        from: TaskStatus::from_u8(r.get_u8()?)?,
        to: TaskStatus::from_u8(r.get_u8()?)?,
        kind: TransitionKind::from_u8(r.get_u8()?)?,
        reason: r.get_str()?,
        at_ms: r.get_u64()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_legality() {
        let sm = StateMachine::new("t", 10);
        let s1 = sm.stage(TransitionKind::Start, "begin", 0).unwrap();
        let mut sm2 = StateMachine::new("t", 10);
        sm2.commit(s1);
        assert_eq!(sm2.status(), TaskStatus::InProgress);
        assert_eq!(sm2.seq(), 1);
        let s2 = sm2.stage(TransitionKind::BeginVerification, "", 0).unwrap();
        sm2.commit(s2);
        assert_eq!(sm2.status(), TaskStatus::Verifying);
        let s3 = sm2.stage(TransitionKind::Complete, "evidence accepted", 0).unwrap();
        sm2.commit(s3);
        assert_eq!(sm2.status(), TaskStatus::Completed);
    }

    #[test]
    fn illegal_transitions_rejected() {
        let sm = StateMachine::new("t", 10);
        assert!(sm.stage(TransitionKind::Complete, "", 0).is_err());
        assert!(sm.stage(TransitionKind::Resume, "", 0).is_err());
        let s = sm.stage(TransitionKind::Cancel, "", 0).unwrap();
        let mut sm = StateMachine::new("t", 10);
        sm.commit(s);
        // Terminal: nothing legal anymore.
        for k in [
            TransitionKind::Start,
            TransitionKind::BeginVerification,
            TransitionKind::Complete,
            TransitionKind::Fail,
            TransitionKind::Cancel,
            TransitionKind::Resume,
        ] {
            assert!(sm.stage(k, "", 0).is_err(), "{k:?} must be illegal from Cancelled");
        }
    }

    #[test]
    fn reconciliation_roundtrip_states() {
        let mut sm = StateMachine::new("t", 10);
        sm.commit(sm.stage(TransitionKind::Start, "", 0).unwrap());
        sm.commit(sm.stage(TransitionKind::EnterReconciliation, "ambiguous write", 0).unwrap());
        assert_eq!(sm.status(), TaskStatus::Reconciling);
        assert_eq!(sm.resume_target(), Some(TaskStatus::InProgress));
        sm.commit(sm.stage(TransitionKind::ExitReconciliation, "resolved", 0).unwrap());
        assert_eq!(sm.status(), TaskStatus::InProgress);
        sm.commit(sm.stage(TransitionKind::SuspendEscalate, "escalated", 0).unwrap());
        assert_eq!(sm.status(), TaskStatus::Suspended);
        sm.commit(sm.stage(TransitionKind::Resume, "", 0).unwrap());
        assert_eq!(sm.status(), TaskStatus::InProgress);
    }

    #[test]
    fn encode_decode_roundtrip() {
        let mut sm = StateMachine::new("task-7", 5);
        for k in [TransitionKind::Start, TransitionKind::BeginVerification] {
            sm.commit(sm.stage(k, "step", 42).unwrap());
        }
        let mut w = BufWriter::new();
        sm.encode_with(None, &mut w);
        let bytes = w.into_vec();
        let mut r = BufReader::new(&bytes);
        let sm2 = StateMachine::decode(&mut r).unwrap();
        assert_eq!(sm2.task_id(), "task-7");
        assert_eq!(sm2.seq(), sm.seq());
        assert_eq!(sm2.status(), sm.status());
        assert_eq!(sm2.history.len(), 2);
    }

    #[test]
    fn encode_after_projects_post_state() {
        let sm = StateMachine::new("t", 10);
        let staged = sm.stage(TransitionKind::Start, "", 0).unwrap();
        let mut w = BufWriter::new();
        sm.encode_with(Some(&staged), &mut w);
        let bytes = w.into_vec();
        let mut r = BufReader::new(&bytes);
        let decoded = StateMachine::decode(&mut r).unwrap();
        assert_eq!(decoded.status(), TaskStatus::InProgress);
        assert_eq!(decoded.seq(), 1);
        assert_eq!(decoded.history.len(), 1);
    }

    #[test]
    fn history_is_bounded() {
        let mut sm = StateMachine::new("t", 4);
        for i in 0..20 {
            // Fail/Cancel is terminal; use illegal-free path: cycle via
            // Suspended↔Resume is not a cycle, so just start and re-stage
            // cancel/fail alternation is illegal — instead simply commit
            // Fail from InProgress repeatedly via fresh stage errors is
            // impossible; we simulate by committing records directly.
            let staged = sm
                .stage(TransitionKind::Start, &format!("r{i}"), i as u64)
                .or_else(|_| {
                    sm.stage(TransitionKind::BeginVerification, &format!("r{i}"), i as u64)
                })
                .or_else(|_| sm.stage(TransitionKind::SuspendEscalate, &format!("r{i}"), i as u64))
                .or_else(|_| sm.stage(TransitionKind::Resume, &format!("r{i}"), i as u64))
                .unwrap();
            sm.commit(staged);
        }
        assert!(sm.history.len() <= 4);
    }
}
