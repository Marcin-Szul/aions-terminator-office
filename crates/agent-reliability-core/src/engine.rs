//! Top-level supervisor: durable task state + broker-recorded obligations +
//! duplicate detection + loop detection + budgets + strategy escalation +
//! evidence-based completion + reconciliation, all persisted through
//! crash-safe checkpoints.
//!
//! Transactional ordering used everywhere:
//!
//! 1. validate/stage (no mutation),
//! 2. persist the *projected* post-change checkpoint (fsync'd),
//! 3. commit in memory.
//!
//! A crash between 2 and 3 dies before it can diverge; a failed persist aborts
//! with memory untouched. In-memory rollback to the last durable checkpoint is
//! performed if any post-mutation persist fails, so state and disk never
//! diverge silently.

use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(feature = "legacy-broker-fixtures")]
use crate::broker::{IntentReceipt, TrustedBroker};
use crate::effect::{EffectExecutor, EffectRequest, ExecDisposition, FenceOrReconcile};
use crate::budget::{ExecutionBudget, BudgetLimits, RetryPolicy};
use crate::cancel::CancelToken;
use crate::checkpoint::CheckpointStore;
use crate::clock::Clock;
use crate::codec::{BufReader, BufWriter};
use crate::dedup::{DedupDecision, DedupEntry, DedupWindow, ToolCall};
use crate::error::{CoreError, CoreResult};
use crate::evidence::{CompletionClaim, CompletionDecision, CriterionSpec, EvidenceVerifier};
use crate::fsops::{FsyncMode, SafeDir};
use crate::hash::hex;
use crate::loopdetect::{CompileFeedback, LoopTracker, LoopVerdict};
use crate::obligation::{
    encode_all as encode_obligations, decode_all as decode_obligations, Obligation,
    ObligationKind, ObligationState, Outcome,
};
use crate::reconcile::{apply as apply_recon, safe_probe, Reconciler, Resolution};
use crate::state::{StagedTransition, StateMachine, TaskStatus, TransitionKind};
use crate::strategy::{EventSink, Governor, ReliabilityEvent, Strategy, VecSink};

const PAYLOAD_SCHEMA: u32 = 1;
const MAX_TRACKED_DECODE: usize = 100_000;

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub task_id: String,
    pub dedup_window: usize,
    pub loop_same_src_limit: u32,
    pub loop_churn_limit: u32,
    pub retry: RetryPolicy,
    pub max_tool_calls: Option<u64>,
    pub max_bytes_written: Option<u64>,
    pub deadline_ms: Option<u64>,
    pub max_escalations: Option<u32>,
    pub fsync_mode: FsyncMode,
    pub lock_writes: bool,
    pub allow_resolved_tool_repeats: bool,
    pub max_history: usize,
    pub checkpoint_subdir: String,
    /// 2026-12-01 Klaudia (review G1/G2): checkpoint key + independent anchor from the trusted boundary.
    /// Required: start_new/restore refuse to run without it (no unauthenticated checkpoints).
    pub checkpoint_auth: Option<crate::checkpoint::CheckpointAuth>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            task_id: "task".to_string(),
            dedup_window: 512,
            loop_same_src_limit: 3,
            loop_churn_limit: 8,
            retry: RetryPolicy::default(),
            max_tool_calls: None,
            max_bytes_written: None,
            deadline_ms: None,
            max_escalations: None,
            fsync_mode: FsyncMode::Auto,
            lock_writes: true,
            allow_resolved_tool_repeats: true,
            max_history: 200,
            checkpoint_subdir: "arc-checkpoints".to_string(),
            checkpoint_auth: None,
        }
    }
}

#[cfg(feature = "legacy-broker-fixtures")]
#[derive(Debug, Clone)]
pub struct GuardedInvocation {
    pub obligation_id: u64,
    pub fingerprint: u64,
    pub receipt: IntentReceipt,
    pub tool: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryDecision {
    Proceed,
    Retry { attempt: u32, delay_ms: u64 },
    Exhausted,
}

#[derive(Debug, Clone)]
pub struct WriteReceipt {
    pub obligation_id: u64,
    pub sha256: [u8; 32],
    pub replaced: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ReconciliationSummary {
    pub resolved_done: usize,
    pub resolved_failed: usize,
    pub unresolvable: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub task_id: String,
    pub seq: u64,
    pub status: TaskStatus,
    pub ambiguous_obligations: Vec<u64>,
}

pub struct AgentRunSupervisor {
    cfg: EngineConfig,
    base: Arc<SafeDir>,
    store: CheckpointStore,
    #[cfg(feature = "legacy-broker-fixtures")]
    broker: Option<Arc<dyn TrustedBroker>>,
    executor: Option<Arc<dyn EffectExecutor>>,
    sink: Arc<dyn EventSink>,
    clock: Arc<dyn Clock>,
    reconciler: Arc<dyn Reconciler>,
    token: Arc<CancelToken>,
    verifier: EvidenceVerifier,
    sm: StateMachine,
    created_ms: u64,
    obligations: Vec<Obligation>,
    next_obligation_id: u64,
    dedup: DedupWindow,
    loops: LoopTracker,
    retry_attempts: BTreeMap<u64, u32>,
    budget: ExecutionBudget,
    governor: Governor,
    last_good: Vec<u8>,
    consecutive_duplicates: u32,
    consecutive_compactions_without_progress: u32,
    /// Set when a checkpoint was written but its anchor ACK is missing: memory and the independent anchor may
    /// disagree, so every further transition is refused until a restore re-establishes a verified state.
    halted: Option<String>,
}

impl AgentRunSupervisor {
    // ---------- construction ----------

    #[cfg(feature = "legacy-broker-fixtures")]
    #[allow(clippy::too_many_arguments)]
    pub fn start_new(
        cfg: EngineConfig,
        base: Arc<SafeDir>,
        broker: Arc<dyn TrustedBroker>,
        sink: Arc<dyn EventSink>,
        clock: Arc<dyn Clock>,
        reconciler: Arc<dyn Reconciler>,
    ) -> CoreResult<Self> {
        let store = open_store(&base, &cfg)?;
        // 2026-12-01 Klaudia: refuse any existing checkpoint file, valid or not (a tampered one must not be
        // silently overwritten by a fresh run).
        if store.exists()? {
            return Err(CoreError::PreconditionFailed {
                requirement: "checkpoint already exists in this directory; use restore()".into(),
            });
        }
        let mut eng = Self::build(cfg, base, store, Some(broker), None, sink, clock, reconciler)?;
        eng.persist()?;
        Ok(eng)
    }

    /// Restore from the checkpoint directory. Obligations persisted as
    /// `IntentRecorded` (crash between intent and outcome) are mapped to
    /// `Ambiguous` and queued for reconciliation — they are never trusted as
    /// completed. `Registered` obligations (crash before broker intent) are
    /// marked failed: no external effect was attempted yet.
    #[cfg(feature = "legacy-broker-fixtures")]
    pub fn restore(
        cfg: EngineConfig,
        base: Arc<SafeDir>,
        broker: Arc<dyn TrustedBroker>,
        sink: Arc<dyn EventSink>,
        clock: Arc<dyn Clock>,
        reconciler: Arc<dyn Reconciler>,
    ) -> CoreResult<(Self, RestoreReport)> {
        let store = open_store(&base, &cfg)?;
        let payload = store.load()?;
        let mut d = decode_payload(&payload)?;
        // 2026-12-01 Klaudia (review G2): the checkpoint must belong to the configured task (the MAC already binds
        // it; this is the explicit, readable check).
        if d.sm.task_id() != cfg.task_id {
            return Err(CoreError::CheckpointCorrupted {
                reason: format!("checkpoint belongs to task '{}', not '{}'", d.sm.task_id(), cfg.task_id),
            });
        }

        let mut ambiguous: Vec<u64> = Vec::new();
        for ob in d.obligations.iter_mut() {
            match ob.state {
                ObligationState::IntentRecorded => {
                    ob.state = ObligationState::Ambiguous;
                    ambiguous.push(ob.id);
                }
                ObligationState::Registered => {
                    ob.state = ObligationState::ResolvedFailed {
                        reason: "crash before broker intent was recorded".into(),
                    };
                }
                _ => {}
            }
        }

        let mut eng = Self::build(cfg, base, store, Some(broker), None, sink, clock, reconciler)?;
        eng.sm = d.sm;
        eng.sm.set_max_history(eng.cfg.max_history);
        eng.created_ms = d.created_ms;
        eng.governor.set_current(d.strategy);
        eng.budget.set_used(d.used_tool_calls, d.used_bytes, d.used_escalations);
        eng.next_obligation_id = d.next_obligation_id;
        eng.obligations = d.obligations;
        eng.dedup.load_entries(d.dedup_entries);
        eng.loops.load_entries(d.loop_entries);
        eng.retry_attempts = d.attempts;

        let seq = eng.sm.seq();
        eng.emit(&ReliabilityEvent::Restored { seq, ambiguous_count: ambiguous.len() });
        for id in &ambiguous {
            eng.emit(&ReliabilityEvent::ReconciliationRequired { obligation_id: *id, seq });
        }
        eng.persist()?;
        let report = RestoreReport {
            task_id: eng.sm.task_id().to_string(),
            seq,
            status: eng.sm.status(),
            ambiguous_obligations: ambiguous,
        };
        Ok((eng, report))
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        cfg: EngineConfig,
        base: Arc<SafeDir>,
        store: CheckpointStore,
        #[cfg(feature = "legacy-broker-fixtures")]
        broker: Option<Arc<dyn TrustedBroker>>,
        executor: Option<Arc<dyn EffectExecutor>>,
        sink: Arc<dyn EventSink>,
        clock: Arc<dyn Clock>,
        reconciler: Arc<dyn Reconciler>,
    ) -> CoreResult<Self> {
        let verifier = if let Some(ref exec) = executor {
            EvidenceVerifier::new_with_executor(base.clone(), exec.clone())
        } else {
            #[cfg(feature = "legacy-broker-fixtures")]
            {
                EvidenceVerifier::new(
                    base.clone(),
                    broker.clone().ok_or_else(|| CoreError::Internal("missing broker".into()))?,
                )
            }
            #[cfg(not(feature = "legacy-broker-fixtures"))]
            {
                return Err(CoreError::Internal("missing EffectExecutor".into()));
            }
        };
        Ok(Self {
            dedup: DedupWindow::new(cfg.dedup_window),
            loops: LoopTracker::new(cfg.loop_same_src_limit, cfg.loop_churn_limit, MAX_TRACKED_DECODE),
            budget: ExecutionBudget::new(BudgetLimits {
                max_tool_calls: cfg.max_tool_calls,
                max_bytes_written: cfg.max_bytes_written,
                deadline_ms: cfg.deadline_ms,
                max_escalations: cfg.max_escalations,
            }),
            verifier,
            sm: StateMachine::new(&cfg.task_id, cfg.max_history),
            created_ms: clock.now_ms(),
            retry_attempts: BTreeMap::new(),
            governor: Governor::new(Strategy::Normal),
            token: CancelToken::new(),
            consecutive_duplicates: 0,
            consecutive_compactions_without_progress: 0,
            last_good: Vec::new(),
            halted: None,
            cfg,
            base,
            store,
            #[cfg(feature = "legacy-broker-fixtures")]
            broker,
            executor,
            sink,
            clock,
            reconciler,
            obligations: Vec::new(),
            next_obligation_id: 1,
        })
    }

    // ---------- transactional persistence ----------

    fn encode_payload_with(&self, staged: Option<&StagedTransition>) -> Vec<u8> {
        let mut w = BufWriter::new();
        w.put_u32(PAYLOAD_SCHEMA);
        self.sm.encode_with(staged, &mut w);
        w.put_u64(self.created_ms);
        w.put_u8(self.governor.current().to_u8());
        w.put_u64(self.budget.used_tool_calls());
        w.put_u64(self.budget.used_bytes());
        w.put_u32(self.budget.used_escalations());
        w.put_u64(self.next_obligation_id);
        encode_obligations(&self.obligations, &mut w);
        let entries = self.dedup.entries_sorted();
        w.put_u32(entries.len() as u32);
        for e in entries {
            w.put_u64(e.fingerprint);
            w.put_u64(e.seq);
            w.put_bool(e.resolved);
            w.put_str(&e.tool);
        }
        let loops = self.loops.entries();
        w.put_u32(loops.len() as u32);
        for l in loops {
            w.put_u64(l.error_fp);
            w.put_u32(l.count);
            w.put_u32(l.same_src_streak);
            w.put_u64(l.last_src);
            w.put_u32(l.distinct_sources);
        }
        w.put_u32(self.retry_attempts.len() as u32);
        for (fp, n) in &self.retry_attempts {
            w.put_u64(*fp);
            w.put_u32(*n);
        }
        w.into_vec()
    }

    fn rollback_to(&mut self, payload: &[u8]) -> CoreResult<()> {
        let d = decode_payload(payload)?;
        self.sm = d.sm;
        self.sm.set_max_history(self.cfg.max_history);
        self.created_ms = d.created_ms;
        self.governor.set_current(d.strategy);
        self.budget.set_used(d.used_tool_calls, d.used_bytes, d.used_escalations);
        self.next_obligation_id = d.next_obligation_id;
        self.obligations = d.obligations;
        self.dedup.load_entries(d.dedup_entries);
        self.loops.load_entries(d.loop_entries);
        self.retry_attempts = d.attempts;
        Ok(())
    }

    /// Persist current memory as a checkpoint; on failure roll memory back to
    /// the last durable checkpoint (never diverge silently).
    fn ensure_not_halted(&self) -> CoreResult<()> {
        match &self.halted {
            Some(why) => Err(CoreError::PreconditionFailed { requirement: format!("supervisor halted ({why}); restore required") }),
            None => Ok(()),
        }
    }

    fn transact_mutate(&mut self, mutate: impl FnOnce(&mut Self)) -> CoreResult<()> {
        self.ensure_not_halted()?;
        let saved = self.last_good.clone();
        mutate(self);
        let payload = self.encode_payload_with(None);
        if let Err(e) = self.store.save(&payload) {
            if let CoreError::PublishedUnverified { .. } = &e {
                // Written but not acknowledged: the disk holds THIS state; do not roll memory back, stop instead.
                self.halted = Some(e.to_string());
                return Err(e);
            }
            if !saved.is_empty() {
                self.rollback_to(&saved)?;
            }
            return Err(e);
        }
        self.last_good = payload;
        Ok(())
    }

    fn persist(&mut self) -> CoreResult<()> {
        self.transact_mutate(|_| {})
    }

    /// Transactional state transition: stage → persist projected → commit.
    fn transact_transition(&mut self, kind: TransitionKind, reason: &str) -> CoreResult<()> {
        self.ensure_not_halted()?;
        let staged = self.sm.stage(kind, reason, self.clock.now_ms())?;
        let payload = self.encode_payload_with(Some(&staged));
        if let Err(e) = self.store.save(&payload) {
            if let CoreError::PublishedUnverified { .. } = &e {
                self.halted = Some(e.to_string());
            }
            return Err(e);
        }
        self.last_good = payload;
        self.sm.commit(staged);
        Ok(())
    }

    // ---------- plumbing ----------

    fn emit(&self, event: &ReliabilityEvent) {
        self.sink.emit(event);
    }

    fn apply_governor_advance(&mut self, advanced: Option<Strategy>) -> CoreResult<()> {
        if advanced == Some(Strategy::HumanEscalation)
            && !self.sm.status().is_terminal()
            && self.sm.status() != TaskStatus::Suspended
        {
            self.transact_transition(TransitionKind::SuspendEscalate, "human escalation")?;
            let _ = self.budget.consume_escalation();
        }
        Ok(())
    }

    // ---------- G5 EffectExecutor production APIs ----------

    #[allow(clippy::too_many_arguments)]
    pub fn start_new_with_executor(
        cfg: EngineConfig,
        base: Arc<SafeDir>,
        executor: Arc<dyn EffectExecutor>,
        sink: Arc<dyn EventSink>,
        clock: Arc<dyn Clock>,
        reconciler: Arc<dyn Reconciler>,
    ) -> CoreResult<Self> {
        let store = open_store(&base, &cfg)?;
        if store.exists()? {
            return Err(CoreError::PreconditionFailed {
                requirement: "checkpoint already exists in this directory; use restore_with_executor()".into(),
            });
        }
        let mut eng = Self::build(
            cfg,
            base,
            store,
            #[cfg(feature = "legacy-broker-fixtures")]
            None,
            Some(executor),
            sink,
            clock,
            reconciler,
        )?;
        eng.persist()?;
        Ok(eng)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn restore_with_executor(
        cfg: EngineConfig,
        base: Arc<SafeDir>,
        executor: Arc<dyn EffectExecutor>,
        sink: Arc<dyn EventSink>,
        clock: Arc<dyn Clock>,
        reconciler: Arc<dyn Reconciler>,
    ) -> CoreResult<(Self, RestoreReport)> {
        let store = open_store(&base, &cfg)?;
        let payload = store.load()?;
        let mut d = decode_payload(&payload)?;
        if d.sm.task_id() != cfg.task_id {
            return Err(CoreError::CheckpointCorrupted {
                reason: format!("checkpoint belongs to task '{}', not '{}'", d.sm.task_id(), cfg.task_id),
            });
        }
        let mut ambiguous: Vec<u64> = Vec::new();
        for ob in d.obligations.iter_mut() {
            match ob.state {
                ObligationState::IntentRecorded => {
                    ob.state = ObligationState::Ambiguous;
                    ambiguous.push(ob.id);
                }
                ObligationState::Registered => {
                    ob.state = ObligationState::ResolvedFailed {
                        reason: "crash before broker intent was recorded".into(),
                    };
                }
                _ => {}
            }
        }
        let mut eng = Self::build(
            cfg,
            base,
            store,
            #[cfg(feature = "legacy-broker-fixtures")]
            None,
            Some(executor),
            sink,
            clock,
            reconciler,
        )?;
        eng.sm = d.sm;
        eng.sm.set_max_history(eng.cfg.max_history);
        eng.created_ms = d.created_ms;
        eng.governor.set_current(d.strategy);
        eng.budget.set_used(d.used_tool_calls, d.used_bytes, d.used_escalations);
        eng.next_obligation_id = d.next_obligation_id;
        eng.obligations = d.obligations;
        eng.dedup.load_entries(d.dedup_entries);
        eng.loops.load_entries(d.loop_entries);
        eng.retry_attempts = d.attempts;

        let seq = eng.sm.seq();
        eng.emit(&ReliabilityEvent::Restored { seq, ambiguous_count: ambiguous.len() });
        for id in &ambiguous {
            eng.emit(&ReliabilityEvent::ReconciliationRequired { obligation_id: *id, seq });
        }
        eng.persist()?;
        let report = RestoreReport {
            task_id: eng.sm.task_id().to_string(),
            seq,
            status: eng.sm.status(),
            ambiguous_obligations: ambiguous,
        };
        Ok((eng, report))
    }

    pub fn execute_guarded_effect(
        &mut self,
        req: &EffectRequest,
    ) -> CoreResult<(ExecDisposition, RetryDecision)> {
        self.token.check()?;
        if let Err(res) = self.budget.consume_tool_call(self.clock.now_ms()) {
            self.emit(&ReliabilityEvent::BudgetExhausted { resource: res, seq: self.sm.seq() });
            let adv = self.governor.note_signal(&*self.sink, self.sm.seq());
            self.apply_governor_advance(adv)?;
            return Err(CoreError::BudgetExhausted { resource: res });
        }
        if let Some(ob) = self.obligations.iter().find(|o| {
            o.unresolved()
                && matches!(
                    &o.kind,
                    ObligationKind::BrokerEffect { tool_id, arg_sha256, .. }
                    if tool_id == &req.tool_id && arg_sha256 == &req.arg_sha256
                )
        }) {
            let id = ob.id;
            self.emit(&ReliabilityEvent::ReconciliationRequired { obligation_id: id, seq: self.sm.seq() });
            return Err(CoreError::ReconciliationRequired { obligation_id: id });
        }
        let call = ToolCall {
            tool: req.tool_id.clone(),
            args: vec![("canonical".to_string(), req.canonical_args_json.clone())],
        };
        let fp = call.fingerprint();
        match self.dedup.check(fp) {
            DedupDecision::Duplicate { resolved, .. } => {
                if !resolved || !self.cfg.allow_resolved_tool_repeats {
                    self.consecutive_duplicates += 1;
                    self.emit(&ReliabilityEvent::DuplicateBlocked {
                        fingerprint: hex(&fp.to_be_bytes()),
                        unresolved: !resolved,
                        seq: self.sm.seq(),
                    });
                    if self.consecutive_duplicates >= 3 {
                        let adv = self.governor.note_signal(&*self.sink, self.sm.seq());
                        self.apply_governor_advance(adv)?;
                    }
                    return Err(CoreError::DuplicateCallBlocked {
                        fingerprint: hex(&fp.to_be_bytes()),
                        unresolved: !resolved,
                    });
                }
            }
            DedupDecision::Allow => {
                self.consecutive_duplicates = 0;
            }
        }

        let ob_id = self.next_obligation_id;
        self.transact_mutate(|me| {
            me.next_obligation_id += 1;
            me.obligations.push(Obligation {
                id: ob_id,
                kind: ObligationKind::BrokerEffect {
                    call_id: req.call_id.clone(),
                    tool_id: req.tool_id.clone(),
                    arg_sha256: req.arg_sha256,
                    fingerprint: fp,
                },
                state: ObligationState::IntentRecorded,
                receipt: Some(req.call_id.clone()),
                updated_seq: me.sm.seq(),
            });
            me.dedup.record(DedupEntry {
                fingerprint: fp,
                seq: ob_id,
                resolved: false,
                tool: req.tool_id.clone(),
            });
        })?;

        let exec = self
            .executor
            .as_ref()
            .ok_or_else(|| CoreError::Internal("no EffectExecutor configured".into()))?
            .clone();

        match exec.execute(req) {
            Ok(disp @ ExecDisposition::Done { .. }) => {
                self.transact_mutate(|me| {
                    for o in me.obligations.iter_mut() {
                        if o.id == ob_id {
                            o.state = ObligationState::ResolvedDone;
                            o.updated_seq = me.sm.seq();
                        }
                    }
                    me.dedup.mark_resolved(fp);
                    me.retry_attempts.remove(&fp);
                    me.consecutive_compactions_without_progress = 0;
                })?;
                self.governor.reset_progress();
                self.consecutive_duplicates = 0;
                Ok((disp, RetryDecision::Proceed))
            }
            Ok(ref disp @ ExecDisposition::Failed { ref code, retryable, .. }) => {
                let disp = disp.clone();
                let code_owned = code.clone();
                self.transact_mutate(|me| {
                    for o in me.obligations.iter_mut() {
                        if o.id == ob_id {
                            o.state = ObligationState::ResolvedFailed { reason: code_owned.clone() };
                            o.updated_seq = me.sm.seq();
                        }
                    }
                    me.dedup.mark_resolved(fp);
                    *me.retry_attempts.entry(fp).or_insert(0) += 1;
                })?;
                let attempt = *self.retry_attempts.get(&fp).unwrap_or(&0);
                let dec = if !retryable || !self.cfg.retry.can_retry(attempt) {
                    self.emit(&ReliabilityEvent::BudgetExhausted { resource: "retries", seq: self.sm.seq() });
                    let adv = self.governor.note_signal(&*self.sink, self.sm.seq());
                    self.apply_governor_advance(adv)?;
                    RetryDecision::Exhausted
                } else {
                    RetryDecision::Retry { attempt, delay_ms: self.cfg.retry.delay_ms(attempt) }
                };
                Ok((disp, dec))
            }
            Ok(ExecDisposition::Ambiguous { .. }) | Err(_) => {
                self.transact_mutate(|me| {
                    for o in me.obligations.iter_mut() {
                        if o.id == ob_id {
                            o.state = ObligationState::Ambiguous;
                            o.updated_seq = me.sm.seq();
                        }
                    }
                })?;
                self.emit(&ReliabilityEvent::ObligationAmbiguous {
                    obligation_id: ob_id,
                    seq: self.sm.seq(),
                });
                self.emit(&ReliabilityEvent::ReconciliationRequired {
                    obligation_id: ob_id,
                    seq: self.sm.seq(),
                });
                Err(CoreError::ReconciliationRequired { obligation_id: ob_id })
            }
        }
    }

    pub fn attempt_local_workspace_write(
        &mut self,
        rel: &str,
        bytes: &[u8],
        expected_prev: Option<[u8; 32]>,
    ) -> CoreResult<WriteReceipt> {
        self.token.check()?;
        if rel == ".git"
            || rel.starts_with(".git/")
            || rel == ".terminator-writer.lock"
        {
            return Err(CoreError::PreconditionFailed {
                requirement: format!("forbidden workspace control path: {rel}"),
            });
        }
        if let Err(res) = self.budget.consume_bytes(bytes.len()) {
            self.emit(&ReliabilityEvent::BudgetExhausted { resource: res, seq: self.sm.seq() });
            return Err(CoreError::BudgetExhausted { resource: res });
        }
        if let Some(ob) = self
            .obligations
            .iter()
            .find(|o| o.kind.label() == rel && o.unresolved())
        {
            let id = ob.id;
            self.emit(&ReliabilityEvent::ReconciliationRequired { obligation_id: id, seq: self.sm.seq() });
            return Err(CoreError::ReconciliationRequired { obligation_id: id });
        }
        let ob_id = self.next_obligation_id;
        let prior = self.base.read_file_hash(rel)?;
        let intended = crate::hash::sha256(bytes);
        self.transact_mutate(|me| {
            me.next_obligation_id += 1;
            me.obligations.push(Obligation {
                id: ob_id,
                kind: ObligationKind::ExternalFileWrite {
                    path: rel.to_string(),
                    intended_sha256: Some(intended),
                    prior_sha256: prior,
                },
                state: ObligationState::IntentRecorded,
                receipt: Some(format!("local-write-{ob_id}")),
                updated_seq: me.sm.seq(),
            });
        })?;
        match self.base.write_replace(rel, bytes, expected_prev, self.cfg.lock_writes) {
            Ok(out) => {
                self.transact_mutate(|me| {
                    for o in me.obligations.iter_mut() {
                        if o.id == ob_id {
                            o.state = ObligationState::ResolvedDone;
                            o.updated_seq = me.sm.seq();
                        }
                    }
                    me.consecutive_compactions_without_progress = 0;
                })?;
                self.governor.reset_progress();
                Ok(WriteReceipt { obligation_id: ob_id, sha256: out.sha256, replaced: out.replaced })
            }
            Err(e @ CoreError::PublishedUnverified { .. }) => {
                self.transact_mutate(|me| {
                    for o in me.obligations.iter_mut() {
                        if o.id == ob_id {
                            o.state = ObligationState::Ambiguous;
                            o.updated_seq = me.sm.seq();
                        }
                    }
                })?;
                self.emit(&ReliabilityEvent::ObligationAmbiguous {
                    obligation_id: ob_id,
                    seq: self.sm.seq(),
                });
                self.emit(&ReliabilityEvent::ReconciliationRequired {
                    obligation_id: ob_id,
                    seq: self.sm.seq(),
                });
                Err(e)
            }
            Err(e) => {
                let reason = e.to_string();
                self.transact_mutate(|me| {
                    for o in me.obligations.iter_mut() {
                        if o.id == ob_id {
                            o.state = ObligationState::ResolvedFailed { reason: reason.clone() };
                            o.updated_seq = me.sm.seq();
                        }
                    }
                })?;
                Err(e)
            }
        }
    }

    pub fn record_compaction(
        &mut self,
        _compacted_items: usize,
        post_reverify_ok: bool,
    ) -> CoreResult<Strategy> {
        self.consecutive_compactions_without_progress += 1;
        if !post_reverify_ok || self.consecutive_compactions_without_progress >= 3 {
            let reason = if !post_reverify_ok {
                "post-compaction verification failed"
            } else {
                "compaction thrash without progress"
            };
            let s = self.governor.force_escalate(&*self.sink, reason, self.sm.seq());
            self.apply_governor_advance(Some(s))?;
            return Ok(s);
        }
        Ok(self.governor.current())
    }

    // ---------- lifecycle ----------

    pub fn begin(&mut self) -> CoreResult<()> {
        self.token.check()?;
        self.transact_transition(TransitionKind::Start, "run started")
    }

    pub fn begin_verification(&mut self) -> CoreResult<()> {
        self.token.check()?;
        self.transact_transition(TransitionKind::BeginVerification, "entering verification")
    }

    pub fn register_criterion(&mut self, spec: CriterionSpec) -> CoreResult<()> {
        self.verifier.register(spec)
    }

    pub fn request_completion(&mut self, claim: &CompletionClaim) -> CoreResult<CompletionDecision> {
        self.token.check()?;
        if self.sm.status() != TaskStatus::Verifying {
            return Err(CoreError::PreconditionFailed {
                requirement: format!(
                    "completion requires status Verifying, found {} (call begin_verification)",
                    self.sm.status().name()
                ),
            });
        }
        if self.obligations.iter().any(|o| o.unresolved()) {
            let decision = CompletionDecision {
                accepted: false,
                results: vec![(
                    "(obligations)".to_string(),
                    crate::evidence::CriterionResult::NotMet(
                        "unresolved/ambiguous obligations remain".to_string(),
                    ),
                )],
            };
            self.emit(&ReliabilityEvent::CompletionRejected {
                failures: vec!["unresolved/ambiguous obligations remain".to_string()],
                seq: self.sm.seq(),
            });
            return Ok(decision);
        }
        let decision = self.verifier.verify(claim);
        if decision.accepted {
            self.transact_transition(TransitionKind::Complete, "all acceptance criteria verified")?;
            self.emit(&ReliabilityEvent::CompletionAccepted { seq: self.sm.seq() });
        } else {
            self.emit(&ReliabilityEvent::CompletionRejected {
                failures: decision
                    .results
                    .iter()
                    .filter_map(|(id, r)| match r {
                        crate::evidence::CriterionResult::NotMet(m) => {
                            Some(format!("{id}: {m}"))
                        }
                        _ => None,
                    })
                    .collect(),
                seq: self.sm.seq(),
            });
        }
        Ok(decision)
    }

    pub fn fail_run(&mut self, reason: &str) -> CoreResult<()> {
        self.transact_transition(TransitionKind::Fail, reason)
    }

    pub fn cancel_run(&mut self, reason: &str) -> CoreResult<()> {
        if self.sm.status().is_terminal() {
            return Ok(());
        }
        self.transact_transition(TransitionKind::Cancel, reason)?;
        self.token.cancel();
        self.emit(&ReliabilityEvent::CancelledRun { seq: self.sm.seq() });
        Ok(())
    }

    pub fn escalate(&mut self, reason: &str) -> CoreResult<()> {
        if let Err(res) = self.budget.consume_escalation() {
            // A hard escalation cap never suppresses the escalation itself —
            // it only notifies the harness.
            self.emit(&ReliabilityEvent::BudgetExhausted { resource: res, seq: self.sm.seq() });
        }
        let s = self.governor.force_escalate(&*self.sink, reason, self.sm.seq());
        self.apply_governor_advance(if s == Strategy::HumanEscalation { Some(s) } else { None })?;
        Ok(())
    }

    pub fn resume(&mut self) -> CoreResult<()> {
        self.token.check()?;
        self.transact_transition(TransitionKind::Resume, "resumed after escalation")
    }

    // ---------- tool calls ----------

    /// Authorize a tool invocation. Enforces budget, duplicate detection and
    /// broker-recorded intent. The caller must invoke
    /// [`Self::observe_tool_result`] when the tool finishes.
    #[cfg(feature = "legacy-broker-fixtures")]
    pub fn guard_tool_call(&mut self, call: &ToolCall) -> CoreResult<GuardedInvocation> {
        self.token.check()?;
        if let Err(res) = self.budget.consume_tool_call(self.clock.now_ms()) {
            self.emit(&ReliabilityEvent::BudgetExhausted { resource: res, seq: self.sm.seq() });
            let adv = self.governor.note_signal(&*self.sink, self.sm.seq());
            self.apply_governor_advance(adv)?;
            return Err(CoreError::BudgetExhausted { resource: res });
        }
        let fp = call.fingerprint();
        match self.dedup.check(fp) {
            DedupDecision::Duplicate { resolved, .. } => {
                if !resolved || !self.cfg.allow_resolved_tool_repeats {
                    self.consecutive_duplicates += 1;
                    self.emit(&ReliabilityEvent::DuplicateBlocked {
                        fingerprint: hex(&fp.to_be_bytes()),
                        unresolved: !resolved,
                        seq: self.sm.seq(),
                    });
                    if self.consecutive_duplicates >= 3 {
                        let adv = self.governor.note_signal(&*self.sink, self.sm.seq());
                        self.apply_governor_advance(adv)?;
                    }
                    return Err(CoreError::DuplicateCallBlocked {
                        fingerprint: hex(&fp.to_be_bytes()),
                        unresolved: !resolved,
                    });
                }
            }
            DedupDecision::Allow => {
                self.consecutive_duplicates = 0;
            }
        }

        let ob_id = self.next_obligation_id;
        self.transact_mutate(|me| {
            me.next_obligation_id += 1;
            me.obligations.push(Obligation {
                id: ob_id,
                kind: ObligationKind::ToolInvocation { fingerprint: fp },
                state: ObligationState::Registered,
                receipt: None,
                updated_seq: me.sm.seq(),
            });
        })?;
        let ob = self
            .obligations
            .iter()
            .find(|o| o.id == ob_id)
            .cloned()
            .ok_or_else(|| CoreError::Internal("obligation vanished".into()))?;

        let receipt = match self.broker.as_ref().expect("legacy broker").record_intent(&ob) {
            Ok(r) => r,
            Err(e) => {
                // Broker refused: no external effect was attempted; undo.
                self.transact_mutate(|me| me.obligations.retain(|o| o.id != ob_id))?;
                return Err(CoreError::BrokerError(format!("broker refused intent: {e}")));
            }
        };
        self.transact_mutate(|me| {
            for o in me.obligations.iter_mut() {
                if o.id == ob_id {
                    o.state = ObligationState::IntentRecorded;
                    o.receipt = Some(receipt.id.clone());
                    o.updated_seq = me.sm.seq();
                }
            }
            me.dedup.record(DedupEntry {
                fingerprint: fp,
                seq: ob_id,
                resolved: false,
                tool: call.tool.clone(),
            });
        })?;

        Ok(GuardedInvocation { obligation_id: ob_id, fingerprint: fp, receipt, tool: call.tool.clone() })
    }

    /// Record the observed result of a guarded tool call. A broker failure at
    /// this point marks the obligation ambiguous (the tool ran; authority is
    /// unknown) instead of fabricating an outcome.
    #[cfg(feature = "legacy-broker-fixtures")]
    pub fn observe_tool_result(
        &mut self,
        inv: &GuardedInvocation,
        ok: bool,
        note: &str,
    ) -> CoreResult<RetryDecision> {
        let outcome = if ok { Outcome::Done } else { Outcome::Failed };
        if let Err(e) = self.broker.as_ref().expect("legacy broker").record_outcome(&inv.receipt, &outcome) {
            self.transact_mutate(|me| {
                for o in me.obligations.iter_mut() {
                    if o.id == inv.obligation_id {
                        o.state = ObligationState::Ambiguous;
                        o.updated_seq = me.sm.seq();
                    }
                }
            })?;
            self.emit(&ReliabilityEvent::ObligationAmbiguous {
                obligation_id: inv.obligation_id,
                seq: self.sm.seq(),
            });
            self.emit(&ReliabilityEvent::ReconciliationRequired {
                obligation_id: inv.obligation_id,
                seq: self.sm.seq(),
            });
            return Err(CoreError::BrokerError(format!(
                "broker refused outcome ({e}); obligation {} marked ambiguous",
                inv.obligation_id
            )));
        }
        self.transact_mutate(|me| {
            for o in me.obligations.iter_mut() {
                if o.id == inv.obligation_id {
                    o.state = if ok {
                        ObligationState::ResolvedDone
                    } else {
                        ObligationState::ResolvedFailed { reason: note.to_string() }
                    };
                    o.updated_seq = me.sm.seq();
                }
            }
            me.dedup.mark_resolved(inv.fingerprint);
            if ok {
                me.retry_attempts.remove(&inv.fingerprint);
            } else {
                *me.retry_attempts.entry(inv.fingerprint).or_insert(0) += 1;
            }
        })?;

        if ok {
            self.governor.reset_progress();
            self.consecutive_duplicates = 0;
            Ok(RetryDecision::Proceed)
        } else {
            let attempt = *self.retry_attempts.get(&inv.fingerprint).unwrap_or(&0);
            if !self.cfg.retry.can_retry(attempt) {
                self.emit(&ReliabilityEvent::BudgetExhausted { resource: "retries", seq: self.sm.seq() });
                let adv = self.governor.note_signal(&*self.sink, self.sm.seq());
                self.apply_governor_advance(adv)?;
                Ok(RetryDecision::Exhausted)
            } else {
                Ok(RetryDecision::Retry {
                    attempt,
                    delay_ms: self.cfg.retry.delay_ms(attempt),
                })
            }
        }
    }

    // ---------- guarded external writes ----------

    /// Perform a conflict-aware atomic write with full obligation tracking.
    ///
    /// Ordering: broker intent → checkpoint → write → broker outcome →
    /// checkpoint. Any crash leaves either "no obligation" (nothing attempted)
    /// or "IntentRecorded" (write may or may not have happened) on disk; the
    /// latter is restored as Ambiguous and resolved by reconciliation. There
    /// is **no blind retry**: while an obligation for the same path is
    /// unresolved, further writes to that path are refused.
    #[cfg(feature = "legacy-broker-fixtures")]
    pub fn attempt_guarded_write(
        &mut self,
        rel: &str,
        bytes: &[u8],
        expected_prev: Option<[u8; 32]>,
    ) -> CoreResult<WriteReceipt> {
        self.token.check()?;
        if let Err(res) = self.budget.consume_bytes(bytes.len()) {
            self.emit(&ReliabilityEvent::BudgetExhausted { resource: res, seq: self.sm.seq() });
            return Err(CoreError::BudgetExhausted { resource: res });
        }
        // Reconcile-first rule: never stack a second write onto an unresolved one.
        if let Some(ob) = self
            .obligations
            .iter()
            .find(|o| o.kind.label() == rel && o.unresolved())
        {
            let id = ob.id;
            self.emit(&ReliabilityEvent::ReconciliationRequired { obligation_id: id, seq: self.sm.seq() });
            return Err(CoreError::ReconciliationRequired { obligation_id: id });
        }

        let ob_id = self.next_obligation_id;
        // 2026-12-01 Klaudia (review G3): record what the file holds now and what it must hold afterwards.
        let prior = self.base.read_file_hash(rel)?;
        let intended = crate::hash::sha256(bytes);
        self.transact_mutate(|me| {
            me.next_obligation_id += 1;
            me.obligations.push(Obligation {
                id: ob_id,
                kind: ObligationKind::ExternalFileWrite { path: rel.to_string(), intended_sha256: Some(intended), prior_sha256: prior },
                state: ObligationState::Registered,
                receipt: None,
                updated_seq: me.sm.seq(),
            });
        })?;
        let ob = self
            .obligations
            .iter()
            .find(|o| o.id == ob_id)
            .cloned()
            .ok_or_else(|| CoreError::Internal("obligation vanished".into()))?;

        let receipt = match self.broker.as_ref().expect("legacy broker").record_intent(&ob) {
            Ok(r) => r,
            Err(e) => {
                self.transact_mutate(|me| me.obligations.retain(|o| o.id != ob_id))?;
                return Err(CoreError::BrokerError(format!("broker refused intent: {e}")));
            }
        };
        self.transact_mutate(|me| {
            for o in me.obligations.iter_mut() {
                if o.id == ob_id {
                    o.state = ObligationState::IntentRecorded;
                    o.receipt = Some(receipt.id.clone());
                    o.updated_seq = me.sm.seq();
                }
            }
        })?;

        // Cancelled after intent but before the effect: record the truth —
        // nothing was written.
        if self.token.is_cancelled() {
            if let Err(e) = self.broker.as_ref().expect("legacy broker").record_outcome(&receipt, &Outcome::Cancelled) {
                self.mark_ambiguous(ob_id, e)?;
                return Err(CoreError::Cancelled);
            }
            self.transact_mutate(|me| {
                for o in me.obligations.iter_mut() {
                    if o.id == ob_id {
                        o.state = ObligationState::ResolvedCancelled;
                        o.updated_seq = me.sm.seq();
                    }
                }
            })?;
            return Err(CoreError::Cancelled);
        }

        let fs_result = self
            .base
            .write_replace(rel, bytes, expected_prev, self.cfg.lock_writes);
        match fs_result {
            Ok(out) => {
                // Write completed; record the true outcome even if the run is
                // being cancelled right now.
                if let Err(e) = self.broker.as_ref().expect("legacy broker").record_outcome(&receipt, &Outcome::Done) {
                    self.mark_ambiguous(ob_id, e)?;
                    return Err(CoreError::Cancelled);
                }
                self.transact_mutate(|me| {
                    for o in me.obligations.iter_mut() {
                        if o.id == ob_id {
                            o.state = ObligationState::ResolvedDone;
                            o.updated_seq = me.sm.seq();
                        }
                    }
                })?;
                self.governor.reset_progress();
                Ok(WriteReceipt { obligation_id: ob_id, sha256: out.sha256, replaced: out.replaced })
            }
            Err(fs_err @ CoreError::PublishedUnverified { .. }) => {
                // 2026-12-01 Klaudia (review G4): the rename happened; the effect is unknown, never "failed".
                // Leave the broker intent open and reconcile by content hash.
                self.transact_mutate(|me| {
                    for o in me.obligations.iter_mut() {
                        if o.id == ob_id {
                            o.state = ObligationState::Ambiguous;
                            o.updated_seq = me.sm.seq();
                        }
                    }
                })?;
                self.emit(&ReliabilityEvent::ObligationAmbiguous { obligation_id: ob_id, seq: self.sm.seq() });
                self.emit(&ReliabilityEvent::ReconciliationRequired { obligation_id: ob_id, seq: self.sm.seq() });
                Err(fs_err)
            }
            Err(fs_err) => {
                if let Err(e) = self.broker.as_ref().expect("legacy broker").record_outcome(&receipt, &Outcome::Failed) {
                    self.mark_ambiguous(ob_id, e)?;
                    return Err(fs_err);
                }
                let reason = fs_err.to_string();
                self.transact_mutate(|me| {
                    for o in me.obligations.iter_mut() {
                        if o.id == ob_id {
                            o.state = ObligationState::ResolvedFailed { reason: reason.clone() };
                            o.updated_seq = me.sm.seq();
                        }
                    }
                })?;
                Err(fs_err)
            }
        }
    }

    #[cfg(feature = "legacy-broker-fixtures")]
    fn mark_ambiguous(&mut self, ob_id: u64, broker_err: CoreError) -> CoreResult<()> {
        self.transact_mutate(|me| {
            for o in me.obligations.iter_mut() {
                if o.id == ob_id {
                    o.state = ObligationState::Ambiguous;
                    o.updated_seq = me.sm.seq();
                }
            }
        })?;
        self.emit(&ReliabilityEvent::ObligationAmbiguous { obligation_id: ob_id, seq: self.sm.seq() });
        self.emit(&ReliabilityEvent::ReconciliationRequired { obligation_id: ob_id, seq: self.sm.seq() });
        Err(CoreError::BrokerError(format!(
            "outcome recording failed ({broker_err}); obligation {ob_id} ambiguous"
        )))
    }

    // ---------- loop detection ----------

    pub fn note_compile_feedback(&mut self, fb: &CompileFeedback) -> CoreResult<LoopVerdict> {
        let verdict = self.loops.observe(fb);
        self.transact_mutate(|_| {})?;
        if verdict.is_loop() {
            let repeats = match &verdict {
                LoopVerdict::Stalled { repeats } => *repeats,
                LoopVerdict::Churning { error_repeats, .. } => *error_repeats,
                LoopVerdict::None => 0,
            };
            self.emit(&ReliabilityEvent::LoopDetected {
                verdict: verdict.describe(),
                repeats,
                seq: self.sm.seq(),
            });
            let adv = self.governor.note_signal(&*self.sink, self.sm.seq());
            self.apply_governor_advance(adv)?;
        }
        Ok(verdict)
    }

    // ---------- reconciliation ----------

    pub fn pending_reconciliation(&self) -> Vec<u64> {
        self.obligations.iter().filter(|o| o.unresolved()).map(|o| o.id).collect()
    }

    /// Resolve ambiguous obligations with probes; unresolved ones trigger
    /// escalation and suspension. Outcomes are recorded with the broker.
    pub fn reconcile_pending(&mut self) -> CoreResult<ReconciliationSummary> {
        let pending = self.pending_reconciliation();
        let mut summary = ReconciliationSummary::default();
        if pending.is_empty() {
            return Ok(summary);
        }
        if self.sm.status() != TaskStatus::Reconciling {
            self.transact_transition(
                TransitionKind::EnterReconciliation,
                "unresolved obligations require reconciliation",
            )?;
        }
        for id in pending {
            let ob = match self.obligations.iter().find(|o| o.id == id).cloned() {
                Some(o) => o,
                None => continue,
            };
            if let ObligationKind::BrokerEffect { ref call_id, ref tool_id, ref arg_sha256, fingerprint } = ob.kind {
                let Some(ref exec) = self.executor else {
                    summary.unresolvable.push(id);
                    continue;
                };
                match exec.fence_or_reconcile(call_id, tool_id, arg_sha256) {
                    Ok(FenceOrReconcile::ConfirmedSuccess { .. }) => {
                        self.transact_mutate(|me| {
                            for o in me.obligations.iter_mut() {
                                if o.id == id {
                                    o.state = ObligationState::ResolvedDone;
                                    o.updated_seq = me.sm.seq();
                                }
                            }
                            me.dedup.mark_resolved(fingerprint);
                        })?;
                        summary.resolved_done += 1;
                    }
                    Ok(FenceOrReconcile::ConfirmedFailure { .. }) => {
                        self.transact_mutate(|me| {
                            for o in me.obligations.iter_mut() {
                                if o.id == id {
                                    o.state = ObligationState::ResolvedFailed { reason: "fenced/failed".into() };
                                    o.updated_seq = me.sm.seq();
                                }
                            }
                            me.dedup.mark_resolved(fingerprint);
                        })?;
                        summary.resolved_failed += 1;
                    }
                    Ok(FenceOrReconcile::StillUnknown { .. }) | Err(_) => {
                        summary.unresolvable.push(id);
                    }
                }
                continue;
            }
            let recon = safe_probe(&*self.reconciler, &ob);
            match apply_recon(&recon) {
                Resolution::Done(_detail) => {
                    if self.record_outcome_for(&ob, Outcome::Done).is_ok() {
                        self.transact_mutate(|me| {
                            for o in me.obligations.iter_mut() {
                                if o.id == id {
                                    o.state = ObligationState::ResolvedDone;
                                    o.updated_seq = me.sm.seq();
                                }
                            }
                            if let ObligationKind::ToolInvocation { fingerprint } = ob.kind {
                                me.dedup.mark_resolved(fingerprint);
                            }
                        })?;
                        summary.resolved_done += 1;
                    } else {
                        // Broker could not record the outcome; the loop cannot
                        // be closed with the authority — treat as unresolvable.
                        summary.unresolvable.push(id);
                    }
                }
                Resolution::Failed(detail) => {
                    if self.record_outcome_for(&ob, Outcome::Failed).is_ok() {
                        let d = detail;
                        self.transact_mutate(|me| {
                            for o in me.obligations.iter_mut() {
                                if o.id == id {
                                    o.state = ObligationState::ResolvedFailed { reason: d.clone() };
                                    o.updated_seq = me.sm.seq();
                                }
                            }
                            if let ObligationKind::ToolInvocation { fingerprint } = ob.kind {
                                me.dedup.mark_resolved(fingerprint);
                            }
                        })?;
                        summary.resolved_failed += 1;
                    } else {
                        summary.unresolvable.push(id);
                    }
                }
                Resolution::Unresolvable(detail) => {
                    summary.unresolvable.push(id);
                    let _ = detail;
                }
            }
        }
        if summary.unresolvable.is_empty() {
            if self.sm.status() == TaskStatus::Reconciling {
                self.transact_transition(TransitionKind::ExitReconciliation, "all obligations resolved")?;
            }
        } else {
            let ids = summary.unresolvable.clone();
            self.escalate(&format!(
                "reconciliation unresolvable for obligations {ids:?}"
            ))?;
        }
        Ok(summary)
    }

    fn record_outcome_for(&mut self, ob: &Obligation, outcome: Outcome) -> CoreResult<()> {
        #[cfg(feature = "legacy-broker-fixtures")]
        if let Some(ref broker) = self.broker {
            if let Some(r) = &ob.receipt {
                return broker.record_outcome(&IntentReceipt { id: r.clone() }, &outcome);
            }
            return Ok(());
        }
        let _ = (ob, outcome);
        Ok(())
    }

    // ---------- introspection ----------

    pub fn status(&self) -> TaskStatus {
        self.sm.status()
    }
    pub fn seq(&self) -> u64 {
        self.sm.seq()
    }
    pub fn task_id(&self) -> &str {
        self.sm.task_id()
    }
    pub fn strategy(&self) -> Strategy {
        self.governor.current()
    }
    pub fn obligations(&self) -> &[Obligation] {
        &self.obligations
    }
    pub fn cancel_token(&self) -> Arc<CancelToken> {
        self.token.clone()
    }
    pub fn base(&self) -> Arc<SafeDir> {
        self.base.clone()
    }
    pub fn registered_criteria(&self) -> Vec<String> {
        self.verifier.registered_ids()
    }
    pub fn budget_usage(&self) -> (u64, u64, u32) {
        (self.budget.used_tool_calls(), self.budget.used_bytes(), self.budget.used_escalations())
    }

    /// Test/demo fixture: simulate the crash window between "intent recorded
    /// & checkpointed" and "outcome recorded" without an actual crash.
    #[doc(hidden)]
    /// TEST FIXTURE (2026-12-01 Klaudia, review G8): only compiled with the `test-fixtures` feature, never part
    /// of the production API. Simulates a crash after the broker intent for a write of `intended` to `rel`.
    #[cfg(feature = "test-fixtures")]
    pub fn fixture_leave_intent_unresolved(&mut self, rel: &str, intended: &[u8]) -> CoreResult<u64> {
        let ob_id = self.next_obligation_id;
        let prior = self.base.read_file_hash(rel)?;
        let intended = crate::hash::sha256(intended);
        self.transact_mutate(|me| {
            me.next_obligation_id += 1;
            me.obligations.push(Obligation {
                id: ob_id,
                kind: ObligationKind::ExternalFileWrite { path: rel.to_string(), intended_sha256: Some(intended), prior_sha256: prior },
                state: ObligationState::IntentRecorded,
                receipt: None,
                updated_seq: me.sm.seq(),
            });
        })?;
        Ok(ob_id)
    }
}

// ---------- payload codec ----------

struct DecodedPayload {
    sm: StateMachine,
    created_ms: u64,
    strategy: Strategy,
    used_tool_calls: u64,
    used_bytes: u64,
    used_escalations: u32,
    next_obligation_id: u64,
    obligations: Vec<Obligation>,
    dedup_entries: Vec<DedupEntry>,
    loop_entries: Vec<crate::loopdetect::LoopEntry>,
    attempts: BTreeMap<u64, u32>,
}

fn decode_payload(payload: &[u8]) -> CoreResult<DecodedPayload> {
    let mut r = BufReader::new(payload);
    let schema = r.get_u32()?;
    if schema != PAYLOAD_SCHEMA {
        return Err(CoreError::CheckpointCorrupted {
            reason: format!("unsupported payload schema {schema}"),
        });
    }
    let sm = StateMachine::decode(&mut r)?;
    let created_ms = r.get_u64()?;
    let strategy = Strategy::from_u8(r.get_u8()?)?;
    let used_tool_calls = r.get_u64()?;
    let used_bytes = r.get_u64()?;
    let used_escalations = r.get_u32()?;
    let next_obligation_id = r.get_u64()?;
    let obligations = decode_obligations(&mut r)?;

    let n = r.get_count()?;
    if n > MAX_TRACKED_DECODE {
        return Err(CoreError::CheckpointCorrupted { reason: "dedup entries exceed cap".into() });
    }
    let mut dedup_entries = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        dedup_entries.push(DedupEntry {
            fingerprint: r.get_u64()?,
            seq: r.get_u64()?,
            resolved: r.get_bool()?,
            tool: r.get_str()?,
        });
    }

    let n = r.get_count()?;
    if n > MAX_TRACKED_DECODE {
        return Err(CoreError::CheckpointCorrupted { reason: "loop entries exceed cap".into() });
    }
    let mut loop_entries = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        loop_entries.push(crate::loopdetect::LoopEntry {
            error_fp: r.get_u64()?,
            count: r.get_u32()?,
            same_src_streak: r.get_u32()?,
            last_src: r.get_u64()?,
            distinct_sources: r.get_u32()?,
        });
    }

    let n = r.get_count()?;
    if n > MAX_TRACKED_DECODE {
        return Err(CoreError::CheckpointCorrupted { reason: "attempts exceed cap".into() });
    }
    let mut attempts = BTreeMap::new();
    for _ in 0..n {
        let fp = r.get_u64()?;
        let a = r.get_u32()?;
        attempts.insert(fp, a);
    }
    Ok(DecodedPayload {
        sm,
        created_ms,
        strategy,
        used_tool_calls,
        used_bytes,
        used_escalations,
        next_obligation_id,
        obligations,
        dedup_entries,
        loop_entries,
        attempts,
    })
}

/// Convenience default sink for harnesses that only need in-memory events.
pub fn vec_sink() -> Arc<VecSink> {
    Arc::new(VecSink::new())
}

/// 2026-12-01 Klaudia (review G1/G2): checkpoints are always authenticated, task-bound and anchored.
fn open_store(base: &Arc<SafeDir>, cfg: &EngineConfig) -> CoreResult<CheckpointStore> {
    let auth = cfg.checkpoint_auth.clone().ok_or_else(|| CoreError::PreconditionFailed {
        requirement: "EngineConfig.checkpoint_auth (key + anchor from the trusted boundary) is required".into(),
    })?;
    CheckpointStore::open(base, &cfg.checkpoint_subdir, cfg.fsync_mode, auth, &cfg.task_id)
}
