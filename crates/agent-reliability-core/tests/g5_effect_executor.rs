use std::sync::{Arc, Mutex};

use agent_reliability_core::checkpoint::{CheckpointAuth, MemoryAnchor};
use agent_reliability_core::clock::FakeClock;
use agent_reliability_core::effect::{
    EffectExecutor, EffectRequest, ExecDisposition, FenceOrReconcile,
};
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig, RetryDecision};
use agent_reliability_core::error::CoreError;
use agent_reliability_core::evidence::{AcceptanceCriterion, CompletionClaim, CriterionSpec};
use agent_reliability_core::fsops::{FsyncMode, SafeDir};
use agent_reliability_core::hash::sha256;
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::state::TaskStatus;
use agent_reliability_core::strategy::{Strategy, VecSink};

struct MockExec {
    mode: Mutex<&'static str>,
    verified: Mutex<bool>,
}

impl EffectExecutor for MockExec {
    fn execute(&self, req: &EffectRequest) -> agent_reliability_core::error::CoreResult<ExecDisposition> {
        match *self.mode.lock().unwrap() {
            "done" => {
                *self.verified.lock().unwrap() = true;
                Ok(ExecDisposition::Done {
                    receipt_id: req.call_id.clone(),
                    output_sha256: sha256(b"ok"),
                })
            }
            "ambiguous" => Ok(ExecDisposition::Ambiguous {
                receipt_id: req.call_id.clone(),
                code: "UDS_DROP".into(),
            }),
            _ => Ok(ExecDisposition::Failed {
                receipt_id: req.call_id.clone(),
                code: "ERR_DENIED".into(),
                retryable: false,
            }),
        }
    }

    fn fence_or_reconcile(
        &self,
        _call_id: &str,
        _tool_id: &str,
        _arg_sha256: &[u8; 32],
    ) -> agent_reliability_core::error::CoreResult<FenceOrReconcile> {
        Ok(FenceOrReconcile::ConfirmedFailure {
            fenced: true,
            detail: "fenced".into(),
        })
    }

    fn verify_effect(
        &self,
        _call_id: &str,
        _tool_id: &str,
        _arg_sha256: &[u8; 32],
    ) -> agent_reliability_core::error::CoreResult<bool> {
        Ok(*self.verified.lock().unwrap())
    }
}

#[test]
fn g5_effect_executor_two_phase_and_compaction_thrash() {
    let dir = std::env::temp_dir().join(format!("arc-g5-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let base = Arc::new(SafeDir::open(&dir, FsyncMode::Auto).unwrap());
    let exec = Arc::new(MockExec {
        mode: Mutex::new("ambiguous"),
        verified: Mutex::new(false),
    });
    let anchor = Arc::new(MemoryAnchor::new());
    let mut cfg = EngineConfig::default();
    cfg.task_id = "g5-task".into();
    cfg.checkpoint_auth = Some(CheckpointAuth {
        key: vec![0x42u8; 32],
        anchor,
    });

    let mut sup = AgentRunSupervisor::start_new_with_executor(
        cfg.clone(),
        base.clone(),
        exec.clone(),
        Arc::new(VecSink::new()),
        Arc::new(FakeClock::new(1000)),
        Arc::new(FileExistsReconciler::new(base.clone())),
    )
    .unwrap();
    sup.begin().unwrap();

    let req = EffectRequest {
        call_id: "c-1".into(),
        tool_id: "file_write".into(),
        canonical_args_json: "{\"p\":\"a.txt\"}".into(),
        arg_sha256: sha256(b"{\"p\":\"a.txt\"}"),
        mutates_state: true,
    };
    let err = sup.execute_guarded_effect(&req).unwrap_err();
    assert!(matches!(err, CoreError::ReconciliationRequired { .. }));

    // Completion must be rejected while ambiguous obligation remains
    sup.begin_verification().unwrap();
    let dec = sup.request_completion(&CompletionClaim::default()).unwrap();
    assert!(!dec.accepted);

    // Reconcile fences it -> local workspace write + verified effect succeeds
    let rec = sup.reconcile_pending().unwrap();
    assert_eq!(rec.resolved_failed, 1);

    let wr = sup
        .attempt_local_workspace_write("out.txt", b"hello-g5", None)
        .unwrap();
    assert_eq!(wr.sha256, sha256(b"hello-g5"));

    *exec.mode.lock().unwrap() = "done";
    let req2 = EffectRequest {
        call_id: "c-2".into(),
        tool_id: "file_write".into(),
        canonical_args_json: "{\"p\":\"b.txt\"}".into(),
        arg_sha256: sha256(b"{\"p\":\"b.txt\"}"),
        mutates_state: true,
    };
    let (_disp, rdec) = sup.execute_guarded_effect(&req2).unwrap();
    assert_eq!(rdec, RetryDecision::Proceed);

    sup.register_criterion(CriterionSpec {
        id: "eff".into(),
        criterion: AcceptanceCriterion::BrokerEffectVerified {
            call_id: "c-2".into(),
            tool_id: "file_write".into(),
            arg_sha256: req2.arg_sha256,
        },
    })
    .unwrap();
    let dec2 = sup
        .request_completion(&CompletionClaim {
            criteria: vec!["eff".into()],
            note: "done".into(),
        })
        .unwrap();
    assert!(dec2.accepted);
    assert_eq!(sup.status(), TaskStatus::Completed);

    // Compaction thrash breaker on fresh engine
    let dir2 = std::env::temp_dir().join(format!("arc-g5-thrash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir2);
    std::fs::create_dir_all(&dir2).unwrap();
    let base2 = Arc::new(SafeDir::open(&dir2, FsyncMode::Auto).unwrap());
    let mut cfg2 = EngineConfig::default();
    cfg2.task_id = "g5-thrash".into();
    cfg2.checkpoint_auth = Some(CheckpointAuth {
        key: vec![0x43u8; 32],
        anchor: Arc::new(MemoryAnchor::new()),
    });
    let mut sup2 = AgentRunSupervisor::start_new_with_executor(
        cfg2,
        base2.clone(),
        exec,
        Arc::new(VecSink::new()),
        Arc::new(FakeClock::new(1000)),
        Arc::new(FileExistsReconciler::new(base2)),
    )
    .unwrap();
    sup2.begin().unwrap();
    assert_eq!(sup2.record_compaction(5, false).unwrap(), Strategy::HumanEscalation);
    assert_eq!(sup2.status(), TaskStatus::Suspended);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}
