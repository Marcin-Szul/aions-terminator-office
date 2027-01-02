//! G5 EffectExecutor: decoupled from in-memory/caller-reported broker mocks.
//! Production P4 wires this to `BrokerUdsSupervisorClient` over `b1-broker` UDS.

use crate::error::CoreResult;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectRequest {
    pub call_id: String,
    pub tool_id: String,
    pub canonical_args_json: String,
    pub arg_sha256: [u8; 32],
    pub mutates_state: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecDisposition {
    Done {
        receipt_id: String,
        output_sha256: [u8; 32],
    },
    Failed {
        receipt_id: String,
        code: String,
        retryable: bool,
    },
    Ambiguous {
        receipt_id: String,
        code: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FenceOrReconcile {
    ConfirmedSuccess { output_sha256: Option<[u8; 32]> },
    ConfirmedFailure { fenced: bool, detail: String },
    StillUnknown { detail: String },
}

pub trait EffectExecutor: Send + Sync {
    fn execute(&self, req: &EffectRequest) -> CoreResult<ExecDisposition>;
    fn fence_or_reconcile(
        &self,
        call_id: &str,
        tool_id: &str,
        arg_sha256: &[u8; 32],
    ) -> CoreResult<FenceOrReconcile>;
    fn verify_effect(
        &self,
        call_id: &str,
        tool_id: &str,
        arg_sha256: &[u8; 32],
    ) -> CoreResult<bool>;
}
