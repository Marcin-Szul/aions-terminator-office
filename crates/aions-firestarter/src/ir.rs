// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub fn valid_id(s: &str) -> Result<(), String> {
    if s.len() < 2 || s.len() > 64 {
        return Err(format!("ERR_FIRESTARTER_INVALID_ID_LEN: '{s}'"));
    }
    if s.contains("..") || s.contains('/') || s.contains('\\') {
        return Err(format!("ERR_FIRESTARTER_INVALID_ID_PATH: '{s}'"));
    }
    let mut chars = s.chars();
    let first = chars.next().ok_or_else(|| "ERR_FIRESTARTER_EMPTY_ID".to_string())?;
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(format!("ERR_FIRESTARTER_INVALID_ID_START: '{s}'"));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' || c == ':') {
        return Err(format!("ERR_FIRESTARTER_INVALID_ID_CHAR: '{s}'"));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "engine", rename_all = "snake_case")]
pub enum IrAction {
    SpitfireMatrix {
        matrix_id: String,
        module_id: String,
        #[serde(default)]
        params: BTreeMap<String, Value>,
    },
    SpitfireAnvil {
        contract_id: String,
        module_id: String,
    },
    SpitfireChamber {
        chamber: String,
        module_id: String,
        spec: Value,
    },
    RevolverFire {
        chambers: Vec<String>,
        need: String,
        read_only: bool,
    },
    DelegateSeat {
        target_role: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IrStep {
    pub step_id: String,
    pub symbol_id: String,
    pub cbms_glyph: String,
    pub wave: u32,
    pub depends_on: Vec<String>,
    pub produces_facts: Vec<String>,
    pub target_thread: Option<String>,
    pub action: IrAction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionWave {
    pub wave: u32,
    pub parallel: bool,
    pub step_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GapKind {
    MissingParam,
    BlockedThread,
    OfflineSeat,
    AmbiguousBranch,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecisionGap {
    pub gap_id: String,
    pub symbol_id: String,
    pub kind: GapKind,
    pub blocker_ref: Option<String>,
    pub question_for_llm: String,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanVerdict {
    ReadyDeterministic,
    NeedsLlmDecision,
    BlockedByThread,
    NoMatchingSymbols,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ThreadGraphSummary {
    pub total_threads: usize,
    pub ready_threads: usize,
    pub blocked_threads: usize,
    pub seats_online: BTreeMap<String, bool>,
    pub active_facts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub schema: String,
    pub plan_id: String,
    pub plan_sha256: String,
    pub cbms_signature: String,
    pub created_ts_unix: u64,
    pub compile_us: u64,
    pub verdict: PlanVerdict,
    pub active_symbols: Vec<String>,
    pub thread_summary: ThreadGraphSummary,
    pub waves: Vec<ExecutionWave>,
    pub steps: Vec<IrStep>,
    pub decision_gaps: Vec<DecisionGap>,
}

#[derive(Serialize)]
struct CanonicalPlanDigest<'a> {
    schema: &'a str,
    verdict: PlanVerdict,
    cbms_signature: &'a str,
    active_symbols: &'a [String],
    waves: &'a [ExecutionWave],
    steps: &'a [IrStep],
    decision_gaps: &'a [DecisionGap],
}

pub fn compute_plan_sha256(
    schema: &str,
    verdict: PlanVerdict,
    cbms_signature: &str,
    active_symbols: &[String],
    waves: &[ExecutionWave],
    steps: &[IrStep],
    decision_gaps: &[DecisionGap],
) -> Result<String, String> {
    let payload = CanonicalPlanDigest {
        schema,
        verdict,
        cbms_signature,
        active_symbols,
        waves,
        steps,
        decision_gaps,
    };
    let bytes = serde_json::to_vec(&payload).map_err(|e| format!("ERR_FIRESTARTER_IR_SER: {e}"))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(format!("{:x}", hasher.finalize()))
}
