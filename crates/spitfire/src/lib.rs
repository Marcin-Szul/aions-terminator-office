// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

pub mod anvil;
pub mod armory;
pub mod chambers;
pub mod sandbox;
pub mod tenant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub use anvil::{
    forge_contract, get_contract_view, list_contracts, lock_contract, AnvilContract,
    AnvilContractView,
};
pub use armory::{
    evaluate_entitlement, fire_matrix, fire_matrix_for_account, get_matrix,
    grant_paid_subscription, has_forge_intent, install_community_matrix, load_catalog,
    load_catalog_until, pre_aim_prompt, pre_aim_prompt_until, record_verified_fire_event,
    render_matrix_spec, seed_starter_matrices, starter_matrices, summarize_catalog,
    validate_matrix_definition, AccountEntitlement, ActivePlan, MatrixAccessTier,
    MatrixInstallReceipt, MatrixParamDef, MatrixSummary, PreAimCandidate, SpitfireMatrix,
    VerifiedFireEvent,
};
pub use chambers::{
    generate_from_spec, DataContractSpec, GeneratedArtifact, OpenApiChambersSpec,
    StateMachineSpec, TemplateInspectorSpec,
};
pub use sandbox::{
    approve_staged, fire_and_stage, list_manifests, load_manifest, reject_staged, SpitfireManifest,
};
pub use tenant::{
    compute_fee_bps_i128, debit_tenant_quota, forge_contract_for_tenant,
    forge_contract_for_tenant_with_quota, get_contract_view_for_tenant, get_tenant_quota,
    grant_tenant_quota, init_tenant_quota, list_contracts_for_tenant, list_tenants,
    lock_contract_for_tenant, refund_tenant_quota, verify_tenant_quota_ledger, QuotaEntry,
    QuotaEntryKind, QuotaReceipt, TenantContractKey, TenantId, TenantQuotaLedger,
    TenantQuotaPolicy,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChamberKind {
    TemplateInspector,
    StateMachine,
    DataContract,
    OpenapiChambers,
    RustAnvil,
}

impl ChamberKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChamberKind::TemplateInspector => "TEMPLATE_INSPECTOR",
            ChamberKind::StateMachine => "STATE_MACHINE",
            ChamberKind::DataContract => "DATA_CONTRACT",
            ChamberKind::OpenapiChambers => "OPENAPI_CHAMBERS",
            ChamberKind::RustAnvil => "RUST_ANVIL",
        }
    }

    pub fn from_hint(hint: &str) -> Result<Self, String> {
        match hint.trim().to_ascii_uppercase().as_str() {
            "TEMPLATE_INSPECTOR" => Ok(ChamberKind::TemplateInspector),
            "STATE_MACHINE" => Ok(ChamberKind::StateMachine),
            "DATA_CONTRACT" => Ok(ChamberKind::DataContract),
            "OPENAPI_CHAMBERS" => Ok(ChamberKind::OpenapiChambers),
            "RUST_ANVIL" => Ok(ChamberKind::RustAnvil),
            other => Err(format!("ERR_UNKNOWN_CHAMBER:{other}")),
        }
    }
}

pub fn aim_chamber(chamber_hint: Option<&str>, need: &str) -> Result<ChamberKind, String> {
    if let Some(h) = chamber_hint.map(str::trim).filter(|s| !s.is_empty()) {
        return ChamberKind::from_hint(h);
    }
    let q = need.to_ascii_lowercase();
    let rules: [(ChamberKind, &[&str]); 5] = [
        (
            ChamberKind::TemplateInspector,
            &["template", "inspector", "szablon", "readonly", "cli", "file"],
        ),
        (
            ChamberKind::StateMachine,
            &["state", "fsm", "transition", "maszyna", "stan", "workflow"],
        ),
        (
            ChamberKind::DataContract,
            &["contract", "schema", "money", "i128", "validator", "kontrakt"],
        ),
        (
            ChamberKind::OpenapiChambers,
            &["openapi", "swagger", "endpoint", "rest", "api"],
        ),
        (
            ChamberKind::RustAnvil,
            &["anvil", "kowadlo", "algorithm", "function", "rust_anvil"],
        ),
    ];
    let mut best: Option<(ChamberKind, usize)> = None;
    let mut tied = false;
    for (kind, triggers) in rules {
        let hits = triggers.iter().filter(|t| q.contains(**t)).count();
        if hits == 0 {
            continue;
        }
        match best {
            None => {
                best = Some((kind, hits));
                tied = false;
            }
            Some((_, bh)) if hits > bh => {
                best = Some((kind, hits));
                tied = false;
            }
            Some((_, bh)) if hits == bh => {
                tied = true;
            }
            _ => {}
        }
    }
    match (best, tied) {
        (Some((k, _)), false) => Ok(k),
        _ => Err("ERR_AIM_AMBIGUOUS_OR_NONE".to_string()),
    }
}

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "macro", "match", "mod",
    "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait",
    "true", "type", "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield",
];

pub fn valid_ident(s: &str) -> Result<(), String> {
    if !(2..=48).contains(&s.len()) {
        return Err(format!("ERR_BAD_IDENT_LEN:{s}"));
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err("ERR_BAD_IDENT_EMPTY".to_string());
    };
    if !first.is_ascii_lowercase() {
        return Err(format!("ERR_BAD_IDENT_START:{s}"));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return Err(format!("ERR_BAD_IDENT_CHARS:{s}"));
    }
    if RUST_KEYWORDS.contains(&s) {
        return Err(format!("ERR_BAD_IDENT_KEYWORD:{s}"));
    }
    Ok(())
}

pub fn valid_id(s: &str) -> Result<(), String> {
    if !(2..=64).contains(&s.len()) {
        return Err(format!("ERR_BAD_ID_LEN:{s}"));
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err("ERR_BAD_ID_EMPTY".to_string());
    };
    if !first.is_ascii_alphanumeric() {
        return Err(format!("ERR_BAD_ID_START:{s}"));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(format!("ERR_BAD_ID_CHARS:{s}"));
    }
    Ok(())
}

pub fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut c = p.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
            }
        })
        .collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn fire_spec_json(
    state_dir: &Path,
    spec_json: &str,
    chamber_hint: Option<&str>,
    need: &str,
) -> Result<SpitfireManifest, String> {
    let kind = aim_chamber(chamber_hint, need)?;
    let generated = generate_from_spec(kind, spec_json)?;
    fire_and_stage(state_dir, &generated, spec_json)
}
