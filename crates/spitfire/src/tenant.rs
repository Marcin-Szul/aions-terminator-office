// SPDX-License-Identifier: MIT

//! Tenant-scoped contract namespaces and deterministic `i128` per-tenant quota accounting.
//!
//! All arithmetic uses checked integer math with zero floating-point operations and
//! `#![forbid(unsafe_code)]` enforced at the crate root.

use crate::anvil::{
    forge_contract, get_contract_view, list_contracts, lock_contract, AnvilContractView,
};
use crate::sandbox::{lock_state, write_atomic, SpitfireManifest};
use crate::{sha256_hex, valid_id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_LEDGER_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_QUOTA_ENTRIES: usize = 10_000;
const TENANTS_DIR_NAME: &str = "tenants";
const QUOTA_LEDGER_FILE: &str = "quota_ledger.json";
const GENESIS_HASH: &str = "GENESIS";

/// Validated tenant identifier used to isolate contract namespaces and quota ledgers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TenantId(String);

impl TenantId {
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        valid_id(&s).map_err(|e| format!("ERR_BAD_TENANT_ID:{e}"))?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Root directory isolating all state (contracts, staged/approved/rejected, quota ledger)
    /// for this tenant beneath `state_dir`.
    pub fn state_dir(&self, state_dir: &Path) -> PathBuf {
        state_dir.join(TENANTS_DIR_NAME).join(&self.0)
    }

    /// Directory containing locked contracts scoped to this tenant.
    pub fn contracts_dir(&self, state_dir: &Path) -> PathBuf {
        self.state_dir(state_dir).join("contracts")
    }

    /// Path to this tenant's quota ledger file.
    pub fn quota_ledger_path(&self, state_dir: &Path) -> PathBuf {
        self.state_dir(state_dir).join(QUOTA_LEDGER_FILE)
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for TenantId {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TenantId> for String {
    fn from(value: TenantId) -> Self {
        value.0
    }
}

/// Qualified contract address combining a [`TenantId`] namespace with a local `contract_id`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantContractKey {
    pub tenant_id: TenantId,
    pub contract_id: String,
}

impl TenantContractKey {
    pub fn new(tenant_id: TenantId, contract_id: impl Into<String>) -> Result<Self, String> {
        let cid = contract_id.into();
        valid_id(&cid)?;
        Ok(Self {
            tenant_id,
            contract_id: cid,
        })
    }

    /// Parse a canonical `"<tenant_id>:<contract_id>"` namespace key.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (tenant_raw, contract_raw) = raw
            .split_once(':')
            .ok_or_else(|| format!("ERR_BAD_CONTRACT_KEY:{raw}"))?;
        if contract_raw.contains(':') {
            return Err(format!("ERR_BAD_CONTRACT_KEY:{raw}"));
        }
        let tenant_id = TenantId::new(tenant_raw)?;
        Self::new(tenant_id, contract_raw)
    }

    pub fn contract_path(&self, state_dir: &Path) -> PathBuf {
        self.tenant_id
            .contracts_dir(state_dir)
            .join(format!("{}.contract.json", self.contract_id))
    }
}

impl fmt::Display for TenantContractKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.tenant_id, self.contract_id)
    }
}

fn ensure_dir_not_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(format!("ERR_TENANT_PATH_NOT_DIR:{}", path.display()));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("ERR_TENANT_STAT:{e}")),
    }
}

fn validated_tenant_root(state_dir: &Path, tenant: &TenantId) -> Result<PathBuf, String> {
    let tenants_root = state_dir.join(TENANTS_DIR_NAME);
    ensure_dir_not_symlink(&tenants_root)?;
    let tenant_root = tenants_root.join(tenant.as_str());
    ensure_dir_not_symlink(&tenant_root)?;
    Ok(tenant_root)
}

/// Lock an immutable contract inside `tenant`'s isolated namespace.
pub fn lock_contract_for_tenant(
    state_dir: &Path,
    tenant: &TenantId,
    contract_id: &str,
    crate_name: &str,
    brief: &str,
    starter_lib_rs: &str,
    immutable_tests_rs: &str,
) -> Result<AnvilContractView, String> {
    let tenant_root = validated_tenant_root(state_dir, tenant)?;
    lock_contract(
        &tenant_root,
        contract_id,
        crate_name,
        brief,
        starter_lib_rs,
        immutable_tests_rs,
    )
}

/// List all locked contracts visible inside `tenant`'s isolated namespace.
pub fn list_contracts_for_tenant(
    state_dir: &Path,
    tenant: &TenantId,
) -> Result<Vec<AnvilContractView>, String> {
    let tenant_root = validated_tenant_root(state_dir, tenant)?;
    list_contracts(&tenant_root)
}

/// Fetch a single locked contract view from `tenant`'s isolated namespace.
pub fn get_contract_view_for_tenant(
    state_dir: &Path,
    tenant: &TenantId,
    contract_id: &str,
) -> Result<AnvilContractView, String> {
    let tenant_root = validated_tenant_root(state_dir, tenant)?;
    get_contract_view(&tenant_root, contract_id)
}

/// Forge and sandbox-verify an implementation against a contract in `tenant`'s namespace.
pub fn forge_contract_for_tenant(
    state_dir: &Path,
    tenant: &TenantId,
    contract_id: &str,
    artifact_id: &str,
    implementation_rs: &str,
) -> Result<SpitfireManifest, String> {
    let tenant_root = validated_tenant_root(state_dir, tenant)?;
    forge_contract(
        &tenant_root,
        contract_id,
        artifact_id,
        implementation_rs,
    )
}

/// List tenant IDs that currently have an isolated namespace directory under `state_dir`.
pub fn list_tenants(state_dir: &Path) -> Result<Vec<TenantId>, String> {
    let tenants_root = state_dir.join(TENANTS_DIR_NAME);
    ensure_dir_not_symlink(&tenants_root)?;
    if !tenants_root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for ent in fs::read_dir(&tenants_root)
        .map_err(|e| format!("ERR_READ_TENANTS_DIR:{e}"))?
        .flatten()
    {
        let meta = fs::symlink_metadata(ent.path())
            .map_err(|e| format!("ERR_TENANT_STAT:{e}"))?;
        if !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = ent.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if let Ok(tid) = TenantId::new(name) {
            out.push(tid);
        }
    }
    out.sort();
    Ok(out)
}

// ============================================================================
// Deterministic i128 per-tenant quota accounting (zero floats, hash-chained)
// ============================================================================

/// Fixed-window integer quota policy for a single tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantQuotaPolicy {
    pub limit_units: i128,
    pub window_secs: u64,
    pub max_single_debit: i128,
}

impl TenantQuotaPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.limit_units < 0 {
            return Err("ERR_QUOTA_NEGATIVE_LIMIT".to_string());
        }
        if self.window_secs == 0 {
            return Err("ERR_QUOTA_ZERO_WINDOW".to_string());
        }
        if self.max_single_debit < 0 {
            return Err("ERR_QUOTA_NEGATIVE_MAX_DEBIT".to_string());
        }
        if self.max_single_debit > self.limit_units {
            return Err("ERR_QUOTA_MAX_DEBIT_EXCEEDS_LIMIT".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaEntryKind {
    Grant,
    Debit,
    Refund,
    WindowReset,
}

impl QuotaEntryKind {
    fn as_str(&self) -> &'static str {
        match self {
            QuotaEntryKind::Grant => "grant",
            QuotaEntryKind::Debit => "debit",
            QuotaEntryKind::Refund => "refund",
            QuotaEntryKind::WindowReset => "window_reset",
        }
    }
}

/// Immutable, hash-chained audit entry in a tenant's quota ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaEntry {
    pub seq: u64,
    pub ts_unix: u64,
    pub kind: QuotaEntryKind,
    pub amount: i128,
    pub balance_after: i128,
    pub used_after: i128,
    pub ref_id: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Per-tenant deterministic `i128` quota ledger persisted atomically in the tenant namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantQuotaLedger {
    pub tenant_id: TenantId,
    pub policy: TenantQuotaPolicy,
    pub window_start_unix: u64,
    pub used_in_window: i128,
    pub remaining: i128,
    pub total_debited: i128,
    pub total_refunded: i128,
    pub total_granted: i128,
    pub next_seq: u64,
    pub entries: Vec<QuotaEntry>,
    pub seen_refs: BTreeSet<String>,
}

/// Receipt returned after a successful quota grant, debit, or refund mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaReceipt {
    pub tenant_id: TenantId,
    pub ref_id: String,
    pub kind: QuotaEntryKind,
    pub amount: i128,
    pub remaining_after: i128,
    pub used_in_window: i128,
    pub window_start_unix: u64,
    pub seq: u64,
    pub entry_hash: String,
}

fn compute_entry_hash(
    tenant_id: &TenantId,
    seq: u64,
    ts_unix: u64,
    kind: QuotaEntryKind,
    amount: i128,
    balance_after: i128,
    used_after: i128,
    ref_id: &str,
    prev_hash: &str,
) -> String {
    let payload = format!(
        "{tenant_id}|{seq}|{ts_unix}|{}|{amount}|{balance_after}|{used_after}|{ref_id}|{prev_hash}",
        kind.as_str()
    );
    sha256_hex(payload.as_bytes())
}

/// Compute exact truncating integer basis-points fee and total `(fee, base + fee)` with zero floats.
pub fn compute_fee_bps_i128(base_amount: i128, bps: i64) -> Result<(i128, i128), String> {
    if base_amount < 0 {
        return Err("ERR_QUOTA_NEGATIVE_AMOUNT".to_string());
    }
    if !(0..=100_000).contains(&bps) {
        return Err("ERR_QUOTA_BAD_BPS".to_string());
    }
    let fee = base_amount
        .checked_mul(i128::from(bps))
        .and_then(|v| v.checked_div(10_000))
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
    let total = base_amount
        .checked_add(fee)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
    Ok((fee, total))
}

/// Re-verify hash chain, monotonic sequence/timestamps, idempotency refs, and exact `i128` replay.
pub fn verify_tenant_quota_ledger(ledger: &TenantQuotaLedger) -> Result<(), String> {
    ledger.policy.validate()?;

    let mut remaining = ledger.policy.limit_units;
    let mut used: i128 = 0;
    let mut total_debited: i128 = 0;
    let mut total_refunded: i128 = 0;
    let mut total_granted: i128 = 0;
    let mut prev_hash = GENESIS_HASH.to_string();
    let mut prev_ts: u64 = 0;
    let mut replayed_refs: BTreeSet<String> = BTreeSet::new();

    for (idx, entry) in ledger.entries.iter().enumerate() {
        let expected_seq = idx as u64;
        if entry.seq != expected_seq {
            return Err("ERR_QUOTA_LEDGER_TAMPERED:seq".to_string());
        }
        if entry.ts_unix < prev_ts {
            return Err("ERR_QUOTA_LEDGER_TAMPERED:timestamp".to_string());
        }
        if entry.amount < 0 {
            return Err("ERR_QUOTA_LEDGER_TAMPERED:negative_amount".to_string());
        }
        if entry.prev_hash != prev_hash {
            return Err("ERR_QUOTA_LEDGER_TAMPERED:prev_hash".to_string());
        }

        match entry.kind {
            QuotaEntryKind::Grant => {
                if !replayed_refs.insert(entry.ref_id.clone()) {
                    return Err("ERR_QUOTA_LEDGER_TAMPERED:duplicate_ref".to_string());
                }
                remaining = remaining
                    .checked_add(entry.amount)
                    .ok_or_else(|| "ERR_QUOTA_LEDGER_TAMPERED:overflow".to_string())?;
                total_granted = total_granted
                    .checked_add(entry.amount)
                    .ok_or_else(|| "ERR_QUOTA_LEDGER_TAMPERED:overflow".to_string())?;
            }
            QuotaEntryKind::Debit => {
                if !replayed_refs.insert(entry.ref_id.clone()) {
                    return Err("ERR_QUOTA_LEDGER_TAMPERED:duplicate_ref".to_string());
                }
                remaining = remaining
                    .checked_sub(entry.amount)
                    .ok_or_else(|| "ERR_QUOTA_LEDGER_TAMPERED:overflow".to_string())?;
                if remaining < 0 {
                    return Err("ERR_QUOTA_LEDGER_TAMPERED:negative_balance".to_string());
                }
                used = used
                    .checked_add(entry.amount)
                    .ok_or_else(|| "ERR_QUOTA_LEDGER_TAMPERED:overflow".to_string())?;
                total_debited = total_debited
                    .checked_add(entry.amount)
                    .ok_or_else(|| "ERR_QUOTA_LEDGER_TAMPERED:overflow".to_string())?;
            }
            QuotaEntryKind::Refund => {
                if !replayed_refs.insert(entry.ref_id.clone()) {
                    return Err("ERR_QUOTA_LEDGER_TAMPERED:duplicate_ref".to_string());
                }
                used = used
                    .checked_sub(entry.amount)
                    .ok_or_else(|| "ERR_QUOTA_LEDGER_TAMPERED:overflow".to_string())?;
                if used < 0 {
                    return Err("ERR_QUOTA_LEDGER_TAMPERED:negative_used".to_string());
                }
                remaining = remaining
                    .checked_add(entry.amount)
                    .ok_or_else(|| "ERR_QUOTA_LEDGER_TAMPERED:overflow".to_string())?;
                total_refunded = total_refunded
                    .checked_add(entry.amount)
                    .ok_or_else(|| "ERR_QUOTA_LEDGER_TAMPERED:overflow".to_string())?;
            }
            QuotaEntryKind::WindowReset => {
                if entry.amount != 0 {
                    return Err("ERR_QUOTA_LEDGER_TAMPERED:reset_amount".to_string());
                }
                used = 0;
                remaining = ledger.policy.limit_units;
            }
        }

        if entry.balance_after != remaining || entry.used_after != used {
            return Err("ERR_QUOTA_LEDGER_TAMPERED:balance_mismatch".to_string());
        }

        let expected_hash = compute_entry_hash(
            &ledger.tenant_id,
            entry.seq,
            entry.ts_unix,
            entry.kind,
            entry.amount,
            entry.balance_after,
            entry.used_after,
            &entry.ref_id,
            &entry.prev_hash,
        );
        if entry.entry_hash != expected_hash {
            return Err("ERR_QUOTA_LEDGER_TAMPERED:entry_hash".to_string());
        }

        prev_hash = entry.entry_hash.clone();
        prev_ts = entry.ts_unix;
    }

    if ledger.next_seq != ledger.entries.len() as u64 {
        return Err("ERR_QUOTA_LEDGER_TAMPERED:next_seq".to_string());
    }
    if ledger.remaining != remaining
        || ledger.used_in_window != used
        || ledger.total_debited != total_debited
        || ledger.total_refunded != total_refunded
        || ledger.total_granted != total_granted
    {
        return Err("ERR_QUOTA_LEDGER_TAMPERED:summary_mismatch".to_string());
    }
    if ledger.seen_refs != replayed_refs {
        return Err("ERR_QUOTA_LEDGER_TAMPERED:seen_refs".to_string());
    }
    Ok(())
}

fn append_entry(
    ledger: &mut TenantQuotaLedger,
    ts_unix: u64,
    kind: QuotaEntryKind,
    amount: i128,
    ref_id: String,
) -> Result<QuotaEntry, String> {
    if ledger.entries.len() >= MAX_QUOTA_ENTRIES {
        return Err("ERR_QUOTA_LEDGER_FULL".to_string());
    }
    let prev_hash = ledger
        .entries
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());
    let seq = ledger.next_seq;
    let entry_hash = compute_entry_hash(
        &ledger.tenant_id,
        seq,
        ts_unix,
        kind,
        amount,
        ledger.remaining,
        ledger.used_in_window,
        &ref_id,
        &prev_hash,
    );
    let entry = QuotaEntry {
        seq,
        ts_unix,
        kind,
        amount,
        balance_after: ledger.remaining,
        used_after: ledger.used_in_window,
        ref_id,
        prev_hash,
        entry_hash,
    };
    ledger.entries.push(entry.clone());
    ledger.next_seq = ledger
        .next_seq
        .checked_add(1)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
    Ok(entry)
}

fn maybe_roll_window(ledger: &mut TenantQuotaLedger, now_unix: u64) -> Result<(), String> {
    if now_unix < ledger.window_start_unix {
        return Err("ERR_QUOTA_CLOCK_REGRESSION".to_string());
    }
    if let Some(last) = ledger.entries.last() {
        if now_unix < last.ts_unix {
            return Err("ERR_QUOTA_CLOCK_REGRESSION".to_string());
        }
    }
    let elapsed = now_unix.saturating_sub(ledger.window_start_unix);
    if elapsed >= ledger.policy.window_secs {
        let windows_passed = elapsed / ledger.policy.window_secs;
        let advance = windows_passed
            .checked_mul(ledger.policy.window_secs)
            .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
        let new_start = ledger
            .window_start_unix
            .checked_add(advance)
            .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
        ledger.window_start_unix = new_start;
        ledger.used_in_window = 0;
        ledger.remaining = ledger.policy.limit_units;
        append_entry(
            ledger,
            now_unix,
            QuotaEntryKind::WindowReset,
            0,
            format!("window_reset_{new_start}"),
        )?;
    }
    Ok(())
}

fn load_ledger_for_tenant(
    tenant_root: &Path,
    tenant: &TenantId,
) -> Result<TenantQuotaLedger, String> {
    let p = tenant_root.join(QUOTA_LEDGER_FILE);
    let meta = fs::symlink_metadata(&p).map_err(|e| format!("ERR_QUOTA_NOT_INITIALIZED:{e}"))?;
    if !meta.file_type().is_file() {
        return Err("ERR_QUOTA_LEDGER_NOT_REGULAR_FILE".to_string());
    }
    if meta.len() > MAX_LEDGER_FILE_BYTES {
        return Err("ERR_QUOTA_LEDGER_TOO_LARGE".to_string());
    }
    let raw = fs::read_to_string(&p).map_err(|e| format!("ERR_QUOTA_READ:{e}"))?;
    let ledger: TenantQuotaLedger =
        serde_json::from_str(&raw).map_err(|e| format!("ERR_QUOTA_PARSE:{e}"))?;
    if &ledger.tenant_id != tenant {
        return Err("ERR_QUOTA_TENANT_MISMATCH".to_string());
    }
    verify_tenant_quota_ledger(&ledger)?;
    Ok(ledger)
}

fn save_ledger_for_tenant(tenant_root: &Path, ledger: &TenantQuotaLedger) -> Result<(), String> {
    let raw = serde_json::to_string_pretty(ledger).map_err(|e| e.to_string())? + "\n";
    if raw.len() as u64 > MAX_LEDGER_FILE_BYTES {
        return Err("ERR_QUOTA_LEDGER_TOO_LARGE".to_string());
    }
    write_atomic(&tenant_root.join(QUOTA_LEDGER_FILE), raw.as_bytes(), 0o600)
}

fn receipt_from_entry(ledger: &TenantQuotaLedger, entry: &QuotaEntry) -> QuotaReceipt {
    QuotaReceipt {
        tenant_id: ledger.tenant_id.clone(),
        ref_id: entry.ref_id.clone(),
        kind: entry.kind,
        amount: entry.amount,
        remaining_after: entry.balance_after,
        used_in_window: entry.used_after,
        window_start_unix: ledger.window_start_unix,
        seq: entry.seq,
        entry_hash: entry.entry_hash.clone(),
    }
}

/// Initialize a new quota ledger inside `tenant`'s isolated namespace.
pub fn init_tenant_quota(
    state_dir: &Path,
    tenant: &TenantId,
    policy: TenantQuotaPolicy,
    now_unix: u64,
) -> Result<TenantQuotaLedger, String> {
    policy.validate()?;
    let tenant_root = validated_tenant_root(state_dir, tenant)?;
    let _lock = lock_state(&tenant_root)?;
    let ledger_path = tenant_root.join(QUOTA_LEDGER_FILE);
    if ledger_path.exists() {
        return Err(format!("ERR_QUOTA_ALREADY_INITIALIZED:{tenant}"));
    }
    let ledger = TenantQuotaLedger {
        tenant_id: tenant.clone(),
        policy,
        window_start_unix: now_unix,
        used_in_window: 0,
        remaining: policy.limit_units,
        total_debited: 0,
        total_refunded: 0,
        total_granted: 0,
        next_seq: 0,
        entries: Vec::new(),
        seen_refs: BTreeSet::new(),
    };
    save_ledger_for_tenant(&tenant_root, &ledger)?;
    Ok(ledger)
}

/// Read and integrity-verify a tenant's quota ledger.
pub fn get_tenant_quota(state_dir: &Path, tenant: &TenantId) -> Result<TenantQuotaLedger, String> {
    let tenant_root = validated_tenant_root(state_dir, tenant)?;
    load_ledger_for_tenant(&tenant_root, tenant)
}

/// Deterministically debit `amount` (`i128`) from `tenant`'s current window budget.
pub fn debit_tenant_quota(
    state_dir: &Path,
    tenant: &TenantId,
    ref_id: &str,
    amount: i128,
    now_unix: u64,
) -> Result<QuotaReceipt, String> {
    valid_id(ref_id)?;
    if amount < 0 {
        return Err("ERR_QUOTA_NEGATIVE_AMOUNT".to_string());
    }
    let tenant_root = validated_tenant_root(state_dir, tenant)?;
    let _lock = lock_state(&tenant_root)?;
    let mut ledger = load_ledger_for_tenant(&tenant_root, tenant)?;
    maybe_roll_window(&mut ledger, now_unix)?;
    if ledger.seen_refs.contains(ref_id) {
        return Err(format!("ERR_QUOTA_DUPLICATE_REF:{ref_id}"));
    }
    if amount > ledger.policy.max_single_debit {
        return Err("ERR_QUOTA_SINGLE_DEBIT_EXCEEDED".to_string());
    }
    let new_remaining = ledger
        .remaining
        .checked_sub(amount)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
    if new_remaining < 0 {
        return Err("ERR_QUOTA_EXCEEDED".to_string());
    }
    let new_used = ledger
        .used_in_window
        .checked_add(amount)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
    let new_total = ledger
        .total_debited
        .checked_add(amount)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;

    ledger.remaining = new_remaining;
    ledger.used_in_window = new_used;
    ledger.total_debited = new_total;
    ledger.seen_refs.insert(ref_id.to_string());
    let entry = append_entry(
        &mut ledger,
        now_unix,
        QuotaEntryKind::Debit,
        amount,
        ref_id.to_string(),
    )?;
    save_ledger_for_tenant(&tenant_root, &ledger)?;
    Ok(receipt_from_entry(&ledger, &entry))
}

/// Deterministically grant additional `i128` top-up units to `tenant`'s current window.
pub fn grant_tenant_quota(
    state_dir: &Path,
    tenant: &TenantId,
    ref_id: &str,
    amount: i128,
    now_unix: u64,
) -> Result<QuotaReceipt, String> {
    valid_id(ref_id)?;
    if amount < 0 {
        return Err("ERR_QUOTA_NEGATIVE_AMOUNT".to_string());
    }
    let tenant_root = validated_tenant_root(state_dir, tenant)?;
    let _lock = lock_state(&tenant_root)?;
    let mut ledger = load_ledger_for_tenant(&tenant_root, tenant)?;
    maybe_roll_window(&mut ledger, now_unix)?;
    if ledger.seen_refs.contains(ref_id) {
        return Err(format!("ERR_QUOTA_DUPLICATE_REF:{ref_id}"));
    }
    let new_remaining = ledger
        .remaining
        .checked_add(amount)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
    let new_total = ledger
        .total_granted
        .checked_add(amount)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;

    ledger.remaining = new_remaining;
    ledger.total_granted = new_total;
    ledger.seen_refs.insert(ref_id.to_string());
    let entry = append_entry(
        &mut ledger,
        now_unix,
        QuotaEntryKind::Grant,
        amount,
        ref_id.to_string(),
    )?;
    save_ledger_for_tenant(&tenant_root, &ledger)?;
    Ok(receipt_from_entry(&ledger, &entry))
}

/// Deterministically refund `amount` (`i128`) into `tenant`'s current window usage.
///
/// Refunds cannot exceed `used_in_window` or net cumulative debits.
pub fn refund_tenant_quota(
    state_dir: &Path,
    tenant: &TenantId,
    ref_id: &str,
    amount: i128,
    now_unix: u64,
) -> Result<QuotaReceipt, String> {
    valid_id(ref_id)?;
    if amount < 0 {
        return Err("ERR_QUOTA_NEGATIVE_AMOUNT".to_string());
    }
    let tenant_root = validated_tenant_root(state_dir, tenant)?;
    let _lock = lock_state(&tenant_root)?;
    let mut ledger = load_ledger_for_tenant(&tenant_root, tenant)?;
    maybe_roll_window(&mut ledger, now_unix)?;
    if ledger.seen_refs.contains(ref_id) {
        return Err(format!("ERR_QUOTA_DUPLICATE_REF:{ref_id}"));
    }
    let net_debited = ledger
        .total_debited
        .checked_sub(ledger.total_refunded)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
    if amount > net_debited {
        return Err("ERR_QUOTA_REFUND_EXCEEDS_DEBITED".to_string());
    }
    let new_used = ledger
        .used_in_window
        .checked_sub(amount)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
    if new_used < 0 {
        return Err("ERR_QUOTA_REFUND_EXCEEDS_USED".to_string());
    }
    let new_remaining = ledger
        .remaining
        .checked_add(amount)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;
    let new_total = ledger
        .total_refunded
        .checked_add(amount)
        .ok_or_else(|| "ERR_QUOTA_OVERFLOW".to_string())?;

    ledger.used_in_window = new_used;
    ledger.remaining = new_remaining;
    ledger.total_refunded = new_total;
    ledger.seen_refs.insert(ref_id.to_string());
    let entry = append_entry(
        &mut ledger,
        now_unix,
        QuotaEntryKind::Refund,
        amount,
        ref_id.to_string(),
    )?;
    save_ledger_for_tenant(&tenant_root, &ledger)?;
    Ok(receipt_from_entry(&ledger, &entry))
}

/// Debit `cost_units` before forging a contract in `tenant`'s namespace, automatically
/// refunding on failure so failed compilations/tests do not consume quota.
#[allow(clippy::too_many_arguments)]
pub fn forge_contract_for_tenant_with_quota(
    state_dir: &Path,
    tenant: &TenantId,
    contract_id: &str,
    artifact_id: &str,
    implementation_rs: &str,
    charge_ref: &str,
    cost_units: i128,
    now_unix: u64,
) -> Result<(SpitfireManifest, QuotaReceipt), String> {
    let debit = debit_tenant_quota(state_dir, tenant, charge_ref, cost_units, now_unix)?;
    match forge_contract_for_tenant(state_dir, tenant, contract_id, artifact_id, implementation_rs) {
        Ok(manifest) => Ok((manifest, debit)),
        Err(forge_err) => {
            let refund_ref = format!("rf_{}", &sha256_hex(charge_ref.as_bytes())[..16]);
            if let Err(refund_err) =
                refund_tenant_quota(state_dir, tenant, &refund_ref, cost_units, now_unix)
            {
                return Err(format!("{forge_err}|REFUND_FAILED:{refund_err}"));
            }
            Err(forge_err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(1);

    fn tmp_dir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "spitfire-tenant-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn tenant_id_and_contract_key_reject_traversal_and_invalid_chars() {
        for bad in [
            "",
            "a",
            "../etc",
            "a/b",
            "a\\b",
            "-lead",
            "_lead",
            "has space",
            "dot.name",
            "null\0byte",
        ] {
            assert!(TenantId::new(bad).is_err(), "expected reject for {bad:?}");
        }
        let too_long = "t".repeat(65);
        assert!(TenantId::new(too_long).is_err());

        let t = TenantId::new("acme_corp-01").unwrap();
        assert_eq!(t.as_str(), "acme_corp-01");
        assert_eq!(t.to_string(), "acme_corp-01");

        // Serde deserialization must enforce TenantId validation
        let bad_json: Result<TenantId, _> = serde_json::from_str(r#""../escape""#);
        assert!(bad_json.is_err());

        let key = TenantContractKey::parse("acme_corp-01:quota_v1").unwrap();
        assert_eq!(key.tenant_id, t);
        assert_eq!(key.contract_id, "quota_v1");
        assert_eq!(key.to_string(), "acme_corp-01:quota_v1");
        assert!(TenantContractKey::parse("no_colon").is_err());
        assert!(TenantContractKey::parse("a1:b2:c3").is_err());
        assert!(TenantContractKey::parse("../bad:ok_1").is_err());
    }

    #[test]
    fn tenant_contract_namespaces_isolate_same_contract_id_and_forging() {
        let d = tmp_dir("ns");
        let tenant_a = TenantId::new("tenant_alpha").unwrap();
        let tenant_b = TenantId::new("tenant_beta").unwrap();

        let tests_a = r#"
use calc_mod::compute;
#[test]
fn t_a() { assert_eq!(compute(3), 6); }
"#;
        let tests_b = r#"
use calc_mod::compute;
#[test]
fn t_b() { assert_eq!(compute(3), 9); }
"#;

        // Same contract_id locked independently in both namespaces
        let va = lock_contract_for_tenant(
            &d,
            &tenant_a,
            "shared_name",
            "calc_mod",
            "Double input",
            "pub fn compute(_x: i32) -> i32 { 0 }",
            tests_a,
        )
        .unwrap();
        let vb = lock_contract_for_tenant(
            &d,
            &tenant_b,
            "shared_name",
            "calc_mod",
            "Triple input",
            "pub fn compute(_x: i32) -> i32 { 0 }",
            tests_b,
        )
        .unwrap();
        assert_ne!(va.tests_sha256, vb.tests_sha256);

        // Tenant listing is strictly scoped
        assert_eq!(list_contracts_for_tenant(&d, &tenant_a).unwrap().len(), 1);
        assert_eq!(list_contracts_for_tenant(&d, &tenant_b).unwrap().len(), 1);
        let tenants = list_tenants(&d).unwrap();
        assert_eq!(tenants, vec![tenant_a.clone(), tenant_b.clone()]);

        let view_a = get_contract_view_for_tenant(&d, &tenant_a, "shared_name").unwrap();
        let view_b = get_contract_view_for_tenant(&d, &tenant_b, "shared_name").unwrap();
        assert_eq!(view_a.brief, "Double input");
        assert_eq!(view_b.brief, "Triple input");

        // Implementation for A passes A's contract and fails B's contract
        let impl_double = "pub fn compute(x: i32) -> i32 { x * 2 }";
        let manifest_a =
            forge_contract_for_tenant(&d, &tenant_a, "shared_name", "art_a1", impl_double).unwrap();
        assert_eq!(manifest_a.status, "STAGED_AWAITING_OWNER");
        assert!(
            forge_contract_for_tenant(&d, &tenant_b, "shared_name", "art_b1", impl_double)
                .unwrap_err()
                .contains("ERR_SANDBOX_TESTS_FAILED")
        );

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tenant_namespace_rejects_symlink_escape() {
        let d = tmp_dir("symlink");
        let outside = tmp_dir("outside");
        let tenants_root = d.join(TENANTS_DIR_NAME);
        fs::create_dir_all(&tenants_root).unwrap();
        std::os::unix::fs::symlink(&outside, tenants_root.join("evil_tenant")).unwrap();

        let evil = TenantId::new("evil_tenant").unwrap();
        let err = list_contracts_for_tenant(&d, &evil).unwrap_err();
        assert!(err.contains("ERR_TENANT_PATH_NOT_DIR"), "got: {err}");

        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn deterministic_i128_quota_debit_grant_refund_window_reset_and_tamper_detection() {
        let d = tmp_dir("quota");
        let t = TenantId::new("fin_tenant").unwrap();
        let policy = TenantQuotaPolicy {
            limit_units: 1_000_000,
            window_secs: 3_600,
            max_single_debit: 600_000,
        };
        let init = init_tenant_quota(&d, &t, policy, 10_000).unwrap();
        assert_eq!(init.remaining, 1_000_000);
        assert_eq!(init.used_in_window, 0);

        // Double init rejected
        assert!(init_tenant_quota(&d, &t, policy, 10_000)
            .unwrap_err()
            .contains("ERR_QUOTA_ALREADY_INITIALIZED"));

        // Debit 450_000
        let r1 = debit_tenant_quota(&d, &t, "req_1", 450_000, 10_010).unwrap();
        assert_eq!(r1.remaining_after, 550_000);
        assert_eq!(r1.used_in_window, 450_000);

        // Duplicate ref rejected (idempotency guard)
        assert!(debit_tenant_quota(&d, &t, "req_1", 10, 10_020)
            .unwrap_err()
            .contains("ERR_QUOTA_DUPLICATE_REF"));

        // Negative amount rejected
        assert!(debit_tenant_quota(&d, &t, "req_neg", -1, 10_020)
            .unwrap_err()
            .contains("ERR_QUOTA_NEGATIVE_AMOUNT"));

        // Exceeds max_single_debit rejected
        assert!(debit_tenant_quota(&d, &t, "req_big", 600_001, 10_020)
            .unwrap_err()
            .contains("ERR_QUOTA_SINGLE_DEBIT_EXCEEDED"));

        // Exceeds remaining balance rejected
        assert!(debit_tenant_quota(&d, &t, "req_over", 550_001, 10_020)
            .unwrap_err()
            .contains("ERR_QUOTA_EXCEEDED"));

        // Refund 150_000 restores balance and reduces used_in_window
        let r2 = refund_tenant_quota(&d, &t, "ref_1", 150_000, 10_030).unwrap();
        assert_eq!(r2.remaining_after, 700_000);
        assert_eq!(r2.used_in_window, 300_000);

        // Cannot refund more than used_in_window
        assert!(refund_tenant_quota(&d, &t, "ref_too_big", 300_001, 10_035)
            .unwrap_err()
            .contains("ERR_QUOTA_REFUND_EXCEEDS_DEBITED"));

        // Grant top-up credits
        let r3 = grant_tenant_quota(&d, &t, "grant_1", 250_000, 10_040).unwrap();
        assert_eq!(r3.remaining_after, 950_000);
        assert_eq!(r3.used_in_window, 300_000);

        // Clock regression rejected
        assert!(debit_tenant_quota(&d, &t, "req_back", 1, 10_039)
            .unwrap_err()
            .contains("ERR_QUOTA_CLOCK_REGRESSION"));

        // Roll forward by 2 windows -> deterministic reset to limit_units
        let r4 = debit_tenant_quota(&d, &t, "req_win2", 100_000, 10_000 + 2 * 3_600 + 5).unwrap();
        assert_eq!(r4.window_start_unix, 10_000 + 2 * 3_600);
        assert_eq!(r4.remaining_after, 900_000);
        assert_eq!(r4.used_in_window, 100_000);

        // Cannot refund more than current window's used_in_window even though total_debited is higher
        assert!(refund_tenant_quota(&d, &t, "ref_cross_win", 100_001, 10_000 + 2 * 3_600 + 6)
            .unwrap_err()
            .contains("ERR_QUOTA_REFUND_EXCEEDS_USED"));

        // Ledger integrity check passes
        let ledger = get_tenant_quota(&d, &t).unwrap();
        verify_tenant_quota_ledger(&ledger).unwrap();
        assert_eq!(ledger.total_debited, 550_000);
        assert_eq!(ledger.total_refunded, 150_000);
        assert_eq!(ledger.total_granted, 250_000);

        // Tampering with persisted ledger fails closed
        let mut tampered = ledger.clone();
        tampered.remaining += 1;
        let path = t.quota_ledger_path(&d);
        fs::write(&path, serde_json::to_string_pretty(&tampered).unwrap()).unwrap();
        assert!(get_tenant_quota(&d, &t)
            .unwrap_err()
            .contains("ERR_QUOTA_LEDGER_TAMPERED"));

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn i128_large_values_overflow_protection_and_bps_fee_math() {
        let d = tmp_dir("i128");
        let t = TenantId::new("big_tenant").unwrap();
        let big = i128::MAX - 10;
        let policy = TenantQuotaPolicy {
            limit_units: big,
            window_secs: 60,
            max_single_debit: big,
        };
        init_tenant_quota(&d, &t, policy, 1_000).unwrap();

        // Grant that would overflow i128 returns ERR_QUOTA_OVERFLOW cleanly without panicking
        assert_eq!(
            grant_tenant_quota(&d, &t, "g_ovf", 11, 1_001).unwrap_err(),
            "ERR_QUOTA_OVERFLOW"
        );
        // Exact boundary grant succeeds
        let ok = grant_tenant_quota(&d, &t, "g_exact", 10, 1_002).unwrap();
        assert_eq!(ok.remaining_after, i128::MAX);

        // Exact integer bps math (250 bps = 2.50%)
        assert_eq!(compute_fee_bps_i128(10_000, 250).unwrap(), (250, 10_250));
        assert_eq!(compute_fee_bps_i128(99, 250).unwrap(), (2, 101));
        assert_eq!(compute_fee_bps_i128(0, 10_000).unwrap(), (0, 0));
        assert!(compute_fee_bps_i128(-1, 100).is_err());
        assert!(compute_fee_bps_i128(100, -1).is_err());
        assert!(compute_fee_bps_i128(100, 100_001).is_err());
        assert_eq!(
            compute_fee_bps_i128(i128::MAX, 10_000).unwrap_err(),
            "ERR_QUOTA_OVERFLOW"
        );

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn quota_gated_forge_charges_on_success_and_auto_refunds_on_failure() {
        let d = tmp_dir("forge-quota");
        let t = TenantId::new("gated_tenant").unwrap();
        let policy = TenantQuotaPolicy {
            limit_units: 1_000,
            window_secs: 3_600,
            max_single_debit: 1_000,
        };
        init_tenant_quota(&d, &t, policy, 5_000).unwrap();
        lock_contract_for_tenant(
            &d,
            &t,
            "add_v1",
            "add_mod",
            "Add two i64 values",
            "pub fn add(_a: i64, _b: i64) -> i64 { 0 }",
            "use add_mod::add;\n#[test]\nfn t() { assert_eq!(add(2, 5), 7); }\n",
        )
        .unwrap();

        // Failing impl debits then auto-refunds -> net remaining stays 1_000
        let err = forge_contract_for_tenant_with_quota(
            &d,
            &t,
            "add_v1",
            "bad_try",
            "pub fn add(a: i64, _b: i64) -> i64 { a }",
            "chg_fail_1",
            400,
            5_010,
        )
        .unwrap_err();
        assert!(err.contains("ERR_SANDBOX_TESTS_FAILED"));
        let after_fail = get_tenant_quota(&d, &t).unwrap();
        assert_eq!(after_fail.remaining, 1_000);
        assert_eq!(after_fail.used_in_window, 0);
        assert_eq!(after_fail.total_debited, 400);
        assert_eq!(after_fail.total_refunded, 400);

        // Passing impl consumes exact cost
        let (manifest, receipt) = forge_contract_for_tenant_with_quota(
            &d,
            &t,
            "add_v1",
            "good_try",
            "pub fn add(a: i64, b: i64) -> i64 { a + b }",
            "chg_ok_1",
            400,
            5_020,
        )
        .unwrap();
        assert_eq!(manifest.status, "STAGED_AWAITING_OWNER");
        assert_eq!(receipt.remaining_after, 600);

        // Insufficient quota blocks forge before sandbox execution
        let err_budget = forge_contract_for_tenant_with_quota(
            &d,
            &t,
            "add_v1",
            "over_budget",
            "pub fn add(a: i64, b: i64) -> i64 { a + b }",
            "chg_over",
            601,
            5_030,
        )
        .unwrap_err();
        assert_eq!(err_budget, "ERR_QUOTA_EXCEEDED");

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn quota_policy_validation_and_separate_tenant_ledgers_are_isolated() {
        let d = tmp_dir("iso");
        let ta = TenantId::new("org_one").unwrap();
        let tb = TenantId::new("org_two").unwrap();
        let p = TenantQuotaPolicy {
            limit_units: 500,
            window_secs: 100,
            max_single_debit: 500,
        };
        assert!(init_tenant_quota(
            &d,
            &ta,
            TenantQuotaPolicy {
                limit_units: -1,
                window_secs: 100,
                max_single_debit: 0
            },
            1
        )
        .is_err());
        assert!(init_tenant_quota(
            &d,
            &ta,
            TenantQuotaPolicy {
                limit_units: 10,
                window_secs: 0,
                max_single_debit: 10
            },
            1
        )
        .is_err());
        assert!(init_tenant_quota(
            &d,
            &ta,
            TenantQuotaPolicy {
                limit_units: 10,
                window_secs: 10,
                max_single_debit: 11
            },
            1
        )
        .is_err());

        init_tenant_quota(&d, &ta, p, 100).unwrap();
        init_tenant_quota(&d, &tb, p, 100).unwrap();
        debit_tenant_quota(&d, &ta, "same_ref", 500, 101).unwrap();

        // Exhausting org_one must not affect org_two or its ref_id namespace
        assert_eq!(
            debit_tenant_quota(&d, &ta, "next_one", 1, 102).unwrap_err(),
            "ERR_QUOTA_EXCEEDED"
        );
        let rb = debit_tenant_quota(&d, &tb, "same_ref", 200, 102).unwrap();
        assert_eq!(rb.remaining_after, 300);

        let _ = fs::remove_dir_all(&d);
    }
}
