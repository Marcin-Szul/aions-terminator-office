// SPDX-License-Identifier: MIT

use crate::sandbox::{
    fire_and_stage, lock_state, verify_artifact_in_bwrap, write_atomic, SpitfireManifest,
};
use crate::{generate_from_spec, sha256_hex, unix_now, valid_id, valid_ident, ChamberKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const SUBSCRIPTION_PRICE_GBP_PENCE: u64 = 2000;
pub const BASIC_DAU_THRESHOLD: u64 = 100;
pub const PRO_DAU_THRESHOLD: u64 = 300;
pub const MIN_GITHUB_AGE_DAYS: u32 = 180;
pub const PAID_SUBSCRIBER_WEIGHT: u64 = 5;
const MAX_MATRIX_JSON_BYTES: usize = 65_536;
const MAX_TEMPLATE_DEPTH: usize = 16;
pub const MAX_COMMUNITY_MATRICES: usize = 256;
const MAX_MATRICES_DIR_ENTRIES: usize = 1024;
pub const MAX_TOTAL_MATRICES_BYTES: u64 = 4 * 1024 * 1024;
const COARSE_TICK_SEAL_NS: u128 = 100_000_000;

#[cfg(test)]
static DISK_FILE_READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

const STARTER_MATRIX_JSONS: &[&str] = &[
    include_str!("../matrices/uk_vat_invoice.matrix.json"),
    include_str!("../matrices/saas_subscription_quote.matrix.json"),
    include_str!("../matrices/docker_compose_env_guard.matrix.json"),
    include_str!("../matrices/k8s_pod_quota_contract.matrix.json"),
    include_str!("../matrices/freelance_escrow_milestone.matrix.json"),
    include_str!("../matrices/pull_request_qc_gate.matrix.json"),
    include_str!("../matrices/incident_sla_lifecycle.matrix.json"),
    include_str!("../matrices/uk_council_case_tracker.matrix.json"),
    include_str!("../matrices/github_rest_readonly.matrix.json"),
    include_str!("../matrices/stripe_billing_readonly.matrix.json"),
    include_str!("../matrices/cloudflare_zone_readonly.matrix.json"),
    include_str!("../matrices/systemd_env_inspector.matrix.json"),
    include_str!("../matrices/ai_agent_tool_gate.matrix.json"),
    include_str!("../matrices/multi_tenant_token_quota.matrix.json"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatrixAccessTier {
    FreeStarter,
    ArmoryPro,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MatrixParamDef {
    Int {
        min: i64,
        max: i64,
        default: i64,
        description: String,
    },
    Ident {
        default: String,
        description: String,
    },
    Enum {
        allowed: BTreeSet<String>,
        default: String,
        description: String,
    },
    HttpsUrl {
        default: String,
        description: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpitfireMatrix {
    pub matrix_id: String,
    pub version: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub author: String,
    pub license: String,
    pub source_attribution: String,
    pub tier: MatrixAccessTier,
    pub chamber: ChamberKind,
    #[serde(default)]
    pub params: BTreeMap<String, MatrixParamDef>,
    pub spec_template: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatrixSummary {
    pub matrix_id: String,
    pub version: String,
    pub title: String,
    pub category: String,
    pub author: String,
    pub license: String,
    pub tier: MatrixAccessTier,
    pub chamber: ChamberKind,
    pub param_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatrixInstallReceipt {
    pub matrix_id: String,
    pub version: String,
    pub author: String,
    pub tier: MatrixAccessTier,
    pub matrix_sha256: String,
    pub blueprint_sha256: String,
    pub verified_source_sha256: String,
    pub tests_passed: usize,
    pub verify_duration_ms: u128,
    pub installed_ts_unix: u64,
}

fn parse_semver(v: &str) -> Result<(u64, u64, u64), String> {
    let parts: Vec<&str> = v.trim().split('.').collect();
    if parts.len() != 3 {
        return Err(format!("ERR_MATRIX_BAD_SEMVER:{v}"));
    }
    let maj = parts[0].parse::<u64>().map_err(|_| format!("ERR_MATRIX_BAD_SEMVER:{v}"))?;
    let min = parts[1].parse::<u64>().map_err(|_| format!("ERR_MATRIX_BAD_SEMVER:{v}"))?;
    let pat = parts[2].parse::<u64>().map_err(|_| format!("ERR_MATRIX_BAD_SEMVER:{v}"))?;
    Ok((maj, min, pat))
}

fn valid_https_url(url: &str) -> bool {
    url.starts_with("https://")
        && url.len() > 10
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn collect_template_refs(
    val: &Value,
    depth: usize,
    refs: &mut BTreeSet<String>,
    saw_artifact_id: &mut bool,
) -> Result<(), String> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Err("ERR_MATRIX_TEMPLATE_TOO_DEEP".to_string());
    }
    match val {
        Value::String(s) => {
            if s == "$artifact_id" {
                *saw_artifact_id = true;
            } else if let Some(name) = s.strip_prefix("$param:") {
                valid_ident(name).map_err(|_| format!("ERR_MATRIX_BAD_PARAM_REF:{name}"))?;
                refs.insert(name.to_string());
            } else if s.contains("$param:") {
                return Err(format!("ERR_MATRIX_INLINE_PARAM_NOT_ALLOWED:{s}"));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_template_refs(item, depth + 1, refs, saw_artifact_id)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_template_refs(v, depth + 1, refs, saw_artifact_id)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_param_value(name: &str, def: &MatrixParamDef, val: &Value) -> Result<Value, String> {
    match def {
        MatrixParamDef::Int { min, max, .. } => {
            let n = val.as_i64().ok_or_else(|| format!("ERR_PARAM_TYPE_INT:{name}"))?;
            if !(*min..=*max).contains(&n) {
                return Err(format!("ERR_PARAM_RANGE:{name}"));
            }
            Ok(Value::from(n))
        }
        MatrixParamDef::Ident { .. } => {
            let s = val.as_str().ok_or_else(|| format!("ERR_PARAM_TYPE_STRING:{name}"))?;
            valid_ident(s).map_err(|_| format!("ERR_PARAM_BAD_IDENT:{name}"))?;
            Ok(Value::from(s))
        }
        MatrixParamDef::Enum { allowed, .. } => {
            let s = val.as_str().ok_or_else(|| format!("ERR_PARAM_TYPE_STRING:{name}"))?;
            if !allowed.contains(s) {
                return Err(format!("ERR_PARAM_BAD_ENUM:{name}"));
            }
            Ok(Value::from(s))
        }
        MatrixParamDef::HttpsUrl { .. } => {
            let s = val.as_str().ok_or_else(|| format!("ERR_PARAM_TYPE_STRING:{name}"))?;
            if !valid_https_url(s) {
                return Err(format!("ERR_PARAM_BAD_HTTPS_URL:{name}"));
            }
            Ok(Value::from(s))
        }
    }
}

pub fn validate_matrix_definition(matrix: &SpitfireMatrix) -> Result<String, String> {
    valid_id(&matrix.matrix_id)?;
    valid_id(&matrix.author)?;
    parse_semver(&matrix.version)?;
    if matrix.title.trim().is_empty() || matrix.description.trim().is_empty() {
        return Err("ERR_MATRIX_EMPTY_META".to_string());
    }
    let allowed_cats = ["finance", "devops", "workflows", "ops", "civic", "apis", "security", "governance"];
    if !allowed_cats.contains(&matrix.category.as_str()) {
        return Err(format!("ERR_MATRIX_BAD_CATEGORY:{}", matrix.category));
    }
    let allowed_licenses = ["MIT", "Apache-2.0", "BSD-3-Clause"];
    if !allowed_licenses.contains(&matrix.license.as_str()) {
        return Err(format!("ERR_MATRIX_BAD_LICENSE:{}", matrix.license));
    }

    for (pname, pdef) in &matrix.params {
        valid_ident(pname)?;
        match pdef {
            MatrixParamDef::Int { min, max, default, .. } => {
                if min > max || !(min..=max).contains(&default) {
                    return Err(format!("ERR_MATRIX_BAD_INT_DEFAULT:{pname}"));
                }
            }
            MatrixParamDef::Ident { default, .. } => {
                valid_ident(default).map_err(|_| format!("ERR_MATRIX_BAD_IDENT_DEFAULT:{pname}"))?;
            }
            MatrixParamDef::Enum { allowed, default, .. } => {
                if allowed.is_empty() || !allowed.contains(default) {
                    return Err(format!("ERR_MATRIX_BAD_ENUM_DEFAULT:{pname}"));
                }
            }
            MatrixParamDef::HttpsUrl { default, .. } => {
                if !valid_https_url(default) {
                    return Err(format!("ERR_MATRIX_BAD_URL_DEFAULT:{pname}"));
                }
            }
        }
    }

    let mut refs = BTreeSet::new();
    let mut saw_artifact_id = false;
    collect_template_refs(&matrix.spec_template, 0, &mut refs, &mut saw_artifact_id)?;
    if !saw_artifact_id {
        return Err("ERR_MATRIX_MISSING_ARTIFACT_ID_PLACEHOLDER".to_string());
    }
    for r in &refs {
        if !matrix.params.contains_key(r) {
            return Err(format!("ERR_MATRIX_UNDECLARED_PARAM:{r}"));
        }
    }
    for k in matrix.params.keys() {
        if !refs.contains(k) {
            return Err(format!("ERR_MATRIX_UNUSED_PARAM:{k}"));
        }
    }

    let canonical_tpl = serde_json::to_string(&matrix.spec_template).map_err(|e| e.to_string())?;
    Ok(sha256_hex(
        format!("{}:{}", matrix.chamber.as_str(), canonical_tpl).as_bytes(),
    ))
}

fn substitute_value(
    val: &Value,
    depth: usize,
    artifact_id: &str,
    resolved: &BTreeMap<String, Value>,
) -> Result<Value, String> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Err("ERR_MATRIX_TEMPLATE_TOO_DEEP".to_string());
    }
    match val {
        Value::String(s) => {
            if s == "$artifact_id" {
                Ok(Value::from(artifact_id))
            } else if let Some(name) = s.strip_prefix("$param:") {
                resolved
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("ERR_MATRIX_UNRESOLVED_PARAM:{name}"))
            } else {
                Ok(Value::String(s.clone()))
            }
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(substitute_value(item, depth + 1, artifact_id, resolved)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), substitute_value(v, depth + 1, artifact_id, resolved)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

pub fn render_matrix_spec(
    matrix: &SpitfireMatrix,
    artifact_id: &str,
    user_params: &BTreeMap<String, Value>,
) -> Result<String, String> {
    valid_id(artifact_id)?;
    for k in user_params.keys() {
        if !matrix.params.contains_key(k) {
            return Err(format!("ERR_MATRIX_UNKNOWN_PARAM:{k}"));
        }
    }
    let mut resolved = BTreeMap::new();
    for (name, def) in &matrix.params {
        let v = if let Some(provided) = user_params.get(name) {
            validate_param_value(name, def, provided)?
        } else {
            match def {
                MatrixParamDef::Int { default, .. } => Value::from(*default),
                MatrixParamDef::Ident { default, .. } => Value::from(default.as_str()),
                MatrixParamDef::Enum { default, .. } => Value::from(default.as_str()),
                MatrixParamDef::HttpsUrl { default, .. } => Value::from(default.as_str()),
            }
        };
        resolved.insert(name.clone(), v);
    }
    let spec_val = substitute_value(&matrix.spec_template, 0, artifact_id, &resolved)?;
    serde_json::to_string(&spec_val).map_err(|e| e.to_string())
}

pub fn starter_matrices() -> Result<Vec<SpitfireMatrix>, String> {
    let mut out = Vec::with_capacity(STARTER_MATRIX_JSONS.len());
    for raw in STARTER_MATRIX_JSONS {
        let m: SpitfireMatrix =
            serde_json::from_str(raw).map_err(|e| format!("ERR_STARTER_MATRIX_PARSE:{e}"))?;
        validate_matrix_definition(&m)?;
        out.push(m);
    }
    Ok(out)
}

fn official_matrix_ids() -> Result<BTreeSet<String>, String> {
    Ok(starter_matrices()?
        .into_iter()
        .map(|m| m.matrix_id)
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileMetaStamp {
    fname: String,
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

#[derive(Debug, Clone)]
struct CachedCatalog {
    stamps: Vec<FileMetaStamp>,
    file_shas: BTreeMap<String, String>,
    all_sealed_steady: bool,
    matrices: Vec<SpitfireMatrix>,
}

static CATALOG_RAM_CACHE: OnceLock<RwLock<BTreeMap<PathBuf, CachedCatalog>>> = OnceLock::new();

fn check_deadline(deadline: Option<Instant>) -> Result<(), String> {
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Err("ERR_CATALOG_TIMEOUT".to_string());
    }
    Ok(())
}

fn ctime_nanos(m: &FileMetaStamp) -> i128 {
    (m.ctime as i128) * 1_000_000_000 + (m.ctime_nsec as i128)
}

fn now_epoch_nanos() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

fn scan_matrices_metadata(
    dir: &Path,
    deadline: Option<Instant>,
) -> Result<(Vec<(FileMetaStamp, PathBuf)>, bool), String> {
    if !dir.exists() {
        return Ok((Vec::new(), true));
    }
    let mut items: Vec<(FileMetaStamp, PathBuf)> = Vec::new();
    let mut total_entries: usize = 0;
    let mut total_bytes: u64 = 0;
    let entries = fs::read_dir(dir).map_err(|e| format!("ERR_READ_MATRICES_DIR:{e}"))?;
    for ent in entries.flatten() {
        check_deadline(deadline)?;
        total_entries += 1;
        if total_entries > MAX_MATRICES_DIR_ENTRIES {
            return Err("ERR_MATRICES_DIR_TOO_MANY_ENTRIES".to_string());
        }
        let p = ent.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
            continue;
        };
        if !fname.ends_with(".matrix.json") {
            continue;
        }
        let meta = fs::symlink_metadata(&p).map_err(|e| format!("ERR_MATRIX_STAT:{e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!("ERR_MATRIX_NOT_REGULAR_FILE:{}", p.display()));
        }
        if meta.len() > MAX_MATRIX_JSON_BYTES as u64 {
            return Err(format!("ERR_MATRIX_TOO_LARGE:{fname}"));
        }
        total_bytes = total_bytes.saturating_add(meta.len());
        if total_bytes > MAX_TOTAL_MATRICES_BYTES {
            return Err("ERR_MATRICES_TOTAL_BYTES_EXCEEDED".to_string());
        }
        if items.len() >= MAX_COMMUNITY_MATRICES + STARTER_MATRIX_JSONS.len() {
            return Err("ERR_MATRICES_COUNT_EXCEEDED".to_string());
        }
        items.push((
            FileMetaStamp {
                fname,
                dev: meta.dev(),
                ino: meta.ino(),
                len: meta.len(),
                mtime: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            },
            p,
        ));
    }
    items.sort_by(|a, b| a.0.fname.cmp(&b.0.fname));
    let now_ns = now_epoch_nanos();
    let all_sealed = items
        .iter()
        .all(|(m, _)| now_ns >= ctime_nanos(m) + (COARSE_TICK_SEAL_NS as i128));
    Ok((items, all_sealed))
}

pub fn load_catalog_until(
    state_dir: &Path,
    deadline: Option<Instant>,
) -> Result<Vec<SpitfireMatrix>, String> {
    check_deadline(deadline)?;
    let dir = state_dir.join("matrices");
    let cache_key = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    let (items, all_sealed) = scan_matrices_metadata(&dir, deadline)?;
    let stamps: Vec<FileMetaStamp> = items.iter().map(|(s, _)| s.clone()).collect();
    let cache = CATALOG_RAM_CACHE.get_or_init(|| RwLock::new(BTreeMap::new()));

    if all_sealed {
        if let Ok(guard) = cache.read() {
            if let Some(hit) = guard.get(&cache_key) {
                if hit.stamps == stamps && hit.all_sealed_steady {
                    return Ok(hit.matrices.clone());
                }
            }
        }
    }

    let mut file_shas: BTreeMap<String, String> = BTreeMap::new();
    let mut raw_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(items.len());
    for (st, p) in items {
        check_deadline(deadline)?;
        #[cfg(test)]
        DISK_FILE_READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let bytes = fs::read(&p).map_err(|e| format!("ERR_READ_MATRIX:{e}"))?;
        let sha = sha256_hex(&bytes);
        file_shas.insert(st.fname.clone(), sha);
        raw_files.push((st.fname, bytes));
    }

    if let Ok(mut guard) = cache.write() {
        if let Some(hit) = guard.get_mut(&cache_key) {
            if hit.stamps == stamps && hit.file_shas == file_shas {
                if all_sealed {
                    hit.all_sealed_steady = true;
                }
                return Ok(hit.matrices.clone());
            }
        }
    }

    let mut by_id: BTreeMap<String, SpitfireMatrix> = BTreeMap::new();
    let official_ids = official_matrix_ids()?;
    for m in starter_matrices()? {
        by_id.insert(m.matrix_id.clone(), m);
    }
    for (fname, bytes) in raw_files {
        check_deadline(deadline)?;
        let txt = std::str::from_utf8(&bytes).map_err(|e| format!("ERR_READ_MATRIX:{e}"))?;
        let m: SpitfireMatrix =
            serde_json::from_str(txt).map_err(|e| format!("ERR_PARSE_MATRIX:{e}"))?;
        let expected_name = format!("{}.matrix.json", m.matrix_id);
        if fname != expected_name {
            return Err(format!("ERR_MATRIX_FILENAME_ID_MISMATCH:{}", m.matrix_id));
        }
        if !official_ids.contains(&m.matrix_id) {
            validate_matrix_definition(&m)?;
            by_id.insert(m.matrix_id.clone(), m);
        }
    }
    let out: Vec<SpitfireMatrix> = by_id.into_values().collect();
    if let Ok(mut guard) = cache.write() {
        guard.insert(
            cache_key,
            CachedCatalog {
                stamps,
                file_shas,
                all_sealed_steady: all_sealed,
                matrices: out.clone(),
            },
        );
    }
    Ok(out)
}

pub fn load_catalog(state_dir: &Path) -> Result<Vec<SpitfireMatrix>, String> {
    load_catalog_until(state_dir, None)
}

pub fn summarize_catalog(state_dir: &Path) -> Result<Vec<MatrixSummary>, String> {
    Ok(load_catalog(state_dir)?
        .into_iter()
        .map(|m| MatrixSummary {
            matrix_id: m.matrix_id,
            version: m.version,
            title: m.title,
            category: m.category,
            author: m.author,
            license: m.license,
            tier: m.tier,
            chamber: m.chamber,
            param_names: m.params.keys().cloned().collect(),
        })
        .collect())
}

pub fn get_matrix(state_dir: &Path, matrix_id: &str) -> Result<SpitfireMatrix, String> {
    valid_id(matrix_id)?;
    load_catalog(state_dir)?
        .into_iter()
        .find(|m| m.matrix_id == matrix_id)
        .ok_or_else(|| format!("ERR_MATRIX_NOT_FOUND:{matrix_id}"))
}

pub fn seed_starter_matrices(state_dir: &Path) -> Result<usize, String> {
    let _lock = lock_state(state_dir)?;
    let dir = state_dir.join("matrices");
    let starters = starter_matrices()?;
    for (idx, m) in starters.iter().enumerate() {
        let raw = STARTER_MATRIX_JSONS[idx];
        write_atomic(&dir.join(format!("{}.matrix.json", m.matrix_id)), raw.as_bytes(), 0o600)?;
    }
    Ok(starters.len())
}

pub fn install_community_matrix(
    state_dir: &Path,
    raw_json: &str,
) -> Result<MatrixInstallReceipt, String> {
    if raw_json.len() > MAX_MATRIX_JSON_BYTES {
        return Err("ERR_MATRIX_TOO_LARGE".to_string());
    }
    let matrix: SpitfireMatrix =
        serde_json::from_str(raw_json).map_err(|e| format!("ERR_MATRIX_PARSE:{e}"))?;
    let blueprint_sha = validate_matrix_definition(&matrix)?;

    let _lock = lock_state(state_dir)?;
    let official = official_matrix_ids()?;
    if official.contains(&matrix.matrix_id) {
        return Err(format!("ERR_MATRIX_RESERVED_OFFICIAL_ID:{}", matrix.matrix_id));
    }

    let existing = load_catalog(state_dir)?;
    let community_count = existing.iter().filter(|m| !official.contains(&m.matrix_id)).count();
    let mut is_update = false;
    for ex in &existing {
        let ex_bp = validate_matrix_definition(ex)?;
        if ex.matrix_id == matrix.matrix_id {
            is_update = true;
            if ex.author != matrix.author {
                return Err(format!("ERR_MATRIX_AUTHOR_MISMATCH:{}", matrix.matrix_id));
            }
            if parse_semver(&matrix.version)? <= parse_semver(&ex.version)? {
                return Err(format!("ERR_MATRIX_VERSION_NOT_NEWER:{}", matrix.version));
            }
        } else if ex_bp == blueprint_sha {
            return Err(format!("ERR_MATRIX_DUPLICATE_BLUEPRINT:{}", ex.matrix_id));
        }
    }
    if !is_update && community_count >= MAX_COMMUNITY_MATRICES {
        return Err("ERR_MATRICES_COUNT_EXCEEDED".to_string());
    }

    let selftest_id = format!("selftest_{}", matrix.matrix_id);
    let selftest_id = if selftest_id.len() > 64 {
        selftest_id[..64].to_string()
    } else {
        selftest_id
    };
    let spec_json = render_matrix_spec(&matrix, &selftest_id, &BTreeMap::new())?;
    let art = generate_from_spec(matrix.chamber, &spec_json)?;
    let verdict = verify_artifact_in_bwrap(&art)?;

    let receipt = MatrixInstallReceipt {
        matrix_id: matrix.matrix_id.clone(),
        version: matrix.version.clone(),
        author: matrix.author.clone(),
        tier: matrix.tier,
        matrix_sha256: sha256_hex(raw_json.as_bytes()),
        blueprint_sha256: blueprint_sha,
        verified_source_sha256: sha256_hex(art.rust_source.as_bytes()),
        tests_passed: verdict.tests_passed,
        verify_duration_ms: verdict.duration_ms,
        installed_ts_unix: unix_now(),
    };

    let dir = state_dir.join("matrices");
    let pretty_matrix = serde_json::to_string_pretty(&matrix).map_err(|e| e.to_string())? + "\n";
    let pretty_receipt = serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())? + "\n";
    write_atomic(
        &dir.join(format!("{}.matrix.json", matrix.matrix_id)),
        pretty_matrix.as_bytes(),
        0o600,
    )?;
    write_atomic(
        &dir.join(format!("{}.receipt.json", matrix.matrix_id)),
        pretty_receipt.as_bytes(),
        0o600,
    )?;
    Ok(receipt)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreAimCandidate {
    pub matrix_id: String,
    pub title: String,
    pub chamber: ChamberKind,
    pub tier: MatrixAccessTier,
    pub score: usize,
    pub suggested_id: String,
    pub prefilled_params: BTreeMap<String, Value>,
    pub param_specs: BTreeMap<String, MatrixParamDef>,
    pub alternatives: Vec<String>,
}

fn next_available_artifact_id(
    state_dir: &Path,
    matrix_id: &str,
    deadline: Option<Instant>,
) -> Result<String, String> {
    let base: String = matrix_id.chars().take(48).collect();
    for n in 1..=64u32 {
        check_deadline(deadline)?;
        let candidate = format!("{base}_v{n}");
        let exists = ["staged", "approved", "rejected"].iter().any(|sub| {
            state_dir
                .join(sub)
                .join(format!("{candidate}.manifest.json"))
                .exists()
        });
        if !exists {
            return Ok(candidate);
        }
    }
    Ok(format!("{base}_v{}", unix_now()))
}

fn extract_percent(q: &str) -> Option<i64> {
    let bytes = q.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'%' && idx > 0 {
            let mut start = idx;
            while start > 0 && bytes[start - 1].is_ascii_digit() {
                start -= 1;
            }
            if start < idx {
                if let Ok(n) = q[start..idx].parse::<i64>() {
                    if (1..=50).contains(&n) {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

pub fn has_forge_intent(owner_prompt: &str) -> bool {
    let q = owner_prompt.to_ascii_lowercase();
    let intent_triggers = [
        "spitfire",
        "wykuj",
        "matryc",
        "walidator",
        "kalkulator",
        "maszyn",
        "fsm",
        "kontrakt",
        "moduł",
        "modul",
        "inspektor",
        "komor",
        "openapi",
        "forge",
        "codegen",
        "wygeneruj",
    ];
    intent_triggers.iter().any(|t| q.contains(*t))
}

pub fn pre_aim_prompt_until(
    state_dir: &Path,
    owner_prompt: &str,
    deadline: Option<Instant>,
) -> Result<Option<PreAimCandidate>, String> {
    if !has_forge_intent(owner_prompt) {
        return Ok(None);
    }
    let q = owner_prompt.to_ascii_lowercase();
    let catalog = load_catalog_until(state_dir, deadline)?;
    let aliases: [(&str, &[&str]); 12] = [
        ("uk_vat_invoice", &["vat", "faktur", "invoice", "podatek", "uk"]),
        ("saas_subscription_quote", &["saas", "seat", "overage", "subskrypc", "quote"]),
        ("docker_compose_env_guard", &["docker", "compose", "kontener"]),
        ("k8s_pod_quota_contract", &["k8s", "kubernetes", "pod", "quota"]),
        ("freelance_escrow_milestone", &["escrow", "milestone", "freelance"]),
        ("pull_request_qc_gate", &["qc", "merge", "pull_request", "bramk"]),
        ("incident_sla_lifecycle", &["incident", "sla", "awari"]),
        ("uk_council_case_tracker", &["council", "urzad", "urzęd", "kirklees", "skarg"]),
        ("github_rest_readonly", &["github"]),
        ("stripe_billing_readonly", &["stripe", "billing"]),
        ("cloudflare_zone_readonly", &["cloudflare", "dns", "worker"]),
        ("systemd_env_inspector", &["systemd", "env", "unit"]),
    ];

    let mut scored: Vec<(usize, SpitfireMatrix)> = Vec::new();
    for m in catalog {
        let mut s = 0usize;
        if q.contains(&m.matrix_id) {
            s += 20;
        }
        for tok in m.matrix_id.split('_').filter(|t| t.len() >= 3) {
            if q.contains(tok) {
                s += 3;
            }
        }
        for tok in m
            .title
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| t.len() >= 3)
        {
            if q.contains(tok) {
                s += 2;
            }
        }
        if q.contains(&m.category) {
            s += 2;
        }
        for (id, kws) in aliases {
            if m.matrix_id == id {
                s += kws.iter().filter(|k| q.contains(**k)).count() * 4;
            }
        }
        if s > 0 {
            scored.push((s, m));
        }
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.matrix_id.cmp(&b.1.matrix_id)));
    let Some((best_score, best)) = scored.first().cloned() else {
        return Ok(None);
    };
    let alternatives = scored
        .iter()
        .skip(1)
        .take(2)
        .map(|(_, m)| m.matrix_id.clone())
        .collect();

    let pct = extract_percent(&q);
    let mut prefilled_params = BTreeMap::new();
    for (pname, pdef) in &best.params {
        let v = match pdef {
            MatrixParamDef::Int { min, max, default, .. } => {
                if pname.ends_with("_bps") {
                    if let Some(p) = pct {
                        let bps = p * 100;
                        if (*min..=*max).contains(&bps) {
                            Value::from(bps)
                        } else {
                            Value::from(*default)
                        }
                    } else {
                        Value::from(*default)
                    }
                } else {
                    Value::from(*default)
                }
            }
            MatrixParamDef::Ident { default, .. } => Value::from(default.as_str()),
            MatrixParamDef::Enum { allowed, default, .. } => {
                if let Some(found) = allowed.iter().find(|opt| q.contains(&opt.to_ascii_lowercase())) {
                    Value::from(found.as_str())
                } else {
                    Value::from(default.as_str())
                }
            }
            MatrixParamDef::HttpsUrl { default, .. } => Value::from(default.as_str()),
        };
        prefilled_params.insert(pname.clone(), v);
    }

    Ok(Some(PreAimCandidate {
        suggested_id: next_available_artifact_id(state_dir, &best.matrix_id, deadline)?,
        matrix_id: best.matrix_id,
        title: best.title,
        chamber: best.chamber,
        tier: best.tier,
        score: best_score,
        prefilled_params,
        param_specs: best.params,
        alternatives,
    }))
}

pub fn pre_aim_prompt(
    state_dir: &Path,
    owner_prompt: &str,
) -> Result<Option<PreAimCandidate>, String> {
    pre_aim_prompt_until(state_dir, owner_prompt, None)
}

pub fn fire_matrix(
    state_dir: &Path,
    matrix_id: &str,
    artifact_id: &str,
    params: &BTreeMap<String, Value>,
) -> Result<SpitfireManifest, String> {
    let matrix = get_matrix(state_dir, matrix_id)?;
    let spec_json = render_matrix_spec(&matrix, artifact_id, params)?;
    let art = generate_from_spec(matrix.chamber, &spec_json)?;
    fire_and_stage(state_dir, &art, &spec_json)
}

// ============================================================================
// Build-to-Unlock (100 / 300 Weighted DAU) & £20/mo Entitlement Engine
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivePlan {
    FreeStarter,
    BasicEarned100Dau,
    ProEarned300Dau,
    ProPaidGbp20,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedFireEvent {
    pub matrix_id: String,
    pub caller_user_id: String,
    pub day_utc: String,
    pub github_account_age_days: u32,
    pub is_paid_subscriber: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArmoryLedger {
    #[serde(default)]
    pub paid_until_unix: BTreeMap<String, u64>,
    #[serde(default)]
    pub daily_weights: BTreeMap<String, BTreeMap<String, BTreeMap<String, u64>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountEntitlement {
    pub user_id: String,
    pub plan: ActivePlan,
    pub pro_unlocked: bool,
    pub peak_weighted_dau: u64,
    pub price_gbp_pence: u64,
}

fn valid_day_utc(day: &str) -> Result<(), String> {
    let b = day.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b[..4].iter().all(|c| c.is_ascii_digit())
        || !b[5..7].iter().all(|c| c.is_ascii_digit())
        || !b[8..10].iter().all(|c| c.is_ascii_digit())
    {
        return Err(format!("ERR_BAD_DAY_UTC:{day}"));
    }
    let month: u32 = day[5..7].parse().map_err(|_| format!("ERR_BAD_DAY_UTC:{day}"))?;
    let mday: u32 = day[8..10].parse().map_err(|_| format!("ERR_BAD_DAY_UTC:{day}"))?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&mday) {
        return Err(format!("ERR_BAD_DAY_UTC:{day}"));
    }
    Ok(())
}

fn load_ledger(state_dir: &Path) -> Result<ArmoryLedger, String> {
    let p = state_dir.join("armory_ledger.json");
    if !p.exists() {
        return Ok(ArmoryLedger::default());
    }
    let txt = fs::read_to_string(&p).map_err(|e| format!("ERR_READ_LEDGER:{e}"))?;
    serde_json::from_str(&txt).map_err(|e| format!("ERR_PARSE_LEDGER:{e}"))
}

fn save_ledger(state_dir: &Path, ledger: &ArmoryLedger) -> Result<(), String> {
    let txt = serde_json::to_string_pretty(ledger).map_err(|e| e.to_string())? + "\n";
    write_atomic(&state_dir.join("armory_ledger.json"), txt.as_bytes(), 0o600)
}

pub fn grant_paid_subscription(
    state_dir: &Path,
    user_id: &str,
    paid_until_unix: u64,
) -> Result<(), String> {
    valid_id(user_id)?;
    let _lock = lock_state(state_dir)?;
    let mut ledger = load_ledger(state_dir)?;
    ledger.paid_until_unix.insert(user_id.to_string(), paid_until_unix);
    save_ledger(state_dir, &ledger)
}

pub fn record_verified_fire_event(
    state_dir: &Path,
    ev: &VerifiedFireEvent,
) -> Result<u64, String> {
    valid_id(&ev.matrix_id)?;
    valid_id(&ev.caller_user_id)?;
    valid_day_utc(&ev.day_utc)?;

    let matrix = get_matrix(state_dir, &ev.matrix_id)?;
    let weight = if ev.caller_user_id == matrix.author {
        0 // Anti-self-dealing: firing your own matrix yields 0 DAU points
    } else if ev.is_paid_subscriber {
        PAID_SUBSCRIBER_WEIGHT
    } else if ev.github_account_age_days >= MIN_GITHUB_AGE_DAYS {
        1
    } else {
        0 // Anti-sybil: <180d free accounts carry 0 weight
    };

    let _lock = lock_state(state_dir)?;
    let mut ledger = load_ledger(state_dir)?;
    let day_users = ledger
        .daily_weights
        .entry(matrix.author)
        .or_default()
        .entry(ev.day_utc.clone())
        .or_default();
    let prev = day_users.get(&ev.caller_user_id).copied().unwrap_or(0);
    if weight > prev {
        day_users.insert(ev.caller_user_id.clone(), weight);
        save_ledger(state_dir, &ledger)?;
    }
    Ok(weight)
}

pub fn evaluate_entitlement(
    state_dir: &Path,
    user_id: &str,
    now_unix: u64,
) -> Result<AccountEntitlement, String> {
    valid_id(user_id)?;
    let ledger = load_ledger(state_dir)?;
    let mut peak_weighted_dau: u64 = 0;
    if let Some(days) = ledger.daily_weights.get(user_id) {
        for users in days.values() {
            let mut day_total: u64 = 0;
            for w in users.values() {
                day_total = day_total.saturating_add(*w);
            }
            if day_total > peak_weighted_dau {
                peak_weighted_dau = day_total;
            }
        }
    }
    let paid_active = ledger
        .paid_until_unix
        .get(user_id)
        .is_some_and(|&until| until > now_unix);

    let plan = if paid_active {
        ActivePlan::ProPaidGbp20
    } else if peak_weighted_dau >= PRO_DAU_THRESHOLD {
        ActivePlan::ProEarned300Dau
    } else if peak_weighted_dau >= BASIC_DAU_THRESHOLD {
        ActivePlan::BasicEarned100Dau
    } else {
        ActivePlan::FreeStarter
    };

    Ok(AccountEntitlement {
        user_id: user_id.to_string(),
        plan,
        pro_unlocked: matches!(plan, ActivePlan::ProEarned300Dau | ActivePlan::ProPaidGbp20),
        peak_weighted_dau,
        price_gbp_pence: SUBSCRIPTION_PRICE_GBP_PENCE,
    })
}

pub fn fire_matrix_for_account(
    state_dir: &Path,
    caller_user_id: &str,
    now_unix: u64,
    matrix_id: &str,
    artifact_id: &str,
    params: &BTreeMap<String, Value>,
) -> Result<SpitfireManifest, String> {
    valid_id(caller_user_id)?;
    let matrix = get_matrix(state_dir, matrix_id)?;
    if matrix.tier == MatrixAccessTier::ArmoryPro {
        let ent = evaluate_entitlement(state_dir, caller_user_id, now_unix)?;
        if !ent.pro_unlocked {
            return Err(format!("ERR_ARMORY_PRO_REQUIRED:{matrix_id}"));
        }
    }
    fire_matrix(state_dir, matrix_id, artifact_id, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(1);

    fn tmp_armory(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("aions-armory-test-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn all_12_starter_matrices_are_valid_unique_and_renderable() {
        let starters = starter_matrices().unwrap();
        assert_eq!(starters.len(), 14);
        let mut ids = BTreeSet::new();
        let mut blueprints = BTreeSet::new();
        for m in &starters {
            assert!(ids.insert(m.matrix_id.clone()), "duplicate matrix_id: {}", m.matrix_id);
            let bp = validate_matrix_definition(m).unwrap();
            assert!(blueprints.insert(bp), "duplicate blueprint for {}", m.matrix_id);
            let spec = render_matrix_spec(m, &format!("test_{}", m.matrix_id), &BTreeMap::new()).unwrap();
            assert!(generate_from_spec(m.chamber, &spec).is_ok(), "failed to generate {}", m.matrix_id);
        }
    }

    #[test]
    fn fire_matrix_stages_and_compiles_in_bwrap() {
        let d = tmp_armory("fire");
        let mut params = BTreeMap::new();
        params.insert("vat_bps".to_string(), Value::from(2000));
        let m = fire_matrix(&d, "uk_vat_invoice", "uk_inv_test_1", &params).unwrap();
        assert_eq!(m.status, "STAGED_AWAITING_OWNER");
        assert!(m.tests_passed >= 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn community_upload_gate_blocks_clones_hijacks_and_bad_licenses_and_accepts_novel_matrix() {
        let d = tmp_armory("upload");
        seed_starter_matrices(&d).unwrap();

        // 1. Official ID shadow rejected
        let shadow = STARTER_MATRIX_JSONS[0].replace(r#""author": "aions_official""#, r#""author": "evil_dev""#);
        assert!(install_community_matrix(&d, &shadow).unwrap_err().contains("ERR_MATRIX_RESERVED_OFFICIAL_ID"));

        // 2. Novel community matrix accepted after bwrap verification
        let novel = r#"{
          "matrix_id": "community_order_v1",
          "version": "1.0.0",
          "title": "Community Order FSM",
          "description": "Simple order state machine.",
          "category": "workflows",
          "author": "alice_dev",
          "license": "MIT",
          "source_attribution": "Alice",
          "tier": "free_starter",
          "chamber": "STATE_MACHINE",
          "params": {},
          "spec_template": {
            "id": "$artifact_id",
            "states": ["created", "shipped"],
            "events": ["ship"],
            "initial": "created",
            "terminal": ["shipped"],
            "transitions": [{"from": "created", "event": "ship", "to": "shipped"}]
          }
        }"#;
        let receipt = install_community_matrix(&d, novel).unwrap();
        assert_eq!(receipt.matrix_id, "community_order_v1");
        assert!(receipt.tests_passed >= 1);

        // 3. Copy-paste clone under different ID rejected
        let clone = novel.replace("community_order_v1", "stolen_order_v1").replace("alice_dev", "bob_clone");
        assert!(install_community_matrix(&d, &clone).unwrap_err().contains("ERR_MATRIX_DUPLICATE_BLUEPRINT"));

        // 4. Author hijack rejected
        let hijack = novel.replace("alice_dev", "bob_hijack").replace("1.0.0", "1.0.1");
        assert!(install_community_matrix(&d, &hijack).unwrap_err().contains("ERR_MATRIX_AUTHOR_MISMATCH"));

        // 5. Proprietary license rejected
        let bad_lic = novel.replace("community_order_v1", "closed_order_v1").replace("MIT", "Proprietary");
        assert!(install_community_matrix(&d, &bad_lic).unwrap_err().contains("ERR_MATRIX_BAD_LICENSE"));

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn build_to_unlock_100_300_dau_anti_sybil_and_gbp20_entitlement() {
        let d = tmp_armory("entitlement");
        let novel = r#"{
          "matrix_id": "alice_widget_v1",
          "version": "1.0.0",
          "title": "Alice Widget",
          "description": "Test widget.",
          "category": "workflows",
          "author": "alice_dev",
          "license": "MIT",
          "source_attribution": "Alice",
          "tier": "free_starter",
          "chamber": "STATE_MACHINE",
          "params": {},
          "spec_template": {
            "id": "$artifact_id",
            "states": ["open", "closed"],
            "events": ["close"],
            "initial": "open",
            "terminal": ["closed"],
            "transitions": [{"from": "open", "event": "close", "to": "closed"}]
          }
        }"#;
        install_community_matrix(&d, novel).unwrap();

        let second = r#"{
          "matrix_id": "alice_second_v1",
          "version": "1.0.0",
          "title": "Alice Second Widget",
          "description": "Second test widget by same author.",
          "category": "workflows",
          "author": "alice_dev",
          "license": "MIT",
          "source_attribution": "Alice",
          "tier": "free_starter",
          "chamber": "STATE_MACHINE",
          "params": {},
          "spec_template": {
            "id": "$artifact_id",
            "states": ["pending", "done"],
            "events": ["finish"],
            "initial": "pending",
            "terminal": ["done"],
            "transitions": [{"from": "pending", "event": "finish", "to": "done"}]
          }
        }"#;
        install_community_matrix(&d, second).unwrap();

        // Unentitled user cannot fire ArmoryPro matrix
        assert!(fire_matrix_for_account(&d, "alice_dev", 1000, "stripe_billing_readonly", "st_1", &BTreeMap::new())
            .unwrap_err()
            .contains("ERR_ARMORY_PRO_REQUIRED"));

        // Self-dealing and <180d sybils yield 0 weight
        assert_eq!(
            record_verified_fire_event(&d, &VerifiedFireEvent {
                matrix_id: "alice_widget_v1".into(),
                caller_user_id: "alice_dev".into(),
                day_utc: "2026-12-13".into(),
                github_account_age_days: 500,
                is_paid_subscriber: true,
            }).unwrap(),
            0
        );
        assert_eq!(
            record_verified_fire_event(&d, &VerifiedFireEvent {
                matrix_id: "alice_widget_v1".into(),
                caller_user_id: "sybil_1".into(),
                day_utc: "2026-12-13".into(),
                github_account_age_days: 30,
                is_paid_subscriber: false,
            }).unwrap(),
            0
        );

        // Same 100 verified OSS devs fire BOTH alice_widget_v1 AND alice_second_v1 on same day -> must still be 100 (no multi-matrix amplification)
        for i in 0..100 {
            record_verified_fire_event(&d, &VerifiedFireEvent {
                matrix_id: "alice_widget_v1".into(),
                caller_user_id: format!("oss_dev_{i}"),
                day_utc: "2026-12-13".into(),
                github_account_age_days: 200,
                is_paid_subscriber: false,
            }).unwrap();
            record_verified_fire_event(&d, &VerifiedFireEvent {
                matrix_id: "alice_second_v1".into(),
                caller_user_id: format!("oss_dev_{i}"),
                day_utc: "2026-12-13".into(),
                github_account_age_days: 200,
                is_paid_subscriber: false,
            }).unwrap();
        }
        let ent_basic = evaluate_entitlement(&d, "alice_dev", 1000).unwrap();
        assert_eq!(ent_basic.peak_weighted_dau, 100);
        assert_eq!(ent_basic.plan, ActivePlan::BasicEarned100Dau);
        assert!(!ent_basic.pro_unlocked);

        // Existing oss_dev_0 upgrades to paid_subscriber on same day -> weight upgrades 1 -> 5 (total 104, not 106)
        record_verified_fire_event(&d, &VerifiedFireEvent {
            matrix_id: "alice_second_v1".into(),
            caller_user_id: "oss_dev_0".into(),
            day_utc: "2026-12-13".into(),
            github_account_age_days: 200,
            is_paid_subscriber: true,
        }).unwrap();
        assert_eq!(evaluate_entitlement(&d, "alice_dev", 1000).unwrap().peak_weighted_dau, 104);

        // +40 paid subscribers (40 * 5 = 200 pts) -> 304 weighted DAU -> ProEarned300Dau
        for i in 0..40 {
            record_verified_fire_event(&d, &VerifiedFireEvent {
                matrix_id: "alice_widget_v1".into(),
                caller_user_id: format!("paid_dev_{i}"),
                day_utc: "2026-12-13".into(),
                github_account_age_days: 10,
                is_paid_subscriber: true,
            }).unwrap();
        }
        let ent_pro = evaluate_entitlement(&d, "alice_dev", 1000).unwrap();
        assert_eq!(ent_pro.plan, ActivePlan::ProEarned300Dau);
        assert!(ent_pro.pro_unlocked);

        // Direct £20/mo subscription unlocks Pro for bob_payer and expires when now >= paid_until
        grant_paid_subscription(&d, "bob_payer", 2000).unwrap();
        let bob = evaluate_entitlement(&d, "bob_payer", 1500).unwrap();
        assert_eq!(bob.plan, ActivePlan::ProPaidGbp20);
        assert_eq!(bob.price_gbp_pence, 2000);
        assert!(bob.pro_unlocked);
        let bob_exp = evaluate_entitlement(&d, "bob_payer", 2000).unwrap();
        assert!(!bob_exp.pro_unlocked);

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn in_ram_pre_aim_ignores_normal_chat_and_prefills_vat_bps_from_prompt() {
        let d = tmp_armory("preaim");
        seed_starter_matrices(&d).unwrap();

        assert!(pre_aim_prompt(&d, "jaka jest pogoda w Huddersfield i sprawdz maile")
            .unwrap()
            .is_none());

        let hit = pre_aim_prompt(&d, "wykuj kalkulator faktur UK z podatkiem VAT 15%")
            .unwrap()
            .expect("expected pre-aim hit");
        assert_eq!(hit.matrix_id, "uk_vat_invoice");
        assert_eq!(hit.suggested_id, "uk_vat_invoice_v1");
        assert_eq!(hit.prefilled_params.get("vat_bps").and_then(|v| v.as_i64()), Some(1500));

        // If uk_vat_invoice_v1 is already staged, next suggestion bumps to _v2
        fs::create_dir_all(d.join("staged")).unwrap();
        fs::write(d.join("staged/uk_vat_invoice_v1.manifest.json"), "{}").unwrap();
        let hit2 = pre_aim_prompt(&d, "wykuj kalkulator faktur UK z podatkiem VAT 20%")
            .unwrap()
            .unwrap();
        assert_eq!(hit2.suggested_id, "uk_vat_invoice_v2");

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn in_place_matrix_edit_without_rename_invalidates_ram_cache_immediately() {
        use std::io::Write;
        let d = tmp_armory("inplace");
        let initial = r#"{
          "matrix_id": "inplace_mod_v1",
          "version": "1.0.0",
          "title": "Inplace Mod Matrix",
          "description": "Test in-place edit invalidation.",
          "category": "finance",
          "author": "alice_dev",
          "license": "MIT",
          "source_attribution": "Alice",
          "tier": "free_starter",
          "chamber": "DATA_CONTRACT",
          "params": {
            "fee_bps": { "kind": "int", "min": 0, "max": 5000, "default": 1000, "description": "Fee bps" }
          },
          "spec_template": {
            "id": "$artifact_id",
            "fields": { "amt": { "kind": "money_minor_i128", "min": 0, "max": 10000 } },
            "totals": { "fee": { "kind": "rate_bps", "field": "amt", "bps": "$param:fee_bps" } }
          }
        }"#;
        install_community_matrix(&d, initial).unwrap();

        let m1 = get_matrix(&d, "inplace_mod_v1").unwrap();
        assert_eq!(m1.tier, MatrixAccessTier::FreeStarter);
        let p1 = pre_aim_prompt(&d, "wykuj kalkulator inplace_mod_v1").unwrap().unwrap();
        assert_eq!(p1.tier, MatrixAccessTier::FreeStarter);
        assert_eq!(p1.prefilled_params.get("fee_bps").and_then(|v| v.as_i64()), Some(1000));

        // Overwrite in-place (truncate + write, same filename, no rename)
        let updated = initial
            .replace(r#""free_starter""#, r#""armory_pro""#)
            .replace(r#""default": 1000"#, r#""default": 2500"#);
        let path = d.join("matrices/inplace_mod_v1.matrix.json");
        let mut f = fs::OpenOptions::new().write(true).truncate(true).open(&path).unwrap();
        f.write_all(updated.as_bytes()).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let m2 = get_matrix(&d, "inplace_mod_v1").unwrap();
        assert_eq!(m2.tier, MatrixAccessTier::ArmoryPro);
        let p2 = pre_aim_prompt(&d, "wykuj kalkulator inplace_mod_v1").unwrap().unwrap();
        assert_eq!(p2.tier, MatrixAccessTier::ArmoryPro);
        assert_eq!(p2.prefilled_params.get("fee_bps").and_then(|v| v.as_i64()), Some(2500));

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn steady_cache_hit_does_zero_disk_reads_detects_post_seal_inplace_edit_and_honors_deadline() {
        use std::io::Write;
        let d = tmp_armory("steady");
        let initial = r#"{
          "matrix_id": "steady_mod_v1",
          "version": "1.0.0",
          "title": "Steady Mod Matrix",
          "description": "Test zero-read steady cache hit.",
          "category": "finance",
          "author": "alice_dev",
          "license": "MIT",
          "source_attribution": "Alice",
          "tier": "free_starter",
          "chamber": "DATA_CONTRACT",
          "params": {
            "fee_bps": { "kind": "int", "min": 0, "max": 5000, "default": 1000, "description": "Fee bps" }
          },
          "spec_template": {
            "id": "$artifact_id",
            "fields": { "amt": { "kind": "money_minor_i128", "min": 0, "max": 10000 } },
            "totals": { "fee": { "kind": "rate_bps", "field": "amt", "bps": "$param:fee_bps" } }
          }
        }"#;
        install_community_matrix(&d, initial).unwrap();

        // Wait past Linux coarse-tick window (120 ms) and seal cache
        std::thread::sleep(std::time::Duration::from_millis(120));
        let _ = load_catalog(&d).unwrap();

        // Warm steady hits must do ZERO file reads
        DISK_FILE_READS.store(0, std::sync::atomic::Ordering::Relaxed);
        for _ in 0..20 {
            let p = pre_aim_prompt(&d, "wykuj kalkulator steady_mod_v1").unwrap().unwrap();
            assert_eq!(p.prefilled_params.get("fee_bps").and_then(|v| v.as_i64()), Some(1000));
        }
        assert_eq!(DISK_FILE_READS.load(std::sync::atomic::Ordering::Relaxed), 0);

        // Post-seal in-place edit must still invalidate immediately
        let updated = initial.replace(r#""default": 1000"#, r#""default": 3300"#);
        let path = d.join("matrices/steady_mod_v1.matrix.json");
        let mut f = fs::OpenOptions::new().write(true).truncate(true).open(&path).unwrap();
        f.write_all(updated.as_bytes()).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let p2 = pre_aim_prompt(&d, "wykuj kalkulator steady_mod_v1").unwrap().unwrap();
        assert!(DISK_FILE_READS.load(std::sync::atomic::Ordering::Relaxed) >= 1);
        assert_eq!(p2.prefilled_params.get("fee_bps").and_then(|v| v.as_i64()), Some(3300));

        // Expired deadline must fail closed with ERR_CATALOG_TIMEOUT
        let expired = Some(Instant::now() - std::time::Duration::from_millis(1));
        assert_eq!(
            pre_aim_prompt_until(&d, "wykuj kalkulator steady_mod_v1", expired).unwrap_err(),
            "ERR_CATALOG_TIMEOUT"
        );

        let _ = fs::remove_dir_all(&d);
    }
}
