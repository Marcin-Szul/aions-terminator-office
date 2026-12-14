
use crate::chambers::{gen_rust_anvil, RustAnvilSpec};
use crate::sandbox::{fire_and_stage, lock_state, scan_anvil_purity, write_atomic, SpitfireManifest};
use crate::{sha256_hex, unix_now, valid_id, valid_ident};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::Path;

const MAX_CONTRACT_FILE_BYTES: u64 = 262_144;
const MAX_CONTRACTS_DIR_ENTRIES: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnvilContract {
    pub contract_id: String,
    pub crate_name: String,
    pub brief: String,
    pub starter_lib_rs: String,
    #[serde(default)]
    pub public_tests_rs: String,
    pub immutable_tests_rs: String,
    pub tests_sha256: String,
    pub created_ts_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnvilContractView {
    pub contract_id: String,
    pub crate_name: String,
    pub brief: String,
    pub starter_lib_rs: String,
    pub public_tests_rs: String,
    pub tests_sha256: String,
    pub created_ts_unix: u64,
}

impl From<&AnvilContract> for AnvilContractView {
    fn from(c: &AnvilContract) -> Self {
        Self {
            contract_id: c.contract_id.clone(),
            crate_name: c.crate_name.clone(),
            brief: c.brief.clone(),
            starter_lib_rs: c.starter_lib_rs.clone(),
            public_tests_rs: c.public_tests_rs.clone(),
            tests_sha256: c.tests_sha256.clone(),
            created_ts_unix: c.created_ts_unix,
        }
    }
}

pub fn lock_contract(
    state_dir: &Path,
    contract_id: &str,
    crate_name: &str,
    brief: &str,
    starter_lib_rs: &str,
    immutable_tests_rs: &str,
) -> Result<AnvilContractView, String> {
    valid_id(contract_id)?;
    valid_ident(crate_name)?;
    if brief.trim().is_empty() || brief.len() > 32_768 {
        return Err("ERR_CONTRACT_BAD_BRIEF_LEN".to_string());
    }
    if starter_lib_rs.len() > 65_536 {
        return Err("ERR_CONTRACT_STARTER_TOO_LARGE".to_string());
    }
    if immutable_tests_rs.trim().is_empty() || immutable_tests_rs.len() > 131_072 {
        return Err("ERR_CONTRACT_BAD_TESTS_LEN".to_string());
    }
    crate::sandbox::scan_code_boundary(immutable_tests_rs)?;
    scan_anvil_purity(immutable_tests_rs)?;
    let _lock = lock_state(state_dir)?;
    let dir = state_dir.join("contracts");
    let path = dir.join(format!("{contract_id}.contract.json"));
    if path.exists() {
        return Err(format!("ERR_CONTRACT_ALREADY_LOCKED:{contract_id}"));
    }
    let contract = AnvilContract {
        contract_id: contract_id.to_string(),
        crate_name: crate_name.to_string(),
        brief: brief.to_string(),
        starter_lib_rs: starter_lib_rs.to_string(),
        public_tests_rs: String::new(),
        immutable_tests_rs: immutable_tests_rs.to_string(),
        tests_sha256: sha256_hex(immutable_tests_rs.as_bytes()),
        created_ts_unix: unix_now(),
    };
    let view = AnvilContractView::from(&contract);
    let raw = serde_json::to_string_pretty(&contract).map_err(|e| e.to_string())? + "\n";
    write_atomic(&path, raw.as_bytes(), 0o600)?;
    Ok(view)
}

fn load_contract_full(state_dir: &Path, contract_id: &str) -> Result<AnvilContract, String> {
    valid_id(contract_id)?;
    let p = state_dir
        .join("contracts")
        .join(format!("{contract_id}.contract.json"));
    let meta = fs::symlink_metadata(&p).map_err(|e| format!("ERR_CONTRACT_NOT_FOUND:{e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("ERR_CONTRACT_NOT_REGULAR_FILE:{contract_id}"));
    }
    if meta.len() > MAX_CONTRACT_FILE_BYTES {
        return Err(format!("ERR_CONTRACT_FILE_TOO_LARGE:{contract_id}"));
    }
    let txt = fs::read_to_string(&p).map_err(|e| format!("ERR_READ_CONTRACT:{e}"))?;
    let c: AnvilContract =
        serde_json::from_str(&txt).map_err(|e| format!("ERR_PARSE_CONTRACT:{e}"))?;
    if c.contract_id != contract_id {
        return Err(format!("ERR_CONTRACT_ID_MISMATCH:{contract_id}"));
    }
    if sha256_hex(c.immutable_tests_rs.as_bytes()) != c.tests_sha256 {
        return Err(format!("ERR_CONTRACT_TESTS_TAMPERED:{contract_id}"));
    }
    scan_anvil_purity(&c.immutable_tests_rs)?;
    Ok(c)
}

pub fn list_contracts(state_dir: &Path) -> Result<Vec<AnvilContractView>, String> {
    let dir = state_dir.join("contracts");
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut entries_seen: usize = 0;
    for ent in fs::read_dir(&dir)
        .map_err(|e| format!("ERR_READ_CONTRACTS_DIR:{e}"))?
        .flatten()
    {
        entries_seen += 1;
        if entries_seen > MAX_CONTRACTS_DIR_ENTRIES {
            return Err("ERR_CONTRACTS_DIR_TOO_MANY_ENTRIES".to_string());
        }
        let p = ent.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.ends_with(".contract.json") {
            continue;
        }
        let meta = fs::symlink_metadata(&p).map_err(|e| format!("ERR_CONTRACT_STAT:{e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!("ERR_CONTRACT_NOT_REGULAR_FILE:{}", p.display()));
        }
        if meta.len() > MAX_CONTRACT_FILE_BYTES {
            return Err(format!("ERR_CONTRACT_FILE_TOO_LARGE:{fname}"));
        }
        let txt = fs::read_to_string(&p).map_err(|e| format!("ERR_READ_CONTRACT:{e}"))?;
        let c: AnvilContract =
            serde_json::from_str(&txt).map_err(|e| format!("ERR_PARSE_CONTRACT:{e}"))?;
        if fname != format!("{}.contract.json", c.contract_id) {
            return Err(format!("ERR_CONTRACT_FILENAME_MISMATCH:{}", c.contract_id));
        }
        if sha256_hex(c.immutable_tests_rs.as_bytes()) != c.tests_sha256 {
            return Err(format!("ERR_CONTRACT_TESTS_TAMPERED:{}", c.contract_id));
        }
        scan_anvil_purity(&c.immutable_tests_rs)?;
        out.push(AnvilContractView::from(&c));
    }
    out.sort_by(|a, b| a.contract_id.cmp(&b.contract_id));
    Ok(out)
}

pub fn get_contract_view(state_dir: &Path, contract_id: &str) -> Result<AnvilContractView, String> {
    let c = load_contract_full(state_dir, contract_id)?;
    Ok(AnvilContractView::from(&c))
}

pub fn forge_contract(
    state_dir: &Path,
    contract_id: &str,
    artifact_id: &str,
    implementation_rs: &str,
) -> Result<SpitfireManifest, String> {
    valid_id(artifact_id)?;
    scan_anvil_purity(implementation_rs)?;
    let contract = load_contract_full(state_dir, contract_id)?;
    let spec = RustAnvilSpec {
        id: artifact_id.to_string(),
        crate_name: contract.crate_name.clone(),
        implementation_rs: implementation_rs.to_string(),
        acceptance_tests_rs: contract.immutable_tests_rs.clone(),
    };
    let art = gen_rust_anvil(&spec)?;
    let meta_json = serde_json::to_string(&json!({
        "contract_id": contract.contract_id,
        "crate_name": contract.crate_name,
        "tests_sha256": contract.tests_sha256,
        "artifact_id": artifact_id,
    }))
    .map_err(|e| e.to_string())?;
    fire_and_stage(state_dir, &art, &meta_json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(1);

    fn tmp_anvil(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("aions-anvil-test-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn purity_scanner_blocks_unsafe_extern_fs_net_env_and_inner_attrs() {
        assert!(scan_anvil_purity("unsafe fn f() {}").unwrap_err().contains("ERR_ANVIL_TOKEN_FORBIDDEN:unsafe"));
        assert!(scan_anvil_purity(r#"extern "C" fn f() {}"#).unwrap_err().contains("ERR_ANVIL_TOKEN_FORBIDDEN:extern"));
        assert!(scan_anvil_purity("fn f() { let _ = std :: fs :: read(\"x\"); }").unwrap_err().contains("ERR_ANVIL_PURITY:std::fs"));
        assert!(scan_anvil_purity("#![allow(unsafe_code)]\npub fn f() {}").unwrap_err().contains("ERR_ANVIL_INNER_ATTR_FORBIDDEN"));
        assert!(scan_anvil_purity("pub fn f() -> Option<&'static str> { option_env!(\"HOME\") }").unwrap_err().contains("ERR_ANVIL_PURITY:option_env!("));
        assert!(scan_anvil_purity("#[path = \"/etc/hosts\"] mod x;").unwrap_err().contains("ERR_ANVIL_PURITY:#[path"));
        assert!(scan_anvil_purity("pub fn add(a: i32, b: i32) -> i32 { a + b }").is_ok());
    }

    #[test]
    fn locked_contract_is_immutable_hides_tests_and_supports_iterative_self_healing_in_bwrap() {
        let d = tmp_anvil("e2e");
        let tests_rs = r#"
use my_adder::add;

#[test]
fn basic() {
    assert_eq!(add(2, 3), 5);
}

#[test]
#[ignore]
fn negative_edge() {
    assert_eq!(add(-4, 1), -3);
}
"#;
        let view = lock_contract(
            &d,
            "adder_v1",
            "my_adder",
            "Implement pub fn add(a: i32, b: i32) -> i32",
            "pub fn add(_a: i32, _b: i32) -> i32 { todo!() }",
            tests_rs,
        )
        .unwrap();
        assert_eq!(view.contract_id, "adder_v1");
        assert_eq!(view.public_tests_rs, "");

        // Re-locking same contract_id must fail
        assert!(lock_contract(&d, "adder_v1", "my_adder", "b", "s", tests_rs)
            .unwrap_err()
            .contains("ERR_CONTRACT_ALREADY_LOCKED"));

        // View must not expose immutable_tests_rs
        let view_json = serde_json::to_string(&get_contract_view(&d, "adder_v1").unwrap()).unwrap();
        assert!(!view_json.contains("negative_edge"));

        // Attempt 1: compile error -> fails without staging
        let err1 = forge_contract(&d, "adder_v1", "adder_ok_1", "pub fn add(a: i32, b: i32) -> i32 { \"bad\" }").unwrap_err();
        assert!(err1.contains("ERR_RUSTC_LIB_COMPILE_FAILED"));
        assert!(!d.join("staged/adder_ok_1.manifest.json").exists());

        // Attempt 2: logic bug caught by #[ignore] test -> fails with test failure details
        let err2 = forge_contract(&d, "adder_v1", "adder_ok_1", "pub fn add(a: i32, _b: i32) -> i32 { a + 3 }").unwrap_err();
        assert!(err2.contains("ERR_SANDBOX_TESTS_FAILED"));
        assert!(err2.contains("negative_edge"));
        assert!(!d.join("staged/adder_ok_1.manifest.json").exists());

        // Attempt 3: clean implementation passes all tests including #[ignore] and stages
        let m = forge_contract(&d, "adder_v1", "adder_ok_1", "pub fn add(a: i32, b: i32) -> i32 { a + b }").unwrap();
        assert_eq!(m.status, "STAGED_AWAITING_OWNER");
        assert_eq!(m.tests_passed, 2);

        let _ = fs::remove_dir_all(&d);
    }
}
