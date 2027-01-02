// SPDX-License-Identifier: MIT
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_state_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("spitfire-cli-smoke-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_spitfire")
}

#[test]
fn help_exits_zero() {
    let out = Command::new(bin()).arg("--help").output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("spitfire"));
    assert!(stdout.contains("demo"));
}

#[test]
fn seed_catalog_fire_and_anvil_roundtrip() {
    let dir = temp_state_dir("roundtrip");
    let seed = Command::new(bin())
        .args(["--dir", dir.to_str().unwrap(), "seed-matrices"])
        .output()
        .unwrap();
    assert!(seed.status.success(), "stderr: {}", String::from_utf8_lossy(&seed.stderr));
    let seed_json: serde_json::Value = serde_json::from_slice(&seed.stdout).unwrap();
    assert_eq!(seed_json["seeded"].as_u64(), Some(14));

    let cat = Command::new(bin())
        .args(["--dir", dir.to_str().unwrap(), "catalog"])
        .output()
        .unwrap();
    assert!(cat.status.success());
    let cat_json: serde_json::Value = serde_json::from_slice(&cat.stdout).unwrap();
    assert_eq!(cat_json.as_array().map(|a| a.len()), Some(14));

    let fire = Command::new(bin())
        .args([
            "--dir",
            dir.to_str().unwrap(),
            "fire-matrix",
            "ai_agent_tool_gate",
            "test_gate",
        ])
        .output()
        .unwrap();
    assert!(fire.status.success(), "stderr: {}", String::from_utf8_lossy(&fire.stderr));
    let fire_json: serde_json::Value = serde_json::from_slice(&fire.stdout).unwrap();
    assert_eq!(fire_json["status"].as_str(), Some("STAGED_AWAITING_OWNER"));

    let contract_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/ai_governance_quota_guard/contract.json");
    let lock = Command::new(bin())
        .args([
            "--dir",
            dir.to_str().unwrap(),
            "lock-contract",
            contract_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(lock.status.success(), "stderr: {}", String::from_utf8_lossy(&lock.stderr));

    let impl_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/ai_governance_quota_guard/pipi_forged_impl.rs");
    let forge = Command::new(bin())
        .args([
            "--dir",
            dir.to_str().unwrap(),
            "forge-contract",
            "ai_governance_quota_guard",
            "test_quota_guard",
            impl_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(forge.status.success(), "stderr: {}", String::from_utf8_lossy(&forge.stderr));
    let forge_json: serde_json::Value = serde_json::from_slice(&forge.stdout).unwrap();
    assert_eq!(forge_json["status"].as_str(), Some("STAGED_AWAITING_OWNER"));
    assert_eq!(forge_json["test_exit_code"].as_i64(), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn demo_command_runs_offline_and_verifies_all_three_chambers() {
    let dir = temp_state_dir("demo");
    let out = Command::new(bin())
        .args(["--dir", dir.to_str().unwrap(), "demo"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("seeded_matrices: 14"));
    assert!(stdout.contains("DEMO_OK"));
    let _ = std::fs::remove_dir_all(&dir);
}
