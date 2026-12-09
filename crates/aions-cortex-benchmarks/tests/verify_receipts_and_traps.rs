use std::fs;
use std::path::PathBuf;

use aions_cortex_benchmarks::{
    run_d51b_trap_suite, verify_aeng_plaster_manifest, verify_all_receipts, verify_dream_chain,
    verify_gauntlet_receipt, verify_rust_skill_manifest,
};

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("aions-bench-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

#[test]
fn verifies_live_silicon_receipts_end_to_end() {
    let report = verify_all_receipts(&PathBuf::from("receipts")).expect("receipts must verify");
    assert_eq!(report.dream_chain.entries_verified, 2);
    assert_eq!(report.trap_bench.naive_false_accepts, 6);
    assert_eq!(report.trap_bench.truth_gate_false_accepts, 0);
}

#[test]
fn catches_single_byte_tamper_in_dream_chain() {
    let dir = temp_dir("dream-tamper");
    let p = dir.join("ghost-dreams.jsonl");
    let orig = fs::read_to_string("receipts/ghost-dreams.jsonl").unwrap();
    let tampered = orig.replace("Silent, steady, deep.", "Silent, steady, fake.");
    fs::write(&p, tampered).unwrap();
    let err = verify_dream_chain(&p).unwrap_err();
    assert!(err.contains("hash mismatch"), "unexpected err: {err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn catches_broken_prev_sha256_chain() {
    let dir = temp_dir("dream-prev");
    let p = dir.join("ghost-dreams.jsonl");
    let orig = fs::read_to_string("receipts/ghost-dreams.jsonl").unwrap();
    let broken = orig.replace("\"prev_sha256\":\"bce44e29", "\"prev_sha256\":\"00000000");
    fs::write(&p, broken).unwrap();
    let err = verify_dream_chain(&p).unwrap_err();
    assert!(err.contains("chain break"), "unexpected err: {err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn catches_adrenaline_with_high_temperature() {
    let dir = temp_dir("dream-temp");
    let p = dir.join("ghost-dreams.jsonl");
    let orig = fs::read_to_string("receipts/ghost-dreams.jsonl").unwrap();
    let bad = orig.replacen("\"temperature\":0.0", "\"temperature\":0.7", 1);
    fs::write(&p, bad).unwrap();
    let err = verify_dream_chain(&p).unwrap_err();
    assert!(err.contains("must use temp=0.0"), "unexpected err: {err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn catches_rem_dream_when_anomalies_present() {
    let dir = temp_dir("dream-anom");
    let p = dir.join("ghost-dreams.jsonl");
    let orig = fs::read_to_string("receipts/ghost-dreams.jsonl").unwrap();
    let first_line = orig.lines().next().unwrap();
    let bad = first_line
        .replace("\"mode\":\"adrenaline_alert\"", "\"mode\":\"rem_dream\"")
        .replace("\"temperature\":0.0", "\"temperature\":0.8");
    fs::write(&p, format!("{bad}\n")).unwrap();
    let err = verify_dream_chain(&p).unwrap_err();
    assert!(
        err.contains("RemDream forbidden when anomalies present"),
        "unexpected err: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn d51b_trap_suite_exposes_naive_confidence_gate() {
    let r = run_d51b_trap_suite();
    assert_eq!(r.total_cases, 12);
    assert_eq!(r.naive_false_accepts, 6);
    assert_eq!(r.truth_gate_false_accepts, 0);
    assert_eq!(r.truth_gate_valid_accepts, r.expected_valid_accepts);
}

#[test]
fn catches_corrupted_aeng_binary_and_bad_magic() {
    let dir = temp_dir("aeng-bad");
    let bad_aeng = dir.join("bad.aeng");
    let mut bytes = fs::read("receipts/plaster-ghost-v020.aeng").unwrap();
    bytes[10] ^= 0xff;
    fs::write(&bad_aeng, &bytes).unwrap();
    let err = verify_aeng_plaster_manifest(
        &PathBuf::from("receipts/plaster-ghost-v020.manifest.json"),
        &bad_aeng,
    )
    .unwrap_err();
    assert!(err.contains("sha256 mismatch"), "unexpected err: {err}");

    bytes[0] = b'X';
    fs::write(&bad_aeng, &bytes).unwrap();
    let err2 = verify_aeng_plaster_manifest(
        &PathBuf::from("receipts/plaster-ghost-v020.manifest.json"),
        &bad_aeng,
    )
    .unwrap_err();
    assert!(err2.contains("magic header"), "unexpected err: {err2}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn catches_placebo_contamination_in_manifest() {
    let dir = temp_dir("aeng-placebo");
    let bad_m = dir.join("manifest.json");
    let orig = fs::read_to_string("receipts/plaster-ghost-v020.manifest.json").unwrap();
    fs::write(
        &bad_m,
        orig.replace("\"placebo_false_hits\": 0", "\"placebo_false_hits\": 1"),
    )
    .unwrap();
    let err =
        verify_aeng_plaster_manifest(&bad_m, &PathBuf::from("receipts/plaster-ghost-v020.aeng"))
            .unwrap_err();
    assert!(
        err.contains("placebo contamination"),
        "unexpected err: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn catches_unsafe_network_escape_in_rust_skill() {
    let dir = temp_dir("skill-unsafe");
    let bad_rs = dir.join("skill.rs");
    fs::write(
        &bad_rs,
        "pub fn bad() { let _ = std::net::TcpStream::connect(\"127.0.0.1:80\"); }\n",
    )
    .unwrap();
    let err = verify_rust_skill_manifest(
        &PathBuf::from("receipts/r051-deterministic-math.manifest.json"),
        &bad_rs,
    )
    .unwrap_err();
    assert!(
        err.contains("forbidden sandbox token"),
        "unexpected err: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn catches_gauntlet_receipt_tamper() {
    let dir = temp_dir("gauntlet-tamper");
    let bad_g = dir.join("gauntlet.json");
    let orig = fs::read_to_string("receipts/gauntlet-ns02-p40.json").unwrap();
    fs::write(&bad_g, orig.replace("30.8", "99.9")).unwrap();
    let err = verify_gauntlet_receipt(&bad_g).unwrap_err();
    assert!(err.contains("sha256 mismatch"), "unexpected err: {err}");
    let _ = fs::remove_dir_all(&dir);
}
