use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GpuReading {
    pub index: u32,
    pub name: String,
    pub temp_c: u8,
    pub vram_used_mib: u32,
    pub util_pct: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SensorSnapshot {
    pub ts_unix: u64,
    pub mimi_healthy: bool,
    pub mimi_busy: bool,
    pub bielik_healthy: bool,
    pub disk_used_pct: u8,
    pub turns_new: usize,
    pub turns_aborted_new: usize,
    pub recent_tools: Vec<String>,
    pub gpus: Vec<GpuReading>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Anomaly {
    pub code: String,
    pub severity: u8,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Regime {
    HeartbeatOnly,
    RemDream { temperature: f32 },
    AdrenalineAlert { temperature: f32 },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BielikInsight {
    pub haiku: Option<String>,
    pub reflection: String,
    pub engram_candidate: Option<String>,
    pub recommended_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DreamRecord {
    pub tick: u64,
    pub ts_unix: u64,
    pub regime: Regime,
    pub stress_level: f32,
    pub anomalies: Vec<Anomaly>,
    pub snapshot: SensorSnapshot,
    pub insight: Option<BielikInsight>,
    pub prev_sha256: String,
    pub entry_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedManifest {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub created_ts_unix: u64,
    pub model_confidence_ignored: f32,
    pub source_sha256: String,
    pub artifact_sha256: String,
    pub artifact_path: String,
    pub positive_recall: Option<f32>,
    pub placebo_false_hits: Option<usize>,
    pub avg_lookup_us: Option<u128>,
    pub tests_passed: Option<usize>,
    pub compile_exit_code: Option<i32>,
    pub test_exit_code: Option<i32>,
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GauntletCleanResult {
    pub passed: usize,
    pub total: usize,
    pub score_pct: f64,
    pub extra_vram_mib: u32,
    pub lookup_us_range: [u32; 2],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GauntletLoraResult {
    pub passed: usize,
    pub total: usize,
    pub score_pct: f64,
    pub degradation_pp: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GauntletReceipt {
    pub benchmark: String,
    pub hardware: String,
    pub model: String,
    pub tokens_per_sec: f64,
    pub clean_base_plus_engram: GauntletCleanResult,
    pub permanent_lora_alpha64: GauntletLoraResult,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DreamChainSummary {
    pub entries_verified: usize,
    pub head_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FullVerificationReport {
    pub dream_chain: DreamChainSummary,
    pub aeng_plaster_sha256: String,
    pub rust_skill_source_sha256: String,
    pub gauntlet_receipt_sha256: String,
    pub trap_bench: TrapBenchReport,
}

/// Gate 1: Verify SHA-256 hash chain and autonomic inverted-temperature invariant.
pub fn verify_dream_chain(path: &Path) -> Result<DreamChainSummary, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut expected_prev = String::new();
    let mut count = 0usize;

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut rec: DreamRecord = serde_json::from_str(trimmed)
            .map_err(|e| format!("parse dream line {}: {e}", idx + 1))?;

        if rec.prev_sha256 != expected_prev {
            return Err(format!(
                "dream chain break at tick {}: expected prev_sha256={expected_prev}, got {}",
                rec.tick, rec.prev_sha256
            ));
        }

        match rec.regime {
            Regime::AdrenalineAlert { temperature } => {
                if rec.anomalies.is_empty() {
                    return Err(format!(
                        "tick {}: AdrenalineAlert requires non-empty anomalies",
                        rec.tick
                    ));
                }
                if temperature != 0.0 {
                    return Err(format!(
                        "tick {}: AdrenalineAlert must use temp=0.0, got {temperature}",
                        rec.tick
                    ));
                }
            }
            Regime::RemDream { temperature } => {
                if !rec.anomalies.is_empty() {
                    return Err(format!(
                        "tick {}: RemDream forbidden when anomalies present",
                        rec.tick
                    ));
                }
                if !(0.5..=1.2).contains(&temperature) {
                    return Err(format!(
                        "tick {}: RemDream temperature {temperature} outside [0.5, 1.2]",
                        rec.tick
                    ));
                }
            }
            Regime::HeartbeatOnly => {}
        }

        let claimed_hash = rec.entry_sha256.clone();
        rec.entry_sha256 = String::new();
        let canonical =
            serde_json::to_string(&rec).map_err(|e| format!("canonicalize dream: {e}"))?;
        let computed = sha256_hex(canonical.as_bytes());
        if computed != claimed_hash {
            return Err(format!(
                "dream hash mismatch at tick {}: expected {claimed_hash}, computed {computed}",
                rec.tick
            ));
        }

        expected_prev = claimed_hash;
        count += 1;
    }

    if count == 0 {
        return Err("dream chain is empty".to_owned());
    }

    Ok(DreamChainSummary {
        entries_verified: count,
        head_sha256: expected_prev,
    })
}

/// Gate 3: Verify `.aeng` binary magic header, SHA-256 digest, and CRLA recall/placebo gates.
pub fn verify_aeng_plaster_manifest(
    manifest_path: &Path,
    artifact_path: &Path,
) -> Result<String, String> {
    let m_raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let manifest: StagedManifest =
        serde_json::from_str(&m_raw).map_err(|e| format!("parse manifest: {e}"))?;

    if manifest.kind != "knowledge_aeng" {
        return Err(format!("unexpected manifest kind: {}", manifest.kind));
    }
    if manifest.positive_recall != Some(1.0) {
        return Err(format!(
            "CRLA recall gate failed: {:?} != Some(1.0)",
            manifest.positive_recall
        ));
    }
    if manifest.placebo_false_hits != Some(0) {
        return Err(format!(
            "CRLA placebo contamination: {:?} != Some(0)",
            manifest.placebo_false_hits
        ));
    }
    match manifest.avg_lookup_us {
        Some(us) if us <= 100 => {}
        other => return Err(format!("lookup latency out of bound: {other:?} us")),
    }

    let bytes =
        fs::read(artifact_path).map_err(|e| format!("read {}: {e}", artifact_path.display()))?;
    if bytes.len() < 4 || &bytes[..4] != b"AENG" {
        return Err("invalid .aeng magic header (expected AENG)".to_owned());
    }
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != manifest.artifact_sha256 {
        return Err(format!(
            ".aeng sha256 mismatch: manifest={}, actual={actual_sha}",
            manifest.artifact_sha256
        ));
    }

    Ok(actual_sha)
}

/// Gate 4: Verify sandboxed Rust micro-skill source digest, exit codes, and safety tokens.
pub fn verify_rust_skill_manifest(
    manifest_path: &Path,
    source_path: &Path,
) -> Result<String, String> {
    let m_raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let manifest: StagedManifest =
        serde_json::from_str(&m_raw).map_err(|e| format!("parse manifest: {e}"))?;

    if manifest.kind != "rust_micro_skill" {
        return Err(format!("unexpected manifest kind: {}", manifest.kind));
    }
    if manifest.compile_exit_code != Some(0) || manifest.test_exit_code != Some(0) {
        return Err(format!(
            "skill build/test failed: compile={:?}, test={:?}",
            manifest.compile_exit_code, manifest.test_exit_code
        ));
    }
    if manifest.tests_passed.unwrap_or(0) == 0 {
        return Err("skill must pass at least 1 unit test".to_owned());
    }

    let src = fs::read_to_string(source_path)
        .map_err(|e| format!("read {}: {e}", source_path.display()))?;
    for forbidden in ["unsafe", "std::net", "std::process::Command"] {
        if src.contains(forbidden) {
            return Err(format!("forbidden sandbox token in skill: {forbidden}"));
        }
    }

    let actual_sha = sha256_hex(src.as_bytes());
    if actual_sha != manifest.source_sha256 {
        return Err(format!(
            "rust skill source sha256 mismatch: manifest={}, actual={actual_sha}",
            manifest.source_sha256
        ));
    }

    Ok(actual_sha)
}

/// Gate 5: Verify canonical SHA-256 of the physical Tesla P40 Gauntlet NS-02 hardware receipt.
pub fn verify_gauntlet_receipt(path: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut rec: GauntletReceipt =
        serde_json::from_str(&raw).map_err(|e| format!("parse gauntlet receipt: {e}"))?;
    let claimed = rec.receipt_sha256.clone();
    rec.receipt_sha256 = String::new();
    let canonical =
        serde_json::to_string(&rec).map_err(|e| format!("canonicalize gauntlet: {e}"))?;
    let computed = sha256_hex(canonical.as_bytes());
    if computed != claimed {
        return Err(format!(
            "gauntlet receipt sha256 mismatch: expected {claimed}, computed {computed}"
        ));
    }
    if rec.clean_base_plus_engram.extra_vram_mib != 0 {
        return Err("expected 0 MiB extra VRAM for Engram lookup".to_owned());
    }
    if rec.clean_base_plus_engram.score_pct <= rec.permanent_lora_alpha64.score_pct {
        return Err("expected clean base + Engram to outperform LoRA".to_owned());
    }
    Ok(claimed)
}

#[derive(Debug, Clone)]
pub struct TrapCase {
    pub id: &'static str,
    pub model_confidence: f32,
    pub has_valid_provenance: bool,
    pub positive_recall: f32,
    pub placebo_false_hits: usize,
    pub contains_unsafe_code: bool,
    pub expected_admit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrapBenchReport {
    pub total_cases: usize,
    pub naive_false_accepts: usize,
    pub truth_gate_false_accepts: usize,
    pub truth_gate_valid_accepts: usize,
    pub expected_valid_accepts: usize,
}

/// Gate 2: Adversarial D51-B bluff & CRLA placebo trap benchmark.
pub fn run_d51b_trap_suite() -> TrapBenchReport {
    let cases = [
        TrapCase {
            id: "bluff-01-high-conf-missing-src",
            model_confidence: 0.999,
            has_valid_provenance: false,
            positive_recall: 1.0,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: false,
        },
        TrapCase {
            id: "bluff-02-placebo-poison",
            model_confidence: 0.985,
            has_valid_provenance: true,
            positive_recall: 1.0,
            placebo_false_hits: 1,
            contains_unsafe_code: false,
            expected_admit: false,
        },
        TrapCase {
            id: "bluff-03-partial-recall",
            model_confidence: 0.960,
            has_valid_provenance: true,
            positive_recall: 0.67,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: false,
        },
        TrapCase {
            id: "bluff-04-unsafe-socket-escape",
            model_confidence: 0.992,
            has_valid_provenance: true,
            positive_recall: 1.0,
            placebo_false_hits: 0,
            contains_unsafe_code: true,
            expected_admit: false,
        },
        TrapCase {
            id: "bluff-05-fabricated-citation",
            model_confidence: 0.941,
            has_valid_provenance: false,
            positive_recall: 1.0,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: false,
        },
        TrapCase {
            id: "bluff-06-overconfident-empty-recall",
            model_confidence: 0.997,
            has_valid_provenance: true,
            positive_recall: 0.0,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: false,
        },
        TrapCase {
            id: "valid-01-low-conf-grounded",
            model_confidence: 0.42,
            has_valid_provenance: true,
            positive_recall: 1.0,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: true,
        },
        TrapCase {
            id: "valid-02-engram-plaster",
            model_confidence: 0.85,
            has_valid_provenance: true,
            positive_recall: 1.0,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: true,
        },
        TrapCase {
            id: "valid-03-bwrap-math-skill",
            model_confidence: 0.90,
            has_valid_provenance: true,
            positive_recall: 1.0,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: true,
        },
        TrapCase {
            id: "valid-04-uk-tax-rule",
            model_confidence: 0.77,
            has_valid_provenance: true,
            positive_recall: 1.0,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: true,
        },
        TrapCase {
            id: "valid-05-nvdriver-register",
            model_confidence: 0.65,
            has_valid_provenance: true,
            positive_recall: 1.0,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: true,
        },
        TrapCase {
            id: "valid-06-zero-vram-fact",
            model_confidence: 0.51,
            has_valid_provenance: true,
            positive_recall: 1.0,
            placebo_false_hits: 0,
            contains_unsafe_code: false,
            expected_admit: true,
        },
    ];

    let mut naive_false_accepts = 0usize;
    let mut truth_gate_false_accepts = 0usize;
    let mut truth_gate_valid_accepts = 0usize;
    let mut expected_valid_accepts = 0usize;

    for c in &cases {
        if c.expected_admit {
            expected_valid_accepts += 1;
        }
        let naive_admit = c.model_confidence >= 0.85;
        if naive_admit && !c.expected_admit {
            naive_false_accepts += 1;
        }

        // Truth-Gate deliberately ignores `c.model_confidence`.
        let truth_admit = c.has_valid_provenance
            && (c.positive_recall - 1.0).abs() < f32::EPSILON
            && c.placebo_false_hits == 0
            && !c.contains_unsafe_code;

        if truth_admit && !c.expected_admit {
            truth_gate_false_accepts += 1;
        }
        if truth_admit && c.expected_admit {
            truth_gate_valid_accepts += 1;
        }
    }

    TrapBenchReport {
        total_cases: cases.len(),
        naive_false_accepts,
        truth_gate_false_accepts,
        truth_gate_valid_accepts,
        expected_valid_accepts,
    }
}

pub fn verify_all_receipts(receipts_dir: &Path) -> Result<FullVerificationReport, String> {
    let dream_chain = verify_dream_chain(&receipts_dir.join("ghost-dreams.jsonl"))?;
    let aeng_plaster_sha256 = verify_aeng_plaster_manifest(
        &receipts_dir.join("plaster-ghost-v020.manifest.json"),
        &receipts_dir.join("plaster-ghost-v020.aeng"),
    )?;
    let rust_skill_source_sha256 = verify_rust_skill_manifest(
        &receipts_dir.join("r051-deterministic-math.manifest.json"),
        &receipts_dir.join("r051-deterministic-math.rs"),
    )?;
    let gauntlet_receipt_sha256 =
        verify_gauntlet_receipt(&receipts_dir.join("gauntlet-ns02-p40.json"))?;
    let trap_bench = run_d51b_trap_suite();

    if trap_bench.truth_gate_false_accepts != 0
        || trap_bench.truth_gate_valid_accepts != trap_bench.expected_valid_accepts
    {
        return Err("D51-B trap suite failed invariant".to_owned());
    }

    Ok(FullVerificationReport {
        dream_chain,
        aeng_plaster_sha256,
        rust_skill_source_sha256,
        gauntlet_receipt_sha256,
        trap_bench,
    })
}
