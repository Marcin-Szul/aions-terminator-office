// SPDX-License-Identifier: MIT
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

const DEMO_CONTRACT_JSON: &str =
    include_str!("../../examples/ai_governance_quota_guard/contract.json");
const DEMO_IMPL_RS: &str =
    include_str!("../../examples/ai_governance_quota_guard/pipi_forged_impl.rs");

fn parse_global_dir(args: &[String]) -> Result<(PathBuf, Vec<String>), String> {
    let mut dir: Option<PathBuf> = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--dir" {
            let Some(v) = args.get(i + 1) else {
                return Err("missing path after --dir".to_string());
            };
            dir = Some(PathBuf::from(v));
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    let resolved = dir
        .or_else(|| {
            std::env::var("SPITFIRE_DIR")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            std::env::var("AIONS_SPITFIRE_DIR")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(".spitfire"));
    Ok((resolved, rest))
}

fn account_id() -> String {
    std::env::var("SPITFIRE_ACCOUNT_ID")
        .ok()
        .or_else(|| std::env::var("AIONS_SPITFIRE_ACCOUNT_ID").ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "oss_local".to_string())
}

fn print_help() {
    println!(
        "\
spitfire {} — Deterministic Verification & Formal Contract Forge for AI Agents

USAGE:
  spitfire [--dir <STATE_DIR>] <COMMAND> [ARGS...]

COMMANDS:
  demo                                         Run end-to-end offline AI governance verification demo
  seed-matrices                                Install all 14 built-in starter matrices (MIT/Apache-2.0)
  catalog                                      List installed matrices
  matrix-info <matrix_id>                      Inspect a matrix definition
  install-matrix <file.matrix.json>            Validate and install a custom matrix
  fire-matrix <matrix_id> <artifact_id> [json] Synthesize & sandbox-verify a matrix artifact
  fire <spec.json> [--chamber K] [--need T]    Synthesize & verify from a raw chamber spec
  lock-contract <contract.json>                Lock an immutable RUST_ANVIL acceptance contract
  contracts                                    List locked contracts
  contract-info <contract_id>                  Inspect a locked contract
  forge-contract <contract_id> <id> <impl.rs>  Verify candidate Rust impl in bwrap --unshare-net
  list                                         List staged/approved/rejected manifests
  show <artifact_id>                           Inspect a manifest receipt
  approve <artifact_id> <token>                Approve a verified staged artifact
  reject <artifact_id> [reason]                Reject a staged artifact
  entitlement <user_id> [now_unix]             Evaluate plan entitlement
  grant-pro <user_id> <paid_until_unix>        Record pro entitlement
  help | --help | -h                           Show this help

STATE DIR RESOLUTION:
  --dir <path>  >  $SPITFIRE_DIR  >  $AIONS_SPITFIRE_DIR  >  ./.spitfire",
        env!("CARGO_PKG_VERSION")
    );
}

fn run_demo(dir: &PathBuf) -> Result<i32, String> {
    let t0 = Instant::now();
    let seeded = spitfire::seed_starter_matrices(dir)?;
    let caller = account_id();

    let fsm = spitfire::fire_matrix_for_account(
        dir,
        &caller,
        spitfire::unix_now(),
        "ai_agent_tool_gate",
        "demo_tool_gate",
        &BTreeMap::new(),
    )?;

    let quota = spitfire::fire_matrix_for_account(
        dir,
        &caller,
        spitfire::unix_now(),
        "multi_tenant_token_quota",
        "demo_tenant_quota",
        &BTreeMap::new(),
    )?;

    let v: serde_json::Value =
        serde_json::from_str(DEMO_CONTRACT_JSON).map_err(|e| format!("parse demo contract: {e}"))?;
    let cid = v["contract_id"].as_str().ok_or("missing contract_id")?;
    let cname = v["crate_name"].as_str().ok_or("missing crate_name")?;
    let brief = v["brief"].as_str().ok_or("missing brief")?;
    let starter = v["starter_lib_rs"].as_str().ok_or("missing starter_lib_rs")?;
    let tests = v["immutable_tests_rs"]
        .as_str()
        .ok_or("missing immutable_tests_rs")?;
    let contract_view = spitfire::lock_contract(dir, cid, cname, brief, starter, tests)?;
    let anvil = spitfire::forge_contract(dir, cid, "demo_quota_guard", DEMO_IMPL_RS)?;

    let elapsed_ms = t0.elapsed().as_millis();
    println!("SPITFIRE v{} — Offline AI Governance Verification Demo", env!("CARGO_PKG_VERSION"));
    println!("state_dir: {} | seeded_matrices: {}", dir.display(), seeded);
    println!(
        "  [1/3] STATE_MACHINE  ai_agent_tool_gate       -> status={} sha256={}...",
        fsm.status,
        &fsm.artifact_sha256[..16.min(fsm.artifact_sha256.len())]
    );
    println!(
        "  [2/3] DATA_CONTRACT  multi_tenant_token_quota -> status={} sha256={}...",
        quota.status,
        &quota.artifact_sha256[..16.min(quota.artifact_sha256.len())]
    );
    println!(
        "  [3/3] RUST_ANVIL     ai_governance_quota_guard -> status={} test_exit={} tests_sha256={}... artifact_sha256={}...",
        anvil.status,
        anvil.test_exit_code,
        &contract_view.tests_sha256[..16.min(contract_view.tests_sha256.len())],
        &anvil.artifact_sha256[..16.min(anvil.artifact_sha256.len())]
    );
    println!("DEMO_OK elapsed_ms={elapsed_ms} sandbox=bwrap --unshare-net");
    Ok(0)
}

fn run(raw_args: &[String]) -> Result<i32, String> {
    let (dir, args) = parse_global_dir(raw_args)?;
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return Ok(0);
    };
    match cmd {
        "help" | "--help" | "-h" => {
            print_help();
            Ok(0)
        }
        "demo" => {
            let demo_dir = if raw_args.iter().any(|a| a == "--dir")
                || std::env::var_os("SPITFIRE_DIR").is_some()
                || std::env::var_os("AIONS_SPITFIRE_DIR").is_some()
            {
                dir
            } else {
                PathBuf::from(".spitfire-demo")
            };
            run_demo(&demo_dir)
        }
        "fire" => {
            let Some(spec_path) = args.get(1) else {
                return Ok(2);
            };
            let mut chamber: Option<String> = None;
            let mut need = String::new();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--chamber" => {
                        let Some(v) = args.get(i + 1) else {
                            return Ok(2);
                        };
                        chamber = Some(v.clone());
                        i += 2;
                    }
                    "--need" => {
                        let Some(v) = args.get(i + 1) else {
                            return Ok(2);
                        };
                        need = v.clone();
                        i += 2;
                    }
                    _ => return Ok(2),
                }
            }
            let spec_json = std::fs::read_to_string(spec_path)
                .map_err(|e| format!("read {spec_path}: {e}"))?;
            let m = spitfire::fire_spec_json(&dir, &spec_json, chamber.as_deref(), &need)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "list" => {
            let list = spitfire::list_manifests(&dir)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "show" => {
            let Some(id) = args.get(1) else {
                return Ok(2);
            };
            let m = spitfire::load_manifest(&dir, id)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "approve" => {
            let (Some(id), Some(tok)) = (args.get(1), args.get(2)) else {
                return Ok(2);
            };
            let m = spitfire::approve_staged(&dir, id, tok)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "reject" => {
            let Some(id) = args.get(1) else {
                return Ok(2);
            };
            let reason = args[2..].join(" ");
            let m = spitfire::reject_staged(&dir, id, &reason)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "catalog" => {
            let list = spitfire::summarize_catalog(&dir)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "matrix-info" => {
            let Some(mid) = args.get(1) else {
                return Ok(2);
            };
            let m = spitfire::get_matrix(&dir, mid)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "seed-matrices" => {
            let count = spitfire::seed_starter_matrices(&dir)?;
            println!("{{\"seeded\":{count}}}");
            Ok(0)
        }
        "install-matrix" => {
            let Some(path) = args.get(1) else {
                return Ok(2);
            };
            let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            let receipt = spitfire::install_community_matrix(&dir, &raw)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "fire-matrix" => {
            let (Some(mid), Some(id)) = (args.get(1), args.get(2)) else {
                return Ok(2);
            };
            let params: BTreeMap<String, serde_json::Value> = match args.get(3) {
                Some(raw) => serde_json::from_str(raw).map_err(|e| format!("params json: {e}"))?,
                None => BTreeMap::new(),
            };
            let m = spitfire::fire_matrix_for_account(
                &dir,
                &account_id(),
                spitfire::unix_now(),
                mid,
                id,
                &params,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "grant-pro" => {
            let (Some(uid), Some(until_s)) = (args.get(1), args.get(2)) else {
                return Ok(2);
            };
            let until = until_s
                .parse::<u64>()
                .map_err(|e| format!("paid_until_unix: {e}"))?;
            spitfire::grant_paid_subscription(&dir, uid, until)?;
            println!("{{\"user_id\":{uid:?},\"paid_until_unix\":{until}}}");
            Ok(0)
        }
        "lock-contract" => {
            let Some(path) = args.get(1) else {
                return Ok(2);
            };
            let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            let v: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))?;
            let cid = v
                .get("contract_id")
                .and_then(|x| x.as_str())
                .ok_or("missing contract_id")?;
            let cname = v
                .get("crate_name")
                .and_then(|x| x.as_str())
                .ok_or("missing crate_name")?;
            let brief = v
                .get("brief")
                .and_then(|x| x.as_str())
                .ok_or("missing brief")?;
            let starter = v
                .get("starter_lib_rs")
                .and_then(|x| x.as_str())
                .ok_or("missing starter_lib_rs")?;
            let tests = v
                .get("immutable_tests_rs")
                .and_then(|x| x.as_str())
                .ok_or("missing immutable_tests_rs")?;
            let view = spitfire::lock_contract(&dir, cid, cname, brief, starter, tests)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&view).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "contracts" => {
            let list = spitfire::list_contracts(&dir)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "contract-info" => {
            let Some(cid) = args.get(1) else {
                return Ok(2);
            };
            let view = spitfire::get_contract_view(&dir, cid)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&view).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "forge-contract" => {
            let (Some(cid), Some(id), Some(impl_path)) = (args.get(1), args.get(2), args.get(3))
            else {
                return Ok(2);
            };
            let impl_rs =
                std::fs::read_to_string(impl_path).map_err(|e| format!("read {impl_path}: {e}"))?;
            let m = spitfire::forge_contract(&dir, cid, id, &impl_rs)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        "entitlement" => {
            let Some(uid) = args.get(1) else {
                return Ok(2);
            };
            let now = match args.get(2) {
                Some(s) => s.parse::<u64>().map_err(|e| format!("now_unix: {e}"))?,
                None => spitfire::unix_now(),
            };
            let ent = spitfire::evaluate_entitlement(&dir, uid, now)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&ent).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        _ => Ok(2),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(0) => {}
        Ok(code) => {
            print_help();
            std::process::exit(code);
        }
        Err(e) => {
            eprintln!("spitfire: {e}");
            std::process::exit(1);
        }
    }
}
