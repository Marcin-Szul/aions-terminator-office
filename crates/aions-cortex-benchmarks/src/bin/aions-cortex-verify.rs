use std::path::PathBuf;
use std::process::ExitCode;

use aions_cortex_benchmarks::{run_d51b_trap_suite, verify_all_receipts};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json_mode = args.iter().any(|a| a == "--json");
    let positional: Vec<&str> = args
        .iter()
        .filter(|a| *a != "--json")
        .map(String::as_str)
        .collect();

    match positional.first().copied() {
        Some("trap-bench") => {
            let report = run_d51b_trap_suite();
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!("=== AIONS D51-B & CRLA Trap Benchmark ===");
                println!("Total adversarial cases     : {}", report.total_cases);
                println!(
                    "Naive confidence (>=0.85)   : {}/6 bluffs falsely accepted",
                    report.naive_false_accepts
                );
                println!(
                    "AIONS Truth-Gate            : {}/6 bluffs accepted, {}/{} grounded accepted",
                    report.truth_gate_false_accepts,
                    report.truth_gate_valid_accepts,
                    report.expected_valid_accepts
                );
            }
            ExitCode::SUCCESS
        }
        Some("verify") | None => {
            let dir = positional
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("receipts"));
            match verify_all_receipts(&dir) {
                Ok(report) => {
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    } else {
                        println!("=== AIONS FGI-CORTEX Cryptographic Receipt Verification ===");
                        println!(
                            "[OK] Dream SHA-256 chain    : {} entries, head={}",
                            report.dream_chain.entries_verified, report.dream_chain.head_sha256
                        );
                        println!(
                            "[OK] .aeng Plaster (0 MiB)  : sha256={}",
                            report.aeng_plaster_sha256
                        );
                        println!(
                            "[OK] Sandboxed Rust skill   : source_sha256={}",
                            report.rust_skill_source_sha256
                        );
                        println!(
                            "[OK] Tesla P40 Gauntlet     : receipt_sha256={}",
                            report.gauntlet_receipt_sha256
                        );
                        println!(
                            "[OK] D51-B Trap Suite       : naive_false_accepts={}/6, truth_gate_false_accepts={}/6, valid={}/{}",
                            report.trap_bench.naive_false_accepts,
                            report.trap_bench.truth_gate_false_accepts,
                            report.trap_bench.truth_gate_valid_accepts,
                            report.trap_bench.expected_valid_accepts
                        );
                        println!("\nVerifier: MIT | Production FGI-CORTEX & CBMS engines: commercial (https://aions.lore-arc.org)");
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("VERIFICATION FAILED: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Some(other) => {
            eprintln!("Unknown subcommand '{other}'. Usage: aions-cortex-verify [verify [dir] | trap-bench] [--json]");
            ExitCode::from(2)
        }
    }
}
