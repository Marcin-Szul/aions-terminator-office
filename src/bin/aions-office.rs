// darkstar-header-v1 | AUTHOR: Consigliere (Gravi, right-pty-1) | 2026-12-06 | Pure Rust aions-office CLI (Typst PDF, Styled DOCX, ECMA-376 XLSX)
use serde_json::Value;
use std::path::PathBuf;
use aions_terminator_office::office_pro;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 || args[2] != "--spec" {
        eprintln!("usage: aions-office <publish|sheet> --spec <spec.json>");
        std::process::exit(2);
    }
    let cmd = args[1].as_str();
    let spec_raw = match std::fs::read_to_string(&args[3]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERR_SPEC_READ: {e}");
            std::process::exit(1);
        }
    };
    let spec: Value = match serde_json::from_str(&spec_raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERR_SPEC_JSON: {e}");
            std::process::exit(1);
        }
    };
    let ws = spec
        .get("workspace")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .unwrap_or_else(office_pro::default_workspace);
    let res = match cmd {
        "publish" => office_pro::publish_document(&ws, &spec),
        "sheet" => office_pro::build_spreadsheet(&ws, &spec),
        _ => Err(format!("unknown subcommand: {cmd}")),
    };
    match res {
        Ok(out) => println!("{out}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
