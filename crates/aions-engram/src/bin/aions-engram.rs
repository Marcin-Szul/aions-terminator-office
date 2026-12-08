// darkstar-header-v1 | AUTHOR: Klaudia (claude-freelance, ai-left-1) | 2026-12-08 | aions-engram CLI: build / info / lookup
// v1.1: safe owned loader everywhere; `--expect-sha256 <hex>` pins the whole file out-of-band (build prints the digest).
use aions_engram::{load_seed_jsonl, EngramBuilder, EngramStore};
use std::time::Instant;

fn usage() -> ! {
    eprintln!("usage:\n  aions-engram build <seed.jsonl> <out.aeng>\n  aions-engram info [--expect-sha256 HEX] <file.aeng>\n  aions-engram lookup [--expect-sha256 HEX] <file.aeng> [--max N] <prompt...>");
    std::process::exit(2)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let expect = match take_expect(&mut args) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("ERR: {e}");
            std::process::exit(2);
        }
    };
    let Some(cmd) = args.first() else { usage() };
    let result = match cmd.as_str() {
        "build" if args.len() == 3 => build(&args[1], &args[2]),
        "build" if expect.is_some() => usage(),
        "info" if args.len() == 2 => info(&args[1], expect),
        "lookup" if args.len() >= 3 => lookup(&args[1], &args[2..], expect),
        _ => usage(),
    };
    if let Err(e) = result {
        eprintln!("ERR: {e}");
        std::process::exit(1);
    }
}

fn build(seed: &str, out: &str) -> Result<(), Box<dyn std::error::Error>> {
    let facts = load_seed_jsonl(&std::fs::read_to_string(seed)?)?;
    let mut b = EngramBuilder::new();
    let n = facts.len();
    for f in facts {
        b.add_fact(f)?;
    }
    let digest = b.write(out)?;
    let s = EngramStore::open_with_expected_sha256(out, Some(digest))?;
    let i = s.info();
    println!("built {out}: {n} facts, {} index entries / {} slots, {} bytes, header_sha256={}", i.n_entries, i.index_slots, i.file_len, i.header_sha256);
    println!("file_sha256={}  (pin with --expect-sha256)", hex(&digest));
    Ok(())
}

fn info(path: &str, expect: Option<[u8; 32]>) -> Result<(), Box<dyn std::error::Error>> {
    let s = EngramStore::open_with_expected_sha256(path, expect)?;
    println!("{:#?}", s.info());
    Ok(())
}

fn lookup(path: &str, rest: &[String], expect: Option<[u8; 32]>) -> Result<(), Box<dyn std::error::Error>> {
    let (max, words) = match rest {
        [flag, n, words @ ..] if flag == "--max" => (n.parse()?, words),
        words => (5usize, words),
    };
    if words.is_empty() {
        usage();
    }
    let prompt = words.join(" ");
    let s = EngramStore::open_with_expected_sha256(path, expect)?;
    let t = Instant::now();
    let hits = s.lookup_prompt(&prompt, max);
    let us = t.elapsed().as_secs_f64() * 1e6;
    for h in &hits {
        println!("[{:>3}] {} ({}) keys={}\n      {}", h.score, h.key, h.domain.as_str(), h.matched_keys, h.text);
    }
    println!("{} hit(s) in {us:.1} us", hits.len());
    Ok(())
}

/// Remove `--expect-sha256 <hex>` from the arguments and parse it (64 hex chars).
fn take_expect(args: &mut Vec<String>) -> Result<Option<[u8; 32]>, String> {
    let Some(i) = args.iter().position(|a| a == "--expect-sha256") else { return Ok(None) };
    if i + 1 >= args.len() {
        return Err("--expect-sha256 needs a value".into());
    }
    let h = args.remove(i + 1);
    args.remove(i);
    parse_hex32(&h).map(Some)
}

fn parse_hex32(h: &str) -> Result<[u8; 32], String> {
    let h = h.trim();
    if h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("--expect-sha256 must be 64 hex chars, got {:?}", h));
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|x| format!("{x:02x}")).collect()
}
