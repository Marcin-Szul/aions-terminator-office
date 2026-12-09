# AIONS Cortex Benchmarks & Cryptographic Receipt Verifier

[![CI](https://github.com/Marcin-Szul/aions-cortex-benchmarks/actions/workflows/ci.yml/badge.svg)](https://github.com/Marcin-Szul/aions-cortex-benchmarks/actions/workflows/ci.yml)

**Open Verifier, Closed Engine.**  
Pure-Rust cryptographic verifier and adversarial anti-hallucination trap suite for **AIONS FGI-CORTEX** (`Ghost in the Shell v0.2` + `AIONS-Engram v2.0`).

> **5-Second Verification (Zero GPU, Zero Python, Zero Network):**
> ```bash
> git clone https://github.com/Marcin-Szul/aions-cortex-benchmarks.git
> cd aions-cortex-benchmarks
> cargo run -- verify receipts
> cargo run -- trap-bench
> ```

## Why This Exists

Most AI agent frameworks report self-assessed confidence scores (`0.99`) while silently hallucinating citations, contaminating memory with placebo facts, or degrading base reasoning when fine-tuned with LoRA.

This repository publishes the **result files from our physical `Tesla P40 (24 GiB)` + `Tesla M60 (8 GiB)` lab, each with a `SHA-256` integrity hash,** alongside an **open, MIT-licensed Rust verifier**. The hashes prove the files have not been altered since publication; they are not signatures and do not by themselves prove how the numbers were produced. The verifier lets anyone check file integrity and re-run the synthetic trap suites — without exposing our proprietary `FGI-CORTEX` or `CBMS` runtime engines.

## Verified Hardware & Adversarial Results

| Benchmark / Invariant | Baseline / Naive Approach | AIONS FGI-CORTEX Result | Evidence file |
|---|---|---|---|
| **Gauntlet Reasoning (`EXP-NS-02`, Tesla P40)** | Permanent LoRA (`alpha=64`): `5/25 (20.0%)` on its own 25-case run | **Clean Base + Engram: `26/32 (81.25%)`** on a 32-case run (different case sets, so not a like-for-like comparison) | `0 MiB` extra VRAM, `19–52 µs` lookup ([`gauntlet-ns02-p40.json`](receipts/gauntlet-ns02-p40.json)) |
| **`D51-B` Bluff Trap (12 synthetic test cases: 6 bluffs, 6 grounded; run by `cargo test`)** | Confidence `>= 0.85`: `6/6 (100%)` bluffs accepted | **Truth-Gate: `0/6` bluffs accepted, `6/6` grounded** | Ignores `model_confidence`; ledger shows 2 demo rejections ([`d51b-rejected-ledger.jsonl`](receipts/d51b-rejected-ledger.jsonl)) |
| **Zero-VRAM Fact Plaster (`.aeng`)** | Vector DB / RAG GPU overhead | **`30 µs` lookup, `1.0` recall, `0` placebo hits** | `AENG` magic + SHA-256 ([`plaster-ghost-v020.manifest.json`](receipts/plaster-ghost-v020.manifest.json)) |
| **Autonomic Dream / Adrenaline Chain** | Unbounded sampling / silent drift | **`temp=0.0` on anomalies, `temp=0.8` in REM** | Hash-chained JSONL ([`ghost-dreams.jsonl`](receipts/ghost-dreams.jsonl)) |
| **Hermetic Skill Forge (`bwrap --unshare-net`)** | Unsandboxed `eval` / `exec` | **`compile=0`, `test=0`, `0` network/unsafe tokens** | Deterministic math skill ([`r051-deterministic-math.manifest.json`](receipts/r051-deterministic-math.manifest.json)) |

## Upstream Pure-Rust Contributions

We build in the open where it strengthens the Rust AI & systems ecosystem:
- [`nvdriver/nvdriver#969`](https://github.com/nvdriver/nvdriver/pull/969), [`#970`](https://github.com/nvdriver/nvdriver/pull/970), [`#986`](https://github.com/nvdriver/nvdriver/pull/986) — **3/3 MERGED** (`#![no_std]` Rust GPU driver fixes for Tesla M60/P40, verified by us on a physical Tesla P40).
- [`aaif-goose/goose#14116`](https://github.com/aaif-goose/goose/pull/14116) — **40/40 CI PASS** (`github_copilot` non-streaming HTTP retry).
- [`modelcontextprotocol/rust-sdk#1608`](https://github.com/modelcontextprotocol/rust-sdk/pull/1608) — Request-wise SSE priming `sse_retry` propagation & shared `LocalSessionManager` isolation.
- [`Marcin-Szul/aions-terminator-office`](https://github.com/Marcin-Szul/aions-terminator-office) — Open-source pure-Rust Office, `aions-engram`, and `oi-kit-embedded` suite.

## Licensing & Commercial Pilots

- **This repository (`aions-cortex-benchmarks`):** MIT License — free to clone, run, audit, and integrate into your own CI.
- **Production Engines (`AIONS FGI-CORTEX`, `CBMS`, `Neural Socket`):** Proprietary commercial software. For enterprise pilots, air-gapped deployments, or licensing inquiries: **[https://aions.lore-arc.org](https://aions.lore-arc.org)**.
