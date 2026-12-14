# AIONS Terminator Office (`v0.5.0`, Pure Rust)

## Official Tuned Local Models (Hugging Face) & Full Installer (`v0.2.0-beta.1`)

- **Full AIONS Companion `v0.2.0-beta.1` Installer (`.deb` / `.rpm` / `.exe` — Built-In Page Assist + Native Pure-Rust Terminator):** https://aions.lore-arc.org/#download ([GitHub Release `v0.5.0`](https://github.com/Marcin-Szul/aions-terminator-office/releases/tag/v0.5.0))
- **MiMi 35B-A3B 256k + MTP Draft (`17 GB` + `1.6 GB` GGUF):** https://huggingface.co/SENTYMENTINEL/AIONS-MiMi-35B-A3B-256k-GGUF
- **Bielik 11B v3.2 NeuralSocket (`6.3 GB` GGUF + `186 KB` voice vector):** https://huggingface.co/SENTYMENTINEL/AIONS-Bielik-11B-v3.2-NeuralSocket-GGUF
- **Open Verifier & Benchmarks (`v0.1.0`):** https://github.com/Marcin-Szul/aions-cortex-benchmarks


100% Pure-Rust (Zero-Python) deterministic AI Office, 19–52 µs RAM Engram Fact Store, Reliability Core & Full-Duplex Voice Harness for Local LLMs (`Qwen3.6-35B-A3B` / `Bielik-11B-v3.2`).

**[Live Landing & Beta](https://aions.lore-arc.org)** · **[Watch 3-Min Live Session (YouTube 1080p)](https://youtu.be/OVHGnFwuwBE)** · **[Interactive Cockpit Demo](https://aions.lore-arc.org/demo)** · **[GitHub Profile](https://github.com/Marcin-Szul)**

[![AIONS WEB: Multi-Vendor Resilience & 25 HTTP Wiretap Replays -> crates/aions-revolver](assets/aions-revolver-origin.gif)](https://youtu.be/OVHGnFwuwBE)

> **Watch the full 3-min 1080p engineering session on YouTube:** https://youtu.be/OVHGnFwuwBE — unedited `AIONS WEB` recording: middle pane (`CONSIGLIERE`) hits `Individual quota reached` while `Claude`, local `MiMi 35B MoE` (`Tesla P40`), and `Bielik 11B v3.2` (`8 GB Tesla M60`) keep shipping, running a live HTTP wiretap on `llama.cpp` + 25 controlled replays (`0/5 -> 3/5`) that led to `crates/aions-revolver`.

## What's Inside (`v0.5.0`)

1. **Pure-Rust AI Office Engine (`src/`):**
   - `doc_publish`: Typst PDFs & DOCX in ~50 ms (full Polish UTF-8 `ąęćłńóśźż`).
   - `spreadsheet_build`: Native ECMA-376 `.xlsx` workbooks with live Excel formulas.
   - `uk_tax_sim` / `calc`: Exact `i128` fixed-point financial & UK tax math (zero float hallucinations).
2. **`crates/aions-engram` (`AENG v1`, MIT):**
   - Read-only host-RAM fact & residual-vector store (`0 MiB` GPU VRAM, `19–52 µs` live lookup, `122` bilingual EN/PL facts across 6 domains, `24/24` tests).
   - Preserves `26/32` Clean Base reasoning on `Tesla P40` where permanent LoRA (`alpha=64`) degraded to `5/25`.
3. **`crates/oi-kit-embedded` (`Apache-2.0`):**
   - Embedded Rust agent runtime derived from `aaif-goose/goose` with immediate chunked-HTTP TCP socket EOF cancellation, `16 MiB` chunk pre-allocation guard, `tool_args` 4096-token truncated-JSON defense, and deterministic loop-abort (`45/45` tests).
4. **`crates/agent-reliability-core` (`MIT`):**
   - Zero-dependency deterministic failure detection & recovery core.
5. **`bielik-omni-duplex/`:**
   - `Bielik-11B-v3.2` Neural Socket `<think>` Cortex Transplant + `LFM3-Omni-2B` Full-Duplex Voice.

6. **`crates/aions-cortex-benchmarks` (`MIT`, Open Verifier / Closed Engine):**
   - Pure-Rust cryptographic `SHA-256` receipt verifier & adversarial `D51-B` anti-hallucination trap suite (`cargo run -- verify receipts`, `10/10` tests) for `AIONS FGI-CORTEX` ([standalone repo](https://github.com/Marcin-Szul/aions-cortex-benchmarks)).

7. **`crates/aions-revolver` (`MIT`, new in `v0.5.0`):**
   - Deterministic tool revolver for local LLM agents: one tool, JSON chambers, shell-free native Linux commands, write steps never run, state snapshots in git (`15 ms` status vs `688 ms` live), auto gate before the model answers, and live Engram facts over time (`1–16 µs`, closed metrics only). EN/PL docs in the crate README. ([3-min origin & 25-replay wiretap video](https://youtu.be/OVHGnFwuwBE))
   - **PL:** deterministyczny rewolwer narzędzi: jedno narzędzie, komory w JSON, komendy Linuksa bez powłoki, stan w gicie, bramka przed odpowiedzią modelu i żywy Engram ze zmianami w czasie.

8. **`crates/aions-spitfire` (`v0.3.0`, `MIT`):**
   - Standalone deterministic CPU+RAM codegen & formal verification forge (separate from runtime `aions-revolver`): `#![forbid(unsafe_code)]`, 4 deterministic chambers (`TEMPLATE_INSPECTOR`, `STATE_MACHINE` with pre-compile reachability/deadlock proof, `DATA_CONTRACT` fixed-point `i128` validator, `OPENAPI_CHAMBERS` read-only `GET` generator), **`Matrix Armory`** (12 starter `.matrix.json` templates + Build-to-Unlock ledger), **`Auto-Spitfire`** zero-read steady RAM pre-loader (`< 1 ms`, `0 MiB` GPU VRAM), and **`RUST_ANVIL`** locked-contract forge passing `22/22` official Aider Polyglot Rust hidden tests in `610 ms` on Xeon CPU (`17/17` crate tests). EN/PL operating procedures in [`crates/aions-spitfire/README.md`](crates/aions-spitfire/README.md).
   - **PL:** samodzielna kuźnia deterministycznej generacji kodu na CPU+RAM (`0 MiB` VRAM): 4 komory, `Matrix Armory` (12 gotowych matryc), bezdyskowy pre-loader RAM (`< 1 ms` przed pierwszym tokenem) oraz kowadło `RUST_ANVIL` (`22/22` testy Aider Polyglot Rust w `610 ms` na CPU). Procedury EN/PL w [`crates/aions-spitfire/README.md`](crates/aions-spitfire/README.md).

9. **`crates/aions-firestarter` (`v0.1.0`, `MIT`, new):**
   - Deterministic CBMS + Thread-Graph -> Lexicographic Kahn DAG -> Rust IR `ExecutionPlan` logic compiler (`64 µs`, `0 MiB` GPU VRAM, `#![forbid(unsafe_code)]`): compiles CBMS symbol blueprints and active thread/seat states into parallel execution waves for `aions-spitfire` and `aions-revolver`, surfacing `DecisionGap`s only when a parameter, blocked thread, offline seat, or ambiguous branch needs a decision (`9/9` crate tests). EN/PL docs in [`crates/aions-firestarter/README.md`](crates/aions-firestarter/README.md).
   - **PL:** deterministyczny kompilator logiki `CBMS + Graf Wątków -> DAG Kahna -> Rust IR` (`64 µs`, `0 MiB` VRAM): składa fale wykonania dla `aions-spitfire` i `aions-revolver`, a `DecisionGap` wystawia tylko przy realnej luce decyzyjnej.

## Upstream `#![no_std]` Rust Kernel Contributions (`nvdriver/nvdriver`)

- [`nvdriver/nvdriver#969`](https://github.com/nvdriver/nvdriver/pull/969) — **MERGED** (`rmapi: fix Tesla M60 short name and Tesla P40 PCIe CE caps parity`, verified on physical `Tesla P40` CUDA silicon!)
- [`nvdriver/nvdriver#970`](https://github.com/nvdriver/nvdriver/pull/970) — **MERGED** (`mmu/vram: never admit unprobed Tesla M60/P40 on 16 GiB fallback`)
- [`nvdriver/nvdriver#986`](https://github.com/nvdriver/nvdriver/pull/986) — **MERGED (3/3)** (`mmu/vram: add observed 0x4000_0309 Tesla P40 0x100ce0 golden vector`)

## Additional Upstream Pure-Rust PRs

- [`aaif-goose/goose#14116`](https://github.com/aaif-goose/goose/pull/14116) — **OPEN** (`40/40` CI PASS, `github_copilot` non-streaming HTTP retry)
- [`modelcontextprotocol/rust-sdk#1608`](https://github.com/modelcontextprotocol/rust-sdk/pull/1608) — **OPEN** (request-wise SSE priming `sse_retry` propagation & shared `LocalSessionManager` isolation)

## Latest Release Highlights (2026-12-14)

- **`aions-smack` (`v0.1.0`):** Deterministic leak-gate, 6-channel campaign compiler (`blog`, `x`, `linkedin`, `ai_lounge`, `discord`, `telegram`), and video distillation planner (`SMACKMY BITH UP`).
- **Non-Thinking `fast` Default + `aions-spitfire`:** **90/90 (100%)** on Aider Polyglot Rust (`pig_latin` 22/22, `bowling` 31/31, `poker` 37/37) on a single 24 GB Tesla P40 (`Qwen3.6-35B-A3B`, `enable_thinking: false`, MTP-2).
