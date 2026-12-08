# AIONS Terminator Office (`v0.3.0`, Pure Rust)

100% Pure-Rust (Zero-Python) deterministic AI Office, Sub-50µs RAM Engram Fact Store, Reliability Core & Full-Duplex Voice Harness for Local LLMs (`Qwen3.6-35B-A3B` / `Bielik-11B-v3.2`).

**[Live Landing & Beta](https://aions.lore-arc.org)** · **[Interactive Cockpit Demo](https://aions.lore-arc.org/demo)** · **[GitHub Profile](https://github.com/Marcin-Szul)**

## What's Inside (`v0.3.0`)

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

## Upstream `#![no_std]` Rust Kernel Contributions (`nvdriver/nvdriver`)

- [`nvdriver/nvdriver#969`](https://github.com/nvdriver/nvdriver/pull/969) — **MERGED** (`rmapi: fix Tesla M60 short name and Tesla P40 PCIe CE caps parity`, verified on physical `Tesla P40` CUDA silicon!)
- [`nvdriver/nvdriver#970`](https://github.com/nvdriver/nvdriver/pull/970) — **MERGED** (`mmu/vram: never admit unprobed Tesla M60/P40 on 16 GiB fallback`)
- [`nvdriver/nvdriver#986`](https://github.com/nvdriver/nvdriver/pull/986) — **OPEN** (`mmu/vram: add observed 0x4000_0309 Tesla P40 0x100ce0 golden vector`)
