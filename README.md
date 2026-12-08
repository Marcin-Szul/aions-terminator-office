# AIONS Terminator Office (`aions-office`)
n> **🇵🇱 SpeakLeash / Bielik 11B v3.2 + LFM3-Omni Full-Duplex + Neural Socket:** See [bielik-omni-duplex/BIELIK-NEURAL-SOCKET-OMNI-PL.md](bielik-omni-duplex/BIELIK-NEURAL-SOCKET-OMNI-PL.md) for the full pure-Rust setup & GGUF forensic notes.

**Zero-Python, 100% pure-Rust deterministic office & financial tool engine for local LLMs.**

Built for **AIONS** ([aions.lore-arc.org](https://aions.lore-arc.org)) to eliminate Python runtime bloat and LLM arithmetic hallucinations when running local models (Qwen 35B MoE, Llama, Mistral, Claude Code, Codex).

## Included Tools
- `doc_publish` (`publish`): Compiles branded Typst PDFs (~50 ms) and native OOXML `.docx` documents directly from JSON specs — zero Python, zero `python-docx`.
- `spreadsheet_build` (`sheet`): Generates native ECMA-376 `.xlsx` workbooks with **live Excel formulas** (`=SUM`, `=ROUND`, `£` currency formatting).
- `uk_tax_sim`: Exact `i128` fixed-point UK 2026/27 Ltd vs Sole Trader tax & salary simulator (zero float drift).

## Quick Test
```bash
cargo test
cargo run --release --bin aions-office -- --help
```

## Full AIONS Web & MiMi AI Secretary
- **Free Browser Workspace ($0):** [aions.lore-arc.org](https://aions.lore-arc.org) (connect your own Claude Code, Codex, Antigravity, or Ollama terminals + human team board).
- **Private Beta Invite (MiMi AI Secretary):** Hosted 35B MoE secretary with 111 tools, voice, and 2-way Telegram dispatch — request an invite at [aions.lore-arc.org/#ask](https://aions.lore-arc.org/#ask).

## New in v0.2.0 — AIONS-Engram (Sub-50µs Zero-VRAM RAM Fact Socket)

- **`crates/aions-engram` (`AENG v1`):** Read-only host-RAM fact & residual-vector store (`0 MiB` GPU VRAM, `19–52 µs` live lookup, `122` bilingual EN/PL facts across `6` domains: `aions_architecture`, `fedora_cli`, `uk_tax`, `uk_company`, `proxmox_zfs`, `gpu_inference`).
- **Why RAM Engram instead of permanent LoRA:** On our `Tesla P40` benchmark (`Qwen3.6-35B-A3B`), permanent LoRA (`alpha=64`) degraded general reasoning from `26/32` to `5/25`, whereas `AIONS-Engram` keeps the `26/32` clean base intact while injecting verified facts in microseconds.
- **Upstream `nvdriver` Rust Kernel PRs (Tesla P40 & M60):**
  - [`nvdriver/nvdriver#969`](https://github.com/nvdriver/nvdriver/pull/969) — `rmapi: fix Tesla M60 short name and Tesla P40 PCIe CE caps parity`
  - [`nvdriver/nvdriver#970`](https://github.com/nvdriver/nvdriver/pull/970) — `mmu/vram: never admit unprobed Tesla M60/P40 on 16 GiB fallback`
