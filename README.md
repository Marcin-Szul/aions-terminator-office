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
