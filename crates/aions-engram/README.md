<!-- darkstar-header-v1 | AUTHOR: Klaudia (claude-freelance, ai-left-1) | 2026-12-08 | AIONS-Engram prototype README -->
# aions-engram (prototype, lab only)

Read-only store in host RAM: **normalized exact phrases + content-word bi/tri-grams → domain facts + optional
i8/f32 residual row (hidden 2048, Qwen3.6-35B-A3B)**. No GPU VRAM. Deterministic ranking (score desc, fact index asc).
Format spec: top of `src/lib.rs` (`AENG` v1, 192-byte header, header + body SHA-256, 64-byte aligned sections).

```bash
cd terminator/crates/aions-engram          # own cargo workspace root (terminator/Cargo.toml untouched)
aions-engram build seed/aions_seed.jsonl /tmp/seed.aeng          # prints file_sha256=<hex>
aions-engram lookup --expect-sha256 <hex> /tmp/seed.aeng --max 3 "kiedy mija termin zeznania self assessment?"
aions-engram info --expect-sha256 <hex> /tmp/seed.aeng
cargo test --offline -p aions-engram      # 24 tests
```

## Loading and integrity contract (v1.1)
- **`EngramStore::open(path)` / `open_with_expected_sha256(path, Some(digest))`** (safe, default): the file is read once into
  an owned, immutable, 64-byte-aligned heap buffer and validated. Later writes, truncation or replacement of the file
  cannot touch the store: no SIGBUS, no aliasing UB.
- **`unsafe fn open_mmap_unchecked(&File, expected)`**: zero-copy map, same validation. The caller guarantees the file is
  not modified or truncated while mapped (see its `# Safety` doc). Use only for provably immutable files.
- **In-file hashes** (header SHA-256, body SHA-256) only detect accidental corruption: anyone can re-sign a file.
- **Out-of-file pin** (`expected_sha256`, CLI `--expect-sha256`): SHA-256 of the whole file, checked *before* any header
  field is trusted. This binds a deployment to one approved build. `EngramBuilder::write` returns that digest.
- Validation before any slice access: every header dimension/count/offset uses checked arithmetic (`EngramError::Overflow`);
  AENG v1 requires `rank == 1` with vectors and `rank == hidden == n_vectors == 0` without; every residual scale must be
  finite and non-negative.
- **Writes**: exclusive `create_new` temp file (`.<name>.tmp-<pid>-<counter>`, retried on `AlreadyExists`), `sync_all`,
  `rename`, temp removed on error; concurrent builders never share a temp file.

Measured (VM160, `cargo test`, opt-level 3): seed 37 facts p50 ≈ 8 µs / p99 ≈ 14 µs; 20,037 facts p50 ≈ 9 µs / p99 ≈ 18 µs
(lookup cost is the same for owned and mmap backing; the file is a few hundred KiB).

## T3000 Bridge (v1.3)
`terminator-agent` can load an allowlisted, out-of-file SHA-256 pinned `.aeng` store in host RAM:
- `--engram-file <path> --engram-sha256 <64-hex>` (both required together; must be in `APPROVED_ENGRAM_SHA256S` (`2e8b3bcf47802637197b777285c0166e2731e3495e26b1db540c3d27ccb9e598`) and pass load-time corpus audit)
- `--engram-admin-token-file <path>` (optional, defaults to `<state-dir>/engram-admin.token`; required Bearer token on `/v1/aions/engram/*` even under `--allow-unauthenticated-loopback`)
- `--engram-disabled` (pre-load & verify in RAM, start toggled OFF)
- `--engram-max-hits <1..8>` (default `3`), `--engram-min-score <u32>` (default `2`)
- Live monitor & runtime toggle (dedicated Bearer auth; zero Engram events on `/mimi/stream`):
  - `GET /v1/aions/engram/status` (counters, `active_turns_pinned`, `toggle_default_scope: "next_turn"`, last 32 `recent_events` without raw user text)
  - `POST /v1/aions/engram/toggle` (strict `{"enabled": bool, "immediate"?: bool}`; `immediate: false` = `next_turn` KV-safe scope; `immediate: true` = strips prepared note pre-dispatch, cancels any active B2 stream carrying an Engram note with `ERR_ENGRAM_IMMEDIATE_KILL`, and suppresses remaining tool follow-ups; malformed/truncated JSON returns `400`, >1024 B returns `413` pre-read)
  - `GET /v1/aions/engram/stream` (authenticated SSE stream emitting `engram_lookup` and `engram_toggle`)
- Active turns are pinned via RAII `ActiveTurnGuard` (never evicted by concurrent turns).

## Not done yet (next steps, need GO)
1. **Text path into MiMi/Bielik:** a pre-turn pass in `t3000` that calls `lookup_prompt(user_msg, 3)` and injects hits as a
   short `[ENGRAM]` system note (same pattern as the B2 cortex hint). No model change, testable offline.
2. **Residual path:** the row is stored and readable zero-copy, but nothing adds it to the hidden state yet. That needs a
   llama.cpp hook (control-vector style add at one layer) on Darkstar = live-service change → Owner + Consigliere GO.
3. Real vectors: derive rows from MiMi activations (mean-diff per fact, like the NS-02 dumps), not synthetic.
4. Corpus governance: UK tax figures are 2025/26 and must be re-checked each April against gov.uk.
