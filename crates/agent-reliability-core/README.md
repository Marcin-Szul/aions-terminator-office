# agent-reliability-core

Deterministic recovery and failure detection for an autonomous AI agent harness.
Zero external dependencies (std + Linux libc via FFI) — the entire supply chain
is this crate's own source. rustc ≥ 1.70, Linux-only (hardening guarantees are
descriptor-relative and enforced at compile time on other targets).

## Quick start

```bash
cargo test          # 78 tests: unit + integration (crash, corruption, symlink attacks, disk-full, races)
cargo run --bin demo   # end-to-end synthetic agent run
cargo bench         # benchmarks → benches/RESULTS.md
```

## Modules

| Module | Responsibility |
|---|---|
| `state` | Durable task-state machine; transitions are **stage → persist projected checkpoint → commit** (transactional). Legality table + resume-target bookkeeping. |
| `checkpoint` | Crash-safe snapshot store: `magic | version | len | crc32 | payload`, saved via temp → fsync → `renameat` → dir-fsync. Every corruption mode fails loudly. |
| `obligation` | Book of side-effecting operations: Registered → IntentRecorded → Resolved{Done,Failed,Cancelled} / Ambiguous. |
| `broker` | **Typed interface to the existing trusted broker** (`TrustedBroker`: record_intent / record_outcome / lookup_outcome). Fixtures: `MemoryJournalBroker`, `FlakyBroker`, `FileJournalBroker` (crash tests). The core is *not* a broker, receipt authority, or WAL. |
| `dedup` | Repeated tool-call detection: canonical (order-insensitive) FNV-1a fingerprints, bounded LRU window. Unresolved duplicates are blocked, not retried. |
| `loopdetect` | Compiler-error loop detection over (error fingerprint, source fingerprint): **Stalled** (same error + same source ×N) and **Churning** (same error, source keeps changing). |
| `budget` | Bounded retries (deterministic seeded backoff) and hard execution budgets (tool calls, bytes, wall-clock deadline, escalations). |
| `strategy` | Governor ladder `Normal → Cautious → Degraded → HumanEscalation` + typed `ReliabilityEvent`s via the `EventSink` integration point. |
| `evidence` | Explicit acceptance criteria (`FileSha256`, `FileExists`, `FileContains`, `BrokerOutcomeDone`) re-verified by the core itself. **No API accepts an agent-generated success claim.** |
| `fsops` | Conflict-aware atomic writes + descriptor-relative path handling: `openat` family, `O_NOFOLLOW` everywhere, unpredictable `O_EXCL` temp names, temp-identity re-verification before publish, post-publish hash verification, optional cooperative `flock`, `ENOSPC`→typed errors. |
| `cancel` | Cooperative cancellation; in-flight effects record their *true* outcome — cancel never fabricates results; ambiguity comes only from crashes and is handled by reconciliation. |
| `reconcile` | Unknown-outcome probes (`FileExistsReconciler`, custom registry). Restored `IntentRecorded` obligations become `Ambiguous`; identical external effects are refused until reconciled (no blind retries). |
| `provenance` | Attributable Human–AI decision provenance: `SeatEnvelope` (`Builder != Inspector` separation), append-only `OperatorOverride` (`OverrideChain` immutable `supersedes` links), and `ChunkManifest` SHA-256 context freshness checks. |
| `engine` | `AgentRunSupervisor` gluing everything, with in-memory rollback to the last durable checkpoint whenever a persist fails. |

## Integration contract (for an existing harness)

You provide four typed implementations; the core makes no authorization
decisions and owns no receipts:

```rust
let base = Arc::new(SafeDir::open(&workdir, FsyncMode::Auto)?);
let engine = AgentRunSupervisor::start_new(
    EngineConfig { task_id: "task-42".into(), ..Default::default() },
    base.clone(),
    broker,        // Arc<dyn TrustedBroker>   — your trusted broker
    sink,          // Arc<dyn EventSink>       — your event bus
    clock,         // Arc<dyn Clock>           — your time source
    reconciler,    // Arc<dyn Reconciler>      — your probes
)?;
```

Lifecycle:

```rust
engine.begin()?;
let inv = engine.guard_tool_call(&call)?;          // budget + dedup + broker intent
engine.observe_tool_result(&inv, ok, note)?;       // broker outcome + retry decision
engine.attempt_guarded_write("out/f", bytes, None)?; // conflict-aware atomic write w/ obligations
engine.note_compile_feedback(&feedback)?;          // loop detection → strategy events
engine.begin_verification()?;
let decision = engine.request_completion(&claim)?; // evidence-verified only
engine.cancel_run("reason")?;
engine.reconcile_pending()?;                       // resolve ambiguities, escalate if unresolvable
// after a crash:
let (engine, report) = AgentRunSupervisor::restore(/* same deps */)?;
```

## Design invariants

1. **Never trust agent-generated success claims** — completion is decided only
   by the evidence verifier (hashes re-computed, broker outcomes re-read);
   there is no success-flag input anywhere in the API.
2. **No silent persistence failures** — every fsync/rename/write error is
   typed and propagated; failed transactions roll memory back to the last
   durable checkpoint; a persist failure can never diverge from disk.
3. **No blind retries after ambiguous external writes** — while an obligation
   for a target is ambiguous, further identical effects are refused
   (`ReconciliationRequired`); tool-call duplicates with unresolved outcomes
   are blocked (`DuplicateCallBlocked`).
4. **TOCTOU minimization** — directory fds are held; components open with
   `O_DIRECTORY|O_NOFOLLOW`; temp files are unpredictable + `O_EXCL` + identity
   re-verified before publish; publish is `renameat`/`linkat` (never followed);
   the result is re-hashed after publish. Residual window: a non-cooperating
   attacker racing the identity-check→publish gap is *detected* by the
   post-publish verification and reported — never silently accepted.
5. **No competing WAL** — the checkpoint store persists only this crate's own
   state snapshots; authority over tool outcomes lives with the trusted broker.

## Test matrix (all automated, `cargo test`)

| Test | File |
|---|---|
| Process crash (real SIGKILL, 3 rounds, restore + reconcile + complete) | `tests/crash_recovery.rs` |
| Corrupted checkpoints (every 2nd byte flipped, truncations, garbage fuzz, missing) | `tests/checkpoint_integrity.rs` |
| Concurrent modifications (locked: exactly-one-winner; unlocked: never torn) + flock | `tests/fs_conflict_symlink.rs` |
| Symlink attacks: final component, parent component, base-dir swap, adversarial temp/target swap race | `tests/fs_conflict_symlink.rs` |
| Disk-full (RLIMIT_FSIZE child process): typed errors, temp cleanup, engine rollback | `tests/disk_full.rs` |
| Duplicate calls (canonicalization, unresolved block, resolved-repeat policy) | `tests/dedup_and_completion.rs` |
| False completion rejected; evidence-based completion accepted | `tests/dedup_and_completion.rs` |
| Cancellation races (40 cancels × 60 writes: no fabricated outcomes) | `tests/cancellation_and_loops.rs` |
| Infinite-loop detection (Stalled/Churning) → escalation → durable suspend | `tests/cancellation_and_loops.rs` |
| Unknown-outcome reconciliation (crash window, broker outage, custom probes) | `tests/obligations_broker.rs` |

Benchmarks and environment context: `benches/RESULTS.md`.
Demo walkthrough: `cargo run --bin demo`.

## 2026-12-01 repair (Klaudia, AIONS Freelancer seat): changes and open items

Independent review: `REVIEW-P4-KLAUDIA.md` (G1–G8). Original reproductions:
`review/klaudia_glm_review_original_defects.rs`; regressions: `tests/klaudia_regressions.rs`.

* **G1/G2 checkpoint:** frame `ARC2` with generation + HMAC-SHA256 over task binding, generation and payload;
  the key (>= 32 bytes) and a `CheckpointAnchor` come from the trusted boundary via
  `EngineConfig.checkpoint_auth` (required). Every save waits for the anchor ACK; load accepts the anchored
  generation or exactly one ahead (bounded lag); rollback, foreign task, wrong key, tampering and the legacy
  CRC-only `ARCC` frame are refused. An unacknowledged save halts the supervisor (restore required).
  `start_new` refuses any existing checkpoint file. `MemoryAnchor`/`FileAnchor` are test fixtures only; in
  TERMINATOR the anchor is the P2 launcher's durable-ACK channel (no new WAL, anchor or authority here).
* **G3:** file-write obligations record the intended and the prior content hash; reconciliation decides by content
  (intended = done, prior = not done, anything else = unresolvable), never by existence.
* **G4:** every error after `renameat` is `PublishedUnverified`: the obligation becomes Ambiguous and the broker
  intent stays open (never recorded as Failed).
* **G6:** benchmark interpretation corrected (1.15 s, not ~1.2 ms).
* **G7:** the cancellation and crash tests no longer depend on host speed; the swap-race test no longer requires an
  interleaving that is not an invariant.
* **G8:** `fixture_leave_intent_unresolved` exists only with `--features test-fixtures` (with the demo and the
  disk-full worker). Run the full suite with `cargo test --features test-fixtures`.

**Open — G5 (trust boundary, needs the integrator/owner):** the core still performs file effects itself and reports
outcomes to `TrustedBroker`. For TERMINATOR the outcome authority must be the P2 broker. Proposed interface (not
implemented here because it changes the P2 broker contract): `trait EffectExecutor { fn execute(&self, &Obligation,
payload) -> CoreResult<ExecOutcome /* Done{receipt} | Unknown{receipt} */>; fn lookup(&self, &receipt) ->
CoreResult<Option<Outcome>>; }`, where the broker performs the effect (PRE_DISPATCH, anchor ACK, receipt) and the
core only tracks the obligation; `attempt_guarded_write` would stay for the agent's own workspace files and its
broker records would be advisory.
