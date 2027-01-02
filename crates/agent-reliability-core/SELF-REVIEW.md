# Self-review — agent-reliability-core

Status legend: **[TESTED]** = covered by an automated test in this repository;
**[REVIEWED]** = manually reasoned, no automated coverage; **[UNTESTED]** = proposal.

## Requirement coverage

| Requirement | Status | Evidence |
|---|---|---|
| Durable task-state machine, transactional transitions | [TESTED] | `state::tests::*`, every engine test (stage → persist → commit ordering) |
| Crash-safe checkpoints + restoration of unresolved obligations | [TESTED] | `tests/crash_recovery.rs` (real SIGKILL), `tests/obligations_broker.rs` |
| Repeated tool-call detection | [TESTED] | `dedup::tests::*`, `tests/dedup_and_completion.rs` |
| Compiler-error loop detection (error + source fingerprints) | [TESTED] | `loopdetect::tests::*`, `tests/cancellation_and_loops.rs` |
| Bounded retries and execution budgets | [TESTED] | `budget::tests::*`, `tests/dedup_and_completion.rs`, `tests/cancellation_and_loops.rs` |
| Strategy-change and escalation events | [TESTED] | `strategy::tests::*`, loop-escalation test asserts ladder + durable suspend |
| Evidence-based completion, explicit acceptance criteria | [TESTED] | `evidence::tests::*`, `tests/dedup_and_completion.rs` |
| Conflict-aware atomic file writes | [TESTED] | `fsops::tests::*`, `tests/fs_conflict_symlink.rs` |
| Descriptor-relative safe path handling | [TESTED] | symlink-parent, base-dir-swap, adversarial-race tests |
| Cancellation & unknown-outcome reconciliation interfaces | [TESTED] | `tests/cancellation_and_loops.rs`, `tests/obligations_broker.rs` |
| No new authorization broker / receipt authority / competing WAL | [TESTED structurally] | `TrustedBroker` is the only outcome authority; checkpoint store persists only engine state (see `checkpoint.rs` docs) |
| Never trust agent-generated success claims | [TESTED structurally] | No success-flag input exists in any public API; `never_trusts_agent_success_claims_structurally` pins behavior |
| No unsafe temp filenames | [TESTED] | 16 bytes of `/dev/urandom` per name, `O_CREAT|O_EXCL|O_NOFOLLOW`, identity re-verified (race test) |
| No silent persistence failures | [TESTED] | disk-full test asserts typed errors + in-memory rollback + no temp leftovers |
| No blind retries after ambiguous writes | [TESTED] | `broker_outage_creates_ambiguity_and_blocks_blind_retry`, `crash_window_*` tests |
| Cargo.toml + lockfile | [TESTED] | `Cargo.lock` committed (zero deps, so it pins only this package) |
| Benchmark results | [TESTED] | `benches/RESULTS.md` from a real `cargo bench` run |

## Findings fixed during development

1. **gVisor errno divergence**: `unlinkat` rejects the redundant
   `AT_SYMLINK_NOFOLLOW` flag with EINVAL here. POSIX unlink never follows a
   final symlink anyway, so the crate uses flags=0 (documented in `sys.rs`).
   `openat(O_DIRECTORY|O_NOFOLLOW)` on a symlinked component surfaces ENOTDIR
   instead of ELOOP under gVisor — both are mapped to the typed
   `SymlinkDetected` refusal.
2. **Temp-name swap race**: between temp creation and `renameat` an attacker
   could swap the temp entry for a symlink and get it published. Fixed with an
   `fstat` vs `fstatat(AT_SYMLINK_NOFOLLOW)` identity check before publish and
   a post-publish content-hash verification after it (both tested by the
   adversarial-race test).
3. **Resume-target bookkeeping**: entering Reconciling/Suspended from an
   already-inner state preserves the stored resume target (previously could
   strand the run in an unreachable state).

## Known residual risks (all fail-closed)

1. **Optimistic conflict check without flock** (`use_lock=false`): the
   expected-hash check and the atomic rename are not one atomic step; two
   racing writers may both publish. The result is still always one complete
   version (never torn) and is tested; use `use_lock=true` for strict
   exactly-one-writer semantics among cooperating writers.
2. **Identity-check → publish micro-window**: a non-cooperating attacker
   racing exactly that gap is detected by the post-publish hash verification
   and reported as an error — detection, not prevention. Full prevention
   requires `linkat(AT_EMPTY_PATH)` (needs `CAP_DAC_READ_SEARCH`) or
   `openat2(RESOLVE_NO_SYMLINKS)` (kernel ≥ 5.6, path-based rename remains).
3. **Checkpoint store is single-writer by design** (one supervisor per
   checkpoint directory). Two supervisors on the same directory will race
   their checkpoint files; not guarded, documented.
4. **Dangling broker intents after crash-before-receipt-persist**: if the
   process dies between `broker.record_intent` and the receipt checkpoint, the
   receipt id is lost; production brokers should support expiry/GC of intents.
   The fixture brokers are in-memory/file-based and do not GC.
5. **Non-Linux hosts are rejected at compile time** rather than shipping an
   untested port (deliberate: the hardening guarantees are syscall-specific).

## Unsafe code inventory

All `unsafe` is confined to `src/sys.rs` (FFI declarations + thin wrappers) and
reviewed line-by-line: `open/openat/mkdirat/renameat/linkat/unlinkat/fsync/
close/flock/read/write/fstat/fstatat`. Invariants: every fd is owned by
`FdGuard` (closed exactly once); every path is a validated `CString` (no NUL);
`openat` family always includes `O_CLOEXEC`; `O_NOFOLLOW` on every interior
and final-file open. No other module contains `unsafe`.

## Performance summary (see benches/RESULTS.md)

CPU-bound primitives are sub-µs (fingerprint 200 ns, state transition 146 ns,
SHA-256 248 MiB/s). Durability costs scale with the filesystem's fsync; in the
gVisor sandbox a full guarded write is ~1.2 ms p50 at 4 KiB, dominated by the
five fsync barriers of the protocol.
