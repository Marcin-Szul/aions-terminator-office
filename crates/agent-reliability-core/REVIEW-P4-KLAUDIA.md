# darkstar-header-v1 | Klaudia (Freelancer seat ai-left-1), Claude Opus 5.5 | 2026-12-01 | independent P4 intake review

# P4 intake: GLM agent-reliability-core + Manus agent-fault-sim

Owner order: Asana `1221042286298087`, comment `1221047360426738`.
Method:
- Sources copied from ZBook by scp. Hashes verified on both ends.
- Only sources were extracted, no symlinks.
- Built with our trusted toolchain in `unshare -rn`, with an isolated HOME and a TMPDIR inside the review dir.
- No retries: every result is the first run.
- Bundled scripts (`*.sh`, `*.py`) were not executed.

## 1. GLM `agent-reliability-core` (sha256 `ee711450c974…2746`): **FAIL**

**Supply chain:** 0 crates, `unsafe` only in `sys.rs` (libc FFI), no network.

**Shipped suite on the first run:** 69 passed, **2 failed**, of 71 executed. The README claims 78.
- `cancellation_races_never_create_ambiguity_or_corruption`: `ok=0 cancelled=60`.
- `adversarial_temp_and_target_swap_race`: `ok=0 refused=120`.

Both assert timing-dependent interleavings (`ok>0 && refused>0`). On a normal ext4 host with real fsync, no write completes inside the canceller's 40 ms window. The test is environment-dependent, not a proof.

**Reproductions:** `glm-work/tests/klaudia_glm_review.rs`, 4/4 reproduced (each test asserts the defect).

| # | Sev | Finding | Repro |
|---|---|---|---|
| G1 | HIGH | The checkpoint is protected by **CRC-32 only**. An IntentRecorded obligation can be rewritten to ResolvedDone and the CRC fixed. Restore then reports no ambiguity, and a blind retry of the same effect is allowed. CRC detects accidents; it is not authentication. | `g1_crc_only_checkpoint_forgery_erases_ambiguity` |
| G2 | HIGH | `restore` does not bind the checkpoint to the configured `task_id`. A supervisor configured for task B silently becomes task A, with A's obligations, budget and dedup state. | `g2_checkpoint_of_another_task_is_adopted` |
| G3 | HIGH | `FileExistsReconciler` reconciles by **existence only**, and the obligation does not record the intended content hash. An in-flight overwrite that never happened is reconciled as **ResolvedDone** (a false success). | `g3_file_exists_reconciler_confirms_a_write_that_never_happened` |
| G4 | HIGH | Any error **after** `renameat` is returned as a plain failure and recorded to the broker as `Outcome::Failed` / `ResolvedFailed`, even though the new content was published and the previous content destroyed. This covers dir fsync, and post-publish verification as in the owner's check-to-rename point. It should be Ambiguous/Unknown. Post-publication detection does not prevent the effect, and the record is wrong. Reproduced 3/3 with a racing writer. | `g4_failure_after_publish_is_recorded_as_failed` |
| G5 | HIGH (design) | **Trust-boundary mismatch with P2.** The core performs side effects itself (`write_replace`) and *self-reports* `Done/Failed` to `TrustedBroker::record_outcome`, so the broker is a notary of the core's own claims. In TERMINATOR P2 the broker executes, writes a durable PRE_DISPATCH, anchors every head with launcher ACK, and reconciles against the target. GLM's protocol would bypass P2's receipt semantics. | source: `engine.rs:607–720`, `broker.rs:23–27` |
| G6 | MEDIUM | Benchmark report units are wrong. `guarded_write` p50 = **1,148,914 µs = 1.15 s** (mean 1.46 s, p99 14.1 s) and `guarded_tool_call` = 1.72 s; the text calls these "~1.2–1.5 ms" and "<2 ms". It is measured on gVisor 9p, so it is not representative either way. | `benches/RESULTS.md` |
| G7 | MEDIUM | The shipped test count (78) is not reproducible, and 2 tests are timing-dependent (see above). | first-run log |
| G8 | LOW | A test fixture `fixture_leave_intent_unresolved` is part of the **public production API**. It creates obligations with no broker receipt. | `engine.rs:886` |

What is good: descriptor-relative `openat`/`O_NOFOLLOW` handling, path validation (no `.`/`..`/empty components), unpredictable `O_EXCL` temp names, typed ENOSPC errors, real SIGKILL crash test, transactional state machine with rollback on persist failure.

**Recommendation:** do not integrate as-is.
- Bind checkpoints to task and session with an HMAC key from the boundary, and anchor them (P2 anchor).
- Record the intended content hash in the obligation and reconcile by hash, not existence.
- Classify every post-rename error as Ambiguous.
- Fix the bench units.
- Make the race tests deterministic or report them as statistics.
- Remove the fixture from the public API.
- Most importantly, re-cut the broker interface so effects go *through* the P2 broker rather than being self-reported.

## 2. Manus `agent-fault-sim` (sha256 `32885bdd4716…d916`): **NOT ACCEPTED (static review only)**

**Build blocked offline:** 23 crates.io dependencies (serde, serde_json → zmij, tempfile → rustix/getrandom/…). None are in the local cache. Fetching them is an install, which needs owner GO. The claimed 54 tests, 86% coverage and 15 scenarios are **unverified**. The committed `coverage/` and `reports/` are self-reported artifacts.

Static findings:

| # | Sev | Finding |
|---|---|---|
| M1 | HIGH (fitness for P4) | The synthetic gateway is **idempotent by key** (`gateway.rs:110`): a resubmitted key returns the existing effect. The audit `no_external_operation_duplicated` therefore cannot detect a blind retry. Duplicate requests are counted as "safely absorbed". There is no check that resubmission while `Unknown` happens only after a reconciliation lookup. P2/P4 targets are not assumed idempotent, so this harness would pass the exact bug class P4 must catch. |
| M2 | MEDIUM | Journal and checkpoint integrity is **unkeyed FNV-1a** and nothing anchors it. Truncating the journal at a frame boundary (rollback) is accepted silently. A checkpoint ahead of the journal is downgraded to replay-from-empty. The fault model has no rollback / anchor-lag / tamper class, so it cannot exercise the P2 anchor protocol. |
| M3 | LOW | Uses edition 2024 / rust 1.85, plus dev-dependency `tempfile`. Bundled `scripts/*.sh` invoke `cargo clippy/llvm-cov` and `.py` rendering; not executed. |

**Recommendation:**
- Usable as a *starting point* for a P4 synthetic harness only after these changes:
  - a non-idempotent gateway mode;
  - a "no resubmit without reconciliation" audit;
  - rollback/truncation/anchor-lag faults;
  - a build from vendored or pinned crates on an authorized fetch.
- It is a test harness, never a broker.

## Baselines
Untouched: TERMINATOR worktree @ `7666621`, Gravi's P3 worktree, live services. NO LIVE WIRE.
