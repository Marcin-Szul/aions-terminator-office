# Test fixtures

Fixtures for the integration test suite live in the library itself so that
both tests and the demo binary can use them:

- `src/broker.rs` — broker fixtures implementing the `TrustedBroker` trait:
  - `MemoryJournalBroker` — in-memory reference broker (unit tests, demo).
  - `FlakyBroker` — injectable failures for intent/outcome recording
    (broker-outage and ambiguity tests).
  - `FileJournalBroker` — file-backed broker whose intents/outcomes survive
    process death; used by the SIGKILL crash-recovery and disk-full tests to
    play the role of the harness's durable trusted broker.

  These are **test/reference fixtures, not production components**: production
  wires the harness's existing trusted broker into `TrustedBroker`.

- `tests/common/mod.rs` — unique temp-dir helpers shared by integration tests.

- `src/bin/crash_worker.rs` — crash-test worker process (SIGKILLed mid-run by
  `tests/crash_recovery.rs`).

- `src/bin/diskfull_worker.rs` — RLIMIT_FSIZE-constrained worker used by
  `tests/disk_full.rs` to simulate ENOSPC/EFBIG without affecting the test
  process.
