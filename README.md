# Spitfire & Agent Reliability Core

[![CI](https://github.com/Marcin-Szul/aions-terminator-office/actions/workflows/ci.yml/badge.svg)](https://github.com/Marcin-Szul/aions-terminator-office/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Deterministic Contract Verification, Hermetic Sandbox Synthesis & Execution Reliability for Enterprise AI Agents**

Two focused, auditable, `MIT`-licensed Rust crates extracted from production daily use:

| Crate | Version | Purpose | External Deps |
| :--- | :--- | :--- | :--- |
| **[`crates/spitfire`](crates/spitfire)** | `v0.4.0` | Formal state machines, exact integer (`i128`) data contracts, purity scanner, `RUST_ANVIL` immutable test verification in a hermetic `bwrap --unshare-net` sandbox (`14` starter matrices), plus local `TenantId` namespaces and hash-chained `i128` quota ledgers (`tenant.rs`). | `serde`, `serde_json`, `sha2` |
| **[`crates/agent-reliability-core`](crates/agent-reliability-core)** | `v0.2.0` | Deterministic crash recovery, write-ahead obligation tracking, duplicate suppression, failure detection, and attributable Human–AI decision provenance (`SeatEnvelope`, `OperatorOverride`, `ChunkManifest` SHA-256 freshness in `provenance.rs`). | **None (`0` deps)** |

---

## What's New in `v0.4.0`

1. **Multi-Tenant Isolation & `i128` Hash-Chained Quota Ledgers (`spitfire::tenant`)** — Typed `TenantId` contract namespaces, deterministic `i128` quota accounting with atomic debit/grant/auto-refund on failure, and SHA-256 predecessor-chained ledger verification (`verify_tenant_quota_ledger`).
2. **Attributable Human–AI Decision Provenance & Context Freshness (`agent_reliability_core::provenance`)** — Zero-dependency `SeatEnvelope` enforcing `Builder != Inspector` separation of duties, append-only `OperatorOverride` (`OverrideChain` with immutable `supersedes` links), and `ChunkManifest` SHA-256 stale-context verification.
3. **4-Step Live Blind Evaluation Protocol** — Public, redacted evaluation specification ([`docs/BLIND_EVAL_PROTOCOL.md`](docs/BLIND_EVAL_PROTOCOL.md)) and strict JSON Draft 2020-12 receipt schema ([`docs/schemas/blind-eval-receipt.schema.json`](docs/schemas/blind-eval-receipt.schema.json)) for verifying ephemeral memory claims without exposing private internals.
4. **Hardening & Governance Docs** — Strict single-filename validation on staging artifacts (`sandbox.rs`), overflow-safe budget accounting (`budget.rs`), and EU AI Act engineering readiness mapping in [`docs/ENTERPRISE_GOVERNANCE.md`](docs/ENTERPRISE_GOVERNANCE.md).

---

## 30-Second Quickstart

**Prerequisites:** Rust toolchain (`cargo`) and Linux `bubblewrap` (`bwrap`).

```bash
git clone https://github.com/Marcin-Szul/aions-terminator-office.git
cd aions-terminator-office

# Run both deterministic test suites (90 tests)
cargo test --workspace

# Run the offline AI governance verification demo
cargo run -p spitfire --bin spitfire -- demo
```

What `spitfire demo` verifies offline inside `bwrap --unshare-net`:
1. Seeds all **14 starter matrices** (`MIT` / `Apache-2.0`) covering AI governance, FinOps, DevOps, and read-only APIs.
2. Verifies **`ai_agent_tool_gate`** (`STATE_MACHINE`) — deterministic policy check + human approval gate before high-risk tool calls.
3. Verifies **`multi_tenant_token_quota`** (`DATA_CONTRACT`) — integer micro-USD budgets with zero floating-point drift.
4. Verifies **`ai_governance_quota_guard`** (`RUST_ANVIL`) — locked immutable acceptance tests against a candidate implementation authored live by a local 95B MoE model, outputting SHA-256 receipts.

---

## Open-Core Architecture

This public repository intentionally focuses on the **deterministic verification & reliability core** needed by individual teams and enterprise engineers evaluating safety primitives today.

| Capability | Open Source (`MIT` — this repo) | AIONS Enterprise (Private) |
| :--- | :---: | :---: |
| `spitfire` 5 verification chambers + `bwrap --unshare-net` sandbox | Included | Included |
| `agent-reliability-core` zero-dependency crash & loop recovery | Included | Included |
| `14` starter governance, FinOps, DevOps & API matrices | Included | Included |
| Local `TenantId` namespaces & `i128` hash-chained quota ledger | Included | Included |
| Human–AI `SeatEnvelope`, `OperatorOverride` & `ChunkManifest` SHA-256 freshness | Included | Included |
| 4-step live Blind Evaluation Protocol & JSON receipt schema | Included | Included |
| SSO/OIDC multi-tenant RBAC, KMS-signed policy packs & off-host SIEM/WORM audit streaming | — | Enterprise |
| Sovereign live memory engine (editable cards, zero retraining, zero RAG bloat) | — | Enterprise |
| Fleet orchestration, hardware appliance & enterprise SLA | — | Enterprise |

---

## Documentation

- [docs/ENTERPRISE_GOVERNANCE.md](docs/ENTERPRISE_GOVERNANCE.md) — Governance architecture, EU AI Act engineering readiness mapping, and OSS vs. Enterprise threat model boundaries.
- [docs/BLIND_EVAL_PROTOCOL.md](docs/BLIND_EVAL_PROTOCOL.md) — 4-step live blind evaluation protocol card & sanitized receipt contract.
- [ARCHITECTURE.md](ARCHITECTURE.md) — Verification pipeline, chambers, and open-core boundary.
- [SECURITY.md](SECURITY.md) — Threat model, `bwrap` sandbox boundaries, and vulnerability reporting.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Matrix authoring rules and offline test gates.
- [crates/spitfire/README.md](crates/spitfire/README.md) — Full CLI command reference.
- [crates/agent-reliability-core/README.md](crates/agent-reliability-core/README.md) — Reliability primitives overview.

## License

MIT — see [LICENSE](LICENSE).
