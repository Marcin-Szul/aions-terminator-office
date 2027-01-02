# Spitfire

**Deterministic Verification & Formal Contract Forge for AI Agents**

LLMs are great at drafting logic and terrible at guaranteeing invariants. **Spitfire** is a lightweight, zero-dependency-bloat Rust library and CLI (`MIT`) that forces AI-generated workflows, budgets, and pure-Rust functions through formal state machines, integer data contracts, and locked acceptance tests inside a hermetic **`bwrap --unshare-net`** sandbox — before anything ever touches production.

> Built as a sharp, standalone open-source wedge — drop it into any agent loop, CI pipeline, or enterprise tool gateway in under 30 seconds.

---

## 30-Second Quickstart

**Prerequisites:** Rust toolchain (`cargo`) and Linux `bubblewrap` (`bwrap`).

```bash
git clone <this-repo> spitfire && cd spitfire
cargo run --bin spitfire -- demo
```

What `spitfire demo` proves completely offline:
1. Seeds all **14 built-in starter matrices** (`MIT` / `Apache-2.0`).
2. Synthesizes & sandbox-verifies **`ai_agent_tool_gate`** (`STATE_MACHINE`) — enforcing policy checks and human sign-off before high-risk tool execution.
3. Synthesizes & sandbox-verifies **`multi_tenant_token_quota`** (`DATA_CONTRACT`) — exact `i128` micro-USD budgets with zero floating-point drift.
4. Locks & verifies **`ai_governance_quota_guard`** (`RUST_ANVIL`) — an immutable acceptance contract whose candidate implementation was authored live by a local 95B MoE model, compiled & tested under `bwrap --unshare-net` with SHA-256 receipts.

---

## Five Verification Chambers

| Chamber | Guarantee | Example Starter Matrix |
| :--- | :--- | :--- |
| **`STATE_MACHINE`** | Reachable, deadlock-free finite-state transitions & terminal gating | `ai_agent_tool_gate`, `pull_request_qc_gate`, `freelance_escrow_milestone` |
| **`DATA_CONTRACT`** | Exact integer (`i128` / `i64`) bounds, sums, and basis-point rates (zero floats) | `multi_tenant_token_quota`, `uk_vat_invoice`, `saas_subscription_quote` |
| **`TEMPLATE_INSPECTOR`** | Safe read-only inspection & environment guard skeletons | `docker_compose_env_guard`, `systemd_env_inspector` |
| **`OPENAPI_CHAMBERS`** | Read-only typed HTTP client contracts for external APIs | `github_rest_readonly`, `stripe_billing_readonly`, `cloudflare_zone_readonly` |
| **`RUST_ANVIL`** | Locked immutable test suite + purity scanner (`#![forbid(unsafe_code)]`, no I/O, no net) | `examples/ai_governance_quota_guard/` |

---

## Common CLI Commands

```bash
# Run the full offline AI governance demo
spitfire demo

# Seed all 14 starter matrices and inspect the catalog
spitfire --dir ./.spitfire seed-matrices
spitfire --dir ./.spitfire catalog

# Synthesize and verify a matrix artifact
spitfire --dir ./.spitfire fire-matrix ai_agent_tool_gate my_tool_gate

# Lock an immutable RUST_ANVIL contract and verify an agent-authored implementation
spitfire --dir ./.spitfire lock-contract examples/ai_governance_quota_guard/contract.json
spitfire --dir ./.spitfire forge-contract \
  ai_governance_quota_guard \
  quota_guard_v1 \
  examples/ai_governance_quota_guard/pipi_forged_impl.rs

# Run the full unit & CLI test suite
cargo test
```

---

## Open-Core Architecture

Spitfire follows a clean open-core model: everything required for single-team deterministic verification is free and MIT-licensed here.

| Capability | Spitfire OSS (`MIT`) | AIONS Enterprise (Private) |
| :--- | :---: | :---: |
| 5 deterministic verification chambers (`STATE_MACHINE`, `DATA_CONTRACT`, `RUST_ANVIL`, ...) | Included | Included |
| Hermetic `bwrap --unshare-net` sandbox + SHA-256 receipts | Included | Included |
| 14 starter governance, DevOps, finance & API matrices | Included | Included |
| Local `TenantId` namespaces & hash-chained `i128` quota ledger | Included | Included |
| SSO/OIDC RBAC, KMS-signed policy packs & off-host SIEM streaming | — | Enterprise |
| Sovereign live memory engine (editable cards, zero retraining, zero RAG bloat) | — | Enterprise |
| Fleet orchestration, hardware appliance & SLA support | — | Enterprise |

---

## License

MIT — see [LICENSE](LICENSE).
