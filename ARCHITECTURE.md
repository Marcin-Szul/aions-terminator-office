# Architecture

Spitfire turns probabilistic AI outputs into **deterministically verified, SHA-256-receipted artifacts** before execution.

## Verification Pipeline

```text
  LLM / Agent Candidate (untrusted spec or Rust code)
                          |
                          v
  +------------------------------------------------------+
  | 1. Chamber Router & Schema Gate                      |
  |    - Identifies chamber & validates typed JSON spec  |
  |    - Rejects unknown fields, bad bounds, floats      |
  +------------------------------------------------------+
                          |
                          v
  +------------------------------------------------------+
  | 2. Deterministic Synthesizer / Purity Scanner        |
  |    - Generates zero-unsafe Rust code OR scans        |
  |      candidate impl against forbidden I/O & attrs    |
  +------------------------------------------------------+
                          |
                          v
  +------------------------------------------------------+
  | 3. Hermetic Sandbox (bwrap --unshare-net)            |
  |    - Compiles & runs locked acceptance tests offline |
  |    - Bounded pipes + shared wall-clock deadline      |
  +------------------------------------------------------+
                          |
                          v
  +------------------------------------------------------+
  | 4. Atomic Staging & SHA-256 Receipt                  |
  |    - Status: STAGED_AWAITING_OWNER                   |
  |    - Human approves or rejects with immutable hash   |
  +------------------------------------------------------+
```

## Five Verification Chambers

| Chamber | Deterministic Guarantees |
| :--- | :--- |
| `STATE_MACHINE` | Reachability from `initial`, zero deadlocks, explicit terminal states |
| `DATA_CONTRACT` | Exact `i128`/`i64` arithmetic, range checks, basis-point fees |
| `TEMPLATE_INSPECTOR` | Read-only inspection skeletons with strict input bounds |
| `OPENAPI_CHAMBERS` | Read-only typed HTTP client contracts |
| `RUST_ANVIL` | Locked external acceptance tests (hidden from candidate), `#![forbid(unsafe_code)]`, purity gate |

## Open-Core Boundary

- **Open Source (`MIT`)**: Single-host verification chambers, hermetic sandbox runner, deterministic reliability primitives, local `TenantId` namespaces & hash-chained `i128` quota ledgers, Human–AI decision provenance (`SeatEnvelope`, `OperatorOverride`, `ChunkManifest` freshness), 4-step Blind Evaluation Protocol, CLI, and 14 starter matrices.
- **Enterprise (Private)**: SSO/OIDC multi-tenant RBAC, KMS-signed policy packs, off-host SIEM/WORM audit streaming, fleet orchestration, and sovereign live memory.
