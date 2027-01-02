# Enterprise Governance & Control Architecture

**Repository:** `Marcin-Szul/aions-terminator-office` (`spitfire v0.4.0` + `agent-reliability-core v0.2.0`)
**License:** MIT (Open-Core)

This document defines the deterministic governance primitives enforced locally by the open-core runtime, maps those controls to EU AI Act technical requirements, and establishes the threat model boundary between the MIT codebase and enterprise infrastructure.

---

## 1. Core Governance Architecture

All controls below are enforced in-process by `spitfire` and `agent-reliability-core` without external network dependencies.

| Primitive | Component | Mechanism | Governance Guarantee |
| :--- | :--- | :--- | :--- |
| **`TenantId`** | `spitfire` (`crates/spitfire/src/tenant.rs`) | Mandatory typed tenant key threaded through contract namespaces, staging paths, and ledger entries. | Hard logical isolation; prevents cross-tenant state leakage or quota bleed. |
| **`i128` Quota Ledger** | `spitfire` (`crates/spitfire/src/tenant.rs`) | Signed 128-bit integer accounting (`TenantQuotaLedger`, `QuotaEntry`, `QuotaReceipt`) with atomic debit, grant, and auto-refund on failure. | Deterministic, overflow-safe budget enforcement with zero floating-point drift. |
| **Hash-Chained Audit Trail** | `spitfire` (`crates/spitfire/src/tenant.rs`) | Append-only ledger verified via `verify_tenant_quota_ledger` where each record commits to the SHA-256 hash of its predecessor. | Local tamper-evidence; any retroactive modification or deletion breaks chain verification. |
| **`SeatEnvelope`** | `agent-reliability-core` (`crates/agent-reliability-core/src/provenance.rs`) | Role-bound execution envelope (`SeatRole`, `ActorKind`) with `verify_builder_inspector_separation` enforcing `Builder != Inspector`. | Prevents self-approval; an agent or seat that authors an artifact cannot sign off on its own output. |
| **`OperatorOverride`** | `agent-reliability-core` (`crates/agent-reliability-core/src/provenance.rs`) | Explicit human intervention record stored in an append-only `OverrideChain` linked via immutable `supersedes` pointers. | Eliminates silent overwrites; every manual override preserves the prior decision, rationale, and operator identity. |
| **`ChunkManifest` (SHA-256)** | `agent-reliability-core` (`crates/agent-reliability-core/src/provenance.rs`) | Content-addressed manifest (`ChunkDigest`, `ChunkFreshnessReport`) hashing input chunks and context artifacts with SHA-256. | Guarantees freshness and provenance; detects stale, mutated, or missing context payloads before reuse. |

---

## 2. EU AI Act Engineering Readiness Mapping

> **Notice:** This section maps technical capabilities to regulatory articles for **engineering readiness only**. It does **not** constitute legal advice, a conformity assessment, or legal certification under the EU AI Act.

**Regulatory Timeline Context (Digital Omnibus 2026):**
- **Annex III (High-Risk Standalone AI Systems):** Enforcement target **December 2027**.
- **Embedded High-Risk AI (Annex I / Product Safety):** Enforcement target **August 2028**.

| EU AI Act Requirement | Open-Core Primitive(s) | Engineering Readiness Coverage |
| :--- | :--- | :--- |
| **Article 12 — Record-Keeping & Logging** | Hash-Chained Audit Trail, `TenantId`, `ChunkManifest` (SHA-256) | Produces deterministic, tamper-evident execution logs capturing tenant scope, exact input state hashes, tool invocations, and quota consumption over the system lifecycle. |
| **Article 14 — Human Oversight & Stop Mechanisms** | `SeatEnvelope`, `OperatorOverride`, `i128` Quota Ledger | Enforces structural separation of duties (`Builder != Inspector`), non-destructive human intervention via `supersedes` chains, and hard execution halts via zero/negative quota cutoffs. |

*Note: Full EU AI Act compliance requires organizational controls outside this repository, including risk management systems (Art. 9), data governance (Art. 10), technical documentation (Art. 11), and formal conformity assessments.*

---

## 3. Threat Model & Responsibility Boundaries

The MIT open-core runtime assumes a trusted host operating system and focuses on deterministic application-layer integrity. Enterprise deployments must wrap these primitives with external identity, cryptographic, and retention infrastructure.

| Security Domain | Enforced Locally (MIT Open-Core) | Added by Enterprise Deployment |
| :--- | :--- | :--- |
| **Identity & Access** | Local `TenantId` scoping and `SeatEnvelope` role checks (`Builder != Inspector`). | **SSO / OIDC / SAML** integration, RBAC/ABAC directory sync, and cryptographic operator identity binding for `OperatorOverride`. |
| **Key & Secret Management** | Local SHA-256 hashing (`ChunkManifest`) and hash-chain integrity calculation. | **KMS / HSM** backed signing keys, automated key rotation, and envelope encryption for data at rest. |
| **Audit Durability & Monitoring** | Local append-only hash-chained ledger; detects local tampering on read. | **Centralized Audit SIEM** streaming (WORM storage), real-time anomaly alerting, and off-host retention to defeat host/root compromise. |
| **Resource & Blast-Radius Control** | In-process `i128` quota ledger and `bwrap --unshare-net` execution sandbox. | Network egress filtering, VM/container isolation policy, and multi-region rate limiting. |
| **Context Integrity** | `ChunkManifest` SHA-256 freshness verification against declared inputs. | Upstream DLP scanning, supply-chain attestation, and signed artifact registries. |

### Out of Scope for MIT Open-Core
- Compromise of the host OS, hypervisor, or root filesystem (an attacker with root access can truncate or replace local logs unless streamed to an external SIEM).
- Authentication of human operators outside the local process boundary.
- Legal compliance attestation, regulatory filing, or third-party audit sign-off.
