# Security Policy

## Scope & Threat Model

Spitfire and Agent Reliability Core are deterministic verification libraries designed to constrain untrusted AI-generated workflows, specs, and pure-Rust implementations before production execution.

### Enforcement Boundaries
- **`#![forbid(unsafe_code)]`**: Enabled at the crate root for `spitfire` and enforced on every `RUST_ANVIL` candidate implementation.
- **Static Purity Gate (`RUST_ANVIL`)**: Rejects `unsafe`, `extern`, `std::fs`, `std::net`, `std::process`, `std::env`, inner attributes (`#![...]`), and disallowed macros before compilation.
- **Hermetic Execution Sandbox**: Candidate compilation and unit tests execute inside Linux `bubblewrap` (`bwrap --unshare-net`) with bounded stdout/stderr draining and shared parent/grandchild wall-clock deadlines.
- **Immutable Acceptance Tests**: `RUST_ANVIL` contracts store SHA-256 hashes of immutable test suites separately from candidate code so agents cannot weaken or rewrite tests.
- **No Secret Storage**: This repository contains zero credentials, telemetry hooks, phone-home endpoints, or cloud SDK keys.

### Non-Goals
- `bwrap` isolates filesystem, network, and IPC namespaces, but does **not** replace hardware virtualization for defending against Linux kernel zero-days. Multi-tenant SaaS deployments should additionally wrap workers in microVMs or isolated containers with seccomp profiles.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities. Report suspected sandbox escapes, purity-scanner bypasses, or supply-chain concerns privately via GitHub Security Advisories on this repository. Include a minimal reproduction spec and expected vs. actual behavior.
