# Contributing

Thank you for helping harden deterministic verification for AI agents.

## Requirements
- Rust stable toolchain (`cargo`)
- Linux `bubblewrap` (`bwrap`) for hermetic sandbox tests

## Development Workflow
1. Fork the repository and create a focused branch.
2. Run the full offline test suite before opening a PR:
   ```bash
   cargo test --offline
   ```
3. Run the end-to-end verification demo:
   ```bash
   cargo run --bin spitfire -- demo
   ```
4. Ensure formatting and whitespace are clean (`git diff --check`).

## Matrix Authoring Rules
When contributing a starter matrix under `matrices/*.matrix.json`:
- **License**: Must be `MIT`, `Apache-2.0`, or `BSD-3-Clause`.
- **Category**: One of `finance`, `devops`, `workflows`, `ops`, `civic`, `apis`, `security`, `governance`.
- **Zero Floats for Money / Quotas**: Use integer minor units (`money_minor_i128`, `bounded_i64`) and basis points (`rate_bps`).
- **Valid Schema**: Finite-state transitions must be objects (`{"from": ..., "event": ..., "to": ...}`), reachable from `initial`, with no deadlocks outside `terminal`.
- **Determinism**: Identical specs must produce identical SHA-256 artifact hashes.

## Security & Scope
- Never commit secrets, personal emails, local filesystem paths, or internal hostnames.
- New features must keep optional integrations disabled by default and include unit tests.
