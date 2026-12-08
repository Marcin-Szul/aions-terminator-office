# Upstream Provenance — `oi-kit-embedded`

- **Upstream Repository:** `https://github.com/aaif-goose/goose`
- **Pinned Commit:** `c56d53e53e3ad917f10c23493b83168c5c13113e`
- **Archive SHA-256:** `a5fbe20acc958a1b15f3499c7bbb9645a8b067199ea0f0cde96d4058696255c4`
- **License:** Apache License 2.0 (see `LICENSE-APACHE` in this crate and upstream `LICENSE`).
- **Derived Crates:** `crates/oi-kit-provider-types` and `crates/oi-kit-agent` (`0.1.0-alpha.16`).
- **AIONS Adaptation:** Slimmed to pure-Rust (`serde`, `serde_json`, `tokio` only) with `LocalInferenceProvider`, `rmcp`, `goose-acp-types`, and `ExtensionOperation` omitted per T3000 architecture (`1221105481103892`).
