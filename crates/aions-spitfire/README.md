# `aions-spitfire` (MIT)

Deterministic code generation, formal FSM/contract synthesis, and hermetic `bwrap --unshare-net --unshare-pid` verification in Pure Rust (`#![forbid(unsafe_code)]`).

## English
`aions-spitfire` is a standalone deterministic codegen forge (separate from runtime `aions-revolver`). Instead of letting an LLM write raw Rust line by line, it accepts a strict JSON specification (`#[serde(deny_unknown_fields)]`, `BTreeMap`/`BTreeSet` ordering) and deterministically emits byte-identical Rust code + negative security tests:

1. **`TEMPLATE_INSPECTOR`:** Pure-`std` read-only file/template CLI with built-in `fs::canonicalize()` symlink escape protection, `-*` flag rejection, bounded reads (`max_bytes + 1`), and `exit(1)` on any I/O error.
2. **`STATE_MACHINE`:** Pre-compile graph proof (rejects unreachable states, deadlocks, non-deterministic transitions, and terminal outgoing edges) + exhaustive `|States| × |Events|` test matrix.
3. **`DATA_CONTRACT`:** Fixed-point `i128` (`checked_add`/`checked_mul`/`checked_div`, zero floats) + strict key-value record validator.
4. **`OPENAPI_CHAMBERS`:** Deterministic extraction of read-only `GET` endpoints (`write: false`, no `..` traversal) into canonical JSON + SHA-256 contract tests.

Every candidate is compiled and tested offline inside `bwrap --unshare-net --unshare-pid --new-session` under a single shared deadline (concurrent stdout/stderr pipe draining + `-pgid` cleanup), staged atomically (`flock` + `OpenOptions::create_new`), and requires explicit token-bound approval.

```bash
cargo test --release --offline
```

## Polski
`aions-spitfire` to samodzielna, deterministyczna kuźnia kodu w czystym Ruście (`#![forbid(unsafe_code)]`), oddzielona od rewolweru uruchomieniowego (`aions-revolver`). Zamiast pisania kodu „z ręki”, przyjmuje ścisłą specyfikację JSON i zawsze generuje co do bajta ten sam kod Rusta wraz z testami bezpieczeństwa:
- `TEMPLATE_INSPECTOR` (bezpieczne inspektory/szablony tylko do odczytu z `canonicalize()`),
- `STATE_MACHINE` (dowód osiągalności i braku deadlocków przed kompilacją + pełna macierz testów),
- `DATA_CONTRACT` (walidator rekordów i arytmetyka `i128` bez floatów),
- `OPENAPI_CHAMBERS` (deterministyczne komory `GET` `write: false` z OpenAPI).
