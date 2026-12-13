# `aions-spitfire` (`v0.3.0`, MIT)

**Deterministic CPU+RAM Code Synthesis, Matrix Armory, Zero-Read RAM Pre-Loader, and Hermetic `bwrap` Contract Forge (`RUST_ANVIL`).**  
*Samodzielna kuźnia deterministycznej generacji kodu na CPU+RAM, biblioteka matryc (`Matrix Armory`), bezdyskowy pre-loader RAM (`Auto-Spitfire`) oraz hermetyczne kowadło kontraktów (`RUST_ANVIL`).*

---

## 1. Architecture Overview (`v0.3.0`)

`aions-spitfire` is strictly separated from runtime tool execution (`aions-revolver`):
- **`#![forbid(unsafe_code)]`:** Generated modules and core crate forbid `unsafe`.
- **4 Deterministic Chambers:**
  1. `TEMPLATE_INSPECTOR` — read-only bounded system/file/service inspectors.
  2. `STATE_MACHINE` — finite-state machines with pre-compile BFS reachability & deadlock proof.
  3. `DATA_CONTRACT` — exact `i128` fixed-point financial/tax/quota validators (zero floating-point drift).
  4. `OPENAPI_CHAMBERS` — read-only `GET` API clients.
- **`Matrix Armory` (`12` MIT/Apache-2.0 Starter `.matrix.json` Templates):**
  - Pre-validated parameterized blueprints (`uk_vat_invoice`, `saas_subscription_quote`, `docker_compose_env_guard`, `k8s_pod_quota_contract`, `freelance_escrow_milestone`, `pull_request_qc_gate`, `incident_sla_lifecycle`, `uk_council_case_tracker`, `github_rest_readonly`, `stripe_billing_readonly`, `cloudflare_zone_readonly`, `systemd_env_inspector`).
  - **Zero-Read Steady RAM Catalog Cache:** Uses `MetadataExt` + `100 ms` coarse-tick seal + SHA-256 fallback + `256`-matrix / `4 MiB` total directory guard (`0` disk reads on steady cache hits, immediate invalidation on in-place edits).
  - **Community Upload Gate & Build-to-Unlock Ledger:** `install_community_matrix` enforces anti-clone structure checks and sandbox `rustc --test` before admission; `record_qualified_matrix_run` enforces anti-sybil (`>=180d` account age), `0` self-run weight, and per-`(author, day_utc, user_id)` max-weight deduplication (`100` DAU Basic / `300` DAU Pro unlock, or `2000` pence/month Pro).
- **`Auto-Spitfire` RAM Pre-Loader (`< 1 ms`, `0 MiB` GPU VRAM):**
  - Host CPU+RAM scores the user prompt against the sealed in-RAM matrix catalog and pre-fills defaults & numeric parameters **before the first LLM token** (`0 MiB` extra GPU VRAM).
- **`RUST_ANVIL` (Locked-Contract Algorithmic Synthesis):**
  - Operator locks an immutable specification + hidden acceptance tests via `lock_contract`.
  - The model sees only `read_contract_for_model` (`signature` + `description`; hidden tests are stripped).
  - Model submits a pure `#![forbid(unsafe_code)]` implementation via `forge_contract`.
  - Hermetic `bwrap --unshare-net --unshare-pid --new-session` compiles a two-crate `rustc --crate-type=rlib` + `--test --extern` + `--include-ignored` binary under a shared 30s deadline, guarded by `scan_anvil_purity` (blocking `unsafe`, inner attributes, process/network/env/filesystem escapes).

---

## 2. Operating Procedures (EN & PL)

### Procedure A — Instant Matrix Pre-Aim & Execution (`0` free-form code tokens)
1. **Seed & seal catalog:** Call `seed_builtin_matrices(&dir)` (or `aions-spitfire seed-matrices`).
2. **Pre-aim in host RAM:** Call `auto_pre_aim_prompt(&dir, prompt)` before LLM generation; host RAM returns the matched matrix ID and pre-filled `values` in `< 1 ms`.
3. **Compile & test on host CPU:** Call `fire_matrix_for_account(&dir, &caller_account_id, &matrix_id, &values)` -> compiles and runs `rustc --test` inside `bwrap --unshare-net` (`~580 ms`, `0 MiB` VRAM).
4. **Promote:** Operator reviews staged artifact and promotes via `approve_staged(&dir, &id, &approval_token)`.

*PL — Procedura A (Szybkie kucie z matrycy):* `seed_builtin_matrices` ładuje 12 matryc -> `auto_pre_aim_prompt` celuje matrycę w RAM-ie przed pierwszym tokenem modelu (`< 1 ms`, `0 MiB` VRAM) -> `fire_matrix_for_account` kompiluje i testuje na CPU w `bwrap --unshare-net` -> `approve_staged` zatwierdza moduł tokenem właściciela.

### Procedure B — Community Matrix Upload Gate & Build-to-Unlock
1. **Validate & admit:** `install_community_matrix(&dir, &author_id, &matrix)` runs anti-clone structural checks and a full `bwrap` `rustc --test` verification before writing to `matrices/`.
2. **Qualify usage:** `record_qualified_matrix_run` deduplicates by `(author, day_utc, caller_user_id)` and enforces `>= 180` day account age and `0` self-run points.

*PL — Procedura B (Matryce społeczności):* `install_community_matrix` sprawdza strukturę anty-klonową i uruchamia testy w piaskownicy `bwrap` przed dopuszczeniem do katalogu; `record_qualified_matrix_run` zlicza unikalnych użytkowników dziennie (`100` DAU Basic, `300` DAU Pro).

### Procedure C — Locked-Contract Synthesis (`RUST_ANVIL`)
1. **Lock contract:** Operator calls `lock_contract(&dir, &contract)` with `id`, `signature`, `description`, and `hidden_tests`.
2. **Model view:** Model reads `read_contract_for_model(&dir, &id)` (hidden tests withheld).
3. **Forge & verify:** Model calls `forge_contract(&dir, &contract_id, &module_id, &body_rs)` -> `scan_anvil_purity` + two-crate `rustc --test --include-ignored` in `bwrap --unshare-net`.
4. **Approve:** Operator promotes via `approve_staged(&dir, &module_id, &approval_token)`.

*PL — Procedura C (Kowadło `RUST_ANVIL`):* Operator blokuje kontrakt z ukrytymi testami (`lock_contract`) -> model widzi tylko sygnaturę i opis (`read_contract_for_model`) -> `forge_contract` kompiluje implementację z ukrytymi testami w `bwrap --unshare-net` -> `approve_staged` zatwierdza moduł.

---

## 3. Verified Dual-Xeon CPU + 24 GB Tesla P40 Benchmarks

| Operation | Execution Target | GPU VRAM Overhead | Latency / Result |
|---|---|---|---|
| `auto_pre_aim_prompt` (steady RAM cache hit) | Host RAM + Xeon CPU | `0 MiB` | **`< 1 ms`** (`0` disk reads) |
| `fire_matrix` (`uk_vat_invoice`, `500` bps) | `bwrap --unshare-net` + `rustc --test` (Xeon CPU) | `0 MiB` | **`582 ms`** (`1/1` PASS, 1st shot) |
| `forge_contract` (`RUST_ANVIL` Aider Polyglot Rust `pig-latin`) | `bwrap --unshare-net` + 2-crate `rustc --test --include-ignored` (Xeon CPU) | `0 MiB` | **`610 ms`** (**`22/22`** hidden tests PASS, 1st shot) |
| `cargo test --release` (`aions-spitfire` crate) | Host CPU | `0 MiB` | **`17/17` PASS** |
