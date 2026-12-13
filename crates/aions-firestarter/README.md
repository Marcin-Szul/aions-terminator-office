# `aions-firestarter` (`v0.1.0`, MIT)

**Deterministic CBMS + Thread-Graph -> Lexicographic Kahn DAG -> Rust IR `ExecutionPlan` Logic Compiler (`64 µs`, `0 MiB` GPU VRAM).**  
*Deterministyczny kompilator logiki `CBMS + Graf Wątków -> DAG Kahna -> Strukturalny IR ExecutionPlan w Ruście` (`64 µs`, `0 MiB` VRAM).*

---

## 1. The Deterministic Pure-Rust Trinity (`0 MiB` GPU VRAM)

| Crate | Role | Execution Target | Latency |
|---|---|---|---|
| **`aions-firestarter`** | **Logic Compiler** (`CBMS + ThreadGraph -> Kahn DAG -> Rust IR`) | Host CPU + RAM | **`64 µs`** |
| **`aions-spitfire`** | **Code Factory** (`Matrix Armory` + `RUST_ANVIL` `bwrap`) | Host CPU + RAM | **`< 1 ms` pre-aim, `582–610 ms` test** |
| **`aions-revolver`** | **OS Hands** (shell-free read-only Linux & tool execution) | Host CPU + RAM | **`15–50 ms`** |

Instead of burning LLM context and thinking tokens on planning boilerplate, `aions-firestarter` compiles CBMS symbol blueprints (`rules/*.rule.json`), `CODEBOOK_CBMS_ES` Esperanto->glyph mappings, and the live thread/seat state graph into a typed **`ExecutionPlan` IR** (`waves`, `steps`, and `decision_gaps` only when a parameter, blocked thread, offline seat, or ambiguous branch requires a decision).

---

## 2. Core Data Structures & Guarantees
- **`#![forbid(unsafe_code)]`**
- **Typed IR (`ir.rs`):** `ExecutionPlan`, `ExecutionWave { wave, parallel, step_ids }`, `IrStep`, `IrAction` (`SpitfireMatrix`, `SpitfireAnvil`, `SpitfireChamber`, `RevolverFire { read_only: true }`, `DelegateSeat`), `DecisionGap` (`MissingParam`, `BlockedThread`, `OfflineSeat`, `AmbiguousBranch`).
- **Deterministic Resolution (`resolver.rs`):**
  - `exclusive_group` winner selection (highest score wins, losers & their exclusive dependencies pruned before closure).
  - Tie / conflicting force / transitive conflict withholding (`withheld_groups` + `withheld_produced_facts` preserved across closure so dependent steps are also withheld).
  - Lexicographic Kahn's topological sort with wave partitioning (`parallel: true` when `step_ids.len() > 1`) and immediate cycle rejection (`ERR_FIRESTARTER_DAG_CYCLE`).
- **Zero-Read Steady RAM Cache (`cache.rs`):** `MetadataExt` + `100 ms` coarse-tick seal + SHA-256 fallback + symlink rejection + `create_new(0600)` atomic persistence.

---

## 3. Operating Procedures (EN & PL)
1. **Seed rules:** `aions-firestarter seed-rules` (loads 8 built-in CBMS rule blueprints).
2. **Inspect thread graph:** `aions-firestarter threads` (reads `tle.txt` + `cbms.json` without symlinks).
3. **Compile intent in microseconds:** `aions-firestarter compile "<intent>"` -> emits `ExecutionPlan` JSON (`plan_sha256` invariant to rule ordering).

*PL:* `seed-rules` ładuje 8 reguł CBMS -> `threads` wczytuje stan wątków i stanowisk -> `compile` w mikrosekundy składa deterministyczny graf fal wykonania dla `Spitfire` i `Revolver`, a `DecisionGap` wystawia tylko przy realnej luce decyzyjnej.
