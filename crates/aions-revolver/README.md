# aions-revolver (`v0.1.0`, MIT, pure Rust)

**EN** · [PL](#pl)

One deterministic **tool revolver** for local LLM agents. The model calls a single tool with one sentence of what it needs; plain rules (no model) pick the *chambers*, run their steps in parallel, and hand back one fresh, timestamped report: what ran, in which order, how long it took, and what came out.

Why: with ~110 tools offered, a local `Qwen3.6-35B-A3B` agent often answered "status" questions from its own chat history instead of calling a tool. One tool plus a deterministic gate fixed that in our replays (0/5 → 5/5 turns with a real tool call).

## What's inside

| Module | What it does |
|---|---|
| `revolver` | Chambers in JSON (`AIONS_REVOLVER_CONFIG`, re-read on every call: add commands without a rebuild). Steps: agent tool, native command (argv, **no shell**, minimal env, timeout, 8 KB cap), script (plain file name in `AIONS_REVOLVER_SCRIPTS` only), or `state` (read from the state git repo). `"mode": "write"` steps are **never run**, only reported as "needs approval". |
| `revolver` (state in git) | `write_snapshot` stores slow-to-ask state as files in a git repo and commits **only on change**; `read_state` returns the file plus the git diff *since this chamber last fired*. Stale (> 120 s) or missing → live fallback tool. |
| `revolver` (auto gate) | `auto_chambers` matches stricter `auto_triggers` in the user's own words, so the host can fire the revolver *before* the model answers. |
| `fire` | Runs the plan in parallel (std threads) through your `ToolHost` callback; tools not offered are held, never run. |
| `live_engram` | "State over time": per file per UK hour (24 h), the change of a **closed list of numbers and state words** becomes a fact in an in-RAM `aions-engram` store, next to (never inside) a sealed corpus. No free text from tool output can reach the model. Rebuild on new HEAD, hour change or every 10 min; a git error never wipes RAM. |
| `clock` | Dependency-free civil time and `Sat 2026-12-12 15:48 UK` stamps (BST aware). |

Measured on our host (Fedora, 2026-12-12): status from the git snapshot **15 ms** (live service call 688 ms); 6 native Linux steps in parallel **16 ms**; live Engram lookup **1–16 µs**, rebuild ~0.6 s.

## Try it

```sh
cd crates/aions-revolver
cargo test --offline                   # 14 tests
cargo run --release -- "how much disk is free and what is the load?"
```

Write your own chambers: copy the built-in JSON (`revolver::DEFAULT_CONFIG`) to a file and point `AIONS_REVOLVER_CONFIG` at it. Run log: `AIONS_REVOLVER_LOG` (JSONL). State repo: `AIONS_STATE_GIT_DIR`. Live Engram on: `AIONS_LIVE_ENGRAM=1`.

---

<a id="pl"></a>
## PL

Jeden deterministyczny **rewolwer narzędzi** dla lokalnych agentów LLM. Model woła jedno narzędzie i jednym zdaniem mówi, czego potrzebuje. Zwykłe reguły, bez modelu, wybierają *komory*, odpalają ich kroki równolegle i oddają jeden świeży raport z godziną: co się wykonało, w jakiej kolejności, ile trwało i z jakim wynikiem.

Po co: przy ~110 narzędziach lokalny agent na `Qwen3.6-35B-A3B` często odpowiadał na pytania o stan z własnej historii rozmowy, zamiast wywołać narzędzie. Jedno narzędzie plus deterministyczna bramka naprawiły to w naszych powtórkach (0/5 → 5/5 tur z prawdziwym wywołaniem).

- **Komory w JSON**, czytane przy każdym wywołaniu: nowe komendy i skrypty bez kompilacji i bez trenowania modelu.
- **Komendy bez powłoki**, z minimalnym środowiskiem, limitem czasu i ucięciem wyjścia; skrypty tylko z jednego katalogu.
- **Kroki „write” nigdy się nie wykonują** — rewolwer tylko zgłasza, że potrzebują zgody.
- **Stan w gicie:** commit tylko przy zmianie; odczyt w mikrosekundach plus różnica od poprzedniego sprawdzenia.
- **Bramka:** host może odpalić rewolwer sam, zanim model zacznie odpowiadać.
- **Żywy Engram:** zmiany z ostatniej doby jako fakty w RAM-ie, wyłącznie z zamkniętej listy liczb i stanów — żaden swobodny tekst z narzędzi nie trafia do modelu.

Pomiary na naszej maszynie: status z gita **15 ms** (zapytanie do usługi 688 ms), 6 komend Linuksa równolegle **16 ms**, wyszukanie w żywym Engramie **1–16 µs**.
