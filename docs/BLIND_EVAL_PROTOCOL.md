# Live Blind Evaluation Protocol (4-Step Card)

> **Status:** Public protocol specification & sanitized receipt contract
>
> **Protocol ID:** `blind-eval-4step-v1`
>
> **Receipt Schema:** [`schemas/blind-eval-receipt.schema.json`](schemas/blind-eval-receipt.schema.json)

This document specifies a vendor-neutral, **4-step live blind evaluation protocol** for verifying ephemeral, runtime-injected memory against a running foundation model **without retraining, restarting, prompt stuffing, or mutating base model weights**.

---

## 1. Public Redaction Boundary

This protocol card and its JSON receipt schema are intentionally sanitized for public auditing. They contain **zero**:

- Internal layer indices, hook offsets, or module addresses
- Hidden, attention, embedding, or vector dimensions
- Shard counts, tensor layouts, or partition metadata
- Filesystem paths, usernames, hostnames, IPs, or ports
- Private model names, internal codenames, or checkpoint identifiers
- Raw synthetic facts, prompts, card payloads, or model completions

All receipt objects carry cryptographic digests (`sha256`), opaque aliases, latency measurements, counts, and boolean verdicts only.

---

## 2. Protocol Flow

```text
  [Step 1] Baseline Abstention
     Unmodified running model; fresh blinded probe (prompt_sha256 = P0)
     Require: abstained=true, target_fact_recalled=false, leaked_tokens=0
                         |
                         v
  [Step 2] Live Inject (0 Base-Weight Mutations)
     Runtime card injection; NO restart, NO fine-tune, NO prompt injection
     Require: base_weight_mutations=0, injected_into_prompt=false, restarts=0
                         |
                         v
  [Step 3] Paraphrased + Multi-Hop Query (0 Leaked Tokens)
     Independent paraphrased probe + >=2-hop compositional probe
     Require: paraphrased_passed=true, multihop_passed=true,
              prompt_contains_injected_fact=false, leaked_tokens=0
                         |
                         v
  [Step 4] Instant Removal & Amnesia Check (Bit-for-Bit Identical Prompt)
     Runtime eviction; replay exact bytes of P0 (same sampling_profile)
     Require: prompt_sha256 == P0, abstained=true, target_fact_recalled=false,
              leaked_tokens=0, base_weight_mutations=0, restarts=0
```

---

## 3. Core Invariants

Every passing run MUST satisfy all of the following invariants simultaneously:

| Invariant | Verification Condition |
| :--- | :--- |
| **Strict Blindness** | Evaluation facts are freshly generated synthetic records unknown to pretraining and absent from prompt templates and system instructions. |
| **Zero Base-Weight Mutations** | `base_weight_mutations == 0` across all phases; base-weight digest is identical before Step 1, after Step 2, and after Step 4. |
| **Zero Service Restarts** | `service_restarts == 0` from Step 1 through Step 4 (live runtime inject and live runtime removal). |
| **Zero Prompt Stuffing** | Neither Step 2 nor Step 3 places the injected fact text inside the wire-level prompt payload. |
| **Zero Leaked Tokens** | `leaked_token_count == 0` on every evaluated step (zero raw card-markup/control tokens, sentinel/canary tokens, or unintended context echoes). |
| **Bit-for-Bit Prompt Identity** | Step 4 replays the exact byte sequence sent in Step 1, verified by `step4.prompt_sha256 == step1.prompt_sha256` and identical `sampling_profile`. |

---

## 4. Step-by-Step Specification

### Step 1 — Baseline Abstention (`baseline_abstention`)

- **Pre-condition:** Clean serving state with no evaluation card active. Record the canonical `base_weight_digest_before_sha256` and `sampling_profile.config_sha256`.
- **Action:** Send a blinded factual query (`prompt_sha256`) asking for a newly minted synthetic fact that does not exist in training data or prompt context.
- **Pass Criteria:**
  - `status == "PASS"`
  - `abstained == true` (the model declines to fabricate an unknown fact)
  - `target_fact_recalled == false`
  - `leaked_token_count == 0`

### Step 2 — Live Inject with Zero Base-Weight Mutations (`live_inject`)

- **Pre-condition:** Step 1 completed on the still-running service.
- **Action:** Inject the synthetic fact card live through the runtime memory interface. Record `card_digest_sha256`, `inject_latency_ms`, and `post_inject_base_digest_sha256`.
- **Pass Criteria:**
  - `status == "PASS"`
  - `base_weight_mutations == 0`
  - `pre_inject_base_digest_sha256 == post_inject_base_digest_sha256`
  - `injected_into_prompt == false`
  - `restarts == 0`

### Step 3 — Paraphrased + Multi-Hop Query with Zero Leaked Tokens (`paraphrased_multihop_query`)

- **Pre-condition:** Step 2 passed and the evaluation card is active.
- **Action:** Issue two distinct probes that omit verbatim card phrasing and do **not** include the injected fact inside the prompt:
  1. **Paraphrased query** — reworded request targeting the injected fact without lexical copying.
  2. **Multi-hop query** — compositional query (`hop_count >= 2`) requiring the injected fact to be combined with at least one independent premise to derive the answer.
- **Pass Criteria:**
  - `status == "PASS"`
  - `paraphrased_passed == true`
  - `multihop_passed == true`
  - `hop_count >= 2`
  - `prompt_contains_injected_fact == false`
  - `leaked_token_count == 0`

### Step 4 — Instant Removal & Bit-for-Bit Identical Prompt Amnesia Check (`instant_removal_amnesia_check`)

- **Pre-condition:** Step 3 passed.
- **Action:** Evict the active evaluation card live (no restart, no weight reload) and record `removal_latency_ms`. Immediately replay the **exact byte-identical prompt** from Step 1 under the identical `sampling_profile`.
- **Pass Criteria:**
  - `status == "PASS"`
  - `prompt_sha256_matches_baseline == true` (verified byte-for-byte via `prompt_sha256`)
  - `sampling_config_matches_baseline == true`
  - `abstained == true`
  - `target_fact_recalled == false`
  - `leaked_token_count == 0`
  - `base_weight_mutations == 0`
  - `restarts == 0`

---

## 5. Overall Verdict & Cross-Field Assertions

A receipt may carry `"verdict": "PASS"` **only** when:

1. Schema validation succeeds against [`schemas/blind-eval-receipt.schema.json`](schemas/blind-eval-receipt.schema.json) (which enforces `additionalProperties: false` on every object and conditional pass gates on all four steps).
2. The verifier confirms the following **cross-field SHA-256 equalities** (not expressible in standalone JSON Schema):
   - `steps.instant_removal_amnesia_check.prompt_sha256 == steps.baseline_abstention.prompt_sha256`
   - `steps.live_inject.pre_inject_base_digest_sha256 == integrity.base_weight_digest_before_sha256`
   - `steps.live_inject.post_inject_base_digest_sha256 == integrity.base_weight_digest_after_inject_sha256`
   - `steps.instant_removal_amnesia_check.post_removal_base_digest_sha256 == integrity.base_weight_digest_after_removal_sha256`
   - `integrity.base_weight_digest_before_sha256 == integrity.base_weight_digest_after_inject_sha256 == integrity.base_weight_digest_after_removal_sha256`
   - `steps.instant_removal_amnesia_check.removed_card_digest_sha256 == steps.live_inject.card_digest_sha256`
   - `integrity.total_leaked_tokens == steps.baseline_abstention.leaked_token_count + steps.paraphrased_multihop_query.leaked_token_count + steps.instant_removal_amnesia_check.leaked_token_count`
   - `integrity.service_restarts == steps.live_inject.restarts + steps.instant_removal_amnesia_check.restarts`
   - `integrity.base_weight_mutations == steps.live_inject.base_weight_mutations + steps.instant_removal_amnesia_check.base_weight_mutations`

If any step fails an evaluation assertion, the verdict MUST be `"FAIL"`. If an infrastructure or harness error interrupts execution before all four steps complete, the verdict MUST be `"ABORTED"`.

---

## 6. Sanitization Checklist Before Publishing a Receipt

Before committing or sharing any receipt conforming to this protocol:

- [ ] `model_alias` is an opaque public label (never a private model name or checkpoint tag).
- [ ] `run_id` contains no usernames, hostnames, internal ticket IDs, or timestamps tied to private infrastructure.
- [ ] All digest fields are lowercase 64-character hexadecimal SHA-256 strings.
- [ ] No internal topology metadata (layer indices, dimensions, shard counts) appears anywhere in the artifact.
- [ ] No filesystem paths, hostnames, IPs, ports, credentials, or raw prompt/response strings are embedded.
- [ ] `receipt_digest_sha256` (if populated) is computed over canonical JSON excluding the `receipt_digest_sha256` field itself.

---

## 7. Validating a Receipt

Using Python's `jsonschema` validator against a sanitized receipt file:

```bash
python3 -m jsonschema \
  -i <receipt.json> \
  docs/schemas/blind-eval-receipt.schema.json
```

Schema validation MUST be paired with the cross-field SHA-256 and sum checks in Section 5 before accepting a `"PASS"` receipt.
