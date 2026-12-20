# AutoSOC — Day 92 Context-Budget Investigation & Design Memo (`RISK-P4-03`)

**Author:** DJ (Backend Architecture & AI Infrastructure)  
**Phase / Window:** Phase 4 — AI / LLM Foundation | Week 14, Day 92  
**Branch:** `feature/dj/day92-95` (baseline from `develop @ f8f5c56`)  
**Reproducible Suite:** [`backend/tests/test_day92_context_budget_investigation.py`](../../../backend/tests/test_day92_context_budget_investigation.py) (`3/3 PASSED`)  
**Policy Lock:** Executed strictly before Day 93 implementation edits; zero production defaults, retrieval thresholds, or migrations altered.

---

## 1. Root-Cause Findings (`RISK-P4-03`)

Inspecting `LLMRagContextBoundary.retrieve_context()`, `LLMRagContextBundle.build_untrusted_context_block()`, `PromptBoundaryEnvelope`, `LLMMessage`, `LLMRuntimeService`, and `OllamaLLMProvider` confirms three concrete gaps on the Days 89–91 baseline:

1. **Raw-Only Chunk Text Budgeting:** `LLMRagContextBoundary` previously compared only `len(neutralized_text)` against `max_context_chars` (`8000` default, up to `32768`), ignoring provenance JSON framing (`evidence_ref_id`, `source_id`, `document_id`, `chunk_id`, `domain`, `title`, `external_id`, `score`, `mitre_techniques`, `ioc_refs`, `is_untrusted_data`, indentation, and boundary delimiters).
2. **No Prompt-Overhead or Output-Token Reservation:** Neither trusted `_STATIC_TRUSTED_SYSTEM_INSTRUCTIONS` + task/analyst framing (`912` chars / `912` UTF-8 bytes) nor reserved completion `max_tokens` (`512` default) was deducted from any context budget when assembling RAG chunks.
3. **Silent `LLMMessage` (32,768-Char) & `num_ctx` Overflow Hazard:** Large raw budgets (`20` chunks totaling `32,000` raw chars) produced `43,299` rendered chars (`context_truncated=False`), triggering downstream `ValidationError` on `LLMMessage.content` (`max_length=32768`) or risking silent Ollama truncation / CPU latency spikes inside constrained `num_ctx` windows (`2048`/`4096`).

---

## 2. All 9 Measured Context-Budget Dimensions (Baseline Pre-Enforcement)

Captured directly from `test_day92_baseline_wrapper_expansion_and_message_overflow_hazard` (`FIXTURE` / `STATIC`) and `test_day92_live_ollama_tokenizer_gap_and_json_expansion_measurement` (`LIVE` Ollama `llama3.2:1b`):

### 2.1 Simulated Multi-Profile Matrix (`FIXTURE` / `STATIC`)

| Profile | Ret. Chunks / Refs | Truncated? | Raw Chars / Bytes | Rendered Chars / Bytes | Wrapper Expansion | Est. RAG Tokens (`3.5` ch/tok) | Pre-Inf. Actual Tokenizer | Prompt Overhead (Chars / Bytes / Est. Tok) | Output Reserve (`max_tokens`) | Config `num_ctx` | Est. RAG Budget (Tok) | Exceeds Window / `32k` Msg? |
|---|---:|:---:|---:|---:|---:|---:|:---:|---:|---:|---:|---:|:---:|
| `P1_small_1x256` | `1 / 1` | No | `256` / `264` | `996` / `996` | `3.891×` | `285` | `None` | `912` / `912` / `261` | `512` | `2048` | `1275` | `No / No` |
| `P2_compact_3x500` | `3 / 3` | No | `1500` / `1524` | `3345` / `3345` | `2.230×` | `956` | `None` | `912` / `912` / `261` | `512` | `2048` | `1275` | `No / No` |
| `P3_moderate_5x800` | `5 / 5` | No | `4000` / `4040` | `6964` / `6964` | `1.741×` | `1990` | `None` | `912` / `912` / `261` | `512` | `4096` | `3323` | `No / No` |
| `P4a_default_5x1600_ctx2048` | `5 / 5` | No | `8000` / `8040` | `10964` / `10964` | `1.371×` | `3133` | `None` | `912` / `912` / `261` | `512` | `2048` | `1275` | **`Yes / No`** |
| `P4b_dense_20x400_ctx4096` | `20 / 20` | No | `8000` / `8160` | `19299` / `19299` | `2.412×` | `5514` | `None` | `912` / `912` / `261` | `512` | `4096` | `3323` | **`Yes / No`** |
| `P5_max_raw_20x1600_ctx4096` | `20 / 20` | No | `32000` / `32160` | `43299` / `43299` | `1.353×` | `12372` | `None` | `912` / `912` / `261` | `512` | `4096` | `3323` | **`Yes / Yes`** |

### 2.2 Live Ollama Tokenizer Availability & Prompt-Eval Check (`LIVE`)

- **Host Runtime:** Ollama `0.40.22` (`INSTALLED_AND_AVAILABLE`), `llama3.2:1b` (`context_length: 131072`, `["completion", "tools"]`) + `all-minilm:latest` (`context_length: 512`, `embedding_length: 384`, `["embedding"]`).
- **Pre-Inference Tokenizer Availability:** `/api/show` exposes static model metadata only and provides **no** pre-inference prompt tokenizer count (`actual_preinference_tokenizer_tokens = None`). Character counts and heuristic token estimates must remain explicitly tagged as unverified estimates (`context_consumption_verified = False`).
- **Post-Inference Live Probe (`P2_compact_3x500`, `num_ctx=2048`, `max_tokens=48`):**
  - `raw_rag_chars`: `1,500` -> `rendered_rag_chars`: `3,345`
  - `total_input_chars`: `3,969`
  - `heuristic_est_tokens_at_3_5`: `1,135` (conservative estimate)
  - `actual_prompt_eval_count`: `993` (`actual_completion_eval_count`: `20`)
  - `measured_chars_per_actual_token`: **`3.997`**
  - `latency_ms`: `2,212.85` ms (warm run; `21,805.62` ms cold load)

---

## 3. Day 93 Design Plan (Pre-Implementation Specification)

1. **Preserve Existing Approved Defaults:** Keep `max_context_chars=8000`, `max_context_chunks=5`, `LLM_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, and `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES` unchanged; do not bake Day 90 experimental constants (`2,500–4,000` / `6,000`) into hardcoded production `Settings` defaults.
2. **Exact Incremental Rendered-Block Budgeting inside `LLMRagContextBoundary`:**
   - Accept optional budget parameters (`max_rendered_context_chars`, `context_window_tokens`, `reserved_output_tokens`, `prompt_overhead_tokens`, `prompt_overhead_chars`, `chars_per_token_estimate=3.5`) on `LLMRagContextRequest` and `LLMRagContextBoundary`.
   - Enforce an intrinsic structural ceiling so rendered untrusted blocks fit inside `LLMMessage.content` (`32,768` minus reserved prompt overhead).
   - Reject invalid/inconsistent budgets fail closed (`INVALID_QUERY` / `ValidationError`) whenever `reserved_output_tokens + prompt_overhead_tokens >= context_window_tokens` or explicit budgets cannot fit the minimum empty-or-1-chunk envelope.
   - Binary-search / clip chunk `text` cleanly at UTF-8 character boundaries against **actual rendered `build_untrusted_context_block()` size**, preserving `evidence_ref_id`, `chunk_id`, `document_id`, `source_id`, `title`, and tenant attribution, while marking `context_truncated=True` whenever any chunk is clipped or dropped (`dropped_chunk_count`, `truncated_chunk_count`, `retained_chunk_count`).
3. **API & Frontend DTO Backward Compatibility:** Keep all new budget/telemetry fields optional or cleanly typed inside `LLMRagContextBundle` so `frontend/src/lib/api.ts::normalizeRagRetrievalResult` and all Phase 3–4 endpoints remain 100% compatible.
