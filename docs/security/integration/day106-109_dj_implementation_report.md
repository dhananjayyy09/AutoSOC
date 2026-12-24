# AutoSOC Phase 4 — DJ Days 106–109 Implementation Report (`Week 16`)

- **Developer / Role:** DJ *(Backend Architecture, LLM Integration, Provider Abstraction, AI Security Logic, Context Management & Integration Support)*
- **Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 16`, `Days 106–109`; immutable 36-week / 11-phase roadmap; Days 106–109 do NOT declare Phase 4 complete)
- **Feature Branch:** `feature/dj/day106-109` *(created cleanly from `develop` / `origin/develop @ cf32022a857d035ca426d10b1696759eea6344c6`, which promoted `integration/day103-105 @ 932b47a` / `22b650b`)*
- **Safety Flags:** `LLM_ENABLED=False`, `LLM_PROVISIONAL_ROUTES_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False` *(unchanged)*
- **Protected Artifacts:** `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/app/db/migrations/` (`13` SQL files incl. `014`), `autosoc_staging_demo_v1`, and `autosoc_pranjal_day60_db64d514` untouched.

---

## Day 106 — Context Budget Calibration (`CAL-92-01`)

- **Objective:** Audit every heuristic token-estimation site, build a reproducible 5-category calibration dataset covering prose, nested JSON, Devanagari UTF-8, IOC/MITRE records, and long IDs/hashes/encoded strings, measure live error vs Ollama `prompt_eval_count`, and keep `context_consumption_verified=False`.
- **Files Inspected & Added:**
  - Inspected: `backend/app/core/config.py:446` (`LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE=3.5`), `backend/app/llm/rag_boundary.py:68,98-106,221,326-329,552-691,1016-1099` (`_estimate_tokens_from_size` uses `max(char_count, utf8_byte_count)`).
  - Added: [context_calibration.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/llm/context_calibration.py) (reproducible dataset + pure measurement models, zero external tokenizer dependencies, `context_consumption_verified: Literal[False] = False`).
  - Added: [test_day106_context_budget_calibration.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day106_context_budget_calibration.py).
  - Added: [Week16_DJ_Daily_Plan.md](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/weekly-plans/Week16_DJ_Daily_Plan.md).
- **Live Calibration Results (`LIVE` — `llama3.2:1b`, `keep_alive=0`, `num_predict=1`, `num_ctx=2048`):**

| Sample ID | Category | Chars | UTF-8 Bytes | Actual `prompt_eval_count` | Actual c/t | `rag_boundary` @ `3.5` (Err / %) | `rag_boundary` @ `2.8` (Err / %) | Naive `chars/3.5` Err | `verified` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `cal_01_english_prose` | `english_prose` | `260` | `260` | **`72`** | `3.611` | `75` (`+3` / `+4.17%`) | `93` (`+21` / `+29.17%`) | `+3` | `False` |
| `cal_02_nested_json` | `nested_json` | `780` | `780` | **`260`** | `3.000` | `223` (`-37` / `-14.23%`) | `279` (`+19` / `+7.31%`) | `-37` | `False` |
| `cal_03_unicode_devanagari` | `unicode_devanagari` | `173` | `431` | **`115`** | `1.504` | `124` (`+9` / `+7.83%`) | `154` (`+39` / `+33.91%`) | **`-65`** | `False` |
| `cal_04_ioc_mitre_record` | `ioc_mitre_record` | `536` | `536` | **`221`** | `2.425` | `154` (`-67` / `-30.32%`) | `192` (`-29` / `-13.12%`) | `-67` | `False` |
| `cal_05_long_ids_hashes_encoded` | `long_ids_hashes_encoded` | `347` | `347` | **`237`** | `1.464` | `100` (`-137` / `-57.81%`) | `124` (`-113` / `-47.68%`) | `-137` | `False` |

- **Key Findings:**
  - `rag_boundary._estimate_tokens_from_size()` already avoids the naive Devanagari underestimation via `max(chars, utf8_bytes)` (`+7.83%` at `3.5` vs naive `-65` tokens).
  - Both `3.5` and `2.8` severely underestimate high-entropy ASCII (SHA-256 hex, UUIDs, Base64, IOC/MITRE JSON — worst case **`1.464` c/t**, `-57.81%` at `3.5` and `-47.68%` at `2.8`).
  - No local/free offline tokenizer matching Llama 3.2 BPE is installed; default `3.5` was left unchanged in `config.py` and `context_consumption_verified` remains permanently `False`.
- **Verification Commands & Results (`task-16424`, Exit `0`, `2m50s`):**
  - `..\.venv\Scripts\python.exe -m py_compile app/llm/context_calibration.py tests/test_day106_context_budget_calibration.py` -> Exit `0` (`STATIC`)
  - `..\.venv\Scripts\python.exe -m pytest tests/test_day106_context_budget_calibration.py -v --tb=short` -> Exit `0`, **`3 passed, 0 failed`** (`18.05s`, `FIXTURE`)
  - Live `llama3.2:1b` measurement script -> Exit `0`, `5/5` samples measured (`LIVE`)
- **Commit SHA:** `78d954d` *(pushed to `origin/feature/dj/day106-109`)*
- **Limitations:** `llama3.2:latest` (`3.2B`) tokenizer comparison deferred under `RAM-HOST-01` (`737 MB` free / `7,880 MB` total); no external/paid tokenizer introduced.

---

## Day 107 — Provider Timeout and Error Semantics (`PROVIDER-TIMEOUT-01`)

- **Objective:** Replace uniform `httpx.TimeoutException` handling with split connect/read/write/pool timeouts (`connect = min(effective_timeout, 5.0)`) and deterministic classification across all 8 failure modes so unreachable providers return `HTTP 503` (`UNAVAILABLE`) while post-connect timeouts return `HTTP 504` (`TIMEOUT`).
- **Files Inspected & Modified:**
  - Modified: [ollama_adapter.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/llm/ollama_adapter.py) — added `_build_ollama_timeout()` and explicit `httpx.ConnectTimeout` -> `LLMErrorCategoryEnum.UNAVAILABLE` handling across `/api/show`, `/api/tags`, and `/api/chat`. Zero retry loops added (`1` attempt per request); `async with httpx.AsyncClient(...)` releases sockets on cancel/timeout.
  - Added: [test_day107_provider_timeout_semantics.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day107_provider_timeout_semantics.py).
- **Chosen HTTP Status & Retryability Mapping:**

| Failure Mode | Internal `error.category` | HTTP Status | `retryable` | Rationale |
|---|---|---:|---|---|
| Connection refused (`ConnectError`) | `unavailable` | `503` | `True` | Provider process/port unreachable |
| DNS / socket failure (`gaierror`) | `unavailable` | `503` | `True` | Upstream host unresolvable/unreachable |
| Connection timeout (`ConnectTimeout`) | `unavailable` | `503` | `True` | Failed TCP handshake (e.g., Windows loopback RST > `2.0s`), not slow inference |
| Read/write/pool timeout (`ReadTimeout` / `TimeoutException`) | `timeout` | `504` | `True` | Provider accepted connection but exceeded deadline |
| Provider HTTP `500`/`503` | `unavailable` | `503` | `True` | Upstream server failure/OOM (`std::bad_alloc` scrubbed) |
| Invalid provider HTTP JSON | `malformed_response` | `503` | `False` | Upstream violated response schema; do not auto-retry |
| Malformed structured model output | `schema_validation_failed` / `invalid_json` | `422` | `False` | Deterministic gate rejected output (`provider_response=None`) |
| Cancellation (`CancelledError`) | *(re-raised)* | *(caller)* | — | Clean abort & socket release without swallowing |

- **Verification Commands & Results (`task-16445`, Exit `0`, `19s`):**
  - `..\.venv\Scripts\python.exe -m py_compile app/llm/ollama_adapter.py tests/test_day107_provider_timeout_semantics.py` -> Exit `0` (`STATIC`)
  - `..\.venv\Scripts\python.exe -m pytest tests/test_day107_provider_timeout_semantics.py -v --tb=short` -> Exit `0`, **`3 passed, 0 failed`** (`15.56s`, `MOCKED` + `LIVE` closed loopback `127.0.0.1:11439` returning `HTTP 503`)
- **Commit SHA:** `ba9aa88` *(pushed to `origin/feature/dj/day106-109`)*
- **Limitations:** None on timeout classification logic; no automatic retries performed by backend or adapter.

---

## Day 108 — Qdrant Lifespan & RAG Reliability Verification

- **Objective:** Verify real FastAPI startup/shutdown Qdrant client lifecycle, uninitialized-client HTTP `503` fail-closed behavior on `/api/v1/knowledge/retrieve`, live `all-minilm:latest` `384`-dimension retrieval with tenant/expiry/revocation/untrusted filtering, `768`-dimension mismatch rejection, empty-retrieval honesty, bounded context truncation metadata (`context_consumption_verified=False`), and strict preservation of pre-existing Qdrant collections (`autosoc_staging_demo_v1`, `autosoc_pranjal_day60_db64d514`).
- **Files Added:**
  - Added: [test_day108_qdrant_lifespan_rag_reliability.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day108_qdrant_lifespan_rag_reliability.py)
- **Verification Cases & Results:**
  1. `test_day108_missing_qdrant_client_returns_safe_503_and_unconfigured_status` (`MOCKED`/`FIXTURE`): uninitialized `QdrantService` (`client is None`) -> `RAGRetrievalStatusEnum.UNAVAILABLE`, `result_count=0`, zero fallback/traceback; real unmounted `build_unmounted_knowledge_router` `POST /api/v1/knowledge/retrieve` -> **`HTTP 503`** with `error_code` and zero traceback; `GET /api/v1/knowledge/status` -> `HTTP 200` with `overall_state != "healthy"`. **PASSED**.
  2. `test_day108_live_fastapi_lifespan_connect_and_shutdown_cleanup` (`LIVE`): `with TestClient(create_app())` -> `global_qsvc.client is not None`, `GET /ready` returned `qdrant is True`, and after lifespan exit `global_qsvc.client is None`. Pre-existing collections matched before/after (`autosoc_pranjal_day60_db64d514`, `autosoc_staging_demo_v1`). **PASSED**.
     - *Initial attempt note (`task-16481`):* failed solely because the test initially requested `/api/v1/health/ready` (`404`) instead of root `/ready`; updated to `/ready` and asserted `readiness.get("qdrant") is True`. In that run, PostgreSQL startup logged a transient `TimeoutError` (`dependency_timeout`) under low host RAM (`582 MB` free / `7,880 MB` total); Redis, Qdrant, and Kafka connected cleanly.
  3. `test_day108_live_isolated_qdrant_rag_filtering_384d_768d_and_truncation` (`LIVE`): temporary collection `autosoc_dj108_rag_tmp_<hex>` created with real `all-minilm:latest` `384d` embeddings (`is_deterministic_fixture=False`); verified:
     - Active-only retrieval for `tenant-alpha` (`doc-alpha-expired`, `doc-alpha-revoked`, `doc-beta-secret` excluded).
     - `LLMRagContextBoundary` (`max_rendered_context_chars=1200`) included only `doc-alpha-active` (`doc-alpha-untrusted` excluded), set `context_truncated=True`, kept `rendered_context_chars <= 1200`, `context_consumption_verified=False`, and `actual_tokenizer_count=None`.
     - `tenant-gamma` returned `EMPTY` (`result_count=0`, `diagnostic_code="empty_retrieval"`).
     - `768d` embedding mismatch returned `ERROR` (`result_count=0`, `diagnostic_code="embedding_dimension_mismatch"`).
     - Temp collection deleted in `finally:`; post-run `GET /collections` confirmed exact preservation of `autosoc_pranjal_day60_db64d514` and `autosoc_staging_demo_v1`. **PASSED**.
- **Verification Commands & Results (`task-16489`, Exit `0`, `24s`):**
  - `..\.venv\Scripts\python.exe -m py_compile tests/test_day108_qdrant_lifespan_rag_reliability.py` -> Exit `0` (`STATIC`)
  - `..\.venv\Scripts\python.exe -m pytest tests/test_day108_qdrant_lifespan_rag_reliability.py -v --tb=short` -> Exit `0`, **`3 passed, 3 warnings` (`19.44s`, `MOCKED` + `LIVE`)**
  - `Invoke-RestMethod http://127.0.0.1:6333/collections` -> `["autosoc_pranjal_day60_db64d514", "autosoc_staging_demo_v1"]` (`0` leftover temp collections)
- **Commit SHA:** *(this Day 108 commit)*
- **Limitations:** Host memory dropped to `582 MB` free / `7,880 MB` total (`RAM-HOST-01`); `3` non-blocking `httpx` `DeprecationWarning` messages emitted during `all-minilm:latest` embed calls.
