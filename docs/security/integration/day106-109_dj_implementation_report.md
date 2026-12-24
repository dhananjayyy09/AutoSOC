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
- **Commit SHA:** *(this Day 106 commit)*
- **Limitations:** `llama3.2:latest` (`3.2B`) tokenizer comparison deferred under `RAM-HOST-01` (`737 MB` free / `7,880 MB` total); no external/paid tokenizer introduced.
