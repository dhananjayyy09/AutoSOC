# AutoSOC — DJ Phase 4 Remediation Report

- **Developer / Owner:** DJ *(Backend Architecture, AI Runtime, RAG Budget, Telemetry, Staging Activation & Integration)*
- **Branch:** `feature/dj/phase4-remediation` (branched from `integration/day92-95 @ 9028a51806eb0b74def0394c3c76f4014df6eae4` in isolated worktree `autosoc-wt-p4`, preserving all 6 uncommitted central reconciliation changes on `integration/day92-95`)
- **Plan:** `docs/development/plans/remediation/Phase4_DJ_Remediation_Plan.md`
- **Date:** 2026-12-21
- **Status:** **`COMPLETED_WITH_DOCUMENTED_LIMITATIONS`**

## 1. Completed Remediations

1. **Controlled Staging Provisional Route Mounting (`GOV-92-01` / `GOV-92-02`):**
   - Added `LLM_PROVISIONAL_ROUTES_ENABLED: bool = False` in `backend/app/core/config.py` with strict boolean validation and a fail-closed production guard (`APP_ENV == "production"` raises `ValidationError`).
   - Added `should_mount_provisional_llm_routes()` in `backend/app/api/v1/endpoints/llm.py` and conditional mounting in `backend/main.py`: default configuration keeps `44` OpenAPI paths (`POST /api/v1/llm/context` and `POST /api/v1/llm/generate-structured` return `HTTP 404`); dedicated staging config mounts `46` paths behind JWT authentication, Analyst+ RBAC, server-derived tenant scoping, and Redis rate limiting (`429` + `Retry-After`).
2. **Non-Blocking Pre-Inference Security Telemetry (`GAP-D92-02`):**
   - Integrated `_record_pre_inference_security_telemetry()` calling `assess_prompt_security()` inside `generate_provisional_structured_output()` prior to inference.
   - Emits `llm.prompt_security_assessment` audit events and sanitized `logger.info` metadata only (attack categories, counts, `heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`; zero raw prompt text or secrets). Exception-isolated so telemetry failures never bypass mandatory deterministic post-inference gates.
3. **Configurable Heuristic Token Calibration (`CAL-92-01`):**
   - Added `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE: float = 3.5` (strict finite non-bool validator) and wired it into `LLMRagContextBoundary` / `get_llm_rag_boundary()` while keeping application default `3.5` unchanged for compatibility.
   - Created secret-free staging template `backend/.env.staging.example` configuring `2.8` chars/bytes-per-token, `llama3.2:1b`, `all-minilm:latest` (384d), and `KAFKA_CONSUMER_ENABLED=false`.
4. **`ENV-35-01` Host Forensic Root Cause:**
   - Verified read-only against `autosoc_db` (`DAY35_SENSOR_ROWS=0`) and `Win32_Process`: an already-running host `uvicorn main:app --host 127.0.0.1 --port 8000` (`PID 18064`) runs the background `KafkaIngestionBridge` consumer concurrently on `autosoc.raw.*`, racing `test_day35_week5_verification.py` and triggering `duplicate_idempotent` before the test deletes `day35-*` rows in `finally:`. Zero host processes killed; zero DB rows deleted.

## 2. Live `CAL-92-01` Token Calibration Results (`LIVE` — `llama3.2:1b`, `num_ctx=2048`)

| Sample | Chars | UTF-8 Bytes | Actual `prompt_eval_count` | Actual Chars/Tok | `est @ 3.5` (Margin) | `est @ 3.0` (Margin) | `est @ 2.8` (Margin) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `english_prose` | `750` | `750` | `200` | `3.750` | `215` (`+7.5%`) | `250` (`+25.0%`) | `268` (`+34.0%`) |
| `json_heavy_rag` | `1,382` | `1,382` | `450` | `3.071` | `395` (`-12.2%`) | `461` (`+2.4%`) | `494` (`+9.8%`) |
| `multibyte_utf8` *(Devanagari + SSH)* | `755` | `1,211` | `409` | `1.846` | `346` (`-15.4%`) | `404` (`-1.2%`) | `433` (`+5.9%`) |

*Conclusion:* `3.5` underestimates both JSON-heavy RAG and Devanagari UTF-8 even on `llama3.2:1b`; `3.0` still underestimates heavy Devanagari UTF-8 by `-1.2%`; **`2.8`** covers all 3 payload classes safely (`+5.9%` to `+34.0%`). Application default stays `3.5` for backward compatibility while staging template sets `2.8`.

## 3. Owned Files Modified / Created

- `backend/app/core/config.py`
- `backend/app/llm/rag_boundary.py`
- `backend/app/api/v1/endpoints/llm.py`
- `backend/main.py`
- `backend/.env.staging.example`
- `backend/tests/test_phase4_dj_remediation.py`
- `docs/development/plans/remediation/Phase4_DJ_Remediation_Plan.md`
- `docs/security/integration/Phase4_DJ_Remediation_Report.md`

## 4. Test Commands & Evidence

- `compileall -q app main.py tests` -> **Exit `0`** (`STATIC`)
- `pytest tests/test_phase4_dj_remediation.py -v -s --tb=short` -> **`4 passed in 54.86s`** (`STATIC` + `MOCKED` + `LIVE`):
  - Default `44` paths / `404`s + production `ValidationError` + NaN/bool rejection (`STATIC`)
  - Staging `46` paths + `401` unauth + `403` `READ_ONLY` + cross-tenant Redis rate limits (`alpha` `429` + `Retry-After` while `beta` `200`, `KAFKA_CONSUMER_ENABLED=False`) (`MOCKED`)
  - `GAP-D92-02` non-blocking telemetry (no canary/raw prompt leak, `RuntimeError` in telemetry still enforces HTTP `422` & `provider_response=None`) (`MOCKED`)
  - Live `CAL-92-01` `llama3.2:1b` calibration table (`LIVE`)

## 5. Remaining Limitations & Carry-Forward

- `EXPERIMENTAL_CITATION_ALIAS_ENABLED` remains `False`.
- `llama3.2:latest` remains absent (`ENV-89-01`, no unapproved pull).
- Legacy Phase 2 `test_day35` shares default `autosoc.raw.*` topics (`ENV-35-01`); isolate via dedicated staging/test Kafka instance or stopped host consumer when executing Day 35.
- `SCH-71-01` native SQL tenant columns remain gated on separate DDL approval.
