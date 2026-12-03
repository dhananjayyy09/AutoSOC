"""
AutoSOC Day 31 — Backend Security Testing & API Hardening Regression Suite

Tests cover:
  1. Unit / Deterministic Mocked ASGI Security & Validation Tests:
     - HTTP 413 Payload Too Large (eager Content-Length + chunked ASGI streaming)
     - HTTP 400 Invalid / Conflicting Content-Length headers
     - Preservation of Day 26 64 KiB raw_payload truncation warning vs 256 KiB HTTP cap
     - CORS origin allowlist, method/header restrictions, credential safety
     - Ingestion envelope unexpected top-level keys, metadata size/depth/NUL/tag/hash limits
     - Detection evaluation extra-field, rule_ids cap, bool-as-int, and timestamp validation
     - Standardized 422 rejection of unexpected query params across all event & detection routes
     - Sanitization/bounding of 422 field locations, enum reflection, and ValidationError messages
     - Pre-DB lookup identifier gating (event_id, detection_id UUID v4) & UUID normalization
     - SQL LIKE wildcard escaping, sort allowlist, Sysmon XXE blocking
     - Zero credential, DSN, SQL error, or stack trace leakage across 400/404/409/413/422/500
  2. Live PostgreSQL + FastAPI ASGI Security Integration Check (isolated `day31-sec-*`
     records cleaned up in FK order; skips only when PostgreSQL is unreachable).
"""

import asyncio
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
from pydantic import ValidationError
import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import create_app
from app.core.config import Settings, settings
from app.core.exceptions import (
    CORRELATION_ID_HEADER,
    format_validation_error_messages,
)
from app.core.logging import sanitize_log_text
from app.db.session import get_db
from app.detection.contracts import (
    MAX_EVALUATION_RULE_IDS,
    DetectionEvaluationRequest,
)
from app.detection.models import DetectionLifecycleHistoryRecord, DetectionRecord
from app.detection.service import DetectionService
from app.events.api_schemas import EventEnrichmentQueryParams, EventIngestionRequest
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope
from app.events.parser import DeterministicSourceParser
from app.events.query_contract import _validate_enum_field, escape_like_pattern
from app.events.repository import get_event_enrichment_by_event_id
from app.events.schemas import SourceTypeEnum
from app.events.validation import (
    MAX_METADATA_BYTES,
    MAX_METADATA_DEPTH,
    MAX_METADATA_HASHES,
    MAX_METADATA_LIST_ITEMS,
    MAX_METADATA_TAG_LENGTH,
    ValidationErrorCategory,
    compute_raw_hash,
    normalize_lookup_id,
    validate_event_metadata,
    validate_ingestion_envelope,
)


def _valid_suricata_payload(src_ip: str = "203.0.113.50") -> str:
    return json.dumps(
        {
            "timestamp": "2026-12-01T12:00:00.000000+0000",
            "event_type": "alert",
            "src_ip": src_ip,
            "src_port": 51234,
            "dest_ip": "10.0.0.10",
            "dest_port": 443,
            "proto": "TCP",
            "alert": {"severity": 2, "signature": "Day31 Test Alert"},
        }
    )


def _valid_envelope(
    *,
    raw_payload: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
    sensor_id: str = "day31-sensor-01",
) -> Dict[str, Any]:
    body = raw_payload if raw_payload is not None else _valid_suricata_payload()
    payload: Dict[str, Any] = {
        "ingestion_id": str(uuid4()),
        "source_type": "suricata",
        "sensor_id": sensor_id,
        "ingest_time": "2026-12-01T12:00:01Z",
        "raw_hash": compute_raw_hash(body),
        "raw_payload": body,
    }
    if metadata is not None:
        payload["metadata"] = metadata
    return payload


def _valid_metadata(**overrides: Any) -> Dict[str, Any]:
    raw_payload = _valid_suricata_payload()
    base: Dict[str, Any] = {
        "ingest_time": "2026-12-01T12:00:01Z",
        "pipeline_version": "0.1.0",
        "raw_hash": compute_raw_hash(raw_payload),
    }
    base.update(overrides)
    return base


class _SpyNoQueryAsyncSession:
    """AsyncSession stand-in that fails immediately if any SQL method is invoked."""

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Database execute() must not be called for invalid inputs")

    async def scalar(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Database scalar() must not be called for invalid inputs")

    async def scalars(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Database scalars() must not be called for invalid inputs")

    async def commit(self) -> None:
        raise AssertionError("Database commit() must not be called")

    async def rollback(self) -> None:
        return None


class _FailingDbSession:
    """AsyncSession stand-in that simulates a PostgreSQL failure embedding sensitive DSN details."""

    def __init__(self, secret_dsn_error: str) -> None:
        self._error = secret_dsn_error
        self.rollback_called = False

    def add(self, obj: Any) -> None:
        return None

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        raise OperationalError("SELECT 1", {}, Exception(self._error))

    async def scalar(self, *args: Any, **kwargs: Any) -> Any:
        raise OperationalError("SELECT 1", {}, Exception(self._error))

    async def scalars(self, *args: Any, **kwargs: Any) -> Any:
        raise OperationalError("SELECT 1", {}, Exception(self._error))

    async def flush(self) -> None:
        raise OperationalError("INSERT", {}, Exception(self._error))

    async def commit(self) -> None:
        raise OperationalError("COMMIT", {}, Exception(self._error))

    async def refresh(self, obj: Any) -> None:
        return None

    async def rollback(self) -> None:
        self.rollback_called = True


def _build_test_client(db_session: Any) -> TestClient:
    app = create_app()

    async def _override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    return TestClient(app, raise_server_exceptions=False)


async def _run_raw_asgi_http(
    app: Any,
    *,
    method: str,
    path: str,
    headers: List[tuple[bytes, bytes]],
    chunks: List[bytes],
) -> tuple[int, Dict[str, str], Dict[str, Any]]:
    """Invoke the raw ASGI app directly to test chunked / malformed Content-Length edge cases."""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    remaining = list(chunks)

    async def receive() -> Dict[str, Any]:
        if remaining:
            chunk = remaining.pop(0)
            return {"type": "http.request", "body": chunk, "more_body": bool(remaining)}
        return {"type": "http.request", "body": b"", "more_body": False}

    resp_status = 0
    resp_headers: Dict[str, str] = {}
    body_parts: List[bytes] = []

    async def send(message: Dict[str, Any]) -> None:
        nonlocal resp_status, resp_headers
        if message["type"] == "http.response.start":
            resp_status = int(message["status"])
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            body_parts.append(message.get("body", b""))

    await app(scope, receive, send)
    raw_body = b"".join(body_parts)
    parsed_body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    return resp_status, resp_headers, parsed_body


# ---------------------------------------------------------------------------
# 1. Request Size Limits, Invalid Content-Length, Config & CORS Guardrails
# ---------------------------------------------------------------------------


def test_config_rejects_bool_limit_and_unsafe_cors_origins() -> None:
    with pytest.raises(ValidationError):
        Settings(MAX_REQUEST_BODY_BYTES=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Settings(MAX_REQUEST_BODY_BYTES=1024)  # below minimum 65_536
    with pytest.raises(ValidationError):
        Settings(CORS_ALLOW_ORIGINS=["null"])
    with pytest.raises(ValidationError):
        Settings(CORS_ALLOW_ORIGINS=["ftp://bad.example"])
    with pytest.raises(ValidationError):
        Settings(CORS_ALLOW_ORIGINS=["http://localhost:3000\r\n"])
    with pytest.raises(ValidationError):
        Settings(CORS_ALLOW_ORIGINS=[])

    csv_cfg = Settings(CORS_ALLOW_ORIGINS="https://soc.example.com/, http://localhost:3000")  # type: ignore[arg-type]
    assert csv_cfg.CORS_ALLOW_ORIGINS == ["https://soc.example.com", "http://localhost:3000"]


def test_http_413_payload_too_large_eager_and_chunked_streaming() -> None:
    spy_db = _SpyNoQueryAsyncSession()
    app = create_app()

    async def _override_get_db():
        yield spy_db

    app.dependency_overrides[get_db] = _override_get_db
    client = TestClient(app, raise_server_exceptions=False)

    oversized_body = b"{" + (b"a" * settings.MAX_REQUEST_BODY_BYTES) + b"}"
    resp = client.post(
        "/api/v1/events/ingest",
        content=oversized_body,
        headers={"Content-Type": "application/json"},
    )
    assert resp.status_code == 413
    assert resp.json() == {
        "message": "Request payload too large",
        "max_bytes": settings.MAX_REQUEST_BODY_BYTES,
    }
    assert CORRELATION_ID_HEADER in resp.headers


def test_http_413_streaming_without_content_length_and_http_400_bad_content_length() -> None:
    async def _run() -> None:
        app = create_app()

        async def _override_get_db():
            yield _SpyNoQueryAsyncSession()

        app.dependency_overrides[get_db] = _override_get_db

        # Chunked streaming request without Content-Length exceeding MAX_REQUEST_BODY_BYTES -> 413
        half = (settings.MAX_REQUEST_BODY_BYTES // 2) + 128
        status_code, headers, body = await _run_raw_asgi_http(
            app,
            method="POST",
            path="/api/v1/events/ingest",
            headers=[(b"content-type", b"application/json")],
            chunks=[b"a" * half, b"b" * half],
        )
        assert status_code == 413
        assert body["message"] == "Request payload too large"
        assert "x-request-id" in headers

        # Falsified small Content-Length with oversized streamed chunks -> 413
        st_lie, hdrs_lie, body_lie = await _run_raw_asgi_http(
            app,
            method="POST",
            path="/api/v1/events/ingest",
            headers=[(b"content-length", b"10"), (b"content-type", b"application/json")],
            chunks=[b"a" * half, b"b" * half],
        )
        assert st_lie == 413
        assert body_lie["message"] == "Request payload too large"
        assert "x-request-id" in hdrs_lie

        # Malformed / negative / conflicting Content-Length headers -> 400 before routing
        for bad_headers in (
            [(b"content-length", b"not-an-int")],
            [(b"content-length", b"-10")],
            [(b"content-length", b"   ")],
            [(b"content-length", b"10"), (b"content-length", b"20")],
        ):
            st, hdrs, err_body = await _run_raw_asgi_http(
                app,
                method="POST",
                path="/api/v1/events/ingest",
                headers=bad_headers,
                chunks=[b"{}"],
            )
            assert st == 400
            assert "Content-Length" in err_body["message"]
            assert "x-request-id" in hdrs

    asyncio.run(_run())


def test_preserves_day26_64kib_raw_payload_truncation_vs_256kib_http_limit() -> None:
    """raw_payload slightly over 64 KiB must reach validate_ingestion_envelope, not 413."""
    big_suricata = json.dumps(
        {
            "timestamp": "2026-12-01T12:00:00.000000+0000",
            "event_type": "alert",
            "src_ip": "203.0.113.50",
            "dest_ip": "10.0.0.10",
            "proto": "TCP",
            "extra_blob": "A" * 66_000,
        }
    )
    assert 65_536 < len(big_suricata.encode("utf-8")) < settings.MAX_REQUEST_BODY_BYTES
    env = _valid_envelope(raw_payload=big_suricata)
    result = validate_ingestion_envelope(env, verify_raw_hash=True)
    assert result.valid is True
    assert result.raw_truncated is True
    assert any(
        w.category == ValidationErrorCategory.PAYLOAD_TRUNCATED for w in result.warnings
    )


def test_cors_policy_blocks_untrusted_origin_and_allows_configured_localhost() -> None:
    client = _build_test_client(_SpyNoQueryAsyncSession())

    evil_preflight = client.options(
        "/api/v1/system/info",
        headers={
            "Origin": "https://attacker.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert "access-control-allow-origin" not in {
        k.lower() for k in evil_preflight.headers.keys()
    }

    good_preflight = client.options(
        "/api/v1/system/info",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "PATCH",
        },
    )
    assert good_preflight.status_code == 200
    assert good_preflight.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert good_preflight.headers.get("access-control-allow-credentials") == "true"
    assert "DELETE" not in good_preflight.headers.get("access-control-allow-methods", "")


# ---------------------------------------------------------------------------
# 2. API Input Validation: Envelope, Metadata, Evaluation, Queries & Formatting
# ---------------------------------------------------------------------------


def test_ingest_rejects_unexpected_top_level_fields_and_preserves_metadata_compat() -> None:
    client = _build_test_client(_SpyNoQueryAsyncSession())

    bad_env = _valid_envelope()
    bad_env["is_admin"] = True
    bad_env["unexpected_top_field"] = "boom"

    resp = client.post("/api/v1/events/ingest", json=bad_env)
    assert resp.status_code == 422
    fields = {e["field"] for e in resp.json()["errors"]}
    assert "body -> is_admin" in fields
    assert "body -> unexpected_top_field" in fields

    # Canonical metadata extra keys (e.g., dedup_count) remain allowed inside byte/depth bounds
    good_env = _valid_envelope(metadata=_valid_metadata(source_fields={"dedup_count": 3}))
    res = validate_ingestion_envelope(good_env, verify_raw_hash=True)
    assert res.valid is True

    # EventIngestionRequest also rejects unexpected keys cleanly
    with pytest.raises(ValidationError):
        EventIngestionRequest(**bad_env)


def test_ingest_metadata_bounds_depth_nul_nan_and_tag_hash_limits() -> None:
    client = _build_test_client(_SpyNoQueryAsyncSession())

    # 1. Serialized metadata exceeding MAX_METADATA_BYTES (16_384 bytes)
    huge_meta = _valid_metadata(source_fields={"blob": "x" * (MAX_METADATA_BYTES + 128)})
    r_huge = client.post("/api/v1/events/ingest", json=_valid_envelope(metadata=huge_meta))
    assert r_huge.status_code == 422

    # 2. Nesting deeper than MAX_METADATA_DEPTH (6)
    deep: Dict[str, Any] = {"leaf": "ok"}
    for _ in range(MAX_METADATA_DEPTH + 1):
        deep = {"nest": deep}
    r_deep = client.post(
        "/api/v1/events/ingest", json=_valid_envelope(metadata=_valid_metadata(source_fields=deep))
    )
    assert r_deep.status_code == 422

    # 3. Embedded NUL byte / Bidi override deep inside nested metadata
    nul_meta = _valid_metadata(source_fields={"nested": [{"val": "bad\x00value"}]})
    r_nul = client.post("/api/v1/events/ingest", json=_valid_envelope(metadata=nul_meta))
    assert r_nul.status_code == 422

    # 4. Tags / MITRE lists exceeding MAX_METADATA_LIST_ITEMS or MAX_METADATA_TAG_LENGTH
    too_many_tags = _valid_metadata(tags=[f"t{i}" for i in range(MAX_METADATA_LIST_ITEMS + 1)])
    assert client.post("/api/v1/events/ingest", json=_valid_envelope(metadata=too_many_tags)).status_code == 422

    oversized_tag = _valid_metadata(mitre_techniques=["T" * (MAX_METADATA_TAG_LENGTH + 1)])
    assert client.post("/api/v1/events/ingest", json=_valid_envelope(metadata=oversized_tag)).status_code == 422

    # 5. Hashes dict exceeding MAX_METADATA_HASHES
    too_many_hashes = _valid_metadata(
        hashes={f"sha256_{i}": "0" * 64 for i in range(MAX_METADATA_HASHES + 1)}
    )
    assert client.post("/api/v1/events/ingest", json=_valid_envelope(metadata=too_many_hashes)).status_code == 422

    # 6. NaN float rejection in direct validate_event_metadata calls
    issues_nan = validate_event_metadata(_valid_metadata(source_fields={"score": float("nan")}))
    assert any(i.field == "metadata" for i in issues_nan)


def test_ingest_malformed_json_non_object_and_unsupported_content_type_return_422() -> None:
    client = _build_test_client(_SpyNoQueryAsyncSession())

    assert (
        client.post(
            "/api/v1/events/ingest",
            content="{malformed-json",
            headers={"Content-Type": "application/json"},
        ).status_code
        == 422
    )
    assert client.post("/api/v1/events/ingest", json=["not", "an", "object"]).status_code == 422
    assert (
        client.post(
            "/api/v1/events/ingest",
            content="plain text payload",
            headers={"Content-Type": "text/plain"},
        ).status_code
        == 422
    )


def test_detection_evaluation_request_strict_validation() -> None:
    client = _build_test_client(_SpyNoQueryAsyncSession())

    # Unexpected field -> 422 extra_forbidden
    r_extra = client.post("/api/v1/detections/evaluate", json={"extra_admin": True})
    assert r_extra.status_code == 422
    assert r_extra.json()["errors"][0]["type"] == "extra_forbidden"

    # Non-dict JSON body -> 422 dict_type
    assert client.post("/api/v1/detections/evaluate", json=["bad"]).status_code == 422

    # rule_ids > MAX_EVALUATION_RULE_IDS (32) -> 422
    r_many_rules = client.post(
        "/api/v1/detections/evaluate",
        json={"rule_ids": [f"DET-RULE-{i:03d}" for i in range(MAX_EVALUATION_RULE_IDS + 1)]},
    )
    assert r_many_rules.status_code == 422

    # Non-list rule_ids -> 422
    assert client.post("/api/v1/detections/evaluate", json={"rule_ids": "DET-AUTH-001"}).status_code == 422

    # Bool masquerading as limit integer -> 422
    assert client.post("/api/v1/detections/evaluate", json={"limit": True}).status_code == 422
    assert client.post("/api/v1/detections/evaluate", json={"limit": 0}).status_code == 422
    assert client.post("/api/v1/detections/evaluate", json={"limit": 2001}).status_code == 422

    # Oversized / control-char timestamps and inverted range -> 422
    assert client.post("/api/v1/detections/evaluate", json={"start_time": "2026-" + ("1" * 70)}).status_code == 422
    assert (
        client.post(
            "/api/v1/detections/evaluate",
            json={"start_time": "2026-12-02T00:00:00Z", "end_time": "2026-12-01T00:00:00Z"},
        ).status_code
        == 422
    )

    with pytest.raises(ValidationError):
        DetectionEvaluationRequest(limit=10, unknown_key="x")  # type: ignore[call-arg]


@pytest.mark.parametrize(
    ("method", "url", "json_body"),
    [
        ("GET", "/api/v1/events/ingested?admin=1", None),
        ("GET", "/api/v1/events/normalized?admin=1", None),
        ("GET", "/api/v1/events/enrichments?admin=1", None),
        ("GET", f"/api/v1/events/normalized/{uuid4()}?admin=1", None),
        ("GET", f"/api/v1/events/normalized/{uuid4()}/enrichment?admin=1", None),
        ("POST", f"/api/v1/events/normalized/{uuid4()}/enrich?admin=1", None),
        ("GET", "/api/v1/detections/rules?admin=1", None),
        ("POST", "/api/v1/detections/evaluate?admin=1", {}),
        ("GET", "/api/v1/detections?admin=1", None),
        ("GET", f"/api/v1/detections/{uuid4()}?admin=1", None),
        ("PATCH", f"/api/v1/detections/{uuid4()}/status?admin=1", {"status": "acknowledged"}),
        ("GET", f"/api/v1/detections/{uuid4()}/history?admin=1", None),
    ],
)
def test_all_endpoints_reject_unexpected_query_parameters_with_422(
    method: str, url: str, json_body: Optional[Dict[str, Any]]
) -> None:
    client = _build_test_client(_SpyNoQueryAsyncSession())
    resp = client.request(method, url, json=json_body)
    assert resp.status_code == 422
    payload = resp.json()
    assert payload["message"] == "Validation error"
    assert payload["errors"][0]["type"] == "extra_forbidden"
    assert CORRELATION_ID_HEADER in resp.headers


def test_enrichment_query_params_reject_bool_and_extra_keys() -> None:
    with pytest.raises(ValidationError):
        EventEnrichmentQueryParams(limit=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        EventEnrichmentQueryParams(offset=False)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        EventEnrichmentQueryParams(unexpected="abc")  # type: ignore[call-arg]

    client = _build_test_client(_SpyNoQueryAsyncSession())
    assert client.get("/api/v1/events/enrichments?limit=not_an_int").status_code == 422
    assert client.get("/api/v1/events/enrichments?provider=bad%20provider!").status_code == 422


def test_422_error_responses_sanitize_and_bound_field_locs_and_enums() -> None:
    client = _build_test_client(_SpyNoQueryAsyncSession())

    # Oversized field key containing CR/LF must be scrubbed & bounded in errors[].field
    evil_field = ("K" * 200) + "\r\nX-Fake-Header: injected"
    det_id = str(uuid4())
    r_patch = client.patch(
        f"/api/v1/detections/{det_id}/status",
        json={"status": "acknowledged", evil_field: "x"},
    )
    assert r_patch.status_code == 422
    err_field = r_patch.json()["errors"][0]["field"]
    assert "\r" not in err_field and "\n" not in err_field
    assert len(err_field) <= 128

    # Oversized / control-char query param key reflects as 'unsupported'
    r_q = client.get(f"/api/v1/events/ingested?{'z' * 80}=1")
    assert r_q.status_code == 422
    assert r_q.json()["errors"][0]["field"] == "query -> unsupported"

    # _validate_enum_field must not reflect unbounded/control user string
    evil_enum = ("bad" * 40) + "\r\nINJECT"
    with pytest.raises(ValueError) as exc_info:
        _validate_enum_field(evil_enum, SourceTypeEnum, "source_type")
    assert evil_enum not in str(exc_info.value)
    assert "invalid value" in str(exc_info.value)

    # Shared format_validation_error_messages scrubs credentials & control chars
    try:
        DetectionEvaluationRequest(start_time="postgresql://u:secret@h/db\r\nbad")
    except ValidationError as exc:
        msgs = format_validation_error_messages(exc)
        assert len(msgs) == 1
        assert "secret" not in msgs[0]
        assert "\r" not in msgs[0] and "\n" not in msgs[0]


# ---------------------------------------------------------------------------
# 3. Injection Safety, Path Identifier Pre-Gating & XXE Blocking
# ---------------------------------------------------------------------------


def test_malformed_and_sqli_path_ids_blocked_before_database_access() -> None:
    client = _build_test_client(_SpyNoQueryAsyncSession())

    # Normalized event retrieval & enrichment endpoints block invalid IDs pre-DB -> 404
    for bad_id in ("bad' OR '1'='1", "x" * 65, "bad%00id"):
        assert client.get(f"/api/v1/events/normalized/{bad_id}").status_code == 404
        assert client.get(f"/api/v1/events/normalized/{bad_id}/enrichment").status_code == 404
        assert client.post(f"/api/v1/events/normalized/{bad_id}/enrich").status_code == 404

    # Detection detail rejects non-UUIDs before hitting PostgreSQL -> 404
    assert client.get("/api/v1/detections/not-a-uuid").status_code == 404
    assert client.get("/api/v1/detections/1' OR '1'='1").status_code == 404

    # Detection lifecycle status & history reject non-UUIDs pre-DB -> 422
    assert (
        client.patch(
            "/api/v1/detections/not-a-uuid/status", json={"status": "acknowledged"}
        ).status_code
        == 422
    )
    assert client.get("/api/v1/detections/not-a-uuid/history").status_code == 422


def test_identifier_normalization_and_like_escape_and_xxe_blocking() -> None:
    upper_uuid = str(uuid4()).upper()
    assert normalize_lookup_id(f"  {upper_uuid}  ") == upper_uuid.lower()
    assert normalize_lookup_id("evt' OR 1=1") is None
    assert normalize_lookup_id("a" * 65) is None
    assert normalize_lookup_id("evt\x001") is None

    async def _run() -> None:
        # get_event_enrichment_by_event_id normalizes uppercase canonical UUID v4
        mock_session = AsyncMock(spec=AsyncSession)
        mock_session.scalar.return_value = None
        assert await get_event_enrichment_by_event_id(mock_session, upper_uuid) is None
        compiled = mock_session.scalar.call_args.args[0].compile()
        assert upper_uuid.lower() in compiled.params.values()

        # DetectionService.get_detection_detail rejects non-UUID pre-DB
        svc = DetectionService()
        assert await svc.get_detection_detail(_SpyNoQueryAsyncSession(), "not-a-uuid") is None  # type: ignore[arg-type]

    asyncio.run(_run())

    # LIKE wildcard escaping
    assert escape_like_pattern(r"100%_test\path") == r"100\%\_test\\path"

    # Invalid sort_by on list endpoints rejected pre-DB -> 422
    client = _build_test_client(_SpyNoQueryAsyncSession())
    assert client.get("/api/v1/events/normalized?sort_by=id;DROP%20TABLE").status_code == 422
    assert client.get("/api/v1/detections?sort_by=id;DROP%20TABLE").status_code == 422

    # Sysmon XXE DOCTYPE/ENTITY blocked safely without parsing external entities in Stage 2 parser
    xxe_payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<Event><System><EventID>1</EventID></System></Event>"
    )
    parser = DeterministicSourceParser()
    ok, parsed, err = parser.parse(xxe_payload, "sysmon")
    assert ok is False and parsed is None and err is not None
    assert "DOCTYPE" in err or "unsafe" in err.lower()
    # Stage 1 ingestion retains raw evidence safely without invoking any XML parser
    env_res = validate_ingestion_envelope(
        {
            "ingestion_id": str(uuid4()),
            "source_type": "sysmon",
            "sensor_id": "win-sensor-01",
            "ingest_time": "2026-12-01T12:00:01Z",
            "raw_hash": compute_raw_hash(xxe_payload),
            "raw_payload": xxe_payload,
        }
    )
    assert env_res.valid is True


# ---------------------------------------------------------------------------
# 4. Authorization Boundaries & Zero Secret/Trace Leakage (400/404/409/413/422/500)
# ---------------------------------------------------------------------------


def test_db_errors_and_unhandled_exceptions_never_leak_secrets_or_traces() -> None:
    leaked_secret = "postgresql+asyncpg://autosoc:SuperSecretPassword99@db:5432/autosoc_db Bearer sk-testsecret12345678 Traceback (most recent call last):"
    failing_db = _FailingDbSession(leaked_secret)
    client = _build_test_client(failing_db)

    det_id = str(uuid4())
    for method, url, json_body in (
        ("POST", "/api/v1/events/ingest", _valid_envelope()),
        ("GET", "/api/v1/events/normalized", None),
        ("GET", "/api/v1/detections", None),
        ("PATCH", f"/api/v1/detections/{det_id}/status", {"status": "acknowledged"}),
    ):
        resp = client.request(method, url, json=json_body)
        assert resp.status_code == 500
        body_text = resp.text
        assert resp.json() == {"message": "Internal Server Error"}
        assert CORRELATION_ID_HEADER in resp.headers
        for forbidden in ("SuperSecretPassword99", "autosoc_db", "sk-testsecret", "Traceback", "OperationalError"):
            assert forbidden not in body_text

    scrubbed = sanitize_log_text(leaked_secret, max_length=256)
    assert "SuperSecretPassword99" not in scrubbed
    assert "sk-testsecret" not in scrubbed

    # Unhandled RuntimeError outside DB persistence exceptions also returns sanitized 500
    app = create_app()

    async def _explode_get_db():
        yield _SpyNoQueryAsyncSession()

    app.dependency_overrides[get_db] = _explode_get_db

    @app.get("/api/v1/_day31_boom")
    async def _boom() -> None:
        raise RuntimeError(leaked_secret)

    boom_client = TestClient(app, raise_server_exceptions=False)
    r_boom = boom_client.get("/api/v1/_day31_boom")
    assert r_boom.status_code == 500
    assert r_boom.json() == {"message": "Internal Server Error"}
    assert "SuperSecretPassword99" not in r_boom.text
    assert CORRELATION_ID_HEADER in r_boom.headers


def test_sanitized_persistence_error_and_404_headers() -> None:
    missing_db = AsyncMock(spec=AsyncSession)
    missing_db.scalar.return_value = None
    client = _build_test_client(missing_db)
    r_404 = client.get(f"/api/v1/detections/{uuid4()}")
    assert r_404.status_code == 404
    assert r_404.json() == {"message": "Not found"}
    assert CORRELATION_ID_HEADER in r_404.headers


# ---------------------------------------------------------------------------
# 5. Live PostgreSQL + FastAPI Security Integration Check (Cleanly Isolated)
# ---------------------------------------------------------------------------


def test_live_postgres_day31_security_roundtrip_and_cleanup() -> None:
    async def _run() -> None:
        test_engine = create_async_engine(settings.async_database_uri, poolclass=NullPool, echo=False)
        try:
            async with test_engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        except Exception:
            await test_engine.dispose()
            pytest.skip("Live PostgreSQL unreachable for Day 31 live security round-trip")

        session_factory = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False)
        app = create_app()

        async def _override_get_db():
            async with session_factory() as sess:
                yield sess

        app.dependency_overrides[get_db] = _override_get_db
        tag_sensor = f"day31-sec-{uuid4().hex[:8]}"
        det_ids_created: List[str] = []

        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                # 1. Valid ingestion + metadata with matching raw_hash
                raw_body = _valid_suricata_payload("198.51.100.88")
                env = _valid_envelope(
                    raw_payload=raw_body,
                    metadata=_valid_metadata(
                        raw_hash=compute_raw_hash(raw_body),
                        tags=["day31", "security-test"],
                    ),
                    sensor_id=tag_sensor,
                )
                r_ok = await client.post("/api/v1/events/ingest", json=env)
                assert r_ok.status_code == 201
                event_id = r_ok.json()["event_id"]

                # 2. Duplicate ingestion -> 409 Conflict
                r_dup = await client.post("/api/v1/events/ingest", json=env)
                assert r_dup.status_code == 409

                # 3. Unknown query param on real event retrieval -> 422
                r_extra_q = await client.get(f"/api/v1/events/normalized/{event_id}?evil=1")
                assert r_extra_q.status_code == 422

                # 4. Canonical uppercase UUID retrieval -> 200 OK
                r_enrich = await client.get(
                    f"/api/v1/events/normalized/{event_id.upper()}/enrichment"
                )
                assert r_enrich.status_code == 200

                # 5. Evaluate endpoint extra-field & valid invocation -> 422 / 200
                r_bad_eval = await client.post(
                    "/api/v1/detections/evaluate", json={"bogus": 1}
                )
                assert r_bad_eval.status_code == 422
                r_eval = await client.post("/api/v1/detections/evaluate", json={"limit": 100})
                assert r_eval.status_code == 200

                # 6. Insert an isolated live DetectionRecord directly to verify full lifecycle 200 / 409 / 422
                det_id = str(uuid4())
                det_ids_created.append(det_id)
                async with session_factory() as seed_sess:
                    seed_sess.add(
                        DetectionRecord(
                            detection_id=det_id,
                            dedup_key=f"day31-sec-{uuid4().hex}",
                            rule_id="DET-AUTH-001",
                            rule_name="Day31 Live Security Test",
                            severity=3,
                            status="open",
                            detection_timestamp="2026-12-01T12:00:00.000Z",
                            first_observed_timestamp="2026-12-01T12:00:00.000Z",
                            last_observed_timestamp="2026-12-01T12:00:00.000Z",
                            matched_event_count=1,
                            source_ip="198.51.100.88",
                            host="day31-host",
                            matched_condition_summary="Isolated Day 31 live PostgreSQL security test finding",
                            evidence_event_ids=[event_id],
                            evidence_refs=[
                                {
                                    "event_id": event_id,
                                    "timestamp": "2026-12-01T12:00:00.000Z",
                                    "host": "day31-host",
                                    "event_type": "alert.ids",
                                }
                            ],
                        )
                    )
                    await seed_sess.commit()

                # Valid open -> closed transition -> 200; idempotent repeat -> 200; terminal closed -> open -> 409
                r_close = await client.patch(
                    f"/api/v1/detections/{det_id}/status",
                    json={"status": "closed", "reason": "Day 31 verified cleanup transition"},
                )
                assert r_close.status_code == 200
                assert r_close.json()["current_status"] == "closed"
                assert r_close.json()["transitioned"] is True

                r_idem = await client.patch(
                    f"/api/v1/detections/{det_id}/status",
                    json={"status": "closed"},
                )
                assert r_idem.status_code == 200
                assert r_idem.json()["idempotent"] is True

                r_over_reason = await client.patch(
                    f"/api/v1/detections/{det_id}/status",
                    json={"status": "closed", "reason": "x" * 501},
                )
                assert r_over_reason.status_code == 422

                r_reopen = await client.patch(
                    f"/api/v1/detections/{det_id}/status",
                    json={"status": "open"},
                )
                assert r_reopen.status_code == 409

                # History with extra query param -> 422; valid history -> 200
                r_bad_hist = await client.get(f"/api/v1/detections/{det_id}/history?extra=1")
                assert r_bad_hist.status_code == 422
                r_hist = await client.get(f"/api/v1/detections/{det_id}/history")
                assert r_hist.status_code == 200
                assert r_hist.json()["total"] == 1
        finally:
            async with session_factory() as cleanup:
                if det_ids_created:
                    await cleanup.execute(
                        delete(DetectionLifecycleHistoryRecord).where(
                            DetectionLifecycleHistoryRecord.detection_id.in_(det_ids_created)
                        )
                    )
                    await cleanup.execute(
                        delete(DetectionRecord).where(
                            DetectionRecord.detection_id.in_(det_ids_created)
                        )
                    )
                ing_ids = list(
                    (
                        await cleanup.scalars(
                            select(RawEventEnvelope.ingestion_id).where(
                                RawEventEnvelope.sensor_id == tag_sensor
                            )
                        )
                    ).all()
                )
                if ing_ids:
                    await cleanup.execute(
                        delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(ing_ids))
                    )
                    await cleanup.execute(
                        delete(NormalizedEvent).where(NormalizedEvent.ingestion_id.in_(ing_ids))
                    )
                    await cleanup.execute(
                        delete(RawEventEnvelope).where(RawEventEnvelope.ingestion_id.in_(ing_ids))
                    )
                await cleanup.commit()
            await test_engine.dispose()

    asyncio.run(_run())
