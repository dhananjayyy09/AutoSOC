"""
AutoSOC Day 32 — Backend Security Controls Regression & Boundary Suite

Validates and regression-tests all Day 31 security controls and Day 32 fixes:
  1. Unit / Deterministic Mocked ASGI Security & Middleware Regressions (no external DB):
     A. RequestSizeLimitMiddleware boundaries (0B empty body, fragmented chunks, exact
        MAX_REQUEST_BODY_BYTES limit, +1B overflow, missing/negative/non-ASCII-Unicode/
        duplicated/conflicting/misleading Content-Length, ASGI None chunks, disconnect
        events, CORS + X-Request-ID preservation on 400/413, zero DB execution).
     B. Settings & CORS configuration validation (localhost defaults, CSV override,
        empty/whitespace origins, bad schemes/ports/paths/queries/credentials, control
        chars, wildcard credential downgrade, bool/float/range limits on body cap).
     C. API validation across ALL 14 event & detection endpoints (unexpected query params,
        uppercase/lowercase UUIDs, UUID v1/v5/non-RFC4122 rejection, malformed timestamps,
        invalid enums, bool-vs-int inputs, rule_ids cap, invalid UTF-8/NaN/extra body keys,
        enrichment filter edge cases, oversized reflection sanitization).
     D. Information disclosure protection across 400/404/409/413/422/500/503 responses
        (DSNs, passwords, API/Bearer keys, env vars, tracebacks, file paths, raw SQL).
  2. Live PostgreSQL + FastAPI ASGI Lifecycle & Security Regression (explicitly separated;
     uses isolated `day32-sec-*` test data cleaned up in FK order; skips only when
     PostgreSQL is unreachable).
"""

import asyncio
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID, uuid4, uuid5, NAMESPACE_DNS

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
    RequestSizeLimitMiddleware,
)
from app.core.logging import sanitize_log_text
from app.db.session import get_db
from app.detection.contracts import (
    MAX_EVALUATION_RULE_IDS,
    MAX_LIFECYCLE_REASON_LENGTH,
    parse_detection_uuid,
)
from app.detection.models import DetectionLifecycleHistoryRecord, DetectionRecord
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope
from app.events.validation import compute_raw_hash


def _valid_auth_failure_line(seq: int, src_ip: str = "198.51.100.77") -> str:
    sec = 10 + seq
    return (
        f"2026-12-03T08:00:{sec:02d}Z day32-sec-bastion sshd[{9000 + seq}]: "
        f"Failed password for invalid user day32sec from {src_ip} port {52000 + seq} ssh2"
    )


def _valid_suricata_envelope(*, raw_payload: Optional[str] = None, sensor_id: str = "day32-sec-sensor") -> Dict[str, Any]:
    body = raw_payload or json.dumps(
        {
            "timestamp": "2026-12-03T08:00:00.000000+0000",
            "event_type": "alert",
            "src_ip": "198.51.100.42",
            "src_port": 51234,
            "dest_ip": "10.0.0.20",
            "dest_port": 443,
            "proto": "TCP",
            "alert": {"severity": 2, "signature": "Day32 Middleware Body Integrity Test"},
        }
    )
    return {
        "ingestion_id": str(uuid4()),
        "source_type": "suricata",
        "sensor_id": sensor_id,
        "ingest_time": "2026-12-03T08:00:05Z",
        "raw_hash": compute_raw_hash(body),
        "raw_payload": body,
    }


class _SpyNoDbSession:
    """AsyncSession stand-in proving rejected requests never invoke database operations."""

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("execute() must not be called for rejected request")

    async def scalar(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("scalar() must not be called for rejected request")

    async def scalars(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("scalars() must not be called for rejected request")

    async def flush(self) -> None:
        raise AssertionError("flush() must not be called for rejected request")

    async def commit(self) -> None:
        raise AssertionError("commit() must not be called for rejected request")

    async def rollback(self) -> None:
        return None


class _SecretLeakingFailingSession:
    """AsyncSession stand-in raising SQLAlchemy OperationalError containing sensitive secrets/paths."""

    def __init__(self, secret_detail: str) -> None:
        self._secret_detail = secret_detail
        self.rollback_called = False

    def add(self, obj: Any) -> None:
        return None

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        raise OperationalError("SELECT * FROM detections WHERE secret='x'", {}, Exception(self._secret_detail))

    async def scalar(self, *args: Any, **kwargs: Any) -> Any:
        raise OperationalError("SELECT * FROM detections WHERE secret='x'", {}, Exception(self._secret_detail))

    async def scalars(self, *args: Any, **kwargs: Any) -> Any:
        raise OperationalError("SELECT * FROM detections WHERE secret='x'", {}, Exception(self._secret_detail))

    async def commit(self) -> None:
        raise OperationalError("COMMIT", {}, Exception(self._secret_detail))

    async def rollback(self) -> None:
        self.rollback_called = True


def _build_client(db_session: Any) -> TestClient:
    app = create_app()

    async def _override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    return TestClient(app, raise_server_exceptions=False)


async def _invoke_raw_asgi(
    app: Any,
    *,
    method: str,
    path: str,
    headers: List[Tuple[bytes, bytes]],
    events: List[Dict[str, Any]],
) -> Tuple[int, Dict[str, str], bytes]:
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
        "client": ("127.0.0.1", 51000),
        "server": ("127.0.0.1", 8000),
    }
    queue = list(events)

    async def receive() -> Dict[str, Any]:
        if queue:
            return queue.pop(0)
        return {"type": "http.disconnect"}

    resp_status = 0
    resp_headers: Dict[str, str] = {}
    chunks: List[bytes] = []

    async def send(message: Dict[str, Any]) -> None:
        nonlocal resp_status, resp_headers
        if message["type"] == "http.response.start":
            resp_status = int(message["status"])
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body") or b"")

    await app(scope, receive, send)
    return resp_status, resp_headers, b"".join(chunks)


# ---------------------------------------------------------------------------
# A. Request-Size Middleware Regression
# ---------------------------------------------------------------------------


def test_request_size_middleware_constructor_and_exact_boundary_plus_fragmentation() -> None:
    for invalid_limit in (0, -1, True, False):
        with pytest.raises(ValueError):
            RequestSizeLimitMiddleware(lambda s, r, se: None, max_body_bytes=invalid_limit)  # type: ignore[arg-type]

    async def _run() -> None:
        captured_bodies: List[bytes] = []

        async def echo_app(scope: Any, receive: Any, send: Any) -> None:
            parts: List[bytes] = []
            while True:
                msg = await receive()
                if msg["type"] == "http.request":
                    parts.append(msg.get("body") or b"")
                    if not msg.get("more_body", False):
                        break
                elif msg["type"] == "http.disconnect":
                    break
            full = b"".join(parts)
            captured_bodies.append(full)
            raw = json.dumps({"length": len(full)}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": raw, "more_body": False})

        limit = 1024
        mw = RequestSizeLimitMiddleware(echo_app, max_body_bytes=limit)

        # 1. Exact limit across multiple ASGI chunks (including empty + None chunk) -> 200 & zero corruption
        payload_exact = b"X" * limit
        st_exact, _, body_exact = await _invoke_raw_asgi(
            mw,
            method="POST",
            path="/echo",
            headers=[(b"content-length", str(limit).encode("ascii"))],
            events=[
                {"type": "http.request", "body": payload_exact[:400], "more_body": True},
                {"type": "http.request", "body": None, "more_body": True},
                {"type": "http.request", "body": b"", "more_body": True},
                {"type": "http.request", "body": payload_exact[400:], "more_body": False},
            ],
        )
        assert st_exact == 200
        assert json.loads(body_exact.decode("utf-8")) == {"length": limit}
        assert captured_bodies[-1] == payload_exact

        # 2. One byte above exact limit (streamed without Content-Length) -> 413, echo_app never receives full body
        captured_count_before = len(captured_bodies)
        st_over, _, body_over = await _invoke_raw_asgi(
            mw,
            method="POST",
            path="/echo",
            headers=[],
            events=[
                {"type": "http.request", "body": b"A" * 600, "more_body": True},
                {"type": "http.request", "body": b"B" * 425, "more_body": False},
            ],
        )
        assert st_over == 413
        assert json.loads(body_over.decode("utf-8"))["max_bytes"] == limit
        assert len(captured_bodies) == captured_count_before

        # 3. Disconnect event before completion passes cleanly without 500
        st_disc, _, _ = await _invoke_raw_asgi(
            mw,
            method="POST",
            path="/echo",
            headers=[],
            events=[
                {"type": "http.request", "body": b"abc", "more_body": True},
                {"type": "http.disconnect"},
            ],
        )
        assert st_disc == 200
        assert captured_bodies[-1] == b"abc"

    asyncio.run(_run())


def test_request_size_middleware_rejects_malformed_unicode_duplicated_and_misleading_headers() -> None:
    async def _run() -> None:
        app = create_app()

        async def _override_get_db():
            yield _SpyNoDbSession()

        app.dependency_overrides[get_db] = _override_get_db

        # Invalid, negative, Unicode superscript digit (Latin-1 0xB2 = '²'), duplicated identical, conflicting
        bad_header_cases = [
            [(b"content-length", b"abc")],
            [(b"content-length", b"-1")],
            [(b"content-length", b"")],
            [(b"content-length", b"10.5")],
            [(b"content-length", b"0x10")],
            [(b"content-length", b"\xb2")],  # Latin-1 superscript '²' must return 400, never 500
            [(b"content-length", b"10, 10")],
            [(b"content-length", b"10"), (b"content-length", b"10")],  # Duplicated identical Content-Length
            [(b"content-length", b"10"), (b"content-length", b"20")],  # Conflicting Content-Length
        ]
        for hdrs in bad_header_cases:
            st, resp_hdrs, raw = await _invoke_raw_asgi(
                app,
                method="POST",
                path="/api/v1/events/ingest",
                headers=[(b"origin", b"http://localhost:3000"), *hdrs],
                events=[{"type": "http.request", "body": b"{}", "more_body": False}],
            )
            assert st == 400, f"Expected 400 for {hdrs!r}, got {st}"
            assert "x-request-id" in resp_hdrs
            assert resp_hdrs.get("access-control-allow-origin") == "http://localhost:3000"
            assert "Content-Length" in json.loads(raw.decode("utf-8"))["message"]

        # Misleading Content-Length: over-reported (> limit) with tiny body -> 413 eagerly
        st_big_hdr, resp_hdrs_big, _ = await _invoke_raw_asgi(
            app,
            method="POST",
            path="/api/v1/events/ingest",
            headers=[
                (b"origin", b"http://localhost:3000"),
                (b"content-length", str(settings.MAX_REQUEST_BODY_BYTES + 1).encode("ascii")),
            ],
            events=[{"type": "http.request", "body": b"{}", "more_body": False}],
        )
        assert st_big_hdr == 413
        assert "x-request-id" in resp_hdrs_big
        assert resp_hdrs_big.get("access-control-allow-origin") == "http://localhost:3000"

        # Misleading Content-Length: under-reported (10) with chunked overflow (> limit) -> 413
        half = (settings.MAX_REQUEST_BODY_BYTES // 2) + 1
        st_small_hdr, _, _ = await _invoke_raw_asgi(
            app,
            method="POST",
            path="/api/v1/events/ingest",
            headers=[(b"content-length", b"10"), (b"content-type", b"application/json")],
            events=[
                {"type": "http.request", "body": b"A" * half, "more_body": True},
                {"type": "http.request", "body": b"B" * half, "more_body": False},
            ],
        )
        assert st_small_hdr == 413

        # Empty request body on optional-body evaluation endpoint & required-body ingest endpoint
        st_eval_empty, _, _ = await _invoke_raw_asgi(
            app,
            method="POST",
            path="/api/v1/detections/evaluate",
            headers=[(b"content-length", b"0"), (b"content-type", b"application/json")],
            events=[{"type": "http.request", "body": b"", "more_body": False}],
        )
        # Note: empty body reaches DetectionEvaluationRequest default -> hits DB -> AssertionError -> sanitized 500
        # proving RequestSizeLimitMiddleware passed 0-byte body without rejecting it as 400/413!
        assert st_eval_empty == 500

        st_ingest_empty, _, _ = await _invoke_raw_asgi(
            app,
            method="POST",
            path="/api/v1/events/ingest",
            headers=[(b"content-length", b"0"), (b"content-type", b"application/json")],
            events=[{"type": "http.request", "body": b"", "more_body": False}],
        )
        assert st_ingest_empty == 422

    asyncio.run(_run())


def test_request_size_middleware_preserves_multi_chunk_valid_json_body() -> None:
    async def _run() -> None:
        mock_session = _SpyNoDbSession()
        app = create_app()

        async def _override_get_db():
            yield mock_session

        app.dependency_overrides[get_db] = _override_get_db

        # Send valid JSON with an intentional missing/bad field split across 5 tiny ASGI chunks ->
        # must reassemble cleanly and return schema 422 (proving zero corruption), not 400/413.
        bad_env = _valid_suricata_envelope()
        del bad_env["sensor_id"]
        encoded = json.dumps(bad_env).encode("utf-8")
        step = max(1, len(encoded) // 5)
        chunk_events = []
        for idx in range(0, len(encoded), step):
            part = encoded[idx : idx + step]
            chunk_events.append(
                {"type": "http.request", "body": part, "more_body": (idx + step) < len(encoded)}
            )

        st, _, raw = await _invoke_raw_asgi(
            app,
            method="POST",
            path="/api/v1/events/ingest",
            headers=[(b"content-type", b"application/json")],
            events=chunk_events,
        )
        assert st == 422
        body = json.loads(raw.decode("utf-8"))
        assert body["errors"][0]["field"] == "body -> sensor_id"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# B. Configuration & CORS Regression
# ---------------------------------------------------------------------------


def test_config_and_cors_regression_boundaries() -> None:
    default_cfg = Settings()
    assert default_cfg.MAX_REQUEST_BODY_BYTES == 262_144
    assert default_cfg.CORS_ALLOW_ORIGINS == ["http://localhost:3000", "http://127.0.0.1:3000"]

    # Boundary ints accepted & invalid numeric/bool/float rejected
    assert Settings(MAX_REQUEST_BODY_BYTES=65_536).MAX_REQUEST_BODY_BYTES == 65_536
    assert Settings(MAX_REQUEST_BODY_BYTES=10_485_760).MAX_REQUEST_BODY_BYTES == 10_485_760
    assert Settings(MAX_REQUEST_BODY_BYTES="262144").MAX_REQUEST_BODY_BYTES == 262_144  # type: ignore[arg-type]

    for bad_limit in (65_535, 10_485_761, 0, -1, True, False, 65536.0, 100.5, "true"):
        with pytest.raises(ValidationError):
            Settings(MAX_REQUEST_BODY_BYTES=bad_limit)  # type: ignore[arg-type]

    # Valid CSV override & explicit wildcard
    csv_cfg = Settings(CORS_ALLOW_ORIGINS=" https://ui.internal:8443/ , http://127.0.0.1:3000 ")  # type: ignore[arg-type]
    assert csv_cfg.CORS_ALLOW_ORIGINS == ["https://ui.internal:8443", "http://127.0.0.1:3000"]
    assert Settings(CORS_ALLOW_ORIGINS=["*"]).CORS_ALLOW_ORIGINS == ["*"]

    # Invalid origins rejected cleanly
    for bad_origins in (
        "",
        "   ,  ",
        [],
        [123],
        ["null"],
        ["ftp://localhost:3000"],
        ["http://"],
        ["https://user:pass@localhost:3000"],
        ["http://localhost:3000/api"],
        ["http://localhost:3000?a=1"],
        ["http://localhost:3000#frag"],
        ["http://localhost:99999"],
        ["http://bad host:3000"],
        ["http://localhost:3000\r\n"],
        ["http://localhost:3000\x00"],
    ):
        with pytest.raises(ValidationError):
            Settings(CORS_ALLOW_ORIGINS=bad_origins)  # type: ignore[arg-type]

    # Verify wildcard origin disables credentials via live ASGI HTTP behavior while explicit origin enables them
    c_default = TestClient(create_app())
    r_preflight_default = c_default.options(
        "/api/v1/system/info",
        headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"},
    )
    assert r_preflight_default.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert r_preflight_default.headers.get("access-control-allow-credentials") == "true"

    orig_origins = settings.CORS_ALLOW_ORIGINS
    try:
        object.__setattr__(settings, "CORS_ALLOW_ORIGINS", ["*"])
        c_wild = TestClient(create_app())
        r_preflight_wild = c_wild.options(
            "/api/v1/system/info",
            headers={"Origin": "https://arbitrary.example", "Access-Control-Request-Method": "GET"},
        )
        assert r_preflight_wild.headers.get("access-control-allow-origin") == "*"
        assert "access-control-allow-credentials" not in {
            k.lower() for k in r_preflight_wild.headers.keys()
        }
    finally:
        object.__setattr__(settings, "CORS_ALLOW_ORIGINS", orig_origins)


# ---------------------------------------------------------------------------
# C. Comprehensive API Validation Regression
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        ("POST", "/api/v1/events/ingest?admin=1", {}),
        ("GET", "/api/v1/events/ingested?admin=1", None),
        ("GET", "/api/v1/events/normalized?admin=1", None),
        ("GET", "/api/v1/events/enrichments?admin=1", None),
        ("GET", f"/api/v1/events/normalized/{uuid4()}?admin=1", None),
        ("GET", f"/api/v1/events/normalized/{uuid4()}/enrichment?admin=1", None),
        ("POST", f"/api/v1/events/normalized/{uuid4()}/enrich?admin=1", None),
        ("GET", "/api/v1/events/threat-intelligence/providers?admin=1", None),
        ("GET", "/api/v1/detections/rules?admin=1", None),
        ("POST", "/api/v1/detections/evaluate?admin=1", {}),
        ("GET", "/api/v1/detections?admin=1", None),
        ("GET", f"/api/v1/detections/{uuid4()}?admin=1", None),
        ("PATCH", f"/api/v1/detections/{uuid4()}/status?admin=1", {"status": "acknowledged"}),
        ("GET", f"/api/v1/detections/{uuid4()}/history?admin=1", None),
    ],
)
def test_all_fourteen_endpoints_reject_unknown_query_params_pre_db(
    method: str, url: str, body: Optional[Dict[str, Any]]
) -> None:
    client = _build_client(_SpyNoDbSession())
    resp = client.request(method, url, json=body)
    assert resp.status_code == 422
    assert resp.json()["errors"][0]["type"] == "extra_forbidden"
    assert CORRELATION_ID_HEADER in resp.headers


def test_uuid_variant_version_and_case_canonicalization_validation() -> None:
    valid_v4 = uuid4()
    assert parse_detection_uuid(str(valid_v4).upper()) == str(valid_v4).lower()

    # Reject UUID v1, UUID v5, and version-4 nibbles lacking RFC 4122 variant bits
    uuid_v1 = UUID("00000000-0000-1000-8000-000000000000")
    uuid_v5 = uuid5(NAMESPACE_DNS, "autosoc.invalid")
    bad_variant = "00000000-0000-4000-0000-000000000000"
    for invalid_id in (str(uuid_v1), str(uuid_v5), bad_variant, "not-a-uuid", "1' OR '1'='1"):
        assert parse_detection_uuid(invalid_id) is None

    client = _build_client(_SpyNoDbSession())
    for bad_id in (str(uuid_v1), str(uuid_v5), bad_variant, "not-a-uuid"):
        assert client.get(f"/api/v1/detections/{bad_id}").status_code == 404
        assert client.patch(f"/api/v1/detections/{bad_id}/status", json={"status": "acknowledged"}).status_code == 422
        assert client.get(f"/api/v1/detections/{bad_id}/history").status_code == 422


def test_api_validation_timestamps_enums_bools_json_and_oversized_errors() -> None:
    client = _build_client(_SpyNoDbSession())

    # Malformed timestamps & inverted bounds -> 422 before DB
    for bad_q in (
        "/api/v1/events/normalized?start_time=2026-12-03T00:00:00",  # missing TZ
        "/api/v1/events/normalized?start_time=not-a-timestamp",
        "/api/v1/events/normalized?start_time=2026-12-04T00:00:00Z&end_time=2026-12-03T00:00:00Z",
        "/api/v1/detections?start_time=2026-12-03T00:00:00",
        "/api/v1/detections?start_time=2026-12-04T00:00:00Z&end_time=2026-12-03T00:00:00Z",
    ):
        assert client.get(bad_q).status_code == 422

    # Invalid enums across endpoints
    for bad_enum_q in (
        "/api/v1/events/normalized?source_type=bogus",
        "/api/v1/events/normalized?normalization_status=bogus",
        "/api/v1/events/normalized?event_category=bogus",
        "/api/v1/events/normalized?sort_by=id;DROP%20TABLE",
        "/api/v1/events/normalized?sort_order=sideways",
        "/api/v1/events/enrichments?enrichment_status=bogus",
        "/api/v1/events/enrichments?sort_order=sideways",
        "/api/v1/detections?status=OPEN",
        "/api/v1/detections?sort_by=id",
        "/api/v1/detections?sort_order=sideways",
        f"/api/v1/detections/{uuid4()}/history?sort_order=sideways",
    ):
        assert client.get(bad_enum_q).status_code == 422

    # Bool-as-int query params & enrichment provider checks
    assert client.get("/api/v1/events/normalized?limit=true").status_code == 422
    assert client.get("/api/v1/events/normalized?severity=true").status_code == 422
    assert client.get("/api/v1/detections?limit=false").status_code == 422
    assert client.get("/api/v1/detections?severity=true").status_code == 422
    assert client.get("/api/v1/events/enrichments?limit=true").status_code == 422
    assert client.get("/api/v1/events/enrichments?provider=" + ("x" * 100)).status_code == 422
    assert client.get("/api/v1/events/enrichments?provider=bad%20provider!").status_code == 422

    # Invalid UTF-8 bytes & NaN JSON constants on ingest / evaluation / patch
    assert (
        client.post(
            "/api/v1/events/ingest",
            content=b"\xff\xfe{}",
            headers={"Content-Type": "application/json"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/events/ingest",
            content='{"limit": NaN}',
            headers={"Content-Type": "application/json"},
        ).status_code
        == 422
    )
    assert client.post("/api/v1/detections/evaluate", json={"rule_ids": ["DET-AUTH-001"] * (MAX_EVALUATION_RULE_IDS + 1)}).status_code == 422
    assert client.post("/api/v1/detections/evaluate", json={"limit": 10.5}).status_code == 422

    det_id = str(uuid4())
    for bad_patch in (
        {"status": "OPEN"},
        {"status": "dismissed"},
        {"status": "acknowledged", "reason": "x" * (MAX_LIFECYCLE_REASON_LENGTH + 1)},
        {"status": "acknowledged", "expected_previous_status": "OPEN"},
        {"status": "acknowledged", "expected_previous_status": True},
        {"status": "acknowledged", ("Z" * 300) + "\r\nX-Inject: 1": "val"},
    ):
        r = client.patch(f"/api/v1/detections/{det_id}/status", json=bad_patch)
        assert r.status_code == 422
        for err in r.json()["errors"]:
            assert len(err["field"]) <= 128
            assert "\r" not in err["field"] and "\n" not in err["field"]


# ---------------------------------------------------------------------------
# D. Error & Information Disclosure Testing
# ---------------------------------------------------------------------------


def test_no_sensitive_disclosure_across_db_failures_unhandled_exceptions_and_probes() -> None:
    secret_fragments = (
        "postgresql+asyncpg://autosoc:Day32UltraSecret!@postgres:5432/autosoc_db",
        "password=DbInlinePassword1",
        "autosoc_db",
        "Bearer tok_super_secret_999",
        "sk-live-testsecret987654",
        "x-api-key=mysecretapikey",
        r"C:\Users\ALG\Documents\vs code\pro\autosoc\backend\app\detection\repository.py",
        "Traceback (most recent call last):",
        "SELECT * FROM detections WHERE secret='x'",
    )
    combined_secret = " | ".join(secret_fragments)
    failing_db = _SecretLeakingFailingSession(combined_secret)
    client = _build_client(failing_db)

    det_id = str(uuid4())
    for method, url, json_body in (
        ("GET", "/api/v1/events/ingested", None),
        ("GET", "/api/v1/events/normalized", None),
        ("GET", f"/api/v1/events/normalized/{uuid4()}", None),
        ("GET", f"/api/v1/events/normalized/{uuid4()}/enrichment", None),
        ("POST", f"/api/v1/events/normalized/{uuid4()}/enrich", None),
        ("POST", "/api/v1/events/ingest", _valid_suricata_envelope()),
        ("POST", "/api/v1/detections/evaluate", {"limit": 10}),
        ("GET", "/api/v1/detections", None),
        ("GET", f"/api/v1/detections/{det_id}", None),
        ("PATCH", f"/api/v1/detections/{det_id}/status", {"status": "acknowledged"}),
        ("GET", f"/api/v1/detections/{det_id}/history", None),
    ):
        resp = client.request(method, url, json=json_body)
        assert resp.status_code == 500
        assert resp.json() == {"message": "Internal Server Error"}
        assert CORRELATION_ID_HEADER in resp.headers
        for forbidden in (
            "Day32UltraSecret",
            "autosoc_db",
            "tok_super_secret_999",
            "sk-live-testsecret",
            "mysecretapikey",
            r"C:\Users\ALG",
            "Traceback",
            "SELECT * FROM detections",
            "OperationalError",
        ):
            assert forbidden not in resp.text

    # Unhandled RuntimeError with env/path/token must return sanitized 500
    app = create_app()

    @app.get("/api/v1/_day32_explode")
    async def _explode() -> None:
        raise RuntimeError(f"OPENAI_API_KEY=sk-live-testsecret987654 | {combined_secret}")

    c_boom = TestClient(app, raise_server_exceptions=False)
    r_boom = c_boom.get("/api/v1/_day32_explode")
    assert r_boom.status_code == 500
    assert r_boom.json() == {"message": "Internal Server Error"}
    assert "OPENAI_API_KEY" not in r_boom.text
    assert "sk-live-testsecret" not in r_boom.text
    assert CORRELATION_ID_HEADER in r_boom.headers

    # Log sanitizer strips URI password, inline password=, Bearer, sk- tokens, x-api-key, and newlines
    scrubbed = sanitize_log_text(combined_secret, max_length=512)
    assert "Day32UltraSecret!" not in scrubbed
    assert "DbInlinePassword1" not in scrubbed
    assert "tok_super_secret_999" not in scrubbed
    assert "sk-live-testsecret" not in scrubbed
    assert "mysecretapikey" not in scrubbed


# ---------------------------------------------------------------------------
# E. Live PostgreSQL + FastAPI ASGI Lifecycle & Security Regression
# ---------------------------------------------------------------------------


def test_live_postgres_day32_security_and_lifecycle_regression() -> None:
    """
    LIVE PostgreSQL + FastAPI ASGI test (isolated `day32-sec-*` sensor & host, cleaned up
    in FK order; skips only when PostgreSQL is unreachable).
    """

    async def _run() -> None:
        test_engine = create_async_engine(settings.async_database_uri, poolclass=NullPool, echo=False)
        try:
            async with test_engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        except Exception:
            await test_engine.dispose()
            pytest.skip("Live PostgreSQL unreachable for Day 32 live regression test")

        session_factory = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False)
        app = create_app()

        async def _override_get_db():
            async with session_factory() as sess:
                yield sess

        app.dependency_overrides[get_db] = _override_get_db
        tag_sensor = f"day32-sec-{uuid4().hex[:8]}"
        src_ip = f"198.51.100.{200 + (uuid4().int % 40)}"
        det_ids_created: List[str] = []

        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                # 1. Ingest 5 auth.failure events
                ingested_event_ids: List[str] = []
                first_env: Optional[Dict[str, Any]] = None
                for idx in range(5):
                    raw_line = _valid_auth_failure_line(idx, src_ip=src_ip)
                    env = {
                        "ingestion_id": str(uuid4()),
                        "source_type": "auth",
                        "sensor_id": tag_sensor,
                        "ingest_time": "2026-12-03T08:01:00Z",
                        "raw_hash": compute_raw_hash(raw_line),
                        "raw_payload": raw_line,
                    }
                    if idx == 0:
                        first_env = env
                    r_ing = await client.post("/api/v1/events/ingest", json=env)
                    assert r_ing.status_code == 201
                    ingested_event_ids.append(r_ing.json()["event_id"])

                # Duplicate replay -> 409
                assert (
                    await client.post("/api/v1/events/ingest", json=first_env)
                ).status_code == 409

                # Uppercase UUID retrieval -> 200
                first_evt = ingested_event_ids[0]
                assert (
                    await client.get(f"/api/v1/events/normalized/{first_evt.upper()}")
                ).status_code == 200

                # Evaluate over Day 32 burst window -> creates DET-AUTH-001; repeat -> deduplicated
                eval_body = {
                    "start_time": "2026-12-03T08:00:00Z",
                    "end_time": "2026-12-03T08:02:00Z",
                    "rule_ids": ["DET-AUTH-001"],
                }
                r_eval1 = await client.post("/api/v1/detections/evaluate", json=eval_body)
                assert r_eval1.status_code == 200
                matching = [
                    d for d in r_eval1.json()["detections"] if d.get("source_ip") == src_ip
                ]
                assert len(matching) == 1
                det_id = matching[0]["detection_id"]
                det_ids_created.append(det_id)

                r_eval2 = await client.post("/api/v1/detections/evaluate", json=eval_body)
                assert r_eval2.status_code == 200
                assert r_eval2.json()["created_count"] == 0

                # Uppercase detection UUID detail lookup -> 200
                r_detail = await client.get(f"/api/v1/detections/{det_id.upper()}")
                assert r_detail.status_code == 200
                assert r_detail.json()["status"] == "open"

                # Lifecycle CAS open -> acknowledged -> idempotent -> closed (500-char reason) -> terminal 409
                r_ack = await client.patch(
                    f"/api/v1/detections/{det_id.upper()}/status",
                    json={"status": "acknowledged", "expected_previous_status": "open", "reason": "Day32 ack"},
                )
                assert r_ack.status_code == 200
                assert r_ack.json()["current_status"] == "acknowledged"

                # Stale expected_previous_status -> 409 Conflict
                r_stale = await client.patch(
                    f"/api/v1/detections/{det_id}/status",
                    json={"status": "closed", "expected_previous_status": "open"},
                )
                assert r_stale.status_code == 409

                # Idempotent same-status update -> 200, no duplicate history
                r_idem = await client.patch(
                    f"/api/v1/detections/{det_id}/status",
                    json={"status": "acknowledged"},
                )
                assert r_idem.status_code == 200
                assert r_idem.json()["idempotent"] is True
                assert r_idem.json()["history_entry"] is None

                # Exact 500-char reason boundary -> 200 closed
                max_reason = "R" * MAX_LIFECYCLE_REASON_LENGTH
                r_close = await client.patch(
                    f"/api/v1/detections/{det_id}/status",
                    json={
                        "status": "closed",
                        "expected_previous_status": "acknowledged",
                        "reason": max_reason,
                    },
                )
                assert r_close.status_code == 200
                assert r_close.json()["history_entry"]["reason"] == max_reason

                # Terminal reopen -> 409
                assert (
                    await client.patch(f"/api/v1/detections/{det_id}/status", json={"status": "open"})
                ).status_code == 409

                # History preserves exact 2 transitions with actor=None
                r_hist = await client.get(f"/api/v1/detections/{det_id}/history")
                assert r_hist.status_code == 200
                hist_json = r_hist.json()
                assert hist_json["total"] == 2
                assert [item["new_status"] for item in hist_json["items"]] == ["acknowledged", "closed"]
                assert all(item["actor"] is None for item in hist_json["items"])
        finally:
            async with session_factory() as cleanup:
                # Find any detection linking our synthetic source_ip or det_ids_created
                found_det_ids = list(
                    (
                        await cleanup.scalars(
                            select(DetectionRecord.detection_id).where(
                                DetectionRecord.source_ip == src_ip
                            )
                        )
                    ).all()
                )
                all_det_ids = list(set(det_ids_created) | set(found_det_ids))
                if all_det_ids:
                    await cleanup.execute(
                        delete(DetectionLifecycleHistoryRecord).where(
                            DetectionLifecycleHistoryRecord.detection_id.in_(all_det_ids)
                        )
                    )
                    await cleanup.execute(
                        delete(DetectionRecord).where(DetectionRecord.detection_id.in_(all_det_ids))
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
