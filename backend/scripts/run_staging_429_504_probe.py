"""
AutoSOC Phase 5 — Week 20 · Day 132: Isolated Staging-Only HTTP 429 & 504 Probe Helper.

Strictly isolated to staging verification — makes ZERO edits to default/production
settings, `config.py`, `rate_limit.py`, `main.py`, or `endpoints/agents.py`.

Modes:
  - `all` (default): Runs default-settings invariance audit, LIVE real TCP
    `uvicorn main:app --workers 1` HTTP `429` + CORS `Retry-After` verification
    (against local Redis), and CONTROLLED_LOCAL_SERVER HTTP `504` gateway-timeout
    verification (isolated FastAPI factory app with a slow specialist exceeding
    `timeout_seconds=0.5`, zero request interception).
  - `429-live`: Runs only the LIVE HTTP `429` TCP probe.
  - `504-controlled`: Runs only the CONTROLLED_LOCAL_SERVER HTTP `504` TCP probe.
  - `serve-429-staging`: Starts an isolated staging `uvicorn main:app --workers 1`
    on `--port` (default `18000`) with lowered `WEEK7_RATE_LIMIT_PER_MINUTE`
    (separate from `WEEK7_AUTH_RATE_LIMIT_PER_MINUTE=10`) so browser E2E tests
    (e.g., Shreyash's Day 131-133 Playwright/CDP run) can observe real HTTP `429`
    and CORS-exposed `Retry-After` headers without modifying `.env` or defaults.
    Press Ctrl+C to stop.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.request

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.agents.communication import AgentCommunicationBroker
from app.agents.contracts import (
    AGENT_AUTHORIZED_TASK_MAP,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
)
from app.agents.registry import AgentRegistry
from app.agents.supervisor import MultiAgentSupervisor
from app.api.v1.endpoints.agents import build_unmounted_phase5_agents_router
from app.auth.rbac import AuthRoleEnum, get_token_verifier
from app.auth.security import LocalJwtTokenVerifier, create_signed_jwt, hash_password
from app.core.config import Settings
from app.core.logging import CANONICAL_CORRELATION_ID_RE
from main import create_app

_DEFAULT_ORIGIN = "http://127.0.0.1:13000"


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _is_port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _wait_for_server(port: int, timeout_s: float = 45.0, log_path: Optional[Path] = None) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        try:
            with opener.open(f"http://127.0.0.1:{port}/health", timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:
            last_err = exc
            time.sleep(0.25)
    tail = ""
    if log_path is not None and log_path.exists():
        tail = "\n--- server log tail ---\n" + log_path.read_text(encoding="utf-8", errors="replace")[-1500:]
    raise RuntimeError(f"Server on 127.0.0.1:{port} did not become healthy: {last_err}{tail}")


def _http_request(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    timeout_s: float = 10.0,
) -> Tuple[int, Dict[str, str], str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    req_headers = dict(headers or {})
    if json_body is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        hdrs = {k.lower(): v for k, v in err.headers.items()}
        body = err.read().decode("utf-8", errors="replace")
        return int(err.code), hdrs, body


def _stop_process(proc: subprocess.Popen[str], port: int) -> bool:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and _is_port_open(port):
        time.sleep(0.1)
    return not _is_port_open(port)


def _check_default_settings_invariance() -> Dict[str, Any]:
    fresh = Settings(_env_file=None)
    default_app = create_app(settings_override=fresh)
    openapi_paths = len(default_app.openapi().get("paths", {}))
    result = {
        "week7_rate_limit_enabled": fresh.WEEK7_RATE_LIMIT_ENABLED,
        "week7_rate_limit_per_minute": fresh.WEEK7_RATE_LIMIT_PER_MINUTE,
        "week7_auth_rate_limit_per_minute": fresh.WEEK7_AUTH_RATE_LIMIT_PER_MINUTE,
        "agents_routes_enabled": fresh.AGENTS_ROUTES_ENABLED,
        "default_openapi_paths": openapi_paths,
        "invariance_ok": (
            fresh.WEEK7_RATE_LIMIT_ENABLED is True
            and fresh.WEEK7_RATE_LIMIT_PER_MINUTE == 1000
            and fresh.WEEK7_AUTH_RATE_LIMIT_PER_MINUTE == 10
            and fresh.AGENTS_ROUTES_ENABLED is False
            and openapi_paths == 44
        ),
    }
    return result


def _make_staging_env(
    *,
    jwt_secret: str,
    api_limit: int,
    auth_limit: int,
    origin: str,
    bootstrap_users_json: Optional[str] = None,
) -> Dict[str, str]:
    env = dict(os.environ)
    env["APP_ENV"] = "staging"
    env["AGENTS_ROUTES_ENABLED"] = "true"
    env["LLM_PROVISIONAL_ROUTES_ENABLED"] = "false"
    env["LLM_ENABLED"] = "false"
    env["KNOWLEDGE_RAG_ENABLED"] = "false"
    env["WEEK7_RATE_LIMIT_ENABLED"] = "true"
    env["WEEK7_RATE_LIMIT_PER_MINUTE"] = str(int(api_limit))
    env["WEEK7_AUTH_RATE_LIMIT_PER_MINUTE"] = str(int(auth_limit))
    env["CORS_ALLOW_ORIGINS"] = json.dumps([origin])
    env["AUTH_JWT_SECRET"] = jwt_secret
    env["AUTH_JWT_ISSUER"] = "autosoc-api"
    env["AUTH_JWT_AUDIENCE"] = "autosoc-operators"
    if bootstrap_users_json is not None:
        env["AUTH_BOOTSTRAP_USERS_JSON"] = bootstrap_users_json
    return env


def _mint_ephemeral_token(jwt_secret: str, *, user_id: str) -> str:
    tok, _ = create_signed_jwt(
        secret=jwt_secret,
        user_id=user_id,
        username="d132_probe_analyst",
        role=AuthRoleEnum.ANALYST,
        tenant_id="tenant-alpha",
        issuer="autosoc-api",
        audience="autosoc-operators",
        expires_in_seconds=300,
    )
    return tok


def create_controlled_504_app() -> Any:
    """
    Isolated staging-only FastAPI app factory for deterministic HTTP 504 timeout
    verification WITHOUT altering `main.app` or adding any production test backdoor.
    """
    secret = os.environ["AUTOSOC_CONTROLLED_504_SECRET"]
    origin = os.environ.get("AUTOSOC_CONTROLLED_504_ORIGIN", _DEFAULT_ORIGIN)
    cfg = Settings(
        _env_file=None,
        APP_ENV="staging",
        AGENTS_ROUTES_ENABLED=False,  # router mounted explicitly below on isolated app only
        LLM_PROVISIONAL_ROUTES_ENABLED=False,
        LLM_ENABLED=False,
        KNOWLEDGE_RAG_ENABLED=False,
        WEEK7_RATE_LIMIT_ENABLED=False,
        CORS_ALLOW_ORIGINS=[origin],
        AUTH_JWT_SECRET=secret,
        AUTH_JWT_ISSUER="autosoc-api",
        AUTH_JWT_AUDIENCE="autosoc-operators",
    )
    app = create_app(settings_override=cfg)
    verifier = LocalJwtTokenVerifier(
        secret=secret,
        issuer="autosoc-api",
        audience="autosoc-operators",
    )
    app.dependency_overrides[get_token_verifier] = lambda: verifier

    async def _slow_mitre_handler(task: AgentTaskEnvelope) -> AgentResultEnvelope:
        # Deliberately exceeds caller timeout_seconds (0.5s) to trigger real supervisor timeout -> HTTP 504
        await asyncio.sleep(2.5)
        return AgentResultEnvelope(
            run_id=task.run_id,
            correlation_id=task.correlation_id,
            task_id=task.task_id,
            agent_id=task.agent_id,
            task_type=task.task_type,
            tenant_id=task.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="unreachable",
            data={},
        )

    def _slow_broker_factory(principal: Any, security_context: Any) -> AgentCommunicationBroker:
        del principal, security_context
        reg = AgentRegistry()
        reg.register(
            agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
            supported_task_types=(
                AGENT_AUTHORIZED_TASK_MAP[SpecialistAgentIdEnum.MITRE_CONTEXT].value,
            ),
            handler=_slow_mitre_handler,
            display_name="Isolated controlled-504 timeout test stub",
        )
        return AgentCommunicationBroker(MultiAgentSupervisor(reg))

    isolated_router = build_unmounted_phase5_agents_router(
        broker_factory=_slow_broker_factory,
        registry_broker_factory=lambda: _slow_broker_factory(None, None),
    )
    app.include_router(isolated_router, prefix="/api/v1")
    return app


def _probe_redis_resp_ping(
    host: str = "127.0.0.1",
    port: int = 6379,
    timeout_s: float = 1.5,
) -> Dict[str, Any]:
    """
    Non-destructive raw RESP `PING` probe verifying host-loopback Redis health
    before running a live `429` burst so Docker/WSL2 EOF drops are classified
    explicitly as `BLOCKED` instead of ambiguous `[200, 200, 200]` failures.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout_s) as sock:
            sock.settimeout(timeout_s)
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            raw = sock.recv(64)
        if raw.startswith(b"+PONG"):
            return {"reachable": True, "detail": "PONG", "blocker_id": None}
        if raw == b"":
            return {
                "reachable": False,
                "detail": "TCP connected but Redis returned immediate EOF (stale WSL2/Docker loopback forward)",
                "blocker_id": "REDIS-HOST-LOOPBACK-EOF-133",
            }
        return {
            "reachable": False,
            "detail": f"Unexpected Redis RESP reply ({len(raw)} bytes)",
            "blocker_id": "REDIS-UNEXPECTED-RESP",
        }
    except OSError as exc:
        return {
            "reachable": False,
            "detail": f"Redis TCP probe failed: {type(exc).__name__}",
            "blocker_id": "REDIS-UNREACHABLE",
        }


def _wait_for_window_headroom(min_seconds_remaining: int = 5, window_seconds: int = 60) -> None:
    """Avoid splitting a burst across a fixed-window minute rollover."""
    remaining = window_seconds - (int(time.time()) % window_seconds)
    if remaining < min_seconds_remaining:
        time.sleep(remaining + 0.25)


def run_live_429_probe(
    *,
    api_limit: int = 2,
    auth_limit: int = 10,
    origin: str = _DEFAULT_ORIGIN,
    redis_host: str = "127.0.0.1",
    redis_port: int = 6379,
) -> Dict[str, Any]:
    redis_check = _probe_redis_resp_ping(host=redis_host, port=redis_port)
    if not redis_check["reachable"]:
        return {
            "classification": "BLOCKED",
            "blocker_id": redis_check["blocker_id"],
            "redis_ping": redis_check,
            "api_limit": api_limit,
            "auth_limit_separate": auth_limit,
            "statuses": [],
            "retry_after_header": None,
            "ok": False,
        }
    _wait_for_window_headroom(min_seconds_remaining=5, window_seconds=60)
    port = _pick_free_port()
    jwt_secret = secrets.token_urlsafe(48)
    user_id = f"usr-d132-429-{secrets.token_hex(4)}"
    username = f"d132_probe_{secrets.token_hex(3)}"
    password = secrets.token_urlsafe(24)
    bootstrap_users_json = json.dumps(
        [
            {
                "user_id": user_id,
                "username": username,
                "email": f"{username}@autosoc.local",
                "role": "analyst",
                "tenant_id": "tenant-alpha",
                "password_hash": hash_password(password),
                "is_active": True,
            }
        ]
    )
    env = _make_staging_env(
        jwt_secret=jwt_secret,
        api_limit=api_limit,
        auth_limit=auth_limit,
        origin=origin,
        bootstrap_users_json=bootstrap_users_json,
    )
    log_file = tempfile.NamedTemporaryFile(
        mode="w+", prefix="autosoc_d132_429_", suffix=".log", delete=False, encoding="utf-8"
    )
    log_path = Path(log_file.name)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--workers",
            "1",
        ],
        cwd=str(BACKEND_DIR),
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        text=True,
    )
    port_released = False
    try:
        _wait_for_server(port, log_path=log_path)
        login_code, _login_hdrs, login_body = _http_request(
            "POST",
            f"http://127.0.0.1:{port}/api/v1/auth/login",
            headers={"Origin": origin, "X-Correlation-ID": "trace:d132-login-ok"},
            json_body={"username": username, "password": password},
        )
        if login_code != 200:
            return {
                "classification": "LIVE",
                "port": port,
                "login_status": login_code,
                "login_body_excerpt": login_body[:200],
                "ok": False,
            }
        token = str(json.loads(login_body).get("access_token") or "")
        statuses: List[int] = []
        last_hdrs: Dict[str, str] = {}
        last_body = ""
        # Burst until limit + 1 (at most 5 calls if boundary rolls over minute tick)
        for _ in range(api_limit + 1):
            code, hdrs, body = _http_request(
                "GET",
                f"http://127.0.0.1:{port}/api/v1/agents",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Origin": origin,
                    "X-Correlation-ID": "trace:d132-429-ok",
                },
            )
            statuses.append(code)
            last_hdrs = hdrs
            last_body = body

        retry_after_raw = last_hdrs.get("retry-after")
        retry_after_int = int(retry_after_raw) if retry_after_raw and retry_after_raw.isdigit() else None
        expose_raw = last_hdrs.get("access-control-expose-headers", "")
        exposed_tokens = {t.strip().lower() for t in expose_raw.split(",") if t.strip()}
        x_req_id = last_hdrs.get("x-request-id", "")

        ok = (
            statuses[:api_limit] == [200] * api_limit
            and statuses[-1] == 429
            and retry_after_int is not None
            and 1 <= retry_after_int <= 60
            and last_hdrs.get("access-control-allow-origin") == origin
            and "retry-after" in exposed_tokens
            and bool(CANONICAL_CORRELATION_ID_RE.fullmatch(x_req_id))
        )
        return {
            "classification": "LIVE",
            "redis_ping": redis_check,
            "port": port,
            "api_limit": api_limit,
            "auth_limit_separate": auth_limit,
            "statuses": statuses,
            "retry_after_header": retry_after_raw,
            "cors_allow_origin": last_hdrs.get("access-control-allow-origin"),
            "cors_expose_headers": expose_raw,
            "x_request_id": x_req_id,
            "response_body_excerpt": last_body[:200],
            "ok": ok,
        }
    finally:
        try:
            port_released = _stop_process(proc, port)
        finally:
            log_file.close()
            try:
                log_path.unlink(missing_ok=True)
            except OSError:
                pass
        if not port_released:
            raise RuntimeError(f"Port {port} failed to release after 429 probe")


def run_controlled_504_probe(*, origin: str = _DEFAULT_ORIGIN) -> Dict[str, Any]:
    port = _pick_free_port()
    jwt_secret = secrets.token_urlsafe(48)
    token = _mint_ephemeral_token(jwt_secret, user_id=f"usr-d132-504-{secrets.token_hex(4)}")
    env = dict(os.environ)
    env["AUTOSOC_CONTROLLED_504_SECRET"] = jwt_secret
    env["AUTOSOC_CONTROLLED_504_ORIGIN"] = origin

    log_file = tempfile.NamedTemporaryFile(
        mode="w+", prefix="autosoc_d132_504_", suffix=".log", delete=False, encoding="utf-8"
    )
    log_path = Path(log_file.name)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "scripts.run_staging_429_504_probe:create_controlled_504_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--workers",
            "1",
        ],
        cwd=str(BACKEND_DIR),
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        text=True,
    )
    port_released = False
    try:
        _wait_for_server(port, log_path=log_path)
        code, hdrs, body = _http_request(
            "POST",
            f"http://127.0.0.1:{port}/api/v1/investigations",
            headers={
                "Authorization": f"Bearer {token}",
                "Origin": origin,
                "X-Correlation-ID": "trace:d132-504-ok",
            },
            json_body={
                "title": "Controlled staging 504 timeout probe",
                "summary": "Verify deterministic HTTP 504 without request interception.",
                "target_agents": ["agent.security.mitre_context"],
                "timeout_seconds": 0.5,
                "payload": {"technique_ids": ["T1110"]},
            },
            timeout_s=10.0,
        )
        parsed: Dict[str, Any] = json.loads(body) if body.startswith("{") else {}
        err_obj = parsed.get("error") or {}
        expose_raw = hdrs.get("access-control-expose-headers", "")
        exposed_tokens = {t.strip().lower() for t in expose_raw.split(",") if t.strip()}
        x_req_id = hdrs.get("x-request-id", "")
        x_corr_id = hdrs.get("x-correlation-id", "")

        ok = (
            code == 504
            and parsed.get("status") == "timeout"
            and err_obj.get("category") == "timeout"
            and parsed.get("advisory_only") is True
            and parsed.get("action_authorization_granted") is False
            and hdrs.get("access-control-allow-origin") == origin
            and "x-correlation-id" in exposed_tokens
            and x_req_id == "trace:d132-504-ok"
            and x_corr_id == "trace:d132-504-ok"
        )
        return {
            "classification": "CONTROLLED_LOCAL_SERVER",
            "port": port,
            "http_status": code,
            "record_status": parsed.get("status"),
            "error_category": err_obj.get("category"),
            "advisory_only": parsed.get("advisory_only"),
            "action_authorization_granted": parsed.get("action_authorization_granted"),
            "cors_allow_origin": hdrs.get("access-control-allow-origin"),
            "cors_expose_headers": expose_raw,
            "x_request_id": x_req_id,
            "x_correlation_id": x_corr_id,
            "ok": ok,
        }
    finally:
        try:
            port_released = _stop_process(proc, port)
        finally:
            log_file.close()
            try:
                log_path.unlink(missing_ok=True)
            except OSError:
                pass
        if not port_released:
            raise RuntimeError(f"Port {port} failed to release after 504 probe")


def serve_429_staging(*, port: int, api_limit: int, auth_limit: int, origin: str) -> int:
    jwt_secret = os.environ.get("AUTH_JWT_SECRET") or secrets.token_urlsafe(48)
    env = _make_staging_env(
        jwt_secret=jwt_secret,
        api_limit=api_limit,
        auth_limit=auth_limit,
        origin=origin,
    )
    print(
        json.dumps(
            {
                "mode": "serve-429-staging",
                "host": "127.0.0.1",
                "port": port,
                "workers": 1,
                "api_limit_per_minute": api_limit,
                "auth_limit_per_minute": auth_limit,
                "cors_origin": origin,
                "note": "Isolated staging process only; defaults unchanged. Press Ctrl+C to stop.",
            },
            indent=2,
        ),
        flush=True,
    )
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--workers",
            "1",
        ],
        cwd=str(BACKEND_DIR),
        env=env,
    )
    try:
        return int(proc.wait())
    except KeyboardInterrupt:
        _stop_process(proc, port)
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Isolated staging-only HTTP 429 & 504 probe helper (Days 131-133)."
    )
    parser.add_argument(
        "--mode",
        choices=("all", "429-live", "504-controlled", "serve-429-staging"),
        default="all",
    )
    parser.add_argument("--port", type=int, default=18000)
    parser.add_argument("--api-limit", type=int, default=2)
    parser.add_argument("--auth-limit", type=int, default=10)
    parser.add_argument("--origin", type=str, default=_DEFAULT_ORIGIN)
    args = parser.parse_args()

    if not re.fullmatch(r"https?://127\.0\.0\.1:\d{2,5}|https?://localhost:\d{2,5}", args.origin):
        print("ERROR: --origin must be a loopback http(s) origin", file=sys.stderr)
        return 2
    if args.api_limit < 1 or args.api_limit > 100:
        print("ERROR: --api-limit must be between 1 and 100", file=sys.stderr)
        return 2
    if args.auth_limit < 1 or args.auth_limit > 100:
        print("ERROR: --auth-limit must be between 1 and 100", file=sys.stderr)
        return 2

    if args.mode == "serve-429-staging":
        return serve_429_staging(
            port=args.port,
            api_limit=args.api_limit,
            auth_limit=args.auth_limit,
            origin=args.origin,
        )

    report: Dict[str, Any] = {"default_settings_check": _check_default_settings_invariance()}
    ok = bool(report["default_settings_check"]["invariance_ok"])

    if args.mode in ("all", "429-live"):
        res_429 = run_live_429_probe(
            api_limit=args.api_limit,
            auth_limit=args.auth_limit,
            origin=args.origin,
        )
        report["http_429_probe"] = res_429
        ok = ok and bool(res_429["ok"])

    if args.mode in ("all", "504-controlled"):
        res_504 = run_controlled_504_probe(origin=args.origin)
        report["http_504_probe"] = res_504
        ok = ok and bool(res_504["ok"])

    report["overall_ok"] = ok
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
