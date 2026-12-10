#!/usr/bin/env python3
"""
AutoSOC Phase 3 Demonstration Simulator — Synthetic Failed-Login Sequence

Safely generates synthetic Linux sshd authentication failure events followed by a
subsequent successful authentication event, authenticates against the AutoSOC
backend via POST /api/v1/auth/login, submits events through POST /api/v1/events/ingest,
verifies normalization, discovers and evaluates enabled deterministic auth rules
via POST /api/v1/detections/evaluate, and retrieves the resulting detections and
linked evidence via GET /api/v1/detections/{detection_id}.

Safety guarantees:
  - Uses synthetic RFC 5737 documentation-only IP addresses (default 198.51.100.42).
  - Labels every generated event with synthetic sensor/host/user identifiers and
    a trailing `[SYNTHETIC_DEMO_EVENT]` syslog marker.
  - Never inserts rows directly into PostgreSQL or mutates frontend state.
  - Never hardcodes credentials, tokens, or API keys.
  - Supports `--dry-run` to inspect generated payloads without network requests.

Environment variables:
  AUTOSOC_BASE_URL      Backend base URL (default: http://127.0.0.1:8000)
  AUTOSOC_DEMO_USERNAME Operator username for POST /api/v1/auth/login
  AUTOSOC_DEMO_EMAIL    Optional operator email (used if username not provided)
  AUTOSOC_DEMO_PASSWORD Operator password (prompted interactively if omitted)
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import getpass
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid

DEFAULT_BASE_URL = "http://127.0.0.1:8000"
DEFAULT_FAILURE_COUNT = 5
DEFAULT_SOURCE_IP = "198.51.100.42"  # RFC 5737 TEST-NET-2 documentation-only IP
DEFAULT_TARGET_USER = "demo_target_user"
DEFAULT_SENSOR_ID = "demo-ssh-sensor-01"
DEFAULT_HOST = "demo-auth-host"
SYNTHETIC_MARKER = "[SYNTHETIC_DEMO_EVENT]"

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:@-]+$")


class SimulatorError(RuntimeError):
    """Raised when a prerequisite, authentication, or API step fails."""


def utc_iso_ms(dt: datetime) -> str:
    """Format a UTC datetime as ISO 8601 with millisecond precision and 'Z' suffix."""
    utc_dt = dt.astimezone(timezone.utc)
    ms = utc_dt.microsecond // 1000
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def utc_iso_sec(dt: datetime) -> str:
    """Format a UTC datetime as ISO 8601 seconds with 'Z' suffix."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_sha256_prefixed(raw_payload: str) -> str:
    """Compute canonical `sha256:<64-lowercase-hex>` digest of UTF-8 raw_payload."""
    digest = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def validate_base_url(raw_url: str) -> str:
    """Validate HTTP(S) base URL without embedded credentials or query strings."""
    cleaned = (raw_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise SimulatorError(
            f"Invalid AUTOSOC_BASE_URL {raw_url!r}: expected http:// or https:// URL"
        )
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise SimulatorError(
            "AUTOSOC_BASE_URL must not contain embedded credentials, query params, or fragments"
        )
    return cleaned


def build_synthetic_auth_envelopes(
    *,
    failure_count: int,
    source_ip: str,
    target_user: str,
    sensor_id: str,
    host: str,
    now_utc: Optional[datetime] = None,
) -> Tuple[List[Dict[str, Any]], str, str]:
    """
    Build `failure_count` synthetic sshd failed-password envelopes followed by
    1 synthetic sshd accepted-password envelope, all within a 300-second window.

    Each event carries a distinct timestamp and source port so `raw_hash` is unique
    and never flagged as `possible_duplicate=True` by Redis/PostgreSQL deduplication.
    Returns `(envelopes_with_labels, window_start_iso, window_end_iso)`.
    """
    if failure_count < 1 or failure_count > 50:
        raise SimulatorError("failure_count must be between 1 and 50")
    for label, token in (
        ("source_ip", source_ip),
        ("target_user", target_user),
        ("sensor_id", sensor_id),
        ("host", host),
    ):
        if not token or not _SAFE_TOKEN_RE.fullmatch(token):
            raise SimulatorError(
                f"Invalid {label} {token!r}: use safe single-token characters [A-Za-z0-9._:@-]"
            )

    ref_now = now_utc or datetime.now(timezone.utc)
    # Place the entire sequence slightly in the past so server clock skew checks pass cleanly.
    total_events = failure_count + 1
    step_seconds = 2
    start_dt = ref_now - timedelta(seconds=(total_events * step_seconds) + 5)

    records: List[Dict[str, Any]] = []
    base_port = 51001
    base_pid = 42001

    for idx in range(total_events):
        is_success = idx == failure_count
        event_dt = start_dt + timedelta(seconds=idx * step_seconds)
        event_ts = utc_iso_sec(event_dt)
        ingest_ts = utc_iso_ms(ref_now)
        port = base_port + idx
        pid = base_pid + idx

        if is_success:
            msg = (
                f"Accepted password for {target_user} from {source_ip} "
                f"port {port} ssh2: {SYNTHETIC_MARKER}"
            )
            kind = "auth_success"
        else:
            msg = (
                f"Failed password for {target_user} from {source_ip} "
                f"port {port} ssh2: {SYNTHETIC_MARKER}"
            )
            kind = "auth_failure"

        raw_payload = f"{event_ts} {host} sshd[{pid}]: {msg}"
        envelope = {
            "ingestion_id": str(uuid.uuid4()),
            "source_type": "auth",
            "sensor_id": sensor_id,
            "ingest_time": ingest_ts,
            "raw_hash": compute_sha256_prefixed(raw_payload),
            "raw_payload": raw_payload,
        }
        records.append(
            {
                "sequence": idx + 1,
                "synthetic_kind": kind,
                "event_timestamp": event_ts,
                "envelope": envelope,
            }
        )

    window_start = utc_iso_sec(start_dt - timedelta(seconds=5))
    window_end = utc_iso_sec(ref_now + timedelta(seconds=5))
    return records, window_start, window_end


def http_json(
    method: str,
    url: str,
    *,
    payload: Optional[Dict[str, Any]] = None,
    token: Optional[str] = None,
    timeout: float = 15.0,
) -> Tuple[int, Dict[str, Any]]:
    """Send an HTTP JSON request using Python stdlib and return `(status_code, body_dict)`."""
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url=url, data=data, headers=headers, method=method.upper())

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            return int(resp.status), parsed if isinstance(parsed, dict) else {"data": parsed}
    except urllib.error.HTTPError as exc:
        raw_err = exc.read().decode("utf-8", errors="replace")
        try:
            err_body = json.loads(raw_err) if raw_err.strip() else {}
        except json.JSONDecodeError:
            err_body = {"raw_error": raw_err[:300]}
        return int(exc.code), err_body if isinstance(err_body, dict) else {"detail": err_body}
    except urllib.error.URLError as exc:
        raise SimulatorError(
            f"Unable to reach AutoSOC backend at {url} ({exc.reason}). "
            "Verify uvicorn is running and port 8000 is reachable."
        ) from exc


def resolve_credentials(args: argparse.Namespace) -> Tuple[Optional[str], Optional[str], str]:
    """Resolve demonstration login credentials from CLI flags, environment, or interactive prompt."""
    username = args.username or os.environ.get("AUTOSOC_DEMO_USERNAME") or None
    email = args.email or os.environ.get("AUTOSOC_DEMO_EMAIL") or None
    password = os.environ.get("AUTOSOC_DEMO_PASSWORD") or None

    if not username and not email:
        raise SimulatorError(
            "Missing demonstration credentials. Set AUTOSOC_DEMO_USERNAME (or AUTOSOC_DEMO_EMAIL) "
            "or pass --username / --email. Never hardcode credentials in scripts."
        )

    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass("Enter AutoSOC demo operator password: ")
        if not password:
            raise SimulatorError(
                "Missing demonstration password. Set AUTOSOC_DEMO_PASSWORD or enter it interactively."
            )
    return username, email, password


def authenticate(
    base_url: str,
    *,
    username: Optional[str],
    email: Optional[str],
    password: str,
) -> Tuple[str, Dict[str, Any]]:
    """Authenticate via POST /api/v1/auth/login and verify session with GET /api/v1/auth/me."""
    login_body: Dict[str, Any] = {"password": password}
    if username:
        login_body["username"] = username
    elif email:
        login_body["email"] = email

    code, body = http_json("POST", f"{base_url}/api/v1/auth/login", payload=login_body)
    if code == 503:
        raise SimulatorError(
            "Authentication returned HTTP 503 Service Unavailable. "
            "Configure AUTH_JWT_SECRET (32+ chars) and AUTH_BOOTSTRAP_USERS_JSON in .env."
        )
    if code == 429:
        raise SimulatorError(
            "Login rate-limited or account temporarily locked (HTTP 429). Wait and retry."
        )
    if code != 200 or not body.get("access_token"):
        detail = body.get("detail") or body.get("message") or body
        raise SimulatorError(f"Login failed (HTTP {code}): {detail}")

    token = str(body["access_token"])
    me_code, me_body = http_json("GET", f"{base_url}/api/v1/auth/me", token=token)
    if me_code != 200:
        raise SimulatorError(
            f"Token verification via GET /api/v1/auth/me failed (HTTP {me_code}): {me_body}"
        )
    return token, me_body


def discover_auth_rules(base_url: str, token: str) -> List[Dict[str, Any]]:
    """Discover enabled deterministic detection rules targeting `auth.failure` events."""
    code, body = http_json(
        "GET", f"{base_url}/api/v1/detections/rules?enabled_only=true", token=token
    )
    if code != 200:
        raise SimulatorError(
            f"Failed to query detection rules (HTTP {code}): {body}"
        )
    items = body.get("items") or []
    auth_rules = [
        r
        for r in items
        if isinstance(r, dict)
        and "auth.failure" in (r.get("target_event_types") or [])
    ]
    if not auth_rules:
        raise SimulatorError(
            "No enabled deterministic rules targeting 'auth.failure' were found at "
            "GET /api/v1/detections/rules?enabled_only=true."
        )
    return auth_rules


def print_section(title: str) -> None:
    print(f"\n=== {title} ===")


def run_dry_run(
    base_url: str,
    records: Sequence[Dict[str, Any]],
    window_start: str,
    window_end: str,
) -> int:
    print_section("AutoSOC Failed-Login Simulator (DRY RUN — No Network Requests Sent)")
    print(f"Target Base URL  : {base_url}")
    print(f"Total Events     : {len(records)} (synthetic sshd sequence)")
    print(f"Eval Window Hint : {window_start} .. {window_end}")
    print("Planned Endpoints:")
    print("  1. POST /api/v1/auth/login")
    print("  2. GET  /api/v1/auth/me")
    print("  3. GET  /api/v1/detections/rules?enabled_only=true")
    print("  4. POST /api/v1/events/ingest (once per synthetic envelope)")
    print("  5. GET  /api/v1/events/normalized/{event_id}")
    print("  6. POST /api/v1/detections/evaluate")
    print("  7. GET  /api/v1/detections/{detection_id}")
    print("  8. POST /api/v1/auth/logout")

    print_section("Generated Synthetic IngestionEnvelopes")
    for rec in records:
        print(f"\n[{rec['sequence']}/{len(records)}] {rec['synthetic_kind']} ({rec['event_timestamp']}):")
        print(json.dumps(rec["envelope"], indent=2))
    return 0


def run_live(
    base_url: str,
    args: argparse.Namespace,
    records: Sequence[Dict[str, Any]],
    window_start: str,
    window_end: str,
) -> int:
    username, email, password = resolve_credentials(args)

    print_section("1. Backend Health Check")
    h_code, h_body = http_json("GET", f"{base_url}/health")
    if h_code != 200 or h_body.get("status") != "ok":
        raise SimulatorError(f"Backend health check failed (HTTP {h_code}): {h_body}")
    print(f"GET /health -> HTTP {h_code}: {json.dumps(h_body)}")

    print_section("2. Operator Authentication")
    token, user_profile = authenticate(
        base_url, username=username, email=email, password=password
    )
    print(
        f"Authenticated as user={user_profile.get('username')} "
        f"role={user_profile.get('role')} tenant_id={user_profile.get('tenant_id')}"
    )

    try:
        print_section("3. Discover Enabled Auth Detection Rules")
        auth_rules = discover_auth_rules(base_url, token)
        rule_ids = [str(r["rule_id"]) for r in auth_rules]
        for r in auth_rules:
            print(
                f"  - {r.get('rule_id')}: {r.get('rule_name')} "
                f"(threshold={r.get('threshold')}, window={r.get('window_seconds')}s, "
                f"severity={r.get('severity')})"
            )

        print_section("4. Submit Synthetic Auth Events (POST /api/v1/events/ingest)")
        submitted: List[Dict[str, Any]] = []
        for rec in records:
            env = rec["envelope"]
            code, resp = http_json(
                "POST", f"{base_url}/api/v1/events/ingest", payload=env, token=token
            )
            if code == 403:
                raise SimulatorError(
                    "HTTP 403 Forbidden on POST /api/v1/events/ingest. "
                    "When AUTH_ENFORCE_EVENT_ROUTES=true, ingestion requires role in "
                    "{'admin', 'service', 'agent'}."
                )
            if code != 201:
                raise SimulatorError(
                    f"Ingestion failed on sequence #{rec['sequence']} (HTTP {code}): {resp}"
                )
            print(
                f"  [{rec['sequence']}/{len(records)}] {rec['synthetic_kind']}: "
                f"ingestion_id={resp.get('ingestion_id')} "
                f"event_id={resp.get('event_id')} "
                f"norm={resp.get('normalization_status')} "
                f"enrich={resp.get('enrichment_status')} "
                f"dup={resp.get('possible_duplicate')}"
            )
            submitted.append({"record": rec, "ingest": resp})

        print_section("5. Verify Normalized Events (GET /api/v1/events/normalized/{event_id})")
        submitted_event_ids: List[str] = []
        logon_event_id: Optional[str] = None
        for item in submitted:
            ev_id = item["ingest"].get("event_id")
            if not ev_id:
                print(f"  [WARN] Sequence #{item['record']['sequence']} has no event_id")
                continue
            submitted_event_ids.append(str(ev_id))
            if item["record"]["synthetic_kind"] == "auth_success":
                logon_event_id = str(ev_id)
            n_code, n_body = http_json(
                "GET", f"{base_url}/api/v1/events/normalized/{ev_id}", token=token
            )
            if n_code != 200:
                raise SimulatorError(
                    f"Failed to retrieve normalized event {ev_id} (HTTP {n_code}): {n_body}"
                )
            print(
                f"  - event_id={n_body.get('event_id')} "
                f"type={n_body.get('event_type')} "
                f"user={n_body.get('user')} "
                f"source_ip={n_body.get('source_ip')} "
                f"severity={n_body.get('severity')} "
                f"enrichment_status={n_body.get('enrichment_status')}"
            )

        print_section("6. Evaluate Detection Rules (POST /api/v1/detections/evaluate)")
        eval_payload = {
            "start_time": window_start,
            "end_time": window_end,
            "rule_ids": rule_ids,
            "limit": 500,
        }
        e_code, e_body = http_json(
            "POST", f"{base_url}/api/v1/detections/evaluate", payload=eval_payload, token=token
        )
        if e_code != 200:
            raise SimulatorError(
                f"Detection evaluation failed (HTTP {e_code}): {e_body}"
            )
        print(
            "Evaluation Summary: "
            f"evaluated={e_body.get('evaluated_events')} "
            f"skipped={e_body.get('skipped_ineligible_events')} "
            f"rules_executed={e_body.get('rules_executed')} "
            f"matches={e_body.get('matches_found')} "
            f"created={e_body.get('created_count')} "
            f"updated={e_body.get('updated_count')} "
            f"deduplicated={e_body.get('deduplicated_count')}"
        )
        if e_body.get("rule_errors"):
            print(f"Rule Errors: {json.dumps(e_body['rule_errors'], indent=2)}")

        detections = e_body.get("detections") or []
        if not detections:
            print(
                "\nNo detections were returned in the evaluation response. "
                "Verify at least 5 unique auth.failure events were normalized with "
                "possible_duplicate=False within the 300s rule window."
            )
            return 1

        print_section("7. Retrieve Detection Details & Evidence (GET /api/v1/detections/{id})")
        submitted_set = set(submitted_event_ids)
        for det in detections:
            det_id = det.get("detection_id")
            if not det_id:
                continue
            d_code, d_body = http_json(
                "GET", f"{base_url}/api/v1/detections/{det_id}", token=token
            )
            if d_code != 200:
                raise SimulatorError(
                    f"Failed to retrieve detection {det_id} (HTTP {d_code}): {d_body}"
                )
            ev_ids = d_body.get("evidence_event_ids") or []
            matched_from_run = [eid for eid in ev_ids if eid in submitted_set]
            print(f"\nDetection ID      : {d_body.get('detection_id')}")
            print(f"Rule              : {d_body.get('rule_id')} — {d_body.get('rule_name')}")
            print(f"Status / Severity : {d_body.get('status')} / severity={d_body.get('severity')}")
            print(
                f"Entity Context    : host={d_body.get('host')} user={d_body.get('user')} "
                f"source_ip={d_body.get('source_ip')}"
            )
            print(
                f"Observed Window   : {d_body.get('first_observed_timestamp')} -> "
                f"{d_body.get('last_observed_timestamp')} "
                f"(matched_event_count={d_body.get('matched_event_count')})"
            )
            print(f"Summary           : {d_body.get('matched_condition_summary')}")
            print(
                f"Evidence IDs      : {len(ev_ids)} total "
                f"({len(matched_from_run)} from this simulator run)"
            )
            for ref in d_body.get("evidence_refs") or []:
                print(
                    f"  * event_id={ref.get('event_id')} ts={ref.get('timestamp')} "
                    f"host={ref.get('host')} type={ref.get('event_type')}"
                )

        if logon_event_id:
            print_section("8. Analyst Correlation Note")
            print(
                f"Subsequent synthetic auth.logon event_id={logon_event_id} was ingested "
                "and normalized for analyst review alongside the auth.failure detection(s)."
            )
            print(
                "IMPORTANT: A successful login following failed attempts is an indicator "
                "for triage and does NOT independently prove account compromise."
            )
        return 0
    finally:
        # Revoke temporary simulator session token cleanly when supported
        try:
            http_json("POST", f"{base_url}/api/v1/auth/logout", payload={}, token=token)
        except Exception:
            pass


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Submit synthetic failed-login + successful-login sshd events through the "
            "AutoSOC ingestion, normalization, and deterministic detection pipeline."
        )
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("AUTOSOC_BASE_URL", DEFAULT_BASE_URL),
        help=f"AutoSOC backend base URL (default: env AUTOSOC_BASE_URL or {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--username",
        default=None,
        help="Operator username for POST /api/v1/auth/login (or set AUTOSOC_DEMO_USERNAME)",
    )
    parser.add_argument(
        "--email",
        default=None,
        help="Operator email for POST /api/v1/auth/login (or set AUTOSOC_DEMO_EMAIL)",
    )
    parser.add_argument(
        "--failures",
        type=int,
        default=DEFAULT_FAILURE_COUNT,
        help=f"Number of synthetic auth.failure events to generate (default: {DEFAULT_FAILURE_COUNT})",
    )
    parser.add_argument(
        "--source-ip",
        default=DEFAULT_SOURCE_IP,
        help=f"Synthetic source IPv4 address (default RFC 5737: {DEFAULT_SOURCE_IP})",
    )
    parser.add_argument(
        "--target-user",
        default=DEFAULT_TARGET_USER,
        help=f"Dedicated synthetic target username (default: {DEFAULT_TARGET_USER})",
    )
    parser.add_argument(
        "--sensor-id",
        default=DEFAULT_SENSOR_ID,
        help=f"Synthetic sensor_id (default: {DEFAULT_SENSOR_ID})",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Synthetic syslog host (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Generate and print synthetic event payloads without sending HTTP requests.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        args = parse_args(argv)
        base_url = validate_base_url(args.base_url)
        records, window_start, window_end = build_synthetic_auth_envelopes(
            failure_count=args.failures,
            source_ip=args.source_ip,
            target_user=args.target_user,
            sensor_id=args.sensor_id,
            host=args.host,
        )
        if args.dry_run:
            return run_dry_run(base_url, records, window_start, window_end)
        return run_live(base_url, args, records, window_start, window_end)
    except SimulatorError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n[ABORTED] Interrupted by user.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
