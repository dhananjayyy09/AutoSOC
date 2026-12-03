"""
AutoSOC Day 33 Tests - Command-Line Redaction, Structured Metadata Flags,
Configurable Staleness & Stage 4A Validation Recovery.

Note on test isolation:
  Database-facing service and API checks use in-memory AsyncSession doubles
  and FastAPI dependency overrides; live PostgreSQL persistence is verified
  separately in container integration runs.
"""

from datetime import datetime, timedelta, timezone
import json
import logging
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from main import app
from app.core.config import Settings
from app.db.session import get_db
from app.events.models import NormalizedEvent, RawEventEnvelope
from app.events.normalization_service import NormalizationService
from app.events.normalizer import DeterministicEventNormalizer, redact_command_line
from app.events.schemas import (
    EventCategoryEnum,
    NormalizedSecurityEvent,
    SourceTypeEnum,
)
from app.events.validation import (
    MAX_RAW_PAYLOAD_BYTES,
    SemanticEventValidator,
    compute_raw_hash,
    truncate_utf8_bytes,
    validate_normalized_event_semantics,
)


class InMemoryDay33Session:
    """Minimal AsyncSession double for Day 33 normalization service & ingress tests."""

    def __init__(self) -> None:
        self.raw_rows: List[RawEventEnvelope] = []
        self.normalized_rows: List[NormalizedEvent] = []
        self._pending: Optional[Any] = None
        self._next_raw_id = 1
        self._next_norm_id = 1

    async def scalar(self, stmt: Any) -> Any:
        compiled = str(stmt)
        params = stmt.compile().params
        target_val = next(iter(params.values()), None)
        if "FROM normalized_events" in compiled:
            if "WHERE normalized_events.ingestion_id" in compiled:
                return next(
                    (n for n in self.normalized_rows if n.ingestion_id == target_val),
                    None,
                )
            return None
        if "FROM raw_event_envelopes" in compiled:
            if "WHERE raw_event_envelopes.ingestion_id" in compiled:
                return next(
                    (r.id for r in self.raw_rows if r.ingestion_id == target_val),
                    None,
                )
            if "WHERE raw_event_envelopes.raw_hash" in compiled:
                return next(
                    (r.id for r in self.raw_rows if r.raw_hash == target_val),
                    None,
                )
        return None

    def add(self, instance: Any) -> None:
        self._pending = instance
        if isinstance(instance, RawEventEnvelope):
            if instance.id is None:
                instance.id = self._next_raw_id
                self._next_raw_id += 1
            if instance.received_at is None:
                instance.received_at = datetime.now(timezone.utc)
            self.raw_rows.append(instance)
        elif isinstance(instance, NormalizedEvent):
            if instance.id is None:
                instance.id = self._next_norm_id
                self._next_norm_id += 1
            if getattr(instance, "created_at", None) is None:
                instance.created_at = datetime.now(timezone.utc)
            self.normalized_rows.append(instance)

    async def commit(self) -> None:
        self._pending = None

    async def refresh(self, instance: Any) -> None:
        return None

    async def rollback(self) -> None:
        self._pending = None


def _make_raw_envelope(
    *,
    source_type: str,
    raw_payload: str,
    ingestion_id: Optional[str] = None,
    ingest_time: str = "2026-11-25T10:00:00.000Z",
    sensor_id: str = "sensor-day33-01",
    possible_duplicate: bool = False,
) -> RawEventEnvelope:
    return RawEventEnvelope(
        id=1,
        ingestion_id=ingestion_id or str(uuid4()),
        source_type=source_type,
        sensor_id=sensor_id,
        ingest_time=ingest_time,
        raw_hash=compute_raw_hash(raw_payload),
        raw_payload=raw_payload,
        payload_size_bytes=len(raw_payload.encode("utf-8")),
        possible_duplicate=possible_duplicate,
        processing_status="accepted",
        received_at=datetime.now(timezone.utc),
    )


def _sysmon_xml(
    *,
    time_created: str = "2026-11-25T09:59:00.000Z",
    command_line: str = "cmd.exe /c whoami",
    parent_command_line: Optional[str] = None,
    hashes: str = "SHA256=" + ("a" * 64),
    event_id: int = 1,
) -> str:
    parent_xml = (
        f'<Data Name="ParentCommandLine">{parent_command_line}</Data>'
        if parent_command_line is not None
        else ""
    )
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System>"
        "<Provider Name='Microsoft-Windows-Sysmon'/>"
        f"<EventID>{event_id}</EventID>"
        "<EventRecordID>9001</EventRecordID>"
        f"<TimeCreated SystemTime='{time_created}'/>"
        "<Computer>wkst-day33.corp.local</Computer>"
        "</System>"
        "<EventData>"
        "<Data Name='User'>CORP\\alice</Data>"
        "<Data Name='Image'>C:\\Windows\\System32\\curl.exe</Data>"
        f"<Data Name='CommandLine'>{command_line}</Data>"
        "<Data Name='ParentImage'>C:\\Windows\\System32\\cmd.exe</Data>"
        f"{parent_xml}"
        f"<Data Name='Hashes'>{hashes}</Data>"
        "<Data Name='ProcessId'>4321</Data>"
        "<Data Name='ParentProcessId'>1000</Data>"
        "</EventData>"
        "</Event>"
    )


def _base_normalized_dict(**overrides: Any) -> Dict[str, Any]:
    raw_payload = json.dumps({"event_type": "alert", "msg": "ok"})
    doc: Dict[str, Any] = {
        "event_id": str(uuid4()),
        "ingestion_id": str(uuid4()),
        "timestamp": "2026-12-03T11:59:00.000Z",
        "source": SourceTypeEnum.SURICATA.value,
        "event_category": EventCategoryEnum.ALERT.value,
        "event_type": "alert.ids",
        "host": "sensor-day33-01",
        "severity": 3,
        "raw_event": raw_payload,
        "user": None,
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "source_port": 54321,
        "destination_port": 443,
        "protocol": "tcp",
        "process": None,
        "file_hash": None,
        "domain": None,
        "command_line": None,
        "metadata": {
            "ingest_time": "2026-12-03T12:00:00.000Z",
            "pipeline_version": "0.2.0",
            "raw_hash": compute_raw_hash(raw_payload),
            "sensor_id": "sensor-day33-01",
            "tags": [],
            "source_fields": {},
        },
    }
    doc.update(overrides)
    return doc


# ---------------------------------------------------------------------------
# 1. Task A: Deterministic Command-Line Credential Redaction
# ---------------------------------------------------------------------------

def test_redact_command_line_covers_explicit_secret_patterns_and_preserves_safe_args():
    assert redact_command_line("") == ""
    assert redact_command_line(None) is None  # type: ignore[arg-type]

    # Non-sensitive ordinary arguments preserved verbatim
    safe_cmd = r"powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Scripts\check.ps1 --user alice --host 10.0.0.5"
    assert redact_command_line(safe_cmd) == safe_cmd

    # --password=val
    assert redact_command_line("app.exe --password=Sup3rS3cret! --user alice") == (
        "app.exe --password=[REDACTED] --user alice"
    )
    # --password val (quoted and unquoted)
    assert redact_command_line('app.exe --password "my pass word" --verbose') == (
        "app.exe --password [REDACTED] --verbose"
    )
    # -p val
    assert redact_command_line("mysql -h db.internal -u analyst -p DbPass99! audit_db") == (
        "mysql -h db.internal -u analyst -p [REDACTED] audit_db"
    )
    # Bearer tokens & Basic auth
    assert (
        redact_command_line('curl -H "Authorization: Bearer eyJhbGciOi.payload.sig" https://api.local/v1')
        == 'curl -H "Authorization: Bearer [REDACTED]" https://api.local/v1'
    )
    assert (
        redact_command_line('curl -H "Authorization: Basic YWRtaW46c2VjcmV0" https://api.local/v1')
        == 'curl -H "Authorization: Basic [REDACTED]" https://api.local/v1'
    )
    # API keys / tokens (key=value, header inside quotes, prefixed provider keys)
    assert (
        redact_command_line('curl -H "X-API-Key: top_api_secret_99" --api-key=keyval123 sk-proj1234567890abcdefg')
        == 'curl -H "X-API-Key: [REDACTED]" --api-key=[REDACTED] [REDACTED]'
    )
    assert (
        redact_command_line("gh auth --with-token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456")
        == "gh auth --with-token [REDACTED]"
    )
    # URI userinfo credentials
    assert (
        redact_command_line("git clone https://deploy:tok_998877@git.corp.local/org/repo.git")
        == "git clone https://[REDACTED]@git.corp.local/org/repo.git"
    )
    # Multiple secrets in one invocation
    multi = (
        'sync.exe --client-secret="csec_1" --token tok_2 -p pw_3 '
        'https://svc:uri_pw4@vault.local/api -H "Authorization: Bearer br_5"'
    )
    redacted_multi = redact_command_line(multi)
    for leaked in ("csec_1", "tok_2", "pw_3", "uri_pw4", "br_5"):
        assert leaked not in redacted_multi
    assert redacted_multi.count("[REDACTED]") == 5
    # Malformed trailing flags / unclosed quote / flag-after-flag
    assert redact_command_line("tool.exe --password") == "tool.exe --password"
    assert redact_command_line("tool.exe -p") == "tool.exe -p"
    assert redact_command_line("tool.exe --password --verbose") == "tool.exe --password --verbose"
    unclosed = 'tool.exe --password "unclosed_secret_val'
    assert "unclosed_secret_val" not in redact_command_line(unclosed)
    assert "[REDACTED]" in redact_command_line(unclosed)


def test_sysmon_redacts_command_line_and_parent_command_line_before_persistence(caplog):
    async def _run():
        session = InMemoryDay33Session()
        service = NormalizationService()
        xml = _sysmon_xml(
            command_line="curl.exe --password=CliSecret#1 https://svc:UriSecret#2@api.local/items",
            parent_command_line='cmd.exe /c setx API_KEY --api-key="ParentSecret#3"',
        )
        raw = _make_raw_envelope(source_type="sysmon", raw_payload=xml)
        session.raw_rows.append(raw)

        with caplog.at_level(logging.DEBUG, logger="autosoc"):
            persisted = await service.normalize_and_persist(session, raw)

        assert persisted.normalization_status == "normalized"
        assert persisted.command_line is not None
        assert "CliSecret#1" not in persisted.command_line
        assert "UriSecret#2" not in persisted.command_line
        assert persisted.command_line == "curl.exe --password=[REDACTED] https://[REDACTED]@api.local/items"

        src_fields = persisted.event_metadata["source_fields"]
        assert "ParentSecret#3" not in str(src_fields.get("ParentCommandLine"))
        assert "[REDACTED]" in str(src_fields.get("ParentCommandLine"))
        # Raw payload remains verbatim forensic evidence
        assert "CliSecret#1" in raw.raw_payload
        # Unredacted secrets must never be emitted to logs
        log_blob = "\n".join(rec.getMessage() for rec in caplog.records)
        for secret in ("CliSecret#1", "UriSecret#2", "ParentSecret#3"):
            assert secret not in log_blob

    import asyncio

    asyncio.run(_run())


def test_sysmon_parent_command_line_with_control_chars_clears_secret():
    raw_xml = (
        "<Event><System><EventID>1</EventID>"
        "<TimeCreated SystemTime='2026-12-03T11:59:00Z'/>"
        "<Computer>host-01</Computer></System>"
        "<EventData><Data Name='CommandLine'>cmd.exe /c echo ok</Data>"
        "<Data Name='ParentCommandLine'>bash -c --password=leak\x07val</Data>"
        "</EventData></Event>"
    )
    # Bypass XML parser control-char rejection to directly verify mapper safety on parsed fields
    normalizer = DeterministicEventNormalizer()
    mapped = normalizer.normalize(
        {
            "source_fields": {
                "EventID": "1",
                "TimeCreated": "2026-12-03T11:59:00Z",
                "Computer": "host-01",
                "EventData": {
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": "cmd.exe /c echo ok",
                    "ParentCommandLine": "bash -c --password=leak\x07val",
                },
            }
        },
        {
            "ingestion_id": str(uuid4()),
            "source_type": "sysmon",
            "sensor_id": "sensor-1",
            "ingest_time": "2026-12-03T12:00:00Z",
            "raw_hash": compute_raw_hash("<Event/>"),
            "raw_payload": "<Event/>",
        },
    )
    assert mapped["metadata"]["source_fields"]["ParentCommandLine"] is None
    assert "leak" not in json.dumps(mapped)


# ---------------------------------------------------------------------------
# 2. Tasks B & C: Structured Metadata Flags, Staleness Config & Deterministic Clock
# ---------------------------------------------------------------------------

def test_structured_timestamp_and_duplicate_flags_consistency():
    now_ref = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)

    # Normal timely event, check_staleness=False -> timestamp_future=False, timestamp_stale omitted, possible_duplicate omitted
    ev_normal = _base_normalized_dict(timestamp="2026-12-03T11:55:00.000Z")
    disp, msgs = validate_normalized_event_semantics(
        ev_normal, max_skew_seconds=300, max_stale_days=30, check_staleness=False, now_utc=now_ref
    )
    assert disp == "accepted"
    assert msgs == []
    assert ev_normal["metadata"]["timestamp_future"] is False
    assert "timestamp_stale" not in ev_normal["metadata"]
    assert "possible_duplicate" not in ev_normal["metadata"]

    # Future skew event -> timestamp_future=True + warning string preserved
    ev_future = _base_normalized_dict(timestamp="2026-12-03T12:10:00.000Z")
    disp_f, msgs_f = validate_normalized_event_semantics(
        ev_future, max_skew_seconds=300, check_staleness=True, now_utc=now_ref
    )
    assert disp_f == "accepted_with_warnings"
    assert any("timestamp_future" in m for m in msgs_f)
    assert ev_future["metadata"]["timestamp_future"] is True
    assert ev_future["metadata"]["timestamp_stale"] is False

    # Stale event -> timestamp_stale=True when check_staleness=True
    ev_stale = _base_normalized_dict(timestamp="2026-10-01T12:00:00.000Z")
    disp_s, msgs_s = validate_normalized_event_semantics(
        ev_stale, max_stale_days=30, check_staleness=True, now_utc=now_ref
    )
    assert disp_s == "accepted_with_warnings"
    assert any("timestamp_stale" in m for m in msgs_s)
    assert ev_stale["metadata"]["timestamp_future"] is False
    assert ev_stale["metadata"]["timestamp_stale"] is True

    # Non-stale when within window and check_staleness=True -> timestamp_stale=False
    ev_fresh = _base_normalized_dict(timestamp="2026-12-01T12:00:00.000Z")
    disp_ok, msgs_ok = validate_normalized_event_semantics(
        ev_fresh, max_stale_days=30, check_staleness=True, now_utc=now_ref
    )
    assert disp_ok == "accepted"
    assert msgs_ok == []
    assert ev_fresh["metadata"]["timestamp_future"] is False
    assert ev_fresh["metadata"]["timestamp_stale"] is False

    # Explicit possible_duplicate preserved cleanly without guessing
    for explicit_flag in (True, False):
        ev_dup = _base_normalized_dict()
        ev_dup["metadata"]["possible_duplicate"] = explicit_flag
        disp_d, _ = validate_normalized_event_semantics(ev_dup, now_utc=now_ref)
        assert disp_d == "accepted"
        assert ev_dup["metadata"]["possible_duplicate"] is explicit_flag

    # Normalizer preserves explicit envelope metadata.possible_duplicate if passed
    normalizer = DeterministicEventNormalizer()
    parsed = {
        "timestamp": "2026-12-03T11:55:00Z",
        "event_type": "flow",
        "host": "fw-01",
    }
    base_env = {
        "ingestion_id": str(uuid4()),
        "source_type": "suricata",
        "sensor_id": "fw-01",
        "ingest_time": "2026-12-03T12:00:00Z",
        "raw_hash": compute_raw_hash("{}"),
        "raw_payload": "{}",
    }
    no_dup_out = normalizer.normalize(parsed, dict(base_env))
    assert "possible_duplicate" not in no_dup_out["metadata"]
    with_dup_out = normalizer.normalize(
        parsed, {**base_env, "metadata": {"possible_duplicate": True}}
    )
    assert with_dup_out["metadata"]["possible_duplicate"] is True


def test_settings_defaults_and_staleness_service_integration():
    default_cfg = Settings()
    assert default_cfg.EVENT_CHECK_STALENESS is False
    assert default_cfg.EVENT_STALE_DAYS == 30
    assert default_cfg.EVENT_FUTURE_SKEW_SECONDS == 300
    assert default_cfg.NAIVE_TIMESTAMP_FALLBACK_TIMEZONE is None

    configured = Settings(
        EVENT_CHECK_STALENESS=True,
        EVENT_STALE_DAYS=14,
        EVENT_FUTURE_SKEW_SECONDS=120,
        NAIVE_TIMESTAMP_FALLBACK_TIMEZONE="+05:30",
    )
    validator = SemanticEventValidator.from_settings(
        configured, now_utc=datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
    )
    assert validator._check_staleness is True
    assert validator._max_stale_days == 14
    assert validator._max_skew_seconds == 120

    # Invalid configuration values rejected
    with pytest.raises(ValueError):
        Settings(EVENT_CHECK_STALENESS="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Settings(EVENT_STALE_DAYS=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Settings(EVENT_STALE_DAYS=0)
    with pytest.raises(ValueError):
        Settings(NAIVE_TIMESTAMP_FALLBACK_TIMEZONE="Invalid/TimezoneName")

    # End-to-end NormalizationService staleness detection using deterministic clock
    async def _run():
        session = InMemoryDay33Session()
        service = NormalizationService(
            check_staleness=True,
            max_stale_days=10,
            max_skew_seconds=60,
            now_utc=datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc),
        )
        stale_suricata = json.dumps(
            {
                "timestamp": "2026-11-01T12:00:00Z",
                "event_type": "alert",
                "host": "sensor-01",
                "src_ip": "10.0.0.5",
                "dest_ip": "198.51.100.7",
                "alert": {"severity": 2},
            }
        )
        raw = _make_raw_envelope(source_type="suricata", raw_payload=stale_suricata)
        session.raw_rows.append(raw)
        persisted = await service.normalize_and_persist(session, raw)

        assert persisted.normalization_status == "normalized_with_warnings"
        assert persisted.event_metadata["timestamp_stale"] is True
        assert persisted.event_metadata["timestamp_future"] is False
        assert any("timestamp_stale" in w for w in persisted.normalization_warnings)

    import asyncio

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Task D: Non-fatal Warnings vs Rejections, Severity Clamping, Hash & Naive TZ
# ---------------------------------------------------------------------------

def test_semantic_warnings_distinct_from_hard_rejections():
    now_ref = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)

    # Non-fatal semantic completeness warnings
    incomplete = _base_normalized_dict(
        event_category=EventCategoryEnum.NETWORK.value,
        event_type="network.connection",
        source_ip=None,
        destination_ip=None,
        source_port=55555,
        destination_port=None,
        domain=None,
    )
    disp_w, msgs_w = validate_normalized_event_semantics(incomplete, now_utc=now_ref)
    assert disp_w == "accepted_with_warnings"
    assert any("port_ip_mismatch" in m for m in msgs_w)
    assert any("network_incomplete" in m for m in msgs_w)

    proc_incomplete = _base_normalized_dict(
        source=SourceTypeEnum.SYSMON.value,
        event_category=EventCategoryEnum.PROCESS.value,
        event_type="process.create",
        process=None,
    )
    disp_p, msgs_p = validate_normalized_event_semantics(proc_incomplete, now_utc=now_ref)
    assert disp_p == "accepted_with_warnings"
    assert any("process_incomplete" in m for m in msgs_p)

    # Blocking hard rejections remain rejected
    same_id = _base_normalized_dict()
    same_id["event_id"] = same_id["ingestion_id"]
    disp_r1, _ = validate_normalized_event_semantics(same_id, now_utc=now_ref)
    assert disp_r1 == "rejected"

    bad_cat = _base_normalized_dict(
        source=SourceTypeEnum.AUTH.value,
        event_category=EventCategoryEnum.PROCESS.value,
        event_type="process.create",
    )
    disp_r2, _ = validate_normalized_event_semantics(bad_cat, now_utc=now_ref)
    assert disp_r2 == "rejected"


def test_stage4a_severity_clamping_preserves_model_contract_and_recovers_in_validator():
    # Direct NormalizedSecurityEvent construction must still reject out-of-bounds severity
    for bad_sev in (0, 6):
        with pytest.raises(ValueError):
            NormalizedSecurityEvent(**_base_normalized_dict(severity=bad_sev))

    now_ref = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)

    # Stage 4A clamps integer out-of-range severity [1, 5], preserves source_severity, emits warning
    low_sev = _base_normalized_dict(severity=0)
    disp_l, msgs_l = validate_normalized_event_semantics(low_sev, now_utc=now_ref)
    assert disp_l == "accepted_with_warnings"
    assert low_sev["severity"] == 1
    assert low_sev["metadata"]["source_severity"] == 0
    assert any("severity_clamped" in m for m in msgs_l)

    high_sev = _base_normalized_dict(severity=9)
    disp_h, msgs_h = validate_normalized_event_semantics(high_sev, now_utc=now_ref)
    assert disp_h == "accepted_with_warnings"
    assert high_sev["severity"] == 5
    assert high_sev["metadata"]["source_severity"] == 9
    assert any("severity_clamped" in m for m in msgs_h)

    # Boolean / None / float / string severities still rejected (never fabricated)
    for invalid_type_sev in (None, True, False, 3.5, "high"):
        bad_ev = _base_normalized_dict(severity=invalid_type_sev)
        disp_bad, _ = validate_normalized_event_semantics(bad_ev, now_utc=now_ref)
        assert disp_bad == "rejected"

    # End-to-end NormalizationService + SemanticEventValidator recovers Stage 4A defects
    class _Stage4aCustomNormalizer:
        def normalize(self, parsed_event: Dict[str, Any], ingestion_envelope: Dict[str, Any]) -> Dict[str, Any]:
            return _base_normalized_dict(
                ingestion_id=ingestion_envelope["ingestion_id"],
                severity=99,
                file_hash="not-a-valid-hash",
            )

    class _DummyParser:
        def parse(self, raw_payload: str, source_type: str):
            return True, {"ok": True}, None

    async def _run():
        session = InMemoryDay33Session()
        service = NormalizationService(
            parser=_DummyParser(),
            normalizer=_Stage4aCustomNormalizer(),
            validator=SemanticEventValidator(now_utc=now_ref),
        )
        raw = _make_raw_envelope(source_type="suricata", raw_payload="{}")
        session.raw_rows.append(raw)
        persisted = await service.normalize_and_persist(session, raw)

        assert persisted.normalization_status == "normalized_with_warnings"
        assert persisted.severity == 5
        assert persisted.file_hash is None
        assert persisted.event_metadata["source_severity"] == 99
        assert any("severity_clamped" in w for w in persisted.normalization_warnings)
        assert any("file_hash_sanitized" in w for w in persisted.normalization_warnings)

    import asyncio

    asyncio.run(_run())


def test_file_hash_sanitization_across_stage4a_and_source_mappers():
    # Stage 4A clears malformed file_hash and keeps valid hash
    bad_hash_ev = _base_normalized_dict(file_hash="sha256:ZZZZINVALID")
    disp, msgs = validate_normalized_event_semantics(
        bad_hash_ev, now_utc=datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
    )
    assert disp == "accepted_with_warnings"
    assert bad_hash_ev["file_hash"] is None
    assert any("file_hash_sanitized" in m for m in msgs)

    valid_hash = "sha256:" + ("b" * 64)
    good_hash_ev = _base_normalized_dict(file_hash=valid_hash)
    disp_ok, msgs_ok = validate_normalized_event_semantics(
        good_hash_ev, now_utc=datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
    )
    assert disp_ok == "accepted"
    assert msgs_ok == []
    assert good_hash_ev["file_hash"] == valid_hash

    normalizer = DeterministicEventNormalizer()

    # Sysmon unset hash placeholder ("SHA256=-") -> cleared cleanly with zero warnings
    unset_sysmon_xml = _sysmon_xml(hashes="SHA256=-")
    unset_res = normalizer.normalize_envelope(
        {
            "ingestion_id": str(uuid4()),
            "source_type": "sysmon",
            "sensor_id": "sensor-1",
            "ingest_time": "2026-11-25T10:00:00Z",
            "raw_hash": compute_raw_hash(unset_sysmon_xml),
            "raw_payload": unset_sysmon_xml,
        }
    )
    assert unset_res.normalization_status.value == "normalized"
    assert unset_res.event is not None and unset_res.event.file_hash is None
    assert unset_res.warnings == []

    # Sysmon invalid Hashes -> cleared + warning
    bad_sysmon_xml = _sysmon_xml(hashes="SHA256=not_hex_at_all,BADENTRY")
    sys_res = normalizer.normalize_envelope(
        {
            "ingestion_id": str(uuid4()),
            "source_type": "sysmon",
            "sensor_id": "sensor-1",
            "ingest_time": "2026-11-25T10:00:00Z",
            "raw_hash": compute_raw_hash(bad_sysmon_xml),
            "raw_payload": bad_sysmon_xml,
        }
    )
    assert sys_res.normalization_status.value == "normalized_with_warnings"
    assert sys_res.event is not None and sys_res.event.file_hash is None
    assert any("hash" in w.message.lower() for w in sys_res.warnings)

    # Suricata invalid fileinfo hash -> cleared + warning
    suricata_bad = json.dumps(
        {
            "timestamp": "2026-12-03T11:55:00Z",
            "event_type": "fileinfo",
            "host": "sensor-1",
            "src_ip": "10.0.0.1",
            "dest_ip": "10.0.0.2",
            "fileinfo": {"sha256": "invalid!!hash"},
        }
    )
    sur_res = normalizer.normalize_envelope(
        {
            "ingestion_id": str(uuid4()),
            "source_type": "suricata",
            "sensor_id": "sensor-1",
            "ingest_time": "2026-12-03T12:00:00Z",
            "raw_hash": compute_raw_hash(suricata_bad),
            "raw_payload": suricata_bad,
        }
    )
    assert sur_res.normalization_status.value == "normalized_with_warnings"
    assert sur_res.event is not None and sur_res.event.file_hash is None
    assert any("hash" in w.message.lower() for w in sur_res.warnings)

    # Zeek invalid md5/sha256 -> cleared + warning
    zeek_bad = json.dumps(
        {
            "ts": 1796298900.0,
            "log_type": "files",
            "id.orig_h": "10.0.0.1",
            "id.resp_h": "10.0.0.2",
            "sha256": "g" * 64,
        }
    )
    zk_res = normalizer.normalize_envelope(
        {
            "ingestion_id": str(uuid4()),
            "source_type": "zeek",
            "sensor_id": "sensor-1",
            "ingest_time": "2026-12-03T12:00:00Z",
            "raw_hash": compute_raw_hash(zeek_bad),
            "raw_payload": zeek_bad,
        }
    )
    assert zk_res.normalization_status.value == "normalized_with_warnings"
    assert zk_res.event is not None and zk_res.event.file_hash is None
    assert any("hash" in w.message.lower() for w in zk_res.warnings)


def test_configurable_naive_timestamp_fallback_policy():
    naive_auth = "2026-12-03 10:00:00 host-01 sshd[123]: Failed password for invalid user bob from 203.0.113.5 port 2222 ssh2"
    suricata_naive = json.dumps(
        {
            "timestamp": "2026-12-03T10:00:00",
            "event_type": "alert",
            "host": "sensor-1",
            "alert": {"severity": 2},
        }
    )
    env_payload = {
        "ingestion_id": str(uuid4()),
        "source_type": "suricata",
        "sensor_id": "sensor-1",
        "ingest_time": "2026-12-03T12:00:00Z",
        "raw_hash": compute_raw_hash(suricata_naive),
        "raw_payload": suricata_naive,
    }

    # Unconfigured default -> strictly rejected
    strict_norm = DeterministicEventNormalizer()
    strict_res = strict_norm.normalize_envelope(env_payload)
    assert strict_res.normalization_status.value == "failed"

    # Configured UTC fallback -> converted with explicit warning
    utc_norm = DeterministicEventNormalizer(naive_timestamp_timezone="UTC")
    utc_res = utc_norm.normalize_envelope(env_payload)
    assert utc_res.normalization_status.value == "normalized_with_warnings"
    assert utc_res.event is not None
    assert utc_res.event.timestamp == "2026-12-03T10:00:00.000Z"
    assert any("naive" in w.message.lower() for w in utc_res.warnings)

    # Configured +05:30 offset fallback -> 10:00:00+05:30 -> 04:30:00.000Z
    ist_norm = DeterministicEventNormalizer(naive_timestamp_timezone="+05:30")
    ist_res = ist_norm.normalize_envelope(env_payload)
    assert ist_res.normalization_status.value == "normalized_with_warnings"
    assert ist_res.event is not None
    assert ist_res.event.timestamp == "2026-12-03T04:30:00.000Z"

    # Non-naive aware timestamp (+05:30) still converts cleanly even with None fallback
    aware_suricata = json.dumps(
        {
            "timestamp": "2026-11-25T10:00:00+05:30",
            "event_type": "flow",
            "host": "sensor-1",
        }
    )
    aware_res = strict_norm.normalize_envelope(
        {
            "ingestion_id": str(uuid4()),
            "source_type": "suricata",
            "sensor_id": "sensor-1",
            "ingest_time": "2026-11-25T10:00:00Z",
            "raw_hash": compute_raw_hash(aware_suricata),
            "raw_payload": aware_suricata,
        }
    )
    assert aware_res.normalization_status.value == "normalized"
    assert aware_res.event is not None
    assert aware_res.event.timestamp == "2026-11-25T04:30:00.000Z"

    # Invalid fallback timezone config raises cleanly
    with pytest.raises(ValueError):
        DeterministicEventNormalizer(naive_timestamp_timezone="Not/ARealZone")
    # Ensure naive syslog without offset rejects cleanly by default
    auth_env = {
        "ingestion_id": str(uuid4()),
        "source_type": "auth",
        "sensor_id": "host-01",
        "ingest_time": "2026-12-03T12:00:00Z",
        "raw_hash": compute_raw_hash(naive_auth),
        "raw_payload": naive_auth,
    }
    assert strict_norm.normalize_envelope(auth_env).normalization_status.value == "failed"


# ---------------------------------------------------------------------------
# 4. Task E: UTF-8 Byte Truncation, HTTP 422 Ingress Contract & Sysmon XML-Only
# ---------------------------------------------------------------------------

def test_utf8_safe_truncation_and_raw_truncated_flag():
    below = "a" * (MAX_RAW_PAYLOAD_BYTES - 10)
    out_b, trunc_b = truncate_utf8_bytes(below, MAX_RAW_PAYLOAD_BYTES)
    assert trunc_b is False
    assert out_b == below

    exact = "b" * MAX_RAW_PAYLOAD_BYTES
    out_e, trunc_e = truncate_utf8_bytes(exact, MAX_RAW_PAYLOAD_BYTES)
    assert trunc_e is False
    assert len(out_e.encode("utf-8")) == MAX_RAW_PAYLOAD_BYTES

    # Multibyte 4-byte emoji straddling 65,536 byte boundary ("🚀" = 4 bytes)
    prefix = "x" * (MAX_RAW_PAYLOAD_BYTES - 2)
    over_multibyte = prefix + "🚀trailing"
    out_m, trunc_m = truncate_utf8_bytes(over_multibyte, MAX_RAW_PAYLOAD_BYTES)
    assert trunc_m is True
    assert len(out_m.encode("utf-8")) <= MAX_RAW_PAYLOAD_BYTES
    assert out_m == prefix  # split 4-byte emoji dropped cleanly without replacement char
    out_m.encode("utf-8").decode("utf-8")  # valid UTF-8 round-trip

    # Validate Stage 4 semantic validation truncates raw_event safely & preserves raw_truncated=True on repeat pass
    oversized_ev = _base_normalized_dict(raw_event=over_multibyte)
    disp, msgs = validate_normalized_event_semantics(
        oversized_ev, now_utc=datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
    )
    assert disp == "accepted_with_warnings"
    assert len(oversized_ev["raw_event"].encode("utf-8")) <= MAX_RAW_PAYLOAD_BYTES
    assert oversized_ev["metadata"]["raw_truncated"] is True
    assert any("raw_truncated" in m for m in msgs)

    # Re-validating already-truncated event preserves raw_truncated=True
    disp2, _ = validate_normalized_event_semantics(
        oversized_ev, now_utc=datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
    )
    assert disp2 == "accepted"
    assert oversized_ev["metadata"]["raw_truncated"] is True

    # DeterministicEventNormalizer enforces UTF-8 byte truncation & raw_truncated on oversized envelope
    pad = "p" * (MAX_RAW_PAYLOAD_BYTES + 200)
    oversized_json = json.dumps(
        {
            "timestamp": "2026-12-03T11:55:00Z",
            "event_type": "flow",
            "host": "sensor-1",
            "note": pad,
        }
    )
    normalizer = DeterministicEventNormalizer()
    norm_over = normalizer.normalize_envelope(
        {
            "ingestion_id": str(uuid4()),
            "source_type": "suricata",
            "sensor_id": "sensor-1",
            "ingest_time": "2026-12-03T12:00:00Z",
            "raw_hash": compute_raw_hash(oversized_json),
            "raw_payload": oversized_json,
        }
    )
    assert norm_over.normalization_status.value == "normalized_with_warnings"
    assert norm_over.event is not None
    assert len(norm_over.event.raw_event.encode("utf-8")) <= MAX_RAW_PAYLOAD_BYTES
    assert norm_over.event.metadata["raw_truncated"] is True


def test_http_ingest_retains_day22_422_and_sysmon_remains_xml_only():
    session = InMemoryDay33Session()

    async def _override_db():
        yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app) as client:
            # HTTP 422 payload_truncated preserved on /api/v1/events/ingest
            oversized_payload = json.dumps(
                {
                    "timestamp": "2026-12-03T11:55:00Z",
                    "event_type": "flow",
                    "blob": "a" * (MAX_RAW_PAYLOAD_BYTES + 50),
                }
            )
            r_over = client.post(
                "/api/v1/events/ingest",
                json={
                    "ingestion_id": str(uuid4()),
                    "source_type": "suricata",
                    "sensor_id": "sensor-1",
                    "ingest_time": "2026-12-03T12:00:00Z",
                    "raw_hash": compute_raw_hash(oversized_payload),
                    "raw_payload": oversized_payload,
                },
            )
            assert r_over.status_code == 422
            assert r_over.json()["errors"][0]["type"] == "payload_truncated"

            # Sysmon JSON remains rejected while Sysmon XML normalizes cleanly
            sysmon_json = json.dumps(
                {
                    "System": {
                        "EventID": 1,
                        "TimeCreated": "2026-12-03T11:55:00Z",
                        "Computer": "wkst-01",
                    },
                    "EventData": {"Image": "C:\\Windows\\System32\\cmd.exe"},
                }
            )
            normalizer = DeterministicEventNormalizer()
            json_res = normalizer.normalize_envelope(
                {
                    "ingestion_id": str(uuid4()),
                    "source_type": "sysmon",
                    "sensor_id": "sensor-1",
                    "ingest_time": "2026-12-03T12:00:00Z",
                    "raw_hash": compute_raw_hash(sysmon_json),
                    "raw_payload": sysmon_json,
                }
            )
            assert json_res.normalization_status.value == "failed"

            valid_xml = _sysmon_xml()
            xml_res = normalizer.normalize_envelope(
                {
                    "ingestion_id": str(uuid4()),
                    "source_type": "sysmon",
                    "sensor_id": "sensor-1",
                    "ingest_time": "2026-11-25T10:00:00Z",
                    "raw_hash": compute_raw_hash(valid_xml),
                    "raw_payload": valid_xml,
                }
            )
            assert xml_res.normalization_status.value == "normalized"
            assert xml_res.event is not None
            assert xml_res.event.event_type == "process.create"
    finally:
        app.dependency_overrides.clear()
