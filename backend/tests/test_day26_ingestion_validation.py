"""
AutoSOC Day 26 - Security Event Ingestion Validation & Contract Consistency Tests

Focused regression & hardening tests covering:
  - Verification of all 6 currently supported source/format paths:
    1. Sysmon XML
    2. Suricata EVE JSON
    3. Linux sshd/PAM auth syslog (`auth`)
    4. Zeek JSON
    5. Zeek conn.log TSV
    6. Zeek dns.log TSV (including multiple answers and numeric TTLs)
  - Stage 1 schema/envelope vs Stage 4 SemanticEventValidator distinction
  - Event category/type & source/category contradiction enforcement
  - Source-specific failure & edge cases (negative Unix timestamps, Zeek TSV (empty)
    on numeric/bool fields, duplicate Zeek directives, Suricata missing event_type &
    bad source_severity, Sysmon non-integer EventID & negative PID)
  - Unsupported sources & Zeek paths retention without false normalization
  - Identifier distinction (ingestion_id vs event_id vs source_event_id vs raw_hash)
  - HTTP TestClient end-to-end API contract & raw-evidence preservation checks
"""

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import unittest
from uuid import uuid4

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.events.normalizer import DeterministicEventNormalizer
from app.events.parser import DeterministicSourceParser, SUPPORTED_PARSER_SOURCES
from app.events.protocols import EventValidatorProtocol
from app.events.schemas import (
    PYDANTIC_V2,
    EventCategoryEnum,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    ProtocolEnum,
    SourceTypeEnum,
)
from app.events.validation import (
    IngestionDisposition,
    SemanticEventValidator,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_event_metadata,
    validate_ingestion_envelope,
    validate_normalized_event_semantics,
)

try:
    from fastapi.testclient import TestClient
    from main import create_app
    from app.db.session import get_db
    from app.events.ingestion_service import IngestionService
    from app.events.normalization_service import NormalizationService
    from tests.test_event_ingestion import InMemoryFakeSession
    HAS_API_DEPS = True
except ImportError:
    HAS_API_DEPS = False


def _make_env(source_type: str, raw_payload: str, *, sensor_id: str = "day26-sensor-01") -> dict:
    return {
        "ingestion_id": str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": "2026-11-30T17:00:00.000Z",
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


def _valid_supported_samples() -> list[tuple[str, str, str, str]]:
    sysmon_xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><EventID>1</EventID><EventRecordID>8801</EventRecordID>"
        "<TimeCreated SystemTime='2026-11-30T16:59:50.125Z'/>"
        "<Computer>win-day26.corp.invalid</Computer></System>"
        "<EventData>"
        "<Data Name='User'>CORP\\jdoe</Data>"
        "<Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data>"
        "<Data Name='CommandLine'>cmd.exe /c whoami</Data>"
        "<Data Name='ProcessId'>4200</Data>"
        "<Data Name='ParentProcessId'>1024</Data>"
        "<Data Name='Hashes'>SHA256=" + ("a" * 64) + "</Data>"
        "</EventData></Event>"
    )
    suricata_json = json.dumps(
        {
            "timestamp": "2026-11-30T16:59:51.000Z",
            "event_type": "alert",
            "flow_id": 771122,
            "src_ip": "192.0.2.15",
            "dest_ip": "198.51.100.40",
            "src_port": 51234,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {"severity": 2, "signature": "ET Test Day26"},
        }
    )
    auth_syslog = (
        "2026-11-30T16:59:52.250Z bastion-day26 sshd[2410]: "
        "Failed password for invalid user operator from 203.0.113.50 port 54012 ssh2"
    )
    zeek_json = json.dumps(
        {
            "ts": 1796057993.5,
            "uid": "CZeekJson26",
            "id.orig_h": "192.0.2.20",
            "id.orig_p": 52000,
            "id.resp_h": "198.51.100.53",
            "id.resp_p": 53,
            "proto": "udp",
            "query": "JSON.DAY26.INVALID.",
        }
    )
    zeek_conn_tsv = "\n".join(
        [
            r"#separator \x09",
            "#set_separator\t,",
            "#empty_field\t(empty)",
            "#unset_field\t-",
            "#path\tconn",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state",
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring",
            "1796057994.250\tCZeekConn26\t192.0.2.30\t53000\t198.51.100.80\t443\ttcp\ttls\t1.25\t512\t2048\tSF",
        ]
    )
    zeek_dns_tsv = "\r\n".join(
        [
            r"#separator \x09",
            "#set_separator\t,",
            "#empty_field\t(empty)",
            "#unset_field\t-",
            "#path\tdns",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\tquery\tqtype_name\trcode_name\tAA\tRD\tanswers\tTTLs",
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tstring\tstring\tstring\tbool\tbool\tvector[string]\tvector[interval]",
            "1796057995.500\tCZeekDns26\t192.0.2.35\t54000\t198.51.100.53\t53\tudp\t51001\tDNS.DAY26.INVALID.\tA\tNOERROR\tF\tT\t198.51.100.90,198.51.100.91\t300.0,60.5",
        ]
    )
    return [
        ("sysmon", sysmon_xml, "process", "process.create"),
        ("suricata", suricata_json, "alert", "alert.ids"),
        ("auth", auth_syslog, "auth", "auth.failure"),
        ("zeek", zeek_json, "network", "network.dns"),
        ("zeek", zeek_conn_tsv, "network", "network.connection"),
        ("zeek", zeek_dns_tsv, "network", "network.dns"),
    ]


class TestDay26SupportedFormatsAndContracts(unittest.TestCase):
    """Verify all 6 supported source/format combinations pass envelope, parser, normalizer, and Stage 4 validation."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer()

    def test_all_six_supported_formats_normalize_and_pass_semantic_validator(self) -> None:
        self.assertEqual(
            SUPPORTED_PARSER_SOURCES,
            frozenset({"suricata", "sysmon", "zeek", "auth", "windows_event_log"}),
        )
        for src_type, raw_payload, exp_cat, exp_type in _valid_supported_samples():
            env = _make_env(src_type, raw_payload)
            val_res = validate_ingestion_envelope(env)
            self.assertTrue(val_res.valid, msg=f"{src_type}/{exp_type}: {val_res.errors}")

            res = self.normalizer.normalize_envelope(env)
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
            ev = res.event
            self.assertIsNotNone(ev)
            self.assertEqual(ev.source.value, src_type)
            self.assertEqual(ev.event_category.value, exp_cat)
            self.assertEqual(ev.event_type, exp_type)
            self.assertEqual(ev.raw_event, raw_payload)
            self.assertEqual(ev.metadata["raw_hash"], env["raw_hash"])
            self.assertNotEqual(ev.event_id, ev.ingestion_id)
            self.assertEqual(ev.ingestion_id, env["ingestion_id"])

            # Metadata passes validate_event_metadata without issues
            meta_issues = validate_event_metadata(ev.metadata, expected_raw_hash=env["raw_hash"])
            self.assertEqual(meta_issues, [], msg=meta_issues)

            # Stage 4 SemanticEventValidator accepts cleanly without warnings
            disp, msgs = validate_normalized_event_semantics(ev.model_dump())
            self.assertEqual(disp, IngestionDisposition.ACCEPTED.value, msg=msgs)
            self.assertEqual(msgs, [])

        # Confirm Zeek DNS TSV preserved multiple answers and numeric TTLs
        dns_env = _make_env("zeek", _valid_supported_samples()[-1][1])
        dns_res = self.normalizer.normalize_envelope(dns_env)
        src_fields = dns_res.event.metadata["source_fields"]
        self.assertEqual(dns_res.event.domain, "dns.day26.invalid")
        self.assertEqual(src_fields["answers"], ["198.51.100.90", "198.51.100.91"])
        self.assertEqual(src_fields["TTLs"], [300.0, 60.5])


class TestDay26ValidationHardeningAndContradictions(unittest.TestCase):
    """Verify schema/semantic validation separation, contradiction guards, and source edge fixes."""

    def setUp(self) -> None:
        self.parser = DeterministicSourceParser()
        self.normalizer = DeterministicEventNormalizer(parser=self.parser)

    def _base_normalized_dict(self, **overrides) -> dict:
        raw = json.dumps({"ts": 1796065193.5, "uid": "CBase26", "proto": "tcp", "conn_state": "SF"})
        base = {
            "event_id": str(uuid4()),
            "ingestion_id": str(uuid4()),
            "timestamp": "2026-11-30T19:00:00.000Z",
            "source": SourceTypeEnum.ZEEK.value,
            "event_category": EventCategoryEnum.NETWORK.value,
            "event_type": "network.connection",
            "host": "sensor-day26",
            "severity": 1,
            "raw_event": raw,
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.10",
            "source_port": 51000,
            "destination_port": 443,
            "protocol": ProtocolEnum.TCP.value,
            "metadata": {
                "ingest_time": "2026-11-30T19:00:05.000Z",
                "pipeline_version": "0.2.0",
                "raw_hash": compute_raw_hash(raw),
                "sensor_id": "sensor-day26",
                "source_event_id": "CBase26",
                "source_fields": {},
                "tags": [],
            },
        }
        base.update(overrides)
        return base

    def test_semantic_validator_protocol_and_contradictory_states(self) -> None:
        validator = SemanticEventValidator()
        self.assertIsInstance(validator, EventValidatorProtocol)

        # Schema enforces category <-> event_type consistency
        with self.assertRaises(ValueError):
            NormalizedSecurityEvent(**self._base_normalized_dict(event_category="auth", event_type="network.dns"))
        with self.assertRaises(ValueError):
            NormalizedSecurityEvent(**self._base_normalized_dict(event_category="network", event_type="unknown"))
        with self.assertRaises(ValueError):
            NormalizedSecurityEvent(**self._base_normalized_dict(host="bad-host\x00spoof"))

        # Stage 4 validator rejects contradictory source <-> category combinations cleanly
        for src, cat, etype in (
            ("auth", "process", "process.create"),
            ("zeek", "process", "process.create"),
            ("suricata", "registry", "registry.modify"),
            ("sysmon", "auth", "auth.failure"),
        ):
            disp, msgs = validate_normalized_event_semantics(
                self._base_normalized_dict(source=src, event_category=cat, event_type=etype)
            )
            self.assertEqual(disp, IngestionDisposition.REJECTED.value)
            self.assertTrue(any("Contradictory source" in m for m in msgs), msg=msgs)

        # Unsupported source in Stage 4 semantic validator -> 'unsupported'
        disp_unsup, _ = validate_normalized_event_semantics(self._base_normalized_dict(source="custom"))
        self.assertEqual(disp_unsup, IngestionDisposition.UNSUPPORTED.value)

    def test_stage4b_semantic_warnings_for_port_ip_mismatch_incomplete_and_skew(self) -> None:
        # Port without IP -> port_ip_mismatch warning
        disp_port, msgs_port = validate_normalized_event_semantics(
            self._base_normalized_dict(source_ip=None, source_port=51000)
        )
        self.assertEqual(disp_port, IngestionDisposition.ACCEPTED_WITH_WARNINGS.value)
        self.assertTrue(any("port_ip_mismatch" in m for m in msgs_port))

        # Network event missing source_ip, destination_ip, and domain -> network_incomplete warning
        disp_net, msgs_net = validate_normalized_event_semantics(
            self._base_normalized_dict(
                source_ip=None,
                destination_ip=None,
                source_port=None,
                destination_port=None,
                domain=None,
            )
        )
        self.assertEqual(disp_net, IngestionDisposition.ACCEPTED_WITH_WARNINGS.value)
        self.assertTrue(any("network_incomplete" in m for m in msgs_net))

        # Process event missing executable -> process_incomplete warning
        disp_proc, msgs_proc = validate_normalized_event_semantics(
            self._base_normalized_dict(
                source="sysmon",
                event_category="process",
                event_type="process.create",
                source_ip=None,
                destination_ip=None,
                source_port=None,
                destination_port=None,
                process=None,
            )
        )
        self.assertEqual(disp_proc, IngestionDisposition.ACCEPTED_WITH_WARNINGS.value)
        self.assertTrue(any("process_incomplete" in m for m in msgs_proc))

        # Future event timestamp (> ingest_time + 5 min) -> timestamp_future warning
        disp_fut, msgs_fut = validate_normalized_event_semantics(
            self._base_normalized_dict(timestamp="2026-11-30T19:15:00.000Z")
        )
        self.assertEqual(disp_fut, IngestionDisposition.ACCEPTED_WITH_WARNINGS.value)
        self.assertTrue(any("timestamp_future" in m for m in msgs_fut))

    def test_canonical_uuidv4_and_source_specific_validation_gaps_fixed(self) -> None:
        # Non-canonical UUID forms (braces, urn prefix, unhyphenated) rejected consistently
        base_env = _make_env("zeek", json.dumps({"ts": 1796065193.5, "uid": "C1"}))
        uid = base_env["ingestion_id"]
        for bad_uuid in (f"{{{uid}}}", f"urn:uuid:{uid}", uid.replace("-", "")):
            res = validate_ingestion_envelope({**base_env, "ingestion_id": bad_uuid})
            self.assertFalse(res.valid, msg=f"Should reject non-canonical UUID: {bad_uuid}")
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.INVALID_IDENTIFIER)

        # Negative Zeek Unix timestamp fails deterministically with INVALID_TIMESTAMP
        neg_zeek_json = json.dumps({"ts": -10.5, "uid": "CNegTs", "query": "neg.example.invalid"})
        res_neg = self.normalizer.normalize_envelope(_make_env("zeek", neg_zeek_json))
        self.assertEqual(res_neg.normalization_status, NormalizationStatusEnum.FAILED)
        self.assertIsNone(res_neg.event)
        self.assertEqual(res_neg.errors[0].category, ValidationErrorCategory.INVALID_TIMESTAMP)

        # Zeek TSV '(empty)' rejected in bool / count / interval fields
        for col, ctype in (("AA", "bool"), ("trans_id", "count"), ("rtt", "interval")):
            bad_empty = "\n".join(
                [
                    r"#separator \x09",
                    "#empty_field\t(empty)",
                    "#path\tdns",
                    f"#fields\tts\tquery\t{col}",
                    f"#types\ttime\tstring\t{ctype}",
                    "1796065195.0\tempty-num.invalid\t(empty)",
                ]
            )
            res_empty = self.normalizer.normalize_envelope(_make_env("zeek", bad_empty))
            self.assertEqual(res_empty.normalization_status, NormalizationStatusEnum.FAILED, msg=col)
            self.assertEqual(res_empty.errors[0].category, ValidationErrorCategory.MALFORMED_PAYLOAD)

        # Duplicate #path or #fields directive rejected cleanly
        dup_path = "#separator \\x09\n#path\tconn\n#path\tdns\n#fields\tts\tquery\n1796065195.0\tex.invalid"
        dup_fields = "#separator \\x09\n#path\tdns\n#fields\tts\tquery\n#fields\tts\tuid\n1796065195.0\tex.invalid"
        for bad_dir in (dup_path, dup_fields):
            res_dir = self.normalizer.normalize_envelope(_make_env("zeek", bad_dir))
            self.assertEqual(res_dir.normalization_status, NormalizationStatusEnum.FAILED)
            self.assertIsNone(res_dir.event)

        # Sysmon negative PID sanitized to None; non-numeric or non-positive EventID fails cleanly
        sysmon_neg_pid = (
            "<Event><System><EventID>1</EventID><TimeCreated SystemTime='2026-11-30T16:59:00Z'/></System>"
            "<EventData><Data Name='Image'>C:\\Windows\\cmd.exe</Data>"
            "<Data Name='ProcessId'>-42</Data><Data Name='ParentProcessId'>-1</Data></EventData></Event>"
        )
        res_sys_pid = self.normalizer.normalize_envelope(_make_env("sysmon", sysmon_neg_pid))
        self.assertEqual(res_sys_pid.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertIsNone(res_sys_pid.event.metadata["pid"])
        self.assertIsNone(res_sys_pid.event.metadata["parent_pid"])
        self.assertEqual(validate_event_metadata(res_sys_pid.event.metadata), [])

        for bad_ev_id in ("abc", "-5", "0"):
            bad_sysmon = (
                f"<Event><System><EventID>{bad_ev_id}</EventID>"
                "<TimeCreated SystemTime='2026-11-30T19:00:00Z'/></System></Event>"
            )
            res_bad_ev = self.normalizer.normalize_envelope(_make_env("sysmon", bad_sysmon))
            self.assertEqual(res_bad_ev.normalization_status, NormalizationStatusEnum.FAILED)
            self.assertIsNone(res_bad_ev.event)

        # Suricata missing/invalid event_type rejected; invalid alert.severity sanitized without metadata error
        no_etype_suri = json.dumps({"timestamp": "2026-11-30T19:00:00Z", "src_ip": "192.0.2.1"})
        res_suri_missing = self.normalizer.normalize_envelope(_make_env("suricata", no_etype_suri))
        self.assertEqual(res_suri_missing.normalization_status, NormalizationStatusEnum.FAILED)
        self.assertIsNone(res_suri_missing.event)

        bad_sev_suri = json.dumps(
            {
                "timestamp": "2026-11-30T19:00:00Z",
                "event_type": "alert",
                "host": "ok-host",
                "alert": {"severity": True},
            }
        )
        res_bad_sev = self.normalizer.normalize_envelope(_make_env("suricata", bad_sev_suri))
        self.assertEqual(res_bad_sev.normalization_status, NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS)
        self.assertIsNone(res_bad_sev.event.metadata["source_severity"])
        self.assertEqual(validate_event_metadata(res_bad_sev.event.metadata), [])

        # Unknown string Suricata event_type remains mapped to 'unknown' (category='unknown')
        unknown_suri = json.dumps({"timestamp": "2026-11-30T19:00:00Z", "event_type": "dhcp"})
        res_unk_suri = self.normalizer.normalize_envelope(_make_env("suricata", unknown_suri))
        self.assertEqual(res_unk_suri.normalization_status, NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS)
        self.assertEqual(res_unk_suri.event.event_category, EventCategoryEnum.UNKNOWN)
        self.assertEqual(res_unk_suri.event.event_type, "unknown")
        self.assertEqual(res_unk_suri.event.metadata["source_fields"]["original_event_type"], "dhcp")


@unittest.skipUnless(PYDANTIC_V2 and HAS_API_DEPS, "Requires Pydantic v2 and FastAPI test dependencies")
class TestDay26EndToEndApiAndSemanticValidationPipeline(unittest.TestCase):
    """End-to-end API contract verification with FastAPI TestClient & InMemoryFakeSession (mocked DB)."""

    def test_api_accepts_all_six_formats_preserves_failures_and_isolates_unsupported(self) -> None:
        isolated_app = create_app()
        session = InMemoryFakeSession()

        async def _override_db():
            yield session

        isolated_app.dependency_overrides[get_db] = _override_db

        with TestClient(isolated_app, raise_server_exceptions=False) as client:
            for idx, (src_type, raw_payload, exp_cat, exp_type) in enumerate(_valid_supported_samples(), start=1):
                env = _make_env(src_type, raw_payload, sensor_id=f"day26-api-{idx}")
                resp = client.post("/api/v1/events/ingest", json=env, headers={"X-Request-ID": f"day26-ok-{idx}"})
                self.assertEqual(resp.status_code, 201)
                body = resp.json()
                self.assertEqual(body["normalization_status"], "normalized")
                self.assertIsNotNone(body["event_id"])
                self.assertNotEqual(body["event_id"], body["ingestion_id"])

                det = client.get(f"/api/v1/events/normalized/{body['event_id']}")
                self.assertEqual(det.status_code, 200)
                det_json = det.json()
                self.assertEqual(det_json["source_type"], src_type)
                self.assertEqual(det_json["event_category"], exp_cat)
                self.assertEqual(det_json["event_type"], exp_type)
                self.assertEqual(det_json["metadata"]["raw_hash"], env["raw_hash"])

            # Unsupported sources persisted raw and classified unsupported
            for unsup_src in ("auditd", "osquery"):
                env_u = _make_env(unsup_src, json.dumps({"msg": "deferred"}))
                r_u = client.post("/api/v1/events/ingest", json=env_u)
                self.assertEqual(r_u.status_code, 201)
                self.assertEqual(r_u.json()["normalization_status"], "unsupported")
                self.assertIsNone(r_u.json()["event_id"])
                self.assertEqual(session.rows[-1].raw_payload, env_u["raw_payload"])

            # Unsupported Zeek TSV paths stay unsupported without destroying raw evidence
            for unsup_path in ("x509", "pe", "dhcp", "smb_files"):
                raw_u = f"#separator \\x09\n#path\t{unsup_path}\n#fields\tts\tuid\n1796065195.0\tUZ1"
                env_zu = _make_env("zeek", raw_u)
                r_zu = client.post("/api/v1/events/ingest", json=env_zu)
                self.assertEqual(r_zu.status_code, 201)
                self.assertEqual(r_zu.json()["normalization_status"], "unsupported")
                self.assertIsNone(r_zu.json()["event_id"])
                self.assertEqual(session.rows[-1].raw_hash, compute_raw_hash(raw_u))

            # Unsupported 'custom' source rejected at ingestion validation boundary (422)
            r_custom = client.post(
                "/api/v1/events/ingest",
                json=_make_env("custom", json.dumps({"raw": "unsupported"})),
            )
            self.assertEqual(r_custom.status_code, 422)

    def test_normalization_service_with_semantic_validator_gates_contradictions(self) -> None:
        async def _run() -> None:
            session = InMemoryFakeSession()
            ing_svc = IngestionService()
            # Future event timestamp (> ingest_time + 5 min) flagged by SemanticEventValidator
            semantic_norm = NormalizationService(validator=SemanticEventValidator())

            future_dns = "\n".join(
                [
                    r"#separator \x09",
                    "#path\tdns",
                    "#fields\tts\tuid\tid.orig_h\tid.resp_h\tproto\tquery",
                    "1796090000.0\tCFutureDns\t192.0.2.1\t198.51.100.53\tudp\tfuture.example.invalid",
                ]
            )
            env = _make_env("zeek", future_dns)
            resp = await ing_svc.ingest_envelope(
                session, env, normalization_service=semantic_norm
            )
            self.assertEqual(resp.normalization_status, "normalized_with_warnings")
            self.assertIsNotNone(resp.event_id)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
