"""
AutoSOC Day 32 — Phase 2 Week 5: Parsing and Normalization Regression Suite

Validates:
  1. Stateless deterministic parser behavior across Sysmon, Zeek, Suricata, and Auth.
  2. Zeek TSV & JSON explicit log_type extraction, isolation, reserved column guards,
     and bounded integer parsing.
  3. Suricata event_category / event_type / severity mapping and protocol-scoped domain isolation.
  4. Sysmon EventID coverage (including EventID 12 create vs delete), filtered IDs (4, 16),
     bounded EventID digits, XXE rejection, and XML entity control-char sanitization.
  5. Authentication syslog outcomes, auth_format preservation, and Windows EventLog isolation.
  6. Pipeline versioning (metadata.pipeline_version == '0.2.0'), required fields, bounded JSON/metadata
     limits, and Stage 4 validation disposition separation (accepted vs rejected vs unsupported).

Note on test isolation:
  Service persistence checks use the mocked/in-memory `InMemoryDay7Session` DB double.
  Parser, normalizer, and validation tests run deterministically in-memory without live DB/Kafka.
"""

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
from uuid import uuid4

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.events.normalizer import DeterministicEventNormalizer, PIPELINE_VERSION
from app.events.normalization_service import NormalizationService
from app.events.parser import DeterministicSourceParser, SUPPORTED_PARSER_SOURCES
from app.events.protocols import (
    EventNormalizerProtocol,
    EventValidatorProtocol,
    SourceParserProtocol,
)
from app.events.repository import persist_raw_envelope
from app.events.schemas import (
    EventCategoryEnum,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    ProtocolEnum,
    SourceTypeEnum,
)
from app.events.validation import (
    MAX_JSON_NODES,
    MAX_METADATA_BYTES,
    MAX_METADATA_DEPTH,
    MAX_METADATA_NODES,
    IngestionDisposition,
    SemanticEventValidator,
    ValidationErrorCategory,
    validate_event_metadata,
    validate_ingestion_envelope,
    validate_normalized_event_semantics,
)
from tests.test_normalization_foundation import InMemoryDay7Session


def _sha256_prefixed(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _recent_utc(seconds_ago: int = 5) -> str:
    dt = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _make_envelope(
    source_type: str,
    raw_payload: str,
    *,
    ingestion_id: str | None = None,
    sensor_id: str = "sensor-week5-01",
    ingest_time: str | None = None,
) -> dict:
    return {
        "ingestion_id": ingestion_id or str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": ingest_time or _recent_utc(3),
        "raw_hash": _sha256_prefixed(raw_payload),
        "raw_payload": raw_payload,
    }


class TestStatelessParserAndProtocolContracts:
    def test_stateless_parser_no_cross_call_state_or_mutation(self) -> None:
        parser = DeterministicSourceParser()
        assert isinstance(parser, SourceParserProtocol)
        assert isinstance(DeterministicEventNormalizer(parser=parser), EventNormalizerProtocol)
        assert isinstance(SemanticEventValidator(), EventValidatorProtocol)
        assert SUPPORTED_PARSER_SOURCES == frozenset(
            {"suricata", "sysmon", "zeek", "auth", "windows_event_log"}
        )

        valid_auth = (
            "2026-12-01T10:00:00Z ssh-edge-01 sshd[101]: "
            "Accepted publickey for ops from 192.0.2.40 port 51234 ssh2"
        )
        ok_before, parsed_before, err_before = parser.parse(valid_auth, "auth")
        assert ok_before is True and err_before is None and parsed_before is not None

        # Interleave malformed and unsupported payloads across all 4 source families
        assert parser.parse("{broken-json", "suricata")[0] is False
        assert parser.parse("<Event><System></System></Event>", "sysmon")[0] is False
        assert parser.parse("#fields\tts\n-1", "zeek")[0] is False
        assert parser.parse("{}", "windows_event_log")[0] is False

        ok_after, parsed_after, err_after = parser.parse(valid_auth, "auth")
        assert ok_after is True and err_after is None
        assert parsed_after == parsed_before


class TestZeekParsingIsolationAndMappings:
    def test_zeek_json_populates_log_type_across_supported_log_families(self) -> None:
        normalizer = DeterministicEventNormalizer()
        ts = 1796057400.25

        cases = [
            (
                {"ts": ts, "uid": "CConnJson1", "id.orig_h": "192.0.2.10", "id.resp_h": "198.51.100.10", "proto": "tcp", "conn_state": "SF"},
                "conn",
                EventCategoryEnum.NETWORK,
                "network.connection",
                1,
                None,
            ),
            (
                {"ts": ts, "uid": "CDnsJson1", "id.orig_h": "192.0.2.10", "id.resp_h": "198.51.100.53", "proto": "udp", "query": "API.EXAMPLE.INVALID."},
                "dns",
                EventCategoryEnum.NETWORK,
                "network.dns",
                1,
                "api.example.invalid",
            ),
            (
                {"ts": ts, "uid": "CHttpJson1", "id.orig_h": "192.0.2.10", "id.resp_h": "93.184.216.34", "proto": "tcp", "method": "GET", "uri": "/index.html", "host": "APP.EXAMPLE.ORG"},
                "http",
                EventCategoryEnum.NETWORK,
                "network.http",
                1,
                "app.example.org",
            ),
            (
                {"ts": ts, "uid": "CSslJson1", "id.orig_h": "192.0.2.10", "id.resp_h": "93.184.216.34", "proto": "tcp", "server_name": "TLS.EXAMPLE.ORG"},
                "ssl",
                EventCategoryEnum.NETWORK,
                "network.connection",
                1,
                "tls.example.org",
            ),
            (
                {"ts": ts, "uid": "CFileJson1", "fuid": "F123", "mime_type": "application/octet-stream", "sha256": "a" * 64},
                "files",
                EventCategoryEnum.FILE,
                "file.create",
                1,
                None,
            ),
            (
                {"ts": ts, "uid": "CWeirdJson1", "id.orig_h": "192.0.2.10", "id.resp_h": "198.51.100.10", "name": "TCP_rexmit", "notice": False},
                "weird",
                EventCategoryEnum.NETWORK,
                "network.alert",
                2,
                None,
            ),
            (
                {"ts": ts, "uid": "CNoticeJson1", "note": "Scan::Port_Scan", "severity": "Critical"},
                "notice",
                EventCategoryEnum.ALERT,
                "alert.ids",
                4,
                None,
            ),
        ]

        for payload_obj, exp_log_type, exp_cat, exp_type, exp_sev, exp_domain in cases:
            raw = json.dumps(payload_obj)
            res = normalizer.normalize_envelope(_make_envelope("zeek", raw))
            assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
            ev = res.event
            assert ev is not None
            assert ev.event_category == exp_cat
            assert ev.event_type == exp_type
            assert ev.severity == exp_sev
            assert ev.domain == exp_domain
            assert ev.metadata["pipeline_version"] == PIPELINE_VERSION
            assert ev.metadata["source_fields"]["log_type"] == exp_log_type
            assert ev.metadata["source_fields"]["log_format"] == "zeek_json"

    def test_zeek_json_rejects_conflicting_or_malformed_log_type_metadata(self) -> None:
        parser = DeterministicSourceParser()
        normalizer = DeterministicEventNormalizer(parser=parser)

        for bad_obj in (
            {"ts": 1796057400.0, "_path": "dns", "log_type": "conn", "query": "example.invalid"},
            {"ts": 1796057400.0, "_path": 123, "query": "example.invalid"},
            {"ts": 1796057400.0, "log_type": "dns\x07", "query": "example.invalid"},
            {"ts": 1796057400.0, "log_type": "dns", "log_format": "zeek_tsv", "query": "example.invalid"},
        ):
            raw = json.dumps(bad_obj)
            ok, _, err = parser.parse(raw, "zeek")
            assert ok is False and err is not None
            res = normalizer.normalize_envelope(_make_envelope("zeek", raw))
            assert res.normalization_status == NormalizationStatusEnum.FAILED
            assert res.event is None
            assert res.errors[0].category == ValidationErrorCategory.MALFORMED_PAYLOAD

    def test_zeek_tsv_rejects_reserved_columns_and_oversized_ints(self) -> None:
        parser = DeterministicSourceParser()
        normalizer = DeterministicEventNormalizer(parser=parser)

        for reserved_col in ("log_type", "log_format", "_path"):
            spoofed_tsv = "\n".join(
                [
                    r"#separator \x09",
                    "#path\tconn",
                    f"#fields\tts\tuid\tid.orig_h\tproto\tconn_state\t{reserved_col}",
                    "1796057400.0\tC1\t10.0.0.1\ttcp\tSF\tdns",
                ]
            )
            ok, _, err = parser.parse(spoofed_tsv, "zeek")
            assert ok is False and err and reserved_col in err
            res = normalizer.normalize_envelope(_make_envelope("zeek", spoofed_tsv))
            assert res.normalization_status == NormalizationStatusEnum.FAILED
            assert res.errors[0].category == ValidationErrorCategory.MALFORMED_PAYLOAD

        # Exceeds CPython's 4300-digit int conversion threshold -> rejected cleanly, no ValueError crash
        huge_int_tsv = "\n".join(
            [
                r"#separator \x09",
                "#path\tconn",
                "#fields\tts\tuid\tid.orig_h\tproto\torig_bytes",
                "#types\ttime\tstring\taddr\tenum\tcount",
                f"1796057400.0\tCHuge\t10.0.0.1\ttcp\t{'9' * 4500}",
            ]
        )
        ok_int, _, _ = parser.parse(huge_int_tsv, "zeek")
        assert ok_int is False
        res_int = normalizer.normalize_envelope(_make_envelope("zeek", huge_int_tsv))
        assert res_int.normalization_status == NormalizationStatusEnum.FAILED
        assert res_int.errors[0].category == ValidationErrorCategory.MALFORMED_PAYLOAD


class TestSuricataAndSysmonMappings:
    @pytest.mark.parametrize(
        "suri_type,exp_cat,exp_etype,extra,exp_sev,exp_domain",
        [
            ("alert", EventCategoryEnum.ALERT, "alert.ids", {"alert": {"severity": 1}, "tls": {"sni": "C2.EXAMPLE.INVALID"}}, 5, "c2.example.invalid"),
            ("flow", EventCategoryEnum.NETWORK, "network.connection", {"dns": {"rrname": "ignored.flow.invalid"}}, 1, None),
            ("dns", EventCategoryEnum.NETWORK, "network.dns", {"dns": {"rrname": "Q.EXAMPLE.INVALID."}, "http": {"hostname": "wrong.invalid"}}, 1, "q.example.invalid"),
            ("http", EventCategoryEnum.NETWORK, "network.http", {"dns": {"rrname": "wrong.invalid"}, "http": {"hostname": "HTTP.EXAMPLE.INVALID"}}, 1, "http.example.invalid"),
            ("tls", EventCategoryEnum.NETWORK, "network.connection", {"http": {"hostname": "wrong.invalid"}, "tls": {"sni": "TLS.EXAMPLE.INVALID."}}, 1, "tls.example.invalid"),
            ("fileinfo", EventCategoryEnum.FILE, "file.create", {"fileinfo": {"sha256": "b" * 64}}, 1, None),
            ("anomaly", EventCategoryEnum.ALERT, "alert.anomaly", {}, 1, None),
            ("netflow", EventCategoryEnum.NETWORK, "network.connection", {}, 1, None),
        ],
    )
    def test_suricata_event_mappings_and_domain_scoping(
        self,
        suri_type: str,
        exp_cat: EventCategoryEnum,
        exp_etype: str,
        extra: dict,
        exp_sev: int,
        exp_domain: str | None,
    ) -> None:
        normalizer = DeterministicEventNormalizer()
        payload = {
            "timestamp": "2026-12-01T12:00:00.000Z",
            "event_type": suri_type,
            "host": "suricata-edge-01",
            "src_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "proto": "TCP",
            **extra,
        }
        res = normalizer.normalize_envelope(_make_envelope("suricata", json.dumps(payload)))
        assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
        ev = res.event
        assert ev is not None
        assert ev.event_category == exp_cat
        assert ev.event_type == exp_etype
        assert ev.severity == exp_sev
        assert ev.domain == exp_domain
        assert ev.metadata["pipeline_version"] == PIPELINE_VERSION

    @pytest.mark.parametrize(
        "event_id,extra_data,exp_cat,exp_etype,exp_sev",
        [
            ("1", "<Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data>", EventCategoryEnum.PROCESS, "process.create", 1),
            ("2", "<Data Name='TargetFilename'>C:\\Temp\\a.txt</Data>", EventCategoryEnum.FILE, "file.modify", 1),
            ("3", "<Data Name='DestinationIp'>198.51.100.4</Data>", EventCategoryEnum.NETWORK, "network.connection", 2),
            ("5", "<Data Name='Image'>C:\\Windows\\notepad.exe</Data>", EventCategoryEnum.PROCESS, "process.terminate", 1),
            ("8", "<Data Name='TargetImage'>C:\\Windows\\explorer.exe</Data>", EventCategoryEnum.PROCESS, "process.inject", 3),
            ("11", "<Data Name='TargetFilename'>C:\\Temp\\drop.exe</Data>", EventCategoryEnum.FILE, "file.create", 1),
            ("12", "<Data Name='EventType'>CreateKey</Data><Data Name='TargetObject'>HKLM\\Software\\Test</Data>", EventCategoryEnum.REGISTRY, "registry.create", 1),
            ("12", "<Data Name='EventType'>DeleteKey</Data><Data Name='TargetObject'>HKLM\\Software\\Test</Data>", EventCategoryEnum.REGISTRY, "registry.delete", 1),
            ("13", "<Data Name='TargetObject'>HKLM\\Software\\Run\\App</Data>", EventCategoryEnum.REGISTRY, "registry.modify", 2),
            ("22", "<Data Name='QueryName'>beacon.example.invalid</Data>", EventCategoryEnum.NETWORK, "network.dns", 1),
            ("23", "<Data Name='TargetFilename'>C:\\Temp\\del.exe</Data>", EventCategoryEnum.FILE, "file.delete", 1),
            ("25", "<Data Name='Image'>C:\\Temp\\hollow.exe</Data>", EventCategoryEnum.PROCESS, "process.inject", 3),
        ],
    )
    def test_sysmon_event_id_mappings(
        self,
        event_id: str,
        extra_data: str,
        exp_cat: EventCategoryEnum,
        exp_etype: str,
        exp_sev: int,
    ) -> None:
        normalizer = DeterministicEventNormalizer()
        xml = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            f"<System><EventID>{event_id}</EventID>"
            "<EventRecordID>42</EventRecordID>"
            "<TimeCreated SystemTime='2026-12-01T12:00:00Z'/>"
            "<Computer>win-endpoint-01</Computer></System>"
            f"<EventData>{extra_data}</EventData>"
            "</Event>"
        )
        res = normalizer.normalize_envelope(_make_envelope("sysmon", xml))
        assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
        ev = res.event
        assert ev is not None
        assert ev.event_category == exp_cat
        assert ev.event_type == exp_etype
        assert ev.severity == exp_sev
        assert ev.metadata["pipeline_version"] == PIPELINE_VERSION

    def test_sysmon_oversized_event_id_rejected_and_filtered_event_ids_unsupported(self) -> None:
        normalizer = DeterministicEventNormalizer()

        oversized_id_xml = (
            f"<Event><System><EventID>{'9' * 4500}</EventID>"
            "<TimeCreated SystemTime='2026-12-01T12:00:00Z'/></System></Event>"
        )
        res_big = normalizer.normalize_envelope(_make_envelope("sysmon", oversized_id_xml))
        assert res_big.normalization_status == NormalizationStatusEnum.FAILED
        assert res_big.errors[0].category == ValidationErrorCategory.MALFORMED_PAYLOAD

        for filtered_id in ("4", "16"):
            filtered_xml = (
                f"<Event><System><EventID>{filtered_id}</EventID>"
                "<TimeCreated SystemTime='2026-12-01T12:00:00Z'/>"
                "<Computer>win-01</Computer></System></Event>"
            )
            res_filt = normalizer.normalize_envelope(_make_envelope("sysmon", filtered_xml))
            assert res_filt.normalization_status == NormalizationStatusEnum.UNSUPPORTED
            assert res_filt.event is None
            assert res_filt.errors[0].category == ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE

        unknown_id_xml = (
            "<Event><System><EventID>99</EventID>"
            "<TimeCreated SystemTime='2026-12-01T12:00:00Z'/>"
            "<Computer>win-01</Computer></System></Event>"
        )
        res_unk = normalizer.normalize_envelope(_make_envelope("sysmon", unknown_id_xml))
        assert res_unk.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS
        assert res_unk.event is not None
        assert res_unk.event.event_category == EventCategoryEnum.UNKNOWN
        assert res_unk.event.event_type == "unknown"
        assert res_unk.event.metadata["source_fields"]["original_event_type"] == "sysmon_event_id_99"


class TestAuthFormatAndOutcomeMappings:
    @pytest.mark.parametrize(
        "message,exp_action,exp_outcome,exp_etype,exp_sev",
        [
            (
                "Accepted password for alice from 192.0.2.10 port 51234 ssh2",
                "accepted",
                "success",
                "auth.logon",
                1,
            ),
            (
                "pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)",
                "session_opened",
                "success",
                "auth.logon",
                1,
            ),
            (
                "Disconnected from user alice 192.0.2.10 port 51234",
                "disconnected",
                "logoff",
                "auth.logoff",
                1,
            ),
            (
                "pam_unix(sshd:session): session closed for user alice",
                "session_closed",
                "logoff",
                "auth.logoff",
                1,
            ),
            (
                "Failed password for bob from 198.51.100.20 port 44444 ssh2",
                "failed",
                "failure",
                "auth.failure",
                2,
            ),
            (
                "Invalid user scanner from 198.51.100.21 port 55555",
                "invalid_user",
                "failure",
                "auth.failure",
                2,
            ),
            (
                "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.22 user=mallory",
                "pam_auth_failure",
                "failure",
                "auth.failure",
                2,
            ),
        ],
    )
    def test_auth_all_sshd_pam_actions_outcomes_and_format(
        self,
        message: str,
        exp_action: str,
        exp_outcome: str,
        exp_etype: str,
        exp_sev: int,
    ) -> None:
        parser = DeterministicSourceParser()
        normalizer = DeterministicEventNormalizer(parser=parser)
        raw = f"2026-12-01T12:00:00Z bastion-auth-01 sshd[707]: {message}"

        ok, parsed, err = parser.parse(raw, "auth")
        assert ok is True and err is None and parsed is not None
        assert parsed["auth_format"] == "linux_sshd_syslog"
        assert parsed["action"] == exp_action
        assert parsed["outcome"] == exp_outcome

        res = normalizer.normalize_envelope(_make_envelope("auth", raw))
        assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
        ev = res.event
        assert isinstance(ev, NormalizedSecurityEvent)
        assert ev.source == SourceTypeEnum.AUTH
        assert ev.event_category == EventCategoryEnum.AUTH
        assert ev.event_type == exp_etype
        assert ev.severity == exp_sev
        assert ev.protocol == ProtocolEnum.SSH
        assert ev.process == "sshd"
        assert ev.metadata["pipeline_version"] == PIPELINE_VERSION
        assert ev.metadata["source_fields"]["auth_format"] == "linux_sshd_syslog"
        assert ev.metadata["source_fields"]["outcome"] == exp_outcome
        assert ev.metadata["source_fields"]["action"] == exp_action


class TestValidationHardeningDispositionsAndVersioning:
    def test_bounded_json_node_count_and_metadata_limits(self) -> None:
        normalizer = DeterministicEventNormalizer()

        wide_array = json.dumps({"timestamp": "2026-12-01T12:00:00Z", "event_type": "flow", "items": [1] * (MAX_JSON_NODES + 10)})
        env_wide = _make_envelope("suricata", wide_array)
        val_wide = validate_ingestion_envelope(env_wide)
        assert not val_wide.valid
        assert val_wide.disposition == IngestionDisposition.REJECTED
        assert val_wide.errors[0].category == ValidationErrorCategory.MALFORMED_PAYLOAD
        assert "node count" in val_wide.errors[0].message.lower()
        assert normalizer.normalize_envelope(env_wide).normalization_status == NormalizationStatusEnum.FAILED

        many_items_meta = {
            "ingest_time": _recent_utc(),
            "pipeline_version": PIPELINE_VERSION,
            "raw_hash": _sha256_prefixed("x"),
            "source_fields": {"arr": list(range(MAX_METADATA_NODES + 5))},
        }
        node_issues = validate_event_metadata(many_items_meta)
        assert any(i.category == ValidationErrorCategory.INVALID_METADATA for i in node_issues)

        deep_meta: dict = {"leaf": 1}
        for _ in range(MAX_METADATA_DEPTH + 1):
            deep_meta = {"nested": deep_meta}
        depth_issues = validate_event_metadata(
            {
                "ingest_time": _recent_utc(),
                "pipeline_version": PIPELINE_VERSION,
                "raw_hash": _sha256_prefixed("x"),
                "source_fields": deep_meta,
            }
        )
        assert any("depth" in i.message for i in depth_issues)

        oversized_meta = {
            "ingest_time": _recent_utc(),
            "pipeline_version": PIPELINE_VERSION,
            "raw_hash": _sha256_prefixed("x"),
            "source_fields": {"blob": "x" * MAX_METADATA_BYTES},
        }
        size_issues = validate_event_metadata(oversized_meta)
        assert any(str(MAX_METADATA_BYTES) in i.message for i in size_issues)

    def test_service_dispositions_separate_accepted_rejected_and_unsupported_mocked_db(self) -> None:
        """Uses mocked InMemoryDay7Session DB double (not live PostgreSQL)."""
        async def _run() -> None:
            session = InMemoryDay7Session()
            svc = NormalizationService(validator=SemanticEventValidator())

            async def _persist_raw(source_type: str, raw_payload: str, *, status: str = "accepted"):
                env = _make_envelope(source_type, raw_payload)
                val = validate_ingestion_envelope(env)
                assert val.valid and val.envelope is not None
                return await persist_raw_envelope(session, val.envelope, processing_status=status)

            # 1. Accepted event persists with event_id and pipeline_version
            ok_payload = json.dumps(
                {
                    "timestamp": _recent_utc(2),
                    "event_type": "flow",
                    "host": "edge-01",
                    "src_ip": "192.0.2.10",
                    "dest_ip": "198.51.100.10",
                    "src_port": 51000,
                    "dest_port": 443,
                    "proto": "tcp",
                }
            )
            raw_ok = await _persist_raw("suricata", ok_payload)
            rec_ok = await svc.normalize_and_persist(session, raw_ok)
            assert rec_ok.normalization_status == NormalizationStatusEnum.NORMALIZED.value
            assert rec_ok.event_id is not None
            assert rec_ok.event_metadata["pipeline_version"] == PIPELINE_VERSION

            # 2. Unsupported event (auditd) stays UNSUPPORTED with event_id=None
            raw_unsup = await _persist_raw("auditd", "type=USER_AUTH msg=audit(1796050800.000:10): pid=1")
            rec_unsup = await svc.normalize_and_persist(session, raw_unsup)
            assert rec_unsup.normalization_status == NormalizationStatusEnum.UNSUPPORTED.value
            assert rec_unsup.event_id is None
            assert rec_unsup.event_category is None

            # 3. Malformed supported payload (auth with Windows XML) stays FAILED (not UNSUPPORTED)
            win_xml = "<Event><System><EventID>4625</EventID><TimeCreated SystemTime='2026-12-01T12:00:00Z'/></System></Event>"
            raw_bad_auth = await _persist_raw("auth", win_xml)
            rec_bad_auth = await svc.normalize_and_persist(session, raw_bad_auth)
            assert rec_bad_auth.normalization_status == NormalizationStatusEnum.FAILED.value
            assert rec_bad_auth.event_id is None

            # 4. Contradictory event rejected by SemanticEventValidator never receives an accepted event_id
            class _StubBadParser:
                def parse(self, raw_payload: str, source_type: str):
                    return True, {"dummy": True}, None

            class _StubContradictoryNormalizer:
                def normalize(self, parsed_event: dict, ingestion_envelope: dict) -> dict:
                    return {
                        "event_id": str(uuid4()),
                        "ingestion_id": ingestion_envelope["ingestion_id"],
                        "timestamp": "2026-12-01T12:00:00.000Z",
                        "source": "suricata",
                        "event_category": "auth",
                        "event_type": "auth.failure",
                        "host": "edge-01",
                        "severity": 2,
                        "raw_event": ingestion_envelope["raw_payload"],
                        "metadata": {
                            "ingest_time": ingestion_envelope["ingest_time"],
                            "pipeline_version": PIPELINE_VERSION,
                            "raw_hash": ingestion_envelope["raw_hash"],
                            "source_fields": {},
                            "tags": [],
                        },
                    }

            stub_svc = NormalizationService(
                parser=_StubBadParser(),
                normalizer=_StubContradictoryNormalizer(),
                validator=SemanticEventValidator(),
            )
            raw_contradiction = await _persist_raw("suricata", ok_payload)
            rec_rejected = await stub_svc.normalize_and_persist(session, raw_contradiction)
            assert rec_rejected.normalization_status == NormalizationStatusEnum.FAILED.value
            assert rec_rejected.event_id is None
            assert any("Contradictory source" in e for e in rec_rejected.normalization_errors)

        asyncio.run(_run())
