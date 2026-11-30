"""
AutoSOC Day 25 Tests - Zeek dns.log TSV Contract & Backend Integration Readiness
==============================================================================
Focused integration, contract, compatibility, safety, and regression tests:
  1. ZEEK_DNS_TSV_CONTRACT & Kafka routing/DLQ compatibility (autosoc.raw.zeek,
     autosoc.errors.parse, autosoc.errors.validation, autosoc.unsupported)
  2. Parser-to-normalizer compatibility against the existing NormalizedSecurityEvent
     and SQLAlchemy NormalizedEvent persistence models (matching Day 24 TSV conventions)
  3. HTTP ingestion & retrieval API serialization (POST /api/v1/events/ingest,
     GET /api/v1/events/ingested, GET /api/v1/events/normalized/{event_id}),
     duplicate raw_hash flagging, and 409 duplicate ingestion_id conflict
  4. Raw payload & SHA-256 provenance preservation (including current baseline behavior
     while Pranjal's Day 25 DNS TSV parser is pending)
  5. Safe failure isolation on malformed DNS records without payload/secret leakage
  6. Unsupported Zeek paths (#path http/ssl/files/weird/notice) isolation
  7. Zero regression for existing Zeek conn.log TSV, Zeek JSON, and auth ingestion
"""

import asyncio
import json
from typing import Any, Dict, Optional, Tuple
from uuid import uuid4

from fastapi.testclient import TestClient

from main import create_app
from app.db.session import get_db
from app.events.api_schemas import (
    EventIngestionResponse,
    IngestedEventSummary,
    NormalizedEventResponse,
)
from app.events.ingestion_service import IngestionService
from app.events.kafka_contract import (
    ZEEK_CONN_TSV_CONTRACT,
    ZEEK_DNS_TSV_CONTRACT,
    FailureDisposition,
    KafkaTopic,
    PipelineFailureStage,
    build_kafka_message_key,
    resolve_failure_route,
    resolve_raw_topic,
)
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope
from app.events.normalization_service import NormalizationService
from app.events.normalizer import DeterministicEventNormalizer
from app.events.schemas import (
    EventCategoryEnum,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    ProtocolEnum,
    SourceTypeEnum,
)
from app.events.validation import (
    MAX_RAW_PAYLOAD_BYTES,
    IngestionDisposition,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_ingestion_envelope,
)
from tests.test_event_ingestion import InMemoryFakeSession, _valid_envelope_payload

_SAMPLE_ZEEK_DNS_TSV = "\n".join(
    [
        r"#separator \x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#open\t2026-11-30-18-00-00",
        "#path\tdns",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\trtt\tquery\tqclass\tqclass_name\tqtype\tqtype_name\trcode\trcode_name\tAA\tTC\tRD\tRA\tZ\tanswers\tTTLs\trejected",
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tinterval\tstring\tcount\tstring\tcount\tstring\tcount\tstring\tbool\tbool\tbool\tbool\tcount\tvector[string]\tvector[interval]\tbool",
        "1796061600.125000\tCDnsDay2501\t192.0.2.55\t53214\t198.51.100.53\t53\tudp\t41234\t0.012500\tMAL.EXAMPLE.INVALID.\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t198.51.100.77,198.51.100.78\t300.000000,60.000000\tF",
        "#close\t2026-11-30-18-01-00",
    ]
)

_REORDERED_UNSET_DNS_TSV = "\n".join(
    [
        r"#separator \x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tdns",
        "#fields\tquery\tqtype_name\tanswers\tTTLs\tproto\tid.resp_p\tid.resp_h\tid.orig_p\tid.orig_h\tuid\tts\trcode_name\ttrans_id",
        "#types\tstring\tstring\tvector[string]\tvector[interval]\tenum\tport\taddr\tport\taddr\tstring\ttime\tstring\tcount",
        "nx.example.invalid\tAAAA\t-\t-\tudp\t53\t198.51.100.53\t54001\t2001:db8::55\t-\t1796061605.500000\tNXDOMAIN\t9912",
    ]
)


def _contract_parsed_dns_dict() -> Dict[str, Any]:
    """Representative parser output dict matching Pranjal's Day 24/25 Zeek TSV parser contract."""
    return {
        "log_type": "dns",
        "log_format": "zeek_tsv",
        "ts": 1796061600.125,
        "uid": "CDnsDay2501",
        "id.orig_h": "192.0.2.55",
        "id.orig_p": 53214,
        "id.resp_h": "198.51.100.53",
        "id.resp_p": 53,
        "proto": "udp",
        "trans_id": 41234,
        "rtt": 0.0125,
        "query": "MAL.EXAMPLE.INVALID.",
        "qclass": 1,
        "qclass_name": "C_INTERNET",
        "qtype": 1,
        "qtype_name": "A",
        "rcode": 0,
        "rcode_name": "NOERROR",
        "AA": False,
        "TC": False,
        "RD": True,
        "RA": True,
        "Z": 0,
        "answers": ["198.51.100.77", "198.51.100.78"],
        "TTLs": [300.0, 60.0],
        "rejected": False,
    }


class _ContractCompliantDnsParserDouble:
    """Test double simulating Pranjal's expected Zeek dns.log parser output over the contract."""

    def __init__(self, parsed_override: Optional[Dict[str, Any]] = None) -> None:
        self._parsed_override = parsed_override

    def parse(
        self, raw_payload: str, source_type: str
    ) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
        if source_type != "zeek":
            return False, None, "Unsupported source_type"
        if "#path\tdns" not in raw_payload and "#path;dns" not in raw_payload:
            return False, None, "Unsupported Zeek TSV log type"
        data = dict(self._parsed_override or _contract_parsed_dns_dict())
        return True, data, None


def test_zeek_dns_tsv_contract_and_kafka_routing_compatibility():
    assert ZEEK_DNS_TSV_CONTRACT["source_type"] == "zeek"
    assert ZEEK_DNS_TSV_CONTRACT["kafka_topic"] == KafkaTopic.RAW_ZEEK.value
    assert ZEEK_DNS_TSV_CONTRACT["log_path"] == "dns"
    assert ZEEK_DNS_TSV_CONTRACT["format"] == "zeek_dns_tsv"
    assert ZEEK_DNS_TSV_CONTRACT["column_ordering"] == "header_driven"
    assert "zeek_dns_tsv" in ZEEK_DNS_TSV_CONTRACT["accepted_formats"]
    assert "zeek_conn_tsv" in ZEEK_DNS_TSV_CONTRACT["accepted_formats"]
    assert "zeek_json" in ZEEK_DNS_TSV_CONTRACT["accepted_formats"]
    assert ZEEK_DNS_TSV_CONTRACT["normalized_mapping"]["event_category"] == "network"
    assert ZEEK_DNS_TSV_CONTRACT["normalized_mapping"]["event_type"] == "network.dns"
    assert ZEEK_DNS_TSV_CONTRACT["normalized_mapping"]["severity"] == 1
    assert set(ZEEK_DNS_TSV_CONTRACT["directives"]) >= {
        "#separator",
        "#set_separator",
        "#empty_field",
        "#unset_field",
        "#path",
        "#fields",
        "#types",
    }

    # Verify conn.log contract remains backward-compatible and unchanged
    assert ZEEK_CONN_TSV_CONTRACT["normalized_mapping"]["event_type"] == "network.connection"
    assert ZEEK_CONN_TSV_CONTRACT["default_log_path"] == "conn"

    # Kafka routing contracts
    assert resolve_raw_topic("zeek") == KafkaTopic.RAW_ZEEK
    assert (
        build_kafka_message_key(
            sensor_id="zeek-dns-01",
            source_type="zeek",
            raw_hash=compute_raw_hash(_SAMPLE_ZEEK_DNS_TSV),
        )
        == "zeek:zeek-dns-01"
    )

    dlq_parse = resolve_failure_route(
        stage=PipelineFailureStage.PARSE,
        error_category="malformed_payload",
        error_summary="Zeek dns TSV failed against https://user:dns_secret_pw@siem.local/api",
        raw_payload=_SAMPLE_ZEEK_DNS_TSV,
        source_type="zeek",
        sensor_id="zeek-dns-01",
        ingestion_id="11111111-1111-4111-8111-111111111111",
        ingest_time="2026-11-30T18:05:00Z",
        correlation_id="day25-dns-trace",
        source_topic=KafkaTopic.RAW_ZEEK.value,
        retryable=False,
    )
    assert dlq_parse.target_topic == KafkaTopic.ERRORS_PARSE
    assert dlq_parse.failure_disposition == FailureDisposition.TERMINAL
    assert dlq_parse.raw_payload == _SAMPLE_ZEEK_DNS_TSV
    assert "dns_secret_pw" not in dlq_parse.error_summary

    dlq_val = resolve_failure_route(
        stage=PipelineFailureStage.VALIDATION,
        error_category="invalid_timestamp",
        error_summary="Invalid Zeek DNS epoch timestamp",
        raw_payload=_REORDERED_UNSET_DNS_TSV,
        source_type="zeek",
        sensor_id="zeek-dns-01",
    )
    assert dlq_val.target_topic == KafkaTopic.ERRORS_VALIDATION
    assert resolve_failure_route(
        stage=PipelineFailureStage.UNSUPPORTED,
        error_category="unsupported_source_type",
        error_summary="Unsupported Zeek log path",
        raw_payload="#path\thttp\n",
        source_type="zeek",
    ).target_topic == KafkaTopic.UNSUPPORTED


def test_zeek_dns_parser_output_matches_normalizer_and_persistence_model():
    normalizer = DeterministicEventNormalizer()
    raw_hash = compute_raw_hash(_SAMPLE_ZEEK_DNS_TSV)
    envelope_dict = _valid_envelope_payload(
        ingestion_id="22222222-2222-4222-8222-222222222222",
        source_type="zeek",
        sensor_id="zeek-dns-edge-01",
        ingest_time="2026-11-30T17:00:00.000Z",
        raw_hash=raw_hash,
        raw_payload=_SAMPLE_ZEEK_DNS_TSV,
    )

    normalized_dict = normalizer.normalize(_contract_parsed_dns_dict(), envelope_dict)
    event = NormalizedSecurityEvent(**normalized_dict)
    assert event.source == SourceTypeEnum.ZEEK
    assert event.event_category == EventCategoryEnum.NETWORK
    assert event.event_type == "network.dns"
    assert event.severity == 1
    assert event.host == "zeek-dns-edge-01"
    assert event.timestamp == "2026-11-30T18:00:00.125Z"
    assert event.domain == "mal.example.invalid"
    assert event.source_ip == "192.0.2.55"
    assert event.source_port == 53214
    assert event.destination_ip == "198.51.100.53"
    assert event.destination_port == 53
    assert event.protocol == ProtocolEnum.UDP
    assert event.raw_event == _SAMPLE_ZEEK_DNS_TSV

    meta = event.metadata
    assert meta["source_event_id"] == "CDnsDay2501"
    assert meta["sensor_id"] == "zeek-dns-edge-01"
    assert meta["raw_hash"] == raw_hash
    src = meta["source_fields"]
    assert src["log_type"] == "dns"
    assert src["log_format"] == "zeek_tsv"
    assert src["trans_id"] == 41234
    assert src["rtt"] == 0.0125
    assert src["qclass"] == 1
    assert src["qclass_name"] == "C_INTERNET"
    assert src["qtype"] == 1
    assert src["qtype_name"] == "A"
    assert src["rcode"] == 0
    assert src["rcode_name"] == "NOERROR"
    assert src["AA"] is False
    assert src["TC"] is False
    assert src["RD"] is True
    assert src["RA"] is True
    assert src["Z"] == 0
    assert src["answers"] == ["198.51.100.77", "198.51.100.78"]
    assert src["TTLs"] == [300.0, 60.0]
    assert src["rejected"] is False

    # Verify unset fields (e.g., missing answers/TTLs/uid/rtt) do not invent defaults
    unset_dict = {
        "log_type": "dns",
        "log_format": "zeek_tsv",
        "ts": 1796061605.5,
        "uid": None,
        "id.orig_h": "2001:db8::55",
        "id.orig_p": 54001,
        "id.resp_h": "198.51.100.53",
        "id.resp_p": 53,
        "proto": "udp",
        "trans_id": 9912,
        "query": "nx.example.invalid",
        "qtype_name": "AAAA",
        "rcode_name": "NXDOMAIN",
        "answers": None,
        "TTLs": None,
    }
    unset_norm = normalizer.normalize(unset_dict, envelope_dict)
    unset_event = NormalizedSecurityEvent(**unset_norm)
    assert unset_event.metadata["source_event_id"] is None
    assert unset_event.metadata["source_fields"]["answers"] is None
    assert unset_event.metadata["source_fields"]["TTLs"] is None
    assert unset_event.source_ip == "2001:db8::55"
    assert unset_event.domain == "nx.example.invalid"

    # Confirm ORM columns can hold every field without schema redesign
    assert {"domain", "event_metadata", "source_type", "event_category", "event_type"}.issubset(
        set(NormalizedEvent.__table__.columns.keys())
    ) or hasattr(NormalizedEvent, "event_metadata")


def test_zeek_dns_tsv_ingestion_api_raw_evidence_and_duplicate_handling():
    # 1. Baseline ingestion preserves raw evidence verbatim (currently unsupported until Pranjal's parser lands)
    async def _run_baseline_preservation():
        ingestion_service = IngestionService()
        norm_service = NormalizationService()
        session = InMemoryFakeSession()

        env1 = _valid_envelope_payload(
            ingestion_id=str(uuid4()),
            source_type="zeek",
            sensor_id="zeek-dns-raw-01",
            ingest_time="2026-11-30T17:00:00Z",
            raw_payload=_SAMPLE_ZEEK_DNS_TSV.replace("\n", "\r\n"),
        )
        resp = await ingestion_service.ingest_envelope(
            session, env1, normalization_service=norm_service
        )
        assert isinstance(resp, EventIngestionResponse)
        assert resp.status == "accepted"
        assert resp.normalization_status == NormalizationStatusEnum.UNSUPPORTED.value
        assert resp.event_id is None
        assert len(session.rows) == 1
        assert session.rows[0].raw_payload == env1["raw_payload"]
        assert session.rows[0].raw_hash == compute_raw_hash(env1["raw_payload"])

    asyncio.run(_run_baseline_preservation())

    # 2. Full HTTP API cycle with contract-compliant parser double
    isolated_app = create_app()
    session = InMemoryFakeSession()

    async def _override_db():
        yield session

    from app.api.v1.endpoints.events import get_normalization_service

    contract_norm_service = NormalizationService(parser=_ContractCompliantDnsParserDouble())
    isolated_app.dependency_overrides[get_db] = _override_db
    isolated_app.dependency_overrides[get_normalization_service] = lambda: contract_norm_service

    payload1 = _valid_envelope_payload(
        ingestion_id="33333333-3333-4333-8333-333333333333",
        source_type="zeek",
        sensor_id="zeek-dns-api-01",
        ingest_time="2026-11-30T17:01:00Z",
        raw_payload=_SAMPLE_ZEEK_DNS_TSV,
    )
    payload_dup_hash = _valid_envelope_payload(
        ingestion_id="44444444-4444-4444-8444-444444444444",
        source_type="zeek",
        sensor_id="zeek-dns-api-01",
        ingest_time="2026-11-30T17:01:05Z",
        raw_payload=_SAMPLE_ZEEK_DNS_TSV,
    )

    with TestClient(isolated_app, raise_server_exceptions=False) as client:
        r201 = client.post(
            "/api/v1/events/ingest",
            json=payload1,
            headers={"X-Request-ID": "day25-dns-201"},
        )
        assert r201.status_code == 201
        assert r201.headers["X-Request-ID"] == "day25-dns-201"
        body = r201.json()
        assert body["source_type"] == "zeek"
        assert body["status"] == "accepted"
        assert body["normalization_status"] == "normalized"
        assert body["possible_duplicate"] is False
        event_id = body["event_id"]
        assert event_id is not None

        # Identical payload with new ingestion_id -> possible_duplicate=True
        r_dup = client.post(
            "/api/v1/events/ingest",
            json=payload_dup_hash,
            headers={"X-Request-ID": "day25-dns-dup"},
        )
        assert r_dup.status_code == 201
        assert r_dup.json()["possible_duplicate"] is True

        # Identical ingestion_id -> 409 Conflict
        r409 = client.post(
            "/api/v1/events/ingest",
            json=payload1,
            headers={"X-Request-ID": "day25-dns-409"},
        )
        assert r409.status_code == 409
        assert r409.headers["X-Request-ID"] == "day25-dns-409"

        # Bounded ingested summary check
        r_ing = client.get("/api/v1/events/ingested?limit=10")
        assert r_ing.status_code == 200
        assert r_ing.json()["count"] == 2
        IngestedEventSummary(**r_ing.json()["items"][0])

        # Detail retrieval check for DNS normalized representation & metadata
        r_det = client.get(f"/api/v1/events/normalized/{event_id}")
        assert r_det.status_code == 200
        detail = NormalizedEventResponse(**r_det.json())
        assert detail.source_type == SourceTypeEnum.ZEEK
        assert detail.event_category == "network"
        assert detail.event_type == "network.dns"
        assert detail.domain == "mal.example.invalid"
        assert detail.source_ip == "192.0.2.55"
        assert detail.destination_ip == "198.51.100.53"
        assert detail.destination_port == 53
        assert detail.protocol == "udp"
        assert detail.metadata["source_event_id"] == "CDnsDay2501"
        assert detail.metadata["source_fields"]["qtype_name"] == "A"
        assert detail.metadata["source_fields"]["rcode_name"] == "NOERROR"
        assert detail.metadata["source_fields"]["answers"] == ["198.51.100.77", "198.51.100.78"]
        assert detail.metadata["source_fields"]["TTLs"] == [300.0, 60.0]
        assert detail.metadata["source_fields"]["trans_id"] == 41234


def test_malformed_dns_records_fail_safely_without_leaking_payload_and_unsupported_paths_isolated():
    secret = "DNS_SENSITIVE_TOKEN_MUST_NOT_LEAK"
    # Unsafe NUL control character rejected at ingestion boundary without leaking payload
    bad_ctrl = f"#path\tdns\n#fields\tts\tquery\n1796061600.0\t{secret}\x00.example"
    val_ctrl = validate_ingestion_envelope(
        _valid_envelope_payload(
            ingestion_id="55555555-5555-4555-8555-555555555555",
            source_type="zeek",
            raw_payload=bad_ctrl,
        )
    )
    assert val_ctrl.valid is False
    assert val_ctrl.errors[0].category == ValidationErrorCategory.MALFORMED_PAYLOAD
    assert secret not in val_ctrl.errors[0].message

    # Oversized DNS payload rejected at HTTP ingestion without echoing payload secrets
    oversized = _SAMPLE_ZEEK_DNS_TSV + "\t" + secret + ("A" * (MAX_RAW_PAYLOAD_BYTES + 128))
    isolated_app = create_app()
    session = InMemoryFakeSession()

    async def _override_db():
        yield session

    isolated_app.dependency_overrides[get_db] = _override_db
    with TestClient(isolated_app, raise_server_exceptions=False) as client:
        r422 = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id="66666666-6666-4666-8666-666666666666",
                source_type="zeek",
                raw_payload=oversized,
            ),
        )
        assert r422.status_code == 422
        assert secret not in r422.text

    # Invalid timestamp in parsed DNS payload fails normalization safely without losing raw evidence
    async def _run_malformed_timestamp_and_unsupported_paths():
        bad_ts_parsed = _contract_parsed_dns_dict()
        bad_ts_parsed["ts"] = "not-a-timestamp"
        norm_bad_ts = NormalizationService(
            parser=_ContractCompliantDnsParserDouble(parsed_override=bad_ts_parsed)
        )
        ing_svc = IngestionService()
        raw_env = _valid_envelope_payload(
            ingestion_id=str(uuid4()),
            source_type="zeek",
            raw_payload=_SAMPLE_ZEEK_DNS_TSV,
        )
        r_bad = await ing_svc.ingest_envelope(
            session, raw_env, normalization_service=norm_bad_ts
        )
        assert r_bad.status == "accepted"
        assert r_bad.normalization_status == "failed"
        assert r_bad.event_id is None
        assert session.rows[-1].raw_payload == _SAMPLE_ZEEK_DNS_TSV

        # Unsupported Zeek paths (http, ssl, files, weird, notice) never enter DNS or conn parsing
        real_norm = NormalizationService()
        for unsup_path in ("http", "ssl", "files", "weird", "notice"):
            unsup_tsv = "\n".join(
                [
                    r"#separator \x09",
                    f"#path\t{unsup_path}",
                    "#fields\tts\tuid\tid.orig_h\tproto",
                    "1796061600.0\tCUnsup1\t192.0.2.1\ttcp",
                ]
            )
            r_unsup = await ing_svc.ingest_envelope(
                session,
                _valid_envelope_payload(
                    ingestion_id=str(uuid4()),
                    source_type="zeek",
                    raw_payload=unsup_tsv,
                ),
                normalization_service=real_norm,
            )
            assert r_unsup.normalization_status == "unsupported"
            assert r_unsup.event_id is None

    asyncio.run(_run_malformed_timestamp_and_unsupported_paths())


def test_regression_conn_log_zeek_json_and_auth_ingestion_unchanged():
    conn_tsv = "\n".join(
        [
            r"#separator \x09",
            "#set_separator\t,",
            "#empty_field\t(empty)",
            "#unset_field\t-",
            "#path\tconn",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\tconn_state",
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tstring",
            "1796061600.0\tCConnReg01\t192.0.2.15\t51234\t198.51.100.20\t443\ttcp\ttls\t0.25\tSF",
        ]
    )
    zeek_dns_json = json.dumps(
        {
            "ts": 1796061600.5,
            "uid": "CJsonDnsReg01",
            "id.orig_h": "192.0.2.55",
            "id.orig_p": 53000,
            "id.resp_h": "198.51.100.53",
            "id.resp_p": 53,
            "proto": "udp",
            "query": "reg.example.invalid",
            "qtype_name": "A",
        }
    )
    auth_syslog = "2026-11-30T18:15:00Z bastion-01 sshd[1234]: Accepted publickey for analyst from 192.0.2.88 port 50122 ssh2"

    normalizer = DeterministicEventNormalizer()

    res_conn = normalizer.normalize_envelope(
        _valid_envelope_payload(
            ingestion_id=str(uuid4()), source_type="zeek", raw_payload=conn_tsv
        )
    )
    assert res_conn.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert res_conn.event.event_type == "network.connection"
    assert res_conn.event.protocol == ProtocolEnum.TLS

    res_json = normalizer.normalize_envelope(
        _valid_envelope_payload(
            ingestion_id=str(uuid4()), source_type="zeek", raw_payload=zeek_dns_json
        )
    )
    assert res_json.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert res_json.event.event_type == "network.dns"
    assert res_json.event.domain == "reg.example.invalid"

    res_auth = normalizer.normalize_envelope(
        _valid_envelope_payload(
            ingestion_id=str(uuid4()), source_type="auth", raw_payload=auth_syslog
        )
    )
    assert res_auth.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert res_auth.event.event_type == "auth.logon"
    assert res_auth.event.user == "analyst"

    assert {"id", "ingestion_id", "source_type", "raw_hash", "raw_payload"}.issubset(
        set(RawEventEnvelope.__table__.columns.keys())
    )
    assert {"id", "event_id", "raw_envelope_id", "domain", "event_metadata"}.issubset(
        set(NormalizedEvent.__table__.columns.keys())
    ) or {"id", "event_id", "raw_envelope_id", "domain"}.issubset(
        set(NormalizedEvent.__table__.columns.keys())
    )
    assert {"id", "enrichment_id", "event_id", "enrichment_status"}.issubset(
        set(EventEnrichment.__table__.columns.keys())
    )
