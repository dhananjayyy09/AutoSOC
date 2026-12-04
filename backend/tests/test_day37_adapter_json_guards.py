"""
AutoSOC Day 37 Tests — Adapter Compatibility, JSON/Size Guards, Rule Metadata Contract & Query Plans

Tests Day 37 DJ objectives cleanly without activating the runtime Sigma hook in production HTTP/Kafka:
  A. `normalized_event_to_pipeline_dict()` parity with `DeterministicFeatureExtractor` and
     `SigmaDetectionEngine` across all 5 supported sources (`sysmon`, `zeek`, `suricata`,
     `auth`, `windows_event_log`), plus immutability, Enum/datetime coercion, null handling,
     and ineligible-status guards.
  B. Deterministic JSON-serializability and documented payload-size limits (`feature_snapshot`,
     `rule_metadata`, `explanation_data`, `evidence`) with rejection of non-finite floats,
     unsupported objects, NUL bytes, excessive nesting, and oversized payloads (no silent
     truncation), plus `AsyncSession` preservation and HTTP/Kafka fault isolation.
  C. Reconciled rule metadata contract (`explanation_data` for per-event match tree,
     `rule_metadata` for compact Sigma rule catalog provenance, `{}` when omitted).
  D. Live PostgreSQL round-trip, un-poisoned AsyncSession transaction recovery after
     validation failure, SAVEPOINT duplicate-conflict idempotency, and `EXPLAIN` query plans.
"""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import settings  # noqa: E402
from app.db.session import _init_db_schema, close_db, engine as global_db_engine  # noqa: E402
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.result_service import (  # noqa: E402
    DetectionResultPipelineService,
    detection_result_to_record,
    normalized_event_to_pipeline_dict,
    to_detection_result_dto,
)
from app.detection.results_repository import (  # noqa: E402
    DetectionResultValidationError,
    MAX_DETECTION_EVIDENCE_BYTES,
    MAX_DETECTION_EXPLANATION_DATA_BYTES,
    MAX_DETECTION_FEATURE_SNAPSHOT_BYTES,
    MAX_DETECTION_LIST_ITEMS,
    MAX_DETECTION_RULE_METADATA_BYTES,
    persist_detection_result,
    persist_detection_results_batch,
    query_detection_results,
)
from app.detection.schemas import DetectionResult, DetectorTypeEnum  # noqa: E402
from app.detection.sigma_engine import SigmaDetectionEngine  # noqa: E402
from app.detection.sigma_pipeline import load_sigma_rules_from_directory  # noqa: E402
from app.events.features import DeterministicFeatureExtractor, FeatureExtractionError  # noqa: E402
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import KafkaIngestionBridge  # noqa: E402
from app.events.kafka_contract import KafkaTopic  # noqa: E402
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.schemas import (  # noqa: E402
    EventCategoryEnum,
    EventFeatures,
    NormalizationStatusEnum,
    ProtocolEnum,
    SourceTypeEnum,
)
from app.events.validation import compute_raw_hash, validate_ingestion_envelope  # noqa: E402
from app.services.kafka_client import KafkaService  # noqa: E402
from app.services.redis_client import RedisService  # noqa: E402
from tests.test_day34_redis_kafka_runtime import FakeKafkaConsumer, FakeKafkaMessage, RecordingKafkaProducer  # noqa: E402
from tests.test_day36_detection_results_foundation import InMemoryDetectionResultsSession  # noqa: E402

_LIVE_SENSOR_PREFIX = "day37-dj-live-"
_RULES_DIR = BACKEND_ROOT / "app" / "detection" / "rules_sigma"


def _make_envelope(source_type: str, raw_payload: str, suffix: str) -> Dict[str, Any]:
    ts = "2026-12-04T19:00:00.000Z"
    return {
        "ingestion_id": str(uuid4()),
        "source_type": source_type,
        "sensor_id": f"{_LIVE_SENSOR_PREFIX}{suffix}",
        "ingest_time": ts,
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


def _make_record(
    norm: NormalizedEvent,
    *,
    detector_id: str = "sigma-day37-test",
    evidence: Optional[List[Dict[str, Any]]] = None,
    explanation_data: Optional[Dict[str, Any]] = None,
    rule_metadata: Optional[Dict[str, Any]] = None,
    feature_snapshot: Optional[Dict[str, Any]] = None,
    severity: int = 4,
    confidence: float = 1.0,
    raw_score: Optional[float] = None,
) -> DetectionResultRecord:
    return DetectionResultRecord(
        detection_id=str(uuid4()),
        normalized_event_row_id=norm.id,
        source_event_id=str(norm.event_id),
        ingestion_id=norm.ingestion_id,
        source_event_ref={
            "event_id": str(norm.event_id),
            "timestamp": str(norm.event_timestamp),
            "host": str(norm.host),
            "event_type": str(norm.event_type),
        },
        event_timestamp=norm.event_timestamp,
        detector_type=DetectorTypeEnum.RULE_SIGMA.value,
        detector_id=detector_id,
        detector_version="1.0.0",
        severity=severity,
        confidence=confidence,
        matched_indicators=["indicator-1"],
        evidence=evidence if evidence is not None else [{"field": "host", "value": norm.host, "indicator": norm.host}],
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        explanation="Day 37 test finding",
        explanation_data=explanation_data,
        rule_metadata=rule_metadata if rule_metadata is not None else {},
        raw_score=raw_score,
        feature_snapshot=feature_snapshot,
    )


def _sample_norm_orm(*, status: str = "normalized") -> NormalizedEvent:
    now = datetime(2026, 12, 4, 19, 0, 0, tzinfo=timezone.utc)
    return NormalizedEvent(
        id=202,
        event_id=str(uuid4()) if status in ("normalized", "normalized_with_warnings") else None,
        raw_envelope_id=20,
        ingestion_id=str(uuid4()),
        event_timestamp="2026-12-04T19:00:00.000Z",
        source_type="sysmon",
        sensor_id="day37-unit-sensor",
        event_category="process",
        event_type="process.create",
        host="wkst-day37.corp.local",
        user_name="alice",
        process="powershell.exe",
        command_line="powershell.exe -EncodedCommand SQBFAFgA",
        severity=4,
        event_metadata={
            "pipeline_version": "0.2.1",
            "parent_process": "explorer.exe",
            "source_fields": {"EventID": "1"},
        },
        normalization_status=status,
        normalization_errors=[],
        normalization_warnings=[],
        created_at=now,
    )


# ===========================================================================
# A. Adapter Compatibility Across All 5 Sources & Edge Cases
# ===========================================================================


def test_day37_adapter_parity_across_all_five_sources_and_zeek_logs() -> None:
    """
    Verify normalized_event_to_pipeline_dict() yields identical EventFeatures
    compared to passing the NormalizedEvent ORM directly across sysmon, zeek
    (conn/dns/http/ssl/files/weird/notice), suricata, auth, and windows_event_log.
    """
    samples = [
        (
            "sysmon",
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
            "<EventRecordID>101</EventRecordID><TimeCreated SystemTime='2026-12-04T19:00:00Z'/>"
            "<Computer>wkst-37.corp.local</Computer></System><EventData>"
            "<Data Name='User'>CORP\\alice</Data>"
            "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
            "<Data Name='CommandLine'>powershell.exe -EncodedCommand SQBFAFgAIABoAGUAbABsAG8A</Data>"
            "<Data Name='ParentImage'>C:\\Windows\\explorer.exe</Data>"
            "<Data Name='ProcessId'>1234</Data><Data Name='ParentProcessId'>500</Data>"
            f"<Data Name='Hashes'>SHA256={'a' * 64}</Data></EventData></Event>",
        ),
        (
            "zeek",
            "#separator \\x09\n#path\tdns\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\n"
            "1796410800.0\tZD1\t10.0.1.5\t51234\t8.8.8.8\t53\tudp\ta9f3c7d1e8b2049f6c5a3d8e7b1c2a9f.t1.c2.example.invalid\tTXT",
        ),
        (
            "zeek",
            "#separator \\x09\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tconn_state\n"
            "1796410800.0\tZC1\t10.0.1.5\t51234\t203.0.113.10\t4444\ttcp\t-\tS0",
        ),
        (
            "zeek",
            "#separator \\x09\n#path\thttp\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tmethod\thost\turi\tstatus_code\n"
            "1796410800.0\tZH1\t10.0.1.5\t51234\t93.184.216.34\t80\tGET\texample.com\t/ok\t200",
        ),
        (
            "zeek",
            "#separator \\x09\n#path\tssl\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tserver_name\tresumed\testablished\n"
            "1796410800.0\tZS1\t10.0.1.5\t51234\t93.184.216.34\t443\tTLSv13\tTLS_AES_256_GCM_SHA384\texample.com\tF\tT",
        ),
        (
            "zeek",
            "#separator \\x09\n#path\tfiles\n#fields\tts\tfuid\ttx_hosts\trx_hosts\tconn_uids\tsource\tdepth\tanalyzers\tmime_type\tfilename\tsha256\n"
            f"1796410800.0\tZF1\t93.184.216.34\t10.0.1.5\tZC1\tHTTP\t0\tSHA256\tapplication/x-dosexec\tdrop.exe\t{'b' * 64}",
        ),
        (
            "zeek",
            "#separator \\x09\n#path\tweird\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tname\tnotice\tsource\n"
            "1796410800.0\tZW1\t10.0.1.5\t51234\t93.184.216.34\t80\tdns_unmatched_reply\tF\tDNS",
        ),
        (
            "zeek",
            "#separator \\x09\n#path\tnotice\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tnote\tmsg\tsrc\tdst\tp\n"
            "1796410800.0\tZN1\t10.0.1.5\t51234\t93.184.216.34\t80\ttcp\tSSL::Invalid_Server_Cert\tbad cert\t10.0.1.5\t93.184.216.34\t80",
        ),
        (
            "suricata",
            json.dumps(
                {
                    "timestamp": "2026-12-04T19:00:00.000Z",
                    "event_type": "alert",
                    "host": "sur-37",
                    "src_ip": "198.51.100.5",
                    "dest_ip": "10.0.0.10",
                    "src_port": 44444,
                    "dest_port": 443,
                    "proto": "TCP",
                    "alert": {"severity": 2, "signature": "Day37 Suricata"},
                }
            ),
        ),
        (
            "auth",
            "2026-12-04T19:00:00Z bastion-37 sshd[123]: Failed password for invalid user admin from 203.0.113.5 port 44444 ssh2",
        ),
        (
            "auth",
            "2026-12-04T19:00:00Z bastion-37 sudo[222]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
        ),
        (
            "windows_event_log",
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID>"
            "<EventRecordID>999</EventRecordID><TimeCreated SystemTime='2026-12-04T19:00:00Z'/>"
            "<Computer>DC-37.corp.local</Computer></System><EventData>"
            "<Data Name='TargetUserName'>bob</Data><Data Name='LogonType'>10</Data>"
            "<Data Name='IpAddress'>10.0.2.50</Data></EventData></Event>",
        ),
    ]

    async def _run() -> None:
        ing = IngestionService(dedup_cache=RedisService())
        ns = NormalizationService()
        ext = DeterministicFeatureExtractor()
        sess = InMemoryDetectionResultsSession()

        for idx, (src, raw) in enumerate(samples):
            env = _make_envelope(src, raw, f"src-{idx}")
            raw_rec = await ing.persist_raw_receipt(sess, validate_ingestion_envelope(env))
            norm = await ns.normalize_and_persist(sess, raw_rec)
            adapter_dict = normalized_event_to_pipeline_dict(norm)
            feats_from_adapter = ext.extract_features(adapter_dict)
            feats_from_orm = ext.extract_features(norm)
            assert feats_from_adapter == feats_from_orm
            typed = EventFeatures(**feats_from_adapter)
            assert typed.categorical.source == src
            assert {"categorical", "network", "process", "file", "dns", "temporal"}.issubset(
                feats_from_adapter.keys()
            )

    asyncio.run(_run())


def test_day37_adapter_immutability_enums_datetimes_and_ineligible_guards() -> None:
    """
    Verify deep-copy isolation of nested metadata, Enum/datetime coercion,
    uncommitted ORM created_at=None safety, and ineligible event rejection.
    """
    ext = DeterministicFeatureExtractor()
    norm = _sample_norm_orm()
    norm.source_type = SourceTypeEnum.SYSMON  # type: ignore[assignment]
    norm.event_category = EventCategoryEnum.PROCESS  # type: ignore[assignment]
    norm.protocol = ProtocolEnum.TCP  # type: ignore[assignment]
    norm.normalization_status = NormalizationStatusEnum.NORMALIZED  # type: ignore[assignment]
    norm.event_timestamp = datetime(2026, 12, 4, 19, 0, 0, tzinfo=timezone.utc)  # type: ignore[assignment]
    norm.created_at = None  # type: ignore[assignment]

    adapter_dict = normalized_event_to_pipeline_dict(norm)
    assert adapter_dict["source"] == "sysmon"
    assert adapter_dict["timestamp"] == "2026-12-04T19:00:00Z"

    # Mutating nested dict in adapter output MUST NOT affect source NormalizedEvent
    adapter_dict["metadata"]["source_fields"]["EventID"] = "MUTATED"
    assert norm.event_metadata["source_fields"]["EventID"] == "1"

    feats = ext.extract_features(adapter_dict)
    assert feats["categorical"]["source"] == "sysmon"
    assert feats["process"]["has_encoded_command"] is True

    # Failed/unsupported normalized events are rejected cleanly
    failed_norm = _sample_norm_orm(status="failed")
    failed_dict = normalized_event_to_pipeline_dict(failed_norm)
    with pytest.raises(FeatureExtractionError):
        ext.extract_features(failed_dict)


# ===========================================================================
# B & C. Safe JSON Validation, Boundary Limits & Rule Metadata Contract
# ===========================================================================


def test_day37_json_validation_unsupported_types_limits_and_immutability() -> None:
    """
    Verify deterministic JSON validation across nested objects, invalid numbers,
    unsupported Python types, NUL bytes, nesting depth, boundary vs oversized payloads,
    caller immutability, and zero AsyncSession poisoning on rejection.
    """
    norm = _sample_norm_orm()

    async def _run() -> None:
        sess = InMemoryDetectionResultsSession()

        # 1. Valid primitives, nested dicts/lists, and boundary-sized payloads succeed without mutating caller dicts
        caller_features = {
            "categorical": {"source": "sysmon", "severity": 4},
            "flags": [True, False, None, 1.25],
        }
        caller_meta = {"title": "Valid Meta", "nested": {"k": "v"}}
        valid_rec = _make_record(
            norm,
            detector_id="sigma-valid-types",
            feature_snapshot=caller_features,
            explanation_data={"rule_title": "Valid", "matched_fields": ["command_line"]},
            rule_metadata=caller_meta,
            raw_score=0.875,
        )
        stored, disp = await persist_detection_result(sess, valid_rec)
        assert disp == "created"
        stored.feature_snapshot["flags"].append("mutated_after_persist")
        assert caller_features["flags"] == [True, False, None, 1.25]

        # Boundary check: feature_snapshot just under MAX_DETECTION_FEATURE_SNAPSHOT_BYTES succeeds
        prefix_len = len(json.dumps({"pad": ""}).encode("utf-8"))
        max_pad = "x" * (MAX_DETECTION_FEATURE_SNAPSHOT_BYTES - prefix_len)
        boundary_rec = _make_record(
            norm,
            detector_id="sigma-boundary-ok",
            feature_snapshot={"pad": max_pad},
        )
        _, disp_b = await persist_detection_result(sess, boundary_rec)
        assert disp_b == "created"

        # 2. Invalid numbers, unsupported types, NUL bytes, non-str keys, depth, and oversized payloads fail cleanly
        bad_cases = [
            _make_record(norm, detector_id="bad-nan", feature_snapshot={"x": float("nan")}),
            _make_record(norm, detector_id="bad-inf", feature_snapshot={"x": float("inf")}),
            _make_record(norm, detector_id="bad-ninf", explanation_data={"x": float("-inf")}),
            _make_record(norm, detector_id="bad-raw-nan", raw_score=float("nan")),
            _make_record(norm, detector_id="bad-obj", feature_snapshot={"obj": object()}),
            _make_record(norm, detector_id="bad-set", explanation_data={"s": {"a", "b"}}),
            _make_record(norm, detector_id="bad-bytes", evidence=[{"field": "cmd", "value": b"raw", "indicator": "x"}]),
            _make_record(norm, detector_id="bad-intkey", rule_metadata={1: "one"}),  # type: ignore[dict-item]
            _make_record(norm, detector_id="bad-nul", evidence=[{"field": "cmd", "value": "ab\x00cd", "indicator": "x"}]),
            _make_record(norm, detector_id="bad-naive-dt", explanation_data={"dt": datetime(2026, 12, 4, 19, 0, 0)}),
            _make_record(norm, detector_id="bad-oversize-feat", feature_snapshot={"pad": "x" * (MAX_DETECTION_FEATURE_SNAPSHOT_BYTES + 1)}),
            _make_record(norm, detector_id="bad-oversize-exp", explanation_data={"pad": "x" * (MAX_DETECTION_EXPLANATION_DATA_BYTES + 1)}),
            _make_record(norm, detector_id="bad-oversize-rule", rule_metadata={"pad": "x" * (MAX_DETECTION_RULE_METADATA_BYTES + 1)}),
            _make_record(norm, detector_id="bad-oversize-ev", evidence=[{"field": "cmd", "value": "x" * (MAX_DETECTION_EVIDENCE_BYTES + 1), "indicator": "x"}]),
            _make_record(norm, detector_id="bad-too-many-ev", evidence=[{"field": "f", "value": str(i), "indicator": "x"} for i in range(MAX_DETECTION_LIST_ITEMS + 1)]),
        ]
        # Deeply nested dict (> 16 levels)
        deep: Dict[str, Any] = {"leaf": 1}
        for _ in range(20):
            deep = {"nested": deep}
        bad_cases.append(_make_record(norm, detector_id="bad-depth", feature_snapshot=deep))

        for bad_rec in bad_cases:
            with pytest.raises(DetectionResultValidationError):
                await persist_detection_result(sess, bad_rec)

        # Batch fail-before-write: poisoned 2nd record rejects before 1st record is persisted
        before_count = len(sess.detection_result_rows)
        with pytest.raises(DetectionResultValidationError):
            await persist_detection_results_batch(
                sess,
                [
                    _make_record(norm, detector_id="batch-good-1"),
                    _make_record(norm, detector_id="batch-bad-2", feature_snapshot={"x": float("inf")}),
                ],
            )
        assert len(sess.detection_result_rows) == before_count

        # Session remains un-poisoned & usable immediately after validation failures
        rows, total = await query_detection_results(sess, source_event_id=str(norm.event_id))
        assert total == before_count and len(rows) == before_count

    asyncio.run(_run())


def test_day37_rule_metadata_contract_and_http_kafka_isolation() -> None:
    """
    Verify reconciled Day 37 metadata contract (`explanation_data` for match tree,
    `rule_metadata` for compact Sigma rule catalog provenance, `{}` when omitted),
    DTO round-trip, and validation fault isolation in HTTP IngestionService & KafkaIngestionBridge.
    """
    report = load_sigma_rules_from_directory(_RULES_DIR)
    assert report.issues == ()
    extractor = DeterministicFeatureExtractor()
    sigma_engine = SigmaDetectionEngine(report.rules, feature_extractor=extractor)
    pipeline_svc = DetectionResultPipelineService(
        feature_extractor=extractor, detector=sigma_engine
    )

    async def _run() -> None:
        sess = InMemoryDetectionResultsSession()
        ing = IngestionService(dedup_cache=RedisService())
        ns = NormalizationService()

        sysmon_xml = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
            "<EventRecordID>737</EventRecordID><TimeCreated SystemTime='2026-12-04T19:00:00Z'/>"
            "<Computer>wkst-37.corp.local</Computer></System><EventData>"
            "<Data Name='User'>CORP\\alice</Data>"
            "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
            "<Data Name='CommandLine'>powershell.exe -EncodedCommand SQBFAFgAIABoAGUAbABsAG8A</Data>"
            "<Data Name='ParentImage'>C:\\Windows\\explorer.exe</Data>"
            "<Data Name='ProcessId'>1234</Data><Data Name='ParentProcessId'>500</Data>"
            "</EventData></Event>"
        )
        resp = await ing.ingest_envelope(
            sess,
            _make_envelope("sysmon", sysmon_xml, "sigma-contract"),
            normalization_service=ns,
            detection_hook=pipeline_svc,
        )
        assert resp.normalization_status == "normalized"
        assert len(sess.detection_result_rows) == 1
        rec = sess.detection_result_rows[0]
        assert rec.explanation_data is not None
        assert "rule_title" in rec.explanation_data
        assert "matched_fields" in rec.explanation_data
        assert "indicator_count" in rec.explanation_data
        # Non-duplicative separation: catalog provenance stays in rule_metadata, not duplicated in explanation_data
        assert "rule_hash" not in rec.explanation_data
        assert "logsource" not in rec.explanation_data
        assert isinstance(rec.rule_metadata, dict) and rec.rule_metadata
        assert rec.rule_metadata["rule_id"] == rec.detector_id
        assert "title" in rec.rule_metadata
        assert "rule_hash" in rec.rule_metadata
        assert "logsource" in rec.rule_metadata
        dto = to_detection_result_dto(rec)
        assert dto.explanation_data == rec.explanation_data
        assert dto.rule_metadata == rec.rule_metadata

        # Backward compatibility: non-Sigma / omitted-metadata results keep rule_metadata == {} -> DTO None
        class _MlStubDetector:
            async def evaluate(self, normalized_event: Dict[str, Any], features: Dict[str, Any]) -> List[Dict[str, Any]]:
                return [
                    {
                        "detector_type": DetectorTypeEnum.ML_CLASSIFICATION.value,
                        "detector_id": "ml-xgb-v1",
                        "detector_version": "1.0.0",
                        "severity": 3,
                        "confidence": 0.88,
                        "explanation_data": {"shap_top": [{"feature": "has_encoded_command", "value": 0.42}]},
                        "raw_score": 0.88,
                    }
                ]

        ml_hook = DetectionResultPipelineService(
            feature_extractor=extractor, detector=_MlStubDetector()
        )
        ml_env = _make_envelope(
            "suricata",
            json.dumps({"timestamp": "2026-12-04T19:00:00.000Z", "event_type": "alert", "host": "sur-ml-37", "alert": {"severity": 3}}),
            "ml-compat",
        )
        ml_resp = await ing.ingest_envelope(sess, ml_env, normalization_service=ns, detection_hook=ml_hook)
        assert ml_resp.normalization_status == "normalized"
        ml_rec = sess.detection_result_rows[-1]
        assert ml_rec.detector_id == "ml-xgb-v1"
        assert ml_rec.rule_metadata == {}
        ml_dto = to_detection_result_dto(ml_rec)
        assert ml_dto.rule_metadata is None
        assert ml_dto.explanation_data == ml_rec.explanation_data

        # Oversized/invalid detection output inside hook never fails IngestionService or Kafka commits
        class _BadPayloadDetector:
            async def evaluate(self, normalized_event: Dict[str, Any], features: Dict[str, Any]) -> List[Dict[str, Any]]:
                return [
                    {
                        "detector_type": DetectorTypeEnum.RULE_SIGMA.value,
                        "detector_id": "bad-det",
                        "detector_version": "1.0.0",
                        "severity": 4,
                        "confidence": 1.0,
                        "feature_snapshot": {"bad": float("nan")},
                    }
                ]

        bad_hook = DetectionResultPipelineService(
            feature_extractor=extractor, detector=_BadPayloadDetector()
        )
        sur_env = _make_envelope(
            "suricata",
            json.dumps({"timestamp": "2026-12-04T19:00:00.000Z", "event_type": "alert", "host": "sur-iso", "alert": {"severity": 2}}),
            "iso-http",
        )
        iso_resp = await ing.ingest_envelope(
            sess, sur_env, normalization_service=ns, detection_hook=bad_hook
        )
        assert iso_resp.normalization_status == "normalized" and iso_resp.event_id is not None

        @asynccontextmanager
        async def _sf():
            yield sess

        producer = RecordingKafkaProducer()
        consumer = FakeKafkaConsumer()
        bridge = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer),
            ingestion_service=ing,
            normalization_service=ns,
            detection_hook=bad_hook,
            session_factory=_sf,
        )
        k_env = _make_envelope(
            "suricata",
            json.dumps({"timestamp": "2026-12-04T19:00:00.000Z", "event_type": "alert", "host": "sur-kiso", "alert": {"severity": 2}}),
            "iso-kafka",
        )
        k_out = await bridge.process_message(
            FakeKafkaMessage(topic=KafkaTopic.RAW_SURICATA.value, value=json.dumps(k_env).encode("utf-8")),
            consumer=consumer,
        )
        assert k_out.outcome == "persisted" and k_out.committed is True
        assert producer.produced == []

    asyncio.run(_run())


# ===========================================================================
# D. Live PostgreSQL Session Recovery, Savepoint Idempotency & Query Plans
# ===========================================================================


def test_day37_live_postgres_validation_recovery_savepoint_and_explain_plans() -> None:
    """
    Verify on real PostgreSQL:
      - DetectionResultValidationError fails before touching AsyncSession, keeping session healthy
      - Subsequent valid persist + duplicate-conflict SAVEPOINT replay both succeed on the same AsyncSession
      - Real `EXPLAIN (ANALYZE, BUFFERS)` query plans execute cleanly across indexed repository queries
    """
    pg_uri = settings.async_database_uri.replace("@localhost:", "@127.0.0.1:")

    async def _cleanup() -> None:
        eng = create_async_engine(pg_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False, autoflush=False)
        try:
            async with fac() as s:
                subq_norm = (
                    NormalizedEvent.__table__.select()
                    .with_only_columns(NormalizedEvent.event_id)
                    .where(
                        NormalizedEvent.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%"),
                        NormalizedEvent.event_id.is_not(None),
                    )
                )
                await s.execute(delete(DetectionResultRecord).where(DetectionResultRecord.source_event_id.in_(subq_norm)))
                subq_raw = (
                    RawEventEnvelope.__table__.select()
                    .with_only_columns(RawEventEnvelope.ingestion_id)
                    .where(RawEventEnvelope.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%"))
                )
                await s.execute(delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(subq_raw)))
                await s.execute(delete(NormalizedEvent).where(NormalizedEvent.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")))
                await s.execute(delete(RawEventEnvelope).where(RawEventEnvelope.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")))
                await s.commit()
        finally:
            await eng.dispose()

    async def _run() -> None:
        try:
            global_db_engine.sync_engine.dispose(close=False)
            try:
                await asyncio.wait_for(_init_db_schema(), timeout=15.0)
            finally:
                await close_db()
                await global_db_engine.dispose()
        except Exception as exc:
            pytest.skip(f"Live PostgreSQL unavailable for Day 37 tests: {exc}")
            return

        eng = create_async_engine(pg_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False, autoflush=False)
        await _cleanup()
        try:
            ing = IngestionService(dedup_cache=RedisService())
            ns = NormalizationService()
            env = _make_envelope(
                "suricata",
                json.dumps({"timestamp": "2026-12-04T19:00:00.000Z", "event_type": "alert", "host": "sur-live-37", "alert": {"severity": 3}}),
                "pg-live",
            )
            async with fac() as s:
                resp = await ing.ingest_envelope(s, env, normalization_service=ns)
                assert resp.event_id is not None
                norm_row = await s.scalar(select(NormalizedEvent).where(NormalizedEvent.event_id == resp.event_id))
                assert norm_row is not None

                # 1. Validation failure does NOT poison live AsyncSession
                bad_rec = _make_record(norm_row, detector_id="live-bad-json", feature_snapshot={"bad": float("nan")})
                with pytest.raises(DetectionResultValidationError):
                    await persist_detection_result(s, bad_rec)

                # 2. Same session immediately persists valid record + resolves duplicate via SAVEPOINT
                good_rec = _make_record(
                    norm_row,
                    detector_id="live-good-001",
                    explanation_data={"rule_title": "Live Good", "matched_fields": ["host"]},
                    feature_snapshot={"categorical": {"source": "suricata"}},
                )
                stored1, disp1 = await persist_detection_result(s, good_rec)
                assert disp1 == "created"
                assert stored1.rule_metadata == {}

                dup_rec = _make_record(
                    norm_row,
                    detector_id="live-good-001",
                    explanation_data={"rule_title": "Live Good", "matched_fields": ["host"]},
                )
                stored2, disp2 = await persist_detection_result(s, dup_rec)
                assert disp2 == "deduplicated"
                assert stored2.detection_id == stored1.detection_id

                # 3. Real EXPLAIN (ANALYZE, BUFFERS) checks against live PostgreSQL
                plan_det_id = (
                    await s.scalars(
                        text(
                            "EXPLAIN (ANALYZE, BUFFERS) "
                            "SELECT * FROM detection_results WHERE detection_id = :did LIMIT 1"
                        ),
                        {"did": stored1.detection_id},
                    )
                ).all()
                # On a 1-row dev table PostgreSQL may validly pick Seq Scan or Index Scan depending on stats
                assert any(
                    ("uq_detection_results_detection_id" in line or "Seq Scan on detection_results" in line)
                    for line in plan_det_id
                )

                plan_ev_list = (
                    await s.scalars(
                        text(
                            "EXPLAIN (ANALYZE, BUFFERS) "
                            "SELECT * FROM detection_results WHERE source_event_id = :eid "
                            "ORDER BY created_at DESC, id DESC LIMIT 50"
                        ),
                        {"eid": str(norm_row.event_id)},
                    )
                ).all()
                assert len(plan_ev_list) >= 1
        finally:
            await eng.dispose()
            await _cleanup()

    asyncio.run(_run())
