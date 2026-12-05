"""
AutoSOC Day 40 Calibration & Verification Suite — Curated Sigma Batch 2
(T1055 Process Injection, T1003 Credential Dumping & Windows Registry/Task Persistence)

Validates all 10 new Batch 2 experimental Windows Sigma rules against the real pipeline:
  Sysmon XML -> DeterministicEventNormalizer -> DeterministicFeatureExtractor
  -> SigmaDetectionEngine -> DetectionResultPipelineService -> DJ API Catalog/DTO serializers.
"""

import asyncio
import inspect
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Tuple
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
    MAX_SIGMA_YAML_BYTES,
    load_sigma_rules_from_directory,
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

_NORMALIZER = DeterministicEventNormalizer()
_RFC4122_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

_PRIOR_DAY39_RULE_IDS = frozenset(
    {
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1003",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1004",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1005",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2001",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2002",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2003",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2004",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3001",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3002",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3003",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3004",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3005",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3006",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3007",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3008",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3009",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3010",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3011",
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d3012",
    }
)

# rule_id: (technique_id, expected_severity, filename, expected_category, expected_service, target_event_types)
_DAY40_RULE_EXPECTED: Dict[
    str, Tuple[str, int, str, str | None, str | None, Tuple[str, ...]]
] = {
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4001": (
        "T1055.001",
        4,
        "win_sysmon_remote_thread_injection.yml",
        None,
        "sysmon",
        (),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4002": (
        "T1055.002",
        4,
        "win_sysmon_process_access_injection.yml",
        "process_access",
        "sysmon",
        ("process.inject",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4003": (
        "T1055.012",
        4,
        "win_proc_hollowing_suspended_inject_cli.yml",
        "process_creation",
        None,
        ("process.create",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4004": (
        "T1003.002",
        5,
        "win_cred_sam_system_security_hive_dump.yml",
        "process_creation",
        None,
        ("process.create",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4005": (
        "T1003.001",
        5,
        "win_cred_lsass_dcsync_dump_tools.yml",
        "process_creation",
        None,
        ("process.create",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4006": (
        "T1003.004",
        4,
        "win_cred_vault_dpapi_lsa_secrets.yml",
        "process_creation",
        None,
        ("process.create",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4007": (
        "T1546.012",
        4,
        "win_sysmon_registry_ifeo_winlogon_com_persistence.yml",
        "registry_set",
        "sysmon",
        ("registry.modify",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4008": (
        "T1547.001",
        3,
        "win_sysmon_registry_persistence_key_create.yml",
        "registry_add",
        "sysmon",
        ("registry.create",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4009": (
        "T1053.005",
        4,
        "win_schtasks_suspicious_persistence_creation.yml",
        "process_creation",
        None,
        ("process.create",),
    ),
    "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4010": (
        "T1543.003",
        4,
        "win_service_or_wmi_persistence_creation.yml",
        "process_creation",
        None,
        ("process.create",),
    ),
}


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _normalize_sysmon(
    event_id: int,
    event_data_items: Dict[str, str],
    *,
    computer: str = "wkst-day40.corp.local",
) -> Dict[str, Any]:
    data_xml = "".join(
        f"<Data Name='{_xml_escape(k)}'>{_xml_escape(v)}</Data>"
        for k, v in event_data_items.items()
    )
    xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/>"
        f"<EventID>{event_id}</EventID><EventRecordID>40001</EventRecordID>"
        "<TimeCreated SystemTime='2026-12-05T14:20:00.000Z'/>"
        f"<Computer>{computer}</Computer></System>"
        f"<EventData>{data_xml}</EventData></Event>"
    )
    envelope = {
        "ingestion_id": str(uuid4()),
        "source_type": "sysmon",
        "sensor_id": "sensor-day40-win01",
        "ingest_time": "2026-12-05T14:20:01.000Z",
        "raw_hash": compute_raw_hash(xml),
        "raw_payload": xml,
    }
    res = _NORMALIZER.normalize_envelope(envelope)
    assert res.event is not None, f"Sysmon normalization failed: {res.issues}"
    dumped = res.event.model_dump()
    dumped["normalization_status"] = res.normalization_status.value
    return dumped


def test_day40_yaml_validity_uuid_uniqueness_bounds_and_catalog_compat(
    tmp_path: Path,
) -> None:
    report = load_sigma_rules_from_directory(
        DEFAULT_RULES_DIR,
        trusted_root=DEFAULT_TRUSTED_ROOT,
    )
    assert report.issues == ()
    assert report.loaded_count >= 31
    assert report.loaded_count <= DEFAULT_SIGMA_MAX_RULES
    assert len(set(report.rule_ids)) == report.loaded_count

    rule_ids = set(report.rule_ids)
    assert _PRIOR_DAY39_RULE_IDS.issubset(rule_ids)
    assert set(_DAY40_RULE_EXPECTED.keys()).issubset(rule_ids)

    # Second deterministic load must produce identical sha256 rule hashes and order
    report_repeat = load_sigma_rules_from_directory(
        DEFAULT_RULES_DIR,
        trusted_root=DEFAULT_TRUSTED_ROOT,
    )
    assert [r.metadata.rule_hash for r in report.rules] == [
        r.metadata.rule_hash for r in report_repeat.rules
    ]

    # Strict bundle initialization succeeds cleanly across all 31 rules
    strict_settings = Settings(
        _env_file=None,
        SIGMA_DETECTION_ENABLED=True,
        SIGMA_FAIL_ON_INVALID_RULES=True,
    )
    bundle = create_sigma_engine_bundle(strict_settings)
    assert bundle.enabled is True
    assert bundle.loaded_rule_count == report.loaded_count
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

    for rule_id, (tech_id, sev, fname, cat, svc, target_types) in _DAY40_RULE_EXPECTED.items():
        loaded = next(r for r in report.rules if r.metadata.rule_id == rule_id)
        meta = loaded.metadata
        assert meta.source_path == fname
        assert meta.severity == sev
        assert tech_id in meta.mitre_techniques
        assert meta.author == "Pranjal (AutoSOC)"
        assert meta.logsource.product == "windows"
        assert meta.logsource.category == cat
        assert meta.logsource.service == svc
        assert meta.target_event_types == target_types

    # Duplicate UUID and malformed YAML must fail strictly under strict policy
    bad_dir = tmp_path / "bad_rules"
    bad_dir.mkdir()
    sample_content = (DEFAULT_RULES_DIR / "win_sysmon_remote_thread_injection.yml").read_text(
        encoding="utf-8"
    )
    (bad_dir / "dup1.yml").write_text(sample_content, encoding="utf-8")
    (bad_dir / "dup2.yml").write_text(sample_content, encoding="utf-8")
    (bad_dir / "invalid.yml").write_text("title: Broken\nlogsource: [bad", encoding="utf-8")
    bad_report = load_sigma_rules_from_directory(bad_dir, trusted_root=tmp_path)
    assert bad_report.loaded_count == 1
    assert any("Duplicate Sigma rule_id" in i.message for i in bad_report.issues)
    with pytest.raises(SigmaStrictLoadError):
        create_sigma_engine_bundle(
            config=SigmaConfig(
                enabled=True,
                trusted_root=tmp_path,
                rules_dir=bad_dir,
                fail_on_invalid_rules=True,
            )
        )

    # DJ's read-only SigmaCatalogService returns all sanitized rules while runtime remains disabled
    catalog_svc = SigmaCatalogService(settings_obj=Settings(_env_file=None))
    st = catalog_svc.get_status()
    assert st.status.value == "disabled"
    assert st.runtime_enabled is False
    assert st.loaded_rules_count == report.loaded_count
    assert st.invalid_rules_count == 0
    assert st.http_ingestion_hook_active is False
    assert st.kafka_ingestion_hook_active is False

    cat = catalog_svc.list_rules(SigmaRuleCatalogQueryParams(limit=100))
    assert cat.total == report.loaded_count
    assert cat.count == report.loaded_count
    assert cat.has_more is False
    assert cat.runtime_enabled is False
    assert set(_DAY40_RULE_EXPECTED.keys()).issubset({item.rule_id for item in cat.items})
    cat_serialized = json.dumps(cat.model_dump())
    assert str(DEFAULT_RULES_DIR) not in cat_serialized
    for item in cat.items:
        dumped_item = item.model_dump()
        assert "source_path" not in dumped_item


# (rule_id, expected_tech, positives, negatives_and_boundaries)
_DAY40_CALIBRATION_CASES: List[
    Tuple[
        str,
        str,
        List[Tuple[int, Dict[str, str]]],
        List[Tuple[int, Dict[str, str]]],
    ]
] = [
    # --- A. T1055 Process Injection ---
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4001",
        "T1055.001",
        [
            (
                8,
                {
                    "SourceImage": r"C:\Users\Public\loader.exe",
                    "TargetImage": r"C:\Windows\System32\svchost.exe",
                    "SourceProcessId": "4112",
                    "TargetProcessId": "1108",
                },
            ),
            (
                8,
                {
                    "SourceImage": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "TargetImage": r"C:\Windows\System32\notepad.exe",
                },
            ),
        ],
        [
            (
                8,
                {
                    "SourceImage": r"C:\Windows\System32\csrss.exe",
                    "TargetImage": r"C:\Windows\System32\svchost.exe",
                },
            ),
            (
                8,
                {
                    "SourceImage": r"C:\Program Files\CorpApp\launcher.exe",
                    "TargetImage": r"C:\Program Files\CorpApp\worker.exe",
                },
            ),
            # Boundary: missing TargetImage & non-staging benign SourceImage, plus wrong EID
            (
                8,
                {
                    "SourceImage": r"C:\Program Files\CorpApp\updater.exe",
                },
            ),
        ],
    ),
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4002",
        "T1055.002",
        [
            (
                10,
                {
                    "SourceImage": r"C:\Users\alice\AppData\Local\Temp\hollow.exe",
                    "TargetImage": r"C:\Windows\System32\svchost.exe",
                    "GrantedAccess": "0x1fffff",
                    "CallTrace": r"C:\Windows\SYSTEM32\ntdll.dll+9d2a4|UNKNOWN(0x1000)",
                },
            ),
            (
                10,
                {
                    "SourceImage": r"C:\Tools\inject64.exe",
                    "TargetImage": r"C:\Windows\System32\werfault.exe",
                    "GrantedAccess": "0x143a",
                },
            ),
        ],
        [
            # LSASS access stays exclusively with baseline 2001 (0 overlap)
            (
                10,
                {
                    "SourceImage": r"C:\Tools\procdump64.exe",
                    "TargetImage": r"C:\Windows\System32\lsass.exe",
                    "GrantedAccess": "0x1410",
                    "CallTrace": r"C:\Windows\SYSTEM32\ntdll.dll+9d2a4|UNKNOWN(0x1)",
                },
            ),
            # Benign antivirus / system access to svchost
            (
                10,
                {
                    "SourceImage": r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
                    "TargetImage": r"C:\Windows\System32\svchost.exe",
                    "GrantedAccess": "0x143a",
                },
            ),
            # Benign read-only access mask + missing fields
            (
                10,
                {
                    "SourceImage": r"C:\Tools\audit.exe",
                    "TargetImage": r"C:\Windows\System32\svchost.exe",
                    "GrantedAccess": "0x1000",
                },
            ),
        ],
    ),
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4003",
        "T1055.012",
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "CommandLine": "powershell.exe -NoP -Command \"$addr=[Win32]::VirtualAllocEx($h,0,4096,0x3000,0x40)\"",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\cmd.exe",
                    "CommandLine": "cmd.exe /c python.exe -c \"# CREATE_SUSPENDED SetThreadContext NtUnmapViewOfSection\"",
                },
            ),
        ],
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "CommandLine": "powershell.exe -NoProfile -Command Get-Process | Select-Object Name,Id",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Program Files\Git\cmd\git.exe",
                    "CommandLine": "git.exe status --short",
                },
            ),
            # Missing CommandLine boundary
            (
                1,
                {
                    "Image": r"C:\Windows\System32\notepad.exe",
                },
            ),
        ],
    ),
    # --- B. T1003 OS Credential Dumping ---
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4004",
        "T1003.002",
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\reg.exe",
                    "CommandLine": r"reg.exe save hklm\system C:\Users\Public\sys.hiv",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\vssadmin.exe",
                    "CommandLine": "vssadmin.exe create shadow /for=C:",
                },
            ),
        ],
        [
            # Routine reg query is benign
            (
                1,
                {
                    "Image": r"C:\Windows\System32\reg.exe",
                    "CommandLine": r"reg.exe query HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
                },
            ),
            # Routine vssadmin list is benign
            (
                1,
                {
                    "Image": r"C:\Windows\System32\vssadmin.exe",
                    "CommandLine": "vssadmin.exe list shadows",
                },
            ),
            # Non-hive file copy via esentutl maintenance check
            (
                1,
                {
                    "Image": r"C:\Windows\System32\esentutl.exe",
                    "CommandLine": r"esentutl.exe /mh C:\Windows\SoftwareDistribution\DataStore\DataStore.edb",
                },
            ),
        ],
    ),
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4005",
        "T1003.001",
        [
            (
                1,
                {
                    "Image": r"C:\Users\Public\m64.exe",
                    "CommandLine": "m64.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\rdrleakdiag.exe",
                    "CommandLine": r"rdrleakdiag.exe /p 640 /o C:\Temp /fullmemdmp /wait 1",
                },
            ),
        ],
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\createdump.exe",
                    "CommandLine": r"createdump.exe --name C:\Dumps\myapp.dmp 4812",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\whoami.exe",
                    "CommandLine": "whoami.exe /all",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\rdrleakdiag.exe",
                },
            ),
        ],
    ),
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4006",
        "T1003.004",
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\vaultcmd.exe",
                    "CommandLine": "vaultcmd.exe /listcreds:\"Windows Credentials\" /all",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\reg.exe",
                    "CommandLine": r"reg.exe save HKLM\SECURITY\Policy\Secrets C:\Temp\sec.bak",
                },
            ),
        ],
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\vaultcmd.exe",
                    "CommandLine": "vaultcmd.exe /listschema",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\cmdkey.exe",
                    "CommandLine": "cmdkey.exe /list",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\reg.exe",
                    "CommandLine": r"reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                },
            ),
        ],
    ),
    # --- C. Windows Registry & Scheduled Task / Service Persistence ---
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4007",
        "T1546.012",
        [
            (
                13,
                {
                    "EventType": "SetValue",
                    "Image": r"C:\Windows\System32\reg.exe",
                    "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger",
                    "Details": r"C:\Windows\System32\cmd.exe",
                },
            ),
            (
                13,
                {
                    "EventType": "SetValue",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "TargetObject": r"HKCU\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32\(Default)",
                    "Details": r"C:\Users\Public\hijack.dll",
                },
            ),
        ],
        [
            # Default Windows Userinit value with trailing comma must stay clean!
            (
                13,
                {
                    "EventType": "SetValue",
                    "Image": r"C:\Windows\System32\svchost.exe",
                    "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit",
                    "Details": r"C:\Windows\System32\userinit.exe,",
                },
            ),
            # Standard Run key belongs to baseline 2002 (zero overlap on 4007)
            (
                13,
                {
                    "EventType": "SetValue",
                    "Image": r"C:\Program Files\Vendor\setup.exe",
                    "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VendorTray",
                    "Details": r"C:\Program Files\Vendor\tray.exe",
                },
            ),
            # Missing Details boundary
            (
                13,
                {
                    "EventType": "SetValue",
                    "Image": r"C:\Windows\System32\reg.exe",
                    "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger",
                },
            ),
        ],
    ),
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4008",
        "T1547.001",
        [
            (
                12,
                {
                    "EventType": "CreateKey",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe",
                },
            ),
            (
                12,
                {
                    "EventType": "CreateKey",
                    "Image": r"C:\Windows\System32\reg.exe",
                    "TargetObject": r"HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc",
                },
            ),
        ],
        [
            # Legitimate installer creating service key must be excluded
            (
                12,
                {
                    "EventType": "CreateKey",
                    "Image": r"C:\Windows\System32\msiexec.exe",
                    "TargetObject": r"HKLM\SYSTEM\CurrentControlSet\Services\VendorSvc",
                },
            ),
            # EventID 12 DeleteKey maps to registry.delete (not registry_add)
            (
                12,
                {
                    "EventType": "DeleteKey",
                    "Image": r"C:\Windows\System32\reg.exe",
                    "TargetObject": r"HKLM\SYSTEM\CurrentControlSet\Services\OldSvc",
                },
            ),
            # Non-persistence HKCU application key
            (
                12,
                {
                    "EventType": "CreateKey",
                    "Image": r"C:\Windows\System32\reg.exe",
                    "TargetObject": r"HKCU\Software\VendorApp\Preferences",
                },
            ),
        ],
    ),
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4009",
        "T1053.005",
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\schtasks.exe",
                    "CommandLine": "schtasks.exe /create /tn \"EdgeUpdateCore\" /tr \"powershell.exe -NoP -W Hidden -File C:\\Users\\Public\\beacon.ps1\" /sc onlogon",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\schtasks.exe",
                    "CommandLine": "schtasks.exe /create /tn \"SysDiag\" /tr \"C:\\AppData\\Local\\Temp\\svc.exe\" /sc onstart /ru SYSTEM /f",
                },
            ),
        ],
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\schtasks.exe",
                    "CommandLine": "schtasks.exe /query /fo LIST /v",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\schtasks.exe",
                    "CommandLine": "schtasks.exe /create /tn \"CorpPatch\" /tr \"C:\\Program Files\\Corp\\patch.exe\" /sc daily /st 03:00",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\schtasks.exe",
                    "CommandLine": "schtasks.exe /delete /tn \"OldTask\" /f",
                },
            ),
        ],
    ),
    (
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4010",
        "T1543.003",
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\sc.exe",
                    "CommandLine": "sc.exe create EvilService binPath= \"cmd.exe /c powershell -c whoami\" start= auto",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\wbem\WMIC.exe",
                    "CommandLine": "wmic.exe /NAMESPACE:\"\\\\root\\subscription\" PATH CommandLineEventConsumer CREATE Name=\"EvtCons\"",
                },
            ),
        ],
        [
            (
                1,
                {
                    "Image": r"C:\Windows\System32\sc.exe",
                    "CommandLine": "sc.exe create CorpAgent binPath= \"C:\\Program Files\\CorpAgent\\agent.exe\" start= auto",
                },
            ),
            # Ensure substring 'cmd' in vendor path 'AcmeCmdTools' does NOT trigger false positive!
            (
                1,
                {
                    "Image": r"C:\Windows\System32\sc.exe",
                    "CommandLine": "sc.exe create AcmeSvc binPath= \"C:\\Program Files\\AcmeCmdTools\\svc.exe\" start= auto",
                },
            ),
            (
                1,
                {
                    "Image": r"C:\Windows\System32\sc.exe",
                    "CommandLine": "sc.exe query wuauserv",
                },
            ),
        ],
    ),
]


@pytest.mark.parametrize(
    "rule_id,expected_tech,positives,negatives",
    _DAY40_CALIBRATION_CASES,
    ids=[c[0][-4:] for c in _DAY40_CALIBRATION_CASES],
)
def test_day40_batch2_rules_positive_benign_negative_and_boundary_matrix(
    rule_id: str,
    expected_tech: str,
    positives: List[Tuple[int, Dict[str, str]]],
    negatives: List[Tuple[int, Dict[str, str]]],
) -> None:
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.issues == () and len(engine.rules) >= 31 and len(engine.rules) == report.loaded_count

    _, expected_sev, _, _, _, _ = _DAY40_RULE_EXPECTED[rule_id]

    for eid, ev_data in positives:
        ev = _normalize_sysmon(eid, ev_data)
        out = engine.evaluate_event_outcome(ev)
        assert out.eligible is True
        assert out.rule_errors == []
        matched = [r for r in out.results if r.detector_id == rule_id]
        assert len(matched) == 1, f"Expected {rule_id} to match Sysmon EID {eid}: {ev_data}"
        res = matched[0]
        assert res.severity == expected_sev
        assert expected_tech in res.mitre_techniques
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

    for eid, ev_data in negatives:
        ev = _normalize_sysmon(eid, ev_data)
        out = engine.evaluate_event_outcome(ev)
        assert out.eligible is True
        assert out.rule_errors == []
        assert not any(
            r.detector_id == rule_id for r in out.results
        ), f"Unexpected false positive of {rule_id} on Sysmon EID {eid}: {ev_data}"


def test_day40_sync_async_parity_metadata_separation_redaction_and_runtime_disabled() -> None:
    extractor = DeterministicFeatureExtractor()
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.issues == () and len(engine.rules) >= 31 and len(engine.rules) == report.loaded_count
    pipeline_svc = DetectionResultPipelineService(
        feature_extractor=extractor,
        detector=engine,
    )

    sample_events = [
        (_normalize_sysmon(eid, ev_data), rule_id)
        for rule_id, _, pos_list, _ in _DAY40_CALIBRATION_CASES
        for eid, ev_data in pos_list[:1]
    ]

    async def _run() -> None:
        sess = InMemoryDetectionResultsSession()
        for idx, (ev, rule_id) in enumerate(sample_events):
            feats = extractor.extract_features(ev)
            sync_out = engine.evaluate_event_outcome(ev, features=feats)
            async_out = await engine.evaluate_event_outcome_async(ev, features=feats)
            proto_list = await engine.evaluate(ev, feats)

            sync_match = next(r for r in sync_out.results if r.detector_id == rule_id)
            async_match = next(r for r in async_out.results if r.detector_id == rule_id)
            proto_match = next(p for p in proto_list if p["detector_id"] == rule_id)

            assert sync_match.rule_metadata == async_match.rule_metadata == proto_match["rule_metadata"]
            assert sync_match.explanation_data == async_match.explanation_data == proto_match["explanation_data"]
            assert sync_match.evidence == async_match.evidence
            assert sync_match.severity == async_match.severity == proto_match["severity"]
            assert sync_match.confidence == 1.0 == proto_match["confidence"]
            assert sync_match.mitre_techniques == async_match.mitre_techniques
            assert set(sync_match.explanation_data.keys()) == {
                "rule_title",
                "matched_fields",
                "indicator_count",
            }
            assert "rule_hash" not in sync_match.explanation_data
            assert "source_path" not in sync_match.explanation_data

            norm_row = NormalizedEvent(
                id=200 + idx,
                raw_envelope_id=200 + idx,
                event_id=ev["event_id"],
                ingestion_id=ev["ingestion_id"],
                event_timestamp=ev["timestamp"],
                source_type="sysmon",
                sensor_id="sensor-day40-win01",
                event_category=ev["event_category"],
                event_type=ev["event_type"],
                host=ev["host"],
                user_name=ev["user"],
                process=ev["process"],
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
            api_dto = serialize_detection_result_for_api(rec)
            assert api_dto.detector_id == rule_id
            assert "behavioral" not in (api_dto.feature_snapshot or {})
            dto = to_detection_result_dto(rec)
            cand = sigma_result_to_detection_candidate(dto, norm_row)
            assert cand.rule_id == rule_id

        # Sensitive token in scheduled task CLI must remain redacted through normalization & Sigma evidence
        secret_task_ev = _normalize_sysmon(
            1,
            {
                "Image": r"C:\Windows\System32\schtasks.exe",
                "CommandLine": "schtasks.exe /create /tn \"SecretTask\" /tr \"powershell.exe -File C:\\Users\\Public\\p.ps1 --token=TaskSecret40\" /sc onlogon",
            },
        )
        sec_out = engine.evaluate_event_outcome(secret_task_ev)
        sec_match = next(
            r
            for r in sec_out.results
            if r.detector_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d4009"
        )
        assert "TaskSecret40" not in json.dumps(sec_match.model_dump())

        # Disabled-by-default runtime invariants remain untouched
        default_settings = Settings(_env_file=None)
        assert default_settings.SIGMA_DETECTION_ENABLED is False
        assert resolve_runtime_detection_hook(default_settings) is None
        assert inspect.signature(IngestionService.ingest_envelope).parameters["detection_hook"].default is None
        assert inspect.signature(KafkaIngestionBridge.__init__).parameters["detection_hook"].default is None
        assert kafka_ingestion_bridge._detection_hook is None

    asyncio.run(_run())
