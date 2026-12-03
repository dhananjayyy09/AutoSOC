"""
AutoSOC Day 34 Tests - Expanded Zeek TSV (7 Logs), Windows EventLog XML Auth,
Linux sudo/su Syslog, and Pipeline Version 0.2.1.

Note on test isolation:
  Service and FastAPI ingress tests in this module use an in-memory AsyncSession
  double (`InMemoryDay34Session`) and FastAPI dependency overrides; parser and
  normalizer tests execute statelessly with zero external service calls.
"""

import asyncio
from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi.testclient import TestClient

from main import create_app
from app.db.session import get_db
from app.events.models import NormalizedEvent, RawEventEnvelope
from app.events.normalization_service import NormalizationService
from app.events.normalizer import DeterministicEventNormalizer, PIPELINE_VERSION
from app.events.parser import (
    SUPPORTED_PARSER_SOURCES,
    SUPPORTED_WINDOWS_AUTH_EVENT_IDS,
    SUPPORTED_ZEEK_TSV_PATHS,
    DeterministicSourceParser,
)
from app.events.schemas import (
    EventCategoryEnum,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    ProtocolEnum,
    SourceTypeEnum,
)
from app.events.validation import (
    ALLOWED_CATEGORIES_BY_SOURCE,
    IngestionDisposition,
    SemanticEventValidator,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_event_metadata,
    validate_ingestion_envelope,
    validate_normalized_event_semantics,
)


class InMemoryDay34Session:
    """In-memory AsyncSession double for Day 34 service and HTTP API persistence checks."""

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
        if "FROM event_enrichments" in compiled:
            return None
        if "FROM normalized_events" in compiled:
            if "WHERE normalized_events.ingestion_id" in compiled:
                return next(
                    (n for n in self.normalized_rows if n.ingestion_id == target_val),
                    None,
                )
            if "WHERE normalized_events.event_id" in compiled:
                return next(
                    (n for n in self.normalized_rows if n.event_id == target_val),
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


def _env(
    source_type: str,
    raw_payload: str,
    *,
    sensor_id: str = "sensor-day34-01",
    ingest_time: str = "2026-11-25T10:00:00.000Z",
) -> Dict[str, Any]:
    return {
        "ingestion_id": str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": ingest_time,
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


def _zeek_tsv(
    fields: List[str],
    row: List[str],
    *,
    types: Optional[List[str]] = None,
    path: Optional[str] = None,
    sep: str = "\t",
    sep_directive: str = r"\x09",
    set_sep: str = ",",
    empty_field: str = "(empty)",
    unset_field: str = "-",
) -> str:
    lines = [
        f"#separator {sep_directive}",
        f"#set_separator{sep}{set_sep}",
        f"#empty_field{sep}{empty_field}",
        f"#unset_field{sep}{unset_field}",
    ]
    if path is not None:
        lines.append(f"#path{sep}{path}")
    lines.append("#fields" + sep + sep.join(fields))
    if types is not None:
        lines.append("#types" + sep + sep.join(types))
    lines.append(sep.join(row))
    lines.append(f"#close{sep}2026-11-25-09-59-59")
    return "\n".join(lines)


def _win_auth_xml(
    event_id: str | int,
    *,
    time_created: Optional[str] = "2026-11-25T09:55:00.125Z",
    computer: Optional[str] = "DC-01.corp.local",
    event_record_id: Optional[str] = "44001",
    channel: str = "Security",
    event_data: Optional[Dict[str, str]] = None,
    include_time_created: bool = True,
    include_computer: bool = True,
) -> str:
    sys_parts = [
        "<Provider Name='Microsoft-Windows-Security-Auditing'/>",
        f"<EventID>{event_id}</EventID>",
    ]
    if event_record_id is not None:
        sys_parts.append(f"<EventRecordID>{event_record_id}</EventRecordID>")
    if include_time_created:
        if time_created is not None:
            sys_parts.append(f"<TimeCreated SystemTime='{time_created}'/>")
        else:
            sys_parts.append("<TimeCreated/>")
    if include_computer:
        if computer is not None:
            sys_parts.append(f"<Computer>{computer}</Computer>")
        else:
            sys_parts.append("<Computer/>")
    if channel:
        sys_parts.append(f"<Channel>{channel}</Channel>")

    data_xml = "".join(
        f"<Data Name='{k}'>{v}</Data>" for k, v in (event_data or {}).items()
    )
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        f"<System>{''.join(sys_parts)}</System>"
        f"<EventData>{data_xml}</EventData>"
        "</Event>"
    )


# ---------------------------------------------------------------------------
# 1. Task A: Zeek TSV (All 7 Log Types, Escapes, Header Directives & Isolation)
# ---------------------------------------------------------------------------

def test_zeek_tsv_supports_all_seven_log_types_with_accurate_mappings():
    assert SUPPORTED_ZEEK_TSV_PATHS == frozenset(
        {"conn", "dns", "http", "ssl", "files", "weird", "notice"}
    )
    normalizer = DeterministicEventNormalizer()

    # 1. conn.log regression
    conn_tsv = _zeek_tsv(
        ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "conn_state"],
        ["1795600500.5", "CConn34", "192.0.2.10", "51000", "198.51.100.10", "443", "tcp", "tls", "SF"],
        types=["time", "string", "addr", "port", "addr", "port", "enum", "string", "string"],
        path="conn",
    )
    res_conn = normalizer.normalize_envelope(_env("zeek", conn_tsv))
    assert res_conn.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert res_conn.event.event_category == EventCategoryEnum.NETWORK
    assert res_conn.event.event_type == "network.connection"
    assert res_conn.event.severity == 1
    assert res_conn.event.protocol == ProtocolEnum.TLS

    # 2. dns.log regression
    dns_tsv = _zeek_tsv(
        ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "qtype_name", "answers"],
        ["1795600501.25", "CDns34", "192.0.2.10", "53001", "198.51.100.53", "53", "udp", "API.DAY34.INVALID.", "A", "203.0.113.5"],
        types=["time", "string", "addr", "port", "addr", "port", "enum", "string", "string", "vector[string]"],
        path="dns",
    )
    res_dns = normalizer.normalize_envelope(_env("zeek", dns_tsv))
    assert res_dns.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert res_dns.event.event_type == "network.dns"
    assert res_dns.event.domain == "api.day34.invalid"
    assert res_dns.event.metadata["source_fields"]["answers"] == ["203.0.113.5"]

    # 3. http.log TSV (including HTTP Host header -> domain, tags set, URI, credential redaction)
    http_tsv = _zeek_tsv(
        [
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "trans_depth", "method", "host", "uri", "user_agent", "status_code", "tags", "username", "password",
        ],
        [
            "1795600502.5", "CHttp34", "192.0.2.20", "49100", "93.184.216.34", "80",
            "1", "POST", "PORTAL.CORP.INVALID", "/login?api_key=HttpSecret34", "Mozilla/5.0", "200", "URI_SQLI,POST_DATA", "alice", "SecretHttpPw34",
        ],
        types=[
            "time", "string", "addr", "port", "addr", "port",
            "count", "string", "string", "string", "string", "count", "set[enum]", "string", "string",
        ],
        path="http",
    )
    res_http = normalizer.normalize_envelope(_env("zeek", http_tsv, sensor_id="zeek-http-sensor"))
    assert res_http.normalization_status == NormalizationStatusEnum.NORMALIZED
    ev_http = res_http.event
    assert ev_http.event_category == EventCategoryEnum.NETWORK
    assert ev_http.event_type == "network.http"
    assert ev_http.severity == 1
    assert ev_http.host == "zeek-http-sensor"
    assert ev_http.domain == "portal.corp.invalid"
    assert ev_http.metadata["source_event_id"] == "CHttp34"
    sf_http = ev_http.metadata["source_fields"]
    assert sf_http["log_type"] == "http"
    assert sf_http["log_format"] == "zeek_tsv"
    assert sf_http["method"] == "POST"
    assert sf_http["status_code"] == 200
    assert sf_http["trans_depth"] == 1
    assert sf_http["tags"] == ["URI_SQLI", "POST_DATA"]
    assert sf_http["host"] == "PORTAL.CORP.INVALID"
    assert "SecretHttpPw34" not in sf_http["password"]
    assert "HttpSecret34" not in sf_http["uri"]

    # 4. ssl.log TSV (TLS SNI -> domain, boolean & certificate fields preserved)
    ssl_tsv = _zeek_tsv(
        [
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "version", "cipher", "server_name", "resumed", "established", "validation_status", "cert_chain_fuids",
        ],
        [
            "1795600503.0", "CSsl34", "192.0.2.30", "52100", "93.184.216.34", "443",
            "TLSv13", "TLS_AES_256_GCM_SHA384", "TLS.CORP.INVALID.", "F", "T", "ok", "F1,F2",
        ],
        types=[
            "time", "string", "addr", "port", "addr", "port",
            "string", "string", "string", "bool", "bool", "string", "vector[string]",
        ],
        path="ssl",
    )
    res_ssl = normalizer.normalize_envelope(_env("zeek", ssl_tsv))
    assert res_ssl.normalization_status == NormalizationStatusEnum.NORMALIZED
    ev_ssl = res_ssl.event
    assert ev_ssl.event_category == EventCategoryEnum.NETWORK
    assert ev_ssl.event_type == "network.connection"
    assert ev_ssl.severity == 1
    assert ev_ssl.domain == "tls.corp.invalid"
    assert ev_ssl.metadata["source_fields"]["log_type"] == "ssl"
    assert ev_ssl.metadata["source_fields"]["resumed"] is False
    assert ev_ssl.metadata["source_fields"]["established"] is True
    assert ev_ssl.metadata["source_fields"]["cert_chain_fuids"] == ["F1", "F2"]
    assert ev_ssl.metadata["source_fields"]["server_name"] == "TLS.CORP.INVALID."

    # 5. files.log TSV (fuid -> source_event_id when uid absent; hashes map; source column isolated)
    files_tsv = _zeek_tsv(
        [
            "ts", "fuid", "tx_hosts", "rx_hosts", "conn_uids", "source", "depth",
            "analyzers", "mime_type", "filename", "seen_bytes", "timedout", "md5", "sha256",
        ],
        [
            "1795600504.0", "FFile34", "198.51.100.80", "192.0.2.40", "CConnA,CConnB", "HTTP", "0",
            "SHA256,MD5", "application/x-dosexec", "payload.exe", "4096", "F", "c" * 32, "a" * 64,
        ],
        types=[
            "time", "string", "set[addr]", "set[addr]", "set[string]", "string", "count",
            "set[string]", "string", "string", "count", "bool", "string", "string",
        ],
        path="files",
    )
    res_files = normalizer.normalize_envelope(_env("zeek", files_tsv))
    assert res_files.normalization_status == NormalizationStatusEnum.NORMALIZED
    ev_files = res_files.event
    assert ev_files.source == SourceTypeEnum.ZEEK
    assert ev_files.event_category == EventCategoryEnum.FILE
    assert ev_files.event_type == "file.create"
    assert ev_files.severity == 1
    assert ev_files.file_hash == f"sha256:{'a' * 64}"
    assert ev_files.metadata["hashes"] == {"sha256": "a" * 64, "md5": "c" * 32}
    assert ev_files.metadata["source_event_id"] == "FFile34"
    assert ev_files.metadata["source_fields"]["source"] == "HTTP"
    assert ev_files.metadata["source_fields"]["tx_hosts"] == ["198.51.100.80"]
    assert ev_files.metadata["source_fields"]["conn_uids"] == ["CConnA", "CConnB"]
    assert ev_files.metadata["source_fields"]["seen_bytes"] == 4096
    assert ev_files.source_ip is None  # tx_hosts set is not fabricated into single source_ip

    # 6. weird.log TSV (notice boolean kept cleanly distinct from notice.log)
    weird_tsv = _zeek_tsv(
        ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "name", "addl", "notice", "peer"],
        ["1795600505.0", "CWeird34", "192.0.2.50", "55000", "198.51.100.90", "80", "bad_TCP_checksum", "-", "F", "worker-1"],
        types=["time", "string", "addr", "port", "addr", "port", "string", "string", "bool", "string"],
        path="weird",
    )
    res_weird = normalizer.normalize_envelope(_env("zeek", weird_tsv))
    assert res_weird.normalization_status == NormalizationStatusEnum.NORMALIZED
    ev_weird = res_weird.event
    assert ev_weird.event_category == EventCategoryEnum.NETWORK
    assert ev_weird.event_type == "network.alert"
    assert ev_weird.severity == 2
    assert ev_weird.metadata["source_fields"]["log_type"] == "weird"
    assert ev_weird.metadata["source_fields"]["name"] == "bad_TCP_checksum"
    assert ev_weird.metadata["source_fields"]["addl"] is None
    assert ev_weird.metadata["source_fields"]["notice"] is False

    # 7. notice.log TSV (severity mapping, src/dst fallback, suppress_for, actions)
    notice_tsv = _zeek_tsv(
        ["ts", "uid", "note", "msg", "sub", "src", "dst", "p", "proto", "n", "actions", "suppress_for", "severity"],
        ["1795600506.0", "CNotice34", "Scan::Port_Scan", "198.51.100.77 scanned 25 ports", "-", "198.51.100.77", "192.0.2.10", "22", "tcp", "25", "Notice::ACTION_LOG", "3600.0", "Critical"],
        types=["time", "string", "enum", "string", "string", "addr", "addr", "port", "enum", "count", "set[enum]", "interval", "string"],
        path="notice",
    )
    res_notice = normalizer.normalize_envelope(_env("zeek", notice_tsv))
    assert res_notice.normalization_status == NormalizationStatusEnum.NORMALIZED
    ev_notice = res_notice.event
    assert ev_notice.event_category == EventCategoryEnum.ALERT
    assert ev_notice.event_type == "alert.ids"
    assert ev_notice.severity == 4
    assert ev_notice.source_ip == "198.51.100.77"
    assert ev_notice.destination_ip == "192.0.2.10"
    assert ev_notice.protocol == ProtocolEnum.TCP
    assert ev_notice.destination_port is None  # p is not conflated unambiguously into destination_port
    assert ev_notice.metadata["source_severity"] == "Critical"
    assert ev_notice.metadata["source_fields"]["log_type"] == "notice"
    assert ev_notice.metadata["source_fields"]["p"] == 22
    assert ev_notice.metadata["source_fields"]["suppress_for"] == 3600.0
    assert ev_notice.metadata["source_fields"]["actions"] == ["Notice::ACTION_LOG"]


def test_zeek_tsv_directives_escapes_unset_inferred_paths_and_unknowns():
    parser = DeterministicSourceParser()
    normalizer = DeterministicEventNormalizer(parser=parser)

    # Custom #separator (\x3b), #unset_field (NA), #empty_field (NONE), WITHOUT #path,
    # plus Zeek TSV hex/backslash escapes and multi-byte UTF-8 escape \xc3\xa9 ("é")
    escaped_http = _zeek_tsv(
        ["ts", "uid", "id.orig_h", "id.resp_h", "method", "host", "uri", "orig_filenames", "referrer"],
        [
            "1795600600.0", "CEsc34", "192.0.2.10", "93.184.216.34", "GET",
            "esc.example.invalid",
            r"/caf\xc3\xa9?q=a\x20b\x3bc&path=C:\\tmp\\file",
            r"a\x2cb.txt;two.txt",
            r"http\x00bad",
        ],
        types=None,
        path=None,  # Inferred as HTTP from method+uri
        sep=";",
        sep_directive=r"\x3b",
        set_sep=";",  # intentional? wait set_sep uses comma when sep is ';'
        empty_field="NONE",
        unset_field="NA",
    ).replace("#set_separator;;", "#set_separator;,")
    # Build clean custom separator TSV where set_separator != field separator
    escaped_http_clean = "\n".join(
        [
            r"#separator \x3b",
            "#set_separator;,",
            "#empty_field;NONE",
            "#unset_field;NA",
            "#fields;ts;uid;id.orig_h;id.resp_h;method;host;uri;orig_filenames;user_agent;referrer;status_code",
            r"1795600600.0;CEsc34;192.0.2.10;93.184.216.34;GET;esc.example.invalid;/caf\xc3\xa9?q=a\x20b\x3bc&p=C:\\tmp;a\x2cb.txt,two.txt;NONE;NA;\x1bkeep",
        ]
    ).replace(r";\x1bkeep", ";404").replace("user_agent;referrer;status_code", "user_agent;referrer;status_code")

    res = normalizer.normalize_envelope(_env("zeek", escaped_http_clean))
    assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
    ev = res.event
    sf = ev.metadata["source_fields"]
    assert sf["log_type"] == "http"
    assert sf["uri"] == r"/café?q=a b;c&p=C:\tmp"
    assert sf["orig_filenames"] == ["a,b.txt", "two.txt"]
    assert sf["user_agent"] == ""  # NONE -> empty_field -> ""
    assert sf["referrer"] is None  # NA -> unset_field -> None
    assert sf["status_code"] == 404  # numeric coercion even without #types

    # Escaped NUL/ESC bytes (\x00, \x1b) must NEVER be decoded into raw control characters
    bad_ctrl_esc = _zeek_tsv(
        ["ts", "uid", "method", "uri"],
        ["1795600601.0", "CEscCtrl", "GET", r"/test\x00null\x1bansi"],
        path="http",
    )
    res_esc_ctrl = normalizer.normalize_envelope(_env("zeek", bad_ctrl_esc))
    assert res_esc_ctrl.normalization_status == NormalizationStatusEnum.NORMALIZED
    uri_out = res_esc_ctrl.event.metadata["source_fields"]["uri"]
    assert "\x00" not in uri_out and "\x1b" not in uri_out
    assert r"\x00" in uri_out and r"\x1b" in uri_out

    # Path inference without #path for ssl, files, weird, notice
    for fields, row, expected_lt in (
        (["ts", "uid", "cipher", "server_name"], ["1795600602.0", "U1", "TLS_AES_128", "sni.invalid"], "ssl"),
        (["ts", "fuid", "mime_type", "filename"], ["1795600603.0", "F1", "text/plain", "a.txt"], "files"),
        (["ts", "uid", "name", "notice"], ["1795600604.0", "W1", "window_recision", "F"], "weird"),
        (["ts", "uid", "note", "msg"], ["1795600605.0", "N1", "SSL::Invalid", "bad cert"], "notice"),
    ):
        tsv = _zeek_tsv(fields, row, path=None)
        ok, parsed, err = parser.parse(tsv, "zeek")
        assert ok, f"Failed {expected_lt}: {err}"
        assert parsed["log_type"] == expected_lt

    # Malformed records and cross-log conflicts fail cleanly
    for bad_tsv in (
        _zeek_tsv(["uid", "method", "uri"], ["U1", "GET", "/"], path="http"),  # missing ts
        _zeek_tsv(["ts", "uid", "method", "query"], ["1795600600.0", "U1", "GET", "q.invalid"], path="http"),  # query inside http
        _zeek_tsv(["ts", "uid", "cipher", "fuid"], ["1795600600.0", "U1", "AES", "F1"], path="ssl"),  # fuid inside ssl
        _zeek_tsv(["ts", "uid", "name", "note"], ["1795600600.0", "U1", "weird_name", "Scan::A"], path="weird"),  # note inside weird
        _zeek_tsv(["ts", "uid", "note", "notice"], ["1795600600.0", "U1", "Scan::A", "T"], path="notice"),  # notice bool inside notice
        _zeek_tsv(["ts", "uid", "status_code"], ["1795600600.0", "U1", "notanint"], path="http"),  # bad count
        _zeek_tsv(["ts", "uid", "method"], ["1795600600.0", "U1"], path="http"),  # column mismatch
    ):
        res_bad = normalizer.normalize_envelope(_env("zeek", bad_tsv))
        assert res_bad.normalization_status == NormalizationStatusEnum.FAILED
        assert res_bad.event is None

    # Unknown Zeek TSV log types -> UNSUPPORTED
    for unk_tsv in (
        _zeek_tsv(["ts", "id", "certificate.subject"], ["1795600606.0", "FX1", "CN=test"], path="x509"),
        _zeek_tsv(["ts", "id", "machine", "subsystem"], ["1795600606.0", "FPe1", "AMD64", "GUI"], path=None),
    ):
        res_unk = normalizer.normalize_envelope(_env("zeek", unk_tsv))
        assert res_unk.normalization_status == NormalizationStatusEnum.UNSUPPORTED
        assert res_unk.errors[0].category == ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE


# ---------------------------------------------------------------------------
# 2. Task B: Windows EventLog XML Authentication (7 EventIDs + Security)
# ---------------------------------------------------------------------------

def test_windows_event_log_all_seven_event_ids_and_logon_types():
    assert "windows_event_log" in SUPPORTED_PARSER_SOURCES
    assert SUPPORTED_WINDOWS_AUTH_EVENT_IDS == frozenset(
        {"4624", "4625", "4634", "4648", "4768", "4769", "4776"}
    )
    assert ALLOWED_CATEGORIES_BY_SOURCE["windows_event_log"] == {"auth", "unknown"}

    normalizer = DeterministicEventNormalizer()

    # Matrix of all 7 EventIDs (including success & failure status paths for 4768/4769/4776)
    cases = [
        (
            "4624",
            {
                "TargetUserName": "Alice.Admin",
                "TargetDomainName": "CORP",
                "SubjectUserName": "SYSTEM",
                "IpAddress": "203.0.113.10",
                "IpPort": "52100",
                "LogonType": "10",
                "AuthenticationPackageName": "Negotiate",
                "WorkstationName": "JUMPBOX-01",
            },
            "auth.logon",
            1,
            "alice.admin",
            "CORP",
            "203.0.113.10",
            52100,
            (10, "remote_interactive"),
        ),
        (
            "4625",
            {
                "TargetUserName": "bob",
                "TargetDomainName": "CORP",
                "IpAddress": "198.51.100.77",
                "IpPort": "61001",
                "LogonType": "3",
                "AuthenticationPackageName": "NTLM",
                "Status": "0xc000006d",
                "SubStatus": "0xc000006a",
                "WorkstationName": "ATTACKER-PC",
            },
            "auth.failure",
            2,
            "bob",
            "CORP",
            "198.51.100.77",
            61001,
            (3, "network"),
        ),
        (
            "4634",
            {
                "TargetUserName": "Alice.Admin",
                "TargetDomainName": "CORP",
                "LogonType": "2",
            },
            "auth.logoff",
            1,
            "alice.admin",
            "CORP",
            None,
            None,
            (2, "interactive"),
        ),
        (
            "4648",
            {
                "TargetUserName": "svc_backup",
                "TargetDomainName": "CORP",
                "SubjectUserName": "alice.admin",
                "IpAddress": "10.10.1.5",
                "IpPort": "0",
            },
            "auth.logon",
            1,
            "svc_backup",
            "CORP",
            "10.10.1.5",
            0,
            None,
        ),
        (
            "4768",
            {
                "TargetUserName": "krbtgt_user",
                "TargetDomainName": "CORP.LOCAL",
                "IpAddress": "::ffff:192.0.2.44",
                "IpPort": "49152",
                "Status": "0x0",
            },
            "auth.logon",
            1,
            "krbtgt_user",
            "CORP.LOCAL",
            "::ffff:c000:22c",
            49152,
            None,
        ),
        (
            "4768",
            {
                "TargetUserName": "krbtgt_user",
                "TargetDomainName": "CORP.LOCAL",
                "IpAddress": "192.0.2.44",
                "IpPort": "49153",
                "Status": "0x18",
            },
            "auth.failure",
            2,
            "krbtgt_user",
            "CORP.LOCAL",
            "192.0.2.44",
            49153,
            None,
        ),
        (
            "4769",
            {
                "TargetUserName": "alice@CORP.LOCAL",
                "TargetDomainName": "CORP.LOCAL",
                "IpAddress": "192.0.2.50",
                "IpPort": "50010",
                "Status": "0x0",
                "ServiceName": "MSSQLSvc/db01.corp.local",
            },
            "auth.logon",
            1,
            "alice@corp.local",
            "CORP.LOCAL",
            "192.0.2.50",
            50010,
            None,
        ),
        (
            "4769",
            {
                "TargetUserName": "alice@CORP.LOCAL",
                "TargetDomainName": "CORP.LOCAL",
                "IpAddress": "192.0.2.50",
                "Status": "0x7",
                "ServiceName": "cifs/dc01.corp.local",
            },
            "auth.failure",
            2,
            "alice@corp.local",
            "CORP.LOCAL",
            "192.0.2.50",
            None,
            None,
        ),
        (
            "4776",
            {
                "TargetUserName": "jdoe",
                "PackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
                "Workstation": "WKST-99",
                "Status": "0x0",
            },
            "auth.logon",
            1,
            "jdoe",
            None,
            None,
            None,
            None,
        ),
        (
            "4776",
            {
                "TargetUserName": "jdoe",
                "PackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
                "Workstation": "WKST-99",
                "Status": "0xc000006a",
            },
            "auth.failure",
            2,
            "jdoe",
            None,
            None,
            None,
            None,
        ),
    ]

    for eid, edata, exp_etype, exp_sev, exp_user, exp_dom, exp_ip, exp_port, exp_lt in cases:
        xml = _win_auth_xml(eid, event_record_id="77001", event_data=edata)
        res = normalizer.normalize_envelope(_env("windows_event_log", xml))
        assert res.normalization_status == NormalizationStatusEnum.NORMALIZED, (
            f"EventID {eid} warnings/errors: {res.warnings} / {res.errors}"
        )
        ev = res.event
        assert ev is not None
        assert ev.source == SourceTypeEnum.WINDOWS_EVENT_LOG
        assert ev.event_category == EventCategoryEnum.AUTH
        assert ev.event_type == exp_etype
        assert ev.severity == exp_sev
        assert ev.host == "DC-01.corp.local"
        assert ev.timestamp == "2026-11-25T09:55:00.125Z"
        assert ev.user == exp_user
        assert ev.source_ip == exp_ip
        assert ev.source_port == exp_port
        assert ev.metadata["user_domain"] == exp_dom
        assert ev.metadata["source_event_id"] == "77001"
        assert ev.metadata["pipeline_version"] == PIPELINE_VERSION
        sf = ev.metadata["source_fields"]
        assert sf["EventID"] == eid
        assert sf["auth_format"] == "windows_event_log_xml"
        if exp_lt is not None:
            assert sf["logon_type"] == exp_lt[0]
            assert sf["logon_type_name"] == exp_lt[1]
        assert validate_event_metadata(ev.metadata) == []
        disp, msgs = validate_normalized_event_semantics(ev.model_dump())
        assert disp == IngestionDisposition.ACCEPTED.value, msgs

    # Unknown LogonType (e.g. 99) keeps raw numeric value safely without inventing fake mapping
    unk_lt_xml = _win_auth_xml(
        "4624",
        event_data={"TargetUserName": "bob", "LogonType": "99", "IpAddress": "-", "IpPort": "-"},
    )
    res_unk_lt = normalizer.normalize_envelope(_env("windows_event_log", unk_lt_xml))
    assert res_unk_lt.normalization_status == NormalizationStatusEnum.NORMALIZED  # unset '-' produces no IP/port warnings
    sf_unk = res_unk_lt.event.metadata["source_fields"]
    assert sf_unk["LogonType"] == "99"
    assert sf_unk["logon_type"] == 99
    assert "logon_type_name" not in sf_unk
    assert res_unk_lt.event.source_ip is None
    assert res_unk_lt.event.source_port is None


def test_windows_event_log_security_required_fields_timezones_and_unsupported():
    parser = DeterministicSourceParser()
    normalizer = DeterministicEventNormalizer(parser=parser)

    # Required XML fields: missing EventID, missing TimeCreated/@SystemTime, missing Computer
    for bad_xml in (
        "<Event><System><TimeCreated SystemTime='2026-11-25T10:00:00Z'/><Computer>DC-01</Computer></System></Event>",
        _win_auth_xml("4624", include_time_created=False),
        _win_auth_xml("4624", time_created=None),
        _win_auth_xml("4624", include_computer=False),
        _win_auth_xml("4624", computer="   "),
        "<WrongRoot><System><EventID>4624</EventID></System></WrongRoot>",
        "<Event><System><EventID>4624</EventID>",  # malformed XML
        f"<Event><System><EventID>{'9' * 5000}</EventID><TimeCreated SystemTime='2026-11-25T10:00:00Z'/><Computer>DC-01</Computer></System></Event>",
    ):
        ok, _, err = parser.parse(bad_xml, "windows_event_log")
        assert ok is False and err is not None
        res_bad = normalizer.normalize_envelope(_env("windows_event_log", bad_xml))
        assert res_bad.normalization_status == NormalizationStatusEnum.FAILED
        assert res_bad.event is None

    # XXE / DOCTYPE / ENTITY rejection without leaking secret
    secret = "WIN_XXE_SECRET_34"
    xxe_xml = (
        f"<!DOCTYPE foo [<!ENTITY xxe '{secret}'>]>"
        + _win_auth_xml("4624", event_data={"TargetUserName": "&xxe;"})
    )
    ok_xxe, _, err_xxe = parser.parse(xxe_xml, "windows_event_log")
    assert ok_xxe is False and "DOCTYPE" in (err_xxe or "")
    res_xxe = normalizer.normalize_envelope(_env("windows_event_log", xxe_xml))
    assert res_xxe.normalization_status == NormalizationStatusEnum.FAILED
    assert secret not in json.dumps(res_xxe.model_dump())

    # Unsupported EventIDs (4688, 1102, 9999) route as UNSUPPORTED
    for unsup_eid in ("4688", "1102", "9999"):
        unsup_xml = _win_auth_xml(unsup_eid)
        res_u = normalizer.normalize_envelope(_env("windows_event_log", unsup_xml))
        assert res_u.normalization_status == NormalizationStatusEnum.UNSUPPORTED
        assert res_u.event is None
        assert res_u.errors[0].category == ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE

    # Aware non-UTC timestamp (+05:30) converts to UTC; naive rejects by default and succeeds with fallback tz
    ist_xml = _win_auth_xml("4624", time_created="2026-11-25T15:25:00+05:30", event_data={"TargetUserName": "alice"})
    res_ist = normalizer.normalize_envelope(_env("windows_event_log", ist_xml))
    assert res_ist.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert res_ist.event.timestamp == "2026-11-25T09:55:00.000Z"

    naive_xml = _win_auth_xml("4624", time_created="2026-11-25T09:55:00", event_data={"TargetUserName": "alice"})
    assert normalizer.normalize_envelope(_env("windows_event_log", naive_xml)).normalization_status == NormalizationStatusEnum.FAILED
    fallback_norm = DeterministicEventNormalizer(naive_timestamp_timezone="UTC")
    res_naive_ok = fallback_norm.normalize_envelope(_env("windows_event_log", naive_xml))
    assert res_naive_ok.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS
    assert res_naive_ok.event.timestamp == "2026-11-25T09:55:00.000Z"

    # Contradictory category for windows_event_log rejected by SemanticEventValidator
    sample_valid = normalizer.normalize_envelope(
        _env("windows_event_log", _win_auth_xml("4624", event_data={"TargetUserName": "alice"}))
    ).event.model_dump()
    sample_valid["event_category"] = "network"
    sample_valid["event_type"] = "network.connection"
    disp_bad, _ = validate_normalized_event_semantics(sample_valid)
    assert disp_bad == IngestionDisposition.REJECTED.value


# ---------------------------------------------------------------------------
# 3. Task C: Linux sudo / su Syslog (+ sshd preservation & negative checks)
# ---------------------------------------------------------------------------

def test_linux_sudo_su_authentication_positive_negative_and_redaction():
    normalizer = DeterministicEventNormalizer()

    # 1. sudo success with COMMAND secret redaction
    sudo_ok = (
        "2026-11-25T09:55:00Z bastion-01 sudo[4100]: "
        "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/curl --password=SudoSecret34 https://u:Pw34@api.local/x"
    )
    res_sudo = normalizer.normalize_envelope(_env("auth", sudo_ok))
    assert res_sudo.normalization_status == NormalizationStatusEnum.NORMALIZED
    ev_s = res_sudo.event
    assert ev_s.event_category == EventCategoryEnum.AUTH
    assert ev_s.event_type == "auth.logon"
    assert ev_s.severity == 1
    assert ev_s.host == "bastion-01"
    assert ev_s.process == "sudo"
    assert ev_s.protocol is None
    assert ev_s.user == "alice"
    assert ev_s.command_line is not None
    assert "SudoSecret34" not in ev_s.command_line and "Pw34" not in ev_s.command_line
    assert "[REDACTED]" in ev_s.command_line
    sf_s = ev_s.metadata["source_fields"]
    assert sf_s["auth_format"] == "linux_sudo_syslog"
    assert sf_s["target_user"] == "root"
    assert sf_s["tty"] == "pts/0"
    assert sf_s["working_directory"] == "/home/alice"
    assert "SudoSecret34" not in sf_s["command"] and "Pw34" not in sf_s["command"]

    # 2. sudo failures (incorrect password, NOT in sudoers, password required, pam_unix sudo:auth)
    for sudo_fail in (
        "2026-11-25T09:55:01Z bastion-01 sudo[4101]: alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/su",
        "2026-11-25T09:55:02Z bastion-01 sudo[4102]: bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh",
        "2026-11-25T09:55:03Z bastion-01 sudo: bob : a password is required ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/id",
        "2026-11-25T09:55:04Z bastion-01 sudo[4104]: pam_unix(sudo:auth): authentication failure; logname=bob uid=1001 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=bob",
    ):
        r = normalizer.normalize_envelope(_env("auth", sudo_fail))
        assert r.normalization_status == NormalizationStatusEnum.NORMALIZED
        assert r.event.event_type == "auth.failure"
        assert r.event.severity == 2
        assert r.event.user in ("alice", "bob")
        assert r.event.source_ip is None

    # 3. sudo PAM session opened & closed
    sudo_pam_open = "2026-11-25T09:55:05Z bastion-01 sudo[4105]: pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)"
    r_open = normalizer.normalize_envelope(_env("auth", sudo_pam_open))
    assert r_open.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert r_open.event.event_type == "auth.logon"
    assert r_open.event.user == "alice"
    assert r_open.event.metadata["source_fields"]["target_user"] == "root"

    sudo_pam_close = "2026-11-25T09:55:06Z bastion-01 sudo[4105]: pam_unix(sudo:session): session closed for user root"
    r_close = normalizer.normalize_envelope(_env("auth", sudo_pam_close))
    assert r_close.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert r_close.event.event_type == "auth.logoff"

    # 4. su / su-l success & failure fixtures
    for line, exp_etype, exp_user, exp_target in (
        ("2026-11-25T09:56:00Z bastion-01 su[5001]: Successful su for root by alice", "auth.logon", "alice", "root"),
        ("2026-11-25T09:56:01Z bastion-01 su[5002]: (to root) alice on pts/0", "auth.logon", "alice", "root"),
        ("2026-11-25T09:56:02Z bastion-01 su[5003]: FAILED su for root by charlie", "auth.failure", "charlie", "root"),
        ("2026-11-25T09:56:03Z bastion-01 su-l[5004]: FAILED SU (to root) charlie on pts/1", "auth.failure", "charlie", "root"),
        ("2026-11-25T09:56:04Z bastion-01 su[5005]: pam_unix(su:session): session opened for user postgres(uid=26) by ops(uid=1000)", "auth.logon", "ops", "postgres"),
        ("2026-11-25T09:56:05Z bastion-01 su-l[5006]: pam_unix(su-l:session): session closed for user root", "auth.logoff", "root", "root"),
        ("2026-11-25T09:56:06Z bastion-01 su[5007]: pam_unix(su:auth): authentication failure; logname=dave uid=1002 euid=0 tty=pts/2 ruser=dave rhost=  user=root", "auth.failure", "dave", "root"),
    ):
        r_su = normalizer.normalize_envelope(_env("auth", line))
        assert r_su.normalization_status == NormalizationStatusEnum.NORMALIZED
        assert r_su.event.event_category == EventCategoryEnum.AUTH
        assert r_su.event.event_type == exp_etype
        assert r_su.event.user == exp_user
        assert r_su.event.metadata["source_fields"]["target_user"] == exp_target
        assert r_su.event.metadata["source_fields"]["auth_format"] == "linux_su_syslog"
        assert r_su.event.command_line is None

    # 5. Negative/incomplete/arbitrary syslog lines must NOT classify as auth success
    secret = "DO_NOT_LEAK_SUDO_BAD"
    for bad_auth in (
        f"2026-11-25T09:57:00Z bastion-01 sudo[1]: {secret} : TTY=pts/0",
        "2026-11-25T09:57:01Z bastion-01 sudo[1]: alice : PWD=/tmp ; USER=root",  # missing COMMAND
        "2026-11-25T09:57:02Z bastion-01 sudo[1]: alice : random operational notice ; TTY=pts/0",
        "2026-11-25T09:57:03Z bastion-01 su[1]: unknown status message for user root",
        "2026-11-25T09:57:04Z bastion-01 cron[100]: (root) CMD (/usr/bin/backup)",
        "2026-11-25T09:57:05Z bastion-01 sudo[1]: pam_unix(sshd:session): session opened for user root by alice",
    ):
        res_bad = normalizer.normalize_envelope(_env("auth", bad_auth))
        assert res_bad.normalization_status == NormalizationStatusEnum.FAILED
        assert res_bad.event is None
        assert secret not in json.dumps(res_bad.model_dump())

    # 6. sshd regression preserved
    sshd_line = "2026-11-25T09:58:00Z bastion-01 sshd[700]: Accepted publickey for ops from 203.0.113.55 port 50000 ssh2"
    res_sshd = normalizer.normalize_envelope(_env("auth", sshd_line))
    assert res_sshd.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert res_sshd.event.protocol == ProtocolEnum.SSH
    assert res_sshd.event.metadata["source_fields"]["auth_format"] == "linux_sshd_syslog"


# ---------------------------------------------------------------------------
# 4. Task D & Service/API End-to-End Parity: PIPELINE_VERSION = 0.2.1
# ---------------------------------------------------------------------------

def test_pipeline_version_0_2_1_emitted_and_service_http_end_to_end():
    assert PIPELINE_VERSION == "0.2.1"

    session = InMemoryDay34Session()
    app = create_app()

    async def _override_db():
        yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            # 1. Windows EventLog XML end-to-end through HTTP POST /api/v1/events/ingest & GET
            win_xml = _win_auth_xml(
                "4625",
                event_data={
                    "TargetUserName": "CORP\\target.user",
                    "IpAddress": "198.51.100.200",
                    "IpPort": "54321",
                    "LogonType": "10",
                },
            )
            r_win = client.post("/api/v1/events/ingest", json=_env("windows_event_log", win_xml))
            assert r_win.status_code == 201
            win_body = r_win.json()
            assert win_body["normalization_status"] == "normalized"
            win_det = client.get(f"/api/v1/events/normalized/{win_body['event_id']}")
            assert win_det.status_code == 200
            win_json = win_det.json()
            assert win_json["source_type"] == "windows_event_log"
            assert win_json["event_type"] == "auth.failure"
            assert win_json["metadata"]["pipeline_version"] == "0.2.1"
            assert win_json["metadata"]["source_fields"]["logon_type"] == 10
            assert win_json["metadata"]["source_fields"]["logon_type_name"] == "remote_interactive"

            # 2. Non-XML payload sent as windows_event_log fails structural validation cleanly (422)
            r_bad_xml = client.post("/api/v1/events/ingest", json=_env("windows_event_log", '{"not": "xml"}'))
            assert r_bad_xml.status_code == 422

            # 3. Unsupported sources (auditd, osquery) stay unsupported without fabricating normalized records
            r_auditd = client.post("/api/v1/events/ingest", json=_env("auditd", "type=USER_AUTH msg=audit(1): pid=1"))
            assert r_auditd.status_code == 201
            assert r_auditd.json()["normalization_status"] == "unsupported"
            assert r_auditd.json()["event_id"] is None

            # 4. PIPELINE_VERSION == 0.2.1 verified across Suricata, Sysmon, Zeek, and Auth (sudo)
            normalizer = DeterministicEventNormalizer()
            for src, payload in (
                (
                    "suricata",
                    json.dumps({"timestamp": "2026-11-25T09:50:00Z", "event_type": "flow", "host": "fw-01"}),
                ),
                (
                    "sysmon",
                    "<Event><System><EventID>1</EventID><TimeCreated SystemTime='2026-11-25T09:50:00Z'/><Computer>wkst-01</Computer></System><EventData><Data Name='Image'>C:\\Windows\\cmd.exe</Data></EventData></Event>",
                ),
                (
                    "zeek",
                    _zeek_tsv(["ts", "uid", "method", "uri", "host"], ["1795600200.0", "CH1", "GET", "/ok", "ex.invalid"], path="http"),
                ),
                (
                    "auth",
                    "2026-11-25T09:50:00Z host-01 sudo[10]: alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/id",
                ),
            ):
                res = normalizer.normalize_envelope(_env(src, payload))
                assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
                assert res.event.metadata["pipeline_version"] == "0.2.1"

            # 5. SemanticEventValidator + NormalizationService direct persistence check
            async def _run_svc():
                svc = NormalizationService(validator=SemanticEventValidator())
                raw_win = RawEventEnvelope(
                    id=99,
                    ingestion_id=str(uuid4()),
                    source_type="windows_event_log",
                    sensor_id="dc-01",
                    ingest_time="2026-11-25T10:00:00Z",
                    raw_hash=compute_raw_hash(win_xml),
                    raw_payload=win_xml,
                    payload_size_bytes=len(win_xml.encode("utf-8")),
                    possible_duplicate=False,
                    processing_status="accepted",
                    received_at=datetime.now(timezone.utc),
                )
                session.raw_rows.append(raw_win)
                rec = await svc.normalize_and_persist(session, raw_win)
                assert rec.normalization_status == "normalized"
                assert rec.source_type == "windows_event_log"
                assert rec.event_metadata["pipeline_version"] == "0.2.1"

            asyncio.run(_run_svc())
    finally:
        app.dependency_overrides.clear()
