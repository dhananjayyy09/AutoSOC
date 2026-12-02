"""
AutoSOC Day 28 - Reconciled Deterministic Detection Rules Verification Tests

Validates Pranjal's Day 28 deterministic rule edge cases, Zeek DNS NXDOMAIN /
anomalous subdomain burst rules, strict normalization eligibility, replay/duplicate
guards, and real `DeterministicEventNormalizer` telemetry through DJ's canonical
`DeterministicDetectionEngine` and `RuleRegistry`.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
import sys
import unittest
from uuid import uuid4

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.detection.engine import DeterministicDetectionEngine
from app.detection.rules import (
    DEFAULT_AUTH_FAILURE_THRESHOLD,
    DEFAULT_DETECTION_WINDOW_SECONDS,
    DEFAULT_DNS_BURST_THRESHOLD,
    build_default_rule_registry,
)
from app.events.normalizer import DeterministicEventNormalizer, NormalizationResult
from app.events.parser import DeterministicSourceParser
from app.events.schemas import (
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
)
from app.events.validation import compute_raw_hash

STANDARD_DNS_FIELDS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "trans_id",
    "rtt",
    "query",
    "qclass",
    "qclass_name",
    "qtype",
    "qtype_name",
    "rcode",
    "rcode_name",
    "AA",
    "TC",
    "RD",
    "RA",
    "Z",
    "answers",
    "TTLs",
    "rejected",
]

STANDARD_DNS_TYPES = [
    "time",
    "string",
    "addr",
    "port",
    "addr",
    "port",
    "enum",
    "count",
    "interval",
    "string",
    "count",
    "string",
    "count",
    "string",
    "count",
    "string",
    "bool",
    "bool",
    "bool",
    "bool",
    "count",
    "vector[string]",
    "vector[interval]",
    "bool",
]

STANDARD_CONN_FIELDS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
    "local_orig",
    "local_resp",
    "missed_bytes",
    "history",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    "tunnel_parents",
]

STANDARD_CONN_TYPES = [
    "time",
    "string",
    "addr",
    "port",
    "addr",
    "port",
    "enum",
    "string",
    "interval",
    "count",
    "count",
    "string",
    "bool",
    "bool",
    "count",
    "string",
    "count",
    "count",
    "count",
    "count",
    "set[string]",
]


def _iso_utc(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc_dt.microsecond // 1000:03d}Z"


def _normalize_auth_line(
    normalizer: DeterministicEventNormalizer,
    *,
    ts: datetime,
    host: str = "bastion-01",
    pid: int = 4100,
    message: str,
    sensor_id: str = "auth-sensor-01",
    ingest_time: str = "2026-12-01T10:15:00.000Z",
) -> NormalizedSecurityEvent:
    raw_payload = f"{_iso_utc(ts)} {host} sshd[{pid}]: {message}"
    env = {
        "ingestion_id": str(uuid4()),
        "source_type": "auth",
        "sensor_id": sensor_id,
        "ingest_time": ingest_time,
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }
    res = normalizer.normalize_envelope(env)
    assert res.normalization_status in (
        NormalizationStatusEnum.NORMALIZED,
        NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS,
    ), f"Auth normalization unexpectedly failed: {res.errors}"
    assert res.event is not None
    return res.event


def _normalize_zeek_dns_tsv(
    normalizer: DeterministicEventNormalizer,
    *,
    ts: datetime,
    uid: str,
    src_ip: str,
    src_port: int = 53000,
    dst_ip: str = "192.0.2.53",
    dst_port: int = 53,
    query: str,
    qtype_name: str = "A",
    rcode: int = 3,
    rcode_name: str = "NXDOMAIN",
    answers: str = "(empty)",
    ttls: str = "(empty)",
    sensor_id: str = "zeek-dns-sensor-01",
) -> NormalizedSecurityEvent:
    epoch_str = f"{ts.timestamp():.6f}"
    row = [
        epoch_str,
        uid,
        src_ip,
        str(src_port),
        dst_ip,
        str(dst_port),
        "udp",
        "4242",
        "0.012",
        query,
        "1",
        "C_INTERNET",
        "1",
        qtype_name,
        str(rcode),
        rcode_name,
        "F",
        "F",
        "T",
        "T",
        "0",
        answers,
        ttls,
        "F",
    ]
    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tdns",
        "\t".join(["#fields", *STANDARD_DNS_FIELDS]),
        "\t".join(["#types", *STANDARD_DNS_TYPES]),
        "\t".join(row),
    ]
    raw_payload = "\n".join(lines)
    env = {
        "ingestion_id": str(uuid4()),
        "source_type": "zeek",
        "sensor_id": sensor_id,
        "ingest_time": "2026-12-01T10:15:00.000Z",
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }
    res = normalizer.normalize_envelope(env)
    assert res.normalization_status in (
        NormalizationStatusEnum.NORMALIZED,
        NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS,
    ), f"Zeek DNS normalization unexpectedly failed: {res.errors}"
    assert res.event is not None
    return res.event


def _normalize_zeek_conn_tsv(
    normalizer: DeterministicEventNormalizer,
    *,
    ts: datetime,
    uid: str,
    src_ip: str = "192.0.2.15",
    src_port: int = 51000,
    dst_ip: str = "198.51.100.20",
    dst_port: int = 443,
    sensor_id: str = "zeek-conn-sensor-01",
) -> NormalizedSecurityEvent:
    epoch_str = f"{ts.timestamp():.6f}"
    row = [
        epoch_str,
        uid,
        src_ip,
        str(src_port),
        dst_ip,
        str(dst_port),
        "tcp",
        "tls",
        "0.420",
        "512",
        "2048",
        "SF",
        "T",
        "F",
        "0",
        "ShADadFf",
        "6",
        "840",
        "5",
        "2300",
        "(empty)",
    ]
    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "\t".join(["#fields", *STANDARD_CONN_FIELDS]),
        "\t".join(["#types", *STANDARD_CONN_TYPES]),
        "\t".join(row),
    ]
    raw_payload = "\n".join(lines)
    env = {
        "ingestion_id": str(uuid4()),
        "source_type": "zeek",
        "sensor_id": sensor_id,
        "ingest_time": "2026-12-01T10:15:00.000Z",
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }
    res = normalizer.normalize_envelope(env)
    assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert res.event is not None
    return res.event


def _make_normalized_dict(
    *,
    timestamp: str,
    source: str = "auth",
    event_category: str = "auth",
    event_type: str = "auth.failure",
    host: str = "bastion-01",
    severity: int = 2,
    user: str | None = "alice",
    source_ip: str | None = "203.0.113.10",
    destination_ip: str | None = None,
    domain: str | None = None,
    raw_event: str = "synthetic event",
    source_fields: dict | None = None,
    raw_hash: str | None = None,
    possible_duplicate: bool | None = None,
    event_id: str | None = None,
    ingestion_id: str | None = None,
) -> dict:
    resolved_event_id = event_id or str(uuid4())
    resolved_ingestion_id = ingestion_id or str(uuid4())
    resolved_hash = (
        raw_hash
        if raw_hash is not None
        else compute_raw_hash(f"{resolved_event_id}:{timestamp}:{raw_event}")
    )
    return {
        "event_id": resolved_event_id,
        "ingestion_id": resolved_ingestion_id,
        "timestamp": timestamp,
        "source": source,
        "event_category": event_category,
        "event_type": event_type,
        "host": host,
        "severity": severity,
        "raw_event": raw_event,
        "user": user,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": None,
        "destination_port": None,
        "protocol": None,
        "process": None,
        "file_hash": None,
        "domain": domain,
        "command_line": None,
        "metadata": {
            "ingest_time": "2026-12-01T10:15:00.000Z",
            "pipeline_version": "0.2.0",
            "raw_hash": resolved_hash,
            "possible_duplicate": possible_duplicate,
            "source_fields": dict(source_fields) if source_fields is not None else {},
        },
    }


class TestDay28CanonicalRegistryContracts(unittest.TestCase):
    """Verify reconciled canonical RuleRegistry configuration without confidence scores."""

    def test_registry_has_four_canonical_rules_and_no_confidence_field(self) -> None:
        registry = build_default_rule_registry()
        defs = registry.list_definitions()
        self.assertEqual(
            [d.rule_id for d in defs],
            ["DET-AUTH-001", "DET-AUTH-002", "DET-DNS-001", "DET-NET-001"],
        )

        engine = DeterministicDetectionEngine(registry=registry)
        outcome = engine.evaluate_events([])
        self.assertEqual(outcome.candidates, [])
        self.assertEqual(outcome.evaluated_events, 0)
        self.assertEqual(outcome.skipped_ineligible_events, 0)
        self.assertEqual(outcome.rules_executed, 4)


class TestDay28Rule1RepeatedAuthFailuresBySourceIp(unittest.TestCase):
    """Reconciled `DET-AUTH-001` IPv4, canonical IPv6, 300s boundary, and burst checks."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
        self.engine = DeterministicDetectionEngine()
        self.base_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_positive_ipv4_end_to_end_and_contract_fields(self) -> None:
        events = [
            _normalize_auth_line(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 30),
                pid=4100 + idx,
                message=f"Failed password for user{idx} from 203.0.113.50 port {51000 + idx} ssh2",
            )
            for idx in range(DEFAULT_AUTH_FAILURE_THRESHOLD)
        ]

        outcome = self.engine.evaluate_events(events)
        self.assertEqual(len(outcome.candidates), 1)
        cand = outcome.candidates[0]
        self.assertEqual(cand.rule_id, "DET-AUTH-001")
        self.assertEqual(cand.severity, 3)
        self.assertEqual(cand.matched_event_count, 5)
        self.assertEqual(cand.source_ip, "203.0.113.50")
        self.assertEqual(cand.first_observed_timestamp, _iso_utc(self.base_ts))
        self.assertEqual(
            cand.last_observed_timestamp, _iso_utc(self.base_ts + timedelta(seconds=120))
        )
        self.assertFalse(hasattr(cand, "confidence"))

    def test_positive_canonical_ipv6_grouping(self) -> None:
        ipv6_variants = [
            "2001:0db8::50",
            "2001:db8:0:0::50",
            "2001:0db8:0000:0000::50",
            "2001:db8::50",
            "2001:0DB8::50",
        ]
        events = [
            _normalize_auth_line(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 20),
                pid=4200 + idx,
                message=f"Failed password for admin{idx} from {ip_str} port 52000 ssh2",
            )
            for idx, ip_str in enumerate(ipv6_variants)
        ]

        outcome = self.engine.evaluate_events(events, rule_ids=["DET-AUTH-001"])
        self.assertEqual(len(outcome.candidates), 1)
        self.assertEqual(outcome.candidates[0].source_ip, "2001:db8::50")
        self.assertEqual(outcome.candidates[0].matched_event_count, 5)

    def test_exact_300s_inclusive_window_boundary_vs_300001ms_expiry(self) -> None:
        inclusive = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(milliseconds=ms)),
                source_ip="203.0.113.71",
                user=f"acct{i}",
            )
            for i, ms in enumerate([0, 60_000, 120_000, 240_000, 300_000])
        ]
        self.assertEqual(
            len(self.engine.evaluate_events(inclusive, rule_ids=["DET-AUTH-001"]).candidates),
            1,
        )

        expired = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(milliseconds=ms)),
                source_ip="203.0.113.72",
                user=f"acct{i}",
            )
            for i, ms in enumerate([0, 80_000, 160_000, 240_000, 300_001])
        ]
        self.assertEqual(
            self.engine.evaluate_events(expired, rule_ids=["DET-AUTH-001"]).candidates,
            [],
        )

    def test_sub_threshold_and_benign_auth_logon_logoff_exclusions(self) -> None:
        events = [
            _normalize_auth_line(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=i * 15),
                pid=4300 + i,
                message=f"Failed password for user{i} from 203.0.113.99 port 4900{i} ssh2",
            )
            for i in range(4)
        ]
        for i in range(4):
            events.append(
                _normalize_auth_line(
                    self.normalizer,
                    ts=self.base_ts + timedelta(seconds=100 + i * 5),
                    pid=4400 + i,
                    message=f"Accepted publickey for svc_deploy from 203.0.113.99 port 4910{i} ssh2",
                )
            )
        for i in range(2):
            events.append(
                _normalize_auth_line(
                    self.normalizer,
                    ts=self.base_ts + timedelta(seconds=130 + i * 5),
                    pid=4500 + i,
                    message="pam_unix(sshd:session): session closed for user svc_deploy",
                )
            )
        outcome = self.engine.evaluate_events(events)
        self.assertEqual(outcome.evaluated_events, 10)
        self.assertEqual(outcome.candidates, [])

    def test_destination_ip_never_treated_as_source_ip(self) -> None:
        events = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 10)),
                source_ip=None,
                destination_ip="203.0.113.88",
                user=f"u{i}",
            )
            for i in range(6)
        ]
        self.assertEqual(
            self.engine.evaluate_events(events, rule_ids=["DET-AUTH-001"]).candidates,
            [],
        )

    def test_uses_event_timestamp_not_ingest_time(self) -> None:
        events = [
            _normalize_auth_line(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=i * 120),
                pid=4600 + i,
                message=f"Failed password for user{i} from 203.0.113.66 port 50000 ssh2",
                ingest_time="2026-12-01T12:00:00.000Z",
            )
            for i in range(5)
        ]
        self.assertEqual(
            self.engine.evaluate_events(events, rule_ids=["DET-AUTH-001"]).candidates,
            [],
        )

    def test_out_of_order_inputs_burst_coalescing_and_multi_burst_splitting(self) -> None:
        burst_one = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 15)),
                source_ip="203.0.113.111",
                user=f"b1u{i}",
            )
            for i in range(7)
        ]
        burst_two = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=450 + i * 20)),
                source_ip="203.0.113.111",
                user=f"b2u{i}",
            )
            for i in range(5)
        ]
        ordered = burst_one + burst_two
        shuffled = list(ordered)
        random.Random(28).shuffle(shuffled)

        c_ord = self.engine.evaluate_events(ordered, rule_ids=["DET-AUTH-001"]).candidates
        c_shuf = self.engine.evaluate_events(shuffled, rule_ids=["DET-AUTH-001"]).candidates
        self.assertEqual(len(c_ord), 2)
        self.assertEqual(c_ord[0].matched_event_count, 7)
        self.assertEqual(c_ord[1].matched_event_count, 5)
        self.assertEqual([c.dedup_key for c in c_ord], [c.dedup_key for c in c_shuf])


class TestDay28Rule2RepeatedAuthFailuresByAccount(unittest.TestCase):
    """Reconciled `DET-AUTH-002` distributed brute force and domain/placeholder hygiene."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
        self.engine = DeterministicDetectionEngine()
        self.base_ts = datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)

    def test_distributed_multi_ip_failures_against_single_account(self) -> None:
        attacker_ips = [
            "192.0.2.10",
            "198.51.100.11",
            "203.0.113.12",
            "192.0.2.13",
            "198.51.100.14",
        ]
        events = [
            _normalize_auth_line(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 25),
                host=f"bastion-0{(idx % 2) + 1}",
                pid=5100 + idx,
                message=f"Failed password for invalid user alice from {ip_addr} port 55000 ssh2",
            )
            for idx, ip_addr in enumerate(attacker_ips)
        ]

        outcome = self.engine.evaluate_events(events)
        self.assertEqual(len(outcome.candidates), 1)
        cand = outcome.candidates[0]
        self.assertEqual(cand.rule_id, "DET-AUTH-002")
        self.assertEqual(cand.user, "alice")
        self.assertEqual(cand.matched_event_count, 5)

    def test_domain_and_case_normalization_groups_consistently(self) -> None:
        user_forms = ["CORP\\Alice", "corp\\alice", "ALICE", " alice ", "Alice"]
        events = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 15)),
                source_ip=f"198.51.100.{20 + i}",
                user=u,
            )
            for i, u in enumerate(user_forms)
        ]
        cands = self.engine.evaluate_events(events, rule_ids=["DET-AUTH-002"]).candidates
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].user, "alice")

    def test_placeholder_and_missing_user_excluded(self) -> None:
        placeholders = [None, "", "-", "(empty)", "null", "unknown", "n/a", "   "]
        events = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 10)),
                source_ip=f"203.0.113.{30 + i}",
                host="target_host_name",
                user=u,
            )
            for i, u in enumerate(placeholders)
        ]
        self.assertEqual(
            self.engine.evaluate_events(events, rule_ids=["DET-AUTH-002"]).candidates,
            [],
        )


class TestDay28Rule3ReconciledDnsDetections(unittest.TestCase):
    """Reconciled `DET-DNS-001` Zeek NXDOMAIN bursts & anomalous subdomain tunneling bursts."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
        self.engine = DeterministicDetectionEngine()
        self.base_ts = datetime(2026, 12, 1, 13, 0, 0, tzinfo=timezone.utc)

    def test_nxdomain_burst_detected_under_canonical_det_dns_001(self) -> None:
        domains = [
            "xk92mp1a.badcorp.invalid",
            "qy71zt8c.badcorp.invalid",
            "ab34cd56.badcorp.invalid",
            "mn88op12.badcorp.invalid",
            "uv45wx67.badcorp.invalid",
        ]
        events = [
            _normalize_zeek_dns_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 20),
                uid=f"CDnsNx{idx}",
                src_ip="198.51.100.77",
                dst_ip="192.0.2.53",
                query=dom,
                rcode=3,
                rcode_name="NXDOMAIN",
            )
            for idx, dom in enumerate(domains)
        ]

        outcome = self.engine.evaluate_events(events, rule_ids=["DET-DNS-001"])
        self.assertEqual(len(outcome.candidates), 1)
        cand = outcome.candidates[0]
        self.assertEqual(cand.rule_id, "DET-DNS-001")
        self.assertEqual(cand.severity, 3)
        self.assertEqual(cand.matched_event_count, DEFAULT_DNS_BURST_THRESHOLD)
        self.assertEqual(cand.source_ip, "198.51.100.77")
        self.assertEqual(cand.destination_ip, "192.0.2.53")
        self.assertIn("NXDOMAIN", cand.matched_condition_summary)

    def test_excludes_repeated_same_domain_nxdomain_and_noerror(self) -> None:
        same_domain_retries = [
            _normalize_zeek_dns_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 10),
                uid=f"CDnsRetry{idx}",
                src_ip="198.51.100.78",
                query="single-printer.corp.invalid",
                rcode=3,
                rcode_name="NXDOMAIN",
            )
            for idx in range(8)
        ]
        self.assertEqual(
            self.engine.evaluate_events(same_domain_retries, rule_ids=["DET-DNS-001"]).candidates,
            [],
        )

        noerror_events = [
            _normalize_zeek_dns_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 10),
                uid=f"CDnsOk{idx}",
                src_ip="198.51.100.79",
                query=f"svc{idx}.healthy.invalid",
                rcode=0,
                rcode_name="NOERROR",
                answers="192.0.2.100",
                ttls="60.0",
            )
            for idx in range(6)
        ]
        self.assertEqual(
            self.engine.evaluate_events(noerror_events, rule_ids=["DET-DNS-001"]).candidates,
            [],
        )

    def test_isolates_client_source_ip_from_resolver_destination_ip(self) -> None:
        events = [
            _normalize_zeek_dns_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 10),
                uid=f"CDnsClient{idx}",
                src_ip=f"198.51.100.{10 + idx}",
                dst_ip="192.0.2.53",
                query=f"missing{idx}.test.invalid",
                rcode=3,
                rcode_name="NXDOMAIN",
            )
            for idx in range(5)
        ]
        self.assertEqual(
            self.engine.evaluate_events(events, rule_ids=["DET-DNS-001"]).candidates,
            [],
        )

    def test_subdomain_tunneling_burst_detected_and_apex_excluded(self) -> None:
        tunnel_queries = [
            "4a6f686e446f6530303031deadbeefcafe01.c2tun.invalid",
            "7365637265742d6368756e6b2d3032deadbe.c2tun.invalid",
            "a1b2c3d4e5f6070809101112131415161718.c2tun.invalid",
            "exfilpayloadchunknumber04feedface0004.c2tun.invalid",
            "chunk05.sub05.lvl05.deepprefixpayload24chars.c2tun.invalid",
        ]
        events = [
            _normalize_zeek_dns_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 25),
                uid=f"CTun{idx}",
                src_ip="198.51.100.88",
                dst_ip="192.0.2.53",
                query=dom,
                qtype_name="TXT",
                rcode=0,
                rcode_name="NOERROR",
                answers="ack",
                ttls="5.0",
            )
            for idx, dom in enumerate(tunnel_queries)
        ]
        cands = self.engine.evaluate_events(events, rule_ids=["DET-DNS-001"]).candidates
        burst_cands = [c for c in cands if c.matched_event_count == 5]
        self.assertEqual(len(burst_cands), 1)
        self.assertEqual(burst_cands[0].severity, 3)
        self.assertEqual(burst_cands[0].domain, "c2tun.invalid")

        # Bare 2-label apex domains must NEVER trigger subdomain_burst clustering;
        # benign normal 3-label subdomains must produce zero DET-DNS-001 alerts.
        apex_domains = [
            f"{'verylongapexdomainidentifierover50characters'}{i}.invalid" for i in range(6)
        ]
        apex_events = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 10)),
                source="zeek",
                event_category="network",
                event_type="network.dns",
                source_ip="198.51.100.92",
                domain=dom,
                source_fields={"rcode_name": "NOERROR"},
            )
            for i, dom in enumerate(apex_domains)
        ]
        apex_cands = self.engine.evaluate_events(apex_events, rule_ids=["DET-DNS-001"]).candidates
        self.assertEqual(
            [c for c in apex_cands if "long/deep DNS subdomains" in c.matched_condition_summary],
            [],
        )

        benign_subs = [
            _normalize_zeek_dns_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=i * 10),
                uid=f"CNormSub{i}",
                src_ip="198.51.100.93",
                query=f"{lbl}.corp.invalid",
                rcode=0,
                rcode_name="NOERROR",
                answers="192.0.2.10",
                ttls="300.0",
            )
            for i, lbl in enumerate(("www", "api", "auth", "docs", "cdn", "status"))
        ]
        self.assertEqual(
            self.engine.evaluate_events(benign_subs, rule_ids=["DET-DNS-001"]).candidates,
            [],
        )


class TestDay28Rule4RepeatedConnectionsVolumeRule(unittest.TestCase):
    """Canonical `DET-NET-001` remains low-severity volume telemetry without confidence."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
        self.engine = DeterministicDetectionEngine()
        self.base_ts = datetime(2026, 12, 1, 14, 0, 0, tzinfo=timezone.utc)

    def test_repeated_conn_emits_low_severity_canonical_volume_finding_only(self) -> None:
        events = [
            _normalize_zeek_conn_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 4),
                uid=f"CConnNorm{idx}",
                src_ip="192.0.2.15",
                dst_ip="198.51.100.20",
                dst_port=443,
            )
            for idx in range(5)
        ]
        outcome = self.engine.evaluate_events(events)
        self.assertEqual(len(outcome.candidates), 1)
        cand = outcome.candidates[0]
        self.assertEqual(cand.rule_id, "DET-NET-001")
        self.assertEqual(cand.severity, 2)
        self.assertEqual(cand.matched_event_count, 5)
        self.assertFalse(hasattr(cand, "confidence"))


class TestDay28AdversarialIntegrityAndExclusions(unittest.TestCase):
    """Deduplication, failed/unsupported exclusion, invariant enforcement, and raw-text guards."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
        self.engine = DeterministicDetectionEngine()
        self.base_ts = datetime(2026, 12, 1, 15, 0, 0, tzinfo=timezone.utc)

    def test_duplicate_ingestions_do_not_inflate_counts_above_threshold(self) -> None:
        shared_event_id = str(uuid4())
        shared_ingestion_id = str(uuid4())
        shared_hash = compute_raw_hash("identical raw sshd failure payload")

        events = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 10)),
                source_ip="203.0.113.200",
                user="opsadmin",
                event_id=shared_event_id if i == 0 else None,
                ingestion_id=shared_ingestion_id if i == 1 else None,
                raw_hash=shared_hash if i == 2 else None,
            )
            for i in range(4)
        ]
        events.append(
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=45)),
                source_ip="203.0.113.200",
                user="opsadmin",
                event_id=shared_event_id,
            )
        )
        events.append(
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=50)),
                source_ip="203.0.113.200",
                user="opsadmin",
                ingestion_id=shared_ingestion_id,
            )
        )
        events.append(
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=55)),
                source_ip="203.0.113.200",
                user="opsadmin",
                raw_hash=shared_hash,
            )
        )
        events.append(
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=60)),
                source_ip="203.0.113.200",
                user="opsadmin",
                possible_duplicate=True,
            )
        )

        outcome = self.engine.evaluate_events(events)
        self.assertEqual(outcome.evaluated_events, 4)
        self.assertEqual(outcome.skipped_ineligible_events, 4)
        self.assertEqual(outcome.candidates, [])

    def test_failed_unsupported_rejected_and_invariant_violations_excluded(self) -> None:
        failed_res = self.normalizer.normalize_envelope(
            {
                "ingestion_id": str(uuid4()),
                "source_type": "auth",
                "sensor_id": "auth-sensor-01",
                "ingest_time": "2026-12-01T15:05:00.000Z",
                "raw_hash": compute_raw_hash("garbled unparseable line"),
                "raw_payload": "garbled unparseable line",
            }
        )
        unsupported_res = self.normalizer.normalize_envelope(
            {
                "ingestion_id": str(uuid4()),
                "source_type": "auditd",
                "sensor_id": "auditd-01",
                "ingest_time": "2026-12-01T15:05:00.000Z",
                "raw_hash": compute_raw_hash("type=USER_LOGIN msg=audit(1:1): res=failed"),
                "raw_payload": "type=USER_LOGIN msg=audit(1:1): res=failed",
            }
        )
        valid_res = self.normalizer.normalize_envelope(
            {
                "ingestion_id": str(uuid4()),
                "source_type": "auth",
                "sensor_id": "auth-sensor-01",
                "ingest_time": "2026-12-01T15:05:00.000Z",
                "raw_hash": compute_raw_hash(
                    "2026-12-01T15:00:00.000Z h1 sshd[1]: Failed password for x from 203.0.113.10 port 1000 ssh2"
                ),
                "raw_payload": (
                    "2026-12-01T15:00:00.000Z h1 sshd[1]: "
                    "Failed password for x from 203.0.113.10 port 1000 ssh2"
                ),
            }
        )
        self.assertEqual(valid_res.normalization_status, NormalizationStatusEnum.NORMALIZED)

        same_uuid = str(uuid4())
        bad_records = [
            failed_res,
            unsupported_res,
            valid_res,
            _make_normalized_dict(timestamp="2026-12-01T15:00:00", source_ip="203.0.113.10"),
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts),
                source="windows_event_log",
                source_ip="203.0.113.10",
            ),
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts),
                event_category="network",
                event_type="auth.failure",
                source_ip="203.0.113.10",
            ),
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts),
                event_id=same_uuid,
                ingestion_id=same_uuid,
                source_ip="203.0.113.10",
            ),
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts),
                severity=True,  # type: ignore[arg-type]
                source_ip="203.0.113.10",
            ),
            {
                **_make_normalized_dict(timestamp=_iso_utc(self.base_ts)),
                "disposition": "rejected",
            },
        ]

        outcome = self.engine.evaluate_events(bad_records)
        self.assertEqual(outcome.evaluated_events, 1)
        self.assertEqual(outcome.skipped_ineligible_events, 8)
        self.assertEqual(outcome.candidates, [])

    def test_raw_payload_substrings_and_contradictory_auth_outcome_ignored(self) -> None:
        raw_spoofed_auth = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 5)),
                source="auth",
                event_category="auth",
                event_type="auth.failure",
                user="admin",
                source_ip="203.0.113.99",
                raw_event="Failed password for admin from 203.0.113.99 port 22 ssh2",
                source_fields={"outcome": "success"},
            )
            for i in range(6)
        ]
        raw_spoofed_dns = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 5)),
                source="zeek",
                event_category="network",
                event_type="network.dns",
                source_ip="198.51.100.123",
                domain=None,
                raw_event=f"NXDOMAIN tunnel{i}aaaaaaaaaaaaabbbbbbbbbbbbb.c2tun.invalid",
                source_fields={"rcode_name": "NOERROR"},
            )
            for i in range(6)
        ]
        outcome = self.engine.evaluate_events(raw_spoofed_auth + raw_spoofed_dns)
        self.assertEqual(outcome.evaluated_events, 12)
        self.assertEqual(outcome.candidates, [])


if __name__ == "__main__":
    unittest.main()
