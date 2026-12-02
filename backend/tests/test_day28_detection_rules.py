"""
AutoSOC Day 28 - Deterministic Security Event Detection Rule Foundation Tests

Validates deterministic detection rules (Rule A, Rule B, Rule C1, Rule C2) and the
deferred decision for Rule D strictly over validated NormalizedSecurityEvent records,
including real end-to-end normalization through DeterministicEventNormalizer for
Linux sshd auth telemetry, Zeek dns.log TSV, and Zeek conn.log TSV.

Test coverage:
  1. Rule catalog documentation, contracts, and DetectionResult adapter guarantees
  2. Rule A: Repeated failed logins per source_ip (IPv4, canonical IPv6, exact 300s
     window boundary, timestamp vs ingest_time, out-of-order inputs, burst coalescing)
  3. Rule B: Repeated failed logins per target account (distributed multi-IP attacks,
     domain/case normalization, placeholder user exclusions)
  4. Rule C1: Zeek DNS NXDOMAIN burst (distinct FQDNs vs retries, NOERROR exclusion,
     client source_ip vs resolver destination_ip isolation)
  5. Rule C2: Zeek DNS subdomain tunneling / unusual long-or-deep subdomain burst
     (benign short subdomain exclusion, cross-base-domain isolation, apex exclusion)
  6. Rule D: Deferred repeated network connection assessment (normal Zeek conn.log TSV
     + Suricata flow traffic never falsely flagged as malicious)
  7. Adversarial data integrity: deduplication (possible_duplicate, event_id,
     ingestion_id, raw_hash), NormalizationResult unwrapping, failed/unsupported/rejected
     status exclusion, unsupported sources, invariant violations, and raw-string bypasses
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

from app.detection.rules import (
    DEFAULT_AUTH_FAILURE_THRESHOLD,
    DEFAULT_DNS_PATTERN_THRESHOLD,
    DEFAULT_EVALUATION_WINDOW_SECONDS,
    RULE_AUTH_ACCOUNT_ID,
    RULE_AUTH_SRC_IP_ID,
    RULE_CONN_REPEATED_DEST_ID,
    RULE_DNS_NXDOMAIN_ID,
    RULE_DNS_SUBDOMAIN_TUNNELING_ID,
    RULE_SPECIFICATIONS,
    DetectionRuleStatusEnum,
    RuleEvaluationReport,
    evaluate_deterministic_detection_rules,
    evaluate_repeated_auth_failures_by_account,
    evaluate_repeated_auth_failures_by_source_ip,
    evaluate_suspicious_dns_nxdomain_burst,
    evaluate_suspicious_dns_subdomain_tunneling,
)
from app.detection.schemas import DetectionResult, DetectorTypeEnum
from app.events.normalizer import DeterministicEventNormalizer, NormalizationResult
from app.events.parser import DeterministicSourceParser
from app.events.schemas import (
    EventCategoryEnum,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    SourceTypeEnum,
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
    resolved_hash = raw_hash if raw_hash is not None else compute_raw_hash(
        f"{resolved_event_id}:{timestamp}:{raw_event}"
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


class TestDay28RuleCatalogAndContracts(unittest.TestCase):
    """Verify rule documentation specs, deferred Rule D contract, and DetectionResult adapter."""

    def test_rule_catalog_contains_complete_specifications(self) -> None:
        self.assertEqual(
            set(RULE_SPECIFICATIONS.keys()),
            {
                RULE_AUTH_SRC_IP_ID,
                RULE_AUTH_ACCOUNT_ID,
                RULE_DNS_NXDOMAIN_ID,
                RULE_DNS_SUBDOMAIN_TUNNELING_ID,
                RULE_CONN_REPEATED_DEST_ID,
            },
        )
        for rule_id in (
            RULE_AUTH_SRC_IP_ID,
            RULE_AUTH_ACCOUNT_ID,
            RULE_DNS_NXDOMAIN_ID,
            RULE_DNS_SUBDOMAIN_TUNNELING_ID,
        ):
            spec = RULE_SPECIFICATIONS[rule_id]
            self.assertEqual(spec.status, DetectionRuleStatusEnum.ACTIVE)
            self.assertTrue(spec.implemented)
            self.assertEqual(spec.detector_type, DetectorTypeEnum.CORRELATION)
            self.assertEqual(spec.window_seconds, DEFAULT_EVALUATION_WINDOW_SECONDS)
            self.assertGreaterEqual(spec.threshold, 1)
            self.assertTrue(spec.security_objective.strip())
            self.assertGreater(len(spec.required_event_types), 0)
            self.assertGreater(len(spec.required_fields), 0)
            self.assertGreater(len(spec.matching_conditions), 0)
            self.assertGreater(len(spec.exclusion_conditions), 0)
            self.assertTrue(spec.severity_rationale.strip())
            self.assertGreater(len(spec.evidence_requirements), 0)
            self.assertGreater(len(spec.known_false_positives), 0)

        spec_d = RULE_SPECIFICATIONS[RULE_CONN_REPEATED_DEST_ID]
        self.assertEqual(spec_d.status, DetectionRuleStatusEnum.DEFERRED)
        self.assertFalse(spec_d.implemented)
        self.assertTrue(spec_d.deferral_rationale and spec_d.deferral_rationale.strip())
        self.assertGreater(len(spec_d.required_contract_prerequisites), 0)
        self.assertGreater(len(spec_d.known_false_positives), 0)

    def test_empty_input_returns_clean_report(self) -> None:
        report = evaluate_deterministic_detection_rules([])
        self.assertIsInstance(report, RuleEvaluationReport)
        self.assertEqual(report.matches, ())
        self.assertEqual(report.evaluated_event_count, 0)
        self.assertEqual(report.excluded_event_count, 0)
        self.assertEqual(report.excluded_reasons, {})
        self.assertEqual([r.rule_id for r in report.deferred_rules], [RULE_CONN_REPEATED_DEST_ID])


class TestDay28RuleARepeatedAuthFailuresBySourceIp(unittest.TestCase):
    """Rule A (`autosoc.auth.repeated_failures_src_ip`) positive, boundary, and negative cases."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
        self.base_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_positive_ipv4_end_to_end_and_detection_result_adapter(self) -> None:
        events = [
            _normalize_auth_line(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 30),
                pid=4100 + idx,
                message=f"Failed password for user{idx} from 203.0.113.50 port {51000 + idx} ssh2",
            )
            for idx in range(DEFAULT_AUTH_FAILURE_THRESHOLD)
        ]

        matches = evaluate_repeated_auth_failures_by_source_ip(events)
        self.assertEqual(len(matches), 1)
        m = matches[0]
        self.assertEqual(m.rule_id, RULE_AUTH_SRC_IP_ID)
        self.assertEqual(m.severity, 3)
        self.assertEqual(m.observed_count, 5)
        self.assertEqual(m.threshold, 5)
        self.assertEqual(m.grouping_key, {"source_ip": "203.0.113.50"})
        self.assertEqual(len(m.matched_event_ids), 5)
        self.assertEqual(len(m.matched_ingestion_ids), 5)
        self.assertEqual(m.trigger_event_id, events[-1].event_id)
        self.assertEqual(m.window_start, _iso_utc(self.base_ts))
        self.assertEqual(m.window_end, _iso_utc(self.base_ts + timedelta(seconds=120)))

        # DetectionResult adapter contract verification (no invented ML scores or MITRE IDs)
        det = m.to_detection_result()
        self.assertIsInstance(det, DetectionResult)
        self.assertEqual(det.detector_type, DetectorTypeEnum.CORRELATION)
        self.assertEqual(det.detector_id, RULE_AUTH_SRC_IP_ID)
        self.assertEqual(det.confidence, 1.0)
        self.assertEqual(det.mitre_tactics, [])
        self.assertEqual(det.mitre_techniques, [])
        self.assertEqual(det.source_event_id, events[-1].event_id)
        self.assertEqual(det.source_event_ref.event_id, events[-1].event_id)
        self.assertEqual(det.explanation_data["matched_event_ids"], list(m.matched_event_ids))
        self.assertEqual(det.explanation_data["observed_count"], 5)

        # Verify Rule B does NOT false-trigger here because 5 distinct usernames were sprayed
        report = evaluate_deterministic_detection_rules(events)
        self.assertEqual([match.rule_id for match in report.matches], [RULE_AUTH_SRC_IP_ID])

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

        matches = evaluate_repeated_auth_failures_by_source_ip(events)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].grouping_key, {"source_ip": "2001:db8::50"})
        self.assertEqual(matches[0].observed_count, 5)

    def test_exact_300s_inclusive_window_boundary_vs_300001ms_expiry(self) -> None:
        offsets_inclusive_ms = [0, 60_000, 120_000, 240_000, 300_000]
        inclusive_events = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(milliseconds=ms)),
                source_ip="203.0.113.71",
                user=f"acct{i}",
            )
            for i, ms in enumerate(offsets_inclusive_ms)
        ]
        self.assertEqual(len(evaluate_repeated_auth_failures_by_source_ip(inclusive_events)), 1)

        offsets_expired_ms = [0, 80_000, 160_000, 240_000, 300_001]
        expired_events = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(milliseconds=ms)),
                source_ip="203.0.113.72",
                user=f"acct{i}",
            )
            for i, ms in enumerate(offsets_expired_ms)
        ]
        self.assertEqual(len(evaluate_repeated_auth_failures_by_source_ip(expired_events)), 0)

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
        # Add 6 benign auth.logon and auth.logoff events from same IP & user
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
        report = evaluate_deterministic_detection_rules(events)
        self.assertEqual(report.evaluated_event_count, 10)
        self.assertEqual(report.matches, ())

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
        self.assertEqual(evaluate_repeated_auth_failures_by_source_ip(events), [])

    def test_uses_event_timestamp_not_ingest_time(self) -> None:
        # All 5 events ingested at exact same instant, but occurred 120s apart (span=480s > 300s)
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
        self.assertEqual(evaluate_repeated_auth_failures_by_source_ip(events), [])

    def test_out_of_order_inputs_burst_coalescing_and_multi_burst_splitting(self) -> None:
        burst_one = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 15)),
                source_ip="203.0.113.111",
                user=f"b1u{i}",
            )
            for i in range(7)  # spans 90s -> 1 coalesced match of 7 events
        ]
        burst_two = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=450 + i * 20)),
                source_ip="203.0.113.111",
                user=f"b2u{i}",
            )
            for i in range(5)  # starts after >300s gap -> 2nd independent match of 5 events
        ]
        ordered = burst_one + burst_two
        shuffled = list(ordered)
        random.Random(28).shuffle(shuffled)

        matches_ordered = evaluate_repeated_auth_failures_by_source_ip(ordered)
        matches_shuffled = evaluate_repeated_auth_failures_by_source_ip(shuffled)
        self.assertEqual(len(matches_ordered), 2)
        self.assertEqual(matches_ordered[0].observed_count, 7)
        self.assertEqual(matches_ordered[1].observed_count, 5)
        self.assertEqual(matches_ordered, matches_shuffled)


class TestDay28RuleBRepeatedAuthFailuresByAccount(unittest.TestCase):
    """Rule B (`autosoc.auth.repeated_failures_account`) distributed & hygiene checks."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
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

        report = evaluate_deterministic_detection_rules(events)
        # Distributed attack triggers Rule B (account), NOT Rule A (1 event per IP)
        self.assertEqual(len(report.matches), 1)
        m = report.matches[0]
        self.assertEqual(m.rule_id, RULE_AUTH_ACCOUNT_ID)
        self.assertEqual(m.grouping_key, {"user": "alice"})
        self.assertEqual(m.observed_count, 5)
        self.assertEqual(len(m.context["distinct_source_ips"]), 5)
        self.assertEqual(m.context["distinct_hosts"], ["bastion-01", "bastion-02"])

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
        matches = evaluate_repeated_auth_failures_by_account(events)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].grouping_key, {"user": "alice"})

    def test_placeholder_and_missing_user_and_host_isolation(self) -> None:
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
        # Also 3 failures for alice and 3 for bob (neither reaches 5)
        for i in range(3):
            events.append(
                _make_normalized_dict(
                    timestamp=_iso_utc(self.base_ts + timedelta(seconds=100 + i * 10)),
                    source_ip=f"192.0.2.{40 + i}",
                    user="alice",
                )
            )
            events.append(
                _make_normalized_dict(
                    timestamp=_iso_utc(self.base_ts + timedelta(seconds=140 + i * 10)),
                    source_ip=f"192.0.2.{50 + i}",
                    user="bob",
                )
            )
        self.assertEqual(evaluate_repeated_auth_failures_by_account(events), [])


class TestDay28RuleCDnsBurstDetections(unittest.TestCase):
    """Rule C1 (`nxdomain_burst`) & Rule C2 (`subdomain_tunneling_burst`) on Zeek DNS."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
        self.base_ts = datetime(2026, 12, 1, 13, 0, 0, tzinfo=timezone.utc)

    def test_rule_c1_positive_zeek_nxdomain_burst(self) -> None:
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

        report = evaluate_deterministic_detection_rules(events)
        # Short subdomains (<48 chars, <20 label chars, 3 labels) trigger C1 ONLY, not C2
        self.assertEqual([m.rule_id for m in report.matches], [RULE_DNS_NXDOMAIN_ID])
        m = report.matches[0]
        self.assertEqual(m.severity, 3)
        self.assertEqual(m.observed_count, 5)
        self.assertEqual(m.grouping_key, {"source_ip": "198.51.100.77", "rcode_name": "NXDOMAIN"})
        self.assertEqual(m.context["distinct_domains"], sorted(domains))
        self.assertEqual(m.context["resolvers"], ["192.0.2.53"])

    def test_rule_c1_excludes_repeated_same_domain_retries_and_noerror(self) -> None:
        # 8 NXDOMAIN retries for the SAME domain count as 1 distinct domain -> 0 matches
        same_domain_retries = [
            _normalize_zeek_dns_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 10),
                uid=f"CDnsRetry{idx}",
                src_ip="198.51.100.78",
                query="single-misconfigured-printer.corp.invalid",
                rcode=3,
                rcode_name="NXDOMAIN",
            )
            for idx in range(8)
        ]
        self.assertEqual(evaluate_suspicious_dns_nxdomain_burst(same_domain_retries), [])

        # 6 distinct domains returning NOERROR -> 0 Rule C1 matches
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
        self.assertEqual(evaluate_suspicious_dns_nxdomain_burst(noerror_events), [])

    def test_rule_c1_isolates_client_source_ip_from_resolver_destination_ip(self) -> None:
        # 5 DIFFERENT internal clients query same resolver 192.0.2.53 -> 1 per client -> 0 matches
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
        self.assertEqual(evaluate_suspicious_dns_nxdomain_burst(events), [])

    def test_rule_c2_positive_long_and_deep_subdomain_tunneling_burst(self) -> None:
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

        report = evaluate_deterministic_detection_rules(events)
        # NOERROR means C1 does NOT fire; unusual subdomain length/depth triggers C2 ONLY
        self.assertEqual([m.rule_id for m in report.matches], [RULE_DNS_SUBDOMAIN_TUNNELING_ID])
        m = report.matches[0]
        self.assertEqual(m.severity, 3)
        self.assertEqual(m.observed_count, 5)
        self.assertEqual(
            m.grouping_key,
            {"source_ip": "198.51.100.88", "base_domain": "c2tun.invalid"},
        )
        self.assertGreaterEqual(m.context["max_domain_length"], 48)

    def test_rule_c2_exclusions_normal_short_subdomains_cross_base_and_apex(self) -> None:
        # 1. Normal short subdomains should never trigger C2
        normal_subs = [
            f"{lbl}.corp.invalid" for lbl in ("www", "api", "auth", "docs", "cdn", "status")
        ]
        normal_events = [
            _normalize_zeek_dns_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=i * 10),
                uid=f"CNormSub{i}",
                src_ip="198.51.100.90",
                query=dom,
                rcode=0,
                rcode_name="NOERROR",
                answers="192.0.2.10",
                ttls="300.0",
            )
            for i, dom in enumerate(normal_subs)
        ]
        self.assertEqual(evaluate_suspicious_dns_subdomain_tunneling(normal_events), [])

        # 2. Unusual domains split across 2 apex base domains (3 + 3 < 5 per base_domain)
        split_domains = [
            "payloadchunk000000000001.alpha.invalid",
            "payloadchunk000000000002.alpha.invalid",
            "payloadchunk000000000003.alpha.invalid",
            "payloadchunk000000000004.beta.invalid",
            "payloadchunk000000000005.beta.invalid",
            "payloadchunk000000000006.beta.invalid",
        ]
        split_events = [
            _normalize_zeek_dns_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=i * 10),
                uid=f"CSplit{i}",
                src_ip="198.51.100.91",
                query=dom,
                rcode=0,
                rcode_name="NOERROR",
                answers="192.0.2.11",
                ttls="60.0",
            )
            for i, dom in enumerate(split_domains)
        ]
        self.assertEqual(evaluate_suspicious_dns_subdomain_tunneling(split_events), [])

        # 3. Bare 2-label very long apex domains (no subdomain) & repeated identical tunneling domain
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
        self.assertEqual(evaluate_suspicious_dns_subdomain_tunneling(apex_events), [])


class TestDay28RuleDDeferredRepeatedConnections(unittest.TestCase):
    """Rule D must be documented as deferred and never emit false attack alerts."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
        self.base_ts = datetime(2026, 12, 1, 14, 0, 0, tzinfo=timezone.utc)

    def test_ordinary_repeated_zeek_conn_and_suricata_flow_produce_zero_alerts(self) -> None:
        events: list = [
            _normalize_zeek_conn_tsv(
                self.normalizer,
                ts=self.base_ts + timedelta(seconds=idx * 4),
                uid=f"CConnNorm{idx}",
                src_ip="192.0.2.15",
                dst_ip="198.51.100.20",
                dst_port=443,
            )
            for idx in range(12)
        ]
        for idx in range(5):
            suricata_flow = json.dumps(
                {
                    "timestamp": _iso_utc(self.base_ts + timedelta(seconds=60 + idx * 5)),
                    "event_type": "flow",
                    "host": "edge-suricata-01",
                    "src_ip": "192.0.2.15",
                    "src_port": 52000 + idx,
                    "dest_ip": "198.51.100.20",
                    "dest_port": 443,
                    "proto": "TCP",
                }
            )
            res = self.normalizer.normalize_envelope(
                {
                    "ingestion_id": str(uuid4()),
                    "source_type": "suricata",
                    "sensor_id": "edge-suricata-01",
                    "ingest_time": "2026-12-01T14:05:00.000Z",
                    "raw_hash": compute_raw_hash(suricata_flow),
                    "raw_payload": suricata_flow,
                }
            )
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
            self.assertIsNotNone(res.event)
            events.append(res.event)

        report = evaluate_deterministic_detection_rules(events)
        self.assertEqual(report.evaluated_event_count, 17)
        self.assertEqual(report.matches, ())
        self.assertEqual([r.rule_id for r in report.deferred_rules], [RULE_CONN_REPEATED_DEST_ID])


class TestDay28AdversarialIntegrityAndExclusions(unittest.TestCase):
    """Deduplication, failed/unsupported exclusion, invariant enforcement, and raw-text guards."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer(parser=DeterministicSourceParser())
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
            for i in range(4)  # only 4 distinct failures
        ]
        # Replay duplicates that would cross threshold 5 if deduplication were broken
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

        report = evaluate_deterministic_detection_rules(events)
        self.assertEqual(report.evaluated_event_count, 4)
        self.assertEqual(report.excluded_event_count, 4)
        self.assertEqual(report.matches, ())
        self.assertEqual(report.excluded_reasons.get("duplicate_event_id"), 1)
        self.assertEqual(report.excluded_reasons.get("duplicate_ingestion_id"), 1)
        self.assertEqual(report.excluded_reasons.get("duplicate_raw_hash"), 1)
        self.assertEqual(report.excluded_reasons.get("possible_duplicate_flag"), 1)

    def test_failed_unsupported_rejected_and_invariant_violations_excluded(self) -> None:
        # Real failed & unsupported NormalizationResults plus valid unwrapped NormalizationResult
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
        self.assertEqual(failed_res.normalization_status, NormalizationStatusEnum.FAILED)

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
        self.assertEqual(unsupported_res.normalization_status, NormalizationStatusEnum.UNSUPPORTED)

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
            valid_res,  # valid NormalizationResult wrapper -> must evaluate cleanly!
            _make_normalized_dict(
                timestamp="2026-12-01T15:00:00",  # naive timestamp
                source_ip="203.0.113.10",
            ),
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts),
                source="windows_event_log",  # unsupported enum source
                source_ip="203.0.113.10",
            ),
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts),
                event_category="network",
                event_type="auth.failure",  # contradicts category
                source_ip="203.0.113.10",
            ),
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts),
                event_id=same_uuid,
                ingestion_id=same_uuid,  # identical event_id & ingestion_id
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

        report = evaluate_deterministic_detection_rules(bad_records)
        self.assertEqual(report.evaluated_event_count, 1)  # only `valid_res`
        self.assertEqual(report.excluded_event_count, 8)
        self.assertEqual(report.matches, ())
        self.assertIn("excluded_status:failed", report.excluded_reasons)
        self.assertIn("excluded_status:unsupported", report.excluded_reasons)
        self.assertIn("invalid_timestamp", report.excluded_reasons)
        self.assertIn("unsupported_source", report.excluded_reasons)
        self.assertIn("category_type_mismatch", report.excluded_reasons)
        self.assertIn("event_id_equals_ingestion_id", report.excluded_reasons)
        self.assertIn("invalid_severity", report.excluded_reasons)
        self.assertIn("excluded_disposition:rejected", report.excluded_reasons)

    def test_raw_payload_substrings_never_bypass_normalized_fields(self) -> None:
        # Even if raw_event contains malicious-looking strings ("Failed password", "NXDOMAIN"),
        # rules MUST inspect normalized attributes only.
        raw_spoofed_auth = [
            _make_normalized_dict(
                timestamp=_iso_utc(self.base_ts + timedelta(seconds=i * 5)),
                source="auth",
                event_category="auth",
                event_type="auth.logon",
                user=None,
                source_ip=None,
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
                domain=None,  # normalized domain missing
                raw_event=f"NXDOMAIN tunnel{i}aaaaaaaaaaaaabbbbbbbbbbbbb.c2tun.invalid",
                source_fields={"rcode_name": "NOERROR"},
            )
            for i in range(6)
        ]
        report = evaluate_deterministic_detection_rules(raw_spoofed_auth + raw_spoofed_dns)
        self.assertEqual(report.evaluated_event_count, 12)
        self.assertEqual(report.matches, ())


if __name__ == "__main__":
    unittest.main()
