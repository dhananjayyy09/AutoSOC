"""
AutoSOC - Canonical Deterministic Detection Rule Definitions & Registry (Day 28)

Unifies declarative rule registration/discovery (`RuleRegistry`) with reconciled
deterministic rule evaluators covering:
  - DET-AUTH-001: Repeated authentication failures per source IP (300s / >= 5)
  - DET-AUTH-002: Repeated authentication failures per normalized account (300s / >= 5)
  - DET-DNS-001:  Suspicious DNS query structure (single event) + Zeek DNS NXDOMAIN
                  and anomalous subdomain bursts (>= 5 distinct FQDNs within 300s)
  - DET-NET-001:  Repeated network connections per destination IP (300s / >= 5)

Zero LLMs, ML models, Kafka workers, confidence scoring, or external threat intelligence.
"""

from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Tuple

from app.core.logging import sanitize_log_text
from app.detection.contracts import (
    DetectionCandidate,
    DetectionEvidenceRef,
    DetectionRuleDefinition,
    DetectionRuleTypeEnum,
)

# Normalized record adapter: works identically over NormalizedEvent ORM objects,
# Pydantic NormalizedSecurityEvent instances, and validated dicts.
EventRecordView = Dict[str, Any]

DEFAULT_DETECTION_WINDOW_SECONDS = 300
DEFAULT_AUTH_FAILURE_THRESHOLD = 5
DEFAULT_DNS_BURST_THRESHOLD = 5
DEFAULT_NET_BURST_THRESHOLD = 5

_LONG_DNS_SUBDOMAIN_BURST_DOMAIN_THRESHOLD = 48
_LONG_DNS_SUBDOMAIN_BURST_LABEL_THRESHOLD = 20
_DEEP_DNS_MIN_LABELS = 4
_DEEP_DNS_SUBDOMAIN_PREFIX_THRESHOLD = 24


def parse_utc_timestamp_strict(value: Any) -> Optional[datetime]:
    """Parse explicit timezone-aware ISO 8601 timestamp into UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def format_utc_timestamp(dt: datetime) -> str:
    """Format a UTC datetime canonically as YYYY-MM-DDTHH:MM:SS.sssZ."""
    utc_dt = dt.astimezone(timezone.utc)
    ms = utc_dt.microsecond // 1000
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def build_dedup_key(*parts: str, tenant_id: Optional[str] = None) -> str:
    """
    Construct a deterministic SHA-256 deduplication key <= 68 chars.
    When `tenant_id` is supplied, prefixes the canonical digest seed with the
    normalized tenant boundary so cross-tenant detections never collide.
    """
    prefix_parts = (f"tenant:{tenant_id}", *parts) if tenant_id else parts
    raw = "|".join(prefix_parts).encode("utf-8")
    return "det:" + hashlib.sha256(raw).hexdigest()[:64]


def _make_evidence_ref(ev: EventRecordView) -> DetectionEvidenceRef:
    return DetectionEvidenceRef(
        event_id=str(ev["event_id"]),
        timestamp=str(ev["timestamp"]),
        host=str(ev["host"]),
        event_type=str(ev["event_type"]),
    )


def _has_required_fields(ev: EventRecordView, required_fields: Sequence[str]) -> bool:
    for field_name in required_fields:
        val = ev.get(field_name)
        if val is None:
            return False
        if isinstance(val, str) and not val.strip():
            return False
    return True


def _find_window_bursts(
    events: Sequence[EventRecordView],
    *,
    window_seconds: int,
    threshold: int,
    distinct_field: Optional[str] = None,
) -> List[List[EventRecordView]]:
    """
    Partition chronologically sorted events for one grouping entity into distinct
    non-overlapping bursts spanning <= `window_seconds` whose event count (or
    distinct values of `distinct_field` when specified) is >= `threshold`.
    """
    if len(events) < threshold:
        return []

    sorted_events = sorted(
        events,
        key=lambda e: (e["_parsed_ts"], str(e["event_id"])),
    )
    bursts: List[List[EventRecordView]] = []
    window = timedelta(seconds=window_seconds)

    n = len(sorted_events)
    idx = 0
    while idx < n:
        anchor_ts = sorted_events[idx]["_parsed_ts"]
        end_idx = idx
        while end_idx < n and (sorted_events[end_idx]["_parsed_ts"] - anchor_ts) <= window:
            end_idx += 1
        cluster = sorted_events[idx:end_idx]
        if distinct_field is not None:
            metric = len(
                {
                    str(item[distinct_field])
                    for item in cluster
                    if item.get(distinct_field) is not None
                }
            )
        else:
            metric = len(cluster)

        if metric >= threshold:
            bursts.append(cluster)
            idx = end_idx
        else:
            idx += 1

    return bursts


def _evaluate_grouped_window_rule(
    definition: DetectionRuleDefinition,
    events: Sequence[EventRecordView],
    *,
    event_type: str,
    group_key_fn: Callable[[EventRecordView], Optional[str]],
    candidate_builder: Callable[[str, List[EventRecordView]], DetectionCandidate],
    event_predicate: Optional[Callable[[EventRecordView], bool]] = None,
    distinct_field: Optional[str] = None,
) -> List[DetectionCandidate]:
    """
    Shared deterministic evaluator for grouped sliding-window rules.
    Strictly partitions candidate groups by `(tenant_id, key)` so events from
    distinct tenants can never aggregate into a single cross-tenant burst.
    """
    assert definition.window_seconds is not None
    grouped: Dict[Tuple[str, str], List[EventRecordView]] = {}
    for ev in events:
        if ev.get("event_type") != event_type:
            continue
        if event_predicate is not None and not event_predicate(ev):
            continue
        if not _has_required_fields(ev, definition.required_fields):
            continue
        key = group_key_fn(ev)
        if not key:
            continue
        tenant_part = str(ev.get("tenant_id") or "")
        grouped.setdefault((tenant_part, key), []).append(ev)

    matches: List[DetectionCandidate] = []
    for _, key in sorted(grouped.keys()):
        bursts = _find_window_bursts(
            grouped[(_, key)],
            window_seconds=definition.window_seconds,
            threshold=definition.threshold,
            distinct_field=distinct_field,
        )
        for burst in bursts:
            matches.append(candidate_builder(key, burst))
    return matches


def _build_window_timestamps_and_refs(
    burst: Sequence[EventRecordView],
) -> Tuple[str, str, List[str], List[DetectionEvidenceRef]]:
    first_ts = format_utc_timestamp(burst[0]["_parsed_ts"])
    last_ts = format_utc_timestamp(burst[-1]["_parsed_ts"])
    ev_ids = [str(item["event_id"]) for item in burst]
    refs = [_make_evidence_ref(item) for item in burst]
    return first_ts, last_ts, ev_ids, refs


def _safe_unique_non_empty(burst: Sequence[EventRecordView], field_name: str) -> List[str]:
    vals: List[str] = []
    for item in burst:
        raw = item.get(field_name)
        if isinstance(raw, str) and raw.strip():
            clean = sanitize_log_text(raw.strip(), max_length=128)
            if clean and clean not in vals:
                vals.append(clean)
    return vals


def _is_auth_failure_outcome(ev: EventRecordView) -> bool:
    """Confirm auth.failure did not carry a contradictory or malformed non-failure outcome."""
    src_fields = ev.get("source_fields")
    if isinstance(src_fields, dict) and "outcome" in src_fields and src_fields["outcome"] is not None:
        outcome = src_fields["outcome"]
        if isinstance(outcome, str):
            cleaned = outcome.strip().lower()
            return not cleaned or cleaned == "failure"
        return False
    return True


# ---------------------------------------------------------------------------
# Rule 1: DET-AUTH-001 — Repeated authentication failures from same source IP
# ---------------------------------------------------------------------------

AUTH_BRUTE_SOURCE_IP_RULE_DEF = DetectionRuleDefinition(
    rule_id="DET-AUTH-001",
    rule_name="Repeated Authentication Failures From Source IP",
    description=(
        "Detects 5 or more failed authentication events originating from the same "
        "source IP address within a 5-minute evaluation window."
    ),
    severity=3,
    enabled=True,
    rule_type=DetectionRuleTypeEnum.TIME_WINDOW,
    target_event_types=("auth.failure",),
    required_fields=("event_id", "timestamp", "event_type", "source_ip"),
    matching_conditions="event_type == 'auth.failure' AND count >= 5 per source_ip within 300s",
    window_seconds=DEFAULT_DETECTION_WINDOW_SECONDS,
    threshold=DEFAULT_AUTH_FAILURE_THRESHOLD,
)


def _eval_auth_failures_by_source_ip(
    definition: DetectionRuleDefinition, events: Sequence[EventRecordView]
) -> List[DetectionCandidate]:
    def _build(source_ip: str, burst: List[EventRecordView]) -> DetectionCandidate:
        first_ts, last_ts, ev_ids, refs = _build_window_timestamps_and_refs(burst)
        tenant_id = burst[0].get("tenant_id") if burst else None
        hosts = _safe_unique_non_empty(burst, "host")
        users = _safe_unique_non_empty(burst, "user")
        summary = sanitize_log_text(
            f"{len(burst)} auth.failure events from source_ip={source_ip} "
            f"within {definition.window_seconds}s"
            + (f" targeting user(s) {', '.join(users[:3])}" if users else ""),
            max_length=500,
        )
        return DetectionCandidate(
            dedup_key=build_dedup_key(
                definition.rule_id, "source_ip", source_ip, first_ts, tenant_id=tenant_id
            ),
            rule_id=definition.rule_id,
            rule_name=definition.rule_name,
            severity=definition.severity,
            detection_timestamp=last_ts,
            first_observed_timestamp=first_ts,
            last_observed_timestamp=last_ts,
            matched_event_count=len(burst),
            source_ip=source_ip,
            host=hosts[0] if len(hosts) == 1 else None,
            user=users[0] if len(users) == 1 else None,
            matched_condition_summary=summary,
            evidence_event_ids=ev_ids,
            evidence_refs=refs,
            tenant_id=tenant_id,
        )

    return _evaluate_grouped_window_rule(
        definition,
        events,
        event_type="auth.failure",
        event_predicate=_is_auth_failure_outcome,
        group_key_fn=lambda e: str(e["source_ip"]).strip() if e.get("source_ip") else None,
        candidate_builder=_build,
    )


# ---------------------------------------------------------------------------
# Rule 2: DET-AUTH-002 — Multiple failed login attempts against same account
# ---------------------------------------------------------------------------

AUTH_TARGETED_USER_RULE_DEF = DetectionRuleDefinition(
    rule_id="DET-AUTH-002",
    rule_name="Multiple Failed Logins Against Same Account",
    description=(
        "Detects 5 or more failed authentication attempts targeting the same "
        "normalized user account within a 5-minute evaluation window."
    ),
    severity=3,
    enabled=True,
    rule_type=DetectionRuleTypeEnum.TIME_WINDOW,
    target_event_types=("auth.failure",),
    required_fields=("event_id", "timestamp", "event_type", "user"),
    matching_conditions="event_type == 'auth.failure' AND count >= 5 per user within 300s",
    window_seconds=DEFAULT_DETECTION_WINDOW_SECONDS,
    threshold=DEFAULT_AUTH_FAILURE_THRESHOLD,
)


def _eval_auth_failures_by_user(
    definition: DetectionRuleDefinition, events: Sequence[EventRecordView]
) -> List[DetectionCandidate]:
    def _build(username: str, burst: List[EventRecordView]) -> DetectionCandidate:
        first_ts, last_ts, ev_ids, refs = _build_window_timestamps_and_refs(burst)
        tenant_id = burst[0].get("tenant_id") if burst else None
        hosts = _safe_unique_non_empty(burst, "host")
        src_ips = _safe_unique_non_empty(burst, "source_ip")
        summary = sanitize_log_text(
            f"{len(burst)} auth.failure attempts targeting user={username} "
            f"within {definition.window_seconds}s"
            + (f" from {len(src_ips)} source IP(s)" if src_ips else ""),
            max_length=500,
        )
        return DetectionCandidate(
            dedup_key=build_dedup_key(
                definition.rule_id, "user", username, first_ts, tenant_id=tenant_id
            ),
            rule_id=definition.rule_id,
            rule_name=definition.rule_name,
            severity=definition.severity,
            detection_timestamp=last_ts,
            first_observed_timestamp=first_ts,
            last_observed_timestamp=last_ts,
            matched_event_count=len(burst),
            source_ip=src_ips[0] if len(src_ips) == 1 else None,
            host=hosts[0] if len(hosts) == 1 else None,
            user=username,
            matched_condition_summary=summary,
            evidence_event_ids=ev_ids,
            evidence_refs=refs,
            tenant_id=tenant_id,
        )

    return _evaluate_grouped_window_rule(
        definition,
        events,
        event_type="auth.failure",
        event_predicate=_is_auth_failure_outcome,
        group_key_fn=lambda e: str(e["user"]).strip().lower() if e.get("user") else None,
        candidate_builder=_build,
    )


# ---------------------------------------------------------------------------
# Rule 3: DET-DNS-001 — Suspicious DNS queries, NXDOMAIN & subdomain bursts
# ---------------------------------------------------------------------------

DNS_SUSPICIOUS_QUERY_RULE_DEF = DetectionRuleDefinition(
    rule_id="DET-DNS-001",
    rule_name="Suspicious DNS Query Structure & Burst Activity",
    description=(
        "Detects normalized DNS queries with high subdomain depth (>= 5 labels), "
        "oversized domains/labels, or punycode (xn--), plus Zeek DNS bursts of >= 5 "
        "distinct NXDOMAIN or anomalous long/deep subdomains within 300s per client IP."
    ),
    severity=2,
    enabled=True,
    rule_type=DetectionRuleTypeEnum.SINGLE_EVENT,
    target_event_types=("network.dns",),
    required_fields=("event_id", "timestamp", "event_type", "domain"),
    matching_conditions=(
        "event_type == 'network.dns' AND ((domain len >= 65 OR max_label >= 40 OR "
        "labels >= 5 OR 'xn--') OR >= 5 distinct NXDOMAIN queries/300s per source_ip "
        "OR >= 5 distinct long/deep subdomains/300s under base_domain per source_ip)"
    ),
    window_seconds=None,
    threshold=1,
)


def _match_suspicious_dns_reasons(domain: str) -> List[str]:
    clean = domain.strip().rstrip(".").lower()
    if not clean:
        return []
    labels = [lbl for lbl in clean.split(".") if lbl]
    if not labels:
        return []
    reasons: List[str] = []
    if len(clean) >= 65:
        reasons.append(f"excessive_domain_length({len(clean)})")
    max_label_len = max(len(lbl) for lbl in labels)
    if max_label_len >= 40:
        reasons.append(f"excessive_label_length({max_label_len})")
    if len(labels) >= 5:
        reasons.append(f"deep_subdomain_hierarchy({len(labels)}_labels)")
    if any(lbl.startswith("xn--") for lbl in labels):
        reasons.append("punycode_idn_label")
    return reasons


def _split_domain_two_label_base(
    domain: str,
) -> Optional[Tuple[str, Tuple[str, ...], Tuple[str, ...]]]:
    """
    Split an FQDN into `(base_domain, all_labels, subdomain_labels)`.
    Returns None for 1-label hosts or 2-label apex domains so apex domains are
    never misclassified as subdomains. Uses a deterministic 2-label heuristic
    without external public-suffix databases.
    """
    labels = tuple(part for part in domain.split(".") if part)
    if len(labels) < 3:
        return None
    return ".".join(labels[-2:]), labels, labels[:-2]


def _is_zeek_nxdomain_event(ev: EventRecordView) -> bool:
    src = ev.get("source_type")
    if src is not None and str(src).strip().lower() != "zeek":
        return False
    src_fields = ev.get("source_fields")
    if not isinstance(src_fields, dict):
        return False
    rcode = src_fields.get("rcode_name")
    return isinstance(rcode, str) and rcode.strip().upper() == "NXDOMAIN"


def _sub_tunneling_group_key(ev: EventRecordView) -> Optional[str]:
    src = ev.get("source_type")
    if src is not None and str(src).strip().lower() != "zeek":
        return None
    src_ip = ev.get("source_ip")
    domain = ev.get("domain")
    if not isinstance(src_ip, str) or not src_ip.strip() or not isinstance(domain, str):
        return None
    split = _split_domain_two_label_base(domain.strip().rstrip(".").lower())
    if split is None:
        return None
    base_domain, labels, sub_labels = split
    max_sub_label = max((len(lbl) for lbl in sub_labels), default=0)
    sub_prefix_len = len(".".join(sub_labels))
    is_unusual = (
        len(domain) >= _LONG_DNS_SUBDOMAIN_BURST_DOMAIN_THRESHOLD
        or max_sub_label >= _LONG_DNS_SUBDOMAIN_BURST_LABEL_THRESHOLD
        or (
            len(labels) >= _DEEP_DNS_MIN_LABELS
            and sub_prefix_len >= _DEEP_DNS_SUBDOMAIN_PREFIX_THRESHOLD
        )
    )
    if not is_unusual:
        return None
    return f"{src_ip.strip()}|{base_domain}"


def _eval_suspicious_dns_queries(
    definition: DetectionRuleDefinition, events: Sequence[EventRecordView]
) -> List[DetectionCandidate]:
    matches: List[DetectionCandidate] = []
    sorted_dns = sorted(
        (
            e
            for e in events
            if e.get("event_type") == "network.dns"
            and _has_required_fields(e, definition.required_fields)
        ),
        key=lambda e: (e["_parsed_ts"], str(e["event_id"])),
    )

    # 1. Single-event structural DNS anomalies (DJ Day 28 canonical predicate)
    for ev in sorted_dns:
        raw_domain = ev.get("domain")
        if not isinstance(raw_domain, str):
            continue
        clean_domain = raw_domain.strip().rstrip(".").lower()
        reasons = _match_suspicious_dns_reasons(clean_domain)
        if not reasons:
            continue

        ts_str = format_utc_timestamp(ev["_parsed_ts"])
        ev_id = str(ev["event_id"])
        tenant_id = ev.get("tenant_id")
        summary = sanitize_log_text(
            f"Suspicious DNS query domain='{clean_domain}': {', '.join(reasons)}",
            max_length=500,
        )
        matches.append(
            DetectionCandidate(
                dedup_key=build_dedup_key(
                    definition.rule_id, "event", ev_id, tenant_id=tenant_id
                ),
                rule_id=definition.rule_id,
                rule_name=definition.rule_name,
                severity=definition.severity,
                detection_timestamp=ts_str,
                first_observed_timestamp=ts_str,
                last_observed_timestamp=ts_str,
                matched_event_count=1,
                source_ip=ev.get("source_ip"),
                destination_ip=ev.get("destination_ip"),
                destination_port=ev.get("destination_port"),
                host=str(ev["host"]),
                domain=clean_domain,
                matched_condition_summary=summary,
                evidence_event_ids=[ev_id],
                evidence_refs=[_make_evidence_ref(ev)],
                tenant_id=tenant_id,
            )
        )

    # 2. Reconciled Pranjal DNS C1: Zeek NXDOMAIN burst (>= 5 distinct FQDNs / 300s / tenant + source_ip)
    nxdomain_by_src: Dict[Tuple[str, str], List[EventRecordView]] = {}
    for ev in sorted_dns:
        if _is_zeek_nxdomain_event(ev) and ev.get("source_ip"):
            nxdomain_by_src.setdefault(
                (str(ev.get("tenant_id") or ""), str(ev["source_ip"]).strip()), []
            ).append(ev)

    for tenant_part, src_ip in sorted(nxdomain_by_src.keys()):
        bursts = _find_window_bursts(
            nxdomain_by_src[(tenant_part, src_ip)],
            window_seconds=DEFAULT_DETECTION_WINDOW_SECONDS,
            threshold=DEFAULT_DNS_BURST_THRESHOLD,
            distinct_field="domain",
        )
        for burst in bursts:
            first_ts, last_ts, ev_ids, refs = _build_window_timestamps_and_refs(burst)
            tenant_id = burst[0].get("tenant_id") if burst else None
            distinct_domains = sorted(
                {str(item["domain"]) for item in burst if item.get("domain")}
            )
            hosts = _safe_unique_non_empty(burst, "host")
            resolvers = _safe_unique_non_empty(burst, "destination_ip")
            summary = sanitize_log_text(
                f"{len(distinct_domains)} distinct NXDOMAIN DNS queries "
                f"({len(burst)} events) from source_ip={src_ip} within "
                f"{DEFAULT_DETECTION_WINDOW_SECONDS}s: {', '.join(distinct_domains[:3])}",
                max_length=500,
            )
            matches.append(
                DetectionCandidate(
                    dedup_key=build_dedup_key(
                        definition.rule_id,
                        "nxdomain_burst",
                        src_ip,
                        first_ts,
                        tenant_id=tenant_id,
                    ),
                    rule_id=definition.rule_id,
                    rule_name=definition.rule_name,
                    severity=3,
                    detection_timestamp=last_ts,
                    first_observed_timestamp=first_ts,
                    last_observed_timestamp=last_ts,
                    matched_event_count=len(burst),
                    source_ip=src_ip,
                    destination_ip=resolvers[0] if len(resolvers) == 1 else None,
                    host=hosts[0] if len(hosts) == 1 else None,
                    domain=distinct_domains[0] if distinct_domains else None,
                    matched_condition_summary=summary,
                    evidence_event_ids=ev_ids,
                    evidence_refs=refs,
                    tenant_id=tenant_id,
                )
            )

    # 3. Reconciled Pranjal DNS C2: Anomalous subdomain burst (>= 5 distinct FQDNs / tenant + base_domain / 300s)
    tunnel_groups: Dict[Tuple[str, str], List[EventRecordView]] = {}
    for ev in sorted_dns:
        gkey = _sub_tunneling_group_key(ev)
        if gkey is not None:
            tunnel_groups.setdefault(
                (str(ev.get("tenant_id") or ""), gkey), []
            ).append(ev)

    for tenant_part, gkey in sorted(tunnel_groups.keys()):
        src_ip, base_domain = gkey.split("|", 1)
        bursts = _find_window_bursts(
            tunnel_groups[(tenant_part, gkey)],
            window_seconds=DEFAULT_DETECTION_WINDOW_SECONDS,
            threshold=DEFAULT_DNS_BURST_THRESHOLD,
            distinct_field="domain",
        )
        for burst in bursts:
            first_ts, last_ts, ev_ids, refs = _build_window_timestamps_and_refs(burst)
            tenant_id = burst[0].get("tenant_id") if burst else None
            distinct_domains = sorted(
                {str(item["domain"]) for item in burst if item.get("domain")}
            )
            hosts = _safe_unique_non_empty(burst, "host")
            resolvers = _safe_unique_non_empty(burst, "destination_ip")
            summary = sanitize_log_text(
                f"{len(distinct_domains)} distinct long/deep DNS subdomains under "
                f"base_domain={base_domain} from source_ip={src_ip} within "
                f"{DEFAULT_DETECTION_WINDOW_SECONDS}s",
                max_length=500,
            )
            matches.append(
                DetectionCandidate(
                    dedup_key=build_dedup_key(
                        definition.rule_id,
                        "subdomain_burst",
                        src_ip,
                        base_domain,
                        first_ts,
                        tenant_id=tenant_id,
                    ),
                    rule_id=definition.rule_id,
                    rule_name=definition.rule_name,
                    severity=3,
                    detection_timestamp=last_ts,
                    first_observed_timestamp=first_ts,
                    last_observed_timestamp=last_ts,
                    matched_event_count=len(burst),
                    source_ip=src_ip,
                    destination_ip=resolvers[0] if len(resolvers) == 1 else None,
                    host=hosts[0] if len(hosts) == 1 else None,
                    domain=base_domain,
                    matched_condition_summary=summary,
                    evidence_event_ids=ev_ids,
                    evidence_refs=refs,
                    tenant_id=tenant_id,
                )
            )

    return matches


# ---------------------------------------------------------------------------
# Rule 4: DET-NET-001 — Repeated connection attempts to same destination IP
# ---------------------------------------------------------------------------

NETWORK_REPEATED_DEST_RULE_DEF = DetectionRuleDefinition(
    rule_id="DET-NET-001",
    rule_name="Repeated Connection Attempts to Same Destination",
    description=(
        "Detects 5 or more normalized network connection events targeting the same "
        "destination IP address within a 5-minute evaluation window (low-severity "
        "volume telemetry prior to allowlist/zone context integration)."
    ),
    severity=2,
    enabled=True,
    rule_type=DetectionRuleTypeEnum.TIME_WINDOW,
    target_event_types=("network.connection",),
    required_fields=("event_id", "timestamp", "event_type", "destination_ip"),
    matching_conditions="event_type == 'network.connection' AND count >= 5 per destination_ip within 300s",
    window_seconds=DEFAULT_DETECTION_WINDOW_SECONDS,
    threshold=DEFAULT_NET_BURST_THRESHOLD,
)


def _eval_repeated_destination_connections(
    definition: DetectionRuleDefinition, events: Sequence[EventRecordView]
) -> List[DetectionCandidate]:
    def _build(dest_ip: str, burst: List[EventRecordView]) -> DetectionCandidate:
        first_ts, last_ts, ev_ids, refs = _build_window_timestamps_and_refs(burst)
        tenant_id = burst[0].get("tenant_id") if burst else None
        hosts = _safe_unique_non_empty(burst, "host")
        src_ips = _safe_unique_non_empty(burst, "source_ip")
        dst_ports = sorted(
            {
                int(item["destination_port"])
                for item in burst
                if isinstance(item.get("destination_port"), int)
                and not isinstance(item.get("destination_port"), bool)
            }
        )
        summary = sanitize_log_text(
            f"{len(burst)} network.connection events targeting destination_ip={dest_ip} "
            f"within {definition.window_seconds}s"
            + (
                f" on port(s) {', '.join(str(p) for p in dst_ports[:5])}"
                if dst_ports
                else ""
            ),
            max_length=500,
        )
        return DetectionCandidate(
            dedup_key=build_dedup_key(
                definition.rule_id, "destination_ip", dest_ip, first_ts, tenant_id=tenant_id
            ),
            rule_id=definition.rule_id,
            rule_name=definition.rule_name,
            severity=definition.severity,
            detection_timestamp=last_ts,
            first_observed_timestamp=first_ts,
            last_observed_timestamp=last_ts,
            matched_event_count=len(burst),
            source_ip=src_ips[0] if len(src_ips) == 1 else None,
            destination_ip=dest_ip,
            destination_port=dst_ports[0] if len(dst_ports) == 1 else None,
            host=hosts[0] if len(hosts) == 1 else None,
            matched_condition_summary=summary,
            evidence_event_ids=ev_ids,
            evidence_refs=refs,
            tenant_id=tenant_id,
        )

    return _evaluate_grouped_window_rule(
        definition,
        events,
        event_type="network.connection",
        group_key_fn=lambda e: (
            str(e["destination_ip"]).strip() if e.get("destination_ip") else None
        ),
        candidate_builder=_build,
    )


# ---------------------------------------------------------------------------
# Rule registration and discovery
# ---------------------------------------------------------------------------


class RuleEvaluatorProtocol(Protocol):
    """Protocol implemented by deterministic detection rules."""

    @property
    def definition(self) -> DetectionRuleDefinition:
        ...

    def evaluate(self, events: Sequence[EventRecordView]) -> List[DetectionCandidate]:
        ...


class DeterministicRule:
    """Encapsulates a single rule's declarative metadata and pure evaluator function."""

    def __init__(
        self,
        definition: DetectionRuleDefinition,
        evaluator: Callable[
            [DetectionRuleDefinition, Sequence[EventRecordView]], List[DetectionCandidate]
        ],
    ) -> None:
        self._definition = definition
        self._evaluator = evaluator

    @property
    def definition(self) -> DetectionRuleDefinition:
        return self._definition

    def evaluate(self, events: Sequence[EventRecordView]) -> List[DetectionCandidate]:
        return self._evaluator(self._definition, events)


class RuleRegistry:
    """Explicit registry for discovering and resolving deterministic detection rules."""

    def __init__(self) -> None:
        self._rules: Dict[str, DeterministicRule] = {}

    def register(self, rule: DeterministicRule, *, replace: bool = False) -> None:
        rule_id = rule.definition.rule_id
        if rule_id in self._rules and not replace:
            raise ValueError(f"Duplicate detection rule_id '{rule_id}'")
        self._rules[rule_id] = rule

    def get(self, rule_id: str) -> Optional[DeterministicRule]:
        return self._rules.get(rule_id)

    def list_rules(self, *, enabled_only: bool = False) -> List[DeterministicRule]:
        rules = [self._rules[k] for k in sorted(self._rules.keys())]
        if enabled_only:
            return [r for r in rules if r.definition.enabled]
        return rules

    def list_definitions(
        self, *, enabled_only: bool = False
    ) -> List[DetectionRuleDefinition]:
        return [r.definition for r in self.list_rules(enabled_only=enabled_only)]


def build_default_rule_registry() -> RuleRegistry:
    """Create the default Day 28 deterministic detection rule registry."""
    registry = RuleRegistry()
    registry.register(
        DeterministicRule(AUTH_BRUTE_SOURCE_IP_RULE_DEF, _eval_auth_failures_by_source_ip)
    )
    registry.register(
        DeterministicRule(AUTH_TARGETED_USER_RULE_DEF, _eval_auth_failures_by_user)
    )
    registry.register(
        DeterministicRule(DNS_SUSPICIOUS_QUERY_RULE_DEF, _eval_suspicious_dns_queries)
    )
    registry.register(
        DeterministicRule(
            NETWORK_REPEATED_DEST_RULE_DEF, _eval_repeated_destination_connections
        )
    )
    return registry
