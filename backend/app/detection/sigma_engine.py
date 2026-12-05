"""
AutoSOC - Deterministic In-Process Sigma Rule Engine (Day 36 / Week 6 Foundation)

Evaluates validated `NormalizedSecurityEvent` payloads (and derived `EventFeatures`)
against loaded pySigma rules in-process without external calls, ML scoring,
mutating input events, or rolling-window behavioral state. Produces canonical
`DetectionResult` objects (`detector_type == rule_sigma`, `confidence == 1.0`) and
implements `DetectionEngineProtocol`.
"""

import copy
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import functools
import ipaddress
import logging
import math
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union
from uuid import uuid4

from pydantic import BaseModel, Field
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCIDRExpression,
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
)

from app.core.logging import sanitize_log_text
from app.detection.contracts import (
    DetectionCandidate,
    DetectionEvidenceRef,
    DetectionRuleErrorSummary,
)
from app.detection.rules import build_dedup_key, format_utc_timestamp
from app.detection.schemas import (
    DetectionResult,
    DetectorTypeEnum,
    EvidenceItem,
    SourceEventRef,
)
from app.detection.sigma_config import (
    DEFAULT_SIGMA_MAX_RULES,
    DEFAULT_SIGMA_RULE_EXTENSIONS,
    DEFAULT_TRUSTED_ROOT,
)
from app.detection.sigma_pipeline import (
    DEFAULT_SIGMA_RULES_DIR,
    LoadedSigmaRule,
    MAX_SIGMA_YAML_BYTES,
    SigmaLoadReport,
    SigmaRuleMetadata,
    load_sigma_rules_from_directory,
)
from app.events.features import (
    DeterministicFeatureExtractor,
    FeatureExtractionError,
    _coerce_event_mapping,
)
from app.events.normalizer import redact_sensitive_text
from app.events.protocols import FeatureExtractorProtocol

logger = logging.getLogger("autosoc")

_PRODUCT_TO_SOURCES: Dict[str, Tuple[str, ...]] = {
    "windows": ("sysmon", "windows_event_log"),
    "linux": ("auth",),
    "zeek": ("zeek",),
    "suricata": ("suricata",),
}

_BASENAME_FALLBACK_FIELDS = frozenset({"process", "metadata.parent_process"})
_COMMAND_REDACT_FIELDS = frozenset(
    {
        "command_line",
        "metadata.source_fields.command",
        "metadata.source_fields.CommandLine",
        "metadata.source_fields.ParentCommandLine",
        "metadata.source_fields.parent_command_line",
    }
)
_ZEEK_SSL_HINT_FIELDS = frozenset(
    {
        "server_name",
        "cipher",
        "version",
        "ssl_history",
        "validation_status",
        "next_protocol",
        "resumed",
        "established",
        "cert_chain_fuids",
        "client_cert_chain_fuids",
    }
)
_ZEEK_NON_CONN_HINT_FIELDS = _ZEEK_SSL_HINT_FIELDS | frozenset(
    {"query", "method", "uri", "status_code", "fuid", "mime_type", "filename", "note"}
)
_EXPECTED_FEATURE_NAMESPACES: Tuple[str, ...] = (
    "categorical",
    "network",
    "process",
    "file",
    "dns",
    "temporal",
)
_COMPARE_OPS = {
    CompareOperators.LT: lambda a, b: a < b,
    CompareOperators.LTE: lambda a, b: a <= b,
    CompareOperators.GT: lambda a, b: a > b,
    CompareOperators.GTE: lambda a, b: a >= b,
}


class SigmaEventEvaluationOutcome(BaseModel):
    """Unified single-event evaluation summary emitted by `SigmaDetectionEngine`."""

    eligible: bool = True
    ineligible_reason: Optional[str] = None
    features_resolved: bool = False
    rules_executed: int = 0
    results: List[DetectionResult] = Field(default_factory=list)
    rule_errors: List[DetectionRuleErrorSummary] = Field(default_factory=list)


class SigmaBatchEvaluationOutcome(BaseModel):
    """Structured batch-evaluation summary for in-process Sigma rule execution."""

    evaluated_events: int = 0
    skipped_ineligible_events: int = 0
    rules_executed: int = 0
    results: List[DetectionResult] = Field(default_factory=list)
    rule_errors: List[DetectionRuleErrorSummary] = Field(default_factory=list)


@dataclass(frozen=True)
class _EvalMatch:
    matched: bool
    evidence: Tuple[EvidenceItem, ...] = ()
    indicators: Tuple[str, ...] = ()


@dataclass(frozen=True)
class _InvalidRuleEntry:
    rule_id: str
    error: str


@dataclass(frozen=True)
class _PreparedEvaluationInput:
    eligible: bool
    event: Optional[Dict[str, Any]] = None
    features: Optional[Dict[str, Any]] = None
    features_resolved: bool = False
    ineligible_reason: Optional[str] = None
    prep_errors: Tuple[DetectionRuleErrorSummary, ...] = ()


@functools.lru_cache(maxsize=512)
def _compile_sigma_wildcard_regex(pattern: str, flags: int) -> re.Pattern[str]:
    return re.compile(rf"\A(?:{pattern})\Z", flags)


@functools.lru_cache(maxsize=256)
def _compile_sigma_raw_regex(pattern: str, flags: int) -> re.Pattern[str]:
    return re.compile(pattern, flags)


def _resolve_dotted_path(root: Dict[str, Any], field_path: str) -> Any:
    if field_path in root:
        return root[field_path]
    current: Any = root
    for segment in field_path.split("."):
        if not isinstance(current, dict) or segment not in current:
            return None
        current = current[segment]
    return current


def _extract_value_strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Enum):
        return [str(value.value)]
    if isinstance(value, (list, tuple)):
        out: List[str] = []
        for item in value:
            if isinstance(item, str):
                out.append(item)
            elif (
                isinstance(item, (int, float))
                and not isinstance(item, bool)
                and math.isfinite(float(item))
            ):
                out.append(str(item))
        return out
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    ):
        return [str(value)]
    return []


def _coerce_numeric(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
        return num if math.isfinite(num) else None
    if isinstance(value, str):
        stripped = value.strip()
        if re.fullmatch(r"-?\d+(?:\.\d+)?", stripped):
            num = float(stripped)
            return num if math.isfinite(num) else None
    return None


def _match_sigma_string(actual: Any, sigma_val: SigmaString, field_path: str) -> Optional[str]:
    regex_obj = sigma_val.to_regex()
    flags = re.DOTALL | (0 if isinstance(sigma_val, SigmaCasedString) else re.IGNORECASE)
    compiled = _compile_sigma_wildcard_regex(str(regex_obj.regexp), flags)

    candidates = _extract_value_strings(actual)
    if (
        field_path in _BASENAME_FALLBACK_FIELDS
        and isinstance(actual, str)
        and "\\" not in actual
        and "/" not in actual
        and "\\" in str(sigma_val)
    ):
        candidates.append(f"\\{actual}")

    for text in candidates:
        if compiled.match(text):
            return str(sigma_val)
    return None


def _match_leaf_value(actual: Any, expected: Any, field_path: str) -> Optional[str]:
    if isinstance(expected, SigmaExpansion):
        for option in expected.values:
            hit = _match_leaf_value(actual, option, field_path)
            if hit is not None:
                return hit
        return None

    if isinstance(expected, SigmaNull):
        return "null" if actual is None else None

    if isinstance(expected, SigmaExists):
        if actual is None:
            present = False
        elif isinstance(actual, str):
            present = bool(actual.strip())
        elif isinstance(actual, (list, tuple, dict, set, frozenset)):
            present = len(actual) > 0
        else:
            present = True
        return f"exists={expected.exists}" if present == bool(expected.exists) else None

    if isinstance(expected, SigmaBool):
        if isinstance(actual, bool) and actual is expected.boolean:
            return str(expected.boolean)
        return None

    if isinstance(expected, SigmaNumber):
        num = _coerce_numeric(actual)
        if num is not None and num == float(expected.number):
            return str(expected.number)
        return None

    if isinstance(expected, SigmaCompareExpression):
        num = _coerce_numeric(actual)
        cmp_fn = _COMPARE_OPS.get(expected.op)
        if num is not None and cmp_fn is not None and cmp_fn(num, float(expected.number.number)):
            return f"{expected.op.name.lower()}:{expected.number.number}"
        return None

    if isinstance(expected, SigmaCIDRExpression):
        for text in _extract_value_strings(actual):
            try:
                addr = ipaddress.ip_address(text.strip())
            except ValueError:
                continue
            if addr.version == expected.network.version and addr in expected.network:
                return str(expected.cidr)
        return None

    if isinstance(expected, SigmaRegularExpression):
        flags = 0
        for flag in expected.flags:
            flags |= expected.sigma_to_python_flags[flag]
        compiled = _compile_sigma_raw_regex(str(expected.regexp), flags)
        for text in _extract_value_strings(actual):
            if compiled.search(text):
                return f"re:{str(expected.regexp)[:80]}"
        return None

    if isinstance(expected, SigmaString):
        return _match_sigma_string(actual, expected, field_path)

    return None


def _collect_nested_source_targets(
    mapping: Dict[str, Any], prefix: str, *, depth: int = 0
) -> List[Tuple[str, Any]]:
    if depth >= 8:
        return []
    out: List[Tuple[str, Any]] = []
    for key in sorted(str(k) for k in mapping.keys()):
        val = mapping.get(key)
        if val is None:
            continue
        path = f"{prefix}.{key}"
        if isinstance(val, dict):
            out.extend(_collect_nested_source_targets(val, path, depth=depth + 1))
        else:
            out.append((path, val))
    return out


def _collect_keyword_targets(ctx: Dict[str, Any]) -> List[Tuple[str, Any]]:
    targets: List[Tuple[str, Any]] = []
    for key in (
        "command_line",
        "process",
        "domain",
        "host",
        "user",
        "metadata.process_path",
        "metadata.parent_process",
    ):
        val = _resolve_dotted_path(ctx, key)
        if val is not None:
            targets.append((key, val))
    sf = _resolve_dotted_path(ctx, "metadata.source_fields")
    if isinstance(sf, dict):
        targets.extend(_collect_nested_source_targets(sf, "metadata.source_fields"))
    return targets


def _sanitize_evidence_value(actual: Any, field_path: str) -> str:
    if actual is None:
        return "null"
    short_p = field_path in _COMMAND_REDACT_FIELDS
    if isinstance(actual, str):
        redacted = redact_sensitive_text(actual, include_short_p_flag=short_p)
        return sanitize_log_text(redacted, max_length=256)
    safe_raw = sanitize_log_text(actual, max_length=512)
    redacted = redact_sensitive_text(safe_raw, include_short_p_flag=short_p)
    return sanitize_log_text(redacted, max_length=256)


def _evaluate_ast_node(node: ConditionItem, ctx: Dict[str, Any]) -> _EvalMatch:
    if isinstance(node, ConditionAND):
        ev_items: List[EvidenceItem] = []
        ind_items: List[str] = []
        for child in node.args:
            if child is None:
                continue
            sub = _evaluate_ast_node(child, ctx)
            if not sub.matched:
                return _EvalMatch(matched=False)
            ev_items.extend(sub.evidence)
            ind_items.extend(sub.indicators)
        return _EvalMatch(matched=True, evidence=tuple(ev_items), indicators=tuple(ind_items))

    if isinstance(node, ConditionOR):
        for child in node.args:
            if child is None:
                continue
            sub = _evaluate_ast_node(child, ctx)
            if sub.matched:
                return sub
        return _EvalMatch(matched=False)

    if isinstance(node, ConditionNOT):
        inner = node.args[0] if node.args else None
        if inner is None:
            return _EvalMatch(matched=False)
        sub = _evaluate_ast_node(inner, ctx)
        return _EvalMatch(matched=not sub.matched)

    if isinstance(node, ConditionFieldEqualsValueExpression):
        actual = _resolve_dotted_path(ctx, node.field)
        indicator = _match_leaf_value(actual, node.value, node.field)
        if indicator is None:
            return _EvalMatch(matched=False)
        safe_val = _sanitize_evidence_value(actual, node.field)
        safe_ind = sanitize_log_text(
            redact_sensitive_text(indicator, include_short_p_flag=False), max_length=128
        )
        return _EvalMatch(
            matched=True,
            evidence=(EvidenceItem(field=node.field, value=safe_val, indicator=safe_ind),),
            indicators=(f"{node.field}={safe_ind}",),
        )

    if isinstance(node, ConditionValueExpression):
        for target_field, target_val in _collect_keyword_targets(ctx):
            indicator = _match_leaf_value(target_val, node.value, target_field)
            if indicator is not None:
                safe_val = _sanitize_evidence_value(target_val, target_field)
                safe_ind = sanitize_log_text(
                    redact_sensitive_text(indicator, include_short_p_flag=False),
                    max_length=128,
                )
                return _EvalMatch(
                    matched=True,
                    evidence=(EvidenceItem(field=target_field, value=safe_val, indicator=safe_ind),),
                    indicators=(f"{target_field}={safe_ind}",),
                )
        return _EvalMatch(matched=False)

    return _EvalMatch(matched=False)


def _rule_matches_logsource(loaded_rule: LoadedSigmaRule, ev: Dict[str, Any]) -> bool:
    meta = loaded_rule.metadata
    if meta.target_event_types and ev["event_type"] not in meta.target_event_types:
        return False

    product = (meta.logsource.product or "").strip().lower()
    if product in _PRODUCT_TO_SOURCES and ev["source"] not in _PRODUCT_TO_SOURCES[product]:
        return False

    service = (meta.logsource.service or "").strip().lower()
    sf = ev["metadata"].get("source_fields") if isinstance(ev["metadata"].get("source_fields"), dict) else {}

    if service == "sysmon" and ev["source"] != "sysmon":
        return False
    if service == "security" and ev["source"] != "windows_event_log":
        return False
    if service in ("conn", "ssl", "tls", "files", "weird") and ev["source"] != "zeek":
        return False
    if service in ("conn", "dns", "http", "ssl", "tls", "files", "weird") and ev["source"] == "zeek":
        log_type = str(sf.get("log_type") or "").strip().lower()
        if service in ("ssl", "tls"):
            if log_type:
                if log_type not in ("ssl", "tls"):
                    return False
            elif not any(k in sf for k in _ZEEK_SSL_HINT_FIELDS):
                return False
        elif service == "conn":
            if log_type:
                if log_type != "conn":
                    return False
            elif any(k in sf for k in _ZEEK_NON_CONN_HINT_FIELDS):
                return False
        elif log_type and log_type != service:
            return False
    if service in ("sshd", "sudo"):
        if ev["source"] != "auth":
            return False
        prog = str(sf.get("program") or ev.get("process") or "").strip().lower()
        if prog != service:
            auth_fmt = str(sf.get("auth_format") or "").strip().lower()
            if not auth_fmt or f"_{service}_" not in auth_fmt:
                return False
    return True


def _build_eval_context(ev: Dict[str, Any], features_dict: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "event_id": ev["event_id"],
        "ingestion_id": ev.get("ingestion_id"),
        "timestamp": ev.get("timestamp"),
        "source": ev["source"],
        "event_category": ev["event_category"],
        "event_type": ev["event_type"],
        "host": ev["host"],
        "user": ev.get("user"),
        "source_ip": ev.get("source_ip"),
        "destination_ip": ev.get("destination_ip"),
        "source_port": ev.get("source_port"),
        "destination_port": ev.get("destination_port"),
        "protocol": ev.get("protocol"),
        "process": ev.get("process"),
        "file_hash": ev.get("file_hash"),
        "domain": ev.get("domain"),
        "command_line": ev.get("command_line"),
        "severity": ev["severity"],
        "metadata": ev.get("metadata") or {},
        "features": features_dict,
    }


def _dedupe_evidence(
    evidence: Sequence[EvidenceItem], indicators: Sequence[str]
) -> Tuple[List[EvidenceItem], List[str]]:
    seen_ev: Set[Tuple[str, str, str]] = set()
    clean_ev: List[EvidenceItem] = []
    for item in evidence:
        key = (item.field, str(item.value), str(item.indicator or ""))
        if key not in seen_ev:
            seen_ev.add(key)
            clean_ev.append(item)

    clean_ind: List[str] = []
    for ind in indicators:
        if ind not in clean_ind:
            clean_ind.append(ind)
    return clean_ev, clean_ind


def build_sigma_rule_metadata(meta: SigmaRuleMetadata) -> Dict[str, Any]:
    """
    Build compact, JSON-serializable rule catalog metadata for `DetectionResultRecord.rule_metadata`
    without duplicating event match explanation fields from `explanation_data`.
    """
    logsource_compact = {
        k: v for k, v in meta.logsource.model_dump().items() if v is not None
    }
    payload: Dict[str, Any] = {
        "title": meta.title,
        "rule_id": meta.rule_id,
        "rule_version": meta.rule_version,
        "rule_hash": meta.rule_hash,
        "status": meta.status,
        "level": meta.level,
        "logsource": logsource_compact,
    }
    if meta.author:
        payload["author"] = meta.author
    if meta.tags:
        payload["tags"] = list(meta.tags)
    if meta.target_event_types:
        payload["target_event_types"] = list(meta.target_event_types)
    if meta.source_path:
        payload["source_path"] = meta.source_path
    return payload


def sigma_result_to_detection_candidate(
    result: DetectionResult,
    normalized_event: Any,
    *,
    rule_metadata: Optional[Dict[str, Any]] = None,
) -> DetectionCandidate:
    """
    Convert a `DetectionResult` produced by `SigmaDetectionEngine` into a Day 28
    `DetectionCandidate` compatible with `app.detection.repository.upsert_detection`.
    """
    ev = _coerce_event_mapping(normalized_event)
    ev_ts = format_utc_timestamp(ev["_parsed_ts"])
    ev_id = ev["event_id"]
    tech_suffix = (
        f" [{', '.join(result.mitre_techniques)}]"
        if result.mitre_techniques
        else ""
    )
    meta_title = (
        (rule_metadata or {}).get("title")
        or (result.rule_metadata or {}).get("title")
        or (result.explanation_data or {}).get("rule_title")
        or result.detector_id
    )
    rule_name = str(meta_title)
    summary = sanitize_log_text(
        f"{result.explanation or rule_name}{tech_suffix}",
        max_length=500,
    )
    return DetectionCandidate(
        dedup_key=build_dedup_key(result.detector_id, "event", ev_id),
        rule_id=result.detector_id[:64],
        rule_name=rule_name[:255],
        severity=result.severity,
        detection_timestamp=ev_ts,
        first_observed_timestamp=ev_ts,
        last_observed_timestamp=ev_ts,
        matched_event_count=1,
        source_ip=ev.get("source_ip"),
        destination_ip=ev.get("destination_ip"),
        destination_port=ev.get("destination_port"),
        host=ev["host"],
        user=ev.get("user"),
        domain=ev.get("domain"),
        matched_condition_summary=summary,
        evidence_event_ids=[ev_id],
        evidence_refs=[
            DetectionEvidenceRef(
                event_id=ev_id,
                timestamp=ev_ts,
                host=ev["host"],
                event_type=ev["event_type"],
            )
        ],
    )


def _contains_nonfinite_float(node: Any, *, depth: int = 0) -> bool:
    if depth > 16:
        return True
    if isinstance(node, float):
        return not math.isfinite(node)
    if isinstance(node, dict):
        return any(
            _contains_nonfinite_float(v, depth=depth + 1) for v in node.values()
        )
    if isinstance(node, (list, tuple)):
        return any(
            _contains_nonfinite_float(v, depth=depth + 1) for v in node
        )
    return False


def _normalize_precomputed_features(
    features: Any,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Validate and deep-copy canonical 6-namespace `EventFeatures` mappings passed
    from upstream extractors without altering caller state or admitting forbidden/NaN data.
    """
    if features is None:
        return None, None
    if not isinstance(features, dict):
        return None, "Precomputed features must be a dict mapping"
    if len(features) == 0:
        return None, None
    for ns in _EXPECTED_FEATURE_NAMESPACES:
        ns_val = features.get(ns)
        if not isinstance(ns_val, dict):
            return None, f"Precomputed features namespace '{ns}' missing or invalid"
    if "behavioral" in features:
        return None, "Precomputed features must not include unsupported 'behavioral' namespace"
    temporal_ns = features.get("temporal")
    if isinstance(temporal_ns, dict) and "time_since_last_event_from_host" in temporal_ns:
        return None, "Precomputed features must not include 'time_since_last_event_from_host'"
    canonical = {ns: dict(features[ns]) for ns in _EXPECTED_FEATURE_NAMESPACES}
    if _contains_nonfinite_float(canonical):
        return None, "Precomputed features contain non-finite floats"
    return copy.deepcopy(canonical), None


class SigmaDetectionEngine:
    """
    Deterministic, fault-isolated pySigma detection engine implementing `DetectionEngineProtocol`.
    Evaluates validated single events paired with extracted `EventFeatures` against
    loaded Sigma rules through one unified evaluation path across sync and async APIs,
    without external calls, ML scoring, mutating input events, or rolling-window behavioral state.
    """

    def __init__(
        self,
        rules: Sequence[Any],
        *,
        feature_extractor: Optional[FeatureExtractorProtocol] = None,
    ) -> None:
        self._feature_extractor: FeatureExtractorProtocol = (
            feature_extractor if feature_extractor is not None else DeterministicFeatureExtractor()
        )
        entries: List[Union[LoadedSigmaRule, _InvalidRuleEntry]] = []
        valid_rules: List[LoadedSigmaRule] = []
        catalog_cache: Dict[str, Dict[str, Any]] = {}
        invalid_summaries: List[DetectionRuleErrorSummary] = []

        for idx, item in enumerate(rules or ()):
            cond = getattr(item, "parsed_condition", None)
            if (
                isinstance(item, LoadedSigmaRule)
                and isinstance(getattr(item, "metadata", None), SigmaRuleMetadata)
                and isinstance(
                    cond,
                    (
                        ConditionItem,
                        ConditionAND,
                        ConditionOR,
                        ConditionNOT,
                        ConditionFieldEqualsValueExpression,
                        ConditionValueExpression,
                    ),
                )
                and bool(getattr(item.metadata, "rule_id", None))
            ):
                entries.append(item)
                valid_rules.append(item)
                catalog_cache[item.metadata.rule_id] = build_sigma_rule_metadata(
                    item.metadata
                )
            else:
                raw_meta = getattr(item, "metadata", None)
                raw_rid = getattr(raw_meta, "rule_id", None) if raw_meta is not None else None
                safe_rid = sanitize_log_text(
                    str(raw_rid or f"sigma-invalid-{idx}"), max_length=64
                ) or f"sigma-invalid-{idx}"
                err_msg = "Invalid Sigma rule configuration (SchemaError)"
                entries.append(_InvalidRuleEntry(rule_id=safe_rid, error=err_msg))
                invalid_summaries.append(
                    DetectionRuleErrorSummary(rule_id=safe_rid, error=err_msg)
                )

        self._rule_entries: Tuple[Union[LoadedSigmaRule, _InvalidRuleEntry], ...] = tuple(
            entries
        )
        self._rules: Tuple[LoadedSigmaRule, ...] = tuple(valid_rules)
        self._rule_catalog_cache: Dict[str, Dict[str, Any]] = catalog_cache
        self._invalid_rule_errors: Tuple[DetectionRuleErrorSummary, ...] = tuple(
            invalid_summaries
        )

    @classmethod
    def from_directory(
        cls,
        directory: Optional[Union[Path, str]] = None,
        *,
        feature_extractor: Optional[FeatureExtractorProtocol] = None,
        trusted_root: Optional[Path] = None,
        allowed_extensions: Sequence[str] = DEFAULT_SIGMA_RULE_EXTENSIONS,
        max_rules: Optional[int] = None,
        max_rule_bytes: int = MAX_SIGMA_YAML_BYTES,
    ) -> Tuple["SigmaDetectionEngine", SigmaLoadReport]:
        """
        Controlled read-only factory loading rules from `directory` (or `DEFAULT_SIGMA_RULES_DIR`)
        via `load_sigma_rules_from_directory` containment/bounds checks without mutating global
        settings or activating runtime ingestion hooks automatically.
        """
        target_dir: Union[Path, str] = (
            directory if directory is not None else DEFAULT_SIGMA_RULES_DIR
        )
        effective_trusted = (
            trusted_root
            if trusted_root is not None
            else (DEFAULT_TRUSTED_ROOT if directory is None else None)
        )
        effective_max_rules = (
            max_rules
            if max_rules is not None
            else (DEFAULT_SIGMA_MAX_RULES if directory is None else None)
        )
        report = load_sigma_rules_from_directory(
            target_dir,
            trusted_root=effective_trusted,
            allowed_extensions=allowed_extensions,
            max_rules=effective_max_rules,
            max_rule_bytes=max_rule_bytes,
        )
        engine = cls(report.rules, feature_extractor=feature_extractor)
        return engine, report

    @property
    def rules(self) -> Tuple[LoadedSigmaRule, ...]:
        return self._rules

    @property
    def invalid_rule_errors(self) -> Tuple[DetectionRuleErrorSummary, ...]:
        return self._invalid_rule_errors

    def prepare_event(
        self,
        normalized_event: Any,
        *,
        features: Optional[Dict[str, Any]] = None,
    ) -> _PreparedEvaluationInput:
        """
        Stage 1 (separate from rule matching): validate eligibility, coerce event
        immutably, enforce duplicate guards, and resolve validated `EventFeatures`.
        """
        try:
            ev = _coerce_event_mapping(normalized_event)
        except FeatureExtractionError:
            return _PreparedEvaluationInput(
                eligible=False, ineligible_reason="ineligible_event"
            )
        except Exception as exc:
            err_type = sanitize_log_text(type(exc).__name__, max_length=64)
            logger.warning("Sigma event coercion failed safely (%s)", err_type)
            return _PreparedEvaluationInput(
                eligible=False, ineligible_reason="malformed_event"
            )

        meta = ev.get("metadata") or {}
        if meta.get("possible_duplicate") is True:
            return _PreparedEvaluationInput(
                eligible=False, ineligible_reason="possible_duplicate"
            )
        ing_id = ev.get("ingestion_id")
        if (
            isinstance(ing_id, str)
            and ing_id.strip().lower() == ev["event_id"].strip().lower()
        ):
            return _PreparedEvaluationInput(
                eligible=False, ineligible_reason="ingestion_id_equals_event_id"
            )

        prep_errors: List[DetectionRuleErrorSummary] = []
        feat_snapshot, feat_err = _normalize_precomputed_features(features)
        if feat_err is not None:
            logger.warning(
                "Precomputed features rejected cleanly for event_id=%s (%s); re-extracting.",
                ev["event_id"],
                sanitize_log_text(feat_err, max_length=96),
            )
            prep_errors.append(
                DetectionRuleErrorSummary(
                    rule_id="feature_snapshot",
                    error=sanitize_log_text(feat_err, max_length=128),
                )
            )
            feat_snapshot = None

        features_resolved = feat_snapshot is not None
        if feat_snapshot is None:
            try:
                extracted = self._feature_extractor.extract_features(ev)
                validated_snapshot, ext_err = _normalize_precomputed_features(extracted)
                if validated_snapshot is not None:
                    feat_snapshot = validated_snapshot
                    features_resolved = True
                elif ext_err is not None:
                    prep_errors.append(
                        DetectionRuleErrorSummary(
                            rule_id="feature_extractor",
                            error=sanitize_log_text(ext_err, max_length=128),
                        )
                    )
            except FeatureExtractionError:
                return _PreparedEvaluationInput(
                    eligible=False, ineligible_reason="feature_extraction_ineligible"
                )
            except Exception as exc:
                err_type = sanitize_log_text(type(exc).__name__, max_length=64)
                logger.warning(
                    "Sigma feature extractor failed cleanly for event_id=%s (%s)",
                    ev["event_id"],
                    err_type,
                )
                prep_errors.append(
                    DetectionRuleErrorSummary(
                        rule_id="feature_extractor",
                        error=f"Feature extraction error ({err_type})",
                    )
                )

        return _PreparedEvaluationInput(
            eligible=True,
            event=ev,
            features=feat_snapshot,
            features_resolved=features_resolved,
            prep_errors=tuple(prep_errors),
        )

    def _prepare_event(
        self, normalized_event: Any, features: Optional[Dict[str, Any]] = None
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """Backward-compatible helper delegating to `prepare_event`."""
        prepared = self.prepare_event(normalized_event, features=features)
        if not prepared.eligible or prepared.event is None:
            return None
        return prepared.event, dict(prepared.features or {})

    def _evaluate_prepared(
        self, prepared: _PreparedEvaluationInput
    ) -> SigmaEventEvaluationOutcome:
        """
        Stage 2 (pure rule evaluation): execute ordered Sigma rules against a
        prepared event without mutating input or performing feature extraction.
        """
        if not prepared.eligible or prepared.event is None:
            return SigmaEventEvaluationOutcome(
                eligible=False,
                ineligible_reason=prepared.ineligible_reason,
                features_resolved=False,
                rules_executed=0,
                results=[],
                rule_errors=list(prepared.prep_errors),
            )

        ev = prepared.event
        feat_snapshot = (
            copy.deepcopy(prepared.features)
            if prepared.features is not None
            else None
        )
        ctx = _build_eval_context(ev, feat_snapshot or {})
        ev_ts = format_utc_timestamp(ev["_parsed_ts"])
        created_at = format_utc_timestamp(datetime.now(timezone.utc))
        results: List[DetectionResult] = []
        rule_errors: List[DetectionRuleErrorSummary] = list(prepared.prep_errors)

        for entry in self._rule_entries:
            if isinstance(entry, _InvalidRuleEntry):
                rule_errors.append(
                    DetectionRuleErrorSummary(
                        rule_id=entry.rule_id, error=entry.error
                    )
                )
                continue

            loaded_rule = entry
            rule_id_safe = sanitize_log_text(
                loaded_rule.metadata.rule_id, max_length=64
            )
            try:
                if not _rule_matches_logsource(loaded_rule, ev):
                    continue
                match = _evaluate_ast_node(loaded_rule.parsed_condition, ctx)
                if not match.matched:
                    continue

                meta = loaded_rule.metadata
                clean_ev, clean_ind = _dedupe_evidence(
                    match.evidence, match.indicators
                )
                ind_preview = (
                    ", ".join(clean_ind[:5]) if clean_ind else "rule condition matched"
                )
                explanation = sanitize_log_text(
                    f"Sigma rule '{meta.title}' matched {ev['event_type']} on host={ev['host']} "
                    f"({ind_preview})",
                    max_length=512,
                )
                cached_meta = self._rule_catalog_cache.get(meta.rule_id)
                rule_meta_payload = (
                    copy.deepcopy(cached_meta)
                    if cached_meta is not None
                    else build_sigma_rule_metadata(meta)
                )
                det_res = DetectionResult(
                    detection_id=str(uuid4()),
                    created_at=created_at,
                    source_event_id=ev["event_id"],
                    source_event_ref=SourceEventRef(
                        event_id=ev["event_id"],
                        timestamp=ev_ts,
                        host=ev["host"],
                        event_type=ev["event_type"],
                    ),
                    detector_type=DetectorTypeEnum.RULE_SIGMA,
                    detector_id=meta.rule_id[:128],
                    detector_version=meta.rule_version[:64],
                    severity=meta.severity,
                    confidence=1.0,
                    matched_indicators=clean_ind,
                    evidence=clean_ev,
                    mitre_tactics=list(meta.mitre_tactics),
                    mitre_techniques=list(meta.mitre_techniques),
                    explanation=explanation,
                    explanation_data={
                        "rule_title": meta.title,
                        "matched_fields": [item.field for item in clean_ev],
                        "indicator_count": len(clean_ind),
                    },
                    rule_metadata=rule_meta_payload,
                    raw_score=None,
                    feature_snapshot=(
                        copy.deepcopy(feat_snapshot)
                        if feat_snapshot is not None
                        else None
                    ),
                )
                results.append(det_res)
            except Exception as exc:
                err_type = sanitize_log_text(type(exc).__name__, max_length=64)
                logger.warning(
                    "Sigma rule %s failed safely during evaluation: %s",
                    rule_id_safe,
                    err_type,
                )
                rule_errors.append(
                    DetectionRuleErrorSummary(
                        rule_id=rule_id_safe,
                        error=f"Sigma rule evaluation error ({err_type})",
                    )
                )
                continue

        return SigmaEventEvaluationOutcome(
            eligible=True,
            ineligible_reason=None,
            features_resolved=prepared.features_resolved,
            rules_executed=len(self._rules),
            results=results,
            rule_errors=rule_errors,
        )

    def evaluate_event_outcome(
        self,
        normalized_event: Any,
        *,
        features: Optional[Dict[str, Any]] = None,
    ) -> SigmaEventEvaluationOutcome:
        """
        Unified canonical single-event evaluation contract returning `DetectionResult`
        objects, structured `rule_errors`, eligibility metadata, and feature status.
        """
        prepared = self.prepare_event(normalized_event, features=features)
        return self._evaluate_prepared(prepared)

    async def evaluate_event_outcome_async(
        self,
        normalized_event: Any,
        *,
        features: Optional[Dict[str, Any]] = None,
    ) -> SigmaEventEvaluationOutcome:
        """
        Async counterpart to `evaluate_event_outcome` executing the exact same
        unified preparation and pure rule-evaluation path.
        """
        return self.evaluate_event_outcome(normalized_event, features=features)

    def evaluate_event(
        self,
        normalized_event: Any,
        *,
        features: Optional[Dict[str, Any]] = None,
        rule_errors: Optional[List[DetectionRuleErrorSummary]] = None,
    ) -> List[DetectionResult]:
        """Evaluate one event synchronously across loaded Sigma rules cleanly."""
        outcome = self.evaluate_event_outcome(normalized_event, features=features)
        if rule_errors is not None and outcome.rule_errors:
            rule_errors.extend(outcome.rule_errors)
        return outcome.results

    def evaluate_batch(self, events: Iterable[Any]) -> SigmaBatchEvaluationOutcome:
        """
        Evaluate multiple normalized events via one pass of `prepare_event` -> `_evaluate_prepared`,
        enforcing per-event deduplication and complete fault isolation.
        """
        if events is None:
            return SigmaBatchEvaluationOutcome(
                evaluated_events=0,
                skipped_ineligible_events=0,
                rules_executed=len(self._rules),
                results=[],
                rule_errors=[],
            )

        evaluated = 0
        skipped = 0
        seen_event_ids: Set[str] = set()
        results: List[DetectionResult] = []
        rule_errors: List[DetectionRuleErrorSummary] = []

        for item in events:
            prepared = self.prepare_event(item)
            if not prepared.eligible or prepared.event is None:
                skipped += 1
                if prepared.prep_errors:
                    rule_errors.extend(prepared.prep_errors)
                continue
            ev_id_key = str(prepared.event["event_id"]).strip().lower()
            if ev_id_key in seen_event_ids:
                skipped += 1
                continue
            seen_event_ids.add(ev_id_key)
            evaluated += 1
            outcome = self._evaluate_prepared(prepared)
            results.extend(outcome.results)
            if outcome.rule_errors:
                rule_errors.extend(outcome.rule_errors)

        return SigmaBatchEvaluationOutcome(
            evaluated_events=evaluated,
            skipped_ineligible_events=skipped,
            rules_executed=len(self._rules),
            results=results,
            rule_errors=rule_errors,
        )

    async def evaluate_batch_async(
        self, events: Iterable[Any]
    ) -> SigmaBatchEvaluationOutcome:
        """Async counterpart to `evaluate_batch` preserving identical batch semantics."""
        return self.evaluate_batch(events)

    async def evaluate(
        self,
        normalized_event: Dict[str, Any],
        features: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        `DetectionEngineProtocol` async entry point delegating to `evaluate_event_outcome_async`
        and returning serialized canonical `DetectionResult` dictionaries.
        """
        outcome = await self.evaluate_event_outcome_async(
            normalized_event, features=features
        )
        return [res.model_dump() for res in outcome.results]
