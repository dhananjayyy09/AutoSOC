"""
AutoSOC - Deterministic In-Process Sigma Rule Engine (Day 36 / Week 6 Foundation)

Evaluates validated `NormalizedSecurityEvent` payloads (and derived `EventFeatures`)
against loaded pySigma rules in-process without external calls, ML scoring,
mutating input events, or rolling-window behavioral state. Produces canonical
`DetectionResult` objects (`detector_type == rule_sigma`, `confidence == 1.0`) and
implements `DetectionEngineProtocol`.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import functools
import ipaddress
import logging
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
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
from app.detection.sigma_pipeline import LoadedSigmaRule
from app.events.features import (
    DeterministicFeatureExtractor,
    FeatureExtractionError,
    _coerce_event_mapping,
)

logger = logging.getLogger("autosoc")

_PRODUCT_TO_SOURCES: Dict[str, Tuple[str, ...]] = {
    "windows": ("sysmon", "windows_event_log"),
    "linux": ("auth",),
    "zeek": ("zeek",),
    "suricata": ("suricata",),
}

_BASENAME_FALLBACK_FIELDS = frozenset({"process", "metadata.parent_process"})
_COMPARE_OPS = {
    CompareOperators.LT: lambda a, b: a < b,
    CompareOperators.LTE: lambda a, b: a <= b,
    CompareOperators.GT: lambda a, b: a > b,
    CompareOperators.GTE: lambda a, b: a >= b,
}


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
            elif isinstance(item, (int, float)) and not isinstance(item, bool):
                out.append(str(item))
        return out
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [str(value)]
    return []


def _coerce_numeric(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        stripped = value.strip()
        if re.fullmatch(r"-?\d+(?:\.\d+)?", stripped):
            return float(stripped)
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
        present = actual is not None and (not isinstance(actual, str) or bool(actual.strip()))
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
        for sf_key in sorted(sf.keys()):
            targets.append((f"metadata.source_fields.{sf_key}", sf[sf_key]))
    return targets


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
        safe_val = sanitize_log_text(actual, max_length=256) if actual is not None else "null"
        safe_ind = sanitize_log_text(indicator, max_length=128)
        return _EvalMatch(
            matched=True,
            evidence=(EvidenceItem(field=node.field, value=safe_val, indicator=safe_ind),),
            indicators=(f"{node.field}={safe_ind}",),
        )

    if isinstance(node, ConditionValueExpression):
        for target_field, target_val in _collect_keyword_targets(ctx):
            indicator = _match_leaf_value(target_val, node.value, target_field)
            if indicator is not None:
                safe_val = sanitize_log_text(target_val, max_length=256)
                safe_ind = sanitize_log_text(indicator, max_length=128)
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
    if service == "sysmon" and ev["source"] != "sysmon":
        return False
    if service == "security" and ev["source"] != "windows_event_log":
        return False
    if service in ("sshd", "sudo"):
        if ev["source"] != "auth":
            return False
        sf = ev["metadata"].get("source_fields") if isinstance(ev["metadata"].get("source_fields"), dict) else {}
        prog = str(sf.get("program") or ev.get("process") or "").strip().lower()
        if prog and prog != service:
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


def sigma_result_to_detection_candidate(
    result: DetectionResult,
    normalized_event: Any,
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
    rule_name = (
        str((result.explanation_data or {}).get("rule_title") or result.detector_id)
        if result.explanation_data
        else result.detector_id
    )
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


class SigmaDetectionEngine:
    """
    Deterministic, fault-isolated pySigma detection engine implementing `DetectionEngineProtocol`.
    Evaluates validated single events paired with extracted `EventFeatures` against
    loaded Sigma rules and emits canonical `DetectionResult` objects.
    """

    def __init__(
        self,
        rules: Sequence[LoadedSigmaRule],
        *,
        feature_extractor: Optional[DeterministicFeatureExtractor] = None,
    ) -> None:
        self._rules: Tuple[LoadedSigmaRule, ...] = tuple(rules)
        self._feature_extractor = feature_extractor or DeterministicFeatureExtractor()

    @property
    def rules(self) -> Tuple[LoadedSigmaRule, ...]:
        return self._rules

    def _prepare_event(
        self, normalized_event: Any, features: Optional[Dict[str, Any]] = None
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        try:
            ev = _coerce_event_mapping(normalized_event)
        except FeatureExtractionError:
            return None

        meta = ev.get("metadata") or {}
        if meta.get("possible_duplicate") is True:
            return None
        ing_id = ev.get("ingestion_id")
        if isinstance(ing_id, str) and ing_id.strip().lower() == ev["event_id"].strip().lower():
            return None

        if features is not None and isinstance(features, dict) and {
            "categorical",
            "network",
            "process",
            "file",
            "dns",
            "temporal",
        }.issubset(features.keys()):
            feat_snapshot = dict(features)
        else:
            feat_snapshot = self._feature_extractor.extract_features(ev)
        return ev, feat_snapshot

    def evaluate_event(
        self,
        normalized_event: Any,
        *,
        features: Optional[Dict[str, Any]] = None,
        rule_errors: Optional[List[DetectionRuleErrorSummary]] = None,
    ) -> List[DetectionResult]:
        """Evaluate one event synchronously across loaded Sigma rules cleanly."""
        prepared = self._prepare_event(normalized_event, features=features)
        if prepared is None:
            return []

        ev, feat_snapshot = prepared
        ctx = _build_eval_context(ev, feat_snapshot)
        ev_ts = format_utc_timestamp(ev["_parsed_ts"])
        created_at = format_utc_timestamp(datetime.now(timezone.utc))
        results: List[DetectionResult] = []

        for loaded_rule in self._rules:
            if not _rule_matches_logsource(loaded_rule, ev):
                continue
            try:
                match = _evaluate_ast_node(loaded_rule.parsed_condition, ctx)
            except Exception as exc:
                err_type = sanitize_log_text(type(exc).__name__, max_length=64)
                logger.warning(
                    "Sigma rule %s failed safely during evaluation: %s",
                    loaded_rule.metadata.rule_id,
                    err_type,
                )
                if rule_errors is not None:
                    rule_errors.append(
                        DetectionRuleErrorSummary(
                            rule_id=loaded_rule.metadata.rule_id[:64],
                            error=f"Sigma rule evaluation error ({err_type})",
                        )
                    )
                continue

            if not match.matched:
                continue

            meta = loaded_rule.metadata
            clean_ev, clean_ind = _dedupe_evidence(match.evidence, match.indicators)
            ind_preview = ", ".join(clean_ind[:5]) if clean_ind else "rule condition matched"
            explanation = sanitize_log_text(
                f"Sigma rule '{meta.title}' matched {ev['event_type']} on host={ev['host']} "
                f"({ind_preview})",
                max_length=512,
            )
            results.append(
                DetectionResult(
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
                    detector_id=meta.rule_id,
                    detector_version=meta.rule_version,
                    severity=meta.severity,
                    confidence=1.0,
                    matched_indicators=clean_ind,
                    evidence=clean_ev,
                    mitre_tactics=list(meta.mitre_tactics),
                    mitre_techniques=list(meta.mitre_techniques),
                    explanation=explanation,
                    explanation_data={
                        "rule_title": meta.title,
                        "rule_hash": meta.rule_hash,
                        "rule_status": meta.status,
                        "logsource": meta.logsource.model_dump(),
                        "matched_fields": [item.field for item in clean_ev],
                    },
                    raw_score=None,
                    feature_snapshot=feat_snapshot,
                )
            )
        return results

    def evaluate_batch(self, events: Iterable[Any]) -> SigmaBatchEvaluationOutcome:
        """Evaluate multiple normalized events with per-event dedup and fault isolation."""
        evaluated = 0
        skipped = 0
        seen_event_ids: Set[str] = set()
        results: List[DetectionResult] = []
        rule_errors: List[DetectionRuleErrorSummary] = []

        for item in events:
            prepared = self._prepare_event(item)
            if prepared is None:
                skipped += 1
                continue
            ev, feat_snapshot = prepared
            ev_id = ev["event_id"]
            if ev_id in seen_event_ids:
                skipped += 1
                continue
            seen_event_ids.add(ev_id)
            evaluated += 1
            results.extend(
                self.evaluate_event(
                    ev,
                    features=feat_snapshot,
                    rule_errors=rule_errors,
                )
            )

        return SigmaBatchEvaluationOutcome(
            evaluated_events=evaluated,
            skipped_ineligible_events=skipped,
            rules_executed=len(self._rules),
            results=results,
            rule_errors=rule_errors,
        )

    async def evaluate(
        self, normalized_event: Dict[str, Any], features: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """`DetectionEngineProtocol` async entry point returning serialized DetectionResults."""
        return [
            res.model_dump()
            for res in self.evaluate_event(normalized_event, features=features)
        ]
