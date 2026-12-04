"""
AutoSOC - pySigma Rule Loader, Validator & Field-Mapping Pipeline (Day 36 / Week 6 Foundation)

Safely parses Sigma YAML rule documents (`yaml.safe_load` per REQ-INPUT-010),
validates schema/metadata/logsource support, applies an AutoSOC pySigma
`ProcessingPipeline` mapping Sigma fields to `NormalizedSecurityEvent` and
`EventFeatures`, and rejects malformed or unsupported rules explicitly.
"""

from dataclasses import dataclass
import hashlib
import math
import os
from pathlib import Path
import re
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.exceptions import SigmaConditionError, SigmaError
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaRule
from sigma.types import (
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
import yaml

from app.events.validation import has_unsafe_control_chars

MAX_SIGMA_YAML_BYTES = 65_536
MAX_SIGMA_YAML_DEPTH = 16
MAX_SIGMA_YAML_NODES = 4_096
MAX_SIGMA_REGEX_LENGTH = 512

SIGMA_LEVEL_TO_SEVERITY: Dict[str, int] = {
    "informational": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}

MITRE_TACTIC_TAG_TO_ID: Dict[str, str] = {
    "reconnaissance": "TA0043",
    "resource_development": "TA0042",
    "initial_access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege_escalation": "TA0004",
    "defense_evasion": "TA0005",
    "credential_access": "TA0006",
    "discovery": "TA0007",
    "lateral_movement": "TA0008",
    "collection": "TA0009",
    "command_and_control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}

_SIGMA_TECHNIQUE_RE = re.compile(r"^t(\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_RULE_ID_SANITIZE_RE = re.compile(r"[^A-Za-z0-9_.-]+")

# Canonical mapping from Sigma rule fields -> AutoSOC NormalizedSecurityEvent / EventFeatures paths
AUTOSOC_SIGMA_FIELD_MAP: Dict[str, str | List[str]] = {
    "EventID": "metadata.source_fields.EventID",
    "Computer": "host",
    "Hostname": "host",
    "User": "user",
    "SubjectUserName": "user",
    "TargetUserName": ["metadata.source_fields.TargetUserName", "user"],
    "Image": ["metadata.process_path", "process"],
    "NewProcessName": ["metadata.process_path", "process"],
    "ProcessName": "process",
    "CommandLine": "command_line",
    "ParentImage": "metadata.parent_process",
    "ParentProcessName": "metadata.parent_process",
    "ParentCommandLine": [
        "metadata.source_fields.ParentCommandLine",
        "metadata.source_fields.parent_command_line",
    ],
    "OriginalFileName": "metadata.source_fields.OriginalFileName",
    "CurrentDirectory": [
        "metadata.source_fields.CurrentDirectory",
        "metadata.source_fields.working_directory",
    ],
    "TargetFilename": "metadata.source_fields.TargetFilename",
    "TargetObject": "metadata.source_fields.TargetObject",
    "TargetImage": "metadata.source_fields.TargetImage",
    "SourceImage": "metadata.source_fields.SourceImage",
    "GrantedAccess": "metadata.source_fields.GrantedAccess",
    "CallTrace": "metadata.source_fields.CallTrace",
    "QueryName": "domain",
    "query": "domain",
    "SourceIp": "source_ip",
    "src_ip": "source_ip",
    "DestinationIp": "destination_ip",
    "dst_ip": "destination_ip",
    "dest_ip": "destination_ip",
    "SourcePort": "source_port",
    "src_port": "source_port",
    "DestinationPort": "destination_port",
    "dst_port": "destination_port",
    "dest_port": "destination_port",
    "Protocol": "protocol",
    "proto": "protocol",
    "LogonType": [
        "metadata.source_fields.LogonType",
        "metadata.source_fields.logon_type",
    ],
}

# Supported logsource scopes -> normalized target event_types (empty tuple allows any normalized event)
_SUPPORTED_LOGSOURCE_PRODUCTS: FrozenSet[Optional[str]] = frozenset(
    {None, "windows", "linux", "zeek", "suricata", "autosoc"}
)
_SUPPORTED_LOGSOURCE_CATEGORIES: Dict[Optional[str], Tuple[str, ...]] = {
    "process_creation": ("process.create",),
    "process_access": ("process.inject",),
    "process_termination": ("process.terminate",),
    "dns_query": ("network.dns",),
    "dns": ("network.dns",),
    "network_connection": ("network.connection",),
    "firewall": ("network.connection", "alert.ids"),
    "file_event": ("file.create", "file.modify", "file.delete", "file.rename"),
    "registry_event": ("registry.create", "registry.modify", "registry.delete"),
    "registry_set": ("registry.modify",),
    "registry_add": ("registry.create",),
    "registry_delete": ("registry.delete",),
    "authentication": ("auth.logon", "auth.logoff", "auth.failure"),
    "autosoc_features": (),
    None: (),
}
_SUPPORTED_LOGSOURCE_SERVICES: Dict[Optional[str], Tuple[str, ...]] = {
    "sysmon": (),
    "security": ("auth.logon", "auth.logoff", "auth.failure"),
    "sshd": ("auth.logon", "auth.logoff", "auth.failure"),
    "sudo": ("auth.logon", "auth.failure"),
    "dns": ("network.dns",),
    "conn": ("network.connection",),
    "http": ("network.http",),
    "alert": ("alert.ids", "alert.anomaly"),
    None: (),
}

_SUPPORTED_AST_TYPES = (
    ConditionAND,
    ConditionOR,
    ConditionNOT,
    ConditionFieldEqualsValueExpression,
    ConditionValueExpression,
)
_SUPPORTED_VALUE_TYPES = (
    SigmaString,
    SigmaCasedString,
    SigmaRegularExpression,
    SigmaNumber,
    SigmaBool,
    SigmaNull,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
)


class SigmaRuleError(Exception):
    """Base error for Sigma rule loading, validation, or support checks."""


class SigmaParseError(SigmaRuleError):
    """Raised when a Sigma YAML rule is syntactically invalid, unsafe, or schema-invalid."""


class SigmaUnsupportedRuleError(SigmaRuleError):
    """Raised when a valid Sigma rule uses unsupported logsource, aggregation, or AST constructs."""


class SigmaLogsourceSpec(BaseModel):
    model_config = ConfigDict(frozen=True)

    category: Optional[str] = None
    product: Optional[str] = None
    service: Optional[str] = None


class SigmaRuleMetadata(BaseModel):
    """Stable normalized metadata contract representing a validated Sigma rule."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    title: str
    description: str
    author: Optional[str] = None
    status: str = "experimental"
    level: str = "medium"
    severity: int = Field(default=3, ge=1, le=5)
    logsource: SigmaLogsourceSpec
    target_event_types: Tuple[str, ...] = ()
    mitre_tactics: Tuple[str, ...] = ()
    mitre_techniques: Tuple[str, ...] = ()
    tags: Tuple[str, ...] = ()
    rule_version: str = "1.0.0"
    rule_hash: str
    source_path: Optional[str] = None


@dataclass(frozen=True)
class LoadedSigmaRule:
    """Validated, pipeline-transformed pySigma rule paired with canonical metadata."""

    metadata: SigmaRuleMetadata
    sigma_rule: SigmaRule
    parsed_condition: ConditionItem


@dataclass(frozen=True)
class SigmaLoadIssue:
    source_name: str
    error_type: str
    message: str


@dataclass(frozen=True)
class SigmaLoadReport:
    rules: Tuple[LoadedSigmaRule, ...]
    issues: Tuple[SigmaLoadIssue, ...]


def build_autosoc_sigma_pipeline() -> ProcessingPipeline:
    """Construct the canonical pySigma ProcessingPipeline targeting AutoSOC normalized/feature dicts."""
    return ProcessingPipeline(
        name="autosoc-normalized-v0.2.1",
        items=[
            ProcessingItem(
                identifier="autosoc-field-mapping",
                transformation=FieldMappingTransformation(AUTOSOC_SIGMA_FIELD_MAP),
            )
        ],
    )


def _validate_yaml_tree(node: Any) -> None:
    """Iteratively validate bounded YAML depth/nodes, finite floats, and control chars."""
    stack: List[Tuple[Any, int]] = [(node, 0)]
    nodes_seen = 0
    while stack:
        current, depth = stack.pop()
        nodes_seen += 1
        if nodes_seen > MAX_SIGMA_YAML_NODES:
            raise SigmaParseError(
                f"Sigma YAML exceeds maximum node budget ({MAX_SIGMA_YAML_NODES})"
            )
        if depth > MAX_SIGMA_YAML_DEPTH:
            raise SigmaParseError(
                f"Sigma YAML exceeds maximum nesting depth ({MAX_SIGMA_YAML_DEPTH})"
            )
        if isinstance(current, dict):
            for k, v in current.items():
                if not isinstance(k, str) or not k.strip() or has_unsafe_control_chars(k):
                    raise SigmaParseError("Sigma YAML keys must be sanitized non-empty strings")
                stack.append((v, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))
        elif isinstance(current, float) and not math.isfinite(current):
            raise SigmaParseError("Sigma YAML must not contain NaN or Infinity floats")
        elif isinstance(current, str) and has_unsafe_control_chars(
            current, allow_multiline_tabs=True
        ):
            raise SigmaParseError("Sigma YAML contains disallowed control characters")


def _safe_load_sigma_dict(raw_yaml: str) -> Dict[str, Any]:
    if not isinstance(raw_yaml, str) or not raw_yaml.strip():
        raise SigmaParseError("Sigma rule YAML must be a non-empty string")
    if len(raw_yaml.encode("utf-8")) > MAX_SIGMA_YAML_BYTES:
        raise SigmaParseError(
            f"Sigma YAML exceeds maximum size ({MAX_SIGMA_YAML_BYTES} bytes)"
        )
    if has_unsafe_control_chars(raw_yaml, allow_multiline_tabs=True):
        raise SigmaParseError("Sigma YAML contains disallowed control characters")

    try:
        loaded = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise SigmaParseError(f"Invalid or unsafe Sigma YAML syntax: {type(exc).__name__}") from exc

    if not isinstance(loaded, dict):
        raise SigmaParseError("Sigma rule YAML root must be a mapping object")

    _validate_yaml_tree(loaded)
    return loaded


def _resolve_target_event_types(
    category: Optional[str], product: Optional[str], service: Optional[str]
) -> Tuple[str, ...]:
    cat_key = category.strip().lower() if isinstance(category, str) and category.strip() else None
    prod_key = product.strip().lower() if isinstance(product, str) and product.strip() else None
    svc_key = service.strip().lower() if isinstance(service, str) and service.strip() else None

    if prod_key not in _SUPPORTED_LOGSOURCE_PRODUCTS:
        raise SigmaUnsupportedRuleError(f"Unsupported Sigma logsource.product '{prod_key}'")
    if cat_key not in _SUPPORTED_LOGSOURCE_CATEGORIES:
        raise SigmaUnsupportedRuleError(f"Unsupported Sigma logsource.category '{cat_key}'")
    if svc_key not in _SUPPORTED_LOGSOURCE_SERVICES:
        raise SigmaUnsupportedRuleError(f"Unsupported Sigma logsource.service '{svc_key}'")

    cat_types = _SUPPORTED_LOGSOURCE_CATEGORIES[cat_key]
    svc_types = _SUPPORTED_LOGSOURCE_SERVICES[svc_key]
    if cat_types and svc_types:
        overlap = tuple(et for et in cat_types if et in svc_types)
        if not overlap:
            raise SigmaUnsupportedRuleError(
                f"Contradictory Sigma logsource category '{cat_key}' and service '{svc_key}'"
            )
        return overlap
    return cat_types or svc_types


def _validate_ast_supported(node: ConditionItem) -> None:
    """Verify condition AST and leaf value nodes use only supported deterministic primitives."""
    stack: List[Any] = [node]
    while stack:
        cur = stack.pop()
        if not isinstance(cur, _SUPPORTED_AST_TYPES):
            raise SigmaUnsupportedRuleError(
                f"Unsupported Sigma condition node '{type(cur).__name__}'"
            )
        if isinstance(cur, (ConditionAND, ConditionOR, ConditionNOT)):
            for child in cur.args:
                if child is not None:
                    stack.append(child)
        elif isinstance(cur, ConditionValueExpression):
            _validate_value_supported(cur.value)
        elif isinstance(cur, ConditionFieldEqualsValueExpression):
            if not isinstance(cur.field, str) or not cur.field.strip():
                raise SigmaParseError("Sigma detection expression missing field name")
            _validate_value_supported(cur.value)


def _validate_value_supported(value: Any) -> None:
    if isinstance(value, SigmaExpansion):
        for inner in value.values:
            _validate_value_supported(inner)
        return
    if not isinstance(value, _SUPPORTED_VALUE_TYPES):
        raise SigmaUnsupportedRuleError(
            f"Unsupported Sigma value type '{type(value).__name__}'"
        )
    if isinstance(value, SigmaRegularExpression):
        pattern_str = str(value.regexp)
        if len(pattern_str) > MAX_SIGMA_REGEX_LENGTH:
            raise SigmaParseError(
                f"Sigma regular expression exceeds max length ({MAX_SIGMA_REGEX_LENGTH})"
            )


def _extract_mitre_from_tags(rule: SigmaRule) -> Tuple[Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]]:
    tactics: List[str] = []
    techniques: List[str] = []
    raw_tags: List[str] = []
    for tag in rule.tags:
        ns = str(tag.namespace or "").strip().lower()
        name = str(tag.name or "").strip().lower()
        tag_str = f"{ns}.{name}" if ns else name
        raw_tags.append(tag_str)
        if ns != "attack":
            continue
        tech_match = _SIGMA_TECHNIQUE_RE.fullmatch(name)
        if tech_match:
            tech_id = "T" + tech_match.group(1)
            if tech_id not in techniques:
                techniques.append(tech_id)
        elif name in MITRE_TACTIC_TAG_TO_ID:
            tactic_id = MITRE_TACTIC_TAG_TO_ID[name]
            if tactic_id not in tactics:
                tactics.append(tactic_id)
    return tuple(tactics), tuple(techniques), tuple(raw_tags)


def _classify_condition_error(exc: SigmaConditionError) -> SigmaRuleError:
    msg = str(exc)
    lower = msg.lower()
    if any(tok in lower for tok in ("correlation", "pipe", "aggregation", "near")):
        return SigmaUnsupportedRuleError(f"Unsupported Sigma condition syntax: {msg}")
    return SigmaParseError(f"Invalid Sigma condition syntax: {msg}")


def parse_sigma_rule_yaml(
    raw_yaml: str,
    *,
    pipeline: Optional[ProcessingPipeline] = None,
    source_name: Optional[str] = None,
) -> LoadedSigmaRule:
    """
    Parse, validate, and pipeline-transform a single Sigma YAML rule document cleanly.
    Raises `SigmaParseError` on unsafe/malformed rules and `SigmaUnsupportedRuleError`
    on unsupported aggregations, correlation blocks, logsources, or modifiers.
    """
    data = _safe_load_sigma_dict(raw_yaml)

    if "correlation" in data:
        raise SigmaUnsupportedRuleError("Sigma correlation rules are not supported in Week 6")
    if not data.get("detection") or not isinstance(data.get("detection"), dict):
        raise SigmaParseError("Sigma rule missing required 'detection' mapping")

    raw_conditions = data["detection"].get("condition")
    if isinstance(raw_conditions, list):
        raise SigmaUnsupportedRuleError("Multi-condition Sigma rules are not supported")

    rule_hash = "sha256:" + hashlib.sha256(raw_yaml.encode("utf-8")).hexdigest()

    try:
        sigma_rule = SigmaRule.from_dict(data)
    except SigmaConditionError as exc:
        raise _classify_condition_error(exc) from exc
    except SigmaError as exc:
        raise SigmaParseError(f"Invalid Sigma rule definition: {exc}") from exc

    if not sigma_rule.detection.parsed_condition:
        raise SigmaParseError("Sigma rule produced no parsed detection conditions")
    if len(sigma_rule.detection.parsed_condition) != 1:
        raise SigmaUnsupportedRuleError("Only single-condition Sigma rules are supported")

    ls_category = getattr(sigma_rule.logsource, "category", None)
    ls_product = getattr(sigma_rule.logsource, "product", None)
    ls_service = getattr(sigma_rule.logsource, "service", None)
    target_event_types = _resolve_target_event_types(ls_category, ls_product, ls_service)

    active_pipeline = pipeline or build_autosoc_sigma_pipeline()
    try:
        active_pipeline.apply(sigma_rule)
        parsed_root = sigma_rule.detection.parsed_condition[0].parsed
    except SigmaConditionError as exc:
        raise _classify_condition_error(exc) from exc
    except SigmaError as exc:
        raise SigmaUnsupportedRuleError(
            f"Sigma processing pipeline failed for rule: {exc}"
        ) from exc

    if parsed_root is None:
        raise SigmaParseError("Sigma parsed condition AST is empty")
    _validate_ast_supported(parsed_root)

    raw_id = str(sigma_rule.id) if sigma_rule.id is not None else ""
    fallback_slug = _RULE_ID_SANITIZE_RE.sub("-", (sigma_rule.title or "rule").strip().lower()).strip("-")
    canonical_rule_id = raw_id or f"sigma-{fallback_slug[:48]}-{rule_hash[7:15]}"

    level_name = sigma_rule.level.name.lower() if sigma_rule.level is not None else "medium"
    severity = SIGMA_LEVEL_TO_SEVERITY.get(level_name, 3)
    status_name = sigma_rule.status.name.lower() if sigma_rule.status is not None else "experimental"
    mitre_tactics, mitre_techniques, raw_tags = _extract_mitre_from_tags(sigma_rule)

    metadata = SigmaRuleMetadata(
        rule_id=canonical_rule_id,
        title=str(sigma_rule.title).strip(),
        description=str(sigma_rule.description or sigma_rule.title).strip(),
        author=str(sigma_rule.author).strip() if sigma_rule.author else None,
        status=status_name,
        level=level_name,
        severity=severity,
        logsource=SigmaLogsourceSpec(
            category=ls_category,
            product=ls_product,
            service=ls_service,
        ),
        target_event_types=target_event_types,
        mitre_tactics=mitre_tactics,
        mitre_techniques=mitre_techniques,
        tags=raw_tags,
        rule_version=str(data.get("date") or "1.0.0"),
        rule_hash=rule_hash,
        source_path=source_name,
    )
    return LoadedSigmaRule(
        metadata=metadata,
        sigma_rule=sigma_rule,
        parsed_condition=parsed_root,
    )


def load_sigma_rules_from_directory(
    directory: Path,
    *,
    pipeline: Optional[ProcessingPipeline] = None,
) -> SigmaLoadReport:
    """
    Read-only deterministic loader for Sigma `.yml`/`.yaml` files within `directory`.
    Enforces containment against path traversal/symlinks escaping `directory` and
    records invalid/unsupported files cleanly without crashing caller execution.
    """
    resolved_root = Path(directory).resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        return SigmaLoadReport(
            rules=(),
            issues=(
                SigmaLoadIssue(
                    source_name=str(directory),
                    error_type="directory_missing",
                    message="Sigma rule directory does not exist",
                ),
            ),
        )

    active_pipeline = pipeline or build_autosoc_sigma_pipeline()
    loaded_rules: List[LoadedSigmaRule] = []
    issues: List[SigmaLoadIssue] = []
    seen_ids: set[str] = set()

    yaml_files = sorted(
        p
        for p in resolved_root.iterdir()
        if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )
    for file_path in yaml_files:
        resolved_file = file_path.resolve()
        if os.path.commonpath([str(resolved_root), str(resolved_file)]) != str(resolved_root):
            issues.append(
                SigmaLoadIssue(
                    source_name=file_path.name,
                    error_type="path_traversal",
                    message="Rule file resolves outside read-only rules directory",
                )
            )
            continue

        try:
            raw_size = resolved_file.stat().st_size
            if raw_size > MAX_SIGMA_YAML_BYTES:
                raise SigmaParseError(
                    f"Rule file exceeds max size ({MAX_SIGMA_YAML_BYTES} bytes)"
                )
            content = resolved_file.read_text(encoding="utf-8")
            loaded_rule = parse_sigma_rule_yaml(
                content,
                pipeline=active_pipeline,
                source_name=file_path.name,
            )
            if loaded_rule.metadata.rule_id in seen_ids:
                raise SigmaParseError(
                    f"Duplicate Sigma rule_id '{loaded_rule.metadata.rule_id}'"
                )
            seen_ids.add(loaded_rule.metadata.rule_id)
            loaded_rules.append(loaded_rule)
        except SigmaUnsupportedRuleError as exc:
            issues.append(
                SigmaLoadIssue(
                    source_name=file_path.name,
                    error_type="unsupported_rule",
                    message=str(exc),
                )
            )
        except (SigmaParseError, UnicodeDecodeError, OSError) as exc:
            issues.append(
                SigmaLoadIssue(
                    source_name=file_path.name,
                    error_type="parse_error",
                    message=str(exc),
                )
            )

    return SigmaLoadReport(rules=tuple(loaded_rules), issues=tuple(issues))
