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
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple, Union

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
from sigma.processing.conditions import LogsourceCondition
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

from app.detection.sigma_config import (
    DEFAULT_RULES_DIR,
    DEFAULT_SIGMA_RULE_EXTENSIONS,
    DEFAULT_TRUSTED_ROOT,
    MAX_SIGMA_MAX_RULE_BYTES,
    MAX_SIGMA_MAX_RULES,
    SigmaConfigurationError,
    SigmaPathSecurityError,
    normalize_sigma_rule_extensions,
    resolve_safe_rule_directory,
    resolve_safe_rule_file,
)
from app.events.validation import has_unsafe_control_chars

MAX_SIGMA_YAML_BYTES = 65_536
MAX_SIGMA_YAML_DEPTH = 16
MAX_SIGMA_YAML_NODES = 4_096
MAX_SIGMA_REGEX_LENGTH = 512
DEFAULT_SIGMA_RULES_DIR: Path = Path(__file__).resolve().parent / "rules_sigma"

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
    # Common host, identity, and Windows/Auth event context
    "EventID": "metadata.source_fields.EventID",
    "EventType": "metadata.source_fields.EventType",
    "Computer": "host",
    "Hostname": "host",
    "User": "user",
    "TargetUserName": ["metadata.source_fields.TargetUserName", "user"],
    "TargetDomainName": ["metadata.source_fields.TargetDomainName", "metadata.user_domain"],
    "TargetUserSid": "metadata.source_fields.TargetUserSid",
    "TargetLogonId": "metadata.source_fields.TargetLogonId",
    "TargetServerName": "metadata.source_fields.TargetServerName",
    "TargetInfo": "metadata.source_fields.TargetInfo",
    "SubjectUserName": "metadata.source_fields.SubjectUserName",
    "SubjectDomainName": "metadata.source_fields.SubjectDomainName",
    "SubjectUserSid": "metadata.source_fields.SubjectUserSid",
    "SubjectLogonId": "metadata.source_fields.SubjectLogonId",
    "LogonType": [
        "metadata.source_fields.LogonType",
        "metadata.source_fields.logon_type",
    ],
    "logon_type_name": "metadata.source_fields.logon_type_name",
    "WorkstationName": "metadata.source_fields.WorkstationName",
    "IpAddress": ["metadata.source_fields.IpAddress", "source_ip"],
    "IpPort": ["metadata.source_fields.IpPort", "source_port"],
    "AuthenticationPackageName": "metadata.source_fields.AuthenticationPackageName",
    "LogonProcessName": "metadata.source_fields.LogonProcessName",
    "Status": "metadata.source_fields.Status",
    "SubStatus": "metadata.source_fields.SubStatus",
    "FailureReason": [
        "metadata.source_fields.FailureReason",
        "metadata.source_fields.failure_reason",
    ],
    "Channel": "metadata.source_fields.Channel",
    "Provider_Name": "metadata.source_fields.Provider",
    # Process, file, and registry telemetry (Sysmon EventIDs 1, 10, 11, 12, 13 & Windows)
    "Image": ["metadata.process_path", "process"],
    "NewProcessName": ["metadata.process_path", "process"],
    "ProcessName": [
        "metadata.source_fields.ProcessName",
        "metadata.process_path",
        "process",
    ],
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
    "ProcessId": ["metadata.pid", "metadata.source_fields.ProcessId"],
    "ParentProcessId": [
        "metadata.parent_pid",
        "metadata.source_fields.ParentProcessId",
    ],
    "ProcessGuid": [
        "metadata.source_fields.ProcessGuid",
        "metadata.source_fields.ProcessGUID",
    ],
    "ParentProcessGuid": [
        "metadata.source_fields.ParentProcessGuid",
        "metadata.source_fields.ParentProcessGUID",
    ],
    "RuleName": "metadata.source_fields.RuleName",
    "TargetFilename": "metadata.source_fields.TargetFilename",
    "CreationUtcTime": "metadata.source_fields.CreationUtcTime",
    "TargetObject": "metadata.source_fields.TargetObject",
    "Details": "metadata.source_fields.Details",
    "TargetImage": "metadata.source_fields.TargetImage",
    "SourceImage": "metadata.source_fields.SourceImage",
    "SourceProcessId": "metadata.source_fields.SourceProcessId",
    "TargetProcessId": "metadata.source_fields.TargetProcessId",
    "SourceProcessGUID": "metadata.source_fields.SourceProcessGUID",
    "TargetProcessGUID": "metadata.source_fields.TargetProcessGUID",
    "SourceThreadId": "metadata.source_fields.SourceThreadId",
    "SourceUser": ["metadata.source_fields.SourceUser", "user"],
    "TargetUser": ["metadata.source_fields.TargetUser", "user"],
    "GrantedAccess": "metadata.source_fields.GrantedAccess",
    "CallTrace": "metadata.source_fields.CallTrace",
    "Hashes": ["metadata.source_fields.Hashes", "file_hash"],
    # Network / DNS / Zeek (dns, conn, http, ssl, files)
    "QueryName": "domain",
    "query": "domain",
    "SourceIp": "source_ip",
    "src_ip": "source_ip",
    "id.orig_h": "source_ip",
    "DestinationIp": "destination_ip",
    "dst_ip": "destination_ip",
    "dest_ip": "destination_ip",
    "id.resp_h": "destination_ip",
    "SourcePort": "source_port",
    "src_port": "source_port",
    "id.orig_p": "source_port",
    "DestinationPort": "destination_port",
    "dst_port": "destination_port",
    "dest_port": "destination_port",
    "id.resp_p": "destination_port",
    "Protocol": "protocol",
    "proto": "protocol",
    "log_type": "metadata.source_fields.log_type",
    "uid": "metadata.source_fields.uid",
    "service": ["metadata.source_fields.service", "protocol"],
    "qtype_name": "metadata.source_fields.qtype_name",
    "rcode_name": "metadata.source_fields.rcode_name",
    "answers": "metadata.source_fields.answers",
    "method": "metadata.source_fields.method",
    "uri": "metadata.source_fields.uri",
    "user_agent": "metadata.source_fields.user_agent",
    "status_code": "metadata.source_fields.status_code",
    "status_msg": "metadata.source_fields.status_msg",
    "referrer": "metadata.source_fields.referrer",
    "trans_depth": "metadata.source_fields.trans_depth",
    "request_body_len": "metadata.source_fields.request_body_len",
    "response_body_len": "metadata.source_fields.response_body_len",
    "orig_mime_types": "metadata.source_fields.orig_mime_types",
    "resp_mime_types": "metadata.source_fields.resp_mime_types",
    "orig_fuids": "metadata.source_fields.orig_fuids",
    "resp_fuids": "metadata.source_fields.resp_fuids",
    "cs-method": [
        "metadata.source_fields.method",
        "metadata.source_fields.http.http_method",
    ],
    "c-uri": ["metadata.source_fields.uri", "metadata.source_fields.http.url"],
    "cs-host": [
        "metadata.source_fields.host",
        "metadata.source_fields.http.hostname",
        "domain",
    ],
    "cs-user-agent": [
        "metadata.source_fields.user_agent",
        "metadata.source_fields.http.http_user_agent",
    ],
    "sc-status": [
        "metadata.source_fields.status_code",
        "metadata.source_fields.http.status",
    ],
    "server_name": ["metadata.source_fields.server_name", "domain"],
    "cipher": "metadata.source_fields.cipher",
    "curve": "metadata.source_fields.curve",
    "version": "metadata.source_fields.version",
    "ssl_version": "metadata.source_fields.version",
    "ssl_history": "metadata.source_fields.ssl_history",
    "validation_status": "metadata.source_fields.validation_status",
    "next_protocol": "metadata.source_fields.next_protocol",
    "resumed": "metadata.source_fields.resumed",
    "established": "metadata.source_fields.established",
    "cert_chain_fuids": "metadata.source_fields.cert_chain_fuids",
    "client_cert_chain_fuids": "metadata.source_fields.client_cert_chain_fuids",
    "subject": ["metadata.source_fields.subject", "metadata.source_fields.tls.subject"],
    "issuer": ["metadata.source_fields.issuer", "metadata.source_fields.tls.issuerdn"],
    "ja3": ["metadata.source_fields.ja3", "metadata.source_fields.tls.ja3.hash"],
    "ja3s": ["metadata.source_fields.ja3s", "metadata.source_fields.tls.ja3s.hash"],
    "fuid": "metadata.source_fields.fuid",
    "tx_hosts": "metadata.source_fields.tx_hosts",
    "rx_hosts": "metadata.source_fields.rx_hosts",
    "conn_uids": "metadata.source_fields.conn_uids",
    "mime_type": [
        "metadata.source_fields.mime_type",
        "metadata.source_fields.fileinfo.mime_type",
    ],
    "filename": [
        "metadata.source_fields.filename",
        "metadata.source_fields.fileinfo.filename",
    ],
    "extracted": "metadata.source_fields.extracted",
    "analyzers": "metadata.source_fields.analyzers",
    "seen_bytes": "metadata.source_fields.seen_bytes",
    "total_bytes": "metadata.source_fields.total_bytes",
    "missing_bytes": "metadata.source_fields.missing_bytes",
    "overflow_bytes": "metadata.source_fields.overflow_bytes",
    "timedout": "metadata.source_fields.timedout",
    "parent_fuid": "metadata.source_fields.parent_fuid",
    "file_source": "metadata.source_fields.source",
    "sha256": ["metadata.hashes.sha256", "metadata.source_fields.sha256"],
    "sha1": ["metadata.hashes.sha1", "metadata.source_fields.sha1"],
    "md5": ["metadata.hashes.md5", "metadata.source_fields.md5"],
    "file_hash": "file_hash",
    # Suricata EVE alert and protocol sub-objects
    "alert.signature": "metadata.source_fields.alert.signature",
    "signature": "metadata.source_fields.alert.signature",
    "alert.signature_id": "metadata.source_fields.alert.signature_id",
    "signature_id": "metadata.source_fields.alert.signature_id",
    "alert.category": "metadata.source_fields.alert.category",
    "signature_category": "metadata.source_fields.alert.category",
    "alert.severity": "metadata.source_fields.alert.severity",
    "source_severity": "metadata.source_severity",
    "alert.action": "metadata.source_fields.alert.action",
    "alert.gid": "metadata.source_fields.alert.gid",
    "alert.rev": "metadata.source_fields.alert.rev",
    "app_proto": "metadata.source_fields.app_proto",
    "flow_id": "metadata.source_fields.flow_id",
    "in_iface": "metadata.source_fields.in_iface",
    "payload_printable": "metadata.source_fields.payload_printable",
    "http.hostname": ["metadata.source_fields.http.hostname", "domain"],
    "http.url": "metadata.source_fields.http.url",
    "http.http_method": "metadata.source_fields.http.http_method",
    "http.http_user_agent": "metadata.source_fields.http.http_user_agent",
    "http.status": "metadata.source_fields.http.status",
    "tls.sni": ["metadata.source_fields.tls.sni", "domain"],
    "dns.rrname": ["metadata.source_fields.dns.rrname", "domain"],
    "fileinfo.filename": "metadata.source_fields.fileinfo.filename",
    "fileinfo.magic": "metadata.source_fields.fileinfo.magic",
    "fileinfo.sha256": [
        "metadata.source_fields.fileinfo.sha256",
        "metadata.hashes.sha256",
    ],
    # Linux auth syslog (sshd, sudo)
    "program": ["metadata.source_fields.program", "process"],
    "auth_format": "metadata.source_fields.auth_format",
    "auth_method": "metadata.source_fields.auth_method",
    "outcome": "metadata.source_fields.outcome",
    "action": ["metadata.source_fields.action", "metadata.source_fields.alert.action"],
    "invalid_user": "metadata.source_fields.invalid_user",
    "target_user": "metadata.source_fields.target_user",
    "tty": "metadata.source_fields.tty",
    "working_directory": "metadata.source_fields.working_directory",
    "command": ["metadata.source_fields.command", "command_line"],
    "message": "metadata.source_fields.message",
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
    "ids": ("alert.ids", "alert.anomaly"),
    "proxy": ("network.http",),
    "webserver": ("network.http",),
    "file_event": ("file.create", "file.modify", "file.delete", "file.rename"),
    "file_change": ("file.modify",),
    "file_delete": ("file.delete",),
    "file_rename": ("file.rename",),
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
    "sudo": ("auth.logon", "auth.logoff", "auth.failure"),
    "dns": ("network.dns",),
    "conn": ("network.connection",),
    "http": ("network.http",),
    "ssl": ("network.connection",),
    "tls": ("network.connection",),
    "files": ("file.create",),
    "weird": ("network.alert",),
    "alert": ("alert.ids", "alert.anomaly"),
    None: (),
}
_SERVICE_ALLOWED_PRODUCTS: Dict[str, FrozenSet[Optional[str]]] = {
    "sysmon": frozenset({None, "windows"}),
    "security": frozenset({None, "windows"}),
    "sshd": frozenset({None, "linux"}),
    "sudo": frozenset({None, "linux"}),
    "conn": frozenset({None, "zeek"}),
    "ssl": frozenset({None, "zeek"}),
    "tls": frozenset({None, "zeek"}),
    "files": frozenset({None, "zeek"}),
    "weird": frozenset({None, "zeek"}),
    "dns": frozenset({None, "zeek", "suricata"}),
    "http": frozenset({None, "zeek", "suricata"}),
    "alert": frozenset({None, "suricata", "zeek"}),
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

    @property
    def loaded_count(self) -> int:
        return len(self.rules)

    @property
    def issue_count(self) -> int:
        return len(self.issues)

    @property
    def has_issues(self) -> bool:
        return bool(self.issues)

    @property
    def rule_ids(self) -> Tuple[str, ...]:
        return tuple(rule.metadata.rule_id for rule in self.rules)


def build_autosoc_sigma_pipeline() -> ProcessingPipeline:
    """Construct the canonical pySigma ProcessingPipeline targeting AutoSOC normalized/feature dicts."""
    return ProcessingPipeline(
        name="autosoc-normalized-v0.2.1",
        items=[
            ProcessingItem(
                identifier="autosoc-zeek-http-host",
                rule_conditions=[
                    LogsourceCondition(product="zeek", service="http"),
                ],
                transformation=FieldMappingTransformation(
                    {"host": ["metadata.source_fields.host", "domain"]}
                ),
            ),
            ProcessingItem(
                identifier="autosoc-zeek-proxy-host",
                rule_conditions=[
                    LogsourceCondition(product="zeek", category="proxy"),
                ],
                transformation=FieldMappingTransformation(
                    {"host": ["metadata.source_fields.host", "domain"]}
                ),
            ),
            ProcessingItem(
                identifier="autosoc-zeek-webserver-host",
                rule_conditions=[
                    LogsourceCondition(product="zeek", category="webserver"),
                ],
                transformation=FieldMappingTransformation(
                    {"host": ["metadata.source_fields.host", "domain"]}
                ),
            ),
            ProcessingItem(
                identifier="autosoc-zeek-files-source",
                rule_conditions=[
                    LogsourceCondition(product="zeek", service="files"),
                ],
                transformation=FieldMappingTransformation(
                    {"source": "metadata.source_fields.source"}
                ),
            ),
            ProcessingItem(
                identifier="autosoc-field-mapping",
                transformation=FieldMappingTransformation(AUTOSOC_SIGMA_FIELD_MAP),
            ),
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
    if svc_key is not None and prod_key not in _SERVICE_ALLOWED_PRODUCTS.get(
        svc_key, frozenset({None})
    ):
        raise SigmaUnsupportedRuleError(
            f"Incompatible Sigma logsource product '{prod_key}' and service '{svc_key}'"
        )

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


def _validate_rule_size_limit(max_rule_bytes: int) -> int:
    if isinstance(max_rule_bytes, bool) or not isinstance(max_rule_bytes, int):
        raise SigmaConfigurationError("max_rule_bytes must be an integer")
    if max_rule_bytes < 1 or max_rule_bytes > MAX_SIGMA_MAX_RULE_BYTES:
        raise SigmaConfigurationError(
            f"max_rule_bytes must be within [1, {MAX_SIGMA_MAX_RULE_BYTES}], got {max_rule_bytes}"
        )
    return max_rule_bytes


def _load_validated_rule_file(
    resolved_file: Path,
    *,
    max_rule_bytes: int,
    pipeline: ProcessingPipeline,
) -> LoadedSigmaRule:
    raw_size = resolved_file.stat().st_size
    if raw_size > max_rule_bytes:
        raise SigmaParseError(f"Rule file exceeds max size ({max_rule_bytes} bytes)")
    raw_bytes = resolved_file.read_bytes()
    if len(raw_bytes) > max_rule_bytes:
        raise SigmaParseError(f"Rule file exceeds max size ({max_rule_bytes} bytes)")
    content = raw_bytes.decode("utf-8")
    return parse_sigma_rule_yaml(
        content,
        pipeline=pipeline,
        source_name=resolved_file.name,
    )


def load_sigma_rule_file(
    file_path: Path,
    *,
    rules_dir: Optional[Path] = None,
    trusted_root: Optional[Path] = None,
    allowed_extensions: Sequence[str] = DEFAULT_SIGMA_RULE_EXTENSIONS,
    max_rule_bytes: int = MAX_SIGMA_YAML_BYTES,
    pipeline: Optional[ProcessingPipeline] = None,
) -> LoadedSigmaRule:
    """
    Safely load and validate a single Sigma rule file within a contained directory.
    Enforces canonical path containment, extension checks, symlink rejection, and byte ceiling.
    """
    effective_max_bytes = _validate_rule_size_limit(max_rule_bytes)
    effective_rules_dir = rules_dir if rules_dir is not None else DEFAULT_RULES_DIR
    effective_trusted_root = (
        trusted_root
        if trusted_root is not None
        else (rules_dir if rules_dir is not None else DEFAULT_TRUSTED_ROOT)
    )
    resolved_file = resolve_safe_rule_file(
        file_path,
        rules_dir=effective_rules_dir,
        trusted_root=effective_trusted_root,
        allowed_extensions=allowed_extensions,
    )
    active_pipeline = pipeline or build_autosoc_sigma_pipeline()
    return _load_validated_rule_file(
        resolved_file,
        max_rule_bytes=effective_max_bytes,
        pipeline=active_pipeline,
    )


def load_sigma_rules_from_directory(
    directory: Union[Path, str],
    *,
    pipeline: Optional[ProcessingPipeline] = None,
    trusted_root: Optional[Path] = None,
    allowed_extensions: Sequence[str] = DEFAULT_SIGMA_RULE_EXTENSIONS,
    max_rules: Optional[int] = None,
    max_rule_bytes: int = MAX_SIGMA_YAML_BYTES,
) -> SigmaLoadReport:
    """
    Read-only deterministic loader for Sigma `.yml`/`.yaml` files within `directory`.
    Enforces containment against path traversal, UNC/drive escapes, and symlinks,
    bounds loaded rule count and byte size, and exposes structured load diagnostics.
    """
    if not isinstance(directory, (Path, str)) or (
        isinstance(directory, str) and not directory.strip()
    ):
        return SigmaLoadReport(
            rules=(),
            issues=(
                SigmaLoadIssue(
                    source_name=str(directory),
                    error_type="directory_missing",
                    message="Sigma rule directory path is invalid",
                ),
            ),
        )

    try:
        allowed_exts = normalize_sigma_rule_extensions(allowed_extensions)
        effective_max_bytes = _validate_rule_size_limit(max_rule_bytes)
        if max_rules is not None:
            if isinstance(max_rules, bool) or not isinstance(max_rules, int):
                raise SigmaConfigurationError("max_rules must be an integer")
            if max_rules < 1 or max_rules > MAX_SIGMA_MAX_RULES:
                raise SigmaConfigurationError(
                    f"max_rules must be within [1, {MAX_SIGMA_MAX_RULES}], got {max_rules}"
                )
    except SigmaConfigurationError as exc:
        return SigmaLoadReport(
            rules=(),
            issues=(
                SigmaLoadIssue(
                    source_name=str(directory),
                    error_type="invalid_config",
                    message=str(exc),
                ),
            ),
        )

    effective_root = trusted_root if trusted_root is not None else directory
    try:
        resolved_root = resolve_safe_rule_directory(directory, trusted_root=effective_root)
    except SigmaPathSecurityError as exc:
        err_type = "directory_missing" if "does not exist" in str(exc) else "path_security_error"
        return SigmaLoadReport(
            rules=(),
            issues=(
                SigmaLoadIssue(
                    source_name=str(directory),
                    error_type=err_type,
                    message=str(exc),
                ),
            ),
        )

    active_pipeline = pipeline or build_autosoc_sigma_pipeline()
    loaded_rules: List[LoadedSigmaRule] = []
    issues: List[SigmaLoadIssue] = []
    seen_ids: set[str] = set()

    entries = sorted(resolved_root.iterdir(), key=lambda p: p.name)
    for entry in entries:
        if entry.is_symlink():
            issues.append(
                SigmaLoadIssue(
                    source_name=entry.name,
                    error_type="symlink_disallowed",
                    message="Symbolic links are not permitted inside Sigma rule directory",
                )
            )
            continue

        if entry.is_dir():
            issues.append(
                SigmaLoadIssue(
                    source_name=entry.name,
                    error_type="unexpected_directory",
                    message="Subdirectories are not loaded as Sigma rule files",
                )
            )
            continue

        if not entry.is_file():
            issues.append(
                SigmaLoadIssue(
                    source_name=entry.name,
                    error_type="unsupported_entry",
                    message="Non-regular entry ignored inside Sigma rule directory",
                )
            )
            continue

        if entry.suffix.lower() not in allowed_exts:
            issues.append(
                SigmaLoadIssue(
                    source_name=entry.name,
                    error_type="unsupported_extension",
                    message=f"Unsupported Sigma rule file extension {entry.suffix!r}",
                )
            )
            continue

        try:
            resolved_file = resolve_safe_rule_file(
                entry,
                rules_dir=resolved_root,
                trusted_root=effective_root,
                allowed_extensions=allowed_exts,
            )
        except SigmaPathSecurityError as exc:
            issues.append(
                SigmaLoadIssue(
                    source_name=entry.name,
                    error_type="path_traversal",
                    message=str(exc),
                )
            )
            continue

        if max_rules is not None and len(loaded_rules) >= max_rules:
            issues.append(
                SigmaLoadIssue(
                    source_name=entry.name,
                    error_type="rule_limit_exceeded",
                    message=f"Maximum Sigma rule limit ({max_rules}) exceeded",
                )
            )
            continue

        try:
            loaded_rule = _load_validated_rule_file(
                resolved_file,
                max_rule_bytes=effective_max_bytes,
                pipeline=active_pipeline,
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
                    source_name=entry.name,
                    error_type="unsupported_rule",
                    message=str(exc),
                )
            )
        except (SigmaParseError, UnicodeDecodeError, OSError) as exc:
            issues.append(
                SigmaLoadIssue(
                    source_name=entry.name,
                    error_type="parse_error",
                    message=str(exc),
                )
            )

    return SigmaLoadReport(rules=tuple(loaded_rules), issues=tuple(issues))
