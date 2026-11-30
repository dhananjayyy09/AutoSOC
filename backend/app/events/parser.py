"""
AutoSOC - Deterministic Security Event Source Parser (Day 7 + Day 23 Auth)

Implements SourceParserProtocol for explicitly supported telemetry formats:
- suricata (EVE JSON)
- sysmon (Windows Event XML)
- zeek (Zeek JSON)
- auth (Strict ISO-8601/timezone-offset Linux sshd/PAM syslog)

Stateless, deterministic, no LLM usage, no network/DB calls, and sanitized errors.
"""

import json
import re
from typing import Any, Dict, Optional, Tuple
import xml.etree.ElementTree as ET

SUPPORTED_PARSER_SOURCES = frozenset({"suricata", "sysmon", "zeek", "auth"})

_XML_UNSAFE_PATTERN = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_AUTH_CONTROL_CHAR_RE = re.compile(
    r"[\r\n\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_AUTH_SYSLOG_HEADER_RE = re.compile(
    r"^(?:<\d{1,3}>(?:1\s+)?)?(?P<timestamp>\S+)\s+(?P<host>\S+)\s+"
    r"(?P<program>[A-Za-z0-9_.-]+)(?:\[(?P<pid>-?\d+)\])?"
    r"(?:\s+(?P<msgid>[A-Za-z0-9_.-]+)\s+-)?:\s+(?P<message>.+?)\s*$"
)
_SSHD_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<auth_method>[A-Za-z0-9._/-]+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<source_ip>\S+)(?:\s+port\s+(?P<source_port>-?\d+))?"
    r"(?:\s+(?P<auth_proto>ssh2?|ssh))?(?::\s+.+)?$"
)
_SSHD_FAILED_RE = re.compile(
    r"^Failed\s+(?P<auth_method>[A-Za-z0-9._/-]+)\s+for\s+"
    r"(?P<invalid_user>invalid\s+user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<source_ip>\S+)(?:\s+port\s+(?P<source_port>-?\d+))?"
    r"(?:\s+(?P<auth_proto>ssh2?|ssh))?(?::\s+.+)?$"
)
_SSHD_INVALID_USER_RE = re.compile(
    r"^Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<source_ip>\S+)"
    r"(?:\s+port\s+(?P<source_port>-?\d+))?$"
)
_SSHD_DISCONNECTED_USER_RE = re.compile(
    r"^Disconnected\s+from\s+(?:authenticating\s+)?user\s+(?P<user>\S+)\s+"
    r"(?P<source_ip>\S+)(?:\s+port\s+(?P<source_port>-?\d+))?(?:\s+\[preauth\])?$"
)
_PAM_SESSION_OPENED_RE = re.compile(
    r"^pam_unix\(sshd:session\):\s+session\s+opened\s+for\s+user\s+"
    r"(?P<user>[^\s(]+)(?:\(uid=\d+\))?(?:\s+by\s+\S+)?$"
)
_PAM_SESSION_CLOSED_RE = re.compile(
    r"^pam_unix\(sshd:session\):\s+session\s+closed\s+for\s+user\s+"
    r"(?P<user>[^\s(]+)$"
)
_PAM_AUTH_FAILURE_RE = re.compile(
    r"^pam_unix\(sshd:auth\):\s+authentication\s+failure;.*$"
)
_PAM_RHOST_RE = re.compile(r"(?:^|\s)rhost=(?P<source_ip>\S+)")
_PAM_USER_RE = re.compile(r"(?:^|\s)user=(?P<user>\S+)")


def _strip_xml_ns(tag: str) -> str:
    """Strip XML namespace URI prefix from an ElementTree tag."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _reject_json_constant(token: str) -> None:
    """Reject non-standard RFC 8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant {token!r} is not allowed")


def _parse_suricata_json(raw_payload: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    try:
        parsed = json.loads(raw_payload.strip(), parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError):
        return False, None, "Malformed Suricata EVE JSON payload"

    if not isinstance(parsed, dict):
        return False, None, "Suricata payload must be a JSON object"

    return True, parsed, None


def _parse_zeek_json(raw_payload: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    stripped = raw_payload.strip()
    if not stripped.startswith("{"):
        return (
            False,
            None,
            "Unsupported Zeek payload format; Day 7 parser supports Zeek JSON objects only",
        )
    try:
        parsed = json.loads(stripped, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError):
        return False, None, "Malformed Zeek JSON payload"

    if not isinstance(parsed, dict):
        return False, None, "Zeek payload must be a JSON object"

    return True, parsed, None


def _parse_sysmon_xml(raw_payload: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    stripped = raw_payload.strip()
    if _XML_UNSAFE_PATTERN.search(stripped):
        return False, None, "Sysmon XML contains disallowed DOCTYPE or ENTITY declaration"

    try:
        root = ET.fromstring(stripped)
    except ET.ParseError:
        return False, None, "Malformed Sysmon XML payload"

    if _strip_xml_ns(root.tag) != "Event":
        return False, None, "Sysmon XML root element must be 'Event'"

    system_el = None
    event_data_el = None
    for child in root:
        name = _strip_xml_ns(child.tag)
        if name == "System":
            system_el = child
        elif name == "EventData":
            event_data_el = child

    if system_el is None:
        return False, None, "Sysmon XML missing required 'System' element"

    parsed: Dict[str, Any] = {"EventData": {}}
    for child in system_el:
        name = _strip_xml_ns(child.tag)
        if name == "TimeCreated":
            parsed["TimeCreated"] = child.attrib.get("SystemTime") or (child.text or "").strip() or None
        elif name in ("EventID", "EventRecordID", "Computer", "Channel", "Level"):
            parsed[name] = (child.text or "").strip() or None

    if not parsed.get("EventID"):
        return False, None, "Sysmon XML missing required 'System.EventID' element"

    if event_data_el is not None:
        for data_el in event_data_el:
            if _strip_xml_ns(data_el.tag) == "Data":
                key = data_el.attrib.get("Name")
                if key:
                    parsed["EventData"][key] = data_el.text if data_el.text is not None else ""

    return True, parsed, None


def _parse_auth_syslog(raw_payload: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    stripped = raw_payload.strip()
    if _AUTH_CONTROL_CHAR_RE.search(stripped):
        return (
            False,
            None,
            "Auth syslog payload must be a single sanitized line without control characters",
        )

    header_match = _AUTH_SYSLOG_HEADER_RE.match(stripped)
    if not header_match:
        return (
            False,
            None,
            "Malformed Linux sshd auth syslog header; expected '<ISO8601_TZ_TIMESTAMP> <host> sshd[pid]: <message>'",
        )

    program = header_match.group("program")
    if program.lower() != "sshd":
        return (
            False,
            None,
            "Unsupported auth syslog program; Day 23 auth parser supports 'sshd' syslog only",
        )

    ts_raw = header_match.group("timestamp")
    host_raw = header_match.group("host")
    pid_raw = header_match.group("pid")
    msgid_raw = header_match.group("msgid")
    message = header_match.group("message").strip()

    parsed: Dict[str, Any] = {
        "auth_format": "linux_sshd_syslog",
        "timestamp": ts_raw,
        "host": None if host_raw == "-" else host_raw,
        "program": "sshd",
        "pid": pid_raw,
        "source_event_id": None if msgid_raw in (None, "", "-") else msgid_raw,
        "protocol": "ssh",
        "auth_method": None,
        "user": None,
        "source_ip": None,
        "source_port": None,
        "invalid_user": False,
    }

    if (m := _SSHD_ACCEPTED_RE.match(message)):
        parsed.update(
            {
                "action": "accepted",
                "outcome": "success",
                "auth_method": m.group("auth_method"),
                "user": m.group("user"),
                "source_ip": m.group("source_ip"),
                "source_port": m.group("source_port"),
            }
        )
        return True, parsed, None

    if (m := _SSHD_FAILED_RE.match(message)):
        parsed.update(
            {
                "action": "failed",
                "outcome": "failure",
                "auth_method": m.group("auth_method"),
                "invalid_user": bool(m.group("invalid_user")),
                "user": m.group("user"),
                "source_ip": m.group("source_ip"),
                "source_port": m.group("source_port"),
            }
        )
        return True, parsed, None

    if (m := _SSHD_INVALID_USER_RE.match(message)):
        parsed.update(
            {
                "action": "invalid_user",
                "outcome": "failure",
                "invalid_user": True,
                "user": m.group("user"),
                "source_ip": m.group("source_ip"),
                "source_port": m.group("source_port"),
            }
        )
        return True, parsed, None

    if (m := _SSHD_DISCONNECTED_USER_RE.match(message)):
        parsed.update(
            {
                "action": "disconnected",
                "outcome": "logoff",
                "user": m.group("user"),
                "source_ip": m.group("source_ip"),
                "source_port": m.group("source_port"),
            }
        )
        return True, parsed, None

    if (m := _PAM_SESSION_OPENED_RE.match(message)):
        parsed.update(
            {
                "action": "session_opened",
                "outcome": "success",
                "auth_method": "pam_session",
                "user": m.group("user"),
            }
        )
        return True, parsed, None

    if (m := _PAM_SESSION_CLOSED_RE.match(message)):
        parsed.update(
            {
                "action": "session_closed",
                "outcome": "logoff",
                "auth_method": "pam_session",
                "user": m.group("user"),
            }
        )
        return True, parsed, None

    if _PAM_AUTH_FAILURE_RE.match(message):
        rhost_m = _PAM_RHOST_RE.search(message)
        user_m = _PAM_USER_RE.search(message)
        if not rhost_m and not user_m:
            return (
                False,
                None,
                "PAM auth failure record missing identifiable user or remote host",
            )
        parsed.update(
            {
                "action": "pam_auth_failure",
                "outcome": "failure",
                "auth_method": "pam_auth",
                "user": user_m.group("user") if user_m else None,
                "source_ip": rhost_m.group("source_ip") if rhost_m else None,
            }
        )
        return True, parsed, None

    return (
        False,
        None,
        "Unsupported or ambiguous sshd auth syslog message",
    )


class DeterministicSourceParser:
    """
    Stateless pure-function parser implementing SourceParserProtocol.
    Converts raw payloads for supported formats into source-native dictionaries.
    """

    def parse(
        self, raw_payload: str, source_type: str
    ) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
        if not isinstance(raw_payload, str) or not raw_payload.strip():
            return False, None, "raw_payload must be a non-empty string"

        if not isinstance(source_type, str) or source_type not in SUPPORTED_PARSER_SOURCES:
            safe_source = (
                _AUTH_CONTROL_CHAR_RE.sub("", source_type)[:64]
                if isinstance(source_type, str)
                else type(source_type).__name__
            )
            return (
                False,
                None,
                f"Source type '{safe_source}' is not supported by deterministic parser",
            )

        if source_type == "suricata":
            return _parse_suricata_json(raw_payload)
        if source_type == "sysmon":
            return _parse_sysmon_xml(raw_payload)
        if source_type == "zeek":
            return _parse_zeek_json(raw_payload)
        return _parse_auth_syslog(raw_payload)
