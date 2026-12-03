"""
AutoSOC - Deterministic Security Event Source Parser

Implements SourceParserProtocol for explicitly supported telemetry formats:
- suricata (EVE JSON)
- sysmon (Windows Event XML)
- zeek (Zeek JSON objects and bounded Zeek TSV: conn, dns, http, ssl, files, weird, notice)
- auth (Strict ISO-8601/timezone-offset Linux sshd/sudo/su/PAM syslog)
- windows_event_log (Windows EventLog XML authentication events)

Stateless, deterministic, no LLM usage, no network/DB calls, and sanitized errors.
"""

import math
import re
from typing import Any, Dict, List, Optional, Tuple
import xml.etree.ElementTree as ET

from app.events.validation import parse_bounded_json_dict

SUPPORTED_PARSER_SOURCES = frozenset(
    {"suricata", "sysmon", "zeek", "auth", "windows_event_log"}
)
SUPPORTED_WINDOWS_AUTH_EVENT_IDS = frozenset(
    {"4624", "4625", "4634", "4648", "4768", "4769", "4776"}
)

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
    r"^pam_unix\((?P<service>sshd|sudo|su|su-l):session\):\s+session\s+opened\s+for\s+user\s+"
    r"(?P<user>[^\s(]+)(?:\(uid=\d+\))?(?:\s+by\s+(?P<by_user>[^\s(]+)?(?:\(uid=\d+\))?)?$"
)
_PAM_SESSION_CLOSED_RE = re.compile(
    r"^pam_unix\((?P<service>sshd|sudo|su|su-l):session\):\s+session\s+closed\s+for\s+user\s+"
    r"(?P<user>[^\s(]+)$"
)
_PAM_AUTH_FAILURE_RE = re.compile(
    r"^pam_unix\((?P<service>sshd|sudo|su|su-l):auth\):\s+authentication\s+failure;.*$"
)
_PAM_RHOST_RE = re.compile(r"(?:^|\s)rhost=(?P<source_ip>[^\s]+)")
_PAM_USER_RE = re.compile(r"(?:^|\s)user=(?P<user>[^\s]+)")
_PAM_RUSER_RE = re.compile(r"(?:^|\s)ruser=(?P<ruser>[^\s]+)")
_PAM_LOGNAME_RE = re.compile(r"(?:^|\s)logname=(?P<logname>[^\s]+)")
_PAM_TTY_RE = re.compile(r"(?:^|\s)tty=(?P<tty>[^\s]+)")
_SUDO_BASE_RE = re.compile(r"^(?P<user>[A-Za-z0-9_.\\@-]+)\s+:\s+(?P<body>.+)$")
_SUDO_COMMAND_SPLIT_RE = re.compile(r"(?:^|;\s*)COMMAND=(?P<command>.+)$")
_SUDO_KV_RE = re.compile(r"^(?P<key>[A-Za-z0-9_]+)=(?P<val>.*)$")
_SUDO_KNOWN_KEYS = frozenset({"TTY", "PWD", "USER", "GROUP", "TSID", "ENV", "CWD"})
_SUDO_FAILURE_PHRASE_RE = re.compile(
    r"^(?:(?:\d+\s+)?incorrect\s+password\s+attempts?|user\s+NOT\s+in\s+sudoers|"
    r"user\s+NOT\s+allowed\s+on\s+host|a\s+password\s+is\s+required|"
    r"authentication\s+failure|sorry,\s+user\s+\S+\s+is\s+not\s+allowed\s+to\s+execute.*|"
    r"conversation\s+failed|command\s+not\s+allowed|no\s+tty\s+present.*)$",
    re.IGNORECASE,
)
_SU_LEGACY_SUCCESS_RE = re.compile(
    r"^Successful\s+su\s+for\s+(?P<target>\S+)\s+by\s+(?P<user>\S+)(?:\s+.*)?$"
)
_SU_LEGACY_FAILED_RE = re.compile(
    r"^FAILED\s+su\s+for\s+(?P<target>\S+)\s+by\s+(?P<user>\S+)(?:\s+.*)?$"
)
_SU_SESSION_RE = re.compile(
    r"^(?P<failed>FAILED\s+SU\s+)?\(to\s+(?P<target>[^)\s]+)\)\s+(?P<user>\S+)\s+on\s+(?P<tty>\S+)(?:\s+.*)?$"
)


def _strip_xml_ns(tag: str) -> str:
    """Strip XML namespace URI prefix from an ElementTree tag."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _parse_suricata_json(raw_payload: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    parsed, json_err = parse_bounded_json_dict(raw_payload.strip())
    if json_err == "malformed_json":
        return False, None, "Malformed Suricata EVE JSON payload"
    if json_err == "not_object":
        return False, None, "Suricata payload must be a JSON object"
    if json_err == "excessive_depth":
        return False, None, "Suricata EVE JSON payload exceeds maximum nesting depth"
    if json_err == "excessive_complexity":
        return False, None, "Suricata EVE JSON payload exceeds maximum node count"
    if json_err == "nul_byte":
        return False, None, "Suricata EVE JSON payload must not contain NUL bytes"
    return True, parsed, None


_MAX_ZEEK_INT_DIGITS = 20
_ZEEK_RESERVED_TSV_COLUMNS = frozenset({"log_type", "log_format", "_path"})
_ZEEK_UNSET_PLACEHOLDERS = frozenset({"-", "(empty)"})


def _parse_bounded_zeek_int(raw_token: str) -> Optional[int]:
    """Safely parse integer strings bounded against Python int-str digit-limit DoS."""
    digits = raw_token[1:] if raw_token.startswith("-") else raw_token
    if not digits.isdigit() or len(digits) > _MAX_ZEEK_INT_DIGITS:
        return None
    try:
        return int(raw_token)
    except ValueError:
        return None


def resolve_zeek_log_type(
    parsed: Dict[str, Any],
) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Validate explicit Zeek log-type metadata (`_path`, `log_type`) against
    spoofing or contradiction and resolve the canonical lowercase log_type.
    Returns `(ok, resolved_log_type, error_message)`.
    """
    explicit_values: Dict[str, Optional[str]] = {}
    for key in ("_path", "log_type"):
        if key not in parsed or parsed[key] is None:
            explicit_values[key] = None
            continue
        raw_val = parsed[key]
        if not isinstance(raw_val, str):
            return False, None, f"Zeek payload field '{key}' must be a string"
        if _AUTH_CONTROL_CHAR_RE.search(raw_val):
            return False, None, f"Zeek payload field '{key}' contains disallowed control characters"
        cleaned = raw_val.strip().lower()
        if not cleaned or cleaned in _ZEEK_UNSET_PLACEHOLDERS:
            explicit_values[key] = None
        else:
            explicit_values[key] = cleaned

    path_val = explicit_values["_path"]
    type_val = explicit_values["log_type"]
    if path_val is not None and type_val is not None and path_val != type_val:
        return (
            False,
            None,
            "Zeek payload contains conflicting '_path' and 'log_type' values",
        )
    explicit = path_val or type_val
    if explicit is not None:
        return True, explicit, None

    if "query" in parsed:
        return True, "dns", None
    if "method" in parsed and "uri" in parsed:
        return True, "http", None
    if "server_name" in parsed or "cipher" in parsed:
        return True, "ssl", None
    if "fuid" in parsed or "mime_type" in parsed:
        return True, "files", None
    if "note" in parsed:
        return True, "notice", None
    if "name" in parsed and "notice" in parsed:
        return True, "weird", None
    if "conn_state" in parsed or "proto" in parsed:
        return True, "conn", None
    return True, None, None


_ZEEK_ALLOWED_TYPES = frozenset(
    {
        "time",
        "string",
        "addr",
        "port",
        "enum",
        "interval",
        "count",
        "int",
        "double",
        "bool",
        "subnet",
    }
)
_ZEEK_CELL_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_ZEEK_ESCAPE_RUN_RE = re.compile(r"\\\\|(?:\x5cx[0-9a-fA-F]{2})+")
SUPPORTED_ZEEK_TSV_PATHS = frozenset(
    {"conn", "dns", "http", "ssl", "files", "weird", "notice"}
)
_ZEEK_NON_CONN_FIELDS = frozenset(
    {
        "query",
        "qtype",
        "qtype_name",
        "qclass",
        "qclass_name",
        "rcode",
        "rcode_name",
        "answers",
        "TTLs",
        "trans_id",
        "rejected",
        "method",
        "uri",
        "status_code",
        "user_agent",
        "trans_depth",
        "server_name",
        "cipher",
        "ssl_history",
        "cert_chain_fuids",
        "validation_status",
        "fuid",
        "mime_type",
        "tx_hosts",
        "rx_hosts",
        "conn_uids",
        "note",
        "suppress_for",
        "peer_descr",
    }
)
_ZEEK_CONN_CONTEXT_FIELDS = frozenset({"uid", "id.orig_h", "id.resp_h", "proto", "conn_state"})
_ZEEK_DNS_DISTINGUISHING_FIELDS = frozenset(
    {
        "query",
        "qtype",
        "qtype_name",
        "qclass",
        "qclass_name",
        "rcode",
        "rcode_name",
        "answers",
        "TTLs",
        "trans_id",
        "rejected",
    }
)
_ZEEK_NON_DNS_FIELDS = frozenset(
    {
        "conn_state",
        "orig_bytes",
        "resp_bytes",
        "history",
        "method",
        "uri",
        "status_code",
        "server_name",
        "cipher",
        "ssl_history",
        "fuid",
        "mime_type",
        "tx_hosts",
        "rx_hosts",
        "conn_uids",
        "note",
    }
)
_ZEEK_HTTP_DISTINGUISHING_FIELDS = frozenset(
    {
        "method",
        "uri",
        "status_code",
        "user_agent",
        "trans_depth",
        "request_body_len",
        "response_body_len",
        "orig_mime_types",
        "resp_mime_types",
    }
)
_ZEEK_SSL_DISTINGUISHING_FIELDS = frozenset(
    {
        "server_name",
        "cipher",
        "ssl_history",
        "cert_chain_fuids",
        "client_cert_chain_fuids",
        "validation_status",
        "next_protocol",
        "resumed",
        "established",
    }
)
_ZEEK_FILES_DISTINGUISHING_FIELDS = frozenset(
    {
        "fuid",
        "mime_type",
        "tx_hosts",
        "rx_hosts",
        "conn_uids",
        "seen_bytes",
        "total_bytes",
        "missing_bytes",
        "overflow_bytes",
        "analyzers",
        "extracted",
    }
)
_ZEEK_NOTICE_DISTINGUISHING_FIELDS = frozenset(
    {
        "note",
        "suppress_for",
        "peer_descr",
        "actions",
        "email_dest",
    }
)
_ZEEK_INCOMPATIBLE_FIELDS_BY_LOG_TYPE: Dict[str, frozenset] = {
    "http": frozenset(
        {
            "query",
            "qtype",
            "qtype_name",
            "qclass",
            "qclass_name",
            "rcode",
            "rcode_name",
            "answers",
            "TTLs",
            "conn_state",
            "cipher",
            "server_name",
            "ssl_history",
            "fuid",
            "mime_type",
            "note",
        }
    ),
    "ssl": frozenset(
        {
            "query",
            "qtype_name",
            "answers",
            "TTLs",
            "method",
            "uri",
            "status_code",
            "user_agent",
            "fuid",
            "mime_type",
            "note",
        }
    ),
    "files": frozenset(
        {
            "query",
            "qtype_name",
            "answers",
            "TTLs",
            "method",
            "uri",
            "status_code",
            "conn_state",
            "cipher",
            "server_name",
            "note",
        }
    ),
    "weird": frozenset(
        {
            "query",
            "qtype_name",
            "answers",
            "TTLs",
            "method",
            "uri",
            "status_code",
            "cipher",
            "server_name",
            "fuid",
            "note",
        }
    ),
    "notice": frozenset(
        {
            "query",
            "qtype_name",
            "answers",
            "TTLs",
            "method",
            "uri",
            "status_code",
            "cipher",
            "server_name",
            "fuid",
            "conn_state",
            "notice",
        }
    ),
}
_ZEEK_BOOL_FIELDS = frozenset(
    {
        "local_orig",
        "local_resp",
        "AA",
        "TC",
        "RD",
        "RA",
        "rejected",
        "resumed",
        "established",
        "sni_matches_cert",
        "is_orig",
        "timedout",
        "extracted_cutoff",
        "notice",
    }
)
_ZEEK_INT_COUNT_FIELDS = frozenset(
    {
        "orig_bytes",
        "resp_bytes",
        "missed_bytes",
        "orig_pkts",
        "orig_ip_bytes",
        "resp_pkts",
        "resp_ip_bytes",
        "trans_id",
        "qclass",
        "qtype",
        "rcode",
        "Z",
        "trans_depth",
        "request_body_len",
        "response_body_len",
        "status_code",
        "info_code",
        "depth",
        "seen_bytes",
        "total_bytes",
        "missing_bytes",
        "overflow_bytes",
        "extracted_size",
        "n",
    }
)
_ZEEK_FLOAT_NONNEG_FIELDS = frozenset({"duration", "rtt", "suppress_for"})
_ZEEK_COLLECTION_DEFAULT_INNER_TYPES: Dict[str, str] = {
    "tunnel_parents": "string",
    "answers": "string",
    "TTLs": "interval",
    "tags": "string",
    "proxied": "string",
    "orig_fuids": "string",
    "orig_filenames": "string",
    "orig_mime_types": "string",
    "resp_fuids": "string",
    "resp_filenames": "string",
    "resp_mime_types": "string",
    "cert_chain_fuids": "string",
    "client_cert_chain_fuids": "string",
    "tx_hosts": "string",
    "rx_hosts": "string",
    "conn_uids": "string",
    "analyzers": "string",
    "actions": "string",
}


def _unescape_zeek_tsv_string(value: str) -> str:
    """
    Decode Zeek ASCII TSV escape sequences (`\\\\` and `\\xHH`) while refusing to
    introduce unsafe ASCII/C1 control or invalid UTF-8 bytes into parsed strings.
    """
    if "\\" not in value:
        return value

    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if token == "\\\\":
            return "\\"
        hex_chunks = token.split("\\x")[1:]
        raw_bytes = bytes(int(h, 16) for h in hex_chunks)
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return token
        if "\x00" in decoded or _ZEEK_CELL_CONTROL_RE.search(decoded):
            return token
        return decoded

    return _ZEEK_ESCAPE_RUN_RE.sub(_replace, value)


def _is_valid_zeek_type(type_token: str) -> bool:
    if type_token in _ZEEK_ALLOWED_TYPES:
        return True
    if type_token.startswith(("set[", "vector[")) and type_token.endswith("]"):
        inner = type_token[type_token.find("[") + 1 : -1].strip()
        return inner in _ZEEK_ALLOWED_TYPES
    return False


def _decode_zeek_separator(raw_spec: str) -> Optional[str]:
    if not raw_spec:
        return None
    if raw_spec.startswith("\\x"):
        hex_part = raw_spec[2:]
        if len(hex_part) != 2:
            return None
        try:
            code = int(hex_part, 16)
        except ValueError:
            return None
        sep_char = chr(code)
        if sep_char in ("\r", "\n", "\x00"):
            return None
        return sep_char
    if len(raw_spec) == 1 and raw_spec not in ("\r", "\n", "\x00"):
        return raw_spec
    return None


def _coerce_zeek_collection_elements(
    field_name: str,
    raw_val: str,
    inner_type: str,
    *,
    set_separator: str,
) -> Tuple[bool, Optional[List[Any]], Optional[str]]:
    if not raw_val:
        return True, [], None

    raw_items = raw_val.split(set_separator)
    if inner_type in ("interval", "double"):
        coerced_floats: List[float] = []
        for item in raw_items:
            if not item:
                return False, None, f"Empty numeric element in Zeek TSV collection field '{field_name}'"
            try:
                fval = float(item)
            except ValueError:
                return False, None, f"Invalid numeric float element in Zeek TSV field '{field_name}'"
            if not math.isfinite(fval):
                return False, None, f"Non-finite numeric element in Zeek TSV field '{field_name}'"
            if inner_type == "interval" and fval < 0.0:
                return False, None, f"Negative interval element not allowed in Zeek TSV field '{field_name}'"
            coerced_floats.append(fval)
        return True, coerced_floats, None

    if inner_type in ("count", "int"):
        coerced_ints: List[int] = []
        for item in raw_items:
            num_val = _parse_bounded_zeek_int(item)
            if num_val is None:
                return False, None, f"Invalid or oversized numeric integer element in Zeek TSV field '{field_name}'"
            if inner_type == "count" and num_val < 0:
                return False, None, f"Negative count element not allowed in Zeek TSV field '{field_name}'"
            coerced_ints.append(num_val)
        return True, coerced_ints, None

    if inner_type == "bool":
        coerced_bools: List[bool] = []
        for item in raw_items:
            if item == "T":
                coerced_bools.append(True)
            elif item == "F":
                coerced_bools.append(False)
            else:
                return False, None, f"Invalid boolean element in Zeek TSV field '{field_name}'"
        return True, coerced_bools, None

    if inner_type == "port":
        coerced_ports: List[Any] = []
        for item in raw_items:
            if re.fullmatch(r"-?\d+", item):
                parsed_port = _parse_bounded_zeek_int(item)
                if parsed_port is None:
                    return False, None, f"Oversized port integer element in Zeek TSV field '{field_name}'"
                coerced_ports.append(parsed_port)
            else:
                coerced_ports.append(item)
        return True, coerced_ports, None

    return True, [_unescape_zeek_tsv_string(item) for item in raw_items], None


def _coerce_zeek_tsv_cell(
    field_name: str,
    raw_val: str,
    declared_type: Optional[str],
    *,
    set_separator: str,
    empty_field: str,
    unset_field: str,
) -> Tuple[bool, Any, Optional[str]]:
    if raw_val == unset_field:
        return True, None, None

    is_bracket_collection = bool(
        declared_type and declared_type.startswith(("set[", "vector[")) and declared_type.endswith("]")
    )
    collection_inner_type = (
        declared_type[declared_type.find("[") + 1 : -1].strip()
        if is_bracket_collection and declared_type is not None
        else _ZEEK_COLLECTION_DEFAULT_INNER_TYPES.get(field_name)
    )
    is_collection = collection_inner_type is not None

    if raw_val == empty_field:
        if is_collection:
            return True, [], None
        if field_name in ("ts",) or declared_type == "time":
            return True, raw_val, None
        if field_name in _ZEEK_BOOL_FIELDS or declared_type == "bool":
            return False, None, f"Empty placeholder not allowed in boolean Zeek TSV field '{field_name}'"
        if field_name in _ZEEK_INT_COUNT_FIELDS or declared_type in ("count", "int"):
            return False, None, f"Empty placeholder not allowed in numeric Zeek TSV field '{field_name}'"
        if field_name in _ZEEK_FLOAT_NONNEG_FIELDS or declared_type in ("interval", "double"):
            return False, None, f"Empty placeholder not allowed in numeric Zeek TSV field '{field_name}'"
        return True, "", None

    if field_name == "ts" or declared_type == "time":
        try:
            ts_val = float(raw_val)
            if math.isfinite(ts_val):
                return True, ts_val, None
        except ValueError:
            pass
        return True, raw_val, None

    if field_name in ("id.orig_p", "id.resp_p", "p") or declared_type == "port":
        if re.fullmatch(r"-?\d+", raw_val):
            parsed_port = _parse_bounded_zeek_int(raw_val)
            if parsed_port is None:
                return False, None, f"Oversized port integer value in Zeek TSV field '{field_name}'"
            return True, parsed_port, None
        return True, raw_val, None

    if is_collection and collection_inner_type is not None:
        return _coerce_zeek_collection_elements(
            field_name,
            raw_val,
            collection_inner_type,
            set_separator=set_separator,
        )

    if field_name in _ZEEK_BOOL_FIELDS or declared_type == "bool":
        if raw_val == "T":
            return True, True, None
        if raw_val == "F":
            return True, False, None
        return False, None, f"Invalid boolean value in Zeek TSV field '{field_name}'"

    if field_name in _ZEEK_INT_COUNT_FIELDS or declared_type in ("count", "int"):
        num_val = _parse_bounded_zeek_int(raw_val)
        if num_val is None:
            return False, None, f"Invalid or oversized numeric integer value in Zeek TSV field '{field_name}'"
        if (declared_type == "count" or field_name in _ZEEK_INT_COUNT_FIELDS) and num_val < 0:
            return False, None, f"Negative count not allowed in Zeek TSV field '{field_name}'"
        return True, num_val, None

    if field_name in _ZEEK_FLOAT_NONNEG_FIELDS or declared_type in ("interval", "double"):
        try:
            fval = float(raw_val)
        except ValueError:
            return False, None, f"Invalid numeric float value in Zeek TSV field '{field_name}'"
        if not math.isfinite(fval):
            return False, None, f"Non-finite numeric value in Zeek TSV field '{field_name}'"
        if (field_name in _ZEEK_FLOAT_NONNEG_FIELDS or declared_type == "interval") and fval < 0.0:
            return False, None, f"Negative interval not allowed in Zeek TSV field '{field_name}'"
        return True, fval, None

    return True, _unescape_zeek_tsv_string(raw_val), None


def _parse_zeek_tsv_header_and_row(
    raw_payload: str,
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    if _ZEEK_CELL_CONTROL_RE.search(raw_payload):
        return False, None, "Zeek TSV payload contains disallowed control characters"

    lines = raw_payload.splitlines()
    separator = "\t"
    set_separator = ","
    empty_field = "(empty)"
    unset_field = "-"
    declared_path: Optional[str] = None
    fields: Optional[List[str]] = None
    types: Optional[List[str]] = None
    data_lines: List[str] = []

    for line in lines:
        if not line.strip():
            continue
        if line.startswith("#separator"):
            if line == "#separator":
                return False, None, "Malformed Zeek TSV '#separator' directive"
            sep_arg = line[len("#separator") + 1 :] if line[len("#separator")] == " " else line[len("#separator") :].strip()
            decoded = _decode_zeek_separator(sep_arg)
            if decoded is None:
                return False, None, "Invalid Zeek TSV '#separator' value"
            separator = decoded
            continue

        if line.startswith("#"):
            parts = line.split(separator)
            directive = parts[0]
            if directive in ("#open", "#close"):
                continue
            if directive == "#set_separator":
                if len(parts) != 2 or not parts[1]:
                    return False, None, "Malformed Zeek TSV '#set_separator' directive"
                set_separator = parts[1]
            elif directive == "#empty_field":
                if len(parts) != 2 or not parts[1]:
                    return False, None, "Malformed Zeek TSV '#empty_field' directive"
                empty_field = parts[1]
            elif directive == "#unset_field":
                if len(parts) != 2 or not parts[1]:
                    return False, None, "Malformed Zeek TSV '#unset_field' directive"
                unset_field = parts[1]
            elif directive == "#path":
                if declared_path is not None:
                    return False, None, "Duplicate Zeek TSV '#path' directive"
                if len(parts) != 2 or not parts[1].strip():
                    return False, None, "Malformed Zeek TSV '#path' directive"
                declared_path = parts[1].strip().lower()
            elif directive == "#fields":
                if fields is not None:
                    return False, None, "Duplicate Zeek TSV '#fields' directive"
                candidate_fields = parts[1:]
                if not candidate_fields or any(not f or f != f.strip() for f in candidate_fields):
                    return False, None, "Malformed Zeek TSV '#fields' directive"
                if len(set(candidate_fields)) != len(candidate_fields):
                    return False, None, "Duplicate columns in Zeek TSV '#fields' directive"
                for reserved_col in candidate_fields:
                    if reserved_col in _ZEEK_RESERVED_TSV_COLUMNS:
                        return (
                            False,
                            None,
                            f"Reserved internal field '{reserved_col}' is not permitted in Zeek TSV '#fields'",
                        )
                fields = candidate_fields
            elif directive == "#types":
                if types is not None:
                    return False, None, "Duplicate Zeek TSV '#types' directive"
                candidate_types = parts[1:]
                if not candidate_types or any(not _is_valid_zeek_type(t) for t in candidate_types):
                    return False, None, "Malformed Zeek TSV '#types' directive"
                types = candidate_types
            else:
                return False, None, "Malformed or unsupported Zeek TSV metadata directive"
            continue

        data_lines.append(line)

    if fields is None:
        return False, None, "Zeek TSV payload missing required '#fields' directive"

    if types is not None and len(types) != len(fields):
        return False, None, "Zeek TSV '#types' column count does not match '#fields'"

    if not data_lines:
        return False, None, "Zeek TSV payload missing data record"
    if len(data_lines) > 1:
        return False, None, "Zeek TSV payload must contain a single data record per envelope"

    cells = data_lines[0].split(separator)
    if len(cells) != len(fields):
        return (
            False,
            None,
            f"Zeek TSV column count mismatch: expected {len(fields)}, got {len(cells)}",
        )

    return (
        True,
        {
            "declared_path": declared_path,
            "fields": fields,
            "types": types,
            "cells": cells,
            "set_separator": set_separator,
            "empty_field": empty_field,
            "unset_field": unset_field,
        },
        None,
    )


def _coerce_zeek_tsv_record(
    log_type: str,
    header_data: Dict[str, Any],
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    fields: List[str] = header_data["fields"]
    types: Optional[List[str]] = header_data["types"]
    cells: List[str] = header_data["cells"]
    set_separator: str = header_data["set_separator"]
    empty_field: str = header_data["empty_field"]
    unset_field: str = header_data["unset_field"]

    parsed: Dict[str, Any] = {}
    for idx, field_name in enumerate(fields):
        declared_type = types[idx] if types is not None else None
        ok, coerced, err_msg = _coerce_zeek_tsv_cell(
            field_name,
            cells[idx],
            declared_type,
            set_separator=set_separator,
            empty_field=empty_field,
            unset_field=unset_field,
        )
        if not ok:
            return False, None, err_msg
        parsed[field_name] = coerced

    parsed["log_type"] = log_type
    parsed["log_format"] = "zeek_tsv"
    return True, parsed, None


def _parse_zeek_tsv_conn(
    raw_payload: str,
    header_data: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    if header_data is None:
        ok, header_data, err = _parse_zeek_tsv_header_and_row(raw_payload)
        if not ok or header_data is None:
            return False, None, err

    declared_path: Optional[str] = header_data["declared_path"]
    field_set = set(header_data["fields"])

    if declared_path is not None and declared_path != "conn":
        return (
            False,
            None,
            "Unsupported Zeek TSV log type; conn.log adapter supports '#path conn' only",
        )

    if (field_set & _ZEEK_NON_CONN_FIELDS) or (
        declared_path is None and not (field_set & _ZEEK_CONN_CONTEXT_FIELDS)
    ):
        return (
            False,
            None,
            "Unsupported Zeek TSV fields in conn.log adapter; non-conn columns rejected",
        )

    return _coerce_zeek_tsv_record("conn", header_data)


def _parse_zeek_tsv_dns(
    raw_payload: str,
    header_data: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    if header_data is None:
        ok, header_data, err = _parse_zeek_tsv_header_and_row(raw_payload)
        if not ok or header_data is None:
            return False, None, err

    declared_path: Optional[str] = header_data["declared_path"]
    field_set = set(header_data["fields"])

    if declared_path is not None and declared_path != "dns":
        return (
            False,
            None,
            "Unsupported Zeek TSV log type; dns.log adapter supports '#path dns' only",
        )

    if field_set & _ZEEK_NON_DNS_FIELDS:
        return (
            False,
            None,
            "Zeek dns.log TSV payload contains fields incompatible with '#path dns'",
        )

    if "ts" not in field_set:
        return False, None, "Zeek dns.log TSV payload missing required 'ts' field"
    if "query" not in field_set:
        return False, None, "Zeek dns.log TSV payload missing required 'query' field"

    return _coerce_zeek_tsv_record("dns", header_data)


def _parse_zeek_tsv_typed_log(
    log_type: str,
    header_data: Dict[str, Any],
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    declared_path: Optional[str] = header_data["declared_path"]
    field_set = set(header_data["fields"])

    if declared_path is not None and declared_path != log_type:
        return (
            False,
            None,
            f"Unsupported Zeek TSV log type; {log_type}.log adapter supports '#path {log_type}' only",
        )

    if "ts" not in field_set:
        return False, None, f"Zeek {log_type}.log TSV payload missing required 'ts' field"

    incompatible = _ZEEK_INCOMPATIBLE_FIELDS_BY_LOG_TYPE.get(log_type, frozenset())
    if field_set & incompatible:
        return (
            False,
            None,
            f"Zeek {log_type}.log TSV payload contains fields incompatible with '#path {log_type}'",
        )

    return _coerce_zeek_tsv_record(log_type, header_data)


def _parse_zeek_tsv(raw_payload: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    ok, header_data, err = _parse_zeek_tsv_header_and_row(raw_payload)
    if not ok or header_data is None:
        return False, None, err

    declared_path: Optional[str] = header_data["declared_path"]
    field_set = set(header_data["fields"])

    if declared_path == "conn":
        return _parse_zeek_tsv_conn(raw_payload, header_data=header_data)
    if declared_path == "dns":
        return _parse_zeek_tsv_dns(raw_payload, header_data=header_data)
    if declared_path in ("http", "ssl", "files", "weird", "notice"):
        return _parse_zeek_tsv_typed_log(declared_path, header_data)
    if declared_path is not None:
        return (
            False,
            None,
            "Unsupported Zeek TSV log type; supported logs: conn, dns, http, ssl, files, weird, notice",
        )

    if (field_set & _ZEEK_DNS_DISTINGUISHING_FIELDS) and not (field_set & _ZEEK_NON_DNS_FIELDS):
        return _parse_zeek_tsv_dns(raw_payload, header_data=header_data)
    if (field_set & _ZEEK_HTTP_DISTINGUISHING_FIELDS) and not (
        field_set & _ZEEK_INCOMPATIBLE_FIELDS_BY_LOG_TYPE["http"]
    ):
        return _parse_zeek_tsv_typed_log("http", header_data)
    if (field_set & _ZEEK_SSL_DISTINGUISHING_FIELDS) and not (
        field_set & _ZEEK_INCOMPATIBLE_FIELDS_BY_LOG_TYPE["ssl"]
    ):
        return _parse_zeek_tsv_typed_log("ssl", header_data)
    if (field_set & _ZEEK_FILES_DISTINGUISHING_FIELDS) and not (
        field_set & _ZEEK_INCOMPATIBLE_FIELDS_BY_LOG_TYPE["files"]
    ):
        return _parse_zeek_tsv_typed_log("files", header_data)
    if (field_set & _ZEEK_NOTICE_DISTINGUISHING_FIELDS) and not (
        field_set & _ZEEK_INCOMPATIBLE_FIELDS_BY_LOG_TYPE["notice"]
    ):
        return _parse_zeek_tsv_typed_log("notice", header_data)
    if (
        "name" in field_set
        and ("notice" in field_set or "addl" in field_set)
        and not (field_set & _ZEEK_INCOMPATIBLE_FIELDS_BY_LOG_TYPE["weird"])
    ):
        return _parse_zeek_tsv_typed_log("weird", header_data)
    if (field_set & _ZEEK_CONN_CONTEXT_FIELDS) and not (field_set & _ZEEK_NON_CONN_FIELDS):
        return _parse_zeek_tsv_conn(raw_payload, header_data=header_data)

    return (
        False,
        None,
        "Unsupported Zeek TSV log type; supported logs: conn, dns, http, ssl, files, weird, notice",
    )


def _parse_zeek_payload(raw_payload: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    stripped = raw_payload.strip()
    if stripped.startswith("{"):
        return _parse_zeek_json(raw_payload)
    return _parse_zeek_tsv(raw_payload)


def _parse_zeek_json(raw_payload: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    stripped = raw_payload.strip()
    if not stripped.startswith("{"):
        return (
            False,
            None,
            "Unsupported Zeek payload format; Day 7 parser supports Zeek JSON objects only",
        )
    parsed, json_err = parse_bounded_json_dict(stripped)
    if json_err == "malformed_json":
        return False, None, "Malformed Zeek JSON payload"
    if json_err == "not_object":
        return False, None, "Zeek payload must be a JSON object"
    if json_err == "excessive_depth":
        return False, None, "Zeek JSON payload exceeds maximum nesting depth"
    if json_err == "excessive_complexity":
        return False, None, "Zeek JSON payload exceeds maximum node count"
    if json_err == "nul_byte":
        return False, None, "Zeek JSON payload must not contain NUL bytes"

    if parsed is None:
        return False, None, "Malformed Zeek JSON payload"

    raw_log_format = parsed.get("log_format")
    if raw_log_format is not None:
        if (
            not isinstance(raw_log_format, str)
            or _AUTH_CONTROL_CHAR_RE.search(raw_log_format)
            or raw_log_format.strip().lower() != "zeek_json"
        ):
            return False, None, "Zeek JSON payload contains invalid 'log_format'"

    ok_type, resolved_log_type, type_err = resolve_zeek_log_type(parsed)
    if not ok_type:
        return False, None, type_err

    parsed["log_format"] = "zeek_json"
    if resolved_log_type is not None:
        parsed["log_type"] = resolved_log_type

    return True, parsed, None


def _parse_windows_event_xml_structure(
    raw_payload: str,
    *,
    source_label: str,
    include_provider: bool = False,
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    stripped = raw_payload.strip()
    if _XML_UNSAFE_PATTERN.search(stripped):
        return False, None, f"{source_label} XML contains disallowed DOCTYPE or ENTITY declaration"

    try:
        root = ET.fromstring(stripped)
    except ET.ParseError:
        return False, None, f"Malformed {source_label} XML payload"

    if _strip_xml_ns(root.tag) != "Event":
        return False, None, f"{source_label} XML root element must be 'Event'"

    system_el = None
    event_data_el = None
    for child in root:
        name = _strip_xml_ns(child.tag)
        if name == "System":
            system_el = child
        elif name == "EventData":
            event_data_el = child

    if system_el is None:
        return False, None, f"{source_label} XML missing required 'System' element"

    parsed: Dict[str, Any] = {"EventData": {}}
    for child in system_el:
        name = _strip_xml_ns(child.tag)
        if name == "TimeCreated":
            parsed["TimeCreated"] = child.attrib.get("SystemTime") or (child.text or "").strip() or None
        elif include_provider and name == "Provider":
            parsed["Provider"] = child.attrib.get("Name") or (child.text or "").strip() or None
        elif name in ("EventID", "EventRecordID", "Computer", "Channel", "Level"):
            parsed[name] = (child.text or "").strip() or None

    if not parsed.get("EventID"):
        return False, None, f"{source_label} XML missing required 'System.EventID' element"

    if event_data_el is not None:
        for data_el in event_data_el:
            if _strip_xml_ns(data_el.tag) == "Data":
                key = data_el.attrib.get("Name")
                if key:
                    parsed["EventData"][key] = data_el.text if data_el.text is not None else ""

    return True, parsed, None


def _parse_sysmon_xml(raw_payload: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    return _parse_windows_event_xml_structure(raw_payload, source_label="Sysmon")


def _parse_windows_event_log_xml(
    raw_payload: str,
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    ok, parsed, err = _parse_windows_event_xml_structure(
        raw_payload, source_label="Windows EventLog", include_provider=True
    )
    if not ok or parsed is None:
        return False, None, err

    event_id_raw = str(parsed.get("EventID") or "").strip()
    if (
        not re.fullmatch(r"\d+", event_id_raw)
        or len(event_id_raw) > 10
        or int(event_id_raw) <= 0
    ):
        return (
            False,
            None,
            "Windows EventLog XML missing valid positive integer 'System.EventID'",
        )

    if event_id_raw not in SUPPORTED_WINDOWS_AUTH_EVENT_IDS:
        return (
            False,
            None,
            f"Unsupported Windows EventLog EventID '{event_id_raw}'; supported auth EventIDs: 4624, 4625, 4634, 4648, 4768, 4769, 4776",
        )

    if not parsed.get("TimeCreated"):
        return (
            False,
            None,
            "Windows EventLog XML missing required 'System.TimeCreated/@SystemTime' attribute",
        )

    if not parsed.get("Computer"):
        return (
            False,
            None,
            "Windows EventLog XML missing required 'System.Computer' element",
        )

    parsed["EventID"] = event_id_raw
    parsed["auth_format"] = "windows_event_log_xml"
    return True, parsed, None


def _parse_pam_auth_message(
    message: str,
    parsed: Dict[str, Any],
    *,
    expected_service: Optional[str] = None,
) -> Optional[Tuple[bool, Optional[Dict[str, Any]], Optional[str]]]:
    """Parse common pam_unix(<service>:session|auth) messages across sshd, sudo, su."""
    if (m := _PAM_SESSION_OPENED_RE.match(message)):
        svc = m.group("service").lower()
        if expected_service is not None and svc != expected_service:
            return None
        target_user = m.group("user")
        by_user = m.group("by_user")
        actor_user = by_user if by_user else target_user
        parsed.update(
            {
                "action": "session_opened",
                "outcome": "success",
                "auth_method": "pam_session",
                "user": actor_user,
            }
        )
        if expected_service != "sshd" and target_user:
            parsed["target_user"] = target_user
        return True, parsed, None

    if (m := _PAM_SESSION_CLOSED_RE.match(message)):
        svc = m.group("service").lower()
        if expected_service is not None and svc != expected_service:
            return None
        target_user = m.group("user")
        parsed.update(
            {
                "action": "session_closed",
                "outcome": "logoff",
                "auth_method": "pam_session",
                "user": target_user,
            }
        )
        if expected_service != "sshd" and target_user:
            parsed["target_user"] = target_user
        return True, parsed, None

    if (m := _PAM_AUTH_FAILURE_RE.match(message)):
        svc = m.group("service").lower()
        if expected_service is not None and svc != expected_service:
            return None
        rhost_m = _PAM_RHOST_RE.search(message)
        user_m = _PAM_USER_RE.search(message)
        ruser_m = _PAM_RUSER_RE.search(message)
        logname_m = _PAM_LOGNAME_RE.search(message)
        tty_m = _PAM_TTY_RE.search(message)
        source_ip = rhost_m.group("source_ip") if rhost_m else None
        target_user = user_m.group("user") if user_m else None
        actor_user = (
            (ruser_m.group("ruser") if ruser_m else None)
            or (logname_m.group("logname") if logname_m else None)
            or target_user
        )
        if not source_ip and not actor_user:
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
                "user": actor_user,
                "source_ip": source_ip,
            }
        )
        if expected_service != "sshd":
            if target_user:
                parsed["target_user"] = target_user
            if tty_m:
                parsed["tty"] = tty_m.group("tty")
        return True, parsed, None

    return None


def _parse_sudo_message(
    message: str, parsed: Dict[str, Any]
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    if (pam_res := _parse_pam_auth_message(message, parsed, expected_service="sudo")) is not None:
        return pam_res

    base_m = _SUDO_BASE_RE.match(message)
    if not base_m:
        return False, None, "Unsupported or ambiguous sudo auth syslog message"

    actor = base_m.group("user").strip()
    body = base_m.group("body").strip()
    if not actor or not body:
        return False, None, "Unsupported or ambiguous sudo auth syslog message"

    command: Optional[str] = None
    cmd_m = _SUDO_COMMAND_SPLIT_RE.search(body)
    if cmd_m:
        command = cmd_m.group("command").strip() or None
        head_part = body[: cmd_m.start()].strip()
    else:
        head_part = body

    segments = [seg.strip() for seg in head_part.split(";") if seg.strip()]
    if not segments and command is None:
        return False, None, "Unsupported or ambiguous sudo auth syslog message"

    attrs: Dict[str, str] = {}
    failure_reason: Optional[str] = None
    for seg in segments:
        kv_m = _SUDO_KV_RE.match(seg)
        if kv_m:
            k_upper = kv_m.group("key").upper()
            v_str = kv_m.group("val").strip()
            if k_upper not in _SUDO_KNOWN_KEYS:
                return False, None, "Unsupported or ambiguous sudo auth syslog message"
            if v_str:
                attrs[k_upper] = v_str
        elif _SUDO_FAILURE_PHRASE_RE.match(seg):
            failure_reason = seg
        else:
            return False, None, "Unsupported or ambiguous sudo auth syslog message"

    target_user = attrs.get("USER")
    tty_val = attrs.get("TTY")
    working_dir = attrs.get("PWD") or attrs.get("CWD")

    if failure_reason is not None:
        parsed.update(
            {
                "action": "sudo_failure",
                "outcome": "failure",
                "auth_method": "sudo",
                "user": actor,
                "target_user": target_user,
                "tty": tty_val,
                "working_directory": working_dir,
                "command": command,
                "failure_reason": failure_reason,
                "message": message,
            }
        )
        return True, parsed, None

    if not target_user or not command:
        return (
            False,
            None,
            "Incomplete sudo auth syslog record; expected USER and COMMAND attributes",
        )

    parsed.update(
        {
            "action": "sudo_command",
            "outcome": "success",
            "auth_method": "sudo",
            "user": actor,
            "target_user": target_user,
            "tty": tty_val,
            "working_directory": working_dir,
            "command": command,
            "message": message,
        }
    )
    return True, parsed, None


def _parse_su_message(
    message: str, program_lower: str, parsed: Dict[str, Any]
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    if (pam_res := _parse_pam_auth_message(message, parsed, expected_service=program_lower)) is not None:
        return pam_res

    if (m := _SU_LEGACY_SUCCESS_RE.match(message)):
        parsed.update(
            {
                "action": "su_success",
                "outcome": "success",
                "auth_method": "su",
                "user": m.group("user"),
                "target_user": m.group("target"),
                "message": message,
            }
        )
        return True, parsed, None

    if (m := _SU_LEGACY_FAILED_RE.match(message)):
        parsed.update(
            {
                "action": "su_failure",
                "outcome": "failure",
                "auth_method": "su",
                "user": m.group("user"),
                "target_user": m.group("target"),
                "message": message,
            }
        )
        return True, parsed, None

    if (m := _SU_SESSION_RE.match(message)):
        is_failed = bool(m.group("failed"))
        parsed.update(
            {
                "action": "su_failure" if is_failed else "su_success",
                "outcome": "failure" if is_failed else "success",
                "auth_method": "su",
                "user": m.group("user"),
                "target_user": m.group("target"),
                "tty": m.group("tty"),
                "message": message,
            }
        )
        return True, parsed, None

    return False, None, "Unsupported or ambiguous su auth syslog message"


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
            "Malformed Linux auth syslog header; expected '<ISO8601_TZ_TIMESTAMP> <host> <program>[pid]: <message>'",
        )

    program = header_match.group("program")
    program_lower = program.lower()
    if program_lower not in ("sshd", "sudo", "su", "su-l"):
        return (
            False,
            None,
            "Unsupported auth syslog program; supported programs: sshd, sudo, su, su-l",
        )

    ts_raw = header_match.group("timestamp")
    host_raw = header_match.group("host")
    pid_raw = header_match.group("pid")
    msgid_raw = header_match.group("msgid")
    message = header_match.group("message").strip()

    auth_format = (
        "linux_sshd_syslog"
        if program_lower == "sshd"
        else ("linux_sudo_syslog" if program_lower == "sudo" else "linux_su_syslog")
    )
    parsed: Dict[str, Any] = {
        "auth_format": auth_format,
        "timestamp": ts_raw,
        "host": None if host_raw == "-" else host_raw,
        "program": program_lower,
        "pid": pid_raw,
        "source_event_id": None if msgid_raw in (None, "", "-") else msgid_raw,
        "protocol": "ssh" if program_lower == "sshd" else None,
        "auth_method": None,
        "user": None,
        "source_ip": None,
        "source_port": None,
        "invalid_user": False,
    }

    if program_lower == "sudo":
        return _parse_sudo_message(message, parsed)
    if program_lower in ("su", "su-l"):
        return _parse_su_message(message, program_lower, parsed)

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

    if (pam_res := _parse_pam_auth_message(message, parsed, expected_service="sshd")) is not None:
        return pam_res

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
            return _parse_zeek_payload(raw_payload)
        if source_type == "windows_event_log":
            return _parse_windows_event_log_xml(raw_payload)
        return _parse_auth_syslog(raw_payload)
