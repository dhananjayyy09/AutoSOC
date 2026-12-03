"""
AutoSOC - Deterministic Security Event Source Parser (Day 7 + Day 23 Auth + Day 24 conn.log + Day 25 dns.log)

Implements SourceParserProtocol for explicitly supported telemetry formats:
- suricata (EVE JSON)
- sysmon (Windows Event XML)
- zeek (Zeek JSON objects and bounded Zeek conn.log / dns.log TSV)
- auth (Strict ISO-8601/timezone-offset Linux sshd/PAM syslog)

Stateless, deterministic, no LLM usage, no network/DB calls, and sanitized errors.
"""

import math
import re
from typing import Any, Dict, List, Optional, Tuple
import xml.etree.ElementTree as ET

from app.events.validation import parse_bounded_json_dict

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
        "server_name",
        "cipher",
        "fuid",
        "mime_type",
        "note",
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
        "fuid",
        "mime_type",
        "note",
    }
)
_ZEEK_OTHER_UNSUPPORTED_FIELDS = frozenset(
    {"method", "uri", "status_code", "server_name", "cipher", "fuid", "mime_type", "note"}
)
_ZEEK_BOOL_FIELDS = frozenset({"local_orig", "local_resp", "AA", "TC", "RD", "RA", "rejected"})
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
    }
)
_ZEEK_FLOAT_NONNEG_FIELDS = frozenset({"duration", "rtt"})
_ZEEK_COLLECTION_DEFAULT_INNER_TYPES: Dict[str, str] = {
    "tunnel_parents": "string",
    "answers": "string",
    "TTLs": "interval",
}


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

    return True, raw_items, None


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

    if field_name in ("id.orig_p", "id.resp_p") or declared_type == "port":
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

    return True, raw_val, None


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
            "Unsupported Zeek TSV log type; Day 25 TSV parser supports conn.log and dns.log only",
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
    if declared_path is not None:
        return (
            False,
            None,
            "Unsupported Zeek TSV log type; Day 25 TSV parser supports conn.log and dns.log only",
        )

    if field_set & _ZEEK_OTHER_UNSUPPORTED_FIELDS:
        return (
            False,
            None,
            "Unsupported Zeek TSV log type; Day 25 TSV parser supports conn.log and dns.log only",
        )
    if (field_set & _ZEEK_DNS_DISTINGUISHING_FIELDS) and not (field_set & _ZEEK_NON_DNS_FIELDS):
        return _parse_zeek_tsv_dns(raw_payload, header_data=header_data)
    if field_set & _ZEEK_CONN_CONTEXT_FIELDS:
        return _parse_zeek_tsv_conn(raw_payload, header_data=header_data)

    return (
        False,
        None,
        "Unsupported Zeek TSV log type; Day 25 TSV parser supports conn.log and dns.log only",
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
            return _parse_zeek_payload(raw_payload)
        return _parse_auth_syslog(raw_payload)
