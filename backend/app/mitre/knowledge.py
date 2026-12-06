"""
AutoSOC Phase 3 Day 51 — MITRE ATT&CK Enterprise Knowledge Base & STIX 2.1 Validator

Provides:
  1. Authoritative offline deterministic Enterprise ATT&CK fixture corpus covering
     all 14 Enterprise tactics, parent techniques, and all 45+ techniques/sub-techniques
     referenced by AutoSOC's loaded Sigma rule catalog.
  2. Bounded STIX 2.1 JSON bundle parser & normalized JSON record ingester with
     strict quarantine for malformed/invalid objects (`quarantined_records`).
  3. Parent-subtechnique & tactic invariant enforcement, duplicate ID reconciliation,
     and strict ATT&CK ID verification (`REQ-OUTPUT-004` anti-hallucination guard).
  4. Canonical deterministic JSON export, Shreyash UI `MitreTechniqueDisplayDTO`,
     and DJ Qdrant `MitreKnowledgeChunkContract` projections.

Zero live external network downloads are performed by default; offline curated
fixtures operate hermetically without internet access.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union

from app.events.schemas import PYDANTIC_V2, BaseModel, Field
from app.events.validation import has_unsafe_control_chars
from app.mitre.contracts import (
    DEFAULT_MITRE_SOURCE_VERSION,
    MAX_MITRE_DESCRIPTION_LENGTH,
    MAX_MITRE_NAME_LENGTH,
    MITRE_ENTERPRISE_TACTICS,
    MitreExternalReferenceDTO,
    MitreKnowledgeChunkContract,
    MitreRelatedIOCDTO,
    MitreTacticDisplayDTO,
    MitreTacticRecord,
    MitreTechniqueDisplayDTO,
    MitreTechniqueRecord,
    build_mitre_record_from_raw,
    default_mitre_external_reference,
    normalize_mitre_tactic_id,
    normalize_mitre_technique_id,
    split_mitre_technique_id,
)
from app.core.threat_sanitization import (
    UntrustedTextFlags,
    sanitize_untrusted_threat_text,
    utc_now_canonical_iso,
)

if PYDANTIC_V2:
    from pydantic import ConfigDict

MAX_MITRE_BUNDLE_BYTES = 10 * 1024 * 1024  # 10 MiB hard ceiling for local STIX bundle JSON
MAX_MITRE_STIX_OBJECTS = 20_000
MAX_MITRE_BATCH_RECORDS = 5_000
MAX_MITRE_LIST_LIMIT = 500
DEFAULT_FIXTURE_INGESTED_AT = "2026-12-06T00:00:00.000Z"

# ---------------------------------------------------------------------------
# Authoritative Enterprise Tactic Descriptions (All 14 Enterprise Tactics)
# ---------------------------------------------------------------------------

_TACTIC_DESCRIPTIONS: Dict[str, str] = {
    "TA0043": "Gathering information adversaries can use to plan future operations against target infrastructure and personnel.",
    "TA0042": "Establishing, purchasing, compromising, or staging infrastructure, accounts, and capabilities for targeting.",
    "TA0001": "Techniques using various entry vectors such as spearphishing or exploiting public-facing services to gain an initial foothold.",
    "TA0002": "Techniques that result in adversary-controlled code running on local or remote systems.",
    "TA0003": "Techniques adversaries use to keep access across restarts, changed credentials, or system interruptions.",
    "TA0004": "Techniques adversaries use to gain higher-level permissions on a system or network.",
    "TA0005": "Techniques adversaries use to avoid detection throughout their compromise.",
    "TA0006": "Techniques for stealing credentials like account names, passwords, tokens, and hashes.",
    "TA0007": "Techniques adversaries use to gain knowledge about the system and internal network.",
    "TA0008": "Techniques adversaries use to enter and control remote systems on a network.",
    "TA0009": "Techniques adversaries use to gather data of interest prior to exfiltration.",
    "TA0011": "Techniques adversaries use to communicate with systems under their control within a victim network.",
    "TA0010": "Techniques adversaries use to steal data from the target network.",
    "TA0040": "Techniques adversaries use to disrupt availability or compromise integrity by manipulating business and operational processes.",
}


def build_default_tactic_fixtures(
    source_version: str = DEFAULT_MITRE_SOURCE_VERSION,
) -> Dict[str, MitreTacticRecord]:
    """Build canonical Enterprise ATT&CK tactic definitions for all 14 Enterprise tactics."""
    tactics: Dict[str, MitreTacticRecord] = {}
    for tactic_id, (shortname, name) in MITRE_ENTERPRISE_TACTICS.items():
        tactics[tactic_id] = MitreTacticRecord(
            tactic_id=tactic_id,
            shortname=shortname,
            name=name,
            description=_TACTIC_DESCRIPTIONS[tactic_id],
            external_reference=f"https://attack.mitre.org/tactics/{tactic_id}/",
            source_version=source_version,
        )
    return tactics


# ---------------------------------------------------------------------------
# Curated Deterministic Enterprise Technique Corpus (Covers all 45 Sigma Rule
# IDs + Parent Techniques + Core ATT&CK Hunt Techniques)
# ---------------------------------------------------------------------------

DEFAULT_MITRE_TECHNIQUE_FIXTURES: Tuple[Dict[str, Any], ...] = (
    # Credential Access — T1003 & Sub-techniques
    {
        "technique_id": "T1003",
        "name": "OS Credential Dumping",
        "tactics": ["TA0006"],
        "description": "Adversaries may attempt to dump credentials to obtain account login and credential material from the operating system and software.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["command:command_execution", "process:os_api_execution", "process:process_access"],
    },
    {
        "technique_id": "T1003.001",
        "name": "LSASS Memory",
        "tactics": ["TA0006"],
        "description": "Adversaries may attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS).",
        "platforms": ["windows"],
        "data_sources": ["process:process_access", "process:process_creation"],
    },
    {
        "technique_id": "T1003.002",
        "name": "Security Account Manager",
        "tactics": ["TA0006"],
        "description": "Adversaries may attempt to extract credential material from the Security Account Manager (SAM) database either in-memory or from the Windows Registry.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "windows_registry:windows_registry_key_access"],
    },
    {
        "technique_id": "T1003.003",
        "name": "NTDS",
        "tactics": ["TA0006"],
        "description": "Adversaries may attempt to access or create a copy of the Active Directory domain database in order to steal credential information.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "file:file_creation", "process:process_creation"],
    },
    {
        "technique_id": "T1003.004",
        "name": "LSA Secrets",
        "tactics": ["TA0006"],
        "description": "Adversaries may attempt to access LSA Secrets, which contain local and domain service account credentials stored in the registry.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "windows_registry:windows_registry_key_access"],
    },
    {
        "technique_id": "T1003.006",
        "name": "DCSync",
        "tactics": ["TA0006"],
        "description": "Adversaries may attempt to access credentials by abusing Active Directory replication protocols to request password data from a Domain Controller.",
        "platforms": ["windows"],
        "data_sources": ["active_directory:active_directory_object_access", "network_traffic:network_traffic_content"],
    },
    # Lateral Movement — T1021 & Sub-technique
    {
        "technique_id": "T1021",
        "name": "Remote Services",
        "tactics": ["TA0008"],
        "description": "Adversaries may use Valid Accounts to log into a service specifically designed to accept remote connections, such as SSH, SMB, or RDP.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["logon_session:logon_session_creation", "network_traffic:network_connection_creation"],
    },
    {
        "technique_id": "T1021.001",
        "name": "Remote Desktop Protocol",
        "tactics": ["TA0008"],
        "description": "Adversaries may use Valid Accounts to log into a computer using the Remote Desktop Protocol (RDP) to interact with remote systems.",
        "platforms": ["windows"],
        "data_sources": ["logon_session:logon_session_creation", "network_traffic:network_connection_creation"],
    },
    # Discovery & Exfiltration baseline coverage
    {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactics": ["TA0007"],
        "description": "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure.",
        "platforms": ["linux", "macos", "network", "windows"],
        "data_sources": ["command:command_execution", "network_traffic:network_traffic_flow"],
    },
    {
        "technique_id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactics": ["TA0010"],
        "description": "Adversaries may steal data by exfiltrating it over a different protocol than that of the existing command and control channel.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["command:command_execution", "network_traffic:network_traffic_content"],
    },
    # Execution / Persistence — T1053 & T1053.005
    {
        "technique_id": "T1053",
        "name": "Scheduled Task/Job",
        "tactics": ["TA0002", "TA0003", "TA0004"],
        "description": "Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code.",
        "platforms": ["containers", "linux", "macos", "windows"],
        "data_sources": ["scheduled_job:scheduled_job_creation", "process:process_creation"],
    },
    {
        "technique_id": "T1053.005",
        "name": "Scheduled Task",
        "tactics": ["TA0002", "TA0003", "TA0004"],
        "description": "Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code.",
        "platforms": ["windows"],
        "data_sources": ["scheduled_job:scheduled_job_creation", "command:command_execution"],
    },
    # Defense Evasion / Privilege Escalation — T1055 & Sub-techniques
    {
        "technique_id": "T1055",
        "name": "Process Injection",
        "tactics": ["TA0004", "TA0005"],
        "description": "Adversaries may inject code into processes in order to evade process-based defenses as well as possibly elevate privileges.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["process:os_api_execution", "process:process_access", "process:process_modification"],
    },
    {
        "technique_id": "T1055.001",
        "name": "Dynamic-link Library Injection",
        "tactics": ["TA0004", "TA0005"],
        "description": "Adversaries may inject dynamic-link libraries (DLLs) into processes in order to evade process-based defenses or elevate privileges.",
        "platforms": ["windows"],
        "data_sources": ["module:module_load", "process:os_api_execution", "process:process_access"],
    },
    {
        "technique_id": "T1055.002",
        "name": "Portable Executable Injection",
        "tactics": ["TA0004", "TA0005"],
        "description": "Adversaries may inject portable executables (PE) into processes to execute arbitrary code in the address space of a separate live process.",
        "platforms": ["windows"],
        "data_sources": ["process:os_api_execution", "process:process_modification"],
    },
    {
        "technique_id": "T1055.012",
        "name": "Process Hollowing",
        "tactics": ["TA0004", "TA0005"],
        "description": "Adversaries may inject malicious code into suspended and hollowed processes to evade process-based defenses.",
        "platforms": ["windows"],
        "data_sources": ["process:os_api_execution", "process:process_modification"],
    },
    # Execution — T1059 & Sub-techniques
    {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactics": ["TA0002"],
        "description": "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.",
        "platforms": ["linux", "macos", "network", "windows"],
        "data_sources": ["command:command_execution", "process:process_creation", "script:script_execution"],
    },
    {
        "technique_id": "T1059.001",
        "name": "PowerShell",
        "tactics": ["TA0002"],
        "description": "Adversaries may abuse PowerShell commands and scripts for execution, discovery, or payload staging.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "script:script_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1059.003",
        "name": "Windows Command Shell",
        "tactics": ["TA0002"],
        "description": "Adversaries may abuse the Windows command shell (cmd.exe) for execution of commands and scripts.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1059.005",
        "name": "Visual Basic",
        "tactics": ["TA0002"],
        "description": "Adversaries may abuse VB implementations and scripting hosts such as wscript/cscript for malicious execution.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "script:script_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1059.007",
        "name": "JavaScript",
        "tactics": ["TA0002"],
        "description": "Adversaries may abuse various implementations of JavaScript (including JScript and Node.js) for execution.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["command:command_execution", "script:script_execution", "process:process_creation"],
    },
    # Command and Control — T1071 & Sub-techniques
    {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactics": ["TA0011"],
        "description": "Adversaries may communicate using OSI application layer protocols to avoid detection or network filtering.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["network_traffic:network_traffic_content", "network_traffic:network_traffic_flow"],
    },
    {
        "technique_id": "T1071.001",
        "name": "Web Protocols",
        "tactics": ["TA0011"],
        "description": "Adversaries may communicate using HTTP/HTTPS application layer protocols to blend with expected web traffic.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["network_traffic:network_traffic_content", "network_traffic:network_traffic_flow"],
    },
    {
        "technique_id": "T1071.004",
        "name": "DNS",
        "tactics": ["TA0011"],
        "description": "Adversaries may communicate using the Domain Name System (DNS) application layer protocol to avoid detection.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["network_traffic:network_traffic_content", "network_traffic:network_traffic_flow"],
    },
    # Valid Accounts & Discovery
    {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactics": ["TA0001", "TA0003", "TA0004", "TA0005"],
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.",
        "platforms": ["containers", "iaas", "linux", "macos", "saas", "windows"],
        "data_sources": ["logon_session:logon_session_creation", "logon_session:logon_session_metadata"],
    },
    {
        "technique_id": "T1082",
        "name": "System Information Discovery",
        "tactics": ["TA0007"],
        "description": "An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, and architecture.",
        "platforms": ["iaas", "linux", "macos", "windows"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    # Ingress Tool Transfer
    {
        "technique_id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactics": ["TA0011"],
        "description": "Adversaries may transfer tools or other files from an external system into a compromised environment.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["file:file_creation", "network_traffic:network_traffic_content"],
    },
    # Brute Force — T1110 & T1110.001
    {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["TA0006"],
        "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or password hashes are obtained.",
        "platforms": ["containers", "iaas", "linux", "macos", "saas", "windows"],
        "data_sources": ["application_log:application_log_content", "user_account:user_account_authentication"],
    },
    {
        "technique_id": "T1110.001",
        "name": "Password Guessing",
        "tactics": ["TA0006"],
        "description": "Adversaries with no prior knowledge of legitimate credentials within the system may guess passwords to attempt access to accounts.",
        "platforms": ["containers", "iaas", "linux", "macos", "saas", "windows"],
        "data_sources": ["application_log:application_log_content", "user_account:user_account_authentication"],
    },
    # Initial Access — T1133, T1190
    {
        "technique_id": "T1133",
        "name": "External Remote Services",
        "tactics": ["TA0001", "TA0003"],
        "description": "Adversaries may leverage external-facing remote services such as VPNs or SSH gateways to initially access and persist within a network.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["logon_session:logon_session_creation", "network_traffic:network_connection_creation"],
    },
    {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactics": ["TA0001"],
        "description": "Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network.",
        "platforms": ["containers", "iaas", "linux", "macos", "windows"],
        "data_sources": ["application_log:application_log_content", "network_traffic:network_traffic_content"],
    },
    # Execution — T1204 & Sub-technique
    {
        "technique_id": "T1204",
        "name": "User Execution",
        "tactics": ["TA0002"],
        "description": "An adversary may rely upon specific actions by a user in order to gain execution.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1204.002",
        "name": "Malicious File",
        "tactics": ["TA0002"],
        "description": "An adversary may rely upon a user opening a malicious file in order to gain execution.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["file:file_creation", "process:process_creation"],
    },
    # Defense Evasion — T1218 & Sub-techniques
    {
        "technique_id": "T1218",
        "name": "System Binary Proxy Execution",
        "tactics": ["TA0005"],
        "description": "Adversaries may bypass process and/or signature defenses by proxying execution of malicious content with signed or otherwise trusted utilities.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1218.001",
        "name": "Compiled HTML File",
        "tactics": ["TA0005"],
        "description": "Adversaries may abuse Compiled HTML files (.chm) and hh.exe to conceal malicious code and proxy execution.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "file:file_creation", "process:process_creation"],
    },
    {
        "technique_id": "T1218.003",
        "name": "CMSTP",
        "tactics": ["TA0005"],
        "description": "Adversaries may abuse CMSTP (Connection Manager Profile Installer) to proxy execution of malicious code.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1218.004",
        "name": "InstallUtil",
        "tactics": ["TA0005"],
        "description": "Adversaries may use InstallUtil.exe to proxy execution of code through a trusted Windows .NET utility.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1218.007",
        "name": "Msiexec",
        "tactics": ["TA0005"],
        "description": "Adversaries may abuse msiexec.exe to proxy execution of malicious payloads via MSI packages or remote URLs.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1218.009",
        "name": "Regsvcs/Regasm",
        "tactics": ["TA0005"],
        "description": "Adversaries may use Regsvcs and Regasm to proxy execution of code through trusted signed Microsoft binaries.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1218.011",
        "name": "Rundll32",
        "tactics": ["TA0005"],
        "description": "Adversaries may abuse rundll32.exe to proxy execution of malicious code embedded in DLLs or scriptlets.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "module:module_load", "process:process_creation"],
    },
    # Impact — T1486
    {
        "technique_id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactics": ["TA0040"],
        "description": "Adversaries may encrypt data on target systems or on large numbers of systems in a network to interrupt availability.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["file:file_modification", "process:process_creation"],
    },
    # Persistence / PrivEsc — T1543, T1546, T1547, T1548 & Sub-techniques
    {
        "technique_id": "T1543",
        "name": "Create or Modify System Process",
        "tactics": ["TA0003", "TA0004"],
        "description": "Adversaries may create or modify system-level processes to repeatedly execute malicious payloads as part of persistence.",
        "platforms": ["containers", "linux", "macos", "windows"],
        "data_sources": ["service:service_creation", "service:service_modification"],
    },
    {
        "technique_id": "T1543.003",
        "name": "Windows Service",
        "tactics": ["TA0003", "TA0004"],
        "description": "Adversaries may create or modify Windows services to repeatedly execute malicious payloads as part of persistence.",
        "platforms": ["windows"],
        "data_sources": ["service:service_creation", "windows_registry:windows_registry_key_modification"],
    },
    {
        "technique_id": "T1546",
        "name": "Event Triggered Execution",
        "tactics": ["TA0003", "TA0004"],
        "description": "Adversaries may establish persistence and/or elevate privileges using system mechanisms that trigger execution based on specific events.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["process:process_creation", "windows_registry:windows_registry_key_modification"],
    },
    {
        "technique_id": "T1546.003",
        "name": "Windows Management Instrumentation Event Subscription",
        "tactics": ["TA0003", "TA0004"],
        "description": "Adversaries may establish persistence and elevate privileges by executing malicious content triggered by a WMI event subscription.",
        "platforms": ["windows"],
        "data_sources": ["wmi:wmi_creation", "process:process_creation"],
    },
    {
        "technique_id": "T1546.012",
        "name": "Image File Execution Options Injection",
        "tactics": ["TA0003", "TA0004"],
        "description": "Adversaries may establish persistence and/or elevate privileges by executing malicious content triggered by Image File Execution Options debuggers.",
        "platforms": ["windows"],
        "data_sources": ["process:process_creation", "windows_registry:windows_registry_key_modification"],
    },
    {
        "technique_id": "T1546.015",
        "name": "Component Object Model Hijacking",
        "tactics": ["TA0003", "TA0004"],
        "description": "Adversaries may establish persistence and/or elevate privileges by hijacking COM registry references.",
        "platforms": ["windows"],
        "data_sources": ["module:module_load", "windows_registry:windows_registry_key_modification"],
    },
    {
        "technique_id": "T1547",
        "name": "Boot or Logon Autostart Execution",
        "tactics": ["TA0003", "TA0004"],
        "description": "Adversaries may configure system settings to automatically execute a program during system boot or logon.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["file:file_creation", "windows_registry:windows_registry_key_modification"],
    },
    {
        "technique_id": "T1547.001",
        "name": "Registry Run Keys / Startup Folder",
        "tactics": ["TA0003", "TA0004"],
        "description": "Adversaries may achieve persistence by adding a program to a startup folder or referencing it with a Registry run key.",
        "platforms": ["windows"],
        "data_sources": ["file:file_creation", "windows_registry:windows_registry_key_modification"],
    },
    {
        "technique_id": "T1547.004",
        "name": "Winlogon Helper DLL",
        "tactics": ["TA0003", "TA0004"],
        "description": "Adversaries may abuse features of Winlogon to execute DLLs and/or executables when a user logs in.",
        "platforms": ["windows"],
        "data_sources": ["windows_registry:windows_registry_key_modification", "process:process_creation"],
    },
    {
        "technique_id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactics": ["TA0004", "TA0005"],
        "description": "Adversaries may circumvent mechanisms designed to control elevate privileges to gain higher-level permissions.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    {
        "technique_id": "T1548.003",
        "name": "Sudo and Sudo Caching",
        "tactics": ["TA0004", "TA0005"],
        "description": "Adversaries may perform sudo caching and/or use the sudoers file to elevate privileges on Unix-like systems.",
        "platforms": ["linux", "macos"],
        "data_sources": ["command:command_execution", "process:process_creation"],
    },
    # Credential Access — T1555 & T1555.004
    {
        "technique_id": "T1555",
        "name": "Credentials from Password Stores",
        "tactics": ["TA0006"],
        "description": "Adversaries may search for common password storage locations to obtain user credentials.",
        "platforms": ["iaas", "linux", "macos", "saas", "windows"],
        "data_sources": ["file:file_access", "process:process_creation"],
    },
    {
        "technique_id": "T1555.004",
        "name": "Windows Credential Manager",
        "tactics": ["TA0006"],
        "description": "Adversaries may acquire credentials from the Windows Credential Manager using vaultcmd or native APIs.",
        "platforms": ["windows"],
        "data_sources": ["command:command_execution", "process:os_api_execution"],
    },
    # Defense Evasion — T1562 & T1562.001
    {
        "technique_id": "T1562",
        "name": "Impair Defenses",
        "tactics": ["TA0005"],
        "description": "Adversaries may maliciously modify components of a victim environment in order to hinder or disable defensive mechanisms.",
        "platforms": ["containers", "iaas", "linux", "macos", "saas", "windows"],
        "data_sources": ["process:process_creation", "service:service_modification"],
    },
    {
        "technique_id": "T1562.001",
        "name": "Disable or Modify Tools",
        "tactics": ["TA0005"],
        "description": "Adversaries may modify and/or disable security tools to avoid possible detection of their malware/tools and activities.",
        "platforms": ["containers", "iaas", "linux", "macos", "windows"],
        "data_sources": ["command:command_execution", "service:service_modification"],
    },
    # Initial Access — T1566 & Sub-techniques
    {
        "technique_id": "T1566",
        "name": "Phishing",
        "tactics": ["TA0001"],
        "description": "Adversaries may send phishing messages to gain access to victim systems via malicious attachments or links.",
        "platforms": ["linux", "macos", "saas", "windows"],
        "data_sources": ["application_log:application_log_content", "network_traffic:network_traffic_content"],
    },
    {
        "technique_id": "T1566.001",
        "name": "Spearphishing Attachment",
        "tactics": ["TA0001"],
        "description": "Adversaries may send spearphishing emails with a malicious attachment in an attempt to gain access to victim systems.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["file:file_creation", "network_traffic:network_traffic_content"],
    },
    {
        "technique_id": "T1566.002",
        "name": "Spearphishing Link",
        "tactics": ["TA0001"],
        "description": "Adversaries may send spearphishing emails with a malicious link in an attempt to gain access to victim systems.",
        "platforms": ["linux", "macos", "saas", "windows"],
        "data_sources": ["application_log:application_log_content", "network_traffic:network_traffic_content"],
    },
    # Command and Control — T1568 & Sub-technique, T1571, T1573 & Sub-technique
    {
        "technique_id": "T1568",
        "name": "Dynamic Resolution",
        "tactics": ["TA0011"],
        "description": "Adversaries may dynamically establish connections to command and control infrastructure to evade common detections.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["network_traffic:network_traffic_content", "network_traffic:network_traffic_flow"],
    },
    {
        "technique_id": "T1568.002",
        "name": "Domain Generation Algorithms",
        "tactics": ["TA0011"],
        "description": "Adversaries may make use of Domain Generation Algorithms (DGAs) to dynamically identify a destination domain for C2 traffic.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["network_traffic:network_traffic_content", "network_traffic:network_traffic_flow"],
    },
    {
        "technique_id": "T1571",
        "name": "Non-Standard Port",
        "tactics": ["TA0011"],
        "description": "Adversaries may communicate using a protocol and port pairing that are typically not associated to bypass filtering.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["network_traffic:network_connection_creation", "network_traffic:network_traffic_flow"],
    },
    {
        "technique_id": "T1573",
        "name": "Encrypted Channel",
        "tactics": ["TA0011"],
        "description": "Adversaries may employ a known encryption algorithm to conceal command and control traffic rather than relying on inherent protections.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["network_traffic:network_traffic_content", "network_traffic:network_traffic_flow"],
    },
    {
        "technique_id": "T1573.002",
        "name": "Asymmetric Cryptography",
        "tactics": ["TA0011"],
        "description": "Adversaries may employ a known asymmetric encryption algorithm to conceal command and control traffic.",
        "platforms": ["linux", "macos", "windows"],
        "data_sources": ["network_traffic:network_traffic_content", "network_traffic:network_traffic_flow"],
    },
)


# ---------------------------------------------------------------------------
# Report & Validation Contracts
# ---------------------------------------------------------------------------


class MitreQuarantinedRecord(BaseModel):
    """Structured record of an invalid/malformed MITRE record isolated into quarantine."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    record_index: int
    external_id: Optional[str] = None
    stix_id: Optional[str] = None
    reason: str


class MitreIngestionReport(BaseModel):
    """Deterministic summary of a MITRE ATT&CK bundle or record batch ingestion."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str
    source_version: str
    total_processed: int = 0
    tactics_ingested: int = 0
    techniques_added: int = 0
    techniques_updated: int = 0
    ignored_objects: int = 0
    quarantined_count: int = 0
    quarantined_records: List[MitreQuarantinedRecord] = Field(default_factory=list)


class MitreValidationResult(BaseModel):
    """Verification outcome for ATT&CK technique IDs (REQ-OUTPUT-004 compliance)."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    is_valid: bool
    valid_technique_ids: List[str] = Field(default_factory=list)
    unknown_technique_ids: List[str] = Field(default_factory=list)
    malformed_technique_ids: List[str] = Field(default_factory=list)
    deprecated_technique_ids: List[str] = Field(default_factory=list)
    revoked_technique_ids: List[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Helper Converters
# ---------------------------------------------------------------------------


def _extract_mitre_attack_ext_ref(stix_obj: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Extract canonical ATT&CK `external_id` and `url` from STIX `external_references`."""
    ext_refs = stix_obj.get("external_references")
    if not isinstance(ext_refs, list):
        return None, None
    for ref in ext_refs:
        if not isinstance(ref, dict):
            continue
        source_name = str(ref.get("source_name") or "").strip().lower()
        if source_name in ("mitre-attack", "mitre-enterprise-attack"):
            ext_id = ref.get("external_id")
            url = ref.get("url")
            return (
                str(ext_id).strip() if isinstance(ext_id, str) and ext_id.strip() else None,
                str(url).strip() if isinstance(url, str) and url.strip() else None,
            )
    return None, None


def _safe_stix_tags(raw_items: Any, *, max_items: int) -> List[str]:
    """Filter STIX tag/data-source values into bounded lowercase tokens."""
    if not isinstance(raw_items, list):
        return []
    out: List[str] = []
    for item in raw_items[:max_items]:
        if isinstance(item, str) and item.strip() and not has_unsafe_control_chars(item):
            out.append(item.strip()[:64])
    return out


# ---------------------------------------------------------------------------
# Authoritative MITRE ATT&CK Knowledge Base Service
# ---------------------------------------------------------------------------


class MitreAttackKnowledgeBase:
    """
    Deterministic in-memory Enterprise MITRE ATT&CK knowledge catalog supporting:
      - Offline curated baseline fixtures (zero network dependency)
      - Bounded STIX 2.1 Enterprise bundle parsing
      - Record quarantine on malformed/unknown/inconsistent objects
      - Duplicate ID reconciliation and IOC linkage
      - REQ-OUTPUT-004 ATT&CK ID validation (rejects hallucinated IDs)
    """

    def __init__(
        self,
        *,
        load_defaults: bool = True,
        source_version: str = DEFAULT_MITRE_SOURCE_VERSION,
    ) -> None:
        self.source_version = source_version
        self._tactics: Dict[str, MitreTacticRecord] = build_default_tactic_fixtures(
            source_version=source_version
        )
        self._techniques: Dict[str, MitreTechniqueRecord] = {}
        self.quarantined_records: List[MitreQuarantinedRecord] = []

        if load_defaults:
            self.ingest_records(
                DEFAULT_MITRE_TECHNIQUE_FIXTURES,
                source_id="mitre_attack_enterprise_stix",
                source_name="MITRE ATT&CK Enterprise",
                source_version=source_version,
                ingested_at=DEFAULT_FIXTURE_INGESTED_AT,
                strict_parent_check=True,
            )

    @property
    def tactics(self) -> Dict[str, MitreTacticRecord]:
        return dict(self._tactics)

    @property
    def techniques(self) -> Dict[str, MitreTechniqueRecord]:
        return dict(self._techniques)

    @property
    def known_technique_ids(self) -> FrozenSet[str]:
        return frozenset(self._techniques.keys())

    @property
    def active_technique_ids(self) -> FrozenSet[str]:
        return frozenset(
            tid
            for tid, rec in self._techniques.items()
            if not rec.revoked and not rec.deprecated
        )

    def get_tactic(self, tactic_id: str) -> Optional[MitreTacticRecord]:
        try:
            canon = normalize_mitre_tactic_id(tactic_id)
        except ValueError:
            return None
        return self._tactics.get(canon)

    def get_technique(
        self,
        technique_id: str,
        *,
        include_deprecated: bool = True,
        include_revoked: bool = True,
    ) -> Optional[MitreTechniqueRecord]:
        try:
            canon = normalize_mitre_technique_id(technique_id)
        except ValueError:
            return None
        rec = self._techniques.get(canon)
        if rec is None:
            return None
        if not include_deprecated and rec.deprecated:
            return None
        if not include_revoked and rec.revoked:
            return None
        return rec

    def get_subtechniques(
        self,
        parent_technique_id: str,
        *,
        include_deprecated: bool = False,
        include_revoked: bool = False,
    ) -> List[MitreTechniqueRecord]:
        try:
            canon_parent, _ = split_mitre_technique_id(parent_technique_id)
        except ValueError:
            return []
        matches = [
            rec
            for rec in self._techniques.values()
            if rec.is_subtechnique
            and rec.parent_technique_id == canon_parent
            and (include_deprecated or not rec.deprecated)
            and (include_revoked or not rec.revoked)
        ]
        matches.sort(key=lambda r: r.technique_id)
        return matches

    def list_techniques(
        self,
        *,
        tactic_id: Optional[str] = None,
        parent_technique_id: Optional[str] = None,
        include_deprecated: bool = False,
        include_revoked: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> List[MitreTechniqueRecord]:
        bounded_limit = max(1, min(int(limit), MAX_MITRE_LIST_LIMIT))
        bounded_offset = max(0, int(offset))

        norm_tactic: Optional[str] = None
        if tactic_id is not None:
            norm_tactic = normalize_mitre_tactic_id(tactic_id)

        norm_parent: Optional[str] = None
        if parent_technique_id is not None:
            norm_parent, _ = split_mitre_technique_id(parent_technique_id)

        items = [
            rec
            for rec in self._techniques.values()
            if (include_deprecated or not rec.deprecated)
            and (include_revoked or not rec.revoked)
            and (norm_tactic is None or norm_tactic in rec.tactics)
            and (norm_parent is None or rec.parent_technique_id == norm_parent)
        ]
        items.sort(key=lambda r: r.technique_id)
        return items[bounded_offset : bounded_offset + bounded_limit]

    def ingest_records(
        self,
        raw_records: Sequence[Dict[str, Any]],
        *,
        source_id: str = "mitre_attack_enterprise_stix",
        source_name: str = "MITRE ATT&CK Enterprise",
        source_version: Optional[str] = None,
        ingested_at: Optional[str] = None,
        strict_parent_check: bool = True,
    ) -> MitreIngestionReport:
        """
        Validate, sanitize, deduplicate, and ingest a bounded batch of technique dictionaries.
        Malformed or inconsistent records are isolated into `quarantined_records`.
        """
        if not isinstance(raw_records, (list, tuple)):
            raise ValueError("MITRE records payload must be a sequence of objects")
        if len(raw_records) > MAX_MITRE_BATCH_RECORDS:
            raise ValueError(
                f"MITRE batch size {len(raw_records)} exceeds limit {MAX_MITRE_BATCH_RECORDS}"
            )

        effective_version = source_version or self.source_version
        effective_ingested_at = ingested_at or utc_now_canonical_iso()
        report = MitreIngestionReport(
            source_id=source_id,
            source_version=effective_version,
            total_processed=len(raw_records),
        )

        # Build valid records first so parent checks consider parents present in the same batch!
        parsed_valid: List[Tuple[int, MitreTechniqueRecord]] = []
        batch_parents: Set[str] = set()

        for idx, raw in enumerate(raw_records):
            raw_ext_id = raw.get("technique_id") if isinstance(raw, dict) else None
            try:
                rec = build_mitre_record_from_raw(
                    raw,
                    default_source_id=source_id,
                    default_source_name=source_name,
                    default_source_version=effective_version,
                    default_ingested_at=effective_ingested_at,
                )
                parsed_valid.append((idx, rec))
                if not rec.is_subtechnique:
                    batch_parents.add(rec.technique_id)
            except Exception as exc:
                qrec = MitreQuarantinedRecord(
                    record_index=idx,
                    external_id=str(raw_ext_id)[:32] if raw_ext_id is not None else None,
                    reason=str(exc)[:256],
                )
                self.quarantined_records.append(qrec)
                report.quarantined_records.append(qrec)
                report.quarantined_count += 1

        # Second pass: parent existence validation & deterministic merge
        for idx, rec in parsed_valid:
            if (
                strict_parent_check
                and rec.is_subtechnique
                and rec.parent_technique_id not in self._techniques
                and rec.parent_technique_id not in batch_parents
            ):
                qrec = MitreQuarantinedRecord(
                    record_index=idx,
                    external_id=rec.technique_id,
                    reason=(
                        f"Orphan sub-technique '{rec.technique_id}' references missing parent "
                        f"'{rec.parent_technique_id}'"
                    ),
                )
                self.quarantined_records.append(qrec)
                report.quarantined_records.append(qrec)
                report.quarantined_count += 1
                continue

            existed = rec.technique_id in self._techniques
            self._upsert_technique(rec)
            if existed:
                report.techniques_updated += 1
            else:
                report.techniques_added += 1

        return report

    def ingest_stix_bundle(
        self,
        bundle_payload: Union[Dict[str, Any], str, bytes],
        *,
        source_id: str = "mitre_attack_enterprise_stix",
        source_name: str = "MITRE ATT&CK Enterprise",
        source_version: Optional[str] = None,
        ingested_at: Optional[str] = None,
        strict_parent_check: bool = True,
    ) -> MitreIngestionReport:
        """
        Parse and validate an offline STIX 2.1 Enterprise JSON bundle safely within strict
        byte & object-count limits.
        """
        if isinstance(bundle_payload, bytes):
            if len(bundle_payload) > MAX_MITRE_BUNDLE_BYTES:
                raise ValueError("STIX 2.1 bundle exceeds MAX_MITRE_BUNDLE_BYTES limit")
            try:
                bundle = json.loads(bundle_payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"Invalid UTF-8/JSON in STIX 2.1 bundle: {exc}") from exc
        elif isinstance(bundle_payload, str):
            if len(bundle_payload.encode("utf-8")) > MAX_MITRE_BUNDLE_BYTES:
                raise ValueError("STIX 2.1 bundle exceeds MAX_MITRE_BUNDLE_BYTES limit")
            try:
                bundle = json.loads(bundle_payload)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Malformed JSON in STIX 2.1 bundle: {exc}") from exc
        elif isinstance(bundle_payload, dict):
            bundle = bundle_payload
        else:
            raise ValueError("STIX 2.1 bundle must be a dict, JSON string, or bytes")

        if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
            raise ValueError("STIX 2.1 payload missing top-level type='bundle'")
        objects = bundle.get("objects")
        if not isinstance(objects, list):
            raise ValueError("STIX 2.1 bundle missing 'objects' list")
        if len(objects) > MAX_MITRE_STIX_OBJECTS:
            raise ValueError(
                f"STIX 2.1 object count {len(objects)} exceeds limit {MAX_MITRE_STIX_OBJECTS}"
            )

        effective_version = source_version or str(
            bundle.get("spec_version") or self.source_version
        )
        effective_ingested_at = ingested_at or utc_now_canonical_iso()
        report = MitreIngestionReport(
            source_id=source_id,
            source_version=effective_version,
            total_processed=len(objects),
        )

        raw_techniques: List[Tuple[int, Optional[str], Dict[str, Any]]] = []

        for idx, obj in enumerate(objects):
            if not isinstance(obj, dict):
                qrec = MitreQuarantinedRecord(
                    record_index=idx,
                    reason="Non-object element inside STIX bundle objects array",
                )
                self.quarantined_records.append(qrec)
                report.quarantined_records.append(qrec)
                report.quarantined_count += 1
                continue

            obj_type = obj.get("type")
            stix_id = str(obj.get("id") or "")[:64] or None

            if obj_type == "x-mitre-tactic":
                ext_id, ext_url = _extract_mitre_attack_ext_ref(obj)
                shortname = obj.get("x_mitre_shortname")
                try:
                    tactic_id = normalize_mitre_tactic_id(ext_id or shortname)
                    clean_name, _ = sanitize_untrusted_threat_text(
                        obj.get("name"),
                        field_name="tactic.name",
                        max_length=128,
                    )
                    clean_desc, _ = sanitize_untrusted_threat_text(
                        obj.get("description") or _TACTIC_DESCRIPTIONS.get(tactic_id, ""),
                        field_name="tactic.description",
                        max_length=MAX_MITRE_DESCRIPTION_LENGTH,
                    )
                    canon_short, _canon_name = MITRE_ENTERPRISE_TACTICS[tactic_id]
                    self._tactics[tactic_id] = MitreTacticRecord(
                        tactic_id=tactic_id,
                        shortname=canon_short,
                        name=clean_name,
                        description=clean_desc,
                        external_reference=ext_url or f"https://attack.mitre.org/tactics/{tactic_id}/",
                        source_version=effective_version,
                    )
                    report.tactics_ingested += 1
                except Exception as exc:
                    qrec = MitreQuarantinedRecord(
                        record_index=idx,
                        external_id=str(ext_id)[:32] if ext_id else None,
                        stix_id=stix_id,
                        reason=f"Invalid STIX x-mitre-tactic: {exc}"[:256],
                    )
                    self.quarantined_records.append(qrec)
                    report.quarantined_records.append(qrec)
                    report.quarantined_count += 1
                continue

            if obj_type != "attack-pattern":
                report.ignored_objects += 1
                continue

            ext_id, ext_url = _extract_mitre_attack_ext_ref(obj)
            if not ext_id:
                qrec = MitreQuarantinedRecord(
                    record_index=idx,
                    stix_id=stix_id,
                    reason="STIX attack-pattern missing mitre-attack external_id",
                )
                self.quarantined_records.append(qrec)
                report.quarantined_records.append(qrec)
                report.quarantined_count += 1
                continue

            kill_chains = obj.get("kill_chain_phases") or []
            phase_tactics: List[str] = []
            if isinstance(kill_chains, list):
                for phase in kill_chains:
                    if not isinstance(phase, dict):
                        continue
                    kc_name = str(phase.get("kill_chain_name") or "").strip().lower()
                    if kc_name in ("mitre-attack", "mitre-enterprise-attack"):
                        p_name = phase.get("phase_name")
                        if isinstance(p_name, str) and p_name.strip():
                            phase_tactics.append(p_name.strip())

            raw_techniques.append(
                (
                    idx,
                    stix_id,
                    {
                        "technique_id": ext_id,
                        "tactics": phase_tactics,
                        "name": obj.get("name"),
                        "description": obj.get("description") or obj.get("name"),
                        "external_reference": ext_url,
                        "source_id": source_id,
                        "source_name": source_name,
                        "source_version": effective_version,
                        "ingested_at": effective_ingested_at,
                        "deprecated": bool(obj.get("x_mitre_deprecated", False)),
                        "revoked": bool(obj.get("revoked", False)),
                        "platforms": _safe_stix_tags(obj.get("x_mitre_platforms"), max_items=16),
                        "data_sources": _safe_stix_tags(obj.get("x_mitre_data_sources"), max_items=64),
                        "external_id": stix_id or ext_id,
                    },
                )
            )

        # Validate parsed attack-patterns with the same parent check & quarantine semantics
        parsed_valid: List[Tuple[int, Optional[str], MitreTechniqueRecord]] = []
        batch_parents: Set[str] = set()
        for orig_idx, stix_id, raw_rec in raw_techniques:
            try:
                rec = build_mitre_record_from_raw(
                    raw_rec,
                    default_source_id=source_id,
                    default_source_name=source_name,
                    default_source_version=effective_version,
                    default_ingested_at=effective_ingested_at,
                )
                parsed_valid.append((orig_idx, stix_id, rec))
                if not rec.is_subtechnique:
                    batch_parents.add(rec.technique_id)
            except Exception as exc:
                qrec = MitreQuarantinedRecord(
                    record_index=orig_idx,
                    external_id=str(raw_rec.get("technique_id"))[:32],
                    stix_id=stix_id,
                    reason=str(exc)[:256],
                )
                self.quarantined_records.append(qrec)
                report.quarantined_records.append(qrec)
                report.quarantined_count += 1

        for orig_idx, stix_id, rec in parsed_valid:
            if (
                strict_parent_check
                and rec.is_subtechnique
                and rec.parent_technique_id not in self._techniques
                and rec.parent_technique_id not in batch_parents
            ):
                qrec = MitreQuarantinedRecord(
                    record_index=orig_idx,
                    external_id=rec.technique_id,
                    stix_id=stix_id,
                    reason=(
                        f"Orphan STIX sub-technique '{rec.technique_id}' references missing parent "
                        f"'{rec.parent_technique_id}'"
                    ),
                )
                self.quarantined_records.append(qrec)
                report.quarantined_records.append(qrec)
                report.quarantined_count += 1
                continue

            existed = rec.technique_id in self._techniques
            self._upsert_technique(rec)
            if existed:
                report.techniques_updated += 1
            else:
                report.techniques_added += 1

        return report

    def _upsert_technique(self, incoming: MitreTechniqueRecord) -> MitreTechniqueRecord:
        """Deterministically reconcile duplicate/re-ingested MITRE technique records."""
        existing = self._techniques.get(incoming.technique_id)
        if existing is None:
            self._techniques[incoming.technique_id] = incoming
            return incoming

        merged_tactics = list(existing.tactics)
        for tid in incoming.tactics:
            if tid not in merged_tactics:
                merged_tactics.append(tid)
        merged_tactic_names = [MITRE_ENTERPRISE_TACTICS[t][1] for t in merged_tactics]

        merged_platforms = sorted(set(existing.platforms) | set(incoming.platforms))[:16]
        merged_sources = sorted(set(existing.data_sources) | set(incoming.data_sources))[:64]
        merged_iocs = sorted(set(existing.related_ioc_ids) | set(incoming.related_ioc_ids))[:256]
        merged_ti_refs = list(existing.related_ti_references)
        for ref in incoming.related_ti_references:
            if ref not in merged_ti_refs and len(merged_ti_refs) < 128:
                merged_ti_refs.append(ref)

        merged_flags = UntrustedTextFlags(
            is_untrusted_data=True,
            html_tags_stripped=(
                existing.untrusted_data_flags.html_tags_stripped
                or incoming.untrusted_data_flags.html_tags_stripped
            ),
            script_content_stripped=(
                existing.untrusted_data_flags.script_content_stripped
                or incoming.untrusted_data_flags.script_content_stripped
            ),
            control_chars_stripped=(
                existing.untrusted_data_flags.control_chars_stripped
                or incoming.untrusted_data_flags.control_chars_stripped
            ),
            secret_redacted=(
                existing.untrusted_data_flags.secret_redacted
                or incoming.untrusted_data_flags.secret_redacted
            ),
            prompt_injection_detected=(
                existing.untrusted_data_flags.prompt_injection_detected
                or incoming.untrusted_data_flags.prompt_injection_detected
            ),
            injection_indicators=sorted(
                set(existing.untrusted_data_flags.injection_indicators)
                | set(incoming.untrusted_data_flags.injection_indicators)
            ),
        )

        # Keep most recent/explicit authoritative description unless newly ingested is empty
        merged = MitreTechniqueRecord(
            technique_id=incoming.technique_id,
            parent_technique_id=incoming.parent_technique_id,
            subtechnique_id=incoming.subtechnique_id,
            is_subtechnique=incoming.is_subtechnique,
            tactics=merged_tactics,
            tactic_names=merged_tactic_names,
            name=incoming.name,
            description=incoming.description,
            external_reference=incoming.external_reference,
            source_version=incoming.source_version,
            deprecated=incoming.deprecated,
            revoked=incoming.revoked,
            platforms=merged_platforms,
            data_sources=merged_sources,
            related_ioc_ids=merged_iocs,
            related_ti_references=merged_ti_refs,
            provenance=incoming.provenance,
            untrusted_data_flags=merged_flags,
        )
        self._techniques[incoming.technique_id] = merged
        return merged

    def validate_technique_ids(
        self,
        candidate_ids: Iterable[Any],
        *,
        allow_deprecated: bool = True,
        allow_revoked: bool = False,
    ) -> MitreValidationResult:
        """
        Verify candidate ATT&CK IDs strictly against the loaded catalog (`REQ-OUTPUT-004`).
        Rejects malformed strings and unknown/hallucinated IDs such as `T9999`.
        """
        valid: List[str] = []
        unknown: List[str] = []
        malformed: List[str] = []
        deprecated: List[str] = []
        revoked: List[str] = []
        seen_valid: Set[str] = set()

        for raw in candidate_ids:
            try:
                canon = normalize_mitre_technique_id(raw)
            except ValueError:
                malformed.append(str(raw)[:48])
                continue

            rec = self._techniques.get(canon)
            if rec is None:
                if canon not in unknown:
                    unknown.append(canon)
                continue

            if rec.revoked and not allow_revoked:
                if canon not in revoked:
                    revoked.append(canon)
                continue

            if rec.deprecated and not allow_deprecated:
                if canon not in deprecated:
                    deprecated.append(canon)
                continue

            if rec.revoked and canon not in revoked:
                revoked.append(canon)
            if rec.deprecated and canon not in deprecated:
                deprecated.append(canon)
            if canon not in seen_valid:
                seen_valid.add(canon)
                valid.append(canon)

        is_valid = (
            len(malformed) == 0
            and len(unknown) == 0
            and (allow_revoked or len(revoked) == 0)
            and (allow_deprecated or len(deprecated) == 0)
        )
        return MitreValidationResult(
            is_valid=is_valid,
            valid_technique_ids=valid,
            unknown_technique_ids=unknown,
            malformed_technique_ids=malformed,
            deprecated_technique_ids=deprecated,
            revoked_technique_ids=revoked,
        )

    def link_ioc_to_techniques(
        self,
        ioc_id: str,
        technique_ids: Sequence[str],
        *,
        ti_reference: Optional[str] = None,
    ) -> MitreValidationResult:
        """
        Attach validated IOC IDs onto known catalog techniques without inventing
        non-existent ATT&CK records.
        """
        if not isinstance(ioc_id, str) or not ioc_id.strip() or has_unsafe_control_chars(ioc_id):
            raise ValueError("ioc_id must be a safe non-empty string")
        clean_ioc = ioc_id.strip().lower()[:64]
        validation = self.validate_technique_ids(technique_ids, allow_deprecated=True, allow_revoked=False)

        for tid in validation.valid_technique_ids:
            rec = self._techniques[tid]
            iocs = list(rec.related_ioc_ids)
            if clean_ioc not in iocs and len(iocs) < 256:
                iocs.append(clean_ioc)
                iocs.sort()
            ti_refs = list(rec.related_ti_references)
            if ti_reference and isinstance(ti_reference, str):
                clean_ref, _ = sanitize_untrusted_threat_text(
                    ti_reference, field_name="ti_reference", max_length=256, allow_empty=True
                )
                if clean_ref and clean_ref not in ti_refs and len(ti_refs) < 128:
                    ti_refs.append(clean_ref)
            self._techniques[tid] = rec.model_copy(
                update={
                    "related_ioc_ids": iocs,
                    "related_ti_references": ti_refs,
                }
            )
        return validation

    def to_tactic_display_dto(self, tactic_id: str) -> Optional[MitreTacticDisplayDTO]:
        """Project a validated ATT&CK tactic into canonical API & UI DTO."""
        tac = self.get_tactic(tactic_id)
        if tac is None:
            return None
        cnt = sum(
            1
            for rec in self._techniques.values()
            if not rec.revoked and tac.tactic_id in rec.tactics
        )
        return MitreTacticDisplayDTO(
            tactic_id=tac.tactic_id,
            shortname=tac.shortname,
            name=tac.name,
            description=tac.description,
            technique_count=cnt,
            external_reference=tac.external_reference,
            external_references=[
                MitreExternalReferenceDTO(
                    source_name="mitre-attack",
                    external_id=tac.tactic_id,
                    url=tac.external_reference,
                )
            ],
            source_version=tac.source_version,
        )

    def to_display_dto(
        self,
        technique_id: str,
        *,
        related_iocs: Optional[List[MitreRelatedIOCDTO]] = None,
    ) -> Optional[MitreTechniqueDisplayDTO]:
        """Project a validated ATT&CK technique into Shreyash's read-only UI DTO."""
        rec = self.get_technique(technique_id)
        if rec is None:
            return None
        resolved_iocs = list(related_iocs) if related_iocs is not None else []
        return MitreTechniqueDisplayDTO(
            technique_id=rec.technique_id,
            parent_technique_id=rec.parent_technique_id,
            subtechnique_id=rec.subtechnique_id,
            is_subtechnique=rec.is_subtechnique,
            tactics=list(rec.tactics),
            tactic_names=list(rec.tactic_names),
            name=rec.name,
            description=rec.description,
            external_reference=rec.external_reference,
            external_references=[
                MitreExternalReferenceDTO(
                    source_name="mitre-attack",
                    external_id=rec.technique_id,
                    url=rec.external_reference,
                )
            ],
            source_version=rec.source_version,
            deprecated=rec.deprecated,
            revoked=rec.revoked,
            related_ioc_count=len(rec.related_ioc_ids),
            related_ioc_ids=list(rec.related_ioc_ids),
            related_iocs=resolved_iocs,
            related_ti_references=list(rec.related_ti_references),
            source_id=rec.provenance.source_id,
            is_untrusted_data=True,
        )

    def to_knowledge_document(
        self,
        technique_id: str,
        *,
        tenant_id: str = "default",
    ) -> Optional[Any]:
        """Convert validated ATT&CK record into DJ's `KnowledgeDocumentInput` for Qdrant RAG indexing."""
        from app.knowledge.contracts import (
            KnowledgeDomainEnum,
            KnowledgeDocumentInput,
            KnowledgeDocumentMetadata,
        )

        rec = self.get_technique(technique_id)
        if rec is None:
            return None
        tactic_summary = ", ".join(
            f"{tid} ({tname})" for tid, tname in zip(rec.tactics, rec.tactic_names)
        )
        body = (
            f"MITRE ATT&CK {rec.technique_id}: {rec.name}\n\n"
            f"Tactics: {tactic_summary}\n"
            f"Description: {rec.description}"
        )
        return KnowledgeDocumentInput(
            metadata=KnowledgeDocumentMetadata(
                source_id=rec.provenance.source_id,
                external_id=f"mitre:{rec.technique_id}:v{rec.source_version}",
                title=f"MITRE ATT&CK {rec.technique_id}: {rec.name}",
                domain=KnowledgeDomainEnum.MITRE_ATTACK,
                source_uri=rec.external_reference,
                tenant_id=tenant_id,
                mitre_tactics=list(rec.tactics),
                mitre_techniques=[rec.technique_id],
                ioc_refs=list(rec.related_ioc_ids[:64]),
                tags=list(rec.platforms[:16]),
                collected_at=rec.provenance.ingested_at,
                source_version=rec.source_version,
                is_expired=False,
                revoked=rec.revoked,
                is_untrusted_data=True,
            ),
            content=body,
        )

    def to_knowledge_chunk(self, technique_id: str) -> Optional[MitreKnowledgeChunkContract]:
        """Project a validated ATT&CK technique into DJ's Day 52+ Qdrant chunk contract."""
        rec = self.get_technique(technique_id)
        if rec is None:
            return None
        tactic_summary = ", ".join(f"{tid} ({tname})" for tid, tname in zip(rec.tactics, rec.tactic_names))
        text_body = (
            f"MITRE ATT&CK {rec.technique_id}: {rec.name}\n"
            f"Tactics: {tactic_summary}\n"
            f"Description: {rec.description}"
        )
        content_sha = "sha256:" + hashlib.sha256(text_body.encode("utf-8")).hexdigest()
        return MitreKnowledgeChunkContract(
            chunk_id=f"mitre:{rec.technique_id}:v{rec.source_version}",
            doc_type="mitre_technique",
            technique_id=rec.technique_id,
            parent_technique_id=rec.parent_technique_id,
            tactics=list(rec.tactics),
            source_id=rec.provenance.source_id,
            source_version=rec.source_version,
            external_reference=rec.external_reference,
            ingested_at=rec.provenance.ingested_at,
            content_sha256=content_sha,
            text=text_body,
            is_untrusted_data=True,
        )

    def to_canonical_json(self, *, include_tactics: bool = True) -> str:
        """Export sorted deterministic JSON snapshot for integrity checks and offline storage."""
        payload: Dict[str, Any] = {
            "source_version": self.source_version,
            "techniques": [
                self._techniques[tid].model_dump(mode="json")
                for tid in sorted(self._techniques.keys())
            ],
        }
        if include_tactics:
            payload["tactics"] = [
                self._tactics[tid].model_dump(mode="json")
                for tid in sorted(self._tactics.keys())
            ]
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))
