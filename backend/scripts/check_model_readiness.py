"""
AutoSOC — Non-Invasive Ollama Model & Host RAM Preflight Checker (Week 20 · Day 129).

Read-only stdlib-only diagnostic utility that inspects:
  - Host total and free physical RAM (Windows `GlobalMemoryStatusEx` / Linux `/proc/meminfo`).
  - Reachability and version of local Ollama daemon (`GET /api/tags`, `GET /api/version`).
  - Availability of configured/documented AutoSOC models WITHOUT downloading models,
    WITHOUT running inference, and WITHOUT changing feature flags.

Status Semantics (Strictly Honest):
  - `BLOCKED`: Daemon unreachable, model missing, RAM telemetry unavailable, or free RAM
    below the model's safe budget. Never claims pass/ready when blocked.
  - `METADATA_READY_UNVERIFIED`: Daemon reachable, model installed on `/api/tags`, and host
    free RAM meets budget. Does NOT verify live inference (`inference_verified=False`).
"""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import platform
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.error import URLError
from urllib.request import Request, urlopen

DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"

# Conservative free-RAM budgets (MB) accounting for model weights, KV cache, OS, and Docker services.
# `llama3.2:latest` targets >= 3,584 MB (3.5 GB) per Day 129 readiness standard (`RAM-HOST-01`).
MODEL_RESOURCE_BUDGETS_MB: Dict[str, Dict[str, Any]] = {
    "all-minilm:latest": {
        "role": "embedding",
        "vector_dim": 384,
        "approx_disk_mb": 43.8,
        "min_free_ram_mb": 512.0,
    },
    "nomic-embed-text:latest": {
        "role": "embedding",
        "vector_dim": 768,
        "approx_disk_mb": 261.6,
        "min_free_ram_mb": 1024.0,
    },
    "llama3.2:1b": {
        "role": "completion",
        "vector_dim": None,
        "approx_disk_mb": 1259.9,
        "min_free_ram_mb": 2560.0,
    },
    "llama3.2:latest": {
        "role": "completion",
        "vector_dim": None,
        "approx_disk_mb": 1925.8,
        "min_free_ram_mb": 3584.0,
    },
}


@dataclass(frozen=True)
class ModelReadinessEntry:
    model: str
    role: str
    min_free_ram_mb: float
    approx_disk_mb: float
    installed: bool
    reported_size_mb: Optional[float]
    status: str  # "BLOCKED" | "METADATA_READY_UNVERIFIED"
    inference_verified: bool
    reasons: List[str]


def get_host_ram_mb() -> Optional[Tuple[float, float]]:
    """Return `(total_mb, free_mb)` using stdlib OS APIs without spawning subprocesses."""
    if sys.platform == "win32" and hasattr(ctypes, "windll"):
        class _MEMSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = _MEMSTATUSEX()
        stat.dwLength = ctypes.sizeof(_MEMSTATUSEX)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return None
        return (
            round(stat.ullTotalPhys / (1024 * 1024), 1),
            round(stat.ullAvailPhys / (1024 * 1024), 1),
        )

    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        vals: Dict[str, int] = {}
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                key = parts[0][:-1]
                if parts[1].isdigit():
                    vals[key] = int(parts[1])
        total_kb = vals.get("MemTotal")
        avail_kb = vals.get("MemAvailable", vals.get("MemFree"))
        if total_kb is not None and avail_kb is not None:
            return (round(total_kb / 1024.0, 1), round(avail_kb / 1024.0, 1))
    return None


def _default_http_get_json(url: str, timeout: float = 3.0) -> Optional[Dict[str, Any]]:
    try:
        req = Request(url, method="GET")
        with urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            parsed = json.loads(resp.read().decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
    except (URLError, TimeoutError, OSError, ValueError):
        return None


def evaluate_model_readiness(
    *,
    base_url: str = DEFAULT_OLLAMA_BASE_URL,
    target_models: Optional[List[str]] = None,
    ram_probe: Callable[[], Optional[Tuple[float, float]]] = get_host_ram_mb,
    http_get_json: Callable[[str, float], Optional[Dict[str, Any]]] = _default_http_get_json,
    timeout_seconds: float = 3.0,
) -> Dict[str, Any]:
    """Evaluate host RAM and Ollama model metadata readiness read-only (zero inference)."""
    models_to_check = target_models or list(MODEL_RESOURCE_BUDGETS_MB.keys())
    ram = ram_probe()
    total_mb = ram[0] if ram is not None else None
    free_mb = ram[1] if ram is not None else None

    clean_base = base_url.rstrip("/")
    tags = http_get_json(f"{clean_base}/api/tags", timeout_seconds)
    ver = http_get_json(f"{clean_base}/api/version", timeout_seconds)

    daemon_reachable = tags is not None
    installed_map: Dict[str, float] = {}
    if isinstance(tags, dict):
        for entry in tags.get("models", []):
            if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                size_bytes = entry.get("size")
                size_mb = (
                    round(float(size_bytes) / (1024 * 1024), 1)
                    if isinstance(size_bytes, (int, float)) and not isinstance(size_bytes, bool)
                    else 0.0
                )
                installed_map[entry["name"]] = size_mb

    results: List[ModelReadinessEntry] = []
    for model_name in models_to_check:
        spec = MODEL_RESOURCE_BUDGETS_MB.get(
            model_name,
            {
                "role": "unknown",
                "approx_disk_mb": 0.0,
                "min_free_ram_mb": 3584.0,
            },
        )
        reasons: List[str] = []
        installed = model_name in installed_map
        if not daemon_reachable:
            reasons.append("ollama_daemon_unreachable")
        elif not installed:
            reasons.append("model_not_installed")
        if free_mb is None:
            reasons.append("host_ram_telemetry_unavailable")
        elif free_mb < float(spec["min_free_ram_mb"]):
            reasons.append(
                f"RAM-HOST-01: free_ram_mb={free_mb:.1f} < required_mb={float(spec['min_free_ram_mb']):.1f}"
            )
        status = "BLOCKED" if reasons else "METADATA_READY_UNVERIFIED"
        results.append(
            ModelReadinessEntry(
                model=model_name,
                role=str(spec["role"]),
                min_free_ram_mb=float(spec["min_free_ram_mb"]),
                approx_disk_mb=float(spec["approx_disk_mb"]),
                installed=installed,
                reported_size_mb=installed_map.get(model_name),
                status=status,
                inference_verified=False,
                reasons=reasons,
            )
        )

    blocked_count = sum(1 for r in results if r.status == "BLOCKED")
    overall_status = (
        "BLOCKED"
        if blocked_count == len(results)
        else ("PARTIAL_BLOCKED" if blocked_count > 0 else "METADATA_READY_UNVERIFIED")
    )
    return {
        "host": platform.node(),
        "platform": platform.platform(),
        "ollama_base_url": clean_base,
        "ollama_daemon_reachable": daemon_reachable,
        "ollama_version": ver.get("version") if isinstance(ver, dict) else None,
        "ram_total_mb": total_mb,
        "ram_free_mb": free_mb,
        "inference_executed": False,
        "overall_status": overall_status,
        "models": [asdict(r) for r in results],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only AutoSOC Ollama model & host RAM readiness preflight."
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("LLM_BASE_URL", DEFAULT_OLLAMA_BASE_URL),
        help="Ollama base URL (default: http://127.0.0.1:11434)",
    )
    parser.add_argument(
        "--model",
        action="append",
        dest="models",
        help="Specific model name(s) to evaluate; omit to check all configured AutoSOC models.",
    )
    parser.add_argument(
        "--require-ready",
        action="store_true",
        help="Exit with code 2 when any checked model is BLOCKED.",
    )
    args = parser.parse_args(argv)
    report = evaluate_model_readiness(base_url=args.base_url, target_models=args.models)
    print(json.dumps(report, indent=2))
    if args.require_ready and report["overall_status"] != "METADATA_READY_UNVERIFIED":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
