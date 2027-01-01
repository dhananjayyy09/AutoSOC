"""
AutoSOC Phase 5 — Week 20 · Day 129: Non-Invasive Model Readiness Preflight Tests.

Evidence class: [MOCKED] / [STATIC]
Verifies `backend/scripts/check_model_readiness.py` strictly classifies:
  - Unreachable daemon -> `BLOCKED`
  - Missing model -> `BLOCKED`
  - Insufficient free RAM (`RAM-HOST-01`, e.g. < 3,584 MB for `llama3.2:latest`) -> `BLOCKED`
  - Unavailable RAM telemetry -> `BLOCKED`
  - Installed model + sufficient RAM -> `METADATA_READY_UNVERIFIED` (`inference_verified=False`)
  - CLI `--require-ready` returns exit code `2` when blocked.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "backend" / "scripts" / "check_model_readiness.py"

_SPEC = importlib.util.spec_from_file_location("check_model_readiness", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
import sys

sys.modules["check_model_readiness"] = _MOD
_SPEC.loader.exec_module(_MOD)


def _tags(*entries: tuple[str, float]) -> Dict[str, Any]:
    return {
        "models": [
            {"name": name, "size": int(size_mb * 1024 * 1024)} for name, size_mb in entries
        ]
    }


def test_day129_unreachable_daemon_reports_blocked() -> None:
    """[MOCKED] Unreachable Ollama daemon marks all models BLOCKED (never passed)."""
    report = _MOD.evaluate_model_readiness(
        ram_probe=lambda: (16384.0, 8192.0),
        http_get_json=lambda _url, _t: None,
    )
    assert report["ollama_daemon_reachable"] is False
    assert report["overall_status"] == "BLOCKED"
    assert report["inference_executed"] is False
    assert all(m["status"] == "BLOCKED" and "ollama_daemon_unreachable" in m["reasons"] for m in report["models"])


def test_day129_low_ram_blocks_large_models_and_allows_small_embed_metadata() -> None:
    """[MOCKED] 700 MB free allows all-minilm metadata check while blocking 768d/1b/3.2B."""
    def _http(url: str, _t: float) -> Optional[Dict[str, Any]]:
        if url.endswith("/api/tags"):
            return _tags(
                ("all-minilm:latest", 43.8),
                ("nomic-embed-text:latest", 261.6),
                ("llama3.2:1b", 1259.9),
                ("llama3.2:latest", 1925.8),
            )
        return {"version": "0.40.26"}

    report = _MOD.evaluate_model_readiness(
        ram_probe=lambda: (7879.9, 700.0),
        http_get_json=_http,
    )
    by_name = {m["model"]: m for m in report["models"]}
    assert report["overall_status"] == "PARTIAL_BLOCKED"
    assert by_name["all-minilm:latest"]["status"] == "METADATA_READY_UNVERIFIED"
    assert by_name["all-minilm:latest"]["inference_verified"] is False
    for heavy in ("nomic-embed-text:latest", "llama3.2:1b", "llama3.2:latest"):
        assert by_name[heavy]["status"] == "BLOCKED"
        assert any("RAM-HOST-01" in r for r in by_name[heavy]["reasons"])


def test_day129_missing_model_and_missing_ram_telemetry_block() -> None:
    """[MOCKED] Missing model or unavailable RAM telemetry strictly classify BLOCKED."""
    report = _MOD.evaluate_model_readiness(
        target_models=["llama3.2:1b", "all-minilm:latest"],
        ram_probe=lambda: None,
        http_get_json=lambda url, _t: _tags(("all-minilm:latest", 43.8)) if url.endswith("/api/tags") else None,
    )
    by_name = {m["model"]: m for m in report["models"]}
    assert report["overall_status"] == "BLOCKED"
    assert "model_not_installed" in by_name["llama3.2:1b"]["reasons"]
    assert "host_ram_telemetry_unavailable" in by_name["llama3.2:1b"]["reasons"]
    assert "host_ram_telemetry_unavailable" in by_name["all-minilm:latest"]["reasons"]


def test_day129_sufficient_ram_marks_metadata_ready_never_inference_verified() -> None:
    """[MOCKED] Even with 8 GB free and all models present, `inference_verified` remains False."""
    report = _MOD.evaluate_model_readiness(
        ram_probe=lambda: (16384.0, 8192.0),
        http_get_json=lambda url, _t: (
            _tags(
                ("all-minilm:latest", 43.8),
                ("nomic-embed-text:latest", 261.6),
                ("llama3.2:1b", 1259.9),
                ("llama3.2:latest", 1925.8),
            )
            if url.endswith("/api/tags")
            else {"version": "0.40.26"}
        ),
    )
    assert report["overall_status"] == "METADATA_READY_UNVERIFIED"
    assert report["inference_executed"] is False
    assert all(m["status"] == "METADATA_READY_UNVERIFIED" and m["inference_verified"] is False for m in report["models"])


def test_day129_cli_require_ready_exits_2_when_blocked(monkeypatch: Any) -> None:
    """[MOCKED] CLI `--require-ready` returns exit code 2 when any model is BLOCKED."""
    monkeypatch.setattr(_MOD, "get_host_ram_mb", lambda: (7879.9, 512.0))
    monkeypatch.setattr(
        _MOD,
        "_default_http_get_json",
        lambda url, _t: _tags(("llama3.2:latest", 1925.8)) if url.endswith("/api/tags") else {"version": "0.40.26"},
    )
    rc = _MOD.main(["--model", "llama3.2:latest", "--require-ready"])
    assert rc == 2
