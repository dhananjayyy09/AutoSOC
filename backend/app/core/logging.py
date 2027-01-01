from contextvars import ContextVar, Token
import logging
import re
import sys
import time
from typing import Any, Optional

_correlation_id_ctx: ContextVar[str] = ContextVar("autosoc_correlation_id", default="-")
# Canonical ASCII correlation ID contract shared across middleware, logging, Kafka, and Phase 5 (`SEC-124-05`).
CANONICAL_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$", re.ASCII)
_VALID_CORRELATION_ID_RE = CANONICAL_CORRELATION_ID_RE

_URI_CREDENTIALS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s\"'`]*:[^\s/\"'`]+@")
_BEARER_TOKEN_RE = re.compile(
    r"\b(Bearer|Basic)\s+(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\S+)",
    re.IGNORECASE,
)
_KV_SECRET_RE = re.compile(
    r"(db[_-]?password|database[_-]?password|client[_-]?secret|secret[_-]?key|"
    r"aws[_-]?secret[_-]?access[_-]?key|aws[_-]?access[_-]?key[_-]?id|aws[_-]?session[_-]?token|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?token|"
    r"x-api-key|x-auth-token|api[_-]?key|apikey|password|passwd|pwd|secret|token|authorization)"
    r"\s*[:=]\s*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\S+)",
    re.IGNORECASE,
)
_SK_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pous]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|"
    r"glpat-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{16,}|A[KS]IA[0-9A-Z]{16}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]{0,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----|[^\r\n]*)"
)


def sanitize_log_text(value: Any, *, max_length: int = 512) -> str:
    """Scrub credentials, bearer tokens, URI passwords, and control chars from log text."""
    raw = str(value if value is not None else "")
    redacted = _PEM_PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", raw)
    redacted = _URI_CREDENTIALS_RE.sub(r"\1[REDACTED]@", redacted)
    redacted = _BEARER_TOKEN_RE.sub(r"\1 [REDACTED]", redacted)
    redacted = _KV_SECRET_RE.sub(r"\1=[REDACTED]", redacted)
    redacted = _SK_TOKEN_RE.sub("[REDACTED]", redacted)
    # Strip CR/LF/control characters to prevent log injection
    cleaned = "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in redacted).strip()
    if len(cleaned) > max_length:
        return cleaned[: max(0, max_length - 3)] + "..."
    return cleaned


def is_valid_correlation_id(candidate: Any) -> bool:
    """Return True iff `candidate` satisfies the canonical ASCII correlation ID contract (2-64 chars, alnum start)."""
    if not isinstance(candidate, str):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        return False
    cleaned = candidate.strip()
    if not cleaned or cleaned != candidate:
        return False
    return CANONICAL_CORRELATION_ID_RE.fullmatch(cleaned) is not None


def normalize_correlation_id(candidate: Optional[str]) -> str:
    """Preserve canonical ASCII correlation IDs (2-64 chars, alnum start) or mint a UUID4 hex token."""
    if is_valid_correlation_id(candidate):
        assert isinstance(candidate, str)
        return candidate
    import uuid

    return uuid.uuid4().hex


def get_correlation_id() -> str:
    return _correlation_id_ctx.get()


def set_correlation_id(correlation_id: str) -> Token[str]:
    return _correlation_id_ctx.set(correlation_id)


def reset_correlation_id(token: Token[str]) -> None:
    _correlation_id_ctx.reset(token)


class CorrelationContextFilter(logging.Filter):
    """Injects `correlation_id` and redacts secrets/control chars on LogRecords."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.correlation_id = get_correlation_id()
        if isinstance(record.msg, str):
            record.msg = sanitize_log_text(record.msg, max_length=1024)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    sanitize_log_text(arg, max_length=512) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: (sanitize_log_text(v, max_length=512) if isinstance(v, str) else v)
                    for k, v in record.args.items()
                }
        return True


def setup_logging(log_level: str = "INFO") -> logging.Logger:
    """
    Configure application-wide structured UTC logging.

    Format: UTC timestamp | level | logger name | req=<correlation_id> | message
    Log level is sourced from settings.LOG_LEVEL (default INFO).
    Noisy third-party loggers are suppressed to WARNING in non-debug scenarios.
    """
    level = getattr(logging, log_level.upper(), logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)sZ | %(levelname)-8s | %(name)s | req=%(correlation_id)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    formatter.converter = time.gmtime

    context_filter = CorrelationContextFilter()

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    handler.addFilter(context_filter)

    root_logger = logging.getLogger()
    # Only add our handler if it isn't already installed (avoids duplicate
    # output on hot-reload and preserves pytest's caplog handler in tests).
    existing_stdout_handlers = [
        h for h in root_logger.handlers if isinstance(h, logging.StreamHandler) and h.stream is sys.stdout
    ]
    if not existing_stdout_handlers:
        root_logger.addHandler(handler)
    else:
        for existing in existing_stdout_handlers:
            existing.setFormatter(formatter)
            if not any(isinstance(f, CorrelationContextFilter) for f in existing.filters):
                existing.addFilter(context_filter)
    root_logger.setLevel(level)

    # Suppress noisy third-party loggers unless debug level is explicitly requested
    if level > logging.DEBUG:
        logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
        logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
        logging.getLogger("sqlalchemy.pool").setLevel(logging.WARNING)
        logging.getLogger("httpx").setLevel(logging.WARNING)

    app_logger = logging.getLogger("autosoc")
    if not any(isinstance(f, CorrelationContextFilter) for f in app_logger.filters):
        app_logger.addFilter(context_filter)
    app_logger.info("Logging configured at level: %s", log_level.upper())
    return app_logger


# Module-level logger; setup_logging() called by create_app() with the
# settings value so the level is applied before the first request arrives.
logger = logging.getLogger("autosoc")
