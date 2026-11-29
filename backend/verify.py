import asyncio
import sys
from typing import Any, Dict

from app.db.session import check_health, close_db, get_db_diagnostics
from app.services.kafka_client import kafka_service
from app.services.qdrant_client import qdrant_service
from app.services.redis_client import redis_service


def _format_diagnostic(name: str, ok: bool, diag: Dict[str, Any]) -> str:
    if ok:
        latency = diag.get("last_latency_ms")
        lat_text = f" ({latency}ms)" if latency is not None else ""
        return f"  [{name}] OK{lat_text}"
    category = diag.get("last_error_category") or "unknown"
    persistence = diag.get("failure_persistence") or "unknown"
    err_type = diag.get("last_error_type") or "UnknownError"
    summary = diag.get("last_error_summary") or "check failed"
    return f"  [{name}] FAIL category={category} persistence={persistence} type={err_type}: {summary}"


async def main() -> int:
    try:
        await redis_service.connect()
        await qdrant_service.connect()
        await kafka_service.connect()

        postgres_ok = await check_health()
        redis_ok = await redis_service.check_health()
        qdrant_ok = await qdrant_service.check_health()
        kafka_ok = await kafka_service.check_health()

        print("Postgres:", postgres_ok)
        print("Redis:", redis_ok)
        print("Qdrant:", qdrant_ok)
        print("Kafka:", kafka_ok)

        print("Diagnostics:")
        print(_format_diagnostic("postgres", postgres_ok, get_db_diagnostics()))
        print(_format_diagnostic("redis", redis_ok, redis_service.diagnostics))
        print(_format_diagnostic("qdrant", qdrant_ok, qdrant_service.diagnostics))
        print(_format_diagnostic("kafka", kafka_ok, kafka_service.diagnostics))

        return 0 if (postgres_ok and redis_ok and qdrant_ok and kafka_ok) else 1
    finally:
        for closer in (
            kafka_service.close,
            qdrant_service.close,
            redis_service.close,
            close_db,
        ):
            try:
                await closer()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
