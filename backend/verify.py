import asyncio
import sys
from app.db.session import check_health, close_db
from app.services.redis_client import redis_service
from app.services.qdrant_client import qdrant_service
from app.services.kafka_client import kafka_service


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
        return 0 if (postgres_ok and redis_ok and qdrant_ok and kafka_ok) else 1
    finally:
        for closer in (
            redis_service.close,
            qdrant_service.close,
            kafka_service.close,
            close_db,
        ):
            try:
                await closer()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
