"""Redis connection for sessions, temporary MFA challenges and rate limiting."""

import redis
from config import REDIS_HOST, REDIS_PORT, REDIS_DB, REDIS_PREFIX

redis_client = redis.Redis(
    host=REDIS_HOST,
    port=REDIS_PORT,
    db=REDIS_DB,
    decode_responses=True,
    socket_connect_timeout=5,
    socket_timeout=5,
)


def key(*parts: str) -> str:
    # Namespace all keys so they do not collide with other applications.
    return REDIS_PREFIX + ":".join(parts)


if __name__ == "__main__":
    redis_client.ping()
    print("Redis connected successfully!")
    redis_client.close()
