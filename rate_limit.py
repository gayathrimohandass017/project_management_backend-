import hashlib
from fastapi import HTTPException, Request
from redis_db import redis_client, key

# Lua makes INCR and setting the first expiration one atomic operation.
RATE_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return count
"""


def limit(scope: str, identity: str, maximum: int, seconds: int):
    # Hash identities so email addresses are not exposed in Redis key names.
    digest = hashlib.sha256(identity.encode()).hexdigest()
    count = redis_client.eval(RATE_SCRIPT, 1, key("rate", scope, digest), seconds)
    if count > maximum:
        raise HTTPException(429, "Too many attempts. Try again later.",
                            headers={"Retry-After": str(seconds)})


def client_ip(request: Request) -> str:
    # Do not trust arbitrary forwarded headers. Configure a trusted proxy in deployment.
    return request.client.host if request.client else "unknown"
