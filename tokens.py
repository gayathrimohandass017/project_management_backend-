"""Opaque refresh tokens, rotation, expiration and session revocation."""

import hashlib
import secrets
import time
from uuid import uuid4

from config import REFRESH_TOKEN_EXPIRE_SECONDS, MAX_SESSION_SECONDS, ACCESS_TOKEN_EXPIRE_MINUTES
from redis_db import redis_client, key
from security import create_access_token, unauthorized


def hash_refresh_token(token: str) -> str:
    # Random tokens have high entropy: SHA-256 is sufficient for lookup/storage.
    return hashlib.sha256(token.encode()).hexdigest()


def new_refresh_token(session_id: str) -> str:
    # Session ID locates the record; the random suffix proves possession.
    return f"{session_id}.{secrets.token_urlsafe(32)}"


def session_key(session_id: str) -> str:
    return key("session", session_id)


def token_pair(user_id: str, session_id: str, version: int, refresh_token: str) -> dict:
    return {
        "access_token": create_access_token(user_id, session_id, version),
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }


def create_session(user_id: str, version: int) -> dict:
    session_id = uuid4().hex
    refresh_token = new_refresh_token(session_id)
    now = int(time.time())
    # A Redis transaction creates the session and TTL together.
    with redis_client.pipeline(transaction=True) as pipe:
        pipe.hset(session_key(session_id), mapping={
            "user_id": user_id,
            "version": version,
            "current_hash": hash_refresh_token(refresh_token),
            "absolute_exp": now + MAX_SESSION_SECONDS,
        })
        pipe.expire(session_key(session_id), min(REFRESH_TOKEN_EXPIRE_SECONDS, MAX_SESSION_SECONDS))
        pipe.execute()
    return token_pair(user_id, session_id, version, refresh_token)


def get_session(session_id: str) -> dict | None:
    # HMGET avoids reading the potentially numerous consumed-token hashes.
    uid, version, absolute_exp = redis_client.hmget(
        session_key(session_id), "user_id", "version", "absolute_exp"
    )
    if uid is None or version is None or absolute_exp is None:
        return None
    if int(absolute_exp) <= int(time.time()):
        return None
    return {"user_id": uid, "version": int(version)}


# A single Redis command checks and rotates the current refresh token.
# If a previously consumed token reappears, revoke the whole session.
# A random invalid token does NOT revoke someone else's session.
ROTATE_SCRIPT = """
local current = redis.call('HGET', KEYS[1], 'current_hash')
if not current then return 0 end
if redis.call('HGET', KEYS[1], 'user_id') ~= ARGV[3] or
   redis.call('HGET', KEYS[1], 'version') ~= ARGV[4] then return 0 end
if current ~= ARGV[1] then
    if redis.call('HEXISTS', KEYS[1], 'used:' .. ARGV[1]) == 1 then
        redis.call('DEL', KEYS[1])
        return -1
    end
    return 0
end
local deadline = tonumber(redis.call('HGET', KEYS[1], 'absolute_exp'))
local now = tonumber(redis.call('TIME')[1])
local ttl = math.min(tonumber(ARGV[5]), deadline - now)
if ttl <= 0 then redis.call('DEL', KEYS[1]); return 0 end
redis.call('HSET', KEYS[1], 'used:' .. current, '1', 'current_hash', ARGV[2])
redis.call('EXPIRE', KEYS[1], ttl)
return 1
"""


def rotate_refresh_token(token: str, user_id: str, version: int) -> dict:
    session_id = token.split(".", 1)[0]
    replacement = new_refresh_token(session_id)
    result = redis_client.eval(
        ROTATE_SCRIPT, 1, session_key(session_id), hash_refresh_token(token),
        hash_refresh_token(replacement), user_id, str(version),
        REFRESH_TOKEN_EXPIRE_SECONDS,
    )
    if result == -1:
        raise unauthorized("Refresh token reuse detected; session revoked. Log in again.")
    if result != 1:
        raise unauthorized("Invalid or expired refresh token")
    return token_pair(user_id, session_id, version, replacement)


# Logout checks possession of the current refresh token and deletes the whole session.
# Coordinating deletion and rotation in Redis avoids a logout/rotation race on a current token.
LOGOUT_SCRIPT = """
local current = redis.call('HGET', KEYS[1], 'current_hash')
if not current then return 0 end
if current == ARGV[1] or redis.call('HEXISTS', KEYS[1], 'used:' .. ARGV[1]) == 1 then
    return redis.call('DEL', KEYS[1])
end
return 0
"""


def revoke_session(token: str):
    sid = token.split(".", 1)[0]
    redis_client.eval(LOGOUT_SCRIPT, 1, session_key(sid), hash_refresh_token(token))
