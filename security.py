"""Argon2 password hashing and signed JWT access-token operations."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError
from pwdlib import PasswordHash
from bson import ObjectId
from fastapi import HTTPException

from config import SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES

# Argon2id automatically creates a random salt for each password.
password_hash = PasswordHash.recommended()
# Dummy hash makes unsuccessful email lookups perform password work as well.
DUMMY_HASH = password_hash.hash("unused-dummy-password-not-a-real-account")


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    return password_hash.verify(password, hashed_password)


def unauthorized(message: str = "Invalid or expired credentials") -> HTTPException:
    return HTTPException(401, message, headers={"WWW-Authenticate": "Bearer"})


def create_access_token(user_id: str, session_id: str, version: int) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,                         # MongoDB user ID
        "sid": session_id,                      # Redis login session ID
        "ver": version,                         # Account security generation
        "jti": str(uuid4()),                     # Unique JWT ID
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        "iss": "authentication-system",
        "aud": "authentication-api",
    }
    # HS256 signs the header and payload; the secret is never embedded.
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict:
    try:
        # Explicitly allow only the signing algorithm controlled by the backend.
        payload = jwt.decode(
            token, SECRET_KEY, algorithms=[ALGORITHM],
            issuer="authentication-system", audience="authentication-api",
            options={"require": ["sub", "sid", "ver", "jti", "type", "iat", "exp", "iss", "aud"]},
        )
    except ExpiredSignatureError:
        raise unauthorized("Access token expired")
    except InvalidTokenError:
        raise unauthorized("Invalid access token")

    sid = payload["sid"]
    if (payload["type"] != "access" or not ObjectId.is_valid(payload["sub"])
            or not isinstance(sid, str) or len(sid) != 32
            or any(c not in "0123456789abcdef" for c in sid)
            or type(payload["ver"]) is not int or payload["ver"] < 0):
        raise unauthorized("Invalid access token claims")

    # Session state and user status are checked in dependencies.py.
    return payload
