"""TOTP generation, QR codes, encrypted secrets and one-time challenges."""

import base64
import io
import json
import secrets
import time
import hashlib

import pyotp
import qrcode
from cryptography.fernet import Fernet
from fastapi import HTTPException

from config import MFA_ENCRYPTION_KEY, MFA_ISSUER
from database import users_collection
from redis_db import redis_client, key

# Fernet encrypts AND authenticates the secret. It remains recoverable for TOTP.
fernet = Fernet(MFA_ENCRYPTION_KEY.encode())


def generate_mfa_secret() -> str:
    return pyotp.random_base32()


def encrypt_secret(secret: str) -> str:
    return fernet.encrypt(secret.encode()).decode()


def decrypt_secret(encrypted: str) -> str:
    return fernet.decrypt(encrypted.encode()).decode()


def current_counter() -> int:
    # Both the authenticator and backend use the same 30-second time steps.
    return int(time.time()) // 30


def matching_counter(secret: str, otp: str) -> int | None:
    counter = current_counter()
    # Check the current 30-second step only; no additional clock-skew window.
    expected = pyotp.TOTP(secret).generate_otp(counter)
    return counter if secrets.compare_digest(expected, otp) else None


def generate_provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=MFA_ISSUER)


def generate_qr_code(uri: str) -> str:
    # Build the image in memory; never write the MFA secret to a public file.
    buffer = io.BytesIO()
    qrcode.make(uri).save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode()


def challenge_key(kind: str, token: str) -> str:
    # Store a hash rather than the original usable challenge credential.
    digest = hashlib.sha256(token.encode()).hexdigest()
    return key("mfa", kind, digest)


def create_challenge(kind: str, data: dict, ttl: int) -> str:
    token = secrets.token_urlsafe(32)
    redis_client.set(challenge_key(kind, token), json.dumps(data), ex=ttl)
    return token


def get_challenge(kind: str, token: str) -> dict | None:
    result = redis_client.get(challenge_key(kind, token))
    return json.loads(result) if result is not None else None


def consume_challenge(kind: str, token: str) -> dict | None:
    # GETDEL is atomic: a successfully completed challenge cannot be reused.
    result = redis_client.getdel(challenge_key(kind, token))
    return json.loads(result) if result is not None else None


def verify_account_otp(user: dict, otp: str | None):
    # A sensitive operation requires an authenticator code when MFA is enabled.
    if not user.get("mfa_enabled", False):
        return
    if otp is None:
        raise HTTPException(401, "Authenticator OTP required")
    encrypted = user.get("mfa_secret_encrypted")
    if not encrypted:
        raise HTTPException(401, "MFA configuration unavailable")

    counter = matching_counter(decrypt_secret(encrypted), otp)
    if counter is None:
        raise HTTPException(401, "Invalid or expired OTP")

    # Atomic MongoDB compare-and-update prevents accepting the same time step
    # twice, even across different challenges, requests or server processes.
    result = users_collection.update_one(
        {
            "_id": user["_id"],
            "auth_version": user["auth_version"],
            "is_active": True,
            "mfa_enabled": True,
            "$or": [
                {"mfa_last_counter": {"$lt": counter}},
                {"mfa_last_counter": {"$exists": False}},
            ],
        },
        {"$set": {"mfa_last_counter": counter}},
    )
    if result.modified_count != 1:
        raise HTTPException(401, "OTP already used or account changed; wait for a new code")
