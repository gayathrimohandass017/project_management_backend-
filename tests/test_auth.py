"""Run isolated endpoint tests (no live MongoDB or Redis required).

MongoMock and FakeRedis emulate the data stores. Test-only keys are generated
in memory and do not touch the user's .env or real database.
"""

import os
import secrets

from cryptography.fernet import Fernet

os.environ["MONGO_URI"] = "mongodb://127.0.0.1:27017"
os.environ["DB_NAME"] = "test_auth"
os.environ["REDIS_HOST"] = "127.0.0.1"
os.environ["REDIS_PORT"] = "6379"
os.environ["REDIS_DB"] = "0"
os.environ["SECRET_KEY"] = secrets.token_hex(32)
os.environ["MFA_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
os.environ["ALGORITHM"] = "HS256"
os.environ["ACCESS_TOKEN_EXPIRE_MINUTES"] = "5"
os.environ["REFRESH_TOKEN_EXPIRE_SECONDS"] = "3600"
os.environ["MAX_SESSION_SECONDS"] = "86400"
os.environ["REDIS_PREFIX"] = "test:auth:"
os.environ["MFA_SETUP_SECONDS"] = "600"
os.environ["MFA_CHALLENGE_SECONDS"] = "300"

import pytest
import mongomock
import fakeredis
import pyotp
import jwt
from fastapi.testclient import TestClient

import auth
import database
import dependencies
import main
import mfa
import rate_limit
import redis_db
import security
import tokens

EMAIL = "gayathri@example.com"
PASSWORD = "Test-local-password-123"
NEW_PASSWORD = "New-local-password-456"


@pytest.fixture
def api(monkeypatch):
    # Each test gets completely separate in-memory database instances.
    mongo = mongomock.MongoClient()
    users = mongo["test_auth"]["users"]
    fake = fakeredis.FakeRedis(decode_responses=True)

    for module in (auth, database, dependencies, mfa):
        monkeypatch.setattr(module, "users_collection", users)
    for module in (main, mfa, rate_limit, redis_db, tokens):
        monkeypatch.setattr(module, "redis_client", fake)
    monkeypatch.setattr(database, "client", mongo)
    monkeypatch.setattr(main, "client", mongo)
    with TestClient(main.app) as client:
        yield client, users, fake


def register(client):
    return client.post("/register", json={
        "username": "Gayathri", "email": EMAIL, "password": PASSWORD,
    })


def login(client, password=PASSWORD):
    return client.post("/login", json={"email": EMAIL, "password": password})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_register_validation_and_login(api):
    client, users, _ = api
    response = register(client)
    assert response.status_code == 201
    assert response.json() == {"username": "Gayathri", "email": EMAIL, "mfa_enabled": False}
    stored = users.find_one({"email": EMAIL})
    assert stored["password_hash"].startswith("$argon2id$")
    assert "password" not in stored
    assert PASSWORD not in str(response.json())
    assert register(client).status_code == 409
    invalid = client.post("/register", json={
        "username": "G", "email": "not-email", "password": "private",
    })
    assert invalid.status_code == 422
    assert "private" not in invalid.text
    assert login(client, "wrong-password").status_code == 401
    assert client.get("/me").status_code == 401
    pair = login(client).json()
    assert pair["expires_in"] == 300
    assert client.get("/me", headers=bearer(pair["access_token"])).status_code == 200


def test_legacy_name_alias(api):
    client, _, _ = api
    response = client.post("/register", json={
        "name": "Gayathri", "email": EMAIL, "password": PASSWORD
    })
    assert response.status_code == 201
    assert response.json()["username"] == "Gayathri"


def test_rotation_and_replay_revokes_session(api):
    client, _, fake = api
    register(client)
    a = login(client).json()
    sid = a["refresh_token"].split(".")[0]
    stored = fake.hget(tokens.session_key(sid), "current_hash")
    assert stored == tokens.hash_refresh_token(a["refresh_token"])
    assert 0 < fake.ttl(tokens.session_key(sid)) <= 3600

    rotated = client.post("/refresh", json={"refresh_token": a["refresh_token"]})
    assert rotated.status_code == 200, rotated.text
    b = rotated.json()
    assert b["refresh_token"] != a["refresh_token"]
    assert client.get("/me", headers=bearer(b["access_token"])).status_code == 200
    # Reusing the first refresh token revokes the entire associated session.
    assert client.post("/refresh", json={"refresh_token": a["refresh_token"]}).status_code == 401
    assert client.get("/me", headers=bearer(b["access_token"])).status_code == 401
    assert client.post("/refresh", json={"refresh_token": b["refresh_token"]}).status_code == 401


def test_logout_revokes_only_one_session(api):
    client, _, _ = api
    register(client)
    a = login(client).json()
    b = login(client).json()
    assert client.post("/logout", json={"refresh_token": a["refresh_token"]}).status_code == 200
    assert client.get("/me", headers=bearer(a["access_token"])).status_code == 401
    assert client.post("/refresh", json={"refresh_token": a["refresh_token"]}).status_code == 401
    assert client.get("/me", headers=bearer(b["access_token"])).status_code == 200


def test_invalid_expired_and_revoked_jwt(api):
    client, _, fake = api
    register(client)
    pair = login(client).json()
    token = pair["access_token"]
    head, payload, sig = token.split(".")
    altered = head + "." + ("A" if payload[0] != "A" else "B") + payload[1:] + "." + sig
    assert client.get("/me", headers=bearer(altered)).status_code == 401
    claims = security.decode_access_token(token)
    claims["exp"] = claims["iat"] - 1
    expired = jwt.encode(claims, security.SECRET_KEY, algorithm=security.ALGORITHM)
    assert client.get("/me", headers=bearer(expired)).status_code == 401
    fake.delete(tokens.session_key(pair["refresh_token"].split(".")[0]))
    assert client.get("/me", headers=bearer(token)).status_code == 401


def test_update_password_username_and_delete(api):
    client, users, _ = api
    register(client)
    a = login(client).json()
    b = login(client).json()
    headers = bearer(a["access_token"])

    assert client.patch("/me/username", headers=headers, json={
        "username": "New name", "current_password": "wrong"
    }).status_code == 401
    assert client.patch("/me/username", headers=headers, json={
        "username": "New name", "current_password": PASSWORD
    }).json()["username"] == "New name"
    assert users.find_one({"email": EMAIL})["name"] == "New name"

    assert client.patch("/me/password", headers=headers, json={
        "current_password": PASSWORD, "new_password": NEW_PASSWORD
    }).status_code == 200
    for pair in (a, b):
        assert client.get("/me", headers=bearer(pair["access_token"])).status_code == 401
        assert client.post("/refresh", json={"refresh_token": pair["refresh_token"]}).status_code == 401
    assert login(client).status_code == 401
    fresh = login(client, NEW_PASSWORD).json()
    h = bearer(fresh["access_token"])
    assert client.request("DELETE", "/me", headers=h,
                          json={"current_password": "wrong"}).status_code == 401
    assert client.request("DELETE", "/me", headers=h,
                          json={"current_password": NEW_PASSWORD}).status_code == 200
    assert users.find_one({"email": EMAIL}) is None
    assert client.get("/me", headers=h).status_code == 401
    assert client.post("/refresh", json={"refresh_token": fresh["refresh_token"]}).status_code == 401


def test_mfa_enrollment_login_replay_and_sensitive_actions(api, monkeypatch):
    client, users, _ = api
    # Use a controlled time counter so tests do not wait 30 seconds for OTPs.
    counter = [100000]
    monkeypatch.setattr(mfa, "current_counter", lambda: counter[0])
    register(client)
    before = login(client).json()
    h = bearer(before["access_token"])
    assert client.post("/mfa/setup", headers=h,
                       json={"current_password": "wrong"}).status_code == 401

    setup = client.post("/mfa/setup", headers=h, json={"current_password": PASSWORD})
    assert setup.status_code == 200
    body = setup.json()
    assert body["qr_code"].startswith("data:image/png;base64,")
    secret = body["manual_key"]
    assert secret in body["provisioning_uri"]
    totp = pyotp.TOTP(secret)
    code = totp.generate_otp(counter[0])
    wrong = str((int(code) + 1) % 1000000).zfill(6)
    assert client.post("/mfa/enable", headers=h,
                       json={"setup_token": body["setup_token"], "otp": wrong}).status_code == 401
    assert client.post("/mfa/enable", headers=h,
                       json={"setup_token": body["setup_token"], "otp": code}).status_code == 200
    stored = users.find_one({"email": EMAIL})
    assert stored["mfa_enabled"] is True
    assert stored["mfa_secret_encrypted"] != secret
    assert mfa.decrypt_secret(stored["mfa_secret_encrypted"]) == secret
    assert client.get("/me", headers=h).status_code == 401

    challenge = login(client).json()
    assert challenge["mfa_required"] is True
    assert "access_token" not in challenge and "refresh_token" not in challenge
    assert client.post("/mfa/verify", json={
        "challenge_token": challenge["challenge_token"], "otp": code
    }).status_code == 401  # Enrollment already consumed this code.
    counter[0] += 1
    code = totp.generate_otp(counter[0])
    pair_response = client.post("/mfa/verify", json={
        "challenge_token": challenge["challenge_token"], "otp": code
    })
    assert pair_response.status_code == 200, pair_response.text
    pair = pair_response.json()
    h = bearer(pair["access_token"])
    assert client.get("/me", headers=h).status_code == 200

    another = login(client).json()
    assert client.post("/mfa/verify", json={
        "challenge_token": another["challenge_token"], "otp": code
    }).status_code == 401  # Same code cannot be reused for another challenge.

    assert client.patch("/me/password", headers=h, json={
        "current_password": PASSWORD, "new_password": NEW_PASSWORD
    }).status_code == 401  # MFA is required for password change.
    counter[0] += 1
    assert client.patch("/me/password", headers=h, json={
        "current_password": PASSWORD, "new_password": NEW_PASSWORD,
        "otp": totp.generate_otp(counter[0])
    }).status_code == 200
    assert client.get("/me", headers=h).status_code == 401


def test_rate_limit(api):
    client, _, _ = api
    for _ in range(8):
        assert login(client, "incorrect").status_code == 401
    assert login(client, "incorrect").status_code == 429


def test_server_side_sessions_have_absolute_limit(api):
    client, _, fake = api
    register(client)
    pair = login(client).json()
    sid = pair["refresh_token"].split(".")[0]
    fake.hset(tokens.session_key(sid), "absolute_exp", 0)
    assert client.get("/me", headers=bearer(pair["access_token"])).status_code == 401
    assert client.post("/refresh", json={"refresh_token": pair["refresh_token"]}).status_code == 401


def test_wrong_refresh_secret_cannot_revoke_session(api):
    client, _, _ = api
    register(client)
    pair = login(client).json()
    sid = pair["refresh_token"].split(".")[0]
    wrong = sid + "." + secrets.token_urlsafe(32)
    assert client.post("/refresh", json={"refresh_token": wrong}).status_code == 401
    assert client.post("/logout", json={"refresh_token": wrong}).status_code == 200
    assert client.get("/me", headers=bearer(pair["access_token"])).status_code == 200


def test_expired_challenge_and_mfa_delete(api, monkeypatch):
    client, users, fake = api
    counter = [100000]
    monkeypatch.setattr(mfa, "current_counter", lambda: counter[0])
    register(client)
    pair = login(client).json()
    headers = bearer(pair["access_token"])
    setup = client.post("/mfa/setup", headers=headers,
                        json={"current_password": PASSWORD}).json()
    totp = pyotp.TOTP(setup["manual_key"])
    assert client.post("/mfa/enable", headers=headers, json={
        "setup_token": setup["setup_token"], "otp": totp.generate_otp(counter[0])
    }).status_code == 200
    counter[0] += 1
    expired = login(client).json()["challenge_token"]
    fake.delete(mfa.challenge_key("login", expired))
    assert client.post("/mfa/verify", json={
        "challenge_token": expired, "otp": totp.generate_otp(counter[0])
    }).status_code == 401
    challenge = login(client).json()["challenge_token"]
    response = client.post("/mfa/verify", json={
        "challenge_token": challenge, "otp": totp.generate_otp(counter[0])
    })
    assert response.status_code == 200
    pair = response.json()
    headers = bearer(pair["access_token"])
    assert client.request("DELETE", "/me", headers=headers,
                          json={"current_password": PASSWORD}).status_code == 401
    counter[0] += 1
    assert client.request("DELETE", "/me", headers=headers, json={
        "current_password": PASSWORD, "otp": totp.generate_otp(counter[0])
    }).status_code == 200
    assert users.find_one({"email": EMAIL}) is None
    assert client.get("/me", headers=headers).status_code == 401


def test_redis_failure_does_not_grant_access(api, monkeypatch):
    from redis.exceptions import ConnectionError
    client, _, fake = api
    register(client)
    pair = login(client).json()

    def unavailable(*args, **kwargs):
        raise ConnectionError("test-only service unavailable")

    monkeypatch.setattr(fake, "hmget", unavailable)
    response = client.get("/me", headers=bearer(pair["access_token"]))
    assert response.status_code == 503
    assert "test-only" not in response.text
