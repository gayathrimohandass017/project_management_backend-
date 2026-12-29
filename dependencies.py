"""Reusable authentication dependency for protected endpoints."""

from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from bson import ObjectId

from database import users_collection
from security import decode_access_token, unauthorized
from tokens import get_session

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    if credentials is None:
        raise unauthorized("Authentication required")

    # HTTPBearer extracts the token; our own function verifies the signature.
    payload = decode_access_token(credentials.credentials)
    session = get_session(payload["sid"])

    # Logging out deletes the session, invalidating every JWT issued for it.
    if (not session or session["user_id"] != payload["sub"]
            or session["version"] != payload["ver"]):
        raise unauthorized("Session expired or revoked")

    user = users_collection.find_one({"_id": ObjectId(payload["sub"])})
    if not user:
        raise unauthorized("Account no longer exists")
    if not user.get("is_active", False):
        raise HTTPException(403, "Account is inactive")

    # Changing password or enabling MFA increments auth_version.
    # All earlier sessions and challenges become invalid without scanning Redis.
    if user.get("auth_version", 0) != payload["ver"]:
        raise unauthorized("Account security changed. Log in again.")

    return user
