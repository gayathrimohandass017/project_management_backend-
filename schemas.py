"""Pydantic schemas define and validate request and response bodies."""

from typing import Annotated
from pydantic import BaseModel, EmailStr, Field, AliasChoices, ConfigDict, StringConstraints

# Usernames are display names; email is the unique login identifier.
Username = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100)]
# Stronger policy for newly created passwords. Existing passwords can still log in.
NewPassword = Annotated[str, Field(min_length=8, max_length=128)]
ExistingPassword = Annotated[str, Field(min_length=8, max_length=128)]
OTP = Annotated[str, Field(pattern=r"^[0-9]{6}$")]
# UUID session ID (32 hex chars), dot, and random token (43 chars).
RefreshToken = Annotated[str, Field(pattern=r"^[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$")]
ChallengeToken = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]


class RequestModel(BaseModel):
    # Reject unexpected input fields instead of silently ignoring them.
    model_config = ConfigDict(extra="forbid")


class UserRegister(RequestModel):
    # Accept "name" from the old tutorial or "username" in the updated API.
    username: Username = Field(validation_alias=AliasChoices("username", "name"))
    email: EmailStr
    password: NewPassword


class UserLogin(RequestModel):
    email: EmailStr
    password: ExistingPassword


class UserResponse(BaseModel):
    username: str
    email: EmailStr
    mfa_enabled: bool


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class MFARequired(BaseModel):
    mfa_required: bool = True
    challenge_token: str
    expires_in: int


class TokenRefresh(RequestModel):
    refresh_token: RefreshToken


class PasswordConfirm(RequestModel):
    current_password: ExistingPassword


class MFAEnable(RequestModel):
    setup_token: ChallengeToken
    otp: OTP


class MFAVerify(RequestModel):
    challenge_token: ChallengeToken
    otp: OTP


class MFASetupResponse(BaseModel):
    setup_token: str
    qr_code: str
    provisioning_uri: str
    manual_key: str
    expires_in: int


class UsernameUpdate(PasswordConfirm):
    username: Username
    otp: OTP | None = None


class PasswordUpdate(PasswordConfirm):
    new_password: NewPassword
    otp: OTP | None = None


class AccountDelete(PasswordConfirm):
    otp: OTP | None = None


class MessageResponse(BaseModel):
    message: str
