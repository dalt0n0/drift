from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.core.passwords import NewPassword


class RegisterRequest(BaseModel):
    # Reject unknown fields, so that sending "role" fails instead of being ignored.
    model_config = ConfigDict(extra="forbid")

    username: str
    email: EmailStr
    full_name: str
    password: NewPassword


class LoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    must_change_password: bool = False


class MFASetupResponse(BaseModel):
    totp_uri: str
    secret: str  # shown once for manual entry


class MFAConfirmRequest(BaseModel):
    totp_code: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: NewPassword


class CreateAPIKeyRequest(BaseModel):
    name: str
    expires_days: int | None = Field(default=None, ge=1, le=3650)


class SessionResponse(BaseModel):
    """A device where the user is signed in."""

    id: uuid.UUID
    device_info: str | None
    ip_address: str | None
    last_used_at: datetime
    current: bool


class APIKeyResponse(BaseModel):
    id: uuid.UUID
    prefix: str
    name: str
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    is_active: bool

    model_config = {"from_attributes": True}


class APIKeyCreatedResponse(APIKeyResponse):
    """Returned once on creation; raw_key not stored."""

    raw_key: str
