from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr

from app.core.passwords import NewPassword
from app.core.permissions import RoleName


class UserResponse(BaseModel):
    id: uuid.UUID
    username: str
    email: str
    full_name: str
    role: RoleName
    is_active: bool
    mfa_enabled: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None
    must_change_password: bool

    model_config = {"from_attributes": True}


class UserUpdateRequest(BaseModel):
    full_name: str | None = None
    email: EmailStr | None = None
    role: RoleName | None = None
    is_active: bool | None = None


class AdminUserUpdateRequest(BaseModel):
    full_name: str | None = None
    email: EmailStr | None = None
    role: RoleName | None = None
    is_active: bool | None = None
    password: NewPassword | None = None


class UserCreateRequest(BaseModel):
    username: str
    email: EmailStr
    password: NewPassword
    full_name: str | None = None
    role: RoleName | None = "viewer"
    must_change_password: bool | None = True


class UserListResponse(BaseModel):
    items: list[UserResponse]
    total: int
    page: int
    page_size: int
    pages: int
