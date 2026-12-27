"""Schemas for stored credentials."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class CredentialCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    username: str = Field(default="", max_length=256)
    secret: str = Field(..., min_length=1, max_length=10_000)
    notes: str | None = Field(default=None, max_length=2_000)


class CredentialResponse(BaseModel):
    """Never includes the secret."""

    id: uuid.UUID
    name: str
    username: str
    notes: str | None
    created_by: uuid.UUID | None
    created_at: datetime

    model_config = {"from_attributes": True}


class CredentialSecretResponse(BaseModel):
    secret: str
