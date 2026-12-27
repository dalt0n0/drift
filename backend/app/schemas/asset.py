"""Schemas for assets and result imports."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from app.models.asset import AssetKind


class AssetResponse(BaseModel):
    id: uuid.UUID
    run_id: uuid.UUID | None
    kind: AssetKind
    value: str
    host: str
    data: dict[str, Any]
    sources: list[str]
    first_seen_at: datetime
    last_seen_at: datetime
    in_scope: bool = True

    model_config = {"from_attributes": True}


class AssetListResponse(BaseModel):
    items: list[AssetResponse]
    total: int
    page: int
    pages: int
    by_kind: dict[str, int]


class ImportResponse(BaseModel):
    source: str
    new_assets: int
    new_findings: int
    known: int
    out_of_scope: int
