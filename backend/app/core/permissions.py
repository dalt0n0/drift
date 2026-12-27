from __future__ import annotations

from enum import IntEnum
from typing import Literal, get_args

from fastapi import HTTPException, status


class Role(IntEnum):
    client_readonly = 1
    viewer = 2
    tester = 3
    lead = 4
    admin = 5


# The one list of roles, lowest first. The UI's types are generated from it.
RoleName = Literal["client_readonly", "viewer", "tester", "lead", "admin"]

LABEL_TO_ROLE: dict[str, Role] = {name: Role[name] for name in get_args(RoleName)}


def role_from_str(label: str) -> Role:
    try:
        return LABEL_TO_ROLE[label.lower()]
    except KeyError:
        raise ValueError(f"Unknown role: {label!r}")


def require_role(user_role: str, minimum: Role) -> None:
    """Raise HTTP 403 if user_role is below minimum."""
    try:
        actual = role_from_str(user_role)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid role")
    if actual < minimum:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Requires role '{minimum.name}' or higher",
        )
