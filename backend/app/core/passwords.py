"""Password rules shared by every place a password can be set."""

from __future__ import annotations

from typing import Annotated

from pydantic import AfterValidator

MIN_LENGTH = 12
MAX_LENGTH = 128
_MIN_DISTINCT_CHARACTERS = 5


def validate_password(password: str) -> str:
    if len(password) < MIN_LENGTH:
        raise ValueError(f"Password must be at least {MIN_LENGTH} characters")
    if len(password) > MAX_LENGTH:
        raise ValueError(f"Password must be at most {MAX_LENGTH} characters")
    if len(set(password)) < _MIN_DISTINCT_CHARACTERS:
        raise ValueError("Password is too repetitive")
    return password


NewPassword = Annotated[str, AfterValidator(validate_password)]
