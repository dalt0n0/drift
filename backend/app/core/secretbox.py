"""Encryption for secrets that must be stored and read back, such as scan passwords."""

from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from app.config import get_settings


class SecretError(Exception):
    """The stored value cannot be decrypted with the current VAULT_MASTER_KEY."""


def _fernet() -> Fernet:
    # Hashing accepts a master key of any format and length
    digest = hashlib.sha256(get_settings().VAULT_MASTER_KEY.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt(text: str) -> str:
    return _fernet().encrypt(text.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        raise SecretError(
            "A stored secret cannot be read. Was VAULT_MASTER_KEY changed? Enter it again."
        ) from None
