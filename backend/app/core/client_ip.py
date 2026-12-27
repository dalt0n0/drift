"""Work out the client address behind trusted reverse proxies."""

from __future__ import annotations

import ipaddress
from functools import lru_cache

from starlette.requests import Request

from app.config import get_settings


@lru_cache
def _parse_networks(value: str) -> tuple:
    return tuple(
        ipaddress.ip_network(part.strip(), strict=False)
        for part in value.split(",")
        if part.strip()
    )


def _is_trusted(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in _parse_networks(get_settings().TRUSTED_PROXIES))


def get_client_ip(request: Request) -> str:
    """Return the client IP.

    X-Forwarded-For is client-controlled, so it is read only when the connection
    comes from a trusted proxy, and only back to the first untrusted address.
    """
    address = request.client.host if request.client else "unknown"
    forwarded = [p.strip() for p in request.headers.get("X-Forwarded-For", "").split(",")]
    while forwarded and _is_trusted(address):
        candidate = forwarded.pop()
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            break
        address = candidate
    return address
