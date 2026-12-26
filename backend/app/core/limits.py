"""Request rate limiting.

Counts live in Redis so that all API workers share them. If Redis is down, each
worker counts in its own memory instead.
"""

from __future__ import annotations

from slowapi import Limiter

from app.config import get_settings
from app.core.client_ip import get_client_ip

LOGIN_LIMIT = "10/minute"
REGISTER_LIMIT = "5/minute"
PASSWORD_LIMIT = "5/minute"
RUN_LIMIT = "20/minute"

limiter = Limiter(
    key_func=get_client_ip,
    default_limits=["300/minute"],  # per endpoint, per client
    key_style="endpoint",
    storage_uri=get_settings().REDIS_URL,
    storage_options={"socket_connect_timeout": 1, "socket_timeout": 1},
    in_memory_fallback_enabled=True,
)
