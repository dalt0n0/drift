"""The security headers of the API. Those of the UI's pages are in clients/ts/nginx.conf."""

from __future__ import annotations

import pytest

from app.core import middleware


@pytest.mark.parametrize("path", ["/api/health", "/api/auth/me", "/api/missing", "/api/docs"])
async def test_answers_cannot_load_or_run_anything(client, path):
    headers = (await client.get(path)).headers
    assert headers["Content-Security-Policy"].startswith("default-src 'none';")
    assert "script-src" not in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


async def test_docs_pages_may_load_swagger_in_debug_mode_only(client, monkeypatch):
    monkeypatch.setattr(middleware.settings, "DEBUG", True)
    policy = (await client.get("/api/docs")).headers["Content-Security-Policy"]
    assert "https://cdn.jsdelivr.net" in policy
    policy = (await client.get("/api/health")).headers["Content-Security-Policy"]
    assert "script-src" not in policy
