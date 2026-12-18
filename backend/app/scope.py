"""Scope enforcement for everything the backend is allowed to touch.

The whole point of VulnScope is that it assesses one bundled target. The API
keeps the same rule as the browser: a host that is not on the allowlist is
refused before a socket is opened.
"""
from __future__ import annotations

import os
from urllib.parse import urlparse

DEFAULT_TARGET = "http://demo/"


class OutOfScope(Exception):
    """Raised when a caller asks the backend to touch something it must not."""


def target_url() -> str:
    return os.environ.get("DEMO_TARGET_URL", DEFAULT_TARGET)


def allowlist() -> set[str]:
    raw = os.environ.get("SCOPE_ALLOWLIST", "")
    hosts = {urlparse(target_url()).hostname or ""}
    for entry in raw.split(","):
        entry = entry.strip()
        if entry:
            hosts.add(entry)
    hosts.discard("")
    return hosts


def assert_in_scope(url: str) -> str:
    """Return the normalised URL or raise OutOfScope."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise OutOfScope(f"scheme not allowed: {parsed.scheme or '(none)'}")
    if parsed.username or parsed.password:
        raise OutOfScope("credentials in the URL are not accepted")
    host = parsed.hostname or ""
    if host not in allowlist():
        raise OutOfScope(f"host not in scope: {host or '(none)'}")
    return url
