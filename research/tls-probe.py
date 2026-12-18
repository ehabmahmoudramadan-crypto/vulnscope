#!/usr/bin/env python3
"""Capture the TLS parameters of the deployed demo target.

The browser cannot see the negotiated protocol, cipher or certificate, so this
script does the handshake and writes what it found to a JSON file. The result is
committed and shown in the assessment view, labelled with the moment it was
captured, so nobody can mistake a captured observation for a live check.

    python3 research/tls-probe.py https://example.github.io/demo/ > research/tls-observation.json
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from urllib.parse import urlparse

from app.tls_probe import probe  # noqa: E402


def main() -> int:
    url = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("VS_TARGET", "")
    if not url:
        print("usage: tls-probe.py <url>", file=sys.stderr)
        return 2

    host = urlparse(url).hostname or ""
    os.environ.setdefault("DEMO_TARGET_URL", url)
    os.environ.setdefault("SCOPE_ALLOWLIST", host)

    observation = probe(url)
    observation["requested_url"] = url
    observation["probe"] = "research/tls-probe.py (Python ssl, real handshake)"
    print(json.dumps(observation, indent=2, sort_keys=True))
    return 0 if observation.get("reachable") else 1


if __name__ == "__main__":
    raise SystemExit(main())
