"""Real TLS handshake against the in-scope host.

The browser cannot report the negotiated protocol, cipher or certificate, so
this is the one check that genuinely needs a server. Everything here comes from
an actual handshake with the socket module; nothing is inferred from the URL.
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from .scope import assert_in_scope

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def probe(url: str, timeout: float = 8.0) -> dict[str, Any]:
    assert_in_scope(url)
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    context = ssl.create_default_context()
    result: dict[str, Any] = {"host": host, "port": port, "reachable": False}
    started = datetime.now(timezone.utc)
    certificate: dict[str, Any] = {}

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                certificate = tls.getpeercert() or {}
                cipher = tls.cipher()
                result.update(
                    reachable=True,
                    protocol=tls.version(),
                    cipher=cipher[0] if cipher else None,
                    cipher_bits=cipher[2] if cipher else None,
                    server_name_indication=host,
                    peer_certificate_present=bool(certificate),
                )
    except (ssl.SSLError, OSError) as error:
        result.update(reachable=False, error=str(error))
        result["observed_at"] = started.isoformat()
        return result

    if certificate:
        not_after = certificate.get("notAfter")
        expires_at = (
            datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            if not_after
            else None
        )
        subject = {key: value for entry in certificate.get("subject", ()) for key, value in entry}
        issuer = {key: value for entry in certificate.get("issuer", ()) for key, value in entry}
        result.update(
            subject=subject,
            issuer=issuer,
            not_before=certificate.get("notBefore"),
            not_after=not_after,
            days_to_expiry=(expires_at - started).days if expires_at else None,
            san=[value for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"],
        )

    result["weak_protocol"] = (result.get("protocol") or "") in WEAK_PROTOCOLS
    result["observed_at"] = started.isoformat()
    return result
