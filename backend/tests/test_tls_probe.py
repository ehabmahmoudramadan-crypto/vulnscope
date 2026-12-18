"""The TLS probe is tested against a real local TLS server, not a mock.

A mocked ssl module would prove nothing about the code path that runs in
production, which is the only thing worth testing here.
"""
import http.server
import os
import ssl
import subprocess
import tempfile
import threading

import pytest

from app.scope import OutOfScope
from app.tls_probe import probe


@pytest.fixture(scope="module")
def tls_server():
    directory = tempfile.mkdtemp()
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )

    httpd = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1], cert
    httpd.shutdown()


def test_probe_reports_a_real_handshake(tls_server, monkeypatch):
    port, cert = tls_server
    monkeypatch.setenv("DEMO_TARGET_URL", f"https://localhost:{port}/")
    monkeypatch.setenv("SCOPE_ALLOWLIST", "localhost")
    # The probe verifies certificates like a browser would, so the test trusts
    # the certificate it just generated instead of disabling verification.
    monkeypatch.setenv("SSL_CERT_FILE", cert)

    result = probe(f"https://localhost:{port}/")

    assert result["reachable"] is True
    assert result["protocol"].startswith("TLS")
    assert result["cipher"]
    assert result["subject"].get("commonName") == "localhost"
    assert "localhost" in result["san"]
    assert result["days_to_expiry"] in (0, 1)


def test_probe_refuses_an_out_of_scope_host(monkeypatch):
    monkeypatch.setenv("DEMO_TARGET_URL", "https://localhost:1/")
    monkeypatch.setenv("SCOPE_ALLOWLIST", "localhost")
    with pytest.raises(OutOfScope):
        probe("https://example.com/")
