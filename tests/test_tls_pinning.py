"""The pinned transport against a real local TLS server.

Proves that the connection goes to the address the resolver returned (not a
fresh lookup), that TLS is verified against the hostname, and that redirects
are not followed.
"""

from __future__ import annotations

import datetime
import json
import ssl
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from orkskit import keyformat  # noqa: E402
from orkskit.reporter import Action, HttpResponse, PinnedHttpsTransport, Reporter, ReporterError  # noqa: E402

HOST = "issuer.test"


def _cert(tmp: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp / "cert.pem", tmp / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


DOC = {
    "orks_version": "0.2",
    "issuer": HOST,
    "revocation_endpoint": f"https://{HOST}/orks/revoke",
}


class Handler(BaseHTTPRequestHandler):
    received: list[tuple[str, str, str]] = []  # noqa: RUF012

    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        Handler.received.append(("GET", self.path, self.headers["Host"]))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://169.254.169.254/")
            self.end_headers()
            return
        body = json.dumps(DOC).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers["Content-Length"])
        Handler.received.append(("POST", self.path, self.rfile.read(length).decode()))
        body = b'{"status":"accepted","mode_applied":"quarantine"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[int, ssl.SSLContext]]:
    cert, key = _cert(tmp_path)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)
    httpd.socket = sctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    cctx = ssl.create_default_context(cafile=str(cert))
    Handler.received = []
    yield httpd.server_address[1], cctx
    httpd.shutdown()
    httpd.server_close()


def test_end_to_end_over_tls(server: tuple[int, ssl.SSLContext]) -> None:
    port, ctx = server
    lookups: list[str] = []

    def resolver(host: str, _port: int) -> list[str]:
        lookups.append(host)
        return ["127.0.0.1"]

    transport = PinnedHttpsTransport(resolver=resolver, ssl_context=ctx, allow_private=True)

    def via_port(
        method: str, url: str, body: bytes | None, headers: dict[str, str]
    ) -> HttpResponse:
        return transport(method, url.replace(HOST, f"{HOST}:{port}", 1), body, headers)

    key = keyformat.mint(HOST).key
    out = Reporter(transport=via_port, min_interval_per_issuer=0).revoke(key, dry_run=False)
    assert out.action is Action.REVOKED, out.detail
    assert Handler.received[0][2] == f"{HOST}:{port}"  # Host header is the name, not the IP
    assert json.loads(Handler.received[1][2])["key"] == key
    assert lookups == [HOST, HOST]


def test_wrong_hostname_fails_tls(server: tuple[int, ssl.SSLContext]) -> None:
    port, ctx = server
    t = PinnedHttpsTransport(
        resolver=lambda h, p: ["127.0.0.1"], ssl_context=ctx, allow_private=True
    )
    with pytest.raises(ReporterError) as info:
        t("GET", f"https://other.test:{port}/", None, {})
    assert info.value.code is Action.ENDPOINT_ERROR


def test_redirects_are_not_followed(server: tuple[int, ssl.SSLContext]) -> None:
    port, ctx = server
    t = PinnedHttpsTransport(
        resolver=lambda h, p: ["127.0.0.1"], ssl_context=ctx, allow_private=True
    )
    resp = t("GET", f"https://{HOST}:{port}/redirect", None, {})
    assert resp.status == 302
    assert [r[1] for r in Handler.received] == ["/redirect"]


def test_private_address_refused_without_opt_in(server: tuple[int, ssl.SSLContext]) -> None:
    port, ctx = server
    t = PinnedHttpsTransport(resolver=lambda h, p: ["127.0.0.1"], ssl_context=ctx)
    with pytest.raises(ReporterError, match="not a public address"):
        t("GET", f"https://{HOST}:{port}/", None, {})
    assert Handler.received == []


def test_loopback_literal_issuer_refused() -> None:
    # A planted key naming an internal host never gets a connection.
    key = keyformat.mint("metadata.google.internal").key
    out = Reporter(
        transport=PinnedHttpsTransport(resolver=lambda h, p: ["169.254.169.254"]),
        min_interval_per_issuer=0,
    ).revoke(key, dry_run=False)
    assert out.action is Action.UNSAFE_DESTINATION
