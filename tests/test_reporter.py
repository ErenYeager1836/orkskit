"""Reporter: SSRF guards, discovery validation and the revoke flow end to end."""

from __future__ import annotations

import json
from typing import Any

import pytest

from orkskit import keyformat
from orkskit.asgi import OrksApp
from orkskit.issuer import Issuer, IssuerConfig
from orkskit.model import KeyState
from orkskit.reporter import (
    Action,
    HttpResponse,
    PinnedHttpsTransport,
    Reporter,
    ReporterError,
    check_public_address,
)
from orkskit.store import MemoryStore

from .asgi_client import AsgiTransport

# --- Address checks -------------------------------------------------------------


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",  # CGNAT
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",  # IPv4-mapped
        "::ffff:169.254.169.254",
        "2002:7f00:0001::1",  # 6to4 wrapping 127.0.0.1
        "2001:0:4136:e378:8000:63bf:f5ff:fffe",  # Teredo wrapping 10.0.0.1 client
        "fe80::1%eth0",
        "not-an-ip",
    ],
)
def test_non_public_addresses_are_refused(ip: str) -> None:
    with pytest.raises(ReporterError) as info:
        check_public_address(ip)
    assert info.value.code is Action.UNSAFE_DESTINATION


@pytest.mark.parametrize("ip", ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"])
def test_public_addresses_pass(ip: str) -> None:
    check_public_address(ip)


def test_transport_refuses_before_connecting() -> None:
    def resolver(host: str, port: int) -> list[str]:
        return ["8.8.8.8", "127.0.0.1"]  # one bad answer is enough to refuse

    t = PinnedHttpsTransport(resolver=resolver)
    with pytest.raises(ReporterError, match="not a public address"):
        t("GET", "https://evil.example/.well-known/api-key-config", None, {})


def test_transport_refuses_plain_http() -> None:
    with pytest.raises(ReporterError, match="https"):
        PinnedHttpsTransport()("GET", "http://a.example/", None, {})


def test_transport_resolution_failure() -> None:
    def resolver(host: str, port: int) -> list[str]:
        raise OSError("nxdomain")

    with pytest.raises(ReporterError) as info:
        PinnedHttpsTransport(resolver=resolver)("GET", "https://a.example/", None, {})
    assert info.value.code is Action.DISCOVERY_FAILED


# --- Flow against an in-process issuer -------------------------------------------


@pytest.fixture
def world() -> tuple[Issuer, AsgiTransport]:
    cfg = IssuerConfig(
        "api.example.com",
        "mailto:security@example.com",
        publishable_tags=("pk",),
        supported_constraints=("referrer",),
    )
    issuer = Issuer(cfg, MemoryStore())
    return issuer, AsgiTransport({"api.example.com": OrksApp(issuer)})


def reporter(transport: Any, **kw: Any) -> Reporter:
    return Reporter(transport=transport, min_interval_per_issuer=0, **kw)


def test_dry_run_sends_nothing(world: tuple[Issuer, AsgiTransport]) -> None:
    issuer, transport = world
    key, _ = issuer.issue("o")
    out = reporter(transport).revoke(key)
    assert out.action is Action.DRY_RUN
    assert out.endpoint == "https://api.example.com/orks/revoke"
    assert [r[0] for r in transport.requests] == ["GET"]
    assert issuer.verify(key).state is KeyState.ACTIVE


def test_revoke_quarantines_the_key(world: tuple[Issuer, AsgiTransport]) -> None:
    issuer, transport = world
    key, _ = issuer.issue("o")
    rep = reporter(transport, reporter_contact="mailto:me@example.org")
    out = rep.revoke(key, dry_run=False, evidence_url="https://github.com/a/b/blob/main/x#L1")
    assert out.ok
    assert out.action is Action.REVOKED
    assert out.mode_applied == "quarantine"
    assert out.hard_revoke_at is not None
    assert issuer.verify(key).state is KeyState.QUARANTINED
    _, _, sent = transport.requests[-1]
    assert sent["mode"] == "quarantine"
    assert sent["reporter_contact"] == "mailto:me@example.org"
    # The outcome is safe to log.
    assert keyformat.parse(key).secret not in json.dumps(out.to_dict())
    # Discovery is fetched once per issuer.
    rep.revoke(issuer.issue("o")[0], dry_run=False)
    assert [r[0] for r in transport.requests].count("GET") == 1


def test_spec_vector_is_skipped(world: tuple[Issuer, AsgiTransport]) -> None:
    _, transport = world
    vector = next(iter(keyformat.SPEC_TEST_VECTORS))
    assert reporter(transport).revoke(vector).action is Action.SKIPPED_TEST_VECTOR
    assert transport.requests == []


def test_publishable_key_is_informational(world: tuple[Issuer, AsgiTransport]) -> None:
    issuer, transport = world
    key, _ = issuer.issue("o", tag="pk", constraints={"referrer": ["https://shop.example"]})
    assert reporter(transport).revoke(key, dry_run=False).action is Action.SKIPPED_PUBLISHABLE
    out = reporter(transport, revoke_publishable=True).revoke(key, dry_run=False)
    assert out.action is Action.REVOKED


def test_invalid_key_raises() -> None:
    with pytest.raises(ValueError, match="not a valid ORKS key"):
        Reporter().revoke("orks_a.example_nope_000000")


def test_report_tier_used_when_no_revocation_endpoint() -> None:
    doc = {
        "orks_version": "0.2",
        "issuer": "b.example",
        "report_endpoint": "https://b.example/orks/report",
    }
    calls: list[str] = []

    def transport(method: str, url: str, body: Any, headers: Any) -> HttpResponse:
        calls.append(method)
        if method == "GET":
            return HttpResponse(200, json.dumps(doc).encode(), {"content-type": "application/json"})
        assert "mode" not in json.loads(body)
        return HttpResponse(200, b'{"status":"accepted"}')

    out = reporter(transport).revoke(keyformat.mint("b.example").key, dry_run=False)
    assert out.action is Action.REPORTED
    assert calls == ["GET", "POST"]


def fake(doc: Any, status: int = 200, ctype: str = "application/json") -> Any:
    def transport(method: str, url: str, body: Any, headers: Any) -> HttpResponse:
        assert method == "GET", "must not POST when discovery is unsafe"
        raw = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
        return HttpResponse(status, raw, {"content-type": ctype})

    return transport


BASE = {"orks_version": "0.2", "issuer": "c.example"}


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        ({**BASE, "revocation_endpoint": "https://collector.attacker.example/r"}, "outside"),
        ({**BASE, "revocation_endpoint": "https://c.example.attacker.example/r"}, "outside"),
        ({**BASE, "revocation_endpoint": "http://c.example/r"}, "plain https"),
        ({**BASE, "revocation_endpoint": "https://u:p@c.example/r"}, "plain https"),
        ({**BASE, "revocation_endpoint": 7}, "not a string"),
        ({**BASE, "issuer": "other.example"}, "different issuer"),
        ({**BASE, "orks_version": "1.0"}, "orks_version"),
        ([1, 2], "JSON object"),
        (b"<html>", "valid JSON"),
        (BASE, "no revocation or report endpoint"),
    ],
)
def test_unsafe_or_broken_discovery_never_sends_the_key(doc: Any, expected: str) -> None:
    out = reporter(fake(doc)).revoke(keyformat.mint("c.example").key, dry_run=False)
    assert not out.ok
    assert expected in out.detail


def test_subdomain_endpoint_allowed_and_allowlist() -> None:
    ok = {**BASE, "revocation_endpoint": "https://keys.c.example/r"}
    assert reporter(fake(ok)).revoke(keyformat.mint("c.example").key).ok
    other = {**BASE, "revocation_endpoint": "https://revoke.vendor.example/r"}
    rep = reporter(fake(other), endpoint_allowlist=["revoke.vendor.example"])
    assert rep.revoke(keyformat.mint("c.example").key).ok


def test_discovery_http_errors() -> None:
    out = reporter(fake(BASE, status=404)).revoke(keyformat.mint("c.example").key)
    assert out.action is Action.DISCOVERY_FAILED
    out = reporter(fake(BASE, ctype="text/html")).revoke(keyformat.mint("c.example").key)
    assert out.action is Action.DISCOVERY_FAILED


def test_failed_discovery_is_cached() -> None:
    hits: list[int] = []

    def transport(method: str, url: str, body: Any, headers: Any) -> HttpResponse:
        hits.append(1)
        return HttpResponse(500, b"")

    rep = reporter(transport)
    for _ in range(3):
        rep.revoke(keyformat.mint("c.example").key)
    assert len(hits) == 1


@pytest.mark.parametrize(
    ("status", "body"), [(500, b""), (200, b"nope"), (200, b'{"status":"rejected"}')]
)
def test_endpoint_errors(status: int, body: bytes) -> None:
    doc = {**BASE, "revocation_endpoint": "https://c.example/r"}

    def transport(method: str, url: str, b: Any, headers: Any) -> HttpResponse:
        if method == "GET":
            return HttpResponse(200, json.dumps(doc).encode(), {"content-type": "application/json"})
        return HttpResponse(status, body)

    out = reporter(transport).revoke(keyformat.mint("c.example").key, dry_run=False)
    assert out.action is Action.ENDPOINT_ERROR


def test_per_issuer_pacing() -> None:
    now = [0.0]
    slept: list[float] = []
    doc = {**BASE, "revocation_endpoint": "https://c.example/r"}

    def transport(method: str, url: str, b: Any, headers: Any) -> HttpResponse:
        if method == "GET":
            return HttpResponse(200, json.dumps(doc).encode(), {"content-type": "application/json"})
        return HttpResponse(200, b'{"status":"accepted"}')

    rep = Reporter(
        transport=transport,
        min_interval_per_issuer=1.0,
        clock=lambda: now[0],
        sleep=slept.append,
    )
    rep.revoke(keyformat.mint("c.example").key, dry_run=False)
    assert slept == [1.0]  # discovery, then the POST waits a second
