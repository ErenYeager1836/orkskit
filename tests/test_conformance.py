"""The conformance suite, run against orkskit's own demo issuer in-process."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import pytest

from orkskit import conformance
from orkskit.asgi import OrksApp
from orkskit.conformance import Level, Status
from orkskit.demo import build_app
from orkskit.reporter import HttpResponse

from .asgi_client import call


class Local:
    def __init__(self, app: Any) -> None:
        self.app = app

    def __call__(self, method: str, url: str, body: Any, headers: Any) -> HttpResponse:
        return call(self.app, method, urlsplit(url).path, body or b"")


def run(app: Any, **kw: Any) -> dict[str, Status]:
    results = conformance.run(
        "localhost", base_url="http://127.0.0.1:8080", local=True, transport=Local(app), **kw
    )
    return {r.id: r.status for r in results}


def test_demo_issuer_passes_everything() -> None:
    statuses = run(build_app(delay=600), mint_path="/demo/keys")
    failed = {k for k, v in statuses.items() if v is Status.FAIL}
    assert failed == set()
    assert set(statuses) == {c.id for c in conformance.ALL_CHECKS}
    skipped = {k for k, v in statuses.items() if v is Status.SKIP}
    assert skipped == {"D3", "D6"}  # https/origin checks are skipped in --local mode


def test_without_mint_path_lifecycle_is_skipped() -> None:
    statuses = run(build_app())
    assert statuses["L1"] is Status.SKIP


class Broken:
    """An issuer that accepts anything, partial and checksum-invalid keys included."""

    def __init__(self, inner: OrksApp) -> None:
        self.inner = inner

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("path") == "/orks/revoke":
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": b'{"status":"accepted"}'})
            return
        await self.inner(scope, receive, send)


def test_broken_issuer_fails_must_checks() -> None:
    results = conformance.run(
        "localhost",
        base_url="http://127.0.0.1:8080",
        local=True,
        transport=Local(Broken(build_app())),
    )
    failed = {r.id for r in results if r.status is Status.FAIL}
    assert {"R3", "R4", "R6"} <= failed
    assert not conformance.passed(results)
    assert all(r.level is Level.MUST for r in results if r.id == "R3")


def test_unreachable_issuer() -> None:
    def down(*a: Any) -> HttpResponse:
        raise OSError("connection refused")

    results = conformance.run("a.example", transport=down)
    assert [(r.id, r.status) for r in results] == [("D1", Status.FAIL)]


def test_loopback_transport_refuses_remote_hosts() -> None:
    with pytest.raises(ValueError, match="loopback"):
        conformance.LoopbackHttpTransport()("GET", "http://example.com/", None, {})
