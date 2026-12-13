"""HTTP behaviour of the bundled ASGI app (4, 5, 7, 11.7)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import MutableMapping
from typing import Any

from orkskit.asgi import MAX_BODY_BYTES, OrksApp
from orkskit.issuer import Issuer

from .asgi_client import call


def j(resp: Any) -> Any:
    return json.loads(resp.body)


def test_discovery(issuer: Issuer) -> None:
    resp = call(OrksApp(issuer), "GET", "/.well-known/api-key-config")
    assert resp.status == 200
    assert resp.headers["content-type"] == "application/json"
    assert resp.headers["cache-control"] == "public, max-age=3600"
    assert resp.headers["access-control-allow-origin"] == "*"
    assert j(resp)["issuer"] == "api.example.com"
    head = call(OrksApp(issuer), "HEAD", "/.well-known/api-key-config")
    assert head.status == 200
    assert head.body == b""
    assert call(OrksApp(issuer), "POST", "/.well-known/api-key-config").status == 405


def test_revoke_round_trip(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    app = OrksApp(issuer)
    resp = call(app, "POST", "/orks/revoke", json.dumps({"key": key}).encode())
    assert resp.status == 200
    assert resp.headers["cache-control"] == "no-store"
    assert j(resp)["mode_applied"] == "quarantine"
    intro = call(app, "POST", "/orks/introspect", json.dumps({"key": key}).encode())
    assert j(intro)["state"] == "quarantined"
    rep = call(app, "POST", "/orks/report", json.dumps({"key": key}).encode())
    assert j(rep) == {"status": "accepted"}


def test_chunked_body(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    raw = json.dumps({"key": key}).encode()
    resp = call(OrksApp(issuer), "POST", "/orks/revoke", chunks=[raw[:10], raw[10:]])
    assert resp.status == 200


def test_body_limit(issuer: Issuer) -> None:
    big = b'{"key":"' + b"a" * MAX_BODY_BYTES + b'"}'
    assert call(OrksApp(issuer), "POST", "/orks/revoke", big).status == 413


def test_bad_json_and_methods(issuer: Issuer) -> None:
    app = OrksApp(issuer)
    assert call(app, "POST", "/orks/revoke", b"{not json").status == 400
    assert call(app, "POST", "/orks/revoke", b"[" * 3000).status in (400, 413)
    assert call(app, "GET", "/orks/revoke").status == 405
    assert call(app, "GET", "/nope").status == 404


def test_rate_limit_headers(config: Any, store: Any) -> None:
    from orkskit.ratelimit import RateLimiter, RateLimits

    iss = Issuer(config, store, RateLimiter(RateLimits(per_client_burst=1)))
    app = OrksApp(iss)
    body = json.dumps({"key": iss.issue("o")[0]}).encode()
    assert call(app, "POST", "/orks/revoke", body).status == 200
    limited = call(app, "POST", "/orks/revoke", body)
    assert limited.status == 429
    assert limited.headers["retry-after"] == "60"
    # A different client has its own budget.
    assert call(app, "POST", "/orks/revoke", body, client="198.51.100.2").status == 200


def test_fallback_and_lifespan(issuer: Issuer) -> None:
    seen: list[str] = []

    async def other(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope["path"])
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    app = OrksApp(issuer, fallback=other)
    assert call(app, "GET", "/v1/things").status == 204
    assert seen == ["/v1/things"]

    events = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]
    out: list[MutableMapping[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return events.pop(0)

    async def send(m: MutableMapping[str, Any]) -> None:
        out.append(m)

    asyncio.run(app({"type": "lifespan"}, receive, send))
    assert [m["type"] for m in out] == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
