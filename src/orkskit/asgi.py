"""A dependency-free ASGI app serving the ORKS public endpoints.

Mount it in any ASGI server or framework::

    from orkskit.asgi import OrksApp
    app = OrksApp(issuer)                      # uvicorn module:app
    fastapi_app.mount("/", OrksApp(issuer))    # or inside FastAPI / Starlette

Routes: ``GET /.well-known/api-key-config`` (4), ``POST /orks/revoke`` (5),
``POST /orks/report`` (11.7) and ``POST /orks/introspect`` (7). The endpoints
never require authentication (5.2).
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from orkskit.issuer import Issuer, PublicResponse

__all__ = ["MAX_BODY_BYTES", "OrksApp"]

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]

MAX_BODY_BYTES = 4096
"""Largest accepted request body. A maximal key plus every optional field fits."""

DISCOVERY_PATH = "/.well-known/api-key-config"
_POST_ROUTES = {
    "/orks/revoke": "revoke",
    "/orks/report": "report",
    "/orks/introspect": "introspect",
}
_SECURITY_HEADERS = (
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
)


def default_client_id(scope: Scope) -> str:
    """The peer address. Behind a proxy, pass a ``client_id`` that reads a trusted header."""
    client = scope.get("client")
    return str(client[0]) if client else "unknown"


class OrksApp:
    def __init__(
        self,
        issuer: Issuer,
        *,
        client_id: Callable[[Scope], str] = default_client_id,
        fallback: Callable[[Scope, Receive, Send], Awaitable[None]] | None = None,
    ) -> None:
        """``fallback`` handles paths that are not ORKS routes (else 404)."""
        self.issuer = issuer
        self.client_id = client_id
        self.fallback = fallback

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope["type"] != "http":  # websockets etc.
            if self.fallback is not None:
                await self.fallback(scope, receive, send)
            return
        path, method = scope["path"], scope["method"]

        if path == DISCOVERY_PATH:
            if method not in ("GET", "HEAD"):
                await _send_json(send, 405, {"error": "method_not_allowed"}, allow="GET, HEAD")
                return
            max_age = self.issuer.config.discovery_max_age
            await _send_json(
                send,
                200,
                self.issuer.discovery_document(),
                cache=f"public, max-age={max_age}",
                cors=True,
                head=method == "HEAD",
            )
            return

        handler = _POST_ROUTES.get(path)
        if handler is None:
            if self.fallback is not None:
                await self.fallback(scope, receive, send)
            else:
                await _send_json(send, 404, {"error": "not_found"})
            return
        if method != "POST":
            await _send_json(send, 405, {"error": "method_not_allowed"}, allow="POST")
            return

        raw = await _read_body(receive, MAX_BODY_BYTES)
        if raw is None:
            await _send_json(send, 413, {"error": "body_too_large"})
            return
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            await _send_json(send, 400, {"error": "invalid_request"})
            return
        result: PublicResponse = getattr(self.issuer, handler)(
            body, client_id=self.client_id(scope)
        )
        await _send_json(send, result.status, result.body, extra=result.headers)

    @staticmethod
    async def _lifespan(receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return


async def _read_body(receive: Receive, limit: int) -> bytes | None:
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return b""
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks)


async def _send_json(
    send: Send,
    status: int,
    body: dict[str, Any],
    *,
    cache: str = "no-store",
    cors: bool = False,
    head: bool = False,
    allow: str | None = None,
    extra: tuple[tuple[str, str], ...] = (),
) -> None:
    payload = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(payload)).encode()),
        (b"cache-control", cache.encode()),
        *_SECURITY_HEADERS,
    ]
    if cors:
        headers.append((b"access-control-allow-origin", b"*"))
    if allow:
        headers.append((b"allow", allow.encode()))
    headers.extend((k.lower().encode(), v.encode()) for k, v in extra)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": b"" if head else payload})
