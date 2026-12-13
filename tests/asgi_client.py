"""A tiny synchronous driver for ASGI apps, used as a reporter transport in tests."""

from __future__ import annotations

import asyncio
import json
from typing import Any
from urllib.parse import urlsplit

from orkskit.asgi import OrksApp
from orkskit.reporter import HttpResponse


def call(
    app: Any,
    method: str,
    path: str,
    body: bytes = b"",
    client: str = "198.51.100.1",
    chunks: list[bytes] | None = None,
) -> HttpResponse:
    parts = chunks if chunks is not None else [body]
    messages = [
        {"type": "http.request", "body": c, "more_body": i < len(parts) - 1}
        for i, c in enumerate(parts)
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {"type": "http", "method": method, "path": path, "client": (client, 1234)}
    asyncio.run(app(scope, receive, send))
    start = sent[0]
    headers = {k.decode(): v.decode() for k, v in start["headers"]}
    return HttpResponse(start["status"], b"".join(m.get("body", b"") for m in sent[1:]), headers)


class AsgiTransport:
    """Routes reporter requests for one host into an in-process OrksApp."""

    def __init__(self, apps: dict[str, OrksApp]) -> None:
        self.apps = apps
        self.requests: list[tuple[str, str, Any]] = []

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: dict[str, str]
    ) -> HttpResponse:
        parts = urlsplit(url)
        assert parts.scheme == "https"
        self.requests.append((method, url, json.loads(body) if body else None))
        app = self.apps[parts.hostname or ""]
        return call(app, method, parts.path, body or b"")
