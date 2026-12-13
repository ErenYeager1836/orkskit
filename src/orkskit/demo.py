"""A local demo issuer: the ORKS endpoints plus a throwaway-key minting route.

``POST /demo/keys`` with ``{}`` (or ``{"self_revoke": "immediate"}``) returns a
fresh key, the same contract as the upstream reference issuer, so the
conformance suite's ``--mint-path /demo/keys`` lifecycle checks work against
either. Never expose this to a network: anyone can mint keys.
"""

from __future__ import annotations

import json
from typing import Any

from orkskit.asgi import OrksApp, Receive, Scope, Send, _read_body, _send_json
from orkskit.issuer import Issuer, IssuerConfig
from orkskit.store import MemoryStore

__all__ = ["build_app"]


def build_app(issuer: str = "localhost", port: int = 8080, delay: int = 86400) -> OrksApp:
    config = IssuerConfig(
        issuer=issuer,
        security_contact="https://github.com/ErenYeager1836/orkskit/security",
        base_url=f"http://127.0.0.1:{port}",
        quarantine_delay_seconds=delay,
        documentation="https://github.com/ErenYeager1836/orkskit",
    )
    orks = Issuer(config, MemoryStore())

    async def demo(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] != "/demo/keys" or scope["method"] != "POST":
            await _send_json(send, 404, {"error": "not_found"})
            return
        raw = await _read_body(receive, 1024)
        try:
            body: Any = json.loads(raw or b"{}")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            await _send_json(send, 400, {"error": "invalid_request"})
            return
        immediate = body.get("self_revoke") == "immediate"
        key, _ = orks.issue("demo", tag="test", expires_in=86400, self_revoke_immediate=immediate)
        await _send_json(send, 200, {"key": key, "note": "throwaway demo key; guards nothing"})

    return OrksApp(orks, fallback=demo)
