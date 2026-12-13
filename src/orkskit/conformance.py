"""Black-box conformance checks for an ORKS v0.2 issuer.

Run it against any issuer::

    orks conformance api.example.com
    orks conformance --base-url http://127.0.0.1:8080 --local --mint-path /demo/keys

Each check names the spec section and requirement level it tests. Checks only
send freshly minted random keys, which cannot belong to anyone, unless
``mint_path`` points at an issuer's demo minting endpoint, in which case the
full lifecycle (revoke, introspect, repeat report) is exercised on a throwaway
key the issuer itself issued.
"""

from __future__ import annotations

import enum
import http.client
import ipaddress
import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from orkskit import keyformat
from orkskit.reporter import HttpResponse, PinnedHttpsTransport, Transport

__all__ = ["Check", "Level", "LoopbackHttpTransport", "Result", "Status", "run"]


class Level(str, enum.Enum):
    MUST = "MUST"
    SHOULD = "SHOULD"
    MAY = "MAY"


class Status(str, enum.Enum):
    PASS = "pass"  # noqa: S105
    FAIL = "fail"
    SKIP = "skip"


@dataclass(frozen=True)
class Result:
    id: str
    section: str
    level: Level
    title: str
    status: Status
    detail: str = ""


@dataclass(frozen=True)
class Check:
    id: str
    section: str
    level: Level
    title: str


class LoopbackHttpTransport:
    """Plain HTTP to loopback addresses only, for testing local issuers."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: dict[str, str]
    ) -> HttpResponse:
        parts = urlsplit(url)
        host = parts.hostname or ""
        loopback = host == "localhost"
        if not loopback:
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = False
        if parts.scheme != "http" or not loopback:
            raise ValueError("LoopbackHttpTransport only talks plain HTTP to loopback")
        conn = http.client.HTTPConnection(host, parts.port or 80, timeout=self.timeout)
        try:
            conn.request(method, parts.path or "/", body=body, headers=headers)
            resp = conn.getresponse()
            return HttpResponse(
                resp.status, resp.read(1 << 16), {k.lower(): v for k, v in resp.getheaders()}
            )
        finally:
            conn.close()


class _Run:
    def __init__(
        self,
        base_url: str,
        transport: Transport,
        local: bool,
        mint_path: str | None,
    ) -> None:
        self.base = base_url.rstrip("/")
        self.transport = transport
        self.local = local
        self.mint_path = mint_path
        self.results: list[Result] = []
        self.doc: dict[str, Any] = {}
        self.issuer = urlsplit(self.base).hostname or ""

    def record(self, check: Check, ok: bool | None, detail: str = "") -> bool:
        status = Status.SKIP if ok is None else (Status.PASS if ok else Status.FAIL)
        self.results.append(
            Result(check.id, check.section, check.level, check.title, status, detail)
        )
        return bool(ok)

    def endpoint(self, name: str) -> str | None:
        url = self.doc.get(name)
        if not isinstance(url, str):
            return None
        if self.local:  # route to the server under test whatever origin it advertises
            p = urlsplit(url)
            return self.base + p.path
        return url

    def post(self, url: str, payload: Any) -> HttpResponse:
        return self.transport(
            "POST",
            url,
            json.dumps(payload).encode(),
            {"Content-Type": "application/json", "Accept": "application/json"},
        )

    @staticmethod
    def body(resp: HttpResponse) -> Any:
        try:
            return json.loads(resp.body)
        except ValueError:
            return None

    def fresh_key(self) -> str:
        return keyformat.mint(self.issuer).key


C = Check
DISCOVERY = C("D1", "4", Level.MUST, "Discovery document served as JSON at the well-known URI")
DISC_FIELDS = C("D2", "4", Level.MUST, "Discovery names this issuer and an endpoint")
DISC_HTTPS = C("D3", "4", Level.MUST, "Endpoints are HTTPS")
DISC_CACHE = C("D4", "4", Level.SHOULD, "Discovery is cacheable for at least 1 hour")
DISC_DELAY = C("D5", "6.2", Level.MUST, "Advertised quarantine delay is at most 72h")
DISC_ORIGIN = C("D6", "orkskit", Level.SHOULD, "Endpoints are on the issuer's own domain")
UNKNOWN = C("R1", "5.1, 5.2", Level.MUST, "Unknown key: 200 accepted, no authentication")
UNIFORM = C("R2", "5.2", Level.MUST, "Responses for different unknown keys are uniform")
PARTIAL = C("R3", "5.1", Level.MUST, "Partial key is rejected")
CHECKSUM = C("R4", "5.2", Level.SHOULD, "Checksum-invalid key is rejected before lookup")
URI_FORM = C("R5", "11.12", Level.SHOULD, "secret-token: URI form is accepted")
DOWNGRADE = C("R6", "6.4", Level.SHOULD, "Unauthenticated 'immediate' is downgraded to quarantine")
INTRO_UNKNOWN = C("I1", "7", Level.MUST, "Introspection of an unknown key answers 'unknown'")
INTRO_PARTIAL = C("I2", "7", Level.MUST, "Introspection rejects a partial key")
REPORT = C("P1", "11.7", Level.MUST, "Report endpoint answers 200 accepted")
LIFE_REVOKE = C("L1", "6.1", Level.MUST, "Revoking an issued key quarantines or revokes it")
LIFE_REPEAT = C("L2", "6.2", Level.SHOULD, "A repeat report does not extend the deadline")
LIFE_DELAY = C("L3", "6.2", Level.MUST, "Hard revoke is no later than the advertised delay")

ALL_CHECKS = (
    DISCOVERY,
    DISC_FIELDS,
    DISC_HTTPS,
    DISC_CACHE,
    DISC_DELAY,
    DISC_ORIGIN,
    UNKNOWN,
    UNIFORM,
    PARTIAL,
    CHECKSUM,
    URI_FORM,
    DOWNGRADE,
    INTRO_UNKNOWN,
    INTRO_PARTIAL,
    REPORT,
    LIFE_REVOKE,
    LIFE_REPEAT,
    LIFE_DELAY,
)


def _discovery(r: _Run) -> bool:
    try:
        resp = r.transport("GET", r.base + "/.well-known/api-key-config", None, {})
    except Exception as exc:
        r.record(DISCOVERY, False, str(exc))
        return False
    ctype = resp.headers.get("content-type", "").split(";")[0].strip()
    doc = r.body(resp)
    if not r.record(
        DISCOVERY,
        resp.status == 200 and ctype == "application/json" and isinstance(doc, dict),
        f"HTTP {resp.status}, content-type {ctype or 'missing'}",
    ):
        return False
    r.doc = doc
    if r.local and isinstance(doc.get("issuer"), str):
        r.issuer = doc["issuer"]
    ok = (
        doc.get("issuer") == r.issuer
        and isinstance(doc.get("orks_version"), str)
        and (
            isinstance(doc.get("revocation_endpoint"), str)
            or isinstance(doc.get("report_endpoint"), str)
        )
    )
    r.record(DISC_FIELDS, ok, f"issuer={doc.get('issuer')!r}")
    urls = [
        doc[n]
        for n in ("revocation_endpoint", "report_endpoint", "introspection_endpoint")
        if isinstance(doc.get(n), str)
    ]
    if r.local:
        r.record(DISC_HTTPS, None, "skipped in --local mode")
    else:
        r.record(DISC_HTTPS, all(u.startswith("https://") for u in urls), ", ".join(urls))
    cache = resp.headers.get("cache-control", "")
    max_age = 0
    for part in cache.split(","):
        name, _, value = part.strip().partition("=")
        if name == "max-age" and value.isdigit():
            max_age = int(value)
    r.record(DISC_CACHE, max_age >= 3600, cache or "no Cache-Control")
    if "quarantine" in doc.get("revocation_modes", []):
        delay = doc.get("quarantine_delay_seconds")
        r.record(DISC_DELAY, isinstance(delay, int) and 0 < delay <= 259200, f"{delay!r}")
    else:
        r.record(DISC_DELAY, None, "quarantine not advertised")
    if r.local:
        r.record(DISC_ORIGIN, None, "skipped in --local mode")
    else:
        hosts = [(urlsplit(u).hostname or "") for u in urls]
        r.record(
            DISC_ORIGIN,
            all(h == r.issuer or h.endswith("." + r.issuer) for h in hosts),
            ", ".join(hosts),
        )
    return True


def _revocation(r: _Run) -> None:
    url = r.endpoint("revocation_endpoint")
    if url is None:
        for c in (UNKNOWN, UNIFORM, PARTIAL, CHECKSUM, URI_FORM, DOWNGRADE):
            r.record(c, None, "no revocation_endpoint")
        return
    a, b = r.fresh_key(), r.fresh_key()
    ra, rb = r.post(url, {"key": a}), r.post(url, {"key": b})
    ba, bb = r.body(ra), r.body(rb)
    r.record(
        UNKNOWN,
        ra.status == 200 and isinstance(ba, dict) and ba.get("status") == "accepted",
        f"HTTP {ra.status} {ba}",
    )

    def shape(body: Any) -> Any:
        return (
            (sorted(body), body.get("status"), body.get("mode_applied"))
            if isinstance(body, dict)
            else body
        )

    r.record(UNIFORM, ra.status == rb.status and shape(ba) == shape(bb), f"{ba} vs {bb}")
    partial = r.post(url, {"key": a[:-4]})
    r.record(
        PARTIAL,
        partial.status == 400 or (r.body(partial) or {}).get("status") != "accepted",
        f"HTTP {partial.status}",
    )
    bad = a[:-1] + ("0" if a[-1] != "0" else "1")
    bad_resp = r.post(url, {"key": bad})
    r.record(CHECKSUM, bad_resp.status == 400, f"HTTP {bad_resp.status}")
    uri = r.post(url, {"key": "secret-token:" + r.fresh_key()})
    r.record(URI_FORM, uri.status == 200, f"HTTP {uri.status}")
    if "quarantine" in r.doc.get("revocation_modes", []):
        imm = r.body(r.post(url, {"key": r.fresh_key(), "mode": "immediate"}))
        r.record(
            DOWNGRADE, isinstance(imm, dict) and imm.get("mode_applied") == "quarantine", f"{imm}"
        )
    else:
        r.record(DOWNGRADE, None, "quarantine not advertised")


def _introspection(r: _Run) -> None:
    url = r.endpoint("introspection_endpoint")
    if url is None:
        r.record(INTRO_UNKNOWN, None, "no introspection_endpoint")
        r.record(INTRO_PARTIAL, None, "no introspection_endpoint")
        return
    resp = r.post(url, {"key": r.fresh_key()})
    r.record(
        INTRO_UNKNOWN,
        resp.status == 200 and r.body(resp) == {"state": "unknown"},
        f"HTTP {resp.status} {r.body(resp)}",
    )
    partial = r.post(url, {"key": r.fresh_key()[:-4]})
    r.record(INTRO_PARTIAL, partial.status == 400, f"HTTP {partial.status}")


def _report(r: _Run) -> None:
    url = r.endpoint("report_endpoint")
    if url is None:
        r.record(REPORT, None, "no report_endpoint")
        return
    resp = r.post(url, {"key": r.fresh_key(), "reason": "found_in_logs"})
    body = r.body(resp)
    r.record(
        REPORT,
        resp.status == 200 and isinstance(body, dict) and body.get("status") == "accepted",
        f"HTTP {resp.status}",
    )


def _lifecycle(r: _Run, now: Callable[[], float]) -> None:
    revoke_url = r.endpoint("revocation_endpoint")
    if r.mint_path is None or revoke_url is None:
        for c in (LIFE_REVOKE, LIFE_REPEAT, LIFE_DELAY):
            r.record(c, None, "no --mint-path given")
        return
    minted = r.body(r.post(r.base + r.mint_path, {}))
    key = minted.get("key") if isinstance(minted, dict) else None
    if not isinstance(key, str) or not keyformat.is_valid(key):
        for c in (LIFE_REVOKE, LIFE_REPEAT, LIFE_DELAY):
            r.record(c, False, f"mint endpoint returned {minted!r}")
        return
    started = now()
    first = r.body(r.post(revoke_url, {"key": key, "reason": "x-orkskit_conformance"}))
    intro_url = r.endpoint("introspection_endpoint")
    state = r.body(r.post(intro_url, {"key": key})) if intro_url else None
    applied = first.get("mode_applied") if isinstance(first, dict) else None
    ok = applied in ("quarantine", "immediate") and (
        state is None
        or state.get("state") == ("quarantined" if applied == "quarantine" else "revoked")
    )
    r.record(LIFE_REVOKE, ok, f"{first} then {state}")
    if applied != "quarantine":
        r.record(LIFE_REPEAT, None, "key was revoked immediately")
        r.record(LIFE_DELAY, None, "key was revoked immediately")
        return
    second = r.body(r.post(revoke_url, {"key": key}))
    r.record(
        LIFE_REPEAT,
        isinstance(second, dict) and second.get("hard_revoke_at") == first.get("hard_revoke_at"),
        f"{first.get('hard_revoke_at')} then {(second or {}).get('hard_revoke_at')}",
    )
    from datetime import datetime

    try:
        hard = datetime.strptime(first["hard_revoke_at"], "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except (KeyError, TypeError, ValueError):
        r.record(LIFE_DELAY, False, "hard_revoke_at missing or not RFC 3339")
        return
    delay = r.doc.get("quarantine_delay_seconds", 259200)
    r.record(LIFE_DELAY, hard <= started + float(delay) + 5, f"deadline in {hard - started:.0f}s")


def run(
    target: str,
    *,
    base_url: str | None = None,
    transport: Transport | None = None,
    local: bool = False,
    mint_path: str | None = None,
    now: Callable[[], float] | None = None,
) -> list[Result]:
    """Run every check against ``target`` (an issuer hostname) and return the results."""
    import time

    base = base_url or f"https://{target}"
    if transport is None:
        transport = LoopbackHttpTransport() if local else PinnedHttpsTransport()
    r = _Run(base, transport, local, mint_path)
    if not local:
        r.issuer = keyformat.normalize_issuer(target)
    if _discovery(r):
        _revocation(r)
        _introspection(r)
        _report(r)
        _lifecycle(r, now or time.time)
    return r.results


def passed(results: list[Result]) -> bool:
    """True if no MUST check failed."""
    return not any(x.status is Status.FAIL and x.level is Level.MUST for x in results)
