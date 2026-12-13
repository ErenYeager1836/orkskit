"""Report a leaked key to its issuer, safely.

The reporter reads keys that may have been planted by an attacker, and an ORKS
key names the host the reporter will connect to. So every outbound request is
guarded:

* the key must pass the checksum, and spec test vectors are never acted on;
* the issuer hostname is resolved once, every resolved address must be public
  (no loopback, private, link-local, CGNAT, multicast or reserved ranges, and
  IPv4-mapped, 6to4 and Teredo IPv6 forms are unwrapped first), and the TCP
  connection goes to that checked address so DNS rebinding cannot swap it;
* TLS is verified against the issuer hostname; HTTPS only; redirects are not
  followed; responses are capped in size and time;
* the discovery document must name the same issuer, and the endpoint it gives
  must be on the issuer host or a subdomain of it, so a discovery document
  cannot make the reporter send a full key to a third party;
* it always asks for ``quarantine``, never ``immediate``;
* nothing is sent unless ``dry_run=False``.
"""

from __future__ import annotations

import enum
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from orkskit import __version__, keyformat
from orkskit.keyformat import InvalidKey, OrksKey

__all__ = [
    "Action",
    "Discovery",
    "HttpResponse",
    "Outcome",
    "PinnedHttpsTransport",
    "Reporter",
    "ReporterError",
    "Transport",
    "check_public_address",
]

DISCOVERY_PATH = "/.well-known/api-key-config"
MAX_RESPONSE_BYTES = 64 * 1024
USER_AGENT = f"orkskit/{__version__} (+https://github.com/ErenYeager1836/orkskit)"

Resolver = Callable[[str, int], Iterable[str]]


class ReporterError(Exception):
    """A request was refused or failed. ``code`` matches an :class:`Action` value."""

    def __init__(self, code: Action, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class Action(str, enum.Enum):
    DRY_RUN = "dry_run"
    REVOKED = "revocation_requested"
    REPORTED = "report_sent"
    SKIPPED_TEST_VECTOR = "skipped_test_vector"
    SKIPPED_PUBLISHABLE = "skipped_publishable"
    NO_ENDPOINT = "no_endpoint"
    UNSAFE_DESTINATION = "unsafe_destination"
    DISCOVERY_FAILED = "discovery_failed"
    ENDPOINT_ERROR = "endpoint_error"


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)


Transport = Callable[[str, str, "bytes | None", "dict[str, str]"], HttpResponse]
"""``(method, url, body, headers) -> HttpResponse``."""


def _unwrap(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[Any]:
    out: list[Any] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        for inner in (addr.ipv4_mapped, addr.sixtofour):
            if inner is not None:
                out.append(inner)
        if addr.teredo is not None:
            out.extend(addr.teredo)
    return out


def check_public_address(ip: str) -> None:
    """Raise :class:`ReporterError` unless ``ip`` is a public unicast address."""
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError as exc:
        raise ReporterError(Action.UNSAFE_DESTINATION, "resolver returned a non-IP") from exc
    for a in _unwrap(addr):
        if not a.is_global or a.is_multicast or a.is_reserved or a.is_unspecified:
            raise ReporterError(Action.UNSAFE_DESTINATION, f"{ip} is not a public address")


def _system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


class _PinnedConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float, ctx: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._ip = ip
        self._ctx = ctx

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)


class PinnedHttpsTransport:
    """HTTPS client that connects only to checked public addresses."""

    def __init__(
        self,
        *,
        resolver: Resolver = _system_resolver,
        timeout: float = 10.0,
        ssl_context: ssl.SSLContext | None = None,
        allow_private: bool = False,
    ) -> None:
        self.resolver = resolver
        self.timeout = timeout
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.allow_private = allow_private

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: dict[str, str]
    ) -> HttpResponse:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise ReporterError(Action.UNSAFE_DESTINATION, "only https URLs are allowed")
        host, port = parts.hostname, parts.port or 443
        try:
            addresses = list(self.resolver(host, port))
        except OSError as exc:
            raise ReporterError(Action.DISCOVERY_FAILED, f"cannot resolve {host}") from exc
        if not addresses:
            raise ReporterError(Action.DISCOVERY_FAILED, f"no addresses for {host}")
        if not self.allow_private:
            for ip in addresses:  # every answer must be safe, not just the first
                check_public_address(ip)
        conn = _PinnedConnection(host, addresses[0], port, self.timeout, self.ssl_context)
        try:
            target = parts.path or "/"
            if parts.query:
                target += "?" + parts.query
            conn.request(method, target, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise ReporterError(Action.ENDPOINT_ERROR, "response too large")
            return HttpResponse(resp.status, data, {k.lower(): v for k, v in resp.getheaders()})
        except (OSError, http.client.HTTPException) as exc:
            raise ReporterError(Action.ENDPOINT_ERROR, f"request to {host} failed: {exc}") from exc
        finally:
            conn.close()


@dataclass(frozen=True)
class Discovery:
    issuer: str
    orks_version: str
    revocation_endpoint: str | None
    report_endpoint: str | None
    security_contact: str | None
    publishable_tags: tuple[str, ...]
    raw: dict[str, Any]


@dataclass(frozen=True)
class Outcome:
    """What happened to one key. Holds the redacted key and digest, never the key."""

    action: Action
    issuer: str
    key_redacted: str
    key_sha256: str
    detail: str = ""
    mode_applied: str | None = None
    hard_revoke_at: str | None = None
    endpoint: str | None = None
    security_contact: str | None = None
    location: str | None = None

    @property
    def ok(self) -> bool:
        return self.action in (Action.DRY_RUN, Action.REVOKED, Action.REPORTED)

    def to_dict(self) -> dict[str, Any]:
        return {k: (v.value if isinstance(v, Action) else v) for k, v in self.__dict__.items()}


def _host_within(host: str, issuer: str) -> bool:
    return host == issuer or host.endswith("." + issuer)


class Reporter:
    """Discovers issuers and requests revocation of leaked ORKS keys."""

    def __init__(
        self,
        *,
        transport: Transport | None = None,
        reporter_contact: str | None = None,
        endpoint_allowlist: Iterable[str] = (),
        revoke_publishable: bool = False,
        min_interval_per_issuer: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.transport: Transport = transport or PinnedHttpsTransport()
        self.reporter_contact = reporter_contact
        self.endpoint_allowlist = frozenset(h.lower() for h in endpoint_allowlist)
        self.revoke_publishable = revoke_publishable
        self.min_interval = min_interval_per_issuer
        self._clock = clock
        self._sleep = sleep
        self._cache: dict[str, Discovery | ReporterError] = {}
        self._last_call: dict[str, float] = {}
        self._lock = threading.Lock()

    # --- Discovery --------------------------------------------------------

    def discover(self, issuer: str) -> Discovery:
        """Fetch and validate ``https://{issuer}/.well-known/api-key-config``.

        Results, including failures, are cached for the life of the reporter.
        """
        with self._lock:
            cached = self._cache.get(issuer)
        if isinstance(cached, Discovery):
            return cached
        if isinstance(cached, ReporterError):
            raise cached
        try:
            found = self._fetch_discovery(issuer)
        except ReporterError as exc:
            with self._lock:
                self._cache[issuer] = exc
            raise
        with self._lock:
            self._cache[issuer] = found
        return found

    def _fetch_discovery(self, issuer: str) -> Discovery:
        resp = self._call(
            issuer, "GET", f"https://{issuer}{DISCOVERY_PATH}", None, {"Accept": "application/json"}
        )
        if resp.status != 200:
            raise ReporterError(Action.DISCOVERY_FAILED, f"discovery returned HTTP {resp.status}")
        ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ReporterError(Action.DISCOVERY_FAILED, "discovery is not application/json")
        try:
            doc = json.loads(resp.body)
        except (ValueError, RecursionError) as exc:
            raise ReporterError(Action.DISCOVERY_FAILED, "discovery is not valid JSON") from exc
        if not isinstance(doc, dict):
            raise ReporterError(Action.DISCOVERY_FAILED, "discovery is not a JSON object")
        if doc.get("issuer") != issuer:
            raise ReporterError(
                Action.UNSAFE_DESTINATION, "discovery names a different issuer than the key"
            )
        version = doc.get("orks_version")
        if not isinstance(version, str) or not version.startswith("0."):
            raise ReporterError(Action.DISCOVERY_FAILED, "unsupported orks_version")

        def endpoint(name: str) -> str | None:
            url = doc.get(name)
            if url is None:
                return None
            if not isinstance(url, str):
                raise ReporterError(Action.DISCOVERY_FAILED, f"{name} is not a string")
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            if parts.scheme != "https" or parts.username or parts.password or not host:
                raise ReporterError(Action.UNSAFE_DESTINATION, f"{name} must be a plain https URL")
            if not (_host_within(host, issuer) or host in self.endpoint_allowlist):
                raise ReporterError(
                    Action.UNSAFE_DESTINATION,
                    f"{name} points to {host}, outside the issuer's domain",
                )
            return url

        contact = doc.get("security_contact")
        tags = doc.get("publishable_tags", [])
        return Discovery(
            issuer=issuer,
            orks_version=version,
            revocation_endpoint=endpoint("revocation_endpoint"),
            report_endpoint=endpoint("report_endpoint"),
            security_contact=contact if isinstance(contact, str) else None,
            publishable_tags=tuple(t for t in tags if isinstance(t, str))
            if isinstance(tags, list)
            else (),
            raw=doc,
        )

    # --- Revocation -------------------------------------------------------

    def revoke(
        self,
        key: str | OrksKey,
        *,
        dry_run: bool = True,
        reason: str = "found_in_public_repository",
        evidence_url: str | None = None,
        location: str | None = None,
    ) -> Outcome:
        """Discover the key's issuer and ask it to quarantine the key.

        Never raises for network or policy problems: the returned
        :class:`Outcome` says what happened.
        """
        if isinstance(key, str):
            try:
                key = keyformat.parse(key)
            except InvalidKey as exc:
                raise ValueError(f"not a valid ORKS key: {exc}") from None

        def outcome(action: Action, detail: str = "", **kw: Any) -> Outcome:
            return Outcome(
                action, key.issuer, key.redacted(), key.digest, detail, location=location, **kw
            )

        if key.key in keyformat.SPEC_TEST_VECTORS:
            return outcome(Action.SKIPPED_TEST_VECTOR, "published spec example")
        try:
            disc = self.discover(key.issuer)
        except ReporterError as exc:
            return outcome(exc.code, exc.detail)

        if key.tag is not None and key.tag in disc.publishable_tags and not self.revoke_publishable:
            return outcome(
                Action.SKIPPED_PUBLISHABLE,
                "issuer declares this key class publishable (11.9); informational only",
                security_contact=disc.security_contact,
            )
        url = disc.revocation_endpoint or disc.report_endpoint
        if url is None:
            return outcome(
                Action.NO_ENDPOINT,
                "issuer offers no revocation or report endpoint",
                security_contact=disc.security_contact,
            )
        action = Action.REVOKED if url == disc.revocation_endpoint else Action.REPORTED
        if dry_run:
            return outcome(
                Action.DRY_RUN,
                f"would POST to {url}",
                endpoint=url,
                security_contact=disc.security_contact,
            )

        payload: dict[str, Any] = {"key": key.key, "reason": reason}
        if action is Action.REVOKED:
            payload["mode"] = "quarantine"
        if evidence_url and evidence_url.startswith("https://"):
            payload["evidence_url"] = evidence_url
        if self.reporter_contact:
            payload["reporter_contact"] = self.reporter_contact
        try:
            resp = self._call(
                key.issuer,
                "POST",
                url,
                json.dumps(payload).encode(),
                {"Content-Type": "application/json", "Accept": "application/json"},
            )
        except ReporterError as exc:
            return outcome(exc.code, exc.detail, endpoint=url)
        if resp.status != 200:
            return outcome(Action.ENDPOINT_ERROR, f"HTTP {resp.status}", endpoint=url)
        try:
            body = json.loads(resp.body)
        except ValueError:
            body = None
        if not isinstance(body, dict) or body.get("status") != "accepted":
            return outcome(Action.ENDPOINT_ERROR, "response was not 'accepted'", endpoint=url)
        mode = body.get("mode_applied")
        hard = body.get("hard_revoke_at")
        return outcome(
            action,
            endpoint=url,
            mode_applied=mode if isinstance(mode, str) else None,
            hard_revoke_at=hard if isinstance(hard, str) else None,
            security_contact=disc.security_contact,
        )

    def _call(
        self, issuer: str, method: str, url: str, body: bytes | None, headers: dict[str, str]
    ) -> HttpResponse:
        with self._lock:
            last = self._last_call.get(issuer)
            now = self._clock()
            wait = 0.0 if last is None else self.min_interval - (now - last)
            self._last_call[issuer] = now + max(wait, 0.0)
        if wait > 0:
            self._sleep(wait)
        return self.transport(method, url, body, {"User-Agent": USER_AGENT, **headers})
