"""The issuer side of ORKS: issue, verify, revoke, quarantine, report.

:class:`Issuer` holds all protocol logic and knows nothing about HTTP, so it
can sit behind the bundled ASGI app (:mod:`orkskit.asgi`) or any framework.
Public operations take the parsed JSON body and a client identifier and return
a :class:`PublicResponse`.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from orkskit import keyformat
from orkskit.keyformat import InvalidKey
from orkskit.model import (
    MAX_QUARANTINE_DELAY_SECONDS,
    Event,
    EventType,
    KeyRecord,
    KeyState,
    Principal,
    Report,
    RevocationMode,
    effective_state,
    validate_reason,
)
from orkskit.ratelimit import RateLimiter
from orkskit.store import KeyStore

__all__ = [
    "Issuer",
    "IssuerConfig",
    "OwnerActionError",
    "PublicResponse",
    "Verification",
]

KNOWN_CONSTRAINTS = frozenset({"ip_allowlist", "expiry", "scopes", "mtls", "referrer"})
MAX_FIELD_LENGTH = 2048
_CONTACT_RE = re.compile(r"(mailto:[^\s<>\"]{3,318}|https://[^\s<>\"]{1,2040})")


def iso8601(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class IssuerConfig:
    """Everything an issuer advertises in discovery and enforces at its endpoints."""

    issuer: str
    """The issuer hostname that appears in its keys, e.g. ``api.example.com``."""
    security_contact: str
    """RFC 9116-style fallback contact, e.g. ``mailto:security@example.com`` (4)."""
    base_url: str | None = None
    """Where the endpoints are served. Defaults to ``https://{issuer}``."""
    revocation_modes: tuple[RevocationMode, ...] = (
        RevocationMode.IMMEDIATE,
        RevocationMode.QUARANTINE,
    )
    quarantine_delay_seconds: int = 86_400
    quarantine_restrictions: tuple[str, ...] = ("read_only", "rate_limited")
    supported_constraints: tuple[str, ...] = ("expiry", "scopes")
    immediate_tags: tuple[str, ...] = ()
    """Key classes (by vendor tag) that are always revoked immediately (6.4)."""
    publishable_tags: tuple[str, ...] = ()
    """Vendor tags for keys meant to be public, e.g. ``("pk",)`` (11.9)."""
    self_revoke_immediate: bool = True
    """Offer the ``self_revoke_immediate`` issuance policy (6.5)."""
    report_endpoint: bool = True
    report_sla_seconds: int = 14 * 86_400
    introspection_endpoint: bool = True
    accept_opaque: bool = False
    """Accept non-ORKS tokens at the endpoints (11.13)."""
    opaque_pattern: str | None = None
    """Full-match regex an opaque token must satisfy before any lookup (11.13 step 4)."""
    opaque_min_length: int = 32
    key_patterns: tuple[str, ...] = ()
    """Patterns of the opaque keys this issuer issues, published for scanners (11.13 step 5)."""
    event_stream: str | None = None
    documentation: str | None = None
    cancel_escalation_threshold: int = 2
    """Cancels of the same key after which an escalation event is raised (6.3)."""
    discovery_max_age: int = 3600

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", keyformat.normalize_issuer(self.issuer))
        if not self.revocation_modes:
            raise ValueError("revocation_modes must not be empty")
        if RevocationMode.QUARANTINE in self.revocation_modes and not (
            0 < self.quarantine_delay_seconds <= MAX_QUARANTINE_DELAY_SECONDS
        ):
            raise ValueError("quarantine_delay_seconds must be between 1 and 259200 (72h, 6.2)")
        unknown = set(self.supported_constraints) - KNOWN_CONSTRAINTS
        if any(not c.startswith("x-") for c in unknown):
            raise ValueError(f"unregistered constraints need an x- prefix: {sorted(unknown)}")
        if not _CONTACT_RE.fullmatch(self.security_contact):
            raise ValueError("security_contact must be a mailto: or https: URI")
        if self.base_url is not None and not self.base_url.startswith(
            ("https://", "http://127.0.0.1", "http://localhost")
        ):
            raise ValueError("base_url must use https (4)")
        if self.accept_opaque and self.opaque_min_length < 16:
            raise ValueError("opaque_min_length must be at least 16")
        if self.opaque_pattern is not None:
            re.compile(self.opaque_pattern)

    @property
    def endpoint_base(self) -> str:
        return (self.base_url or f"https://{self.issuer}").rstrip("/")

    @property
    def stranger_mode(self) -> RevocationMode:
        """Mode applied to unauthenticated revocations (6.4)."""
        if RevocationMode.QUARANTINE in self.revocation_modes:
            return RevocationMode.QUARANTINE
        return RevocationMode.IMMEDIATE


@dataclass(frozen=True, slots=True)
class PublicResponse:
    status: int
    body: dict[str, Any]
    headers: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class Verification:
    """Result of checking a presented key on the issuer's own API."""

    ok: bool
    state: KeyState | None
    restrictions: tuple[str, ...] = ()
    record: KeyRecord | None = None


class OwnerActionError(Exception):
    """An owner action was refused. ``code`` is stable and safe to show."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class EventSink(Protocol):
    def __call__(self, event: Event) -> None: ...


_BAD_KEY = PublicResponse(
    400, {"error": "invalid_key", "detail": "a complete, checksum-valid key is required"}
)
_BAD_REQUEST = PublicResponse(400, {"error": "invalid_request"})
_BAD_MODE = PublicResponse(400, {"error": "invalid_mode"})
_RATE_LIMITED = PublicResponse(429, {"error": "rate_limited"}, (("Retry-After", "60"),))


@dataclass
class _Submitted:
    digest: str
    opaque: bool
    tag: str | None = None
    foreign: bool = False
    """An ORKS key naming another issuer: can never be ours."""


@dataclass
class Issuer:
    config: IssuerConfig
    store: KeyStore
    rate_limiter: RateLimiter = field(default_factory=RateLimiter)
    clock: Callable[[], float] = time.time

    # --- Discovery (4) -----------------------------------------------------

    def discovery_document(self) -> dict[str, Any]:
        c = self.config
        base = c.endpoint_base
        doc: dict[str, Any] = {
            "orks_version": "0.2",
            "issuer": c.issuer,
            "revocation_endpoint": f"{base}/orks/revoke",
            "security_contact": c.security_contact,
            "revocation_modes": [m.value for m in c.revocation_modes],
        }
        if c.introspection_endpoint:
            doc["introspection_endpoint"] = f"{base}/orks/introspect"
        if RevocationMode.QUARANTINE in c.revocation_modes:
            doc["quarantine_delay_seconds"] = c.quarantine_delay_seconds
            doc["quarantine_restrictions"] = list(c.quarantine_restrictions)
        doc["supported_constraints"] = list(c.supported_constraints)
        if c.self_revoke_immediate:
            doc["issuance_policies"] = ["self_revoke_immediate"]
        if c.report_endpoint:
            doc["report_endpoint"] = f"{base}/orks/report"
            doc["report_sla_seconds"] = c.report_sla_seconds
        doc["accepted_key_formats"] = ["orks", "opaque"] if c.accept_opaque else ["orks"]
        if c.key_patterns:
            doc["key_patterns"] = list(c.key_patterns)
        if c.publishable_tags:
            doc["publishable_tags"] = list(c.publishable_tags)
        if c.event_stream:
            doc["event_stream"] = c.event_stream
            doc["event_subject_format"] = "sha256-key"
        if c.documentation:
            doc["documentation"] = c.documentation
        return doc

    # --- Issuance and verification ------------------------------------------

    def issue(
        self,
        owner_id: str,
        *,
        tag: str | None = None,
        expires_in: float | None = None,
        scopes: Sequence[str] = (),
        constraints: Mapping[str, Any] | None = None,
        self_revoke_immediate: bool = False,
        secret_length: int = keyformat.RECOMMENDED_SECRET_LENGTH,
    ) -> tuple[str, KeyRecord]:
        """Mint and store a key. Returns the key (show it once) and its record."""
        constraints = dict(constraints or {})
        bad = set(constraints) - set(self.config.supported_constraints)
        if bad:
            raise ValueError(f"constraints not supported by this issuer: {sorted(bad)}")
        if self_revoke_immediate and not self.config.self_revoke_immediate:
            raise ValueError("this issuer does not offer self_revoke_immediate")
        if (
            tag is not None
            and tag in self.config.publishable_tags
            and "referrer" not in constraints
        ):
            raise ValueError("publishable keys must carry a referrer constraint (11.9)")
        key = keyformat.mint(self.config.issuer, tag=tag, secret_length=secret_length)
        now = self.clock()
        record = KeyRecord(
            digest=key.digest,
            owner_id=owner_id,
            created_at=now,
            tag=tag,
            expires_at=None if expires_in is None else now + expires_in,
            self_revoke_immediate=self_revoke_immediate,
            scopes=tuple(scopes),
            constraints=constraints,
        )
        with self.store.transaction() as tx:
            tx.put(record)
        return key.key, record

    def register_opaque(self, token: str, owner_id: str, **attrs: Any) -> KeyRecord:
        """Register an existing non-ORKS token so it can be revoked through ORKS (11.13)."""
        if not self.config.accept_opaque:
            raise ValueError("accept_opaque is off")
        if not self._opaque_ok(token):
            raise ValueError("token does not match this issuer's opaque format")
        record = KeyRecord(
            digest=keyformat.key_digest(token), owner_id=owner_id, created_at=self.clock(), **attrs
        )
        with self.store.transaction() as tx:
            tx.put(record)
        return record

    def verify(self, presented: str) -> Verification:
        """Check a key presented to the issuer's own API.

        Quarantined keys still work but carry the advertised restrictions, which
        the caller MUST enforce (6.2).
        """
        sub = self._identify(presented)
        if sub is None or sub.foreign:
            return Verification(False, None)
        record = self.store.get(sub.digest)
        if record is None:
            return Verification(False, None)
        state = effective_state(record, self.clock())
        if state is KeyState.REVOKED:
            return Verification(False, state, record=record)
        restrictions = self.config.quarantine_restrictions if state is KeyState.QUARANTINED else ()
        return Verification(True, state, restrictions, record)

    # --- Public endpoints (5, 7, 11.7) -------------------------------------

    def revoke(self, body: object, *, client_id: str) -> PublicResponse:
        parsed = self._parse_public(body, client_id)
        if isinstance(parsed, PublicResponse):
            return parsed
        sub, report = parsed
        if not isinstance(body, Mapping):  # pragma: no cover - _parse_public checked it
            return _BAD_REQUEST
        mode = body.get("mode")
        if mode is not None and mode not in ("immediate", "quarantine"):
            return _BAD_MODE

        now = self.clock()
        if sub.foreign:
            return self._synthetic(now)
        with self.store.transaction() as tx:
            record = tx.get(sub.digest)
            if record is None:
                return self._synthetic(now)
            state = effective_state(record, now)
            if state is KeyState.REVOKED:
                if record.state is not KeyState.REVOKED:
                    self._persist_revoked(tx, record, now, record.last_report)
                return self._synthetic(now)
            if state is KeyState.QUARANTINED:
                tx.put(record.evolve(last_report=report, report_count=record.report_count + 1))
                return self._accepted(RevocationMode.QUARANTINE, record.hard_revoke_at)
            # ACTIVE
            if self._revokes_immediately(record):
                self._persist_revoked(tx, record, now, report)
                return self._accepted(RevocationMode.IMMEDIATE, None)
            hard = now + self.config.quarantine_delay_seconds
            tx.put(
                record.evolve(
                    state=KeyState.QUARANTINED,
                    hard_revoke_at=hard,
                    last_report=report,
                    report_count=record.report_count + 1,
                )
            )
            tx.enqueue(self._event(EventType.QUARANTINED, record, now, report, hard))
            return self._accepted(RevocationMode.QUARANTINE, hard)

    def report(self, body: object, *, client_id: str) -> PublicResponse:
        if not self.config.report_endpoint:
            return PublicResponse(404, {"error": "not_found"})
        parsed = self._parse_public(body, client_id)
        if isinstance(parsed, PublicResponse):
            return parsed
        sub, report = parsed
        accepted = PublicResponse(200, {"status": "accepted"})
        if sub.foreign:
            return accepted
        now = self.clock()
        with self.store.transaction() as tx:
            record = tx.get(sub.digest)
            if record is None or effective_state(record, now) is KeyState.REVOKED:
                return accepted
            tx.put(record.evolve(last_report=report, report_count=record.report_count + 1))
            tx.enqueue(self._event(EventType.REPORTED, record, now, report, record.hard_revoke_at))
        return accepted

    def introspect(self, body: object, *, client_id: str) -> PublicResponse:
        if not self.config.introspection_endpoint:
            return PublicResponse(404, {"error": "not_found"})
        if not isinstance(body, Mapping) or not isinstance(body.get("key"), str):
            return _BAD_REQUEST
        sub = self._identify(body["key"])
        if sub is None:
            return _BAD_KEY
        if not self.rate_limiter.allow(client_id, opaque=sub.opaque):
            return _RATE_LIMITED
        record = None if sub.foreign else self.store.get(sub.digest)
        if record is None:
            return PublicResponse(200, {"state": "unknown"})
        state = effective_state(record, self.clock())
        out: dict[str, Any] = {"state": state.value}
        if state is KeyState.QUARANTINED and record.hard_revoke_at is not None:
            out["hard_revoke_at"] = iso8601(record.hard_revoke_at)
        return PublicResponse(200, out)

    # --- Owner channel (6.3); the caller has already authenticated the owner --

    def cancel_quarantine(
        self,
        digest: str,
        *,
        owner_id: str,
        principal: Principal,
        acknowledge_evidence: bool,
    ) -> KeyRecord:
        if principal is not Principal.HUMAN:
            raise OwnerActionError("human_required", "agents must not cancel a quarantine (11.10)")
        now = self.clock()
        with self.store.transaction() as tx:
            record = self._owned(tx, digest, owner_id)
            if effective_state(record, now) is not KeyState.QUARANTINED:
                raise OwnerActionError("not_quarantined")
            if not acknowledge_evidence:
                raise OwnerActionError(
                    "acknowledgment_required",
                    "cancelling quarantine on a leaked key is almost always wrong; rotate instead",
                )
            updated = record.evolve(
                state=KeyState.ACTIVE, hard_revoke_at=None, cancel_count=record.cancel_count + 1
            )
            tx.put(updated)
            tx.enqueue(self._event(EventType.QUARANTINE_CANCELLED, record, now, record.last_report))
            if updated.cancel_count >= self.config.cancel_escalation_threshold:
                tx.enqueue(self._event(EventType.ESCALATED, record, now, record.last_report))
            return updated

    def expedite(self, digest: str, *, owner_id: str) -> KeyRecord:
        """Owner turns a quarantine into an immediate revoke (6.3)."""
        now = self.clock()
        with self.store.transaction() as tx:
            record = self._owned(tx, digest, owner_id)
            if effective_state(record, now) is not KeyState.QUARANTINED:
                raise OwnerActionError("not_quarantined")
            return self._persist_revoked(tx, record, now, record.last_report)

    def owner_revoke(self, digest: str, *, owner_id: str) -> KeyRecord:
        """Immediate revoke through the authenticated owner channel (6.4)."""
        now = self.clock()
        with self.store.transaction() as tx:
            record = self._owned(tx, digest, owner_id)
            if effective_state(record, now) is KeyState.REVOKED:
                raise OwnerActionError("already_revoked")
            return self._persist_revoked(
                tx, record, now, Report(reason="owner_request", received_at=now)
            )

    # --- Background work ----------------------------------------------------

    def sweep(self, limit: int = 100) -> int:
        """Persist hard revokes whose time has come and queue their events.

        Not needed for correctness (state is computed from the clock), only so
        owners hear about the revoke promptly. Returns how many keys it revoked.
        """
        now = self.clock()
        done = 0
        for due in self.store.quarantined_due(now, limit):
            with self.store.transaction() as tx:
                record = tx.get(due.digest)
                if (
                    record is not None
                    and record.state is KeyState.QUARANTINED
                    and effective_state(record, now) is KeyState.REVOKED
                ):
                    self._persist_revoked(tx, record, now, record.last_report)
                    done += 1
        return done

    def deliver_events(self, sink: EventSink, limit: int = 100) -> int:
        """Hand pending outbox events to ``sink``; an event is retried until it succeeds."""
        sent: list[int] = []
        try:
            for event in self.store.pending_events(limit):
                sink(event)
                if event.id is not None:
                    sent.append(event.id)
        finally:
            if sent:
                self.store.mark_delivered(sent)
        return len(sent)

    # --- Internals ----------------------------------------------------------

    def _opaque_ok(self, token: str) -> bool:
        c = self.config
        if len(token) < c.opaque_min_length or len(token) > 512 or not token.isascii():
            return False
        if c.opaque_pattern is not None:
            return re.fullmatch(c.opaque_pattern, token) is not None
        return token.isprintable() and " " not in token

    def _identify(self, value: str) -> _Submitted | None:
        bare = keyformat.strip_carriage(value)
        if bare.startswith("orks"):
            try:
                key = keyformat.parse(bare)
            except InvalidKey:
                return None
            return _Submitted(key.digest, False, key.tag, foreign=key.issuer != self.config.issuer)
        if self.config.accept_opaque and self._opaque_ok(bare):
            return _Submitted(keyformat.key_digest(bare), True)
        return None

    def _parse_public(
        self, body: object, client_id: str
    ) -> PublicResponse | tuple[_Submitted, Report]:
        if not isinstance(body, Mapping) or not isinstance(body.get("key"), str):
            return _BAD_REQUEST
        sub = self._identify(body["key"])
        if sub is None:
            return _BAD_KEY
        if not self.rate_limiter.allow(client_id, opaque=sub.opaque):
            return _RATE_LIMITED
        return sub, self._report_from(body)

    def _report_from(self, body: Mapping[str, Any]) -> Report:
        reason = body.get("reason")
        if not isinstance(reason, str) or not reason:
            reason = None
        elif not validate_reason(reason):
            reason = "other"
        evidence = body.get("evidence_url")
        if not (
            isinstance(evidence, str)
            and evidence.startswith("https://")
            and len(evidence) <= MAX_FIELD_LENGTH
            and evidence.isprintable()
        ):
            evidence = None
        contact = body.get("reporter_contact")
        if not (isinstance(contact, str) and _CONTACT_RE.fullmatch(contact)):
            contact = None
        return Report(reason, evidence, contact, self.clock())

    def _revokes_immediately(self, record: KeyRecord) -> bool:
        return (
            record.self_revoke_immediate
            or (record.tag is not None and record.tag in self.config.immediate_tags)
            or RevocationMode.QUARANTINE not in self.config.revocation_modes
        )

    def _persist_revoked(
        self, tx: Any, record: KeyRecord, now: float, report: Report | None
    ) -> KeyRecord:
        updated = record.evolve(
            state=KeyState.REVOKED, revoked_at=now, hard_revoke_at=None, last_report=report
        )
        tx.put(updated)
        tx.enqueue(self._event(EventType.REVOKED, record, now, report))
        return updated

    @staticmethod
    def _owned(tx: Any, digest: str, owner_id: str) -> KeyRecord:
        record: KeyRecord | None = tx.get(digest)
        # Unknown key and someone else's key look the same to the caller.
        if record is None or record.owner_id != owner_id:
            raise OwnerActionError("not_found")
        return record

    @staticmethod
    def _event(
        kind: EventType,
        record: KeyRecord,
        now: float,
        report: Report | None,
        hard_revoke_at: float | None = None,
    ) -> Event:
        return Event(
            type=kind,
            digest=record.digest,
            owner_id=record.owner_id,
            occurred_at=now,
            reason=report.reason if report else None,
            evidence_url=report.evidence_url if report else None,
            reporter_contact=report.reporter_contact if report else None,
            hard_revoke_at=hard_revoke_at,
        )

    def _accepted(self, mode: RevocationMode, hard: float | None) -> PublicResponse:
        body: dict[str, Any] = {"status": "accepted", "mode_applied": mode.value}
        if hard is not None:
            body["hard_revoke_at"] = iso8601(hard)
        return PublicResponse(200, body)

    def _synthetic(self, now: float) -> PublicResponse:
        """The response for unknown, foreign and already-revoked keys (5.2)."""
        mode = self.config.stranger_mode
        hard = (
            now + self.config.quarantine_delay_seconds
            if mode is RevocationMode.QUARANTINE
            else None
        )
        return self._accepted(mode, hard)
