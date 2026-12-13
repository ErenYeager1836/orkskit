"""Data types shared by the issuer, its stores and the HTTP layer."""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field, replace
from typing import Any

__all__ = [
    "MAX_QUARANTINE_DELAY_SECONDS",
    "REGISTERED_REASONS",
    "Event",
    "EventType",
    "KeyRecord",
    "KeyState",
    "Principal",
    "Report",
    "RevocationMode",
    "effective_state",
    "validate_reason",
]

MAX_QUARANTINE_DELAY_SECONDS = 72 * 3600
"""Section 6.2: the quarantine delay MUST NOT exceed 72 hours."""

REGISTERED_REASONS = frozenset(
    {
        "found_in_public_repository",
        "found_in_paste_site",
        "found_in_logs",
        "found_in_client_bundle",
        "suspected_compromise",
        "task_complete",
        "owner_request",
        "other",
    }
)
"""Reason codes orkskit accepts without an ``x-`` prefix (5.1, 6.5, 11.4)."""

_X_REASON = re.compile(r"x-[a-z0-9_]{1,48}")


def validate_reason(reason: str) -> bool:
    """Return True if ``reason`` is registered or a well-formed ``x-`` private value (11.4)."""
    return reason in REGISTERED_REASONS or bool(_X_REASON.fullmatch(reason))


class KeyState(str, enum.Enum):
    ACTIVE = "active"
    QUARANTINED = "quarantined"
    REVOKED = "revoked"


class RevocationMode(str, enum.Enum):
    IMMEDIATE = "immediate"
    QUARANTINE = "quarantine"


class Principal(str, enum.Enum):
    """Who is acting through the authenticated owner channel (6.3, 11.10)."""

    HUMAN = "human"
    AGENT = "agent"


@dataclass(frozen=True, slots=True)
class Report:
    """Reporter-supplied context, forwarded to the key owner (5.1)."""

    reason: str | None = None
    evidence_url: str | None = None
    reporter_contact: str | None = None
    received_at: float = 0.0


@dataclass(frozen=True, slots=True)
class KeyRecord:
    """What the issuer stores about a key. The key itself is never stored."""

    digest: str
    """Base64url SHA-256 of the canonical key (see keyformat.key_digest)."""
    owner_id: str
    created_at: float
    state: KeyState = KeyState.ACTIVE
    tag: str | None = None
    expires_at: float | None = None
    self_revoke_immediate: bool = False
    """Section 6.5 issuance policy: possession-based revocation is instant."""
    scopes: tuple[str, ...] = ()
    constraints: dict[str, Any] = field(default_factory=dict)
    hard_revoke_at: float | None = None
    revoked_at: float | None = None
    last_report: Report | None = None
    cancel_count: int = 0
    report_count: int = 0

    def evolve(self, **changes: Any) -> KeyRecord:
        return replace(self, **changes)


def effective_state(record: KeyRecord, now: float) -> KeyState:
    """The state a key is really in at ``now``.

    Expiry and the end of quarantine are applied here, from the clock, so a
    quarantined key is revoked on time even if no background job runs (9).
    """
    if record.state is KeyState.REVOKED:
        return KeyState.REVOKED
    if record.expires_at is not None and now >= record.expires_at:
        return KeyState.REVOKED
    if record.state is KeyState.QUARANTINED:
        if record.hard_revoke_at is None or now >= record.hard_revoke_at:
            return KeyState.REVOKED
        return KeyState.QUARANTINED
    return KeyState.ACTIVE


class EventType(str, enum.Enum):
    QUARANTINED = "quarantined"
    REVOKED = "revoked"
    QUARANTINE_CANCELLED = "quarantine_cancelled"
    REPORTED = "reported"
    ESCALATED = "escalated"


@dataclass(frozen=True, slots=True)
class Event:
    """A state change or report the owner must hear about (6.2, 11.7, 11.8)."""

    type: EventType
    digest: str
    owner_id: str
    occurred_at: float
    reason: str | None = None
    evidence_url: str | None = None
    reporter_contact: str | None = None
    hard_revoke_at: float | None = None
    id: int | None = None
    """Assigned by the store's outbox."""
