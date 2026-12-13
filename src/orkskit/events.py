"""Owner notification events and their CAEP ``credential-change`` mapping (11.8).

ORKS state transitions are mapped onto OpenID CAEP ``credential-change`` Security
Event Tokens (RFC 8417) as section 11.8 proposes:

=========================  ===============  ====================================
ORKS transition            CAEP change_type  ORKS claims
=========================  ===============  ====================================
ACTIVE -> QUARANTINED      ``update``        ``orks_state``, ``orks_hard_revoke_at``,
                                             ``orks_evidence_url``
-> REVOKED                 ``revoke``        ``orks_state``
QUARANTINED -> ACTIVE      ``update``        ``orks_state``
=========================  ===============  ====================================

The subject is ``{"format": "opaque", "id": <base64url SHA-256 of the key>}``,
the ``sha256-key`` construction from 11.8, so the event identifies the key to
its owner without disclosing it. Reports and escalations have no CAEP
equivalent and are not turned into SETs.

Signing needs the ``caep`` extra (``pip install orkskit[caep]``).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from orkskit.issuer import iso8601
from orkskit.model import Event, EventType

__all__ = ["CAEP_CREDENTIAL_CHANGE", "SetBuilder", "event_to_dict"]

CAEP_CREDENTIAL_CHANGE = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
SET_MEDIA_TYPE = "secevent+jwt"

_INITIATOR = {
    EventType.QUARANTINED: "system",
    EventType.REVOKED: "policy",
    EventType.QUARANTINE_CANCELLED: "user",
}


def event_to_dict(event: Event) -> dict[str, Any]:
    """A plain JSON form of an event, for logs or simple webhooks. Never contains the key."""
    out: dict[str, Any] = {
        "type": event.type.value,
        "key_sha256": event.digest,
        "owner_id": event.owner_id,
        "occurred_at": iso8601(event.occurred_at),
    }
    for name in ("reason", "evidence_url", "reporter_contact"):
        value = getattr(event, name)
        if value is not None:
            out[name] = value
    if event.hard_revoke_at is not None:
        out["hard_revoke_at"] = iso8601(event.hard_revoke_at)
    return out


@dataclass
class SetBuilder:
    """Builds (and optionally signs) CAEP credential-change SETs for ORKS events."""

    issuer_url: str
    """The SET ``iss``, normally ``https://{issuer}``."""
    audience: str | None = None
    clock: Callable[[], float] = time.time

    def claims(self, event: Event) -> dict[str, Any] | None:
        """The SET claims for ``event``, or None if it has no CAEP mapping."""
        if event.type is EventType.QUARANTINED:
            change, state = "update", "quarantined"
            reason = f"quarantined: {event.reason or 'reported'}"
        elif event.type is EventType.REVOKED:
            change, state = "revoke", "revoked"
            reason = event.reason or "revoked"
        elif event.type is EventType.QUARANTINE_CANCELLED:
            change, state = "update", "active"
            reason = "quarantine cancelled by owner"
        else:
            return None
        body: dict[str, Any] = {
            "credential_type": "api_key",  # proposed in 11.8; not yet in CAEP
            "change_type": change,
            "event_timestamp": int(event.occurred_at),
            "initiating_entity": _INITIATOR[event.type],
            "reason_admin": {"en": reason},
            "orks_state": state,
        }
        if event.type is EventType.QUARANTINED:
            if event.hard_revoke_at is not None:
                body["orks_hard_revoke_at"] = iso8601(event.hard_revoke_at)
            if event.evidence_url is not None:
                body["orks_evidence_url"] = event.evidence_url
        claims: dict[str, Any] = {
            "iss": self.issuer_url,
            "iat": int(self.clock()),
            "jti": uuid.uuid4().hex,
            "sub_id": {"format": "opaque", "id": event.digest},
            "events": {CAEP_CREDENTIAL_CHANGE: body},
        }
        if self.audience is not None:
            claims["aud"] = self.audience
        return claims

    def sign(self, event: Event, private_key_pem: bytes, kid: str | None = None) -> str | None:
        """Return the signed SET (RS256, as the CAEP interop profile requires) or None."""
        claims = self.claims(event)
        if claims is None:
            return None
        try:
            import jwt
        except ImportError as exc:  # pragma: no cover - exercised only without the extra
            raise RuntimeError("signing SETs needs: pip install 'orkskit[caep]'") from exc
        headers: dict[str, Any] = {"typ": SET_MEDIA_TYPE}
        if kid is not None:
            headers["kid"] = kid
        token: str = jwt.encode(claims, private_key_pem, algorithm="RS256", headers=headers)
        return token
