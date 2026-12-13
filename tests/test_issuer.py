"""Issuer state machine (6.1), public endpoints (5, 7, 11.7, 11.13) and owner channel (6.3)."""

from __future__ import annotations

from typing import Any

import pytest

from orkskit import keyformat
from orkskit.issuer import Issuer, IssuerConfig, OwnerActionError
from orkskit.model import EventType, KeyState, Principal, RevocationMode
from orkskit.ratelimit import RateLimiter, RateLimits
from orkskit.store import MemoryStore

from .conftest import FakeClock

CLIENT = "203.0.113.7"


def revoke(issuer: Issuer, key: str, **extra: Any) -> dict[str, Any]:
    r = issuer.revoke({"key": key, **extra}, client_id=CLIENT)
    assert r.status == 200, r.body
    return r.body


def events(issuer: Issuer) -> list[EventType]:
    return [e.type for e in issuer.store.pending_events()]


# --- Configuration ------------------------------------------------------------


@pytest.mark.parametrize("delay", [0, 72 * 3600 + 1])
def test_quarantine_delay_is_bounded(delay: int) -> None:
    with pytest.raises(ValueError, match="72h"):
        IssuerConfig("a.example", "mailto:s@a.example", quarantine_delay_seconds=delay)


def test_config_rejects_unregistered_constraint_without_x_prefix() -> None:
    with pytest.raises(ValueError, match="x- prefix"):
        IssuerConfig("a.example", "mailto:s@a.example", supported_constraints=("geo",))
    IssuerConfig("a.example", "mailto:s@a.example", supported_constraints=("x-geo",))


def test_config_requires_https_base_url() -> None:
    with pytest.raises(ValueError, match="https"):
        IssuerConfig("a.example", "mailto:s@a.example", base_url="http://a.example")


def test_config_normalizes_issuer() -> None:
    assert IssuerConfig("API.Example.COM.", "mailto:s@a.example").issuer == "api.example.com"


# --- Discovery ----------------------------------------------------------------


def test_discovery_document(issuer: Issuer) -> None:
    doc = issuer.discovery_document()
    assert doc["orks_version"] == "0.2"
    assert doc["issuer"] == "api.example.com"
    assert doc["revocation_endpoint"] == "https://api.example.com/orks/revoke"
    assert doc["report_endpoint"] == "https://api.example.com/orks/report"
    assert doc["quarantine_delay_seconds"] == 3600
    assert doc["accepted_key_formats"] == ["orks", "opaque"]
    assert doc["publishable_tags"] == ["pk"]
    assert doc["issuance_policies"] == ["self_revoke_immediate"]


# --- State machine ------------------------------------------------------------


def test_stranger_revocation_quarantines_then_hard_revokes(
    issuer: Issuer, clock: FakeClock
) -> None:
    key, _ = issuer.issue("owner-1")
    body = revoke(
        issuer,
        key,
        mode="immediate",  # downgraded for unauthenticated callers (6.4)
        reason="found_in_public_repository",
        evidence_url="https://github.com/acme/app/blob/main/a.py#L1",
        reporter_contact="mailto:r@example.org",
    )
    assert body["mode_applied"] == "quarantine"
    assert body["hard_revoke_at"] == "2027-01-15T09:00:00Z"
    v = issuer.verify(key)
    assert v.ok and v.state is KeyState.QUARANTINED
    assert v.restrictions == ("read_only", "rate_limited")
    [event] = issuer.store.pending_events()
    assert event.type is EventType.QUARANTINED
    assert event.evidence_url == "https://github.com/acme/app/blob/main/a.py#L1"

    clock.advance(3599)
    assert issuer.verify(key).ok
    clock.advance(1)  # no sweeper has run: revocation follows the clock
    v = issuer.verify(key)
    assert not v.ok and v.state is KeyState.REVOKED


def test_sweeper_persists_hard_revoke_and_notifies(issuer: Issuer, clock: FakeClock) -> None:
    key, rec = issuer.issue("owner-1")
    revoke(issuer, key)
    clock.advance(3600)
    assert issuer.sweep() == 1
    assert issuer.sweep() == 0
    stored = issuer.store.get(rec.digest)
    assert stored is not None and stored.state is KeyState.REVOKED
    assert events(issuer) == [EventType.QUARANTINED, EventType.REVOKED]


def test_second_report_keeps_original_deadline(issuer: Issuer, clock: FakeClock) -> None:
    key, _ = issuer.issue("o")
    first = revoke(issuer, key)
    clock.advance(600)
    assert revoke(issuer, key)["hard_revoke_at"] == first["hard_revoke_at"]
    assert events(issuer) == [EventType.QUARANTINED]


def test_self_revoke_immediate_key(issuer: Issuer) -> None:
    key, _ = issuer.issue("agent-run-42", self_revoke_immediate=True, expires_in=900)
    body = revoke(issuer, key, reason="task_complete")
    assert body == {"status": "accepted", "mode_applied": "immediate"}
    assert not issuer.verify(key).ok
    assert events(issuer) == [EventType.REVOKED]


def test_task_complete_alone_does_not_bypass_quarantine(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    assert revoke(issuer, key, reason="task_complete")["mode_applied"] == "quarantine"


def test_high_risk_tag_always_immediate(issuer: Issuer) -> None:
    key, _ = issuer.issue("o", tag="admin")
    assert revoke(issuer, key, mode="quarantine")["mode_applied"] == "immediate"


def test_immediate_only_issuer(store: Any, clock: FakeClock) -> None:
    cfg = IssuerConfig(
        "a.example", "mailto:s@a.example", revocation_modes=(RevocationMode.IMMEDIATE,)
    )
    iss = Issuer(cfg, store, clock=clock)
    key, _ = iss.issue("o")
    assert revoke(iss, key) == {"status": "accepted", "mode_applied": "immediate"}
    assert "quarantine_delay_seconds" not in iss.discovery_document()


def test_expiry(issuer: Issuer, clock: FakeClock) -> None:
    key, _ = issuer.issue("o", expires_in=60)
    clock.advance(60)
    assert issuer.verify(key).state is KeyState.REVOKED


# --- Anti-enumeration (5.2) ---------------------------------------------------


def test_unknown_revoked_and_foreign_keys_get_identical_responses(
    issuer: Issuer, clock: FakeClock
) -> None:
    unknown = keyformat.mint("api.example.com").key
    foreign = keyformat.mint("other.example").key
    revoked, _ = issuer.issue("o")
    issuer.revoke({"key": revoked}, client_id=CLIENT)
    clock.advance(3600)
    issuer.store.mark_delivered([e.id for e in issuer.store.pending_events() if e.id])

    bodies = [issuer.revoke({"key": k}, client_id=CLIENT) for k in (unknown, foreign, revoked)]
    assert bodies[0] == bodies[1] == bodies[2]
    assert bodies[0].body["mode_applied"] == "quarantine"
    # A fresh, active key quarantined at the same instant answers the same way.
    fresh, _ = issuer.issue("o")
    assert issuer.revoke({"key": fresh}, client_id=CLIENT) == bodies[0]


def test_revoked_key_lazily_persisted_on_revoke(issuer: Issuer, clock: FakeClock) -> None:
    key, rec = issuer.issue("o")
    revoke(issuer, key)
    clock.advance(3600)
    revoke(issuer, key)
    stored = issuer.store.get(rec.digest)
    assert stored is not None and stored.state is KeyState.REVOKED


@pytest.mark.parametrize(
    "body",
    [
        None,
        [],
        {},
        {"key": 123},
        {"key": "orks_api.example.com_short_000000"},
        {"key": "not-a-key"},
    ],
)
def test_malformed_requests_are_rejected(issuer: Issuer, body: Any) -> None:
    assert issuer.revoke(body, client_id=CLIENT).status == 400


def test_partial_key_is_rejected(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    assert issuer.revoke({"key": key[:-3]}, client_id=CLIENT).status == 400
    assert issuer.verify(key).state is KeyState.ACTIVE


def test_invalid_mode(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    assert issuer.revoke({"key": key, "mode": "nuke"}, client_id=CLIENT).body == {
        "error": "invalid_mode"
    }


def test_secret_token_uri_accepted(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    revoke(issuer, "secret-token:" + key)
    assert issuer.verify(key).state is KeyState.QUARANTINED


def test_reporter_fields_are_sanitized(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    revoke(
        issuer,
        key,
        reason="Click here to restore access",
        evidence_url="javascript:alert(1)",
        reporter_contact="mailto:x@y.z\nBcc: victim@example.com",
    )
    [event] = issuer.store.pending_events()
    assert event.reason == "other"
    assert event.evidence_url is None
    assert event.reporter_contact is None


def test_private_reason_codes_pass(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    revoke(issuer, key, reason="x-vendor_bulk_rotation")
    assert issuer.store.pending_events()[0].reason == "x-vendor_bulk_rotation"


# --- Rate limiting ------------------------------------------------------------


def test_rate_limit(config: IssuerConfig, clock: FakeClock) -> None:
    limits = RateLimits(per_client_burst=3, per_client_per_minute=1)
    iss = Issuer(config, MemoryStore(), RateLimiter(limits, clock=clock), clock=clock)
    key = keyformat.mint("api.example.com").key
    codes = [iss.revoke({"key": key}, client_id="c").status for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    assert iss.revoke({"key": key}, client_id="other").status == 200
    clock.advance(60)
    assert iss.revoke({"key": key}, client_id="c").status == 200


def test_bad_checksum_never_spends_store_lookups(config: IssuerConfig) -> None:
    class CountingStore(MemoryStore):
        lookups = 0

        def transaction(self) -> Any:
            CountingStore.lookups += 1
            return super().transaction()

    iss = Issuer(config, CountingStore())
    key = keyformat.mint("api.example.com").key
    bad = key[:-1] + ("A" if key[-1] != "A" else "B")
    for _ in range(50):
        iss.revoke({"key": bad}, client_id="c")
    assert CountingStore.lookups == 0


# --- Opaque tokens (11.13) ----------------------------------------------------


def test_opaque_token_revocation(issuer: Issuer) -> None:
    token = "sk_live_" + "a1B2" * 8
    issuer.register_opaque(token, "o")
    assert revoke(issuer, token)["mode_applied"] == "quarantine"
    assert issuer.verify(token).state is KeyState.QUARANTINED


def test_opaque_token_must_match_pattern(issuer: Issuer) -> None:
    assert issuer.revoke({"key": "sk_live_tooShort"}, client_id=CLIENT).status == 400
    with pytest.raises(ValueError):
        issuer.register_opaque("x" * 40, "o")


def test_opaque_disabled(store: Any) -> None:
    iss = Issuer(IssuerConfig("a.example", "mailto:s@a.example"), store)
    assert iss.revoke({"key": "x" * 40}, client_id=CLIENT).status == 400
    with pytest.raises(ValueError):
        iss.register_opaque("x" * 40, "o")


# --- Report tier (11.7) and introspection (7) -------------------------------


def test_report_notifies_without_state_change(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    r = issuer.report({"key": key, "reason": "found_in_logs"}, client_id=CLIENT)
    assert r.body == {"status": "accepted"}
    assert issuer.verify(key).state is KeyState.ACTIVE
    assert events(issuer) == [EventType.REPORTED]
    unknown = keyformat.mint("api.example.com").key
    assert issuer.report({"key": unknown}, client_id=CLIENT).body == {"status": "accepted"}


def test_introspection(issuer: Issuer, clock: FakeClock) -> None:
    key, _ = issuer.issue("o")

    def state() -> dict[str, Any]:
        return issuer.introspect({"key": key}, client_id=CLIENT).body

    assert state() == {"state": "active"}
    revoke(issuer, key)
    assert state() == {"state": "quarantined", "hard_revoke_at": "2027-01-15T09:00:00Z"}
    clock.advance(3600)
    assert state() == {"state": "revoked"}
    other = keyformat.mint("api.example.com").key
    assert issuer.introspect({"key": other}, client_id=CLIENT).body == {"state": "unknown"}
    assert issuer.introspect({"key": key[:-2]}, client_id=CLIENT).status == 400


def test_disabled_endpoints(store: Any) -> None:
    cfg = IssuerConfig(
        "a.example", "mailto:s@a.example", report_endpoint=False, introspection_endpoint=False
    )
    iss = Issuer(cfg, store)
    key, _ = iss.issue("o")
    assert iss.report({"key": key}, client_id=CLIENT).status == 404
    assert iss.introspect({"key": key}, client_id=CLIENT).status == 404
    doc = iss.discovery_document()
    assert "report_endpoint" not in doc and "introspection_endpoint" not in doc


# --- Owner channel (6.3, 11.10) -----------------------------------------------


def test_owner_cancel_requires_acknowledgment_and_human(issuer: Issuer) -> None:
    key, rec = issuer.issue("owner-1")
    revoke(issuer, key)
    with pytest.raises(OwnerActionError, match="human_required"):
        issuer.cancel_quarantine(
            rec.digest, owner_id="owner-1", principal=Principal.AGENT, acknowledge_evidence=True
        )
    with pytest.raises(OwnerActionError, match="acknowledgment_required"):
        issuer.cancel_quarantine(
            rec.digest, owner_id="owner-1", principal=Principal.HUMAN, acknowledge_evidence=False
        )
    with pytest.raises(OwnerActionError, match="not_found"):
        issuer.cancel_quarantine(
            rec.digest, owner_id="mallory", principal=Principal.HUMAN, acknowledge_evidence=True
        )
    assert issuer.verify(key).state is KeyState.QUARANTINED
    issuer.cancel_quarantine(
        rec.digest, owner_id="owner-1", principal=Principal.HUMAN, acknowledge_evidence=True
    )
    assert issuer.verify(key).state is KeyState.ACTIVE


def test_repeated_cancels_escalate(issuer: Issuer) -> None:
    key, rec = issuer.issue("o")
    for _ in range(2):
        revoke(issuer, key)
        issuer.cancel_quarantine(
            rec.digest, owner_id="o", principal=Principal.HUMAN, acknowledge_evidence=True
        )
    assert events(issuer)[-1] is EventType.ESCALATED
    assert events(issuer).count(EventType.ESCALATED) == 1


def test_cancel_requires_quarantine(issuer: Issuer) -> None:
    _, rec = issuer.issue("o")
    with pytest.raises(OwnerActionError, match="not_quarantined"):
        issuer.cancel_quarantine(
            rec.digest, owner_id="o", principal=Principal.HUMAN, acknowledge_evidence=True
        )


def test_expedite_and_owner_revoke(issuer: Issuer) -> None:
    key, rec = issuer.issue("o")
    with pytest.raises(OwnerActionError, match="not_quarantined"):
        issuer.expedite(rec.digest, owner_id="o")
    revoke(issuer, key)
    issuer.expedite(rec.digest, owner_id="o")
    assert issuer.verify(key).state is KeyState.REVOKED

    key2, rec2 = issuer.issue("o")
    issuer.owner_revoke(rec2.digest, owner_id="o")
    assert issuer.verify(key2).state is KeyState.REVOKED
    with pytest.raises(OwnerActionError, match="already_revoked"):
        issuer.owner_revoke(rec2.digest, owner_id="o")


# --- Issuance rules -----------------------------------------------------------


def test_publishable_keys_need_referrer(issuer: Issuer) -> None:
    with pytest.raises(ValueError, match="referrer"):
        issuer.issue("o", tag="pk")
    issuer.issue("o", tag="pk", constraints={"referrer": ["https://shop.example"]})


def test_unsupported_constraint(issuer: Issuer) -> None:
    with pytest.raises(ValueError, match="mtls"):
        issuer.issue("o", constraints={"mtls": "x"})


def test_key_is_never_stored(issuer: Issuer) -> None:
    key, rec = issuer.issue("o")
    secret = keyformat.parse(key).secret
    assert secret not in repr(issuer.store.get(rec.digest))


# --- Outbox delivery ----------------------------------------------------------


def test_failed_delivery_is_retried(issuer: Issuer) -> None:
    key, _ = issuer.issue("o")
    revoke(issuer, key)
    seen: list[EventType] = []

    def flaky(event: Any) -> None:
        if not seen:
            seen.append(event.type)
            raise ConnectionError("webhook down")
        seen.append(event.type)

    with pytest.raises(ConnectionError):
        issuer.deliver_events(flaky)
    assert issuer.deliver_events(flaky) == 1
    assert issuer.deliver_events(flaky) == 0
    assert seen == [EventType.QUARANTINED, EventType.QUARANTINED]
