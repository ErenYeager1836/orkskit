"""CAEP credential-change mapping (11.8)."""

from __future__ import annotations

import json

import pytest

from orkskit import keyformat
from orkskit.events import CAEP_CREDENTIAL_CHANGE, SetBuilder, event_to_dict
from orkskit.issuer import Issuer
from orkskit.model import Event, EventType, Principal

from .conftest import T0, FakeClock

jwt = pytest.importorskip("jwt")
rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")


def _events(issuer: Issuer) -> list[Event]:
    key, rec = issuer.issue("owner-1")
    issuer.revoke(
        {"key": key, "reason": "found_in_logs", "evidence_url": "https://e.example/x"},
        client_id="c",
    )
    issuer.cancel_quarantine(
        rec.digest, owner_id="owner-1", principal=Principal.HUMAN, acknowledge_evidence=True
    )
    issuer.owner_revoke(rec.digest, owner_id="owner-1")
    return list(issuer.store.pending_events())


def test_mapping_matches_spec_table(issuer: Issuer, clock: FakeClock) -> None:
    builder = SetBuilder("https://api.example.com", clock=clock)
    quarantined, cancelled, revoked = (builder.claims(e) for e in _events(issuer))
    assert quarantined is not None
    assert cancelled is not None
    assert revoked is not None

    q = quarantined["events"][CAEP_CREDENTIAL_CHANGE]
    assert q["change_type"] == "update"  # still live, so not "revoke"
    assert q["credential_type"] == "api_key"
    assert q["reason_admin"] == {"en": "quarantined: found_in_logs"}
    assert q["orks_state"] == "quarantined"
    assert q["orks_hard_revoke_at"] == "2027-01-15T09:00:00Z"
    assert q["orks_evidence_url"] == "https://e.example/x"
    assert quarantined["sub_id"]["format"] == "opaque"

    c = cancelled["events"][CAEP_CREDENTIAL_CHANGE]
    assert (c["change_type"], c["orks_state"]) == ("update", "active")
    assert c["reason_admin"] == {"en": "quarantine cancelled by owner"}
    assert c["initiating_entity"] == "user"

    r = revoked["events"][CAEP_CREDENTIAL_CHANGE]
    assert (r["change_type"], r["orks_state"]) == ("revoke", "revoked")
    assert r["reason_admin"] == {"en": "owner_request"}


def test_subject_is_key_digest_not_key(issuer: Issuer) -> None:
    key, rec = issuer.issue("o")
    issuer.revoke({"key": key}, client_id="c")
    [event] = issuer.store.pending_events()
    claims = SetBuilder("https://api.example.com").claims(event)
    assert claims is not None
    assert claims["sub_id"]["id"] == keyformat.key_digest(key) == rec.digest
    assert keyformat.parse(key).secret not in json.dumps(claims)
    assert keyformat.parse(key).secret not in json.dumps(event_to_dict(event))


def test_reports_have_no_caep_mapping() -> None:
    e = Event(EventType.REPORTED, "d", "o", T0)
    assert SetBuilder("https://a.example").claims(e) is None
    assert SetBuilder("https://a.example").sign(e, b"") is None


def test_signed_set_verifies() -> None:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    event = Event(EventType.REVOKED, "abc", "o", T0, reason="found_in_logs")
    token = SetBuilder("https://a.example", audience="https://siem.example").sign(
        event, pem, kid="k1"
    )
    assert token is not None
    header = jwt.get_unverified_header(token)
    assert header == {"alg": "RS256", "typ": "secevent+jwt", "kid": "k1"}
    claims = jwt.decode(
        token, private.public_key(), algorithms=["RS256"], audience="https://siem.example"
    )
    assert claims["events"][CAEP_CREDENTIAL_CHANGE]["change_type"] == "revoke"
