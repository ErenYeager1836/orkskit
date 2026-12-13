"""Key format tests: spec vectors (11.6), ABNF edges (11.14) and properties."""

from __future__ import annotations

import contextlib
import string
import zlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from orkskit import keyformat as kf

ORKS_VECTOR = "orks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE_15KzgI"


# --- Spec vectors (section 11.6) -------------------------------------------


def test_asf_reference_vector() -> None:
    assert kf.checksum("0" * 27) == "2MvMGi"


def test_orks_reference_vector() -> None:
    assert kf.checksum("orks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE") == "15KzgI"
    k = kf.parse(ORKS_VECTOR)
    assert (k.tag, k.issuer, k.check) == (None, "api.example.com", "15KzgI")


def test_maximum_crc_encodes_as_spec_says() -> None:
    assert kf._encode_base62(0xFFFFFFFF, 6) == "4gfFC3"


def test_checksum_matches_zlib_crc32() -> None:
    body = "orks-live_a.b_" + "z" * 22
    n = zlib.crc32(body.encode())
    digits = [kf.BASE62.index(c) for c in kf.checksum(body)]
    value = 0
    for d in digits:
        value = value * 62 + d
    assert value == n


def test_spec_vector_is_listed_for_reporters_to_skip() -> None:
    assert ORKS_VECTOR in kf.SPEC_TEST_VECTORS


# --- ABNF edges (section 11.14) ---------------------------------------------


def _with_check(body: str) -> str:
    return f"{body}_{kf.checksum(body)}"


@pytest.mark.parametrize(
    "body",
    [
        "orks_a_" + "A" * 22,  # single-label issuer, minimum secret
        "orks_example.com_" + "9" * 86,  # maximum secret
        "orks-live_api.example.com_" + "a" * 27,
        "orks-12345678_x.y_" + "b" * 27,  # 8-character tag
        "orks_" + ".".join(["a" * 63] * 3) + "." + "b" * 61 + "_" + "c" * 27,  # 253-char issuer
        "orks_xn--bcher-kva.example_" + "d" * 27,  # IDN A-label
        "orks_a-b.c-d_" + "e" * 27,
    ],
)
def test_valid_edges(body: str) -> None:
    assert kf.is_valid(_with_check(body))


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("ORKS_example.com_" + "A" * 27, "start"),  # literal is case-sensitive (%s)
        ("orks-LIVE_example.com_" + "A" * 27, "start"),  # tag is lowercase only
        ("orks-123456789_example.com_" + "A" * 27, "start"),  # 9-character tag
        ("orks-_example.com_" + "A" * 27, "start"),
        ("orks_Example.com_" + "A" * 27, "issuer"),
        ("orks_-example.com_" + "A" * 27, "issuer"),
        ("orks_example-.com_" + "A" * 27, "issuer"),
        ("orks_example..com_" + "A" * 27, "issuer"),
        ("orks_" + "a" * 64 + ".com_" + "A" * 27, "issuer"),  # 64-char label
        ("orks_" + ".".join(["a" * 63] * 4) + "_" + "A" * 27, "issuer"),  # 255 chars
        ("orks_example.com_" + "A" * 21, "secret"),
        ("orks_example.com_" + "A" * 87, "longer|secret"),
        ("orks_example.com_" + "A" * 26 + "+", "secret"),
    ],
)
def test_invalid_edges(body: str, reason: str) -> None:
    with pytest.raises(kf.InvalidKey, match=reason):
        kf.parse(_with_check(body))


def test_wrong_checksum_is_rejected() -> None:
    bad = ORKS_VECTOR[:-1] + ("J" if ORKS_VECTOR[-1] != "J" else "K")
    with pytest.raises(kf.InvalidKey, match="checksum"):
        kf.parse(bad)


@pytest.mark.parametrize(
    "value",
    ["", "orks", "orks_a_b", "orks_a_b_c_d", "x" * 10_000, "orks_ä.com_" + "A" * 27 + "_000000"],
)
def test_garbage_is_rejected(value: str) -> None:
    assert not kf.is_valid(value)


def test_error_messages_do_not_echo_the_key() -> None:
    bad = ORKS_VECTOR[:-1] + "x"
    with pytest.raises(kf.InvalidKey) as info:
        kf.parse(bad)
    assert "4Zq9mLpX" not in str(info.value)


# --- secret-token: carriage (section 11.12) --------------------------------


@pytest.mark.parametrize("scheme", ["secret-token:", "SECRET-TOKEN:", "Secret-Token:"])
def test_secret_token_uri_is_stripped(scheme: str) -> None:
    assert kf.parse(scheme + ORKS_VECTOR).key == ORKS_VECTOR


def test_checksum_never_covers_scheme() -> None:
    body = "secret-token:orks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE"
    assert not kf.is_valid(body + "_" + kf.checksum(body))


# --- Minting ----------------------------------------------------------------


def test_mint_produces_valid_recommended_key() -> None:
    k = kf.mint("API.Example.com.", tag="live")
    assert k.issuer == "api.example.com"
    assert k.tag == "live"
    assert len(k.secret) == kf.RECOMMENDED_SECRET_LENGTH
    assert kf.parse(k.key) == k


def test_mint_converts_idn_to_a_label() -> None:
    assert kf.mint("bücher.example").issuer == "xn--bcher-kva.example"


def test_mint_keys_are_unique() -> None:
    assert len({kf.mint("a.example").key for _ in range(500)}) == 500


@pytest.mark.parametrize("length", [21, 87])
def test_mint_rejects_out_of_range_lengths(length: int) -> None:
    with pytest.raises(ValueError):
        kf.mint("a.example", secret_length=length)


def test_mint_rejects_bad_tag() -> None:
    with pytest.raises(ValueError):
        kf.mint("a.example", tag="Live")


def test_mint_rejects_bad_issuer() -> None:
    with pytest.raises(kf.InvalidKey):
        kf.mint("under_score.example")


def test_repr_never_contains_secret() -> None:
    k = kf.mint("a.example")
    assert k.secret not in repr(k)
    assert k.secret not in str(k)
    assert k.secret[:-4] not in k.redacted()
    assert k.check not in k.redacted()


def test_digest_is_base64url_sha256_and_ignores_scheme() -> None:
    d = kf.key_digest(ORKS_VECTOR)
    assert len(d) == 43 and "=" not in d
    assert kf.key_digest("secret-token:" + ORKS_VECTOR) == d


# --- Finding keys in text ---------------------------------------------------


def test_find_keys_in_text() -> None:
    k1, k2 = kf.mint("a.example"), kf.mint("b.example", tag="test")
    text = f'API_KEY="{k1.key}"\nurl = "secret-token:{k2.key}" # rotate me\n'
    found = list(kf.find_keys(text))
    assert [m.key.key for m in found] == [k1.key, k2.key]
    assert [m.uri_form for m in found] == [False, True]
    assert text[found[0].start : found[0].end] == k1.key


def test_find_keys_skips_bad_checksums_and_embedded_tokens() -> None:
    k = kf.mint("a.example")
    corrupted = k.key[:-1] + ("0" if k.key[-1] != "0" else "1")
    text = f"{corrupted} x{k.key} {k.key}x works_{k.key[5:]} {k.key}"
    assert [m.start for m in kf.find_keys(text)] == [text.rindex(k.key)]


# --- Properties -------------------------------------------------------------

labels = st.from_regex(r"[a-z0-9](?:[a-z0-9-]{0,10}[a-z0-9])?", fullmatch=True)
issuers = st.lists(labels, min_size=1, max_size=4).map(".".join)
tags = st.none() | st.from_regex(r"[0-9a-z]{1,8}", fullmatch=True)


@given(issuer=issuers, tag=tags, length=st.integers(22, 86))
def test_mint_parse_round_trip(issuer: str, tag: str | None, length: int) -> None:
    k = kf.mint(issuer, tag=tag, secret_length=length)
    assert kf.parse(k.key) == k
    assert [m.key for m in kf.find_keys(f"x = {k.key};")] == [k]


@given(
    pos=st.integers(min_value=0),
    char=st.sampled_from(string.ascii_letters + string.digits + "-._"),
)
def test_any_single_character_change_is_caught(pos: int, char: str) -> None:
    key = ORKS_VECTOR
    i = pos % len(key)
    if key[i] == char:
        return
    assert not kf.is_valid(key[:i] + char + key[i + 1 :])


@given(st.text(max_size=400))
def test_parse_never_raises_anything_but_invalid_key(value: str) -> None:
    with contextlib.suppress(kf.InvalidKey):
        kf.parse(value)
    list(kf.find_keys(value))
