"""ORKS key format: mint, parse, validate and find keys.

Implements ORKS Draft v0.2 section 3 as tightened by the proposed resolutions
in section 11.1 (raw-domain issuer), 11.6 (exact CRC-32 encoding), 11.12
(``secret-token:`` carriage) and 11.14 (ABNF)::

    orks-key   = %s"orks" [vendor-tag] "_" issuer "_" secret "_" check
    vendor-tag = "-" 1*8(DIGIT / %x61-7A)
    issuer     = hostname        ; RFC 1123 LDH, lowercase, A-labels, <= 253 octets
    secret     = 22*86(base62)   ; per-character uniform CSPRNG
    check      = 6(base62)       ; CRC-32 per 11.6, zero-padded
    base62     = DIGIT / %x41-5A / %x61-7A

This module has no third-party dependencies so that scanners can vendor it.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets as _secrets
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

__all__ = [
    "BASE62",
    "MAX_KEY_LENGTH",
    "RECOMMENDED_SECRET_LENGTH",
    "SPEC_TEST_VECTORS",
    "InvalidKey",
    "KeyMatch",
    "OrksKey",
    "checksum",
    "find_keys",
    "is_valid",
    "key_digest",
    "mint",
    "normalize_issuer",
    "parse",
    "redact",
    "strip_carriage",
]

BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
"""Base62 alphabet, digit values 0..61 in this order (11.14)."""

MIN_SECRET_LENGTH = 22
MAX_SECRET_LENGTH = 86
RECOMMENDED_SECRET_LENGTH = 27
"""About 160 bits, matching the ASF scannable token standard (11.6)."""

CHECK_LENGTH = 6
MAX_TAG_LENGTH = 8
MAX_ISSUER_LENGTH = 253
MAX_LABEL_LENGTH = 63

MAX_KEY_LENGTH = (
    len("orks-") + MAX_TAG_LENGTH + 1 + MAX_ISSUER_LENGTH + 1 + MAX_SECRET_LENGTH + 1 + CHECK_LENGTH
)

_URI_SCHEME = "secret-token:"

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_TAG_RE = re.compile(r"[0-9a-z]{1,8}")
_LABEL_RE = re.compile(_LABEL)
_SECRET_RE = re.compile(r"[0-9A-Za-z]{22,86}")
_CHECK_RE = re.compile(r"[0-9A-Za-z]{6}")

# Used by find_keys(). Boundaries keep it from matching inside a longer token:
# no word character, '-', '.' or ':' directly before "orks" (the URI scheme is
# matched explicitly), and no base62 character directly after the check.
_FIND_RE = re.compile(
    r"(?<![0-9A-Za-z_.\-])"
    r"(?P<uri>(?i:secret-token:))?"
    r"(?P<key>orks(?:-[0-9a-z]{1,8})?"
    rf"_{_LABEL}(?:\.{_LABEL})*"
    r"_[0-9A-Za-z]{22,86}"
    r"_[0-9A-Za-z]{6})"
    r"(?![0-9A-Za-z])"
)

SPEC_TEST_VECTORS: frozenset[str] = frozenset(
    {
        # ORKS v0.2 section 11.6 reference vector.
        "orks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE_15KzgI",
    }
)
"""Example keys published in the spec. Reporters must never act on these."""


class InvalidKey(ValueError):
    """Raised when a string is not a valid ORKS v0.2 key.

    The message names the rule that failed but never echoes the input, so it is
    safe to log.
    """


@dataclass(frozen=True, slots=True)
class OrksKey:
    """A parsed, checksum-valid ORKS key."""

    key: str
    """The canonical bare key (no ``secret-token:`` prefix)."""
    tag: str | None
    """Vendor tag without the leading ``-``, for example ``live`` or ``pk``."""
    issuer: str
    """Issuer hostname, lowercase, IDNs as A-labels."""
    secret: str
    check: str

    @property
    def prefix(self) -> str:
        return "orks" if self.tag is None else f"orks-{self.tag}"

    @property
    def digest(self) -> str:
        """Base64url SHA-256 of the key, used as its stored and logged identifier."""
        return key_digest(self.key)

    def redacted(self) -> str:
        return redact(self.key)

    def __repr__(self) -> str:  # never put the secret in reprs or tracebacks
        return f"OrksKey(prefix={self.prefix!r}, issuer={self.issuer!r}, key={self.redacted()!r})"

    __str__ = __repr__


def _encode_base62(n: int, width: int) -> str:
    out = []
    for _ in range(width):
        n, r = divmod(n, 62)
        out.append(BASE62[r])
    if n:
        raise ValueError("value does not fit in the requested width")
    return "".join(reversed(out))


def checksum(body: str) -> str:
    """Return the 6-character ORKS check for ``body``.

    ``body`` is everything before the final ``_``: ``orks[-tag]_{issuer}_{secret}``.
    IEEE 802.3 CRC-32 (what :func:`zlib.crc32` computes) over the ASCII bytes,
    base62, most significant digit first, left-padded with ``0`` (11.6).
    """
    return _encode_base62(zlib.crc32(body.encode("ascii")), CHECK_LENGTH)


def normalize_issuer(issuer: str) -> str:
    """Normalize an issuer domain to the form ORKS keys carry.

    Lowercases, strips one trailing dot and converts internationalized names to
    A-labels. Raises :class:`InvalidKey` if the result is not an LDH hostname.
    """
    name = issuer.strip().rstrip(".")
    try:
        name.encode("ascii")
    except UnicodeEncodeError:
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InvalidKey("issuer is not a valid internationalized domain name") from exc
    name = name.lower()
    _check_issuer(name)
    return name


def _check_issuer(name: str) -> None:
    if not name or len(name) > MAX_ISSUER_LENGTH:
        raise InvalidKey("issuer must be 1 to 253 characters")
    for label in name.split("."):
        if len(label) > MAX_LABEL_LENGTH or not _LABEL_RE.fullmatch(label):
            raise InvalidKey("issuer is not a lowercase LDH hostname")


def strip_carriage(value: str) -> str:
    """Remove a leading ``secret-token:`` URI scheme (case-insensitive, 11.12)."""
    if value[: len(_URI_SCHEME)].lower() == _URI_SCHEME:
        return value[len(_URI_SCHEME) :]
    return value


def parse(value: str) -> OrksKey:
    """Parse and validate an ORKS key, accepting the ``secret-token:`` form.

    Raises :class:`InvalidKey` if the syntax or checksum is wrong.
    """
    if not isinstance(value, str):
        raise InvalidKey("key must be a string")
    key = strip_carriage(value)
    if len(key) > MAX_KEY_LENGTH:
        raise InvalidKey("key is longer than the ORKS maximum")
    if not key.isascii():
        raise InvalidKey("key contains non-ASCII characters")
    parts = key.split("_")
    if len(parts) != 4:
        raise InvalidKey("key must have four '_'-separated segments")
    prefix, issuer, secret, check = parts

    tag: str | None
    if prefix == "orks":
        tag = None
    elif prefix.startswith("orks-") and _TAG_RE.fullmatch(prefix[5:]):
        tag = prefix[5:]
    else:
        raise InvalidKey("key must start with 'orks' or 'orks-<tag>'")

    _check_issuer(issuer)
    if not _SECRET_RE.fullmatch(secret):
        raise InvalidKey("secret must be 22 to 86 base62 characters")
    if not _CHECK_RE.fullmatch(check):
        raise InvalidKey("check must be 6 base62 characters")

    body = key[: key.rindex("_")]
    if checksum(body) != check:
        raise InvalidKey("checksum does not match")
    return OrksKey(key=key, tag=tag, issuer=issuer, secret=secret, check=check)


def is_valid(value: str) -> bool:
    """Return True if ``value`` is a syntactically valid, checksum-valid ORKS key."""
    try:
        parse(value)
    except InvalidKey:
        return False
    return True


def mint(
    issuer: str,
    *,
    tag: str | None = None,
    secret_length: int = RECOMMENDED_SECRET_LENGTH,
) -> OrksKey:
    """Mint a new key for ``issuer``.

    Each secret character is drawn independently and uniformly from the base62
    alphabet with :mod:`secrets` (11.14), so there is no padding rule and no
    short encodings.
    """
    if not MIN_SECRET_LENGTH <= secret_length <= MAX_SECRET_LENGTH:
        raise ValueError("secret_length must be between 22 and 86")
    if tag is not None and not _TAG_RE.fullmatch(tag):
        raise ValueError("tag must be 1 to 8 characters of [0-9a-z]")
    host = normalize_issuer(issuer)
    secret = "".join(_secrets.choice(BASE62) for _ in range(secret_length))
    prefix = "orks" if tag is None else f"orks-{tag}"
    body = f"{prefix}_{host}_{secret}"
    return parse(f"{body}_{checksum(body)}")


@dataclass(frozen=True, slots=True)
class KeyMatch:
    """A checksum-valid key found in text."""

    key: OrksKey
    start: int
    """Offset of the match in the searched text, including any URI scheme."""
    end: int
    uri_form: bool
    """True if the key was written as ``secret-token:orks_...``."""


def find_keys(text: str) -> Iterator[KeyMatch]:
    """Yield every checksum-valid ORKS key in ``text``.

    Strings that look like keys but fail the checksum are skipped, which is
    what removes scanner false positives (3.3).
    """
    for m in _FIND_RE.finditer(text):
        try:
            parsed = parse(m.group("key"))
        except InvalidKey:
            continue
        yield KeyMatch(
            key=parsed, start=m.start(), end=m.end(), uri_form=m.group("uri") is not None
        )


def key_digest(key: str) -> str:
    """Base64url (unpadded) SHA-256 of the canonical key.

    This is the CAEP ``opaque`` subject construction in 11.8. orkskit uses it
    everywhere it needs to identify a key without holding the key.
    """
    raw = hashlib.sha256(strip_carriage(key).encode("utf-8")).digest()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def redact(key: str) -> str:
    """Return a loggable form: prefix, issuer and the last 4 secret characters.

    The check segment is left out on purpose: it is a CRC of the secret and
    would narrow a brute-force search by 32 bits.
    """
    try:
        k = parse(key)
    except InvalidKey:
        return "<invalid key>"
    return f"{k.prefix}_{k.issuer}_…{k.secret[-4:]}"
