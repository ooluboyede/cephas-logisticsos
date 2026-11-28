"""Non-production OIDC JWT access-token verification; trusted key delivery is external."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from typing import NoReturn
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class AuthenticationDenied(ValueError):
    """Unverified or unacceptable credentials."""


def _deny() -> NoReturn:
    raise AuthenticationDenied("credential denied")


def _b64(value: object, limit: int) -> bytes:
    if not isinstance(value, str) or not 0 < len(value) <= limit:
        _deny()
    if re.fullmatch(r"[A-Za-z0-9_-]+", value) is None:
        _deny()
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except ValueError:
        _deny()
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        _deny()
    return decoded


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _deny()
        result[key] = value
    return result


def _constant(value: str) -> NoReturn:
    _deny()


def _object(raw: bytes) -> dict[str, object]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError):
        _deny()
    if not isinstance(value, dict):
        _deny()
    return dict(value)


def _integer(value: object) -> int:
    if type(value) is not int or not 0 <= value < 2**63:
        _deny()
    return value


def _kid(value: object) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", value) is None:
        _deny()
    return value


@dataclass(frozen=True, slots=True)
class TrustPolicy:
    issuer: str
    audience: str
    max_token_lifetime: int = 3600
    max_key_age: int = 300

    def __post_init__(self) -> None:
        try:
            parsed = urlsplit(self.issuer)
            valid = (
                parsed.scheme == "https"
                and bool(parsed.hostname)
                and parsed.username is None
                and parsed.password is None
                and not parsed.query
                and not parsed.fragment
                and self.issuer.isascii()
                and not any(c.isspace() for c in self.issuer)
            )
        except ValueError:
            _deny()
        if not valid or not self.audience or len(self.audience) > 256:
            _deny()
        if not 1 <= _integer(self.max_token_lifetime) <= 3600:
            _deny()
        if not 1 <= _integer(self.max_key_age) <= 300:
            _deny()


@dataclass(frozen=True, slots=True)
class KeySnapshot:
    issuer: str
    fetched_at: int
    keys: tuple[tuple[str, rsa.RSAPublicKey], ...]


def parse_jwks(policy: TrustPolicy, document: bytes, *, fetched_at: int) -> KeySnapshot:
    """Parse a bounded JWKS from an independently authenticated trusted source."""
    _integer(fetched_at)
    if not isinstance(document, bytes) or len(document) > 65536:
        _deny()
    items = _object(document).get("keys")
    if not isinstance(items, list) or not 1 <= len(items) <= 32:
        _deny()
    keys: list[tuple[str, rsa.RSAPublicKey]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            _deny()
        kid = _kid(item.get("kid"))
        if kid in seen:
            _deny()
        seen.add(kid)
        if (
            item.get("kty") != "RSA"
            or item.get("alg") not in (None, "RS256")
            or item.get("use") not in (None, "sig")
            or item.get("key_ops") not in (None, ["verify"])
            or any(k in item for k in ("d", "p", "q", "dp", "dq", "qi", "oth"))
        ):
            _deny()
        modulus = _b64(item.get("n"), 1400)
        exponent = _b64(item.get("e"), 8)
        if modulus[0] == 0 or exponent[0] == 0:
            _deny()
        n = int.from_bytes(modulus, "big")
        e = int.from_bytes(exponent, "big")
        if not 2048 <= n.bit_length() <= 4096 or e != 65537:
            _deny()
        try:
            public_key = rsa.RSAPublicNumbers(e, n).public_key()
        except ValueError:
            _deny()
        keys.append((kid, public_key))
    return KeySnapshot(policy.issuer, fetched_at, tuple(keys))


@dataclass(frozen=True, slots=True)
class VerifiedIdentity:
    issuer: str
    subject: str
    subject_id: str
    expires_at: int


def verify_access_token(
    token: str, policy: TrustPolicy, snapshot: KeySnapshot, *, now: int
) -> VerifiedIdentity:
    """Verify a strict RFC 9068-style RS256 JWT access-token profile.

    The caller is trusted to supply current wall time and authenticated JWKS.
    This is not a user-facing authentication or authorization entry point.
    """
    _integer(now)
    age = now - _integer(snapshot.fetched_at)
    if snapshot.issuer != policy.issuer or not 0 <= age < policy.max_key_age:
        _deny()
    if not isinstance(token, str) or len(token) > 16384:
        _deny()
    segments = token.split(".")
    if len(segments) != 3:
        _deny()
    head, body, sig = segments
    header = _object(_b64(head, 2048))
    if set(header) != {"alg", "typ", "kid"}:
        _deny()
    if header["alg"] != "RS256" or header["typ"] != "at+jwt":
        _deny()
    kid = _kid(header["kid"])
    matches = [key for key_id, key in snapshot.keys if key_id == kid]
    if len(matches) != 1:
        _deny()
    signature = _b64(sig, 1024)
    payload = _b64(body, 12288)
    try:
        matches[0].verify(
            signature, (head + "." + body).encode("ascii"), padding.PKCS1v15(), hashes.SHA256()
        )
    except InvalidSignature:
        _deny()
    claims = _object(payload)
    if claims.get("iss") != policy.issuer:
        _deny()
    audience = claims.get("aud")
    # Initial single-resource profile: reject multi-audience ambiguity.
    if audience != policy.audience and audience != [policy.audience]:
        _deny()
    subject = claims.get("sub")
    if (
        not isinstance(subject, str)
        or not 1 <= len(subject) <= 255
        or not subject.isascii()
        or any(not 33 <= ord(c) <= 126 for c in subject)
    ):
        _deny()
    exp = _integer(claims.get("exp"))
    iat = _integer(claims.get("iat"))
    nbf = _integer(claims.get("nbf", iat))
    if not iat <= now < exp or not nbf <= now or nbf >= exp:
        _deny()
    if not 0 < exp - iat <= policy.max_token_lifetime:
        _deny()
    # Distinct domain, unambiguous framing, no reliance on email or client scope.
    framed = json.dumps([policy.issuer, subject], ensure_ascii=True, separators=(",", ":"))
    subject_id = (
        "oidc-"
        + hashlib.sha256(b"CEPHAS-LOGISTICSOS-SUBJECT-V1\x00" + framed.encode("ascii")).hexdigest()
    )
    return VerifiedIdentity(policy.issuer, subject, subject_id, exp)
