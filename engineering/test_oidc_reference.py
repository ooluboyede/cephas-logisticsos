"""Adversarial tests with real RSA signatures; no live identity provider."""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from engineering.oidc_reference import (
    AuthenticationDenied,
    TrustPolicy,
    parse_jwks,
    verify_access_token,
)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jwk(key: rsa.RSAPrivateKey, kid: str) -> dict[str, object]:
    numbers = key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "use": "sig",
        "n": b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }


@pytest.fixture(scope="module")
def key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def signed(key: rsa.RSAPrivateKey, header: dict[str, object], claims: dict[str, object]) -> str:
    return signed_raw(key, json.dumps(header).encode(), json.dumps(claims).encode())


def signed_raw(key: rsa.RSAPrivateKey, header: bytes, claims: bytes) -> str:
    message = b64(header) + "." + b64(claims)
    sig = key.sign(message.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return message + "." + b64(sig)


POLICY = TrustPolicy("https://identity.example.test", "logisticsos-api")
NOW = 1000


def header() -> dict[str, object]:
    return {"alg": "RS256", "typ": "at+jwt", "kid": "first"}


def claims() -> dict[str, object]:
    return {
        "iss": POLICY.issuer,
        "aud": POLICY.audience,
        "sub": "opaque-subject",
        "iat": 900,
        "nbf": 900,
        "exp": 1100,
    }


def test_valid_and_stable_identity(key: rsa.RSAPrivateKey) -> None:
    snapshot = parse_jwks(
        POLICY, json.dumps({"keys": [jwk(key, "first")]}).encode(), fetched_at=NOW
    )
    first = verify_access_token(signed(key, header(), claims()), POLICY, snapshot, now=NOW)
    changed = claims() | {"email": "other@example.test", "tenant": "forged", "exp": 1200}
    second = verify_access_token(signed(key, header(), changed), POLICY, snapshot, now=NOW)
    assert first.subject_id == second.subject_id
    assert first.subject == "opaque-subject"
    assert first.expires_at == 1100
    other = TrustPolicy("https://other.example.test", POLICY.audience)
    other_snapshot = parse_jwks(
        other, json.dumps({"keys": [jwk(key, "first")]}).encode(), fetched_at=NOW
    )
    token = signed(key, header(), claims() | {"iss": other.issuer})
    assert verify_access_token(token, other, other_snapshot, now=NOW).subject_id != first.subject_id


@pytest.mark.parametrize(
    "patch",
    [
        {"iss": "https://identity.example.test/"},
        {"aud": "other"},
        {"aud": ["logisticsos-api", "other"]},
        {"sub": ""},
        {"sub": "bad\nsubject"},
        {"sub": 1},
        {"exp": 1000},
        {"exp": True},
        {"exp": 1100.5},
        {"exp": 5000},
        {"iat": 1001},
        {"nbf": 1001},
    ],
)
def test_claim_denial(key: rsa.RSAPrivateKey, patch: dict[str, object]) -> None:
    snapshot = parse_jwks(
        POLICY, json.dumps({"keys": [jwk(key, "first")]}).encode(), fetched_at=NOW
    )
    with pytest.raises(AuthenticationDenied):
        verify_access_token(signed(key, header(), claims() | patch), POLICY, snapshot, now=NOW)


@pytest.mark.parametrize(
    "patch",
    [
        {"alg": "none"},
        {"alg": "HS256"},
        {"typ": "JWT"},
        {"kid": "unknown"},
        {"jku": "https://untrusted.example.test/jwks"},
        {"jwk": {}},
        {"crit": ["exp"]},
        {"x5u": "https://untrusted.example.test/cert"},
    ],
)
def test_header_denial(key: rsa.RSAPrivateKey, patch: dict[str, object]) -> None:
    snapshot = parse_jwks(
        POLICY, json.dumps({"keys": [jwk(key, "first")]}).encode(), fetched_at=NOW
    )
    with pytest.raises(AuthenticationDenied):
        verify_access_token(signed(key, header() | patch, claims()), POLICY, snapshot, now=NOW)


def test_rotation_signature_and_snapshot_age(key: rsa.RSAPrivateKey) -> None:
    rotated = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    old_token = signed(key, header(), claims())
    new_token = signed(rotated, header() | {"kid": "second"}, claims())
    old = parse_jwks(POLICY, json.dumps({"keys": [jwk(key, "first")]}).encode(), fetched_at=900)
    current = parse_jwks(
        POLICY, json.dumps({"keys": [jwk(rotated, "second")]}).encode(), fetched_at=NOW
    )
    assert verify_access_token(new_token, POLICY, current, now=NOW).subject == "opaque-subject"
    for token, snap, now in (
        (old_token, current, NOW),
        (new_token, old, NOW),
        (old_token, old, 1200),
        (old_token, old, 899),
        (signed(rotated, header(), claims()), old, NOW),
    ):
        with pytest.raises(AuthenticationDenied):
            verify_access_token(token, POLICY, snap, now=now)


def test_duplicate_json_and_bad_jwks(key: rsa.RSAPrivateKey) -> None:
    item = jwk(key, "first")
    snapshot = parse_jwks(POLICY, json.dumps({"keys": [item]}).encode(), fetched_at=NOW)
    payload = json.dumps(claims()).encode()
    duplicate = payload[:-1] + b', "sub":"other"}'
    for token in (
        signed_raw(key, json.dumps(header()).encode(), duplicate),
        signed_raw(key, b'{"alg":"none","alg":"RS256","typ":"at+jwt","kid":"first"}', payload),
        "a.b.c",
        signed(key, header(), claims()) + "=",
    ):
        with pytest.raises(AuthenticationDenied):
            verify_access_token(token, POLICY, snapshot, now=NOW)
    for items in (
        [item, item],
        [item | {"alg": "HS256"}],
        [item | {"use": "enc"}],
        [item | {"d": "AA"}],
        [item | {"n": "AA"}],
        [item | {"e": "Aw"}],
    ):
        with pytest.raises(AuthenticationDenied):
            parse_jwks(POLICY, json.dumps({"keys": items}).encode(), fetched_at=NOW)
