"""Fixed endpoint and refresh tests with real signatures and simulated transport."""

from __future__ import annotations

import base64
import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from engineering.jwks_delivery import Endpoint, IdentityVerifier, fetch_jwks
from engineering.oidc_reference import AuthenticationDenied, TrustPolicy

POLICY = TrustPolicy("https://identity.example.test", "logisticsos-api")
URL = "https://identity.example.test/keys"
ADDRESS = "8.8.8.8"  # Never contacted; transport is simulated.


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def document(key: rsa.RSAPrivateKey, kid: str) -> bytes:
    numbers = key.public_key().public_numbers()
    item = {
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "n": b64(numbers.n.to_bytes(256, "big")),
        "e": b64(numbers.e.to_bytes(3, "big")),
    }
    return json.dumps({"keys": [item]}).encode()


def token(key: rsa.RSAPrivateKey, kid: str) -> str:
    header = {"alg": "RS256", "typ": "at+jwt", "kid": kid}
    claims = {
        "iss": POLICY.issuer,
        "aud": POLICY.audience,
        "sub": "opaque",
        "iat": 900,
        "exp": 1500,
    }
    message = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())
    signature = key.sign(message.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return message + "." + b64(signature)


@pytest.fixture(scope="module")
def keys() -> tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]:
    return (
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
    )


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "169.254.169.254", "10.0.0.1", "224.0.0.1", "::1"]
)
def test_nonpublic_address_denied(address: str) -> None:
    with pytest.raises(AuthenticationDenied):
        Endpoint(POLICY, URL, address)


@pytest.mark.parametrize(
    "url",
    [
        "http://identity.example.test/keys",
        "https://other.example.test/keys",
        "https://identity.example.test:8443/keys",
        "https://user@identity.example.test/keys",
        "https://identity.example.test/keys?x=1",
        "https://identity.example.test/../keys",
    ],
)
def test_untrusted_endpoint_denied(url: str) -> None:
    with pytest.raises(AuthenticationDenied):
        Endpoint(POLICY, url, ADDRESS)


class Clock:
    wall = 1000.0
    tick = 100.0

    def advance(self, seconds: float) -> None:
        self.wall += seconds
        self.tick += seconds


class Source:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.calls = 0
        self.failed = False

    def __call__(self, endpoint: Endpoint) -> bytes:
        assert endpoint.url == URL
        self.calls += 1
        if self.failed:
            raise OSError("unavailable")
        return self.data


def verifier(source: Source, clock: Clock) -> IdentityVerifier:
    return IdentityVerifier(
        Endpoint(POLICY, URL, ADDRESS),
        fetch=source,
        wall=lambda: clock.wall,
        monotonic=lambda: clock.tick,
    )


def test_rotation_and_failure(keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]) -> None:
    old, new = keys
    clock = Clock()
    source = Source(document(old, "old"))
    auth = verifier(source, clock)
    first, second = token(old, "old"), token(new, "new")
    assert auth.verify(first).subject == "opaque"
    for _ in range(10):
        with pytest.raises(AuthenticationDenied):
            auth.verify(second)
    assert source.calls == 1
    source.data = document(new, "new")
    clock.advance(60)
    assert auth.verify(second).subject == "opaque"
    with pytest.raises(AuthenticationDenied):
        auth.verify(first)
    assert source.calls == 2
    clock.advance(60)
    source.failed = True
    for _ in range(2):
        with pytest.raises(AuthenticationDenied):
            auth.verify(second)
    assert source.calls == 3
    source.failed = False
    clock.advance(5)
    assert auth.verify(second).subject == "opaque"
    assert source.calls == 4


def test_concurrent_single_refresh(keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]) -> None:
    old, _ = keys
    source = Source(document(old, "old"))
    auth = verifier(source, Clock())
    credential = token(old, "old")
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(auth.verify, [credential] * 16))
    assert len({item.subject_id for item in results}) == 1
    assert source.calls == 1


def test_clock_regression(keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]) -> None:
    old, _ = keys
    clock = Clock()
    source = Source(document(old, "old"))
    auth = verifier(source, clock)
    credential = token(old, "old")
    auth.verify(credential)
    clock.wall -= 1
    with pytest.raises(AuthenticationDenied):
        auth.verify(credential)


@pytest.mark.parametrize(
    "status,length,content_type",
    [(302, "2", "application/json"), (200, "65537", "application/json"), (200, "2", "text/html")],
)
def test_transport_rejects_response(status: int, length: str, content_type: str) -> None:
    with (
        patch("engineering.jwks_delivery.socket.socket") as raw,
        patch("engineering.jwks_delivery.ssl.create_default_context") as tls,
        patch("engineering.jwks_delivery.http.client.HTTPSConnection") as https,
    ):
        response = MagicMock()
        response.status = status
        response.headers.get_all.side_effect = {
            "Content-Length": [length],
            "Content-Type": [content_type],
        }.get
        https.return_value.getresponse.return_value = response
        with pytest.raises(AuthenticationDenied):
            fetch_jwks(Endpoint(POLICY, URL, ADDRESS))
        raw.return_value.__enter__.return_value.connect.assert_called_once_with((ADDRESS, 443))
        hostname = tls.return_value.wrap_socket.call_args.kwargs["server_hostname"]
        assert hostname == "identity.example.test"
        response.read.assert_not_called()
