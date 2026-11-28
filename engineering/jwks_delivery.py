"""Non-production fixed-endpoint JWKS delivery and refresh reference."""

from __future__ import annotations

import http.client
import ipaddress
import math
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from engineering.oidc_reference import (
    AuthenticationDenied,
    KeySnapshot,
    TrustPolicy,
    VerifiedIdentity,
    parse_jwks,
    verify_access_token,
)


def _denied() -> AuthenticationDenied:
    return AuthenticationDenied("credential denied")


@dataclass(frozen=True, slots=True)
class Endpoint:
    policy: TrustPolicy
    url: str
    address: str

    def __post_init__(self) -> None:
        try:
            target = urlsplit(self.url)
            issuer = urlsplit(self.policy.issuer)
            ip = ipaddress.IPv4Address(self.address)
        except ValueError:
            raise _denied() from None
        host = target.hostname
        if (
            not host
            or re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) is None
            or "." not in host
            or host != issuer.hostname
            or target.netloc != host
            or issuer.netloc != host
            or target.scheme != "https"
            or re.fullmatch(r"/[A-Za-z0-9._~/-]+", target.path) is None
            or any(part in (".", "..") for part in target.path.split("/"))
            or self.url != f"https://{host}{target.path}"
            or not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
            or str(ip) != self.address
        ):
            raise _denied()


def fetch_jwks(endpoint: Endpoint) -> bytes:
    """Direct IPv4 TLS; no DNS, redirects, proxy or token-selected endpoint."""
    target = urlsplit(endpoint.url)
    host = target.hostname
    if host is None:
        raise _denied()
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection(host, timeout=4, context=context)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(4)
            raw.connect((endpoint.address, 443))
            with context.wrap_socket(raw, server_hostname=host) as tls:
                connection.sock = tls
                connection.request(
                    "GET",
                    target.path,
                    headers={"Accept": "application/jwk-set+json, application/json"},
                )
                response = connection.getresponse()
                with response:
                    lengths = response.headers.get_all("Content-Length") or []
                    types = response.headers.get_all("Content-Type") or []
                    if (
                        response.status != 200
                        or len(lengths) != 1
                        or re.fullmatch(r"[0-9]{1,5}", lengths[0]) is None
                        or not 1 <= int(lengths[0]) <= 65536
                        or len(types) != 1
                        or types[0].split(";", 1)[0].strip().lower()
                        not in ("application/json", "application/jwk-set+json")
                        or response.headers.get_all("Transfer-Encoding")
                        or response.headers.get_all("Content-Encoding")
                    ):
                        raise _denied()
                    data = response.read(int(lengths[0]))
                    if len(data) != int(lengths[0]):
                        raise _denied()
                    return data
    except (OSError, http.client.HTTPException, ValueError):
        raise _denied() from None
    finally:
        connection.close()


class IdentityVerifier:
    """One pinned issuer per instance; refresh is time-driven, not kid-driven."""

    def __init__(
        self,
        endpoint: Endpoint,
        *,
        fetch: Callable[[Endpoint], bytes] = fetch_jwks,
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._endpoint = endpoint
        self._fetch = fetch
        self._wall = wall
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._snapshot: KeySnapshot | None = None
        self._refresh_at = 0.0
        self._retry_at = 0.0
        self._last: tuple[float, float] | None = None

    def _clock(self) -> tuple[float, float]:
        wall, tick = self._wall(), self._monotonic()
        if (
            not math.isfinite(wall)
            or not math.isfinite(tick)
            or not 0 <= wall < 2**63
            or tick < 0
            or (self._last is not None and (wall < self._last[0] or tick < self._last[1]))
        ):
            self._snapshot = None
            raise _denied()
        self._last = (wall, tick)
        return wall, tick

    def verify(self, token: str) -> VerifiedIdentity:
        if not self._lock.acquire(timeout=5):
            raise _denied()
        try:
            wall, tick = self._clock()
            if self._snapshot is None or tick >= self._refresh_at:
                self._snapshot = None
                if tick < self._retry_at:
                    raise _denied()
                self._retry_at = tick + 5
                try:
                    candidate = parse_jwks(
                        self._endpoint.policy, self._fetch(self._endpoint), fetched_at=int(wall)
                    )
                    end_wall, end_tick = self._clock()
                    period = min(60, self._endpoint.policy.max_key_age)
                    if end_tick - tick >= period or end_wall - wall >= period:
                        raise _denied()
                except Exception:
                    # External fetch/parse errors never leave an old snapshot usable.
                    raise _denied() from None
                self._snapshot = candidate
                self._refresh_at = tick + period
                wall = end_wall
            snapshot = self._snapshot
            if snapshot is None:
                raise _denied()
            identity = verify_access_token(token, self._endpoint.policy, snapshot, now=int(wall))
            end_wall, end_tick = self._clock()
            if (
                end_wall >= identity.expires_at
                or end_tick >= self._refresh_at
                or end_wall - snapshot.fetched_at >= self._endpoint.policy.max_key_age
            ):
                raise _denied()
            return identity
        finally:
            self._lock.release()
