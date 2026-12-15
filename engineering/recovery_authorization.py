"""Nonprivileged signed admission reference; never authorizes signaling or retry."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from engineering.recovery_evidence import RecoveryRequest, _positive, _request, _uuid


class AuthorizationDenied(ValueError):
    """Admission denied; no recovery action is permitted."""


@dataclass(frozen=True, slots=True)
class Authorization:
    request: RecoveryRequest
    issuer: UUID
    nonce: UUID
    issued_at: int
    expires_at: int

    def signing_bytes(self) -> bytes:
        if (
            type(self) is not Authorization
            or not _request(self.request)
            or not _uuid(self.issuer)
            or not _uuid(self.nonce)
            or self.issuer in (self.request.controller, self.request.observer)
            or not _positive(self.issued_at)
            or not _positive(self.expires_at)
            or not 0 < self.expires_at - self.issued_at <= 60
        ):
            raise AuthorizationDenied("invalid authorization")
        r = self.request
        t = r.target
        p = t.primary
        fields = {
            "issuer": str(self.issuer),
            "nonce": str(self.nonce),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "deployment": str(p.deployment),
            "primary": str(p.primary),
            "epoch": p.epoch,
            "incarnation": str(t.incarnation),
            "lifetime_ref": str(t.lifetime_ref),
            "database_oid": t.database_oid,
            "role_oid": t.role_oid,
            "pid": t.pid,
            "backend_start_us": t.backend_start_us,
            "tenant": t.tenant,
            "unit": t.unit,
            "operation": t.operation,
            "recovery_id": str(r.recovery_id),
            "attempt_id": str(r.attempt_id),
            "controller": str(r.controller),
            "observer": str(r.observer),
            "sequence": r.sequence,
        }
        return b"CEPHAS-LOGISTICSOS-RECOVERY-AUTH-V1\x00" + json.dumps(
            fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")


class AdmissionController:
    """Single-process fixture with fixed trusted issuer and controller identity.

    Expected request must come from an independently trusted target registry.
    No network authentication, durable replay state or execution authority.
    Keep one instance per fixture; restart or multiple instances are not safe.
    """

    def __init__(
        self,
        issuer: UUID,
        controller: UUID,
        public_key: bytes,
        *,
        clock: Callable[[], float] = time.time,
        capacity: int = 10000,
    ) -> None:
        if (
            not _uuid(issuer)
            or not _uuid(controller)
            or issuer == controller
            or type(public_key) is not bytes
            or len(public_key) != 32
            or not _positive(capacity, 100000)
        ):
            raise AuthorizationDenied("invalid trust configuration")
        self._issuer = issuer
        self._controller = controller
        self._key = Ed25519PublicKey.from_public_bytes(public_key)
        self._clock = clock
        self._capacity = capacity
        self._lock = Lock()
        self._nonces: set[UUID] = set()
        self._attempts: set[UUID] = set()
        self._last_time = 0.0

    def admit(
        self, authorization: Authorization, signature: bytes, expected: RecoveryRequest
    ) -> None:
        """Consume admission once; successful return is not permission to act."""
        if (
            type(authorization) is not Authorization
            or type(signature) is not bytes
            or len(signature) != 64
            or not _request(expected)
        ):
            raise AuthorizationDenied("invalid admission input")
        payload = authorization.signing_bytes()
        if (
            authorization.issuer != self._issuer
            or authorization.request.controller != self._controller
            or authorization.request != expected
        ):
            raise AuthorizationDenied("scope or identity mismatch")
        try:
            self._key.verify(signature, payload)
        except InvalidSignature as exc:
            raise AuthorizationDenied("invalid signature") from exc
        with self._lock:
            now = self._clock()
            if not (
                self._last_time <= now and authorization.issued_at <= now < authorization.expires_at
            ):
                raise AuthorizationDenied("invalid clock or validity window")
            self._last_time = now
            if (
                authorization.nonce in self._nonces
                or expected.attempt_id in self._attempts
                or len(self._nonces) >= self._capacity
            ):
                raise AuthorizationDenied("replay or capacity exhausted")
            self._nonces.add(authorization.nonce)
            self._attempts.add(expected.attempt_id)
