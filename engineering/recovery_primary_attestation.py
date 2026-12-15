"""Non-executing primary attestation reference; never grants recovery authority."""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from threading import Lock
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from engineering.recovery_authorization import (
    AdmissionController,
    Authorization,
    AuthorizationDenied,
)
from engineering.recovery_evidence import (
    PrimaryBinding,
    RecoveryRequest,
    _positive,
    _primary,
    _request,
    _uuid,
)


@dataclass(frozen=True, slots=True)
class PrimaryAttestation:
    primary: PrimaryBinding
    witness: UUID
    challenge: UUID
    authorization_digest: bytes
    issued_at: int
    expires_at: int

    def signing_bytes(self) -> bytes:
        if (
            not _primary(self.primary)
            or not _uuid(self.witness)
            or not _uuid(self.challenge)
            or type(self.authorization_digest) is not bytes
            or len(self.authorization_digest) != 32
            or not _positive(self.issued_at)
            or not _positive(self.expires_at)
            or not 0 < self.expires_at - self.issued_at <= 10
        ):
            raise AuthorizationDenied("invalid primary attestation")
        fields = {
            "deployment": str(self.primary.deployment),
            "primary": str(self.primary.primary),
            "epoch": self.primary.epoch,
            "witness": str(self.witness),
            "challenge": str(self.challenge),
            "authorization_digest": self.authorization_digest.hex(),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }
        return b"CEPHAS-LOGISTICSOS-RECOVERY-PRIMARY-V1\x00" + json.dumps(
            fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")


class PrimaryAttestationCheck:
    """One-shot reference; current primary and expected request are trusted inputs.

    No live authority lookup, atomic epoch fence, durable execution claim or signal.
    """

    def __init__(
        self,
        expected: RecoveryRequest,
        issuer: UUID,
        issuer_key: bytes,
        witness: UUID,
        witness_key: bytes,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if (
            not _request(expected)
            or not _uuid(issuer)
            or not _uuid(witness)
            or issuer in (expected.controller, expected.observer)
            or witness in (issuer, expected.controller, expected.observer)
            or type(issuer_key) is not bytes
            or type(witness_key) is not bytes
            or len(issuer_key) != 32
            or len(witness_key) != 32
            or issuer_key == witness_key
        ):
            raise AuthorizationDenied("invalid independent trust configuration")
        self._expected = expected
        self._issuer = issuer
        self._issuer_key = issuer_key
        self._witness = witness
        self._witness_key = Ed25519PublicKey.from_public_bytes(witness_key)
        self._clock = clock
        self._challenge = uuid4()
        self._created = clock()
        if not isfinite(self._created) or self._created <= 0:
            raise AuthorizationDenied("invalid challenge clock")
        self._lock = Lock()
        self._used = False

    @property
    def challenge(self) -> UUID:
        return self._challenge

    def check(
        self,
        auth: Authorization,
        signature: bytes,
        attestation: PrimaryAttestation,
        witness_signature: bytes,
        current_primary: PrimaryBinding,
    ) -> None:
        """Verify a single evidence set; success is diagnostic only."""
        with self._lock:
            if self._used:
                raise AuthorizationDenied("challenge consumed")
            self._used = True
            now = self._clock()
            if not isfinite(now) or not self._created <= now <= self._created + 10:
                raise AuthorizationDenied("invalid challenge clock")
            verifier = AdmissionController(
                self._issuer, self._expected.controller, self._issuer_key, clock=lambda: now
            )
            verifier.admit(auth, signature, self._expected)
            if (
                type(attestation) is not PrimaryAttestation
                or type(witness_signature) is not bytes
                or len(witness_signature) != 64
                or not _primary(current_primary)
            ):
                raise AuthorizationDenied("invalid attestation input")
            payload = attestation.signing_bytes()
            if not (
                attestation.primary == current_primary == self._expected.target.primary
                and attestation.witness == self._witness
                and attestation.challenge == self._challenge
                and attestation.authorization_digest == sha256(auth.signing_bytes()).digest()
                and int(self._created) <= attestation.issued_at <= now < attestation.expires_at
                and auth.issued_at <= attestation.issued_at
                and attestation.expires_at <= auth.expires_at
            ):
                raise AuthorizationDenied("primary, challenge, request or freshness mismatch")
            try:
                self._witness_key.verify(witness_signature, payload)
            except InvalidSignature as exc:
                raise AuthorizationDenied("invalid witness signature") from exc
