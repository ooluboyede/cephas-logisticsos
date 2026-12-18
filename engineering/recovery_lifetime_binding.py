"""Durable diagnostic native-lifetime observation; never execution or retry authority."""

from hashlib import sha256
from threading import Lock
from uuid import UUID

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_claim_broker import ClaimTLS, ClaimUnresolved
from engineering.recovery_evidence import RecoveryRequest, _positive, _uuid
from engineering.recovery_primary_attestation import PrimaryAttestation, PrimaryAttestationCheck
from engineering.recovery_process_lifetime import (
    LifetimeObservation,
    NativeProcessLifetime,
    ProcessSnapshot,
)


def lifetime_binding(
    claim_id: UUID, attestation: PrimaryAttestation, reference: UUID, snapshot: ProcessSnapshot
) -> bytes:
    """Fixed-width domain-separated witness statement over exact claim and native metadata."""
    if (
        not _uuid(claim_id)
        or not _uuid(reference)
        or type(snapshot) is not ProcessSnapshot
        or not _positive(snapshot.pid, 2**31 - 1)
        or not _positive(snapshot.start_ticks)
    ):
        raise AuthorizationDenied("invalid lifetime identity")
    return (
        b"CEPHAS-LOGISTICSOS-DIAGNOSTIC-LIFETIME-V1\x00"
        + claim_id.bytes
        + sha256(attestation.signing_bytes()).digest()
        + reference.bytes
        + snapshot.pid.to_bytes(4, "big")
        + snapshot.start_ticks.to_bytes(8, "big")
    )


class DurableLifetimeBinder:
    """Record one historical observation under an exact fenced claim and witness.

    Trusted same-namespace observer owns the actual handle before admission.
    This is not a database-backend or authenticated procfs identity proof.
    A committed record never retains a descriptor or permits any process action.
    """

    def __init__(
        self,
        expected: RecoveryRequest,
        issuer: UUID,
        issuer_key: bytes,
        witness: UUID,
        witness_key: bytes,
        tls: ClaimTLS,
    ) -> None:
        self._expected = expected
        self._tls = tls
        self._check = PrimaryAttestationCheck(expected, issuer, issuer_key, witness, witness_key)
        self._witness = Ed25519PublicKey.from_public_bytes(witness_key)
        self._used = False
        self._lock = Lock()

    @property
    def challenge(self) -> UUID:
        return self._check.challenge

    def bind(
        self,
        handle: NativeProcessLifetime,
        claim_id: UUID,
        auth: Authorization,
        signature: bytes,
        attestation: PrimaryAttestation,
        witness_signature: bytes,
        binding_signature: bytes,
    ) -> None:
        with self._lock:
            if self._used:
                raise AuthorizationDenied("lifetime challenge consumed")
            self._used = True
            target = self._expected.target
            primary = target.primary
            if (
                type(handle) is not NativeProcessLifetime
                or handle.reference != target.lifetime_ref
                or handle.snapshot.pid != target.pid
                or type(binding_signature) is not bytes
                or len(binding_signature) != 64
                or not _uuid(claim_id)
            ):
                raise AuthorizationDenied("lifetime identity mismatch")
            self._check.check(auth, signature, attestation, witness_signature, primary)
            try:
                self._witness.verify(
                    binding_signature,
                    lifetime_binding(claim_id, attestation, handle.reference, handle.snapshot),
                )
            except InvalidSignature:
                raise AuthorizationDenied("invalid lifetime binding signature") from None
            payload = auth.signing_bytes()
            digest = sha256(payload).digest()
            try:
                with self._tls.connect("recovery_lifetime_writer") as conn:
                    if conn.autocommit:
                        raise AuthorizationDenied("lifetime transaction required")
                    conn.execute("SET LOCAL lock_timeout = '2s'")
                    conn.execute("SET LOCAL statement_timeout = '4s'")
                    if conn.execute(
                        "SELECT recovery_primary.lifetime_fence(%s,%s,%s)",
                        (primary.deployment, primary.primary, primary.epoch),
                    ).fetchone() != (True,):
                        raise AuthorizationDenied("lifetime fence missing")
                    row = conn.execute(
                        "SELECT recovery_id,attempt_id,authorization_nonce,authorization_digest,"
                        "deployment,primary_id,epoch,tenant,unit,issued_at,expires_at "
                        "FROM recovery_claim.record WHERE claim_id=%s",
                        (claim_id,),
                    ).fetchone()
                    if row != (
                        self._expected.recovery_id,
                        self._expected.attempt_id,
                        auth.nonce,
                        digest,
                        primary.deployment,
                        primary.primary,
                        primary.epoch,
                        target.tenant,
                        target.unit,
                        auth.issued_at,
                        auth.expires_at,
                    ):
                        raise AuthorizationDenied("lifetime claim mismatch")
                    rows = conn.execute(
                        "SELECT nonce,attempt_id,tenant,unit,issued_at,expires_at,payload,"
                        "signature,payload_sha256 FROM recovery_fixture.admission "
                        "WHERE nonce=%s OR attempt_id=%s LIMIT 3",
                        (auth.nonce, self._expected.attempt_id),
                    ).fetchall()
                    if rows != [
                        (
                            auth.nonce,
                            self._expected.attempt_id,
                            target.tenant,
                            target.unit,
                            auth.issued_at,
                            auth.expires_at,
                            payload,
                            signature,
                            digest,
                        )
                    ]:
                        raise AuthorizationDenied("lifetime journal mismatch")
                    if handle.observe() is not LifetimeObservation.ALIVE_AT_SAMPLE:
                        raise AuthorizationDenied("native lifetime not live")
                    result = conn.execute(
                        "SELECT recovery_claim.record_lifetime_once("
                        "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (
                            claim_id,
                            digest,
                            handle.reference,
                            handle.snapshot.pid,
                            handle.snapshot.start_ticks,
                            attestation.challenge,
                            attestation.signing_bytes(),
                            witness_signature,
                            binding_signature,
                            attestation.issued_at,
                            attestation.expires_at,
                        ),
                    ).fetchone()
                    if result != (claim_id,):
                        raise AuthorizationDenied("lifetime record not established")
                    if handle.observe() is not LifetimeObservation.ALIVE_AT_SAMPLE:
                        raise AuthorizationDenied("native lifetime changed before commit")
                    fresh = conn.execute(
                        "SELECT %s <= t AND t < %s AND %s <= t AND t < %s "
                        "FROM (SELECT extract(epoch FROM clock_timestamp()) AS t) AS clock",
                        (
                            auth.issued_at,
                            auth.expires_at,
                            attestation.issued_at,
                            attestation.expires_at,
                        ),
                    ).fetchone()
                    if fresh != (True,):
                        raise AuthorizationDenied("lifetime evidence expired")
            except psycopg.Error:
                raise ClaimUnresolved(
                    "lifetime observation unconfirmed; no automatic retry"
                ) from None
