"""Independent diagnostic verification, never execution or retry authority."""

from hashlib import sha256
from threading import Lock
from uuid import UUID

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_claim_broker import ClaimTLS
from engineering.recovery_evidence import RecoveryRequest, _uuid
from engineering.recovery_primary_attestation import PrimaryAttestation, PrimaryAttestationCheck


def claim_binding(claim_id: UUID, attestation: PrimaryAttestation) -> bytes:
    """Domain-separated signature binds the witness evidence to the exact claim ID."""
    if not _uuid(claim_id):
        raise AuthorizationDenied("invalid claim identity")
    return (
        b"CEPHAS-LOGISTICSOS-DIAGNOSTIC-CLAIM-V1\x00"
        + claim_id.bytes
        + sha256(attestation.signing_bytes()).digest()
    )


class IndependentClaimVerifier:
    """Read-only verifier with externally trusted expected request and witness keys.

    A successful diagnostic has no reusable capability. New instances require fresh
    witness challenges; persistent replay/reconciliation is not implemented here.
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
        self._lock = Lock()
        self._used = False

    @property
    def challenge(self) -> UUID:
        return self._check.challenge

    def verify(
        self,
        claim_id: UUID,
        auth: Authorization,
        signature: bytes,
        attestation: PrimaryAttestation,
        witness_signature: bytes,
        claim_signature: bytes,
    ) -> None:
        with self._lock:
            if self._used:
                raise AuthorizationDenied("verification consumed")
            self._used = True
            target = self._expected.target
            primary = target.primary
            if type(claim_signature) is not bytes or len(claim_signature) != 64:
                raise AuthorizationDenied("invalid claim signature")
            try:
                with self._tls.connect("recovery_claim_reader") as conn:
                    if conn.autocommit:
                        raise AuthorizationDenied("verification transaction required")
                    conn.execute("SET LOCAL lock_timeout = '2s'")
                    conn.execute("SET LOCAL statement_timeout = '4s'")
                    fence = conn.execute(
                        "SELECT recovery_primary.verify_claim_fence(%s,%s,%s)",
                        (primary.deployment, primary.primary, primary.epoch),
                    ).fetchone()
                    if fence != (True,):
                        raise AuthorizationDenied("verification fence missing")
                    self._check.check(auth, signature, attestation, witness_signature, primary)
                    try:
                        self._witness.verify(claim_signature, claim_binding(claim_id, attestation))
                    except InvalidSignature:
                        raise AuthorizationDenied("invalid claim signature") from None
                    payload = auth.signing_bytes()
                    digest = sha256(payload).digest()
                    row = conn.execute(
                        "SELECT claim_id,recovery_id,attempt_id,authorization_nonce,"
                        "authorization_digest,deployment,primary_id,epoch,tenant,unit,"
                        "issued_at,expires_at FROM recovery_claim.record WHERE claim_id=%s",
                        (claim_id,),
                    ).fetchone()
                    if row != (
                        claim_id,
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
                        raise AuthorizationDenied("claim evidence mismatch")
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
                        raise AuthorizationDenied("journal evidence mismatch")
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
                        raise AuthorizationDenied("verification expired")
            except psycopg.Error:
                raise AuthorizationDenied("verification unavailable or rejected") from None
