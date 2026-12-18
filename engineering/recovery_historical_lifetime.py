"""Independent read-only historical verification, not process or retry authority."""

from hashlib import sha256
from uuid import UUID

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_claim_broker import ClaimTLS, ClaimUnresolved
from engineering.recovery_evidence import RecoveryRequest, _request, _uuid
from engineering.recovery_lifetime_binding import lifetime_binding
from engineering.recovery_primary_attestation import PrimaryAttestation
from engineering.recovery_process_lifetime import ProcessSnapshot


def _verify_signature(key: Ed25519PublicKey, signature: object, payload: bytes, label: str) -> None:
    if type(signature) is not bytes or len(signature) != 64:
        raise AuthorizationDenied(f"invalid stored {label} signature")
    try:
        key.verify(signature, payload)
    except InvalidSignature:
        raise AuthorizationDenied(f"invalid stored {label} signature") from None


class HistoricalLifetimeVerifier:
    """Reconstruct exact signed evidence using independently trusted request and keys.

    No handle is accepted or reconstructed. Success means historical signed
    evidence is internally consistent, not that a process existed, is live,
    was observed by a genuine binder, or may be acted upon.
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
            raise AuthorizationDenied("invalid historical trust configuration")
        self._expected = expected
        self._issuer = issuer
        self._witness = witness
        self._issuer_key = Ed25519PublicKey.from_public_bytes(issuer_key)
        self._witness_key = Ed25519PublicKey.from_public_bytes(witness_key)
        self._tls = tls

    def verify(self, claim_id: UUID) -> None:
        """Read one consistent snapshot; no current-liveness or current-primary proof."""
        if not _uuid(claim_id):
            raise AuthorizationDenied("invalid historical claim identity")
        try:
            with self._tls.connect("recovery_claim_reader") as conn:
                if conn.autocommit:
                    raise AuthorizationDenied("historical transaction required")
                conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                conn.execute("SET LOCAL lock_timeout = '2s'")
                conn.execute("SET LOCAL statement_timeout = '4s'")
                self._verify_snapshot(conn, claim_id)
        except psycopg.Error:
            raise ClaimUnresolved("historical verification unavailable; no action") from None

    def _verify_snapshot(
        self, conn: psycopg.Connection[tuple[object, ...]], claim_id: UUID
    ) -> None:
        target = self._expected.target
        primary = target.primary
        claim = conn.execute(
            "SELECT recovery_id,attempt_id,authorization_nonce,authorization_digest,"
            "deployment,primary_id,epoch,tenant,unit,issued_at,expires_at "
            "FROM recovery_claim.record WHERE claim_id=%s",
            (claim_id,),
        ).fetchone()
        if claim is None:
            raise AuthorizationDenied("historical claim missing")
        nonce, issued, expires = claim[2], claim[9], claim[10]
        if type(nonce) is not UUID or type(issued) is not int or type(expires) is not int:
            raise AuthorizationDenied("invalid historical claim fields")
        auth = Authorization(self._expected, self._issuer, nonce, issued, expires)
        payload = auth.signing_bytes()
        digest = sha256(payload).digest()
        if claim != (
            self._expected.recovery_id,
            self._expected.attempt_id,
            nonce,
            digest,
            primary.deployment,
            primary.primary,
            primary.epoch,
            target.tenant,
            target.unit,
            issued,
            expires,
        ):
            raise AuthorizationDenied("historical claim mismatch")
        rows = conn.execute(
            "SELECT nonce,attempt_id,tenant,unit,issued_at,expires_at,payload,"
            "signature,payload_sha256 FROM recovery_fixture.admission "
            "WHERE nonce=%s OR attempt_id=%s LIMIT 3",
            (nonce, self._expected.attempt_id),
        ).fetchall()
        if len(rows) != 1:
            raise AuthorizationDenied("historical journal missing or conflicting")
        journal = rows[0]
        if journal != (
            nonce,
            self._expected.attempt_id,
            target.tenant,
            target.unit,
            issued,
            expires,
            payload,
            journal[7],
            digest,
        ):
            raise AuthorizationDenied("historical journal mismatch")
        _verify_signature(self._issuer_key, journal[7], payload, "issuer")

        binding = conn.execute(
            "SELECT authorization_digest,lifetime_ref,pid,start_ticks,witness_challenge,"
            "attestation_payload,witness_signature,binding_signature,"
            "attestation_issued_at,attestation_expires_at "
            "FROM recovery_claim.lifetime_observation WHERE claim_id=%s",
            (claim_id,),
        ).fetchone()
        if binding is None:
            raise AuthorizationDenied("historical lifetime binding missing")
        ref, pid, ticks, challenge, ai, ax = (
            binding[1],
            binding[2],
            binding[3],
            binding[4],
            binding[8],
            binding[9],
        )
        if (
            type(ref) is not UUID
            or type(pid) is not int
            or type(ticks) is not int
            or type(challenge) is not UUID
            or type(ai) is not int
            or type(ax) is not int
            or binding[0] != digest
            or ref != target.lifetime_ref
            or pid != target.pid
            or not issued <= ai < ax <= expires
        ):
            raise AuthorizationDenied("historical lifetime identity mismatch")
        attestation = PrimaryAttestation(primary, self._witness, challenge, digest, ai, ax)
        attestation_payload = attestation.signing_bytes()
        if binding[5] != attestation_payload:
            raise AuthorizationDenied("historical attestation mismatch")
        _verify_signature(self._witness_key, binding[6], attestation_payload, "witness")
        _verify_signature(
            self._witness_key,
            binding[7],
            lifetime_binding(claim_id, attestation, ref, ProcessSnapshot(pid, ticks)),
            "lifetime binding",
        )

        # Check database-reported chronology without using it as signed evidence
        # or requiring the historical authorization to remain currently fresh.
        history = conn.execute(
            "SELECT a.admitted_at<=r.recorded_at AND r.recorded_at<=l.recorded_at "
            "AND l.recorded_at<=statement_timestamp() "
            "AND r.issued_at<=extract(epoch FROM a.admitted_at) "
            "AND extract(epoch FROM a.admitted_at)<r.expires_at "
            "AND r.issued_at<=extract(epoch FROM r.recorded_at) "
            "AND extract(epoch FROM r.recorded_at)<r.expires_at "
            "AND l.attestation_issued_at<=extract(epoch FROM l.recorded_at) "
            "AND extract(epoch FROM l.recorded_at)<l.attestation_expires_at "
            "AND r.issued_at<=l.attestation_issued_at "
            "AND l.attestation_expires_at<=r.expires_at "
            "FROM recovery_claim.record r "
            "JOIN recovery_fixture.admission a ON a.nonce=r.authorization_nonce "
            "JOIN recovery_claim.lifetime_observation l ON l.claim_id=r.claim_id "
            "WHERE r.claim_id=%s",
            (claim_id,),
        ).fetchone()
        if history != (True,):
            raise AuthorizationDenied("historical chronology mismatch")
