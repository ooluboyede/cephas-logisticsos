"""Diagnostic-only binding of signed evidence to the disposable primary registry."""

from hashlib import sha256
from threading import Lock
from uuid import UUID

import psycopg

from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_evidence import RecoveryRequest
from engineering.recovery_primary_attestation import PrimaryAttestation, PrimaryAttestationCheck
from engineering.recovery_tls import RecoveryTLS


class FencedPrimaryCheck:
    """One-shot check of exact journal evidence while a registry row lock is held.

    The configured endpoint, keys and expected request are trusted fixture inputs.
    Success returns no capability; the fence ends when this transaction closes.
    """

    def __init__(
        self,
        expected: RecoveryRequest,
        issuer: UUID,
        issuer_key: bytes,
        witness: UUID,
        witness_key: bytes,
        tls: RecoveryTLS,
    ) -> None:
        self._expected = expected
        self._tls = tls
        self._check = PrimaryAttestationCheck(expected, issuer, issuer_key, witness, witness_key)
        self._lock = Lock()
        self._used = False

    @property
    def challenge(self) -> UUID:
        return self._check.challenge

    def verify(
        self,
        auth: Authorization,
        signature: bytes,
        attestation: PrimaryAttestation,
        witness_signature: bytes,
    ) -> None:
        with self._lock:
            if self._used:
                raise AuthorizationDenied("fenced challenge consumed")
            self._used = True
            expected = self._expected
            primary = expected.target.primary
            try:
                with self._tls.connect() as conn:
                    if conn.autocommit:
                        raise AuthorizationDenied("transaction required")
                    conn.execute("SET LOCAL lock_timeout = '2s'")
                    conn.execute("SET LOCAL statement_timeout = '4s'")
                    result = conn.execute(
                        "SELECT recovery_primary.fence(%s, %s, %s)",
                        (primary.deployment, primary.primary, primary.epoch),
                    ).fetchone()
                    if result != (True,):
                        raise AuthorizationDenied("primary fence not established")
                    # The registry function holds its share lock until commit/rollback.
                    self._check.check(auth, signature, attestation, witness_signature, primary)
                    payload = auth.signing_bytes()
                    target = expected.target
                    rows = conn.execute(
                        "SELECT nonce, attempt_id, tenant, unit, issued_at, expires_at, "
                        "payload, signature, payload_sha256 FROM recovery_fixture.admission "
                        "WHERE nonce = %s OR attempt_id = %s LIMIT 3",
                        (auth.nonce, expected.attempt_id),
                    ).fetchall()
                    wanted = (
                        auth.nonce,
                        expected.attempt_id,
                        target.tenant,
                        target.unit,
                        auth.issued_at,
                        auth.expires_at,
                        payload,
                        signature,
                        sha256(payload).digest(),
                    )
                    if len(rows) != 1 or rows[0] != wanted:
                        raise AuthorizationDenied("missing or conflicting admission evidence")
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
                        raise AuthorizationDenied("database clock outside evidence validity")
            except psycopg.Error:
                raise AuthorizationDenied("registry or journal unavailable or rejected") from None
