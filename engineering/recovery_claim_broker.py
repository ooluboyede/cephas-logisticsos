"""Diagnostic claim broker; no execution or retry authority."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from threading import Lock
from typing import Literal
from uuid import UUID, uuid4

import psycopg

from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_evidence import RecoveryRequest
from engineering.recovery_primary_attestation import PrimaryAttestation, PrimaryAttestationCheck

ClaimRole = Literal["recovery_claim_writer", "recovery_claim_reader", "recovery_lifetime_writer"]


@dataclass(frozen=True, slots=True)
class ClaimTLS:
    hostname: str
    address: str
    port: int
    ca_file: Path
    password: str

    def connect(self, role: ClaimRole) -> psycopg.Connection[tuple[object, ...]]:
        if role not in (
            "recovery_claim_writer",
            "recovery_claim_reader",
            "recovery_lifetime_writer",
        ):
            raise AuthorizationDenied("unexpected claim role")
        conn = psycopg.connect(
            host=self.hostname,
            hostaddr=self.address,
            port=self.port,
            dbname="cephas_recovery_fixture",
            user=role,
            password=self.password,
            sslmode="verify-full",
            sslrootcert=str(self.ca_file),
            ssl_min_protocol_version="TLSv1.2",
            channel_binding="require",
            gssencmode="disable",
            target_session_attrs="read-write",
            connect_timeout=5,
        )
        try:
            if not conn.pgconn.ssl_in_use or conn.execute(
                "SELECT current_database(), session_user, pg_is_in_recovery()"
            ).fetchone() != ("cephas_recovery_fixture", role, False):
                raise AuthorizationDenied("claim connection identity mismatch")
            conn.rollback()
        except BaseException:
            conn.close()
            raise
        return conn


class ClaimUnresolved(RuntimeError):
    """No positive result; never retry automatically (commit may be ambiguous)."""


class DiagnosticClaimBroker:
    """Trusted isolated fixture writer; the database does not verify signatures.

    Trusted configuration must supply the expected request, keys and writer TLS.
    The application journal principal must never possess the writer credential.
    A successful return is only a diagnostic record, not an execution capability.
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
        self._lock = Lock()
        self._used = False

    @property
    def challenge(self) -> UUID:
        return self._check.challenge

    def record(
        self,
        auth: Authorization,
        signature: bytes,
        attestation: PrimaryAttestation,
        witness_signature: bytes,
    ) -> None:
        with self._lock:
            if self._used:
                raise AuthorizationDenied("claim challenge consumed")
            self._used = True
            expected = self._expected
            target = expected.target
            primary = target.primary
            self._check.check(auth, signature, attestation, witness_signature, primary)
            payload = auth.signing_bytes()
            digest = sha256(payload).digest()
            try:
                with self._tls.connect("recovery_claim_writer") as conn:
                    if conn.autocommit:
                        raise AuthorizationDenied("claim transaction required")
                    conn.execute("SET LOCAL lock_timeout = '2s'")
                    conn.execute("SET LOCAL statement_timeout = '4s'")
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
                        digest,
                    )
                    if len(rows) != 1 or rows[0] != wanted:
                        raise AuthorizationDenied("missing or conflicting signed journal evidence")
                    claim_id = uuid4()
                    result = conn.execute(
                        "SELECT recovery_claim.record_once(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (
                            claim_id,
                            expected.recovery_id,
                            expected.attempt_id,
                            auth.nonce,
                            digest,
                            primary.deployment,
                            primary.primary,
                            primary.epoch,
                            target.tenant,
                            target.unit,
                            auth.issued_at,
                            auth.expires_at,
                        ),
                    ).fetchone()
                    if result != (claim_id,):
                        raise AuthorizationDenied("claim record not established")
                    # record_once holds the registry row lock through transaction end.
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
                        raise AuthorizationDenied("claim evidence expired under fence")
            except psycopg.Error:
                raise ClaimUnresolved("claim not confirmed; no automatic retry") from None
