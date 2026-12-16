"""Real PG16/TLS diagnostic fence tests, with synthetic authority and witness keys."""

import os
import sys
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from time import time
from uuid import uuid4

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering.durable_recovery_admission import DurableAdmission
from engineering.pg_tls_integration import HOST
from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_evidence import RecoveryRequest
from engineering.recovery_fenced_attestation import FencedPrimaryCheck
from engineering.recovery_primary_attestation import PrimaryAttestation
from engineering.recovery_tls import RecoveryTLS
from engineering.test_recovery_evidence import PRIMARY, REQUEST


def qualify(directory: Path) -> None:
    tls = RecoveryTLS(
        HOST,
        "127.0.0.1",
        int(os.environ["CEPHAS_PG_PORT"]),
        directory / "ca.pem",
        os.environ["CEPHAS_RECOVERY_PASSWORD"],
    )
    issuer, witness = uuid4(), uuid4()
    issuer_key = Ed25519PrivateKey.generate()
    witness_key = Ed25519PrivateKey.generate()
    issuer_public = issuer_key.public_key().public_bytes_raw()
    witness_public = witness_key.public_key().public_bytes_raw()
    request = replace(
        REQUEST, target=replace(REQUEST.target, tenant="A", unit="1"), attempt_id=uuid4()
    )
    admission = DurableAdmission(issuer, request.controller, issuer_public, tls.connect)

    def authorization(expected: RecoveryRequest) -> Authorization:
        now = int(time())
        return Authorization(expected, issuer, uuid4(), now - 1, now + 59)

    def sign(auth: Authorization) -> bytes:
        return issuer_key.sign(auth.signing_bytes())

    def evidence(
        auth: Authorization, connection: RecoveryTLS = tls
    ) -> tuple[FencedPrimaryCheck, PrimaryAttestation, bytes]:
        check = FencedPrimaryCheck(
            auth.request, issuer, issuer_public, witness, witness_public, connection
        )
        now = int(time())
        att = PrimaryAttestation(
            auth.request.target.primary,
            witness,
            check.challenge,
            sha256(auth.signing_bytes()).digest(),
            now,
            min(now + 10, auth.expires_at),
        )
        return check, att, witness_key.sign(att.signing_bytes())

    def verify(auth: Authorization, connection: RecoveryTLS = tls) -> None:
        check, att, sig = evidence(auth, connection)
        check.verify(auth, sign(auth), att, sig)

    def authority() -> psycopg.Connection[tuple[object, ...]]:
        conn = psycopg.connect(
            host=tls.hostname,
            hostaddr=tls.address,
            port=tls.port,
            dbname="cephas_recovery_fixture",
            user="recovery_primary_authority",
            password=os.environ["CEPHAS_PRIMARY_AUTHORITY_PASSWORD"],
            sslmode="verify-full",
            sslrootcert=str(tls.ca_file),
            ssl_min_protocol_version="TLSv1.2",
            channel_binding="require",
            gssencmode="disable",
            target_session_attrs="read-write",
            connect_timeout=5,
        )
        try:
            assert conn.pgconn.ssl_in_use
            assert conn.execute(
                "SELECT current_database(), session_user, pg_is_in_recovery()"
            ).fetchone() == ("cephas_recovery_fixture", "recovery_primary_authority", False)
            conn.rollback()
        except BaseException:
            conn.close()
            raise
        return conn

    auth = authorization(request)
    with pytest.raises(AuthorizationDenied, match="missing or conflicting"):
        verify(auth)
    admission.admit(auth, sign(auth), request)
    check, att, sig = evidence(auth)
    check.verify(auth, sign(auth), att, sig)
    with pytest.raises(AuthorizationDenied, match="consumed"):
        check.verify(auth, sign(auth), att, sig)
    check, att, _ = evidence(auth)
    with pytest.raises(AuthorizationDenied, match="invalid witness signature"):
        check.verify(auth, sign(auth), att, bytes(64))
    with pytest.raises(AuthorizationDenied, match="missing or conflicting"):
        verify(replace(auth, nonce=uuid4()))
    with pytest.raises(AuthorizationDenied, match="unavailable or rejected"):
        verify(auth, replace(tls, password=token_hex(32)))
    print("FENCED_SIGNED_EVIDENCE_AND_TLS=PASS")

    replacement = uuid4()
    params = (PRIMARY.deployment, PRIMARY.primary, PRIMARY.epoch, replacement)
    sql = "SELECT recovery_primary.advance(%s, %s, %s, %s)"
    # A pending registry transition holds an exclusive row lock. Verification must
    # fail closed on the actual PostgreSQL lock timeout; no automatic retry.
    with authority() as conn:
        assert conn.execute(sql, params).fetchone() == (PRIMARY.epoch + 1,)
        with pytest.raises(AuthorizationDenied, match="unavailable or rejected"):
            verify(auth)
        conn.rollback()
    verify(auth)
    print("FENCED_TRANSITION_CONTENTION_AND_ROLLBACK=PASS")
    with authority() as conn:
        assert conn.execute(sql, params).fetchone() == (PRIMARY.epoch + 1,)
    with pytest.raises(AuthorizationDenied, match="unavailable or rejected"):
        verify(auth)
    new_primary = replace(PRIMARY, primary=replacement, epoch=PRIMARY.epoch + 1)
    new_request = replace(
        request, target=replace(request.target, primary=new_primary), attempt_id=uuid4()
    )
    fresh = authorization(new_request)
    admission.admit(fresh, sign(fresh), new_request)
    verify(fresh)
    print("FENCED_STALE_REJECTION_AND_CURRENT_PRIMARY=PASS")
    print("AUTHENTICATED_PRIMARY_REGISTRY_FIXTURE=PASS")
    print("NO_REAL_HA_OR_DURABLE_EXECUTION_CLAIM_OR_TERMINATION_AUTHORITY")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("disposable qualification only")
    qualify(Path(sys.argv[1]).resolve())
