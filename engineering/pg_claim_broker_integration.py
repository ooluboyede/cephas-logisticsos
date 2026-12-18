"""Disposable PostgreSQL/TLS checks for the diagnostic claim broker."""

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
from engineering.recovery_claim_broker import ClaimTLS, ClaimUnresolved, DiagnosticClaimBroker
from engineering.recovery_primary_attestation import PrimaryAttestation
from engineering.recovery_tls import RecoveryTLS
from engineering.test_recovery_evidence import PRIMARY, REQUEST


def qualify(directory: Path) -> None:
    port = int(os.environ["CEPHAS_PG_PORT"])
    ca = directory / "ca.pem"
    journal = RecoveryTLS(HOST, "127.0.0.1", port, ca, os.environ["CEPHAS_RECOVERY_PASSWORD"])
    writer = ClaimTLS(HOST, "127.0.0.1", port, ca, os.environ["CEPHAS_CLAIM_WRITER_PASSWORD"])
    reader = replace(writer, password=os.environ["CEPHAS_CLAIM_READER_PASSWORD"])
    issuer, witness = uuid4(), uuid4()
    issuer_key, witness_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    issuer_public = issuer_key.public_key().public_bytes_raw()
    witness_public = witness_key.public_key().public_bytes_raw()
    base = replace(REQUEST, target=replace(REQUEST.target, tenant="A", unit="1"))
    admission = DurableAdmission(issuer, base.controller, issuer_public, journal.connect)

    def fresh() -> Authorization:
        now = int(time())
        return Authorization(
            replace(base, recovery_id=uuid4(), attempt_id=uuid4()),
            issuer,
            uuid4(),
            now - 1,
            now + 59,
        )

    def signature(auth: Authorization) -> bytes:
        return issuer_key.sign(auth.signing_bytes())

    def evidence(
        auth: Authorization, tls: ClaimTLS = writer
    ) -> tuple[DiagnosticClaimBroker, PrimaryAttestation, bytes]:
        broker = DiagnosticClaimBroker(
            auth.request, issuer, issuer_public, witness, witness_public, tls
        )
        now = int(time())
        att = PrimaryAttestation(
            auth.request.target.primary,
            witness,
            broker.challenge,
            sha256(auth.signing_bytes()).digest(),
            now,
            min(now + 10, auth.expires_at),
        )
        return broker, att, witness_key.sign(att.signing_bytes())

    def record(auth: Authorization, tls: ClaimTLS = writer) -> None:
        broker, att, sig = evidence(auth, tls)
        broker.record(auth, signature(auth), att, sig)

    def raw_journal(auth: Authorization, sig: bytes) -> None:
        with journal.connect() as conn:
            conn.execute(
                "INSERT INTO recovery_fixture.admission "
                "(nonce,attempt_id,tenant,unit,issued_at,expires_at,payload,signature) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    auth.nonce,
                    auth.request.attempt_id,
                    "A",
                    "1",
                    auth.issued_at,
                    auth.expires_at,
                    auth.signing_bytes(),
                    sig,
                ),
            )

    missing = fresh()
    with pytest.raises(AuthorizationDenied, match="missing or conflicting"):
        record(missing)
    forged = fresh()
    raw_journal(forged, bytes(64))
    broker, att, sig = evidence(forged)
    with pytest.raises(AuthorizationDenied, match="invalid signature"):
        broker.record(forged, bytes(64), att, sig)
    with pytest.raises(AuthorizationDenied, match="missing or conflicting"):
        record(forged)
    # A journal writer can insert raw evidence but cannot invoke the claim function.
    with pytest.raises(psycopg.errors.InsufficientPrivilege), journal.connect() as conn:
        conn.execute(
            "SELECT recovery_claim.record_once(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                uuid4(),
                forged.request.recovery_id,
                forged.request.attempt_id,
                forged.nonce,
                sha256(forged.signing_bytes()).digest(),
                PRIMARY.deployment,
                PRIMARY.primary,
                PRIMARY.epoch,
                "A",
                "1",
                forged.issued_at,
                forged.expires_at,
            ),
        )
    print("CLAIM_JOURNAL_BYPASS_NEGATIVE_CONTROLS=PASS")
    auth = fresh()
    admission.admit(auth, signature(auth), auth.request)
    broker, att, _ = evidence(auth)
    with pytest.raises(AuthorizationDenied, match="invalid witness signature"):
        broker.record(auth, signature(auth), att, bytes(64))
    with pytest.raises(ClaimUnresolved):
        record(auth, replace(writer, password=token_hex(32)))
    with pytest.raises(ClaimUnresolved):
        record(auth, reader)
    with (
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        writer.connect("recovery_claim_writer") as conn,
    ):
        conn.execute("DELETE FROM recovery_fixture.admission")
    broker, att, sig = evidence(auth)
    broker.record(auth, signature(auth), att, sig)
    with pytest.raises(AuthorizationDenied, match="consumed"):
        broker.record(auth, signature(auth), att, sig)
    with pytest.raises(ClaimUnresolved):
        record(auth)
    stale = fresh()
    stale = replace(
        stale,
        request=replace(
            stale.request,
            target=replace(stale.request.target, primary=replace(PRIMARY, epoch=PRIMARY.epoch + 1)),
        ),
    )
    admission.admit(stale, signature(stale), stale.request)
    with pytest.raises(ClaimUnresolved):
        record(stale)
    with reader.connect("recovery_claim_reader") as conn:
        assert conn.execute(
            "SELECT recovery_id,attempt_id,authorization_nonce,authorization_digest,epoch "
            "FROM recovery_claim.record WHERE recovery_id=%s",
            (auth.request.recovery_id,),
        ).fetchall() == [
            (
                auth.request.recovery_id,
                auth.request.attempt_id,
                auth.nonce,
                sha256(auth.signing_bytes()).digest(),
                PRIMARY.epoch,
            )
        ]
        assert conn.execute("SELECT count(*) FROM recovery_claim.record").fetchone() == (1,)
    print("CLAIM_CRYPTOGRAPHIC_BINDING_AND_REPLAY=PASS")
    print("DIAGNOSTIC_CLAIM_BROKER_FIXTURE=PASS")
    print("NO_TRUSTED_BROKER_BYPASS_PROTECTION_OR_PROCESS_EXECUTION_AUTHORITY")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("disposable qualification only")
    qualify(Path(sys.argv[1]).resolve())
