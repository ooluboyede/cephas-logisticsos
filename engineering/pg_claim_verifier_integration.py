"""Actual disposable TLS checks for independent read-only claim verification."""

import os
import sys
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from time import time
from uuid import UUID, uuid4

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering.durable_recovery_admission import DurableAdmission
from engineering.pg_tls_integration import HOST
from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_claim_broker import ClaimTLS, DiagnosticClaimBroker
from engineering.recovery_claim_verifier import IndependentClaimVerifier, claim_binding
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
    ik, wk = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ip, wp = ik.public_key().public_bytes_raw(), wk.public_key().public_bytes_raw()
    base = replace(REQUEST, target=replace(REQUEST.target, tenant="A", unit="1"))
    admission = DurableAdmission(issuer, base.controller, ip, journal.connect)

    def fresh() -> Authorization:
        now = int(time())
        return Authorization(
            replace(base, recovery_id=uuid4(), attempt_id=uuid4()),
            issuer,
            uuid4(),
            now - 1,
            now + 59,
        )

    def attest(auth: Authorization, challenge: UUID) -> PrimaryAttestation:
        now = int(time())
        return PrimaryAttestation(
            auth.request.target.primary,
            witness,
            challenge,
            sha256(auth.signing_bytes()).digest(),
            now,
            min(now + 10, auth.expires_at),
        )

    def verifier(auth: Authorization) -> IndependentClaimVerifier:
        return IndependentClaimVerifier(auth.request, issuer, ip, witness, wp, reader)

    def check(auth: Authorization, claim: UUID) -> None:
        v = verifier(auth)
        att = attest(auth, v.challenge)
        v.verify(
            claim,
            auth,
            ik.sign(auth.signing_bytes()),
            att,
            wk.sign(att.signing_bytes()),
            wk.sign(claim_binding(claim, att)),
        )

    def raw_claim(auth: Authorization, claim: UUID, digest: bytes) -> None:
        with writer.connect("recovery_claim_writer") as conn:
            assert conn.execute(
                "SELECT recovery_claim.record_once(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    claim,
                    auth.request.recovery_id,
                    auth.request.attempt_id,
                    auth.nonce,
                    digest,
                    PRIMARY.deployment,
                    PRIMARY.primary,
                    PRIMARY.epoch,
                    "A",
                    "1",
                    auth.issued_at,
                    auth.expires_at,
                ),
            ).fetchone() == (claim,)

    # A compromised broker really can create a row without a corresponding journal entry.
    bogus = fresh()
    bogus_id = uuid4()
    raw_claim(bogus, bogus_id, sha256(bogus.signing_bytes()).digest())
    with pytest.raises(AuthorizationDenied, match="journal evidence mismatch"):
        check(bogus, bogus_id)
    v = verifier(bogus)
    att = attest(bogus, v.challenge)
    with pytest.raises(AuthorizationDenied, match="invalid signature"):
        v.verify(
            bogus_id,
            bogus,
            bytes(64),
            att,
            wk.sign(att.signing_bytes()),
            wk.sign(claim_binding(bogus_id, att)),
        )
    conflict = fresh()
    admission.admit(conflict, ik.sign(conflict.signing_bytes()), conflict.request)
    conflict_id = uuid4()
    raw_claim(conflict, conflict_id, bytes(32))
    with pytest.raises(AuthorizationDenied, match="claim evidence mismatch"):
        check(conflict, conflict_id)
    with (
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        reader.connect("recovery_claim_reader") as conn,
    ):
        conn.execute("DELETE FROM recovery_claim.record")
    with (
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        writer.connect("recovery_claim_writer") as conn,
    ):
        conn.execute(
            "SELECT recovery_primary.verify_claim_fence(%s,%s,%s)",
            (PRIMARY.deployment, PRIMARY.primary, PRIMARY.epoch),
        )
    print("INDEPENDENT_CLAIM_BROKER_NEGATIVE_CONTROLS=PASS")

    auth = fresh()
    sig = ik.sign(auth.signing_bytes())
    admission.admit(auth, sig, auth.request)
    broker = DiagnosticClaimBroker(auth.request, issuer, ip, witness, wp, writer)
    att = attest(auth, broker.challenge)
    broker.record(auth, sig, att, wk.sign(att.signing_bytes()))
    with reader.connect("recovery_claim_reader") as conn:
        row = conn.execute(
            "SELECT claim_id FROM recovery_claim.record WHERE recovery_id=%s",
            (auth.request.recovery_id,),
        ).fetchone()
    assert row is not None and isinstance(row[0], UUID)
    claim = row[0]
    v = verifier(auth)
    att = attest(auth, v.challenge)
    ws = wk.sign(att.signing_bytes())
    cs = wk.sign(claim_binding(claim, att))
    v.verify(claim, auth, sig, att, ws, cs)
    with pytest.raises(AuthorizationDenied, match="consumed"):
        v.verify(claim, auth, sig, att, ws, cs)
    with pytest.raises(AuthorizationDenied, match="challenge"):
        verifier(auth).verify(claim, auth, sig, att, ws, cs)
    v = verifier(auth)
    att = attest(auth, v.challenge)
    with pytest.raises(AuthorizationDenied, match="invalid claim signature"):
        v.verify(
            uuid4(),
            auth,
            sig,
            att,
            wk.sign(att.signing_bytes()),
            wk.sign(claim_binding(claim, att)),
        )
    v = verifier(auth)
    att = attest(auth, v.challenge)
    with pytest.raises(AuthorizationDenied, match="invalid witness signature"):
        v.verify(claim, auth, sig, att, bytes(64), wk.sign(claim_binding(claim, att)))
    print("INDEPENDENT_CLAIM_SIGNATURE_AND_CHALLENGE=PASS")
    print("INDEPENDENT_DIAGNOSTIC_CLAIM_VERIFIER_FIXTURE=PASS")
    print("NO_DURABLE_VERIFIER_REPLAY_OR_PROCESS_LIFETIME_OR_EXECUTION_AUTHORITY")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("disposable qualification only")
    qualify(Path(sys.argv[1]).resolve())
