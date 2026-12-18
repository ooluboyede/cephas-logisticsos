"""Disposable TLS qualification of independent historical lifetime verification."""

import os
import sys
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from time import sleep, time
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering.durable_recovery_admission import DurableAdmission
from engineering.pg_tls_integration import HOST
from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_claim_broker import ClaimTLS, DiagnosticClaimBroker
from engineering.recovery_evidence import RecoveryRequest
from engineering.recovery_historical_lifetime import HistoricalLifetimeVerifier
from engineering.recovery_lifetime_binding import DurableLifetimeBinder, lifetime_binding
from engineering.recovery_primary_attestation import PrimaryAttestation
from engineering.recovery_process_lifetime import (
    NativeProcessLifetime,
    ProcessSnapshot,
    capture_process_snapshot,
)
from engineering.recovery_tls import RecoveryTLS
from engineering.test_recovery_evidence import REQUEST
from engineering.test_recovery_process_lifetime import child_process


def qualify(directory: Path) -> None:
    port = int(os.environ["CEPHAS_PG_PORT"])
    ca = directory / "ca.pem"
    journal = RecoveryTLS(HOST, "127.0.0.1", port, ca, os.environ["CEPHAS_RECOVERY_PASSWORD"])
    writer = ClaimTLS(HOST, "127.0.0.1", port, ca, os.environ["CEPHAS_CLAIM_WRITER_PASSWORD"])
    reader = replace(writer, password=os.environ["CEPHAS_CLAIM_READER_PASSWORD"])
    binding_tls = replace(writer, password=os.environ["CEPHAS_LIFETIME_WRITER_PASSWORD"])
    issuer, witness = uuid4(), uuid4()
    ik, wk = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ip, wp = ik.public_key().public_bytes_raw(), wk.public_key().public_bytes_raw()
    admission = DurableAdmission(issuer, REQUEST.controller, ip, journal.connect)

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

    def verifier(expected: RecoveryRequest) -> HistoricalLifetimeVerifier:
        return HistoricalLifetimeVerifier(expected, issuer, ip, witness, wp, reader)

    def prepare(
        handle: NativeProcessLifetime, *, ttl: int = 59, forged_issuer: bool = False
    ) -> tuple[Authorization, bytes, UUID]:
        target = replace(REQUEST.target, pid=handle.snapshot.pid, lifetime_ref=handle.reference)
        req = replace(REQUEST, target=target, recovery_id=uuid4(), attempt_id=uuid4())
        now = int(time())
        auth = Authorization(req, issuer, uuid4(), now - 1, now + ttl)
        payload = auth.signing_bytes()
        sig = ik.sign(payload)
        if forged_issuer:
            # Raw journal and broker roles can create structurally valid records,
            # but cannot create a valid issuer signature for the trusted key.
            with journal.connect() as conn:
                conn.execute(
                    "INSERT INTO recovery_fixture.admission "
                    "(nonce,attempt_id,tenant,unit,issued_at,expires_at,payload,signature) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        auth.nonce,
                        req.attempt_id,
                        target.tenant,
                        target.unit,
                        auth.issued_at,
                        auth.expires_at,
                        payload,
                        bytes(64),
                    ),
                )
            claim = uuid4()
            with writer.connect("recovery_claim_writer") as conn:
                assert conn.execute(
                    "SELECT recovery_claim.record_once(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        claim,
                        req.recovery_id,
                        req.attempt_id,
                        auth.nonce,
                        sha256(payload).digest(),
                        target.primary.deployment,
                        target.primary.primary,
                        target.primary.epoch,
                        target.tenant,
                        target.unit,
                        auth.issued_at,
                        auth.expires_at,
                    ),
                ).fetchone() == (claim,)
            return auth, bytes(64), claim
        admission.admit(auth, sig, req)
        broker = DiagnosticClaimBroker(req, issuer, ip, witness, wp, writer)
        att = attest(auth, broker.challenge)
        broker.record(auth, sig, att, wk.sign(att.signing_bytes()))
        with reader.connect("recovery_claim_reader") as conn:
            row = conn.execute(
                "SELECT claim_id FROM recovery_claim.record WHERE recovery_id=%s",
                (req.recovery_id,),
            ).fetchone()
        assert row is not None and isinstance(row[0], UUID)
        return auth, sig, row[0]

    def raw_binding(
        auth: Authorization,
        claim: UUID,
        handle: NativeProcessLifetime,
        *,
        defect: str,
    ) -> None:
        att = attest(auth, uuid4())
        att_bytes = att.signing_bytes()
        ws = wk.sign(att_bytes)
        bs = wk.sign(lifetime_binding(claim, att, handle.reference, handle.snapshot))
        ticks = handle.snapshot.start_ticks
        if defect == "witness":
            ws = bytes(64)
        elif defect == "ticks":
            ticks += 1
        elif defect == "payload":
            att_bytes += b" "
        elif defect != "none":
            raise AssertionError("unknown fixture defect")
        with binding_tls.connect("recovery_lifetime_writer") as conn:
            assert conn.execute(
                "SELECT recovery_claim.record_lifetime_once(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    claim,
                    sha256(auth.signing_bytes()).digest(),
                    handle.reference,
                    handle.snapshot.pid,
                    ticks,
                    att.challenge,
                    att_bytes,
                    ws,
                    bs,
                    att.issued_at,
                    att.expires_at,
                ),
            ).fetchone() == (claim,)

    # Real binder, real child, then discard the handle and wait until the
    # authorization has expired. Historical verification must not reacquire it.
    with child_process() as child:
        with NativeProcessLifetime(capture_process_snapshot(child.pid)) as handle:
            auth, sig, claim = prepare(handle, ttl=8)
            binder = DurableLifetimeBinder(auth.request, issuer, ip, witness, wp, binding_tls)
            att = attest(auth, binder.challenge)
            binder.bind(
                handle,
                claim,
                auth,
                sig,
                att,
                wk.sign(att.signing_bytes()),
                wk.sign(lifetime_binding(claim, att, handle.reference, handle.snapshot)),
            )
    wait = max(0.0, auth.expires_at - time() + 0.1)
    assert wait <= 10
    sleep(wait)
    assert time() >= auth.expires_at
    verifier(auth.request).verify(claim)
    verifier(auth.request).verify(claim)  # A read-only audit is repeatable, not a capability.
    with pytest.raises(AuthorizationDenied, match="claim missing"):
        verifier(auth.request).verify(uuid4())
    with pytest.raises(AuthorizationDenied, match="claim mismatch"):
        verifier(replace(auth.request, attempt_id=uuid4())).verify(claim)
    wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(AuthorizationDenied, match="invalid stored issuer signature"):
        wrong_issuer = HistoricalLifetimeVerifier(
            auth.request, issuer, wrong_key, witness, wp, reader
        )
        wrong_issuer.verify(claim)
    with pytest.raises(AuthorizationDenied, match="invalid stored witness signature"):
        wrong_witness = HistoricalLifetimeVerifier(
            auth.request, issuer, ip, witness, wrong_key, reader
        )
        wrong_witness.verify(claim)
    print("HISTORICAL_LIFETIME_EXPIRED_AUTH_AND_RECONSTRUCTION=PASS")

    # These raw writer calls actually commit the malformed rows. The historical
    # verifier must reject them despite a valid table constraint and TLS role.
    for defect, message in (
        ("witness", "invalid stored witness signature"),
        ("ticks", "invalid stored lifetime binding signature"),
        ("payload", "historical attestation mismatch"),
    ):
        with child_process() as child:
            with NativeProcessLifetime(capture_process_snapshot(child.pid)) as handle:
                bad_auth, _, bad_claim = prepare(handle)
                raw_binding(bad_auth, bad_claim, handle, defect=defect)
        with pytest.raises(AuthorizationDenied, match=message):
            verifier(bad_auth.request).verify(bad_claim)

    with child_process() as child:
        with NativeProcessLifetime(capture_process_snapshot(child.pid)) as handle:
            bad_auth, _, bad_claim = prepare(handle, forged_issuer=True)
            raw_binding(bad_auth, bad_claim, handle, defect="none")
        with pytest.raises(AuthorizationDenied, match="invalid stored issuer signature"):
            verifier(bad_auth.request).verify(bad_claim)

    with child_process() as child:
        with NativeProcessLifetime(capture_process_snapshot(child.pid)) as handle:
            missing_auth, _, missing_claim = prepare(handle)
    with pytest.raises(AuthorizationDenied, match="lifetime binding missing"):
        verifier(missing_auth.request).verify(missing_claim)
    print("HISTORICAL_LIFETIME_RAW_WRITER_NEGATIVE_CONTROLS=PASS")

    # Deliberately sign metadata for a closed descriptor and insert through the
    # raw role, not the binder. Valid signatures cannot prove a live sample.
    with child_process() as child:
        with NativeProcessLifetime(capture_process_snapshot(child.pid)) as handle:
            raw_auth, _, raw_claim = prepare(handle)
            snapshot = ProcessSnapshot(handle.snapshot.pid, handle.snapshot.start_ticks)
            handle.close()
            assert snapshot == handle.snapshot
            raw_binding(raw_auth, raw_claim, handle, defect="none")
    verifier(raw_auth.request).verify(raw_claim)
    print("HISTORICAL_SIGNED_METADATA_NOT_LIVENESS_PROOF=PASS")
    print("INDEPENDENT_HISTORICAL_LIFETIME_VERIFIER_FIXTURE=PASS")
    print("NO_AUTHENTICATED_BACKEND_IDENTITY_OR_EXECUTION_AUTHORITY")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("disposable qualification only")
    qualify(Path(sys.argv[1]).resolve())
