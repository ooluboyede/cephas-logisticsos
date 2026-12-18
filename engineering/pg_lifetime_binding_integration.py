"""Disposable TLS and native-child lifetime binding qualification."""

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
from engineering.recovery_claim_broker import (
    ClaimRole,
    ClaimTLS,
    ClaimUnresolved,
    DiagnosticClaimBroker,
)
from engineering.recovery_lifetime_binding import DurableLifetimeBinder, lifetime_binding
from engineering.recovery_primary_attestation import PrimaryAttestation
from engineering.recovery_process_lifetime import (
    LifetimeObservation,
    NativeProcessLifetime,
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

    def prepare(handle: NativeProcessLifetime) -> tuple[Authorization, bytes, UUID]:
        target = replace(REQUEST.target, pid=handle.snapshot.pid, lifetime_ref=handle.reference)
        req = replace(REQUEST, target=target, recovery_id=uuid4(), attempt_id=uuid4())
        now = int(time())
        auth = Authorization(req, issuer, uuid4(), now - 1, now + 59)
        signature = ik.sign(auth.signing_bytes())
        admission.admit(auth, signature, req)
        broker = DiagnosticClaimBroker(req, issuer, ip, witness, wp, writer)
        att = attest(auth, broker.challenge)
        broker.record(auth, signature, att, wk.sign(att.signing_bytes()))
        with reader.connect("recovery_claim_reader") as conn:
            row = conn.execute(
                "SELECT claim_id FROM recovery_claim.record WHERE recovery_id=%s",
                (req.recovery_id,),
            ).fetchone()
        assert row is not None and isinstance(row[0], UUID)
        return auth, signature, row[0]

    def evidence(
        auth: Authorization, claim: UUID, handle: NativeProcessLifetime
    ) -> tuple[DurableLifetimeBinder, PrimaryAttestation, bytes, bytes]:
        binder = DurableLifetimeBinder(auth.request, issuer, ip, witness, wp, binding_tls)
        att = attest(auth, binder.challenge)
        return (
            binder,
            att,
            wk.sign(att.signing_bytes()),
            wk.sign(lifetime_binding(claim, att, handle.reference, handle.snapshot)),
        )

    def bind(auth: Authorization, sig: bytes, claim: UUID, handle: NativeProcessLifetime) -> None:
        binder, att, ws, bs = evidence(auth, claim, handle)
        binder.bind(handle, claim, auth, sig, att, ws, bs)

    with child_process() as child:
        with NativeProcessLifetime(capture_process_snapshot(child.pid)) as handle:
            auth, sig, claim = prepare(handle)
            with NativeProcessLifetime(handle.snapshot) as substitution:
                assert substitution.reference != handle.reference
                binder, att, ws, bs = evidence(auth, claim, handle)
                with pytest.raises(AuthorizationDenied, match="identity mismatch"):
                    binder.bind(substitution, claim, auth, sig, att, ws, bs)
            binder, att, ws, bs = evidence(auth, claim, handle)
            with pytest.raises(AuthorizationDenied, match="invalid lifetime binding signature"):
                binder.bind(handle, claim, auth, sig, att, ws, bytes(64))
            binder, att, ws, bs = evidence(auth, claim, handle)
            with pytest.raises(AuthorizationDenied, match="invalid lifetime binding signature"):
                binder.bind(handle, uuid4(), auth, sig, att, ws, bs)
            binder, att, ws, bs = evidence(auth, claim, handle)
            with pytest.raises(AuthorizationDenied, match="invalid signature"):
                binder.bind(handle, claim, auth, bytes(64), att, ws, bs)
            print("LIFETIME_SIGNATURE_AND_SUBSTITUTION_CONTROLS=PASS")
            binder, att, ws, bs = evidence(auth, claim, handle)
            binder.bind(handle, claim, auth, sig, att, ws, bs)
            with pytest.raises(AuthorizationDenied, match="consumed"):
                binder.bind(handle, claim, auth, sig, att, ws, bs)
            with pytest.raises(ClaimUnresolved, match="no automatic retry"):
                bind(auth, sig, claim, handle)
            second_auth, second_sig, second_claim = prepare(handle)
            with pytest.raises(ClaimUnresolved, match="no automatic retry"):
                bind(second_auth, second_sig, second_claim, handle)
            with reader.connect("recovery_claim_reader") as conn:
                row = conn.execute(
                    "SELECT authorization_digest,lifetime_ref,pid,start_ticks,"
                    "witness_challenge,attestation_payload,witness_signature,binding_signature "
                    "FROM recovery_claim.lifetime_observation WHERE claim_id=%s",
                    (claim,),
                ).fetchone()
                assert row == (
                    sha256(auth.signing_bytes()).digest(),
                    handle.reference,
                    handle.snapshot.pid,
                    handle.snapshot.start_ticks,
                    att.challenge,
                    att.signing_bytes(),
                    ws,
                    bs,
                )
                assert conn.execute(
                    "SELECT count(*) FROM recovery_claim.lifetime_observation"
                ).fetchone() == (1,)
            assert handle.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
            handle.close()
            with pytest.raises(AuthorizationDenied, match="native lifetime not live"):
                bind(auth, sig, claim, handle)
            print("LIFETIME_DURABLE_BINDING_AND_REPLAY=PASS")

    # Both ordinary claim principals and the dedicated writer lack direct DML.
    roles: tuple[tuple[ClaimRole, ClaimTLS], ...] = (
        ("recovery_claim_reader", reader),
        ("recovery_claim_writer", writer),
        ("recovery_lifetime_writer", binding_tls),
    )
    for role, tls in roles:
        with pytest.raises(psycopg.errors.InsufficientPrivilege), tls.connect(role) as conn:
            conn.execute("DELETE FROM recovery_claim.lifetime_observation")
    with (
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        writer.connect("recovery_claim_writer") as conn,
    ):
        conn.execute(
            "SELECT recovery_primary.lifetime_fence(%s,%s,%s)",
            (
                REQUEST.target.primary.deployment,
                REQUEST.target.primary.primary,
                REQUEST.target.primary.epoch,
            ),
        )
    print("LIFETIME_ROLE_SEPARATION=PASS")

    # Cause an actual child exit at the second sample (after SQL insert), not a
    # fabricated poll result. The failed transaction must leave no binding.
    with child_process() as child:
        with NativeProcessLifetime(capture_process_snapshot(child.pid)) as handle:
            auth, sig, claim = prepare(handle)
            real_observe = NativeProcessLifetime.observe
            samples = 0

            def exit_at_final_sample(current: NativeProcessLifetime) -> LifetimeObservation:
                nonlocal samples
                assert current is handle
                samples += 1
                if samples == 2:
                    assert child.stdin is not None
                    child.stdin.close()
                    assert child.wait(timeout=5) == 0
                return real_observe(current)

            with pytest.MonkeyPatch.context() as patch:
                patch.setattr(NativeProcessLifetime, "observe", exit_at_final_sample)
                with pytest.raises(AuthorizationDenied, match="changed before commit"):
                    bind(auth, sig, claim, handle)
            assert samples == 2
            assert handle.observe() is LifetimeObservation.EXIT_OBSERVED
            with reader.connect("recovery_claim_reader") as conn:
                assert conn.execute(
                    "SELECT count(*) FROM recovery_claim.lifetime_observation WHERE claim_id=%s",
                    (claim,),
                ).fetchone() == (0,)
                assert conn.execute(
                    "SELECT count(*) FROM recovery_claim.lifetime_observation"
                ).fetchone() == (1,)
    print("LIFETIME_EXIT_DURING_BINDING_ROLLBACK=PASS")
    print("DURABLE_DIAGNOSTIC_LIFETIME_BINDING_FIXTURE=PASS")
    print("NO_REAL_BACKEND_BINDING_OR_EXECUTION_AUTHORITY")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("disposable qualification only")
    qualify(Path(sys.argv[1]).resolve())
