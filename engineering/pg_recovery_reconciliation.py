"""Disposable PG16 reconciliation tests; synthetic acknowledgement loss."""

from dataclasses import replace
from time import time
from uuid import uuid4

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering.durable_recovery_admission import DurableAdmission, JournalUnavailable
from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_journal_reconciliation import JournalOutcome, JournalReconciler
from engineering.test_recovery_evidence import REQUEST


def qualify(dsn: str) -> None:
    key = Ed25519PrivateKey.generate()
    issuer = uuid4()
    public = key.public_key().public_bytes_raw()
    request = replace(
        REQUEST, target=replace(REQUEST.target, tenant="A", unit="1"), attempt_id=uuid4()
    )
    now = int(time())
    auth = Authorization(request, issuer, uuid4(), now - 1, now + 59)
    signature = key.sign(auth.signing_bytes())

    def connect() -> psycopg.Connection[tuple[object, ...]]:
        return psycopg.connect(dsn, connect_timeout=3)

    def offline() -> psycopg.Connection[tuple[object, ...]]:
        raise psycopg.OperationalError("synthetic unavailable connection")

    def reconcile(value: Authorization) -> JournalOutcome:
        return JournalReconciler(issuer, request.controller, public, connect).reconcile(
            value, key.sign(value.signing_bytes()), value.request
        )

    assert reconcile(auth) is JournalOutcome.UNRESOLVED
    # Commit with the real driver, then discard the acknowledgement at the caller boundary.
    try:
        DurableAdmission(issuer, request.controller, public, connect).admit(
            auth, signature, request
        )
        raise JournalUnavailable("synthetic lost acknowledgement after commit")
    except JournalUnavailable:
        assert reconcile(auth) is JournalOutcome.PERSISTED

    assert reconcile(replace(auth, nonce=uuid4())) is JournalOutcome.CONFLICT
    assert (
        reconcile(replace(auth, request=replace(request, attempt_id=uuid4())))
        is JournalOutcome.CONFLICT
    )
    unavailable = JournalReconciler(issuer, request.controller, public, offline)
    assert unavailable.reconcile(auth, signature, request) is JournalOutcome.UNRESOLVED
    try:
        JournalReconciler(issuer, request.controller, public, connect).reconcile(
            auth, bytes(64), request
        )
    except AuthorizationDenied:
        pass
    else:
        raise AssertionError("invalid historical signature accepted")

    # Real rolled-back insertion: absence must never grant retry authority.
    missing = replace(auth, nonce=uuid4(), request=replace(request, attempt_id=uuid4()))
    with connect() as conn:
        conn.execute(
            "INSERT INTO recovery_fixture.admission "
            "(nonce, attempt_id, tenant, unit, issued_at, expires_at, payload, signature) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (
                missing.nonce,
                missing.request.attempt_id,
                "A",
                "1",
                missing.issued_at,
                missing.expires_at,
                missing.signing_bytes(),
                key.sign(missing.signing_bytes()),
            ),
        )
        conn.rollback()
    assert reconcile(missing) is JournalOutcome.UNRESOLVED
    print("RECOVERY_RECONCILIATION_FIXTURE=PASS")
    print("SYNTHETIC_ACK_LOSS_AND_OUTAGE_ONLY_NO_RETRY_OR_EXECUTION_AUTHORITY")


if __name__ == "__main__":
    import os

    qualify(os.environ["CEPHAS_RECOVERY_FIXTURE_DSN"])
