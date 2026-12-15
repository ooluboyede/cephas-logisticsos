"""Real PostgreSQL signed-admission fixture, invoked explicitly by CI."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from time import time
from uuid import uuid4

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering.durable_recovery_admission import DurableAdmission, JournalUnavailable
from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.test_recovery_evidence import REQUEST


def qualify(dsn: str) -> None:
    key = Ed25519PrivateKey.generate()
    issuer = uuid4()
    target = replace(REQUEST.target, tenant="A", unit="1")
    request = replace(REQUEST, target=target, attempt_id=uuid4())
    now = int(time())
    auth = Authorization(request, issuer, uuid4(), now - 1, now + 59)

    def connect() -> psycopg.Connection[tuple[object, ...]]:
        return psycopg.connect(dsn, connect_timeout=3)

    def adapter() -> DurableAdmission:
        return DurableAdmission(
            issuer, request.controller, key.public_key().public_bytes_raw(), connect
        )

    def sign(value: Authorization) -> bytes:
        return key.sign(value.signing_bytes())

    def denied(value: Authorization, signature: bytes) -> None:
        try:
            adapter().admit(value, signature, value.request)
        except AuthorizationDenied:
            return
        raise AssertionError("unexpected admission")

    def count() -> int:
        with connect() as conn:
            row = conn.execute("SELECT count(*) FROM recovery_fixture.admission").fetchone()
        assert row is not None and isinstance(row[0], int)
        return row[0]

    initial = count()
    denied(auth, Ed25519PrivateKey.generate().sign(auth.signing_bytes()))
    denied(replace(auth, nonce=uuid4()), sign(auth))
    wrong_issuer = replace(auth, issuer=uuid4())
    denied(wrong_issuer, sign(wrong_issuer))
    wrong_controller = replace(auth, request=replace(request, controller=uuid4()))
    denied(wrong_controller, sign(wrong_controller))
    expired = replace(auth, issued_at=now - 60, expires_at=now - 1)
    denied(expired, sign(expired))
    for wrong_target in (replace(target, tenant="B"), replace(target, unit="2")):
        wrong = replace(auth, request=replace(request, target=wrong_target))
        denied(wrong, sign(wrong))
    assert count() == initial
    signature = sign(auth)

    def attempt(_: int) -> bool:
        try:
            adapter().admit(auth, signature, request)
        except AuthorizationDenied:
            return False
        return True

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(attempt, range(8))) == 1
    denied(auth, signature)
    renewed = replace(auth, nonce=uuid4())
    denied(renewed, sign(renewed))
    duplicate_nonce = replace(auth, request=replace(request, attempt_id=uuid4()))
    denied(duplicate_nonce, sign(duplicate_nonce))
    with connect() as conn:
        row = conn.execute(
            "SELECT payload, signature, payload_sha256 FROM recovery_fixture.admission "
            "WHERE nonce = %s",
            (auth.nonce,),
        ).fetchone()
    assert row == (auth.signing_bytes(), signature, sha256(auth.signing_bytes()).digest())
    assert count() == initial + 1

    def offline() -> psycopg.Connection[tuple[object, ...]]:
        raise psycopg.OperationalError("synthetic unavailable connection")

    unavailable = DurableAdmission(
        issuer, request.controller, key.public_key().public_bytes_raw(), offline
    )
    try:
        unavailable.admit(auth, signature, request)
    except JournalUnavailable:
        pass
    else:
        raise AssertionError("unavailable journal accepted")
    print("SIGNED_JOURNAL_FIXTURE=PASS")
    print("NO_TLS_OR_REAL_OUTAGE_OR_PROCESS_TERMINATION_QUALIFICATION")


if __name__ == "__main__":
    import os

    qualify(os.environ["CEPHAS_RECOVERY_FIXTURE_DSN"])
