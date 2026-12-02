"""Disposable real PG16 cancellation qualification; not a termination authority."""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime
from uuid import UUID, uuid4

import psycopg
from psycopg.pq import TransactionStatus

from engineering.oidc_reference import AuthenticationDenied
from engineering.pg_membership_integration import DATABASE, connect

ROLE = "cephas_test_assoc_1"


@dataclass(frozen=True, slots=True)
class BackendIdentity:
    deployment: str
    epoch: int
    incarnation: UUID
    operation_id: str
    tenant: str
    unit: str
    pid: int
    database_oid: int
    role_oid: int
    started_at: datetime
    primary_started_at: datetime


def observe(
    observer: psycopg.Connection[tuple[object, ...]], identity: BackendIdentity
) -> tuple[object, ...] | None:
    return observer.execute(
        "SELECT pid, datid, usesysid, backend_start, pg_postmaster_start_time(), "
        "datname, usename, pg_is_in_recovery() FROM pg_stat_activity WHERE pid=%s",
        (identity.pid,),
    ).fetchone()


def expected_row(identity: BackendIdentity) -> tuple[object, ...]:
    return (
        identity.pid,
        identity.database_oid,
        identity.role_oid,
        identity.started_at,
        identity.primary_started_at,
        DATABASE,
        ROLE,
        False,
    )


def capture(target: psycopg.Connection[tuple[object, ...]]) -> BackendIdentity:
    row = target.execute(
        "SELECT pid, datid, usesysid, backend_start, pg_postmaster_start_time(), "
        "datname, usename, pg_is_in_recovery() FROM pg_stat_activity WHERE pid=pg_backend_pid()"
    ).fetchone()
    assert row is not None
    pid, database_oid, role_oid, started, primary_started, database, role, recovery = row
    assert type(pid) is int and pid == target.info.backend_pid
    assert type(database_oid) is int and database_oid > 0
    assert type(role_oid) is int and role_oid > 0
    assert isinstance(started, datetime) and isinstance(primary_started, datetime)
    assert (database, role, recovery) == (DATABASE, ROLE, False)
    return BackendIdentity(
        "disposable-ci",
        1,
        uuid4(),
        "cancel-fixture",
        "ASSOCA",
        "1",
        pid,
        database_oid,
        role_oid,
        started,
        primary_started,
    )


class CancellationRequest:
    """One cancellation attempt on the original dedicated connection only.

    The owner must keep the target alive and never reassign or reuse it.
    The fixture has a single primary; no external epoch authority is implemented.
    """

    def __init__(
        self,
        target: psycopg.Connection[tuple[object, ...]],
        observer: psycopg.Connection[tuple[object, ...]],
        identity: BackendIdentity,
    ) -> None:
        self._target = target
        self._observer = observer
        self._identity = identity
        self._lock = threading.Lock()
        self._used = False

    def request(self, expected: BackendIdentity, epoch: int) -> None:
        with self._lock:
            if (
                self._used
                or expected != self._identity
                or type(epoch) is not int
                or epoch != self._identity.epoch
                or observe(self._observer, self._identity) != expected_row(self._identity)
                or not psycopg.capabilities.has_cancel_safe()
            ):
                raise AuthenticationDenied("recovery denied")
            self._used = True
        # A successful request is not transaction resolution or termination evidence.
        self._target.cancel_safe(timeout=1.0)


def require_denial(request: CancellationRequest, identity: BackendIdentity, epoch: int) -> None:
    try:
        request.request(identity, epoch)
    except AuthenticationDenied:
        return
    raise AssertionError("unexpected cancellation authority")


def wait_for_sleep(
    observer: psycopg.Connection[tuple[object, ...]], identity: BackendIdentity
) -> None:
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        row = observer.execute(
            "SELECT state, wait_event FROM pg_stat_activity "
            "WHERE pid=%s AND backend_start=%s",
            (identity.pid, identity.started_at),
        ).fetchone()
        if row == ("active", "PgSleep"):
            return
        time.sleep(0.02)
    raise AssertionError("target did not reach blocked statement")


def exercise(
    target: psycopg.Connection[tuple[object, ...]],
    observer: psycopg.Connection[tuple[object, ...]],
) -> None:
    identity = capture(target)
    assert observe(observer, identity) == expected_row(identity)
    request = CancellationRequest(target, observer, identity)
    require_denial(request, replace(identity, incarnation=uuid4()), 1)
    require_denial(request, replace(identity, pid=observer.info.backend_pid), 1)
    require_denial(request, identity, 2)
    target.execute("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY")
    target.execute("SET LOCAL statement_timeout='15s'")
    outcome: list[tuple[str | None, str | None]] = []

    def blocked() -> None:
        try:
            target.execute("SELECT pg_sleep(10)")
        except psycopg.Error as exc:
            outcome.append((exc.sqlstate, exc.diag.message_primary))
        else:
            outcome.append((None, None))

    worker = threading.Thread(target=blocked, daemon=True)
    worker.start()
    try:
        wait_for_sleep(observer, identity)
        request.request(identity, 1)
        worker.join(3)
        assert not worker.is_alive()
        assert outcome == [("57014", "canceling statement due to user request")]
        assert target.info.transaction_status == TransactionStatus.INERROR
        require_denial(request, identity, 1)
        assert observer.execute("SELECT 1").fetchone() == (1,)
    finally:
        worker.join(16)
        if worker.is_alive():
            raise RuntimeError("fixture worker unresolved")
        target.execute("ROLLBACK")
        assert target.info.transaction_status == TransactionStatus.IDLE
        target.close()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if observe(observer, identity) is None:
            break
        time.sleep(0.02)
    else:
        raise AssertionError("target backend disappearance unconfirmed")
    assert observer.execute("SELECT 1").fetchone() == (1,)
    require_denial(request, identity, 1)


def main() -> None:
    if not psycopg.capabilities.has_cancel_safe():
        raise RuntimeError("libpq 17+ bounded cancellation support required")
    credential = os.environ["CEPHAS_CANCEL_FIXTURE_PASSWORD"]
    with connect(ROLE, credential) as observer, connect(ROLE, credential) as target:
        exercise(target, observer)
    print("T-02.2E.3C.2B.1 real connection cancellation and rollback qualification passed")


if __name__ == "__main__":
    main()
