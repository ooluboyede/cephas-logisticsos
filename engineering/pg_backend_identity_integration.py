"""Real disposable PG16 TLS session identity qualification; no process action."""

import os
import sys
from dataclasses import replace
from pathlib import Path
from time import monotonic, sleep
from uuid import uuid4

import pytest

from engineering.pg_tls_integration import HOST
from engineering.recovery_authorization import AuthorizationDenied
from engineering.recovery_backend_identity import (
    _observe_catalog,
    authenticated_backend_session,
)
from engineering.recovery_claim_broker import ClaimTLS, ClaimUnresolved
from engineering.test_recovery_evidence import PRIMARY


def qualify(directory: Path) -> None:
    reader = ClaimTLS(
        HOST,
        "127.0.0.1",
        int(os.environ["CEPHAS_PG_PORT"]),
        directory / "ca.pem",
        os.environ["CEPHAS_CLAIM_READER_PASSWORD"],
    )
    writer = replace(reader, password=os.environ["CEPHAS_CLAIM_WRITER_PASSWORD"])
    with authenticated_backend_session(reader, PRIMARY) as target:
        identity = target.identity
        target.verify(identity)
        with authenticated_backend_session(reader, PRIMARY) as other:
            unrelated = other.identity
            assert unrelated.pid != identity.pid
            assert unrelated.database_oid == identity.database_oid
            assert unrelated.role_oid == identity.role_oid
            assert unrelated.postmaster_start_us == identity.postmaster_start_us
            target.verify(identity)
            other.verify(unrelated)
            with pytest.raises(AuthorizationDenied, match="expected identity mismatch"):
                target.verify(unrelated)
            # A live unrelated backend must not repair an invalid expected tuple.
            with (
                pytest.raises(AuthorizationDenied, match="catalog identity mismatch"),
                reader.connect("recovery_claim_reader") as observer,
            ):
                _observe_catalog(
                    observer,
                    replace(unrelated, backend_start_us=unrelated.backend_start_us + 1),
                )
        print("BACKEND_TLS_HELD_SESSION_AND_INDEPENDENT_SAMPLE=PASS")

        for substituted in (
            replace(identity, database_oid=identity.database_oid + 1),
            replace(identity, role_oid=identity.role_oid + 1),
            replace(identity, pid=identity.pid + 1),
            replace(identity, backend_start_us=identity.backend_start_us + 1),
            replace(identity, postmaster_start_us=identity.postmaster_start_us + 1),
            replace(identity, primary=replace(PRIMARY, epoch=PRIMARY.epoch + 1)),
        ):
            with pytest.raises(AuthorizationDenied, match="expected identity mismatch"):
                target.verify(substituted)
        for wrong_primary in (
            replace(PRIMARY, epoch=PRIMARY.epoch + 1),
            replace(PRIMARY, primary=uuid4()),
            replace(PRIMARY, deployment=uuid4()),
        ):
            with (
                pytest.raises(ClaimUnresolved, match="backend session unavailable"),
                authenticated_backend_session(reader, wrong_primary),
            ):
                pytest.fail("unexpected authenticated backend session")
        print("BACKEND_IDENTITY_SUBSTITUTION_AND_STALE_FENCE=PASS")

        with writer.connect("recovery_claim_writer") as foreign:
            foreign_pid = foreign.info.backend_pid
            with (
                pytest.raises(AuthorizationDenied, match="catalog scope or identity invalid"),
                reader.connect("recovery_claim_reader") as observer,
            ):
                _observe_catalog(observer, replace(identity, pid=foreign_pid))
        with reader.connect("recovery_claim_reader") as observer:
            assert observer.execute(
                "SELECT pg_has_role(session_user,'pg_signal_backend','MEMBER'),"
                "rolsuper FROM pg_catalog.pg_roles WHERE rolname=session_user"
            ).fetchone() == (False, False)
        print("BACKEND_CROSS_ROLE_AND_NO_NEW_SIGNAL_GRANT=PASS")

    with pytest.raises(AuthorizationDenied, match="session retired"):
        target.verify(identity)
    # Normal client close, not cancellation or termination. The observer may
    # briefly see the old catalog row while the server finishes disconnecting.
    deadline = monotonic() + 5
    with reader.connect("recovery_claim_reader") as observer:
        while True:
            observer.execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
            if (
                observer.execute(
                    "SELECT pid FROM pg_catalog.pg_stat_activity WHERE pid=%s",
                    (identity.pid,),
                ).fetchone()
                is None
            ):
                break
            if monotonic() >= deadline:
                raise AssertionError("closed fixture session remained in catalog")
            sleep(0.05)
        with pytest.raises(AuthorizationDenied, match="catalog identity missing"):
            _observe_catalog(observer, identity)
    print("BACKEND_SESSION_RETIREMENT_AND_CATALOG_DISAPPEARANCE=PASS")
    print("AUTHENTICATED_BACKEND_SESSION_IDENTITY_FIXTURE=PASS")
    print("NO_OS_NAMESPACE_MAPPING_OR_PROCESS_EXECUTION_AUTHORITY")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("disposable qualification only")
    qualify(Path(sys.argv[1]).resolve())
