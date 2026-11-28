"""Disposable PG16 integration of the authoritative lookup with real Psycopg 3."""

from __future__ import annotations

import os
from uuid import UUID

import psycopg
from psycopg.pq import TransactionStatus

from engineering.membership_lookup import PrimaryMembershipLookup
from engineering.oidc_reference import AuthenticationDenied

DATABASE = "cephas_t02_test"
SUBJECT = "oidc-driver-fixture"
FIRST = UUID("14000000-0000-4000-8000-000000000001")
OTHER = UUID("14000000-0000-4000-8000-000000000002")
SUCCESSOR = UUID("14000000-0000-4000-8000-000000000003")


def connect(user: str, password: str) -> psycopg.Connection[tuple[object, ...]]:
    """Loopback-only disposable runner connection; not a production TLS connector."""
    if os.environ.get("CEPHAS_PG_FIXTURE") != "1" or os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("disposable CI fixture required")
    port = int(os.environ["CEPHAS_PG_PORT"])
    if not 1 <= port <= 65535 or not password:
        raise RuntimeError("invalid fixture connection")
    connection = psycopg.connect(
        host="127.0.0.1",
        hostaddr="127.0.0.1",
        port=port,
        dbname=DATABASE,
        user=user,
        password=password,
        autocommit=True,
        connect_timeout=5,
        sslmode="disable",
        gssencmode="disable",
        target_session_attrs="read-write",
        options="-c search_path=pg_catalog -c statement_timeout=5000 -c lock_timeout=3000",
    )
    if (
        connection.info.server_version // 10000 != 16
        or connection.info.transaction_status != TransactionStatus.IDLE
        or connection.info.dbname != DATABASE
    ):
        connection.close()
        raise RuntimeError("unexpected database environment")
    return connection


def require_denial(lookup: PrimaryMembershipLookup, subject: str, tenant: str, unit: str) -> None:
    try:
        lookup.read(subject, tenant, unit)
    except AuthenticationDenied:
        return
    raise AssertionError("unexpected membership authorization")


def main() -> None:
    lookup_pw = os.environ["CEPHAS_PG_LOOKUP_PASSWORD"]
    admin_pw = os.environ["CEPHAS_PG_ADMIN_PASSWORD"]
    lookup = PrimaryMembershipLookup(
        lambda: connect("cephas_membership", lookup_pw), database=DATABASE
    )
    with connect("cephas_membership_admin", admin_pw) as writer:
        require_denial(lookup, SUBJECT, "ASSOCA", "1")
        for tenant, generation, ref in (
            ("ASSOCA", FIRST, "driver-root-1"),
            ("ASSOCB", OTHER, "driver-root-2"),
        ):
            row = writer.execute(
                "SELECT membership.enrol(%s,%s,%s,%s,%s,%s,%s)",
                (SUBJECT, tenant, "1", generation, None, None, ref),
            ).fetchone()
            assert row == (1,)
        first = lookup.read(SUBJECT, "ASSOCA", "1")
        assert first.generation == FIRST and first.revision == 1
        assert lookup.read(SUBJECT, "ASSOCB", "1").generation == OTHER
        require_denial(lookup, SUBJECT, "ASSOCA", "2")
        require_denial(lookup, "oidc-other-fixture", "ASSOCA", "1")
        writer.execute("BEGIN")
        try:
            assert writer.execute(
                "SELECT membership.change_state(%s,%s,%s,%s)",
                (FIRST, 1, False, "driver-uncommitted"),
            ).fetchone() == (2,)
            assert lookup.read(SUBJECT, "ASSOCA", "1") == first
            writer.execute("ROLLBACK")
        except BaseException:
            writer.execute("ROLLBACK")
            raise
        assert lookup.read(SUBJECT, "ASSOCA", "1") == first
        assert writer.execute(
            "SELECT membership.change_state(%s,%s,%s,%s)",
            (FIRST, 1, False, "driver-revoke"),
        ).fetchone() == (2,)
        require_denial(lookup, SUBJECT, "ASSOCA", "1")
        assert lookup.read(SUBJECT, "ASSOCB", "1").generation == OTHER
        assert writer.execute(
            "SELECT membership.enrol(%s,%s,%s,%s,%s,%s,%s)",
            (SUBJECT, "ASSOCA", "1", SUCCESSOR, FIRST, 2, "driver-successor"),
        ).fetchone() == (1,)
        replacement = lookup.read(SUBJECT, "ASSOCA", "1")
        assert replacement.generation == SUCCESSOR and replacement.revision == 1
        assert replacement != first
    wrong = PrimaryMembershipLookup(
        lambda: connect("cephas_membership_admin", admin_pw), database=DATABASE
    )
    require_denial(wrong, SUBJECT, "ASSOCA", "1")
    with connect("cephas_membership", lookup_pw) as reader:
        try:
            reader.execute("UPDATE membership.subject_scope SET active=false")
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError("membership lookup unexpectedly has write access")
    print("T-02.2E.2C.2 real Psycopg membership lookup and revocation qualification passed")


if __name__ == "__main__":
    main()
