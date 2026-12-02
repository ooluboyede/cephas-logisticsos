"""Real PG16 read-only broker qualification in the disposable CI database."""

from __future__ import annotations

import os
import secrets
from uuid import UUID

import psycopg
from psycopg.pq import TransactionStatus

from engineering.membership_lookup import InitialAuthorization, Membership, PrimaryMembershipLookup
from engineering.oidc_reference import AuthenticationDenied, VerifiedIdentity
from engineering.pg_membership_integration import DATABASE, connect
from engineering.read_only_broker import ReadOnlyBroker, ScopeRoute

SUBJECT = "oidc-broker-fixture"
ENTITY = "broker-shared"
GEN_A = UUID("15000000-0000-4000-8000-000000000001")
GEN_B = UUID("15000000-0000-4000-8000-000000000002")
ROLE_A = "cephas_test_assoc_1"
ROLE_B = "cephas_test_assoc_3"


class Recorder:
    """Record synchronous calls to a real driver; never simulate SQL results."""

    def __init__(self, connection: psycopg.Connection[tuple[object, ...]]) -> None:
        self.connection = connection
        self.calls: list[str] = []
        self.closed = False
        self.idle_on_close = False

    @property
    def autocommit(self) -> bool:
        return self.connection.autocommit

    def execute(
        self, query: str, params: tuple[object, ...] = ()
    ) -> psycopg.Cursor[tuple[object, ...]]:
        self.calls.append(query)
        return self.connection.execute(query, params or None)

    def close(self) -> None:
        self.idle_on_close = self.connection.info.transaction_status == TransactionStatus.IDLE
        self.connection.close()
        self.closed = self.connection.closed


class Fixture:
    def __init__(self, writer: psycopg.Connection[tuple[object, ...]]) -> None:
        self.writer = writer
        self.fixture_credential = secrets.token_urlsafe(32)
        self.routes = {
            "ASSOCA": ScopeRoute(
                DATABASE, ROLE_A, int(os.environ["CEPHAS_BROKER_OID_A"]), "ASSOCA", "1"
            ),
            "ASSOCB": ScopeRoute(
                DATABASE, ROLE_B, int(os.environ["CEPHAS_BROKER_OID_B"]), "ASSOCB", "1"
            ),
        }
        self.passwords = {
            ROLE_A: os.environ["CEPHAS_BROKER_PASSWORD_A"],
            ROLE_B: os.environ["CEPHAS_BROKER_PASSWORD_B"],
        }
        lookup_pw = os.environ["CEPHAS_PG_LOOKUP_PASSWORD"]
        self.lookup = PrimaryMembershipLookup(
            lambda: connect("cephas_membership", lookup_pw), database=DATABASE
        )
        self.tick = 10.0
        self.wall = 1000.0
        self.reads = 0
        self.mode = "normal"
        self.opened: list[Recorder] = []
        auth = InitialAuthorization(
            self.verify,
            self.lookup,
            wall=lambda: self.wall,
            monotonic=lambda: self.tick,
        )
        self.broker = ReadOnlyBroker(
            auth.authorize,
            self.read,
            self.route,
            self.open,
            wall=lambda: self.wall,
            monotonic=lambda: self.tick,
        )

    def verify(self, token: str) -> VerifiedIdentity:
        # Synthetic verified identity fixture, not a live identity provider.
        if not secrets.compare_digest(token, self.fixture_credential):
            raise AuthenticationDenied("credential denied")
        return VerifiedIdentity("https://id.fixture.test", "broker", SUBJECT, 1100)

    def route(self, member: Membership) -> ScopeRoute:
        return self.routes[member.tenant_id]

    def open(self, route: ScopeRoute) -> Recorder:
        role = ROLE_B if self.mode == "wrong-login" else route.role
        recorder = Recorder(connect(role, self.passwords[role]))
        self.opened.append(recorder)
        return recorder

    def read(self, subject: str, tenant: str, unit: str) -> Membership:
        self.reads += 1
        if self.mode == "expire-before-sql" and self.reads == 6:
            self.tick = 40.0
        if self.mode == "refresh-before-sql" and self.reads == 6:
            assert self.writer.execute(
                "SELECT membership.change_state(%s,%s,%s,%s)",
                (GEN_A, 1, True, "broker-refresh"),
            ).fetchone() == (2,)
        if self.mode == "revoke-before-commit" and self.reads == 7:
            assert self.writer.execute(
                "SELECT membership.change_state(%s,%s,%s,%s)",
                (GEN_B, 1, False, "broker-revoke"),
            ).fetchone() == (2,)
        return self.lookup.read(subject, tenant, unit)

    def run(self, tenant: str, unit: str = "1", entity: str = ENTITY) -> str | None:
        self.reads = 0
        self.tick = 10.0
        return self.broker.read_entity(self.fixture_credential, tenant, unit, "broker-op", entity)

    def denied(
        self, tenant: str, unit: str, mode: str, *, submitted_read: bool, opens: bool = True
    ) -> None:
        self.mode = mode
        count = len(self.opened)
        try:
            self.run(tenant, unit)
        except AuthenticationDenied:
            pass
        else:
            raise AssertionError("unexpected broker authorization")
        assert len(self.opened) == count + int(opens)
        if opens:
            last = self.opened[-1]
            assert last.closed and last.idle_on_close
            assert last.calls[-1] == "ROLLBACK"
            assert "COMMIT" not in last.calls
            assert any("FROM ops.scoped_entity" in sql for sql in last.calls) == submitted_read
        self.mode = "normal"


def main() -> None:
    admin_pw = os.environ["CEPHAS_PG_ADMIN_PASSWORD"]
    with connect("cephas_membership_admin", admin_pw) as writer:
        f = Fixture(writer)
        for tenant, generation, ref in (
            ("ASSOCA", GEN_A, "broker-root-a"),
            ("ASSOCB", GEN_B, "broker-root-b"),
        ):
            assert writer.execute(
                "SELECT membership.enrol(%s,%s,%s,%s,%s,%s,%s)",
                (SUBJECT, tenant, "1", generation, None, None, ref),
            ).fetchone() == (1,)
            route = f.routes[tenant]
            # Seed only through actual scope login, outside the read-only broker.
            with connect(route.role, f.passwords[route.role]) as seed:
                seed.execute("BEGIN")
                seed.execute(
                    "SELECT set_config('cephas.subject_id', %s, true), "
                    "set_config('cephas.tenant_id', %s, true), "
                    "set_config('cephas.business_unit_id', %s, true)",
                    (SUBJECT, tenant, "1"),
                )
                seed.execute(
                    "INSERT INTO ops.scoped_entity VALUES (%s,%s,%s,%s)",
                    (tenant, "1", ENTITY, tenant),
                )
                seed.execute("COMMIT")
        for tenant in ("ASSOCA", "ASSOCB"):
            assert f.run(tenant) == tenant
            assert f.reads == 7
            last = f.opened[-1]
            assert last.calls[-1] == "COMMIT" and last.closed and last.idle_on_close
        assert f.run("ASSOCA", entity="exclusive3") is None
        assert f.run("ASSOCB", entity="exclusive1") is None
        f.denied("ASSOCA", "2", "normal", submitted_read=False, opens=False)
        f.denied("ASSOCA", "1", "wrong-login", submitted_read=False)
        f.denied("ASSOCA", "1", "expire-before-sql", submitted_read=False)
        assert f.reads == 6
        f.denied("ASSOCA", "1", "refresh-before-sql", submitted_read=False)
        assert f.reads == 6 and f.lookup.read(SUBJECT, "ASSOCA", "1").revision == 2
        assert f.run("ASSOCA") == "ASSOCA"
        f.denied("ASSOCB", "1", "revoke-before-commit", submitted_read=True)
        assert f.reads == 7
        f.denied("ASSOCB", "1", "normal", submitted_read=False, opens=False)
        assert f.run("ASSOCA") == "ASSOCA"
    print("T-02.2E.3B.2 real read-only broker dispatch and rollback qualification passed")


if __name__ == "__main__":
    main()
