"""Deterministic dispatch ordering and cleanup tests with a simulated driver."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from uuid import UUID

import pytest

from engineering.membership_lookup import InitialDecision, Membership
from engineering.oidc_reference import AuthenticationDenied
from engineering.read_only_broker import BrokerUncertain, ReadOnlyBroker, ScopeRoute

MEMBER = Membership("oidc-subject", "T1", "B1", UUID(int=1), 1)
ROUTE = ScopeRoute("fixture", "scope_login", 123, "T1", "B1")


class Rows:
    def __init__(self, values: Sequence[Sequence[object]]) -> None:
        self.values = values

    def fetchmany(self, size: int) -> Sequence[Sequence[object]]:
        return self.values[:size]


class Driver:
    autocommit = True

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[object, ...]]] = []
        self.closed = False
        self.fail_commit = False
        self.fail_close = False
        self.fail_rollback = False
        self.context = ("fixture", "scope_login", "scope_login", False, "read committed", "on")
        self.binding = ("scope_login", 123, "T1", "B1", "active")
        self.rows: list[tuple[object, ...]] = [("T1", "B1", "E1", "payload")]

    def execute(self, query: str, params: tuple[object, ...] = ()) -> Rows:
        self.calls.append((query, params))
        if query.startswith("SELECT current_database"):
            return Rows([self.context])
        if query.startswith("SELECT role_name"):
            return Rows([self.binding])
        if query.startswith("SELECT pg_catalog.set_config"):
            return Rows([params])
        if query.startswith("SELECT tenant_id"):
            return Rows(self.rows)
        if query == "COMMIT" and self.fail_commit:
            raise OSError("commit response lost")
        if query == "ROLLBACK" and self.fail_rollback:
            raise OSError("rollback unavailable")
        return Rows([])

    def close(self) -> None:
        self.closed = True
        if self.fail_close:
            raise OSError("close unavailable")


class Fixture:
    def __init__(self) -> None:
        self.driver = Driver()
        self.tick = 10.0
        self.wall = 1000.0
        self.reads = 0
        self.deny_at = 0
        self.expire_at = 0
        self.route = ROUTE
        self.opened = 0
        self.broker = ReadOnlyBroker(
            self.authorize,
            self.read,
            lambda _: self.route,
            self.connect,
            wall=lambda: self.wall,
            monotonic=lambda: self.tick,
        )

    def authorize(self, token: str, tenant: str, unit: str, operation_id: str) -> InitialDecision:
        assert (token, tenant, unit, operation_id) == ("fixture", "T1", "B1", "op1")
        return InitialDecision(MEMBER, 1100, 10.0, operation_id, 10.0, 1000.0, 110.0)

    def read(self, subject: str, tenant: str, unit: str) -> Membership:
        assert (subject, tenant, unit) == ("oidc-subject", "T1", "B1")
        self.reads += 1
        if self.reads == self.expire_at:
            self.tick = 40.0
        if self.reads == self.deny_at:
            return replace(MEMBER, revision=2)
        return MEMBER

    def connect(self, route: ScopeRoute) -> Driver:
        assert route == ROUTE
        self.opened += 1
        return self.driver

    def run(self) -> str | None:
        return self.broker.read_entity("fixture", "T1", "B1", "op1", "E1")


def test_success() -> None:
    f = Fixture()
    assert f.run() == "payload"
    assert f.reads == 7 and f.driver.closed
    calls = f.driver.calls
    assert len(calls) == 6
    assert calls[0][0] == "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY"
    assert calls[3][1] == ("oidc-subject", "T1", "B1")
    assert calls[4][1] == ("T1", "B1", "E1")
    assert calls[5][0] == "COMMIT"


@pytest.mark.parametrize("phase", range(1, 8))
@pytest.mark.parametrize("expiry", [False, True])
def test_denial_before_each_submission(phase: int, expiry: bool) -> None:
    f = Fixture()
    if expiry:
        f.expire_at = phase
    else:
        f.deny_at = phase
    with pytest.raises(AuthenticationDenied):
        f.run()
    assert f.reads == phase
    if phase == 1:
        assert f.opened == 0
    else:
        assert f.driver.closed
        assert f.driver.calls[-1][0] == "ROLLBACK"
        assert len(f.driver.calls) == phase - 1
    assert all(query != "COMMIT" for query, _ in f.driver.calls)


def test_bad_route_and_binding() -> None:
    f = Fixture()
    f.route = replace(ROUTE, tenant_id="T2")
    with pytest.raises(AuthenticationDenied):
        f.run()
    assert f.opened == 0
    g = Fixture()
    g.driver.binding = ("scope_login", 124, "T1", "B1", "active")
    with pytest.raises(AuthenticationDenied):
        g.run()
    assert g.driver.closed
    assert g.driver.calls[-1][0] == "ROLLBACK"


@pytest.mark.parametrize(
    "rows", [[("T2", "B1", "E1", "foreign")], [("T1", "B1", "E1", None)], [("invalid",)]]
)
def test_bad_result_denies(rows: list[tuple[object, ...]]) -> None:
    f = Fixture()
    f.driver.rows = rows
    with pytest.raises(AuthenticationDenied):
        f.run()
    assert f.driver.calls[-1][0] == "ROLLBACK"


def test_no_row() -> None:
    f = Fixture()
    f.driver.rows = []
    assert f.run() is None
    assert f.driver.calls[-1][0] == "COMMIT"


@pytest.mark.parametrize("failure", ["commit", "close", "rollback"])
def test_uncertainty_quarantines(failure: str) -> None:
    f = Fixture()
    if failure == "commit":
        f.driver.fail_commit = True
    elif failure == "close":
        f.driver.fail_close = True
    else:
        f.driver.fail_rollback = True
        f.deny_at = 4
    with pytest.raises(BrokerUncertain):
        f.run()
    assert f.driver.closed
    if failure == "commit":
        assert f.driver.calls[-1][0] == "COMMIT"
    with pytest.raises(BrokerUncertain):
        f.run()
    assert f.opened == 1
