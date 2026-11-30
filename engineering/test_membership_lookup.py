"""Reference tests; simulated driver, no database connectivity claim."""

from __future__ import annotations

from collections.abc import Sequence
from uuid import UUID

import pytest

from engineering.membership_lookup import InitialAuthorization, PrimaryMembershipLookup
from engineering.oidc_reference import AuthenticationDenied, VerifiedIdentity

GEN = UUID("10000000-0000-4000-8000-000000000001")
CONTEXT = (
    "cephas_t02_test",
    "cephas_membership",
    "cephas_membership",
    False,
    "read committed",
    "on",
)
ROW = ("oidc-subject", "T1", "B1", GEN, 1, True)


class Result:
    def __init__(self, rows: Sequence[Sequence[object]]) -> None:
        self.rows = rows

    def fetchmany(self, size: int) -> Sequence[Sequence[object]]:
        assert size == 2
        return self.rows[:size]


class Driver:
    autocommit = True

    def __init__(
        self, rows: Sequence[Sequence[object]], context: Sequence[object] = CONTEXT
    ) -> None:
        self.rows = rows
        self.context = context
        self.calls: list[tuple[str, tuple[object, ...]]] = []
        self.closed = False
        self.fail_cleanup = False

    def execute(self, query: str, params: tuple[object, ...] = ()) -> Result:
        self.calls.append((query, params))
        if query.startswith("SELECT current_database"):
            return Result([self.context])
        if query.startswith("SELECT subject_id"):
            return Result(self.rows)
        if query == "ROLLBACK" and self.fail_cleanup:
            raise OSError("cleanup failed")
        return Result([])

    def close(self) -> None:
        self.closed = True


def test_exact_scope_and_cleanup() -> None:
    driver = Driver([ROW])
    lookup = PrimaryMembershipLookup(lambda: driver, database="cephas_t02_test")
    result = lookup.read("oidc-subject", "T1", "B1")
    assert result.generation == GEN and result.revision == 1
    assert driver.calls[0][0] == "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY"
    assert driver.calls[2][1] == ("oidc-subject", "T1", "B1")
    assert "LIMIT 2" in driver.calls[2][0]
    assert driver.calls[-1][0] == "ROLLBACK" and driver.closed


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [ROW, ROW],
        [ROW[:5] + (False,)],
        [ROW[:4] + (True, True)],
        [ROW[:4] + (2**63 - 1, True)],
        [("other", *ROW[1:])],
        [(ROW[0], "T2", *ROW[2:])],
        [(*ROW[:2], "B2", *ROW[3:])],
        [(*ROW[:3], str(GEN), *ROW[4:])],
    ],
)
def test_bad_membership(rows: list[tuple[object, ...]]) -> None:
    driver = Driver(rows)
    lookup = PrimaryMembershipLookup(lambda: driver, database="cephas_t02_test")
    with pytest.raises(AuthenticationDenied):
        lookup.read("oidc-subject", "T1", "B1")
    assert driver.closed and driver.calls[-1][0] == "ROLLBACK"


@pytest.mark.parametrize(
    "index,value",
    [(0, "other"), (1, "postgres"), (2, "postgres"), (3, True), (4, "repeatable read"), (5, "off")],
)
def test_bad_context(index: int, value: object) -> None:
    context: list[object] = list(CONTEXT)
    context[index] = value
    driver = Driver([ROW], context)
    lookup = PrimaryMembershipLookup(lambda: driver, database="cephas_t02_test")
    with pytest.raises(AuthenticationDenied):
        lookup.read("oidc-subject", "T1", "B1")
    assert driver.closed and len(driver.calls) == 3


def test_cleanup_failure_denies() -> None:
    driver = Driver([ROW])
    driver.fail_cleanup = True
    lookup = PrimaryMembershipLookup(lambda: driver, database="cephas_t02_test")
    with pytest.raises(AuthenticationDenied):
        lookup.read("oidc-subject", "T1", "B1")
    assert driver.closed


def test_no_positive_cache() -> None:
    drivers = iter([Driver([ROW]), Driver([])])
    lookup = PrimaryMembershipLookup(lambda: next(drivers), database="cephas_t02_test")
    assert lookup.read("oidc-subject", "T1", "B1").revision == 1
    with pytest.raises(AuthenticationDenied):
        lookup.read("oidc-subject", "T1", "B1")


@pytest.mark.parametrize("elapsed,wall_end", [(30, 1001), (1, 1100), (-1, 1001), (1, 999)])
def test_initial_deadline(elapsed: float, wall_end: float) -> None:
    ticks = iter([10.0, 10.0 + elapsed])
    walls = iter([1000.0, wall_end])
    lookup = PrimaryMembershipLookup(lambda: Driver([ROW]), database="cephas_t02_test")
    auth = InitialAuthorization(
        lambda _: VerifiedIdentity("https://id.example.test", "sub", "oidc-subject", 1100),
        lookup,
        wall=lambda: next(walls),
        monotonic=lambda: next(ticks),
    )
    with pytest.raises(AuthenticationDenied):
        auth.authorize("credential", "T1", "B1", "op1")


def test_initial_decision() -> None:
    lookup = PrimaryMembershipLookup(lambda: Driver([ROW]), database="cephas_t02_test")
    auth = InitialAuthorization(
        lambda _: VerifiedIdentity("https://id.example.test", "sub", "oidc-subject", 1100),
        lookup,
        wall=lambda: 1000.0,
        monotonic=lambda: 10.0,
    )
    decision = auth.authorize("credential", "T1", "B1", "op1")
    assert decision.membership.subject_id == "oidc-subject"
    assert decision.started_at == 10.0 and decision.operation_id == "op1"
    assert decision.checked_at == 10.0 and decision.wall_checked_at == 1000.0
    assert decision.credential_deadline == 110.0


def test_initial_authorization_denies_stalled_wall_past_expiry() -> None:
    ticks = iter([10.0, 12.0])
    lookup = PrimaryMembershipLookup(lambda: Driver([ROW]), database="cephas_t02_test")
    auth = InitialAuthorization(
        lambda _: VerifiedIdentity("https://id.example.test", "sub", "oidc-subject", 1002),
        lookup,
        wall=lambda: 1000.0,
        monotonic=lambda: next(ticks),
    )
    with pytest.raises(AuthenticationDenied):
        auth.authorize("credential", "T1", "B1", "op1")
