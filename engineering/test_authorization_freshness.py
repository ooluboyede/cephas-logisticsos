"""Deterministic broker freshness reference tests; no real driver submission."""

from __future__ import annotations

from dataclasses import replace
from uuid import UUID

import pytest

from engineering.authorization_freshness import FreshnessWindow, Phase
from engineering.membership_lookup import InitialDecision, Membership
from engineering.oidc_reference import AuthenticationDenied

BASE = Membership("oidc-subject", "T1", "B1", UUID(int=1), 1)


class Fixture:
    def __init__(self) -> None:
        self.tick = 10.0
        self.wall = 1000.0
        self.delay = 0.0
        self.calls = 0
        self.current = BASE
        self.failed = False
        self.window = FreshnessWindow(
            InitialDecision(BASE, 1100, self.tick, "op1", self.tick, self.wall, 110.0),
            self.read,
            wall=lambda: self.wall,
            monotonic=lambda: self.tick,
        )

    def read(self, subject: str, tenant: str, unit: str) -> Membership:
        assert (subject, tenant, unit) == ("oidc-subject", "T1", "B1")
        self.calls += 1
        self.tick += self.delay
        if self.failed:
            raise OSError("primary unavailable")
        return self.current

    def begin(self) -> None:
        self.window.check(Phase.CHECKOUT)
        self.window.check(Phase.BEGIN)


def test_fresh_every_phase_and_commit_terminal() -> None:
    f = Fixture()
    f.begin()
    f.window.check(Phase.DISPATCH)
    f.window.check(Phase.DISPATCH)
    f.window.check(Phase.COMMIT)
    assert f.calls == 5
    with pytest.raises(AuthenticationDenied):
        f.window.check(Phase.COMMIT)
    assert f.calls == 5


@pytest.mark.parametrize("phase", [Phase.BEGIN, Phase.DISPATCH, Phase.COMMIT])
def test_out_of_order_terminal(phase: Phase) -> None:
    f = Fixture()
    with pytest.raises(AuthenticationDenied):
        f.window.check(phase)
    with pytest.raises(AuthenticationDenied):
        f.window.check(Phase.CHECKOUT)
    assert f.calls == 0


@pytest.mark.parametrize("phase", [Phase.DISPATCH, Phase.COMMIT])
@pytest.mark.parametrize(
    "observed",
    [
        replace(BASE, generation=UUID(int=2)),
        replace(BASE, revision=2),
        replace(BASE, tenant_id="T2"),
        replace(BASE, business_unit_id="B2"),
        replace(BASE, subject_id="other"),
    ],
)
def test_membership_change_terminal(phase: Phase, observed: Membership) -> None:
    f = Fixture()
    f.begin()
    f.current = observed
    with pytest.raises(AuthenticationDenied):
        f.window.check(phase)
    f.current = BASE
    with pytest.raises(AuthenticationDenied):
        f.window.check(phase)
    assert f.calls == 3


def test_no_deadline_extension() -> None:
    f = Fixture()
    f.begin()
    f.tick = 39.999
    f.window.check(Phase.DISPATCH)
    f.tick = 40.0
    with pytest.raises(AuthenticationDenied):
        f.window.check(Phase.COMMIT)
    assert f.calls == 3


def test_lookup_crosses_deadline() -> None:
    f = Fixture()
    f.begin()
    f.tick = 39.0
    f.delay = 1.0
    with pytest.raises(AuthenticationDenied):
        f.window.check(Phase.DISPATCH)
    assert f.calls == 3


@pytest.mark.parametrize("wall,tick", [(1100.0, 11.0), (999.0, 11.0), (1000.0, 9.0)])
def test_expiry_and_clock_regression(wall: float, tick: float) -> None:
    f = Fixture()
    f.begin()
    f.wall, f.tick = wall, tick
    with pytest.raises(AuthenticationDenied):
        f.window.check(Phase.DISPATCH)
    assert f.calls == 2


def test_authority_failure_and_explicit_close() -> None:
    f = Fixture()
    f.begin()
    f.failed = True
    with pytest.raises(AuthenticationDenied):
        f.window.check(Phase.DISPATCH)
    f.failed = False
    with pytest.raises(AuthenticationDenied):
        f.window.check(Phase.COMMIT)
    other = Fixture()
    other.window.close()
    with pytest.raises(AuthenticationDenied):
        other.window.check(Phase.CHECKOUT)
    assert other.calls == 0


def test_clock_rollback_before_checkout() -> None:
    f = Fixture()
    f.wall = 999.0
    with pytest.raises(AuthenticationDenied):
        f.window.check(Phase.CHECKOUT)
    assert f.calls == 0


def test_monotonic_credential_expiry_despite_stalled_wall() -> None:
    f = Fixture()
    f.window = FreshnessWindow(
        InitialDecision(BASE, 1002, 10.0, "op1", 10.0, 1000.0, 12.0),
        f.read,
        wall=lambda: f.wall,
        monotonic=lambda: f.tick,
    )
    f.begin()
    f.tick = 12.0
    with pytest.raises(AuthenticationDenied):
        f.window.check(Phase.DISPATCH)
    assert f.calls == 2
