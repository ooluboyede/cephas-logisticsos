"""Deterministic clock and independent-thread watchdog qualification."""

from __future__ import annotations

import threading
from collections.abc import Callable
from uuid import UUID

import pytest

from engineering.membership_lookup import InitialDecision, Membership
from engineering.oidc_reference import AuthenticationDenied
from engineering.transaction_watchdog import DeadlineWatchdog, Recovery, WatchdogState

MEMBER = Membership("oidc-subject", "T1", "B1", UUID(int=1), 1)


class Clock:
    def __init__(self) -> None:
        self.tick = 10.0
        self.wall = 1000.0


def watchdog(
    clock: Clock,
    cancel: Callable[[], bool],
    terminate: Callable[[], bool],
    *,
    deadline: float = 110.0,
    cancel_timeout: float = 1.0,
    terminate_timeout: float = 2.0,
) -> DeadlineWatchdog:
    return DeadlineWatchdog(
        InitialDecision(MEMBER, 1100, 10.0, "op1", 10.0, 1000.0, deadline),
        cancel,
        terminate,
        wall=lambda: clock.wall,
        monotonic=lambda: clock.tick,
        cancel_timeout=cancel_timeout,
        terminate_timeout=terminate_timeout,
    )


def test_finishes_without_cancellation() -> None:
    clock = Clock()
    calls: list[str] = []

    def cancel() -> bool:
        calls.append("cancel")
        return True

    guard = watchdog(clock, cancel, cancel)
    guard.check()
    guard.finish()
    assert guard.wait(2)
    assert guard.snapshot() == (WatchdogState.FINISHED, Recovery.NONE)
    with pytest.raises(AuthenticationDenied):
        guard.check()
    guard.abort()
    assert calls == []


@pytest.mark.parametrize("tick,wall", [(40.0, 1000.0), (10.0, 1100.0), (9.0, 1000.0)])
def test_independent_clock_denial(tick: float, wall: float) -> None:
    clock = Clock()
    guard = watchdog(clock, lambda: True, lambda: False)
    try:
        clock.tick, clock.wall = tick, wall
        # No worker check: the monitor must trigger on its own.
        assert guard.wait(2)
        assert guard.snapshot() == (WatchdogState.QUARANTINED, Recovery.CANCEL_CONFIRMED)
        with pytest.raises(AuthenticationDenied):
            guard.check()
        with pytest.raises(AuthenticationDenied):
            guard.finish()
    finally:
        guard.abort()
        guard.wait(2)


def test_original_credential_deadline() -> None:
    clock = Clock()
    guard = watchdog(clock, lambda: True, lambda: False, deadline=12.0)
    try:
        clock.tick = 11.999
        guard.check()
        clock.tick = 12.0
        assert guard.wait(2)
        assert guard.snapshot()[0] is WatchdogState.QUARANTINED
    finally:
        guard.abort()
        guard.wait(2)


@pytest.mark.parametrize("confirmed", [True, False])
def test_escalation_once(confirmed: bool) -> None:
    clock = Clock()
    calls: list[str] = []

    def cancel() -> bool:
        calls.append("cancel")
        raise OSError("cancel unavailable")

    def terminate() -> bool:
        calls.append("terminate")
        return confirmed

    guard = watchdog(clock, cancel, terminate)
    guard.abort()
    guard.abort()
    assert guard.wait(2)
    expected = Recovery.TERMINATION_CONFIRMED if confirmed else Recovery.UNRESOLVED
    assert guard.snapshot() == (WatchdogState.QUARANTINED, expected)
    assert calls == ["cancel", "terminate"]


def test_blocked_cancel_does_not_block_worker_denial() -> None:
    clock = Clock()
    entered = threading.Event()
    release = threading.Event()

    def cancel() -> bool:
        entered.set()
        return release.wait(2)

    guard = watchdog(clock, cancel, lambda: False)
    try:
        clock.tick = 40.0
        assert entered.wait(2)
        assert guard.snapshot() == (WatchdogState.QUARANTINED, Recovery.PENDING)
        with pytest.raises(AuthenticationDenied):
            guard.check()
        assert not guard.wait(0)
    finally:
        release.set()
        guard.abort()
        assert guard.wait(2)


@pytest.mark.parametrize("confirmed", [True, False])
def test_cancel_timeout_escalates_without_waiting_for_callback(confirmed: bool) -> None:
    clock = Clock()
    entered = threading.Event()
    release = threading.Event()
    returned = threading.Event()

    def cancel() -> bool:
        entered.set()
        release.wait(3)
        returned.set()
        return True

    guard = watchdog(clock, cancel, lambda: confirmed, cancel_timeout=0.1)
    try:
        guard.abort()
        assert entered.wait(2)
        assert guard.wait(2)
        assert not returned.is_set()
        expected = Recovery.TERMINATION_CONFIRMED if confirmed else Recovery.UNRESOLVED
        assert guard.snapshot() == (WatchdogState.QUARANTINED, expected)
        release.set()
        assert returned.wait(2)
        assert guard.snapshot() == (WatchdogState.QUARANTINED, expected)
        with pytest.raises(AuthenticationDenied):
            guard.check()
    finally:
        release.set()
        guard.wait(2)


def test_termination_timeout_remains_unresolved() -> None:
    clock = Clock()
    entered = threading.Event()
    release = threading.Event()

    def terminate() -> bool:
        entered.set()
        return release.wait(3)

    guard = watchdog(clock, lambda: False, terminate, terminate_timeout=0.1)
    try:
        guard.abort()
        assert entered.wait(2)
        assert guard.wait(2)
        assert guard.snapshot() == (WatchdogState.QUARANTINED, Recovery.UNRESOLVED)
        with pytest.raises(AuthenticationDenied):
            guard.finish()
    finally:
        release.set()
        guard.wait(2)


@pytest.mark.parametrize("budget", [0.0, -1.0, float("nan"), float("inf"), 5.01])
def test_invalid_recovery_budget(budget: float) -> None:
    clock = Clock()
    with pytest.raises(ValueError, match="invalid recovery budget"):
        watchdog(clock, lambda: True, lambda: True, cancel_timeout=budget)
    with pytest.raises(ValueError, match="invalid recovery budget"):
        watchdog(clock, lambda: True, lambda: True, terminate_timeout=budget)
