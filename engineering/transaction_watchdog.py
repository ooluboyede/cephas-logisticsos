"""Non-production independent deadline watchdog with terminal quarantine."""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from enum import Enum, auto

from engineering.membership_lookup import InitialDecision
from engineering.oidc_reference import AuthenticationDenied


class WatchdogState(Enum):
    ACTIVE = auto()
    FINISHED = auto()
    QUARANTINED = auto()


class Recovery(Enum):
    NONE = auto()
    PENDING = auto()
    CANCEL_CONFIRMED = auto()
    TERMINATION_CONFIRMED = auto()
    UNRESOLVED = auto()


class DeadlineWatchdog:
    """One work unit, independent monitor thread, no renewal or reuse.

    Trusted adapters return True only on independently confirmed exact-backend
    quiescence, not merely acceptance of a cancellation or termination request.
    Recovery observation is bounded outside the state lock. Timed-out callbacks
    may still run; adapters must target a non-reusable backend identity and be safe
    under overlap. This reference does not itself terminate PostgreSQL backends.
    """

    def __init__(
        self,
        decision: InitialDecision,
        cancel: Callable[[], bool],
        terminate: Callable[[], bool],
        *,
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        cancel_timeout: float = 1.0,
        terminate_timeout: float = 2.0,
    ) -> None:
        for budget in (cancel_timeout, terminate_timeout):
            if type(budget) not in (int, float) or not math.isfinite(budget) or not 0 < budget <= 5:
                raise ValueError("invalid recovery budget")
        self._cancel_timeout = cancel_timeout
        self._terminate_timeout = terminate_timeout
        self._decision = decision
        self._cancel = cancel
        self._terminate = terminate
        self._wall = wall
        self._monotonic = monotonic
        self._last_tick = decision.checked_at
        self._last_wall = decision.wall_checked_at
        self._state = WatchdogState.ACTIVE
        self._recovery = Recovery.NONE
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._monitor, daemon=True)
        self._thread.start()

    def snapshot(self) -> tuple[WatchdogState, Recovery]:
        with self._lock:
            return self._state, self._recovery

    def _quarantine_locked(self) -> None:
        if self._state is WatchdogState.ACTIVE:
            self._state = WatchdogState.QUARANTINED
            self._recovery = Recovery.PENDING
            self._wake.set()

    def _check_locked(self) -> bool:
        if self._state is not WatchdogState.ACTIVE:
            return False
        try:
            tick, wall = self._monotonic(), self._wall()
            start = self._decision.started_at
            deadline = self._decision.credential_deadline
            expires = self._decision.expires_at
            valid = (
                all(
                    math.isfinite(value)
                    for value in (tick, wall, start, deadline, self._last_tick, self._last_wall)
                )
                and 0 <= start <= self._last_tick <= tick
                and tick - start < 30
                and tick < deadline
                and type(expires) is int
                and 0 <= self._last_wall <= wall < expires
            )
            if valid:
                self._last_tick, self._last_wall = tick, wall
                return True
        except Exception:
            self._quarantine_locked()
            return False
        self._quarantine_locked()
        return False

    def check(self) -> None:
        """Check at the worker submission boundary, not a transferable permission."""
        with self._lock:
            if not self._check_locked():
                raise AuthenticationDenied("authorization denied")

    def abort(self) -> None:
        """Fail closed on a worker fault, without waiting for cancellation."""
        with self._lock:
            self._quarantine_locked()

    def finish(self) -> None:
        """Only after confirmed successful completion and cleanup, before release."""
        with self._lock:
            if not self._check_locked():
                raise AuthenticationDenied("authorization denied")
            self._state = WatchdogState.FINISHED
            self._wake.set()

    @staticmethod
    def _confirmed(callback: Callable[[], bool], timeout: float) -> bool:
        # Use real elapsed time, independent of the injected authorization clock.
        deadline = time.monotonic() + timeout
        completed = threading.Event()
        outcome: list[tuple[bool, float]] = []

        def invoke() -> None:
            try:
                confirmed = time.monotonic() < deadline and callback() is True
            except BaseException:
                confirmed = False
            outcome.append((confirmed, time.monotonic()))
            completed.set()

        try:
            threading.Thread(target=invoke, daemon=True).start()
        except Exception:
            return False
        if not completed.wait(max(0.0, deadline - time.monotonic())):
            return False
        return bool(outcome and outcome[0][0] and outcome[0][1] < deadline)

    def _monitor(self) -> None:
        try:
            while True:
                with self._lock:
                    if not self._check_locked():
                        state = self._state
                        break
                self._wake.wait(0.05)
            if state is WatchdogState.QUARANTINED:
                if self._confirmed(self._cancel, self._cancel_timeout):
                    recovery = Recovery.CANCEL_CONFIRMED
                elif self._confirmed(self._terminate, self._terminate_timeout):
                    recovery = Recovery.TERMINATION_CONFIRMED
                else:
                    recovery = Recovery.UNRESOLVED
                with self._lock:
                    self._recovery = recovery
        finally:
            self._done.set()

    def wait(self, timeout: float) -> bool:
        """Bounded observer wait; False means recovery has not finished."""
        return self._done.wait(timeout)
