"""Non-production broker-owned authorization freshness reference."""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from enum import Enum, auto

from engineering.membership_lookup import InitialDecision, Membership
from engineering.oidc_reference import AuthenticationDenied


class Phase(Enum):
    CHECKOUT = auto()
    BEGIN = auto()
    DISPATCH = auto()
    COMMIT = auto()


class FreshnessWindow:
    """One work unit; no deadline renewal, replay or recovery after denial.

    Trusted broker creates and exclusively owns this object and its callbacks.
    A successful check is not a transferable capability or atomic SQL submission.
    """

    def __init__(
        self,
        decision: InitialDecision,
        read: Callable[[str, str, str], Membership],
        *,
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._decision = decision
        self._read = read
        self._wall = wall
        self._monotonic = monotonic
        self._last_tick = decision.checked_at
        self._last_wall = decision.wall_checked_at
        self._phase: Phase | None = None
        self._terminal = False

    def close(self) -> None:
        self._terminal = True

    def _time_check(self) -> None:
        tick, wall = self._monotonic(), self._wall()
        start = self._decision.started_at
        expires = self._decision.expires_at
        if (
            not all(
                math.isfinite(value)
                for value in (
                    tick,
                    wall,
                    start,
                    self._last_tick,
                    self._last_wall,
                    self._decision.credential_deadline,
                )
            )
            or not 0 <= start <= self._last_tick <= tick
            or tick - start >= 30
            or tick >= self._decision.credential_deadline
            or type(expires) is not int
            or not 0 <= wall < expires
            or wall < self._last_wall
        ):
            raise AuthenticationDenied("authorization denied")
        self._last_tick, self._last_wall = tick, wall

    def check(self, phase: Phase) -> None:
        """Fresh membership check; the broker must submit synchronously after it."""
        try:
            if self._terminal:
                raise AuthenticationDenied("authorization denied")
            allowed: dict[Phase | None, tuple[Phase, ...]] = {
                None: (Phase.CHECKOUT,),
                Phase.CHECKOUT: (Phase.BEGIN,),
                Phase.BEGIN: (Phase.DISPATCH, Phase.COMMIT),
                Phase.DISPATCH: (Phase.DISPATCH, Phase.COMMIT),
            }
            if phase not in allowed.get(self._phase, ()):
                raise AuthenticationDenied("authorization denied")
            self._time_check()
            expected = self._decision.membership
            observed = self._read(
                expected.subject_id, expected.tenant_id, expected.business_unit_id
            )
            if observed != expected:
                raise AuthenticationDenied("authorization denied")
            self._time_check()
            self._phase = phase
            if phase is Phase.COMMIT:
                self.close()
        except Exception:
            self.close()
            raise AuthenticationDenied("authorization denied") from None
