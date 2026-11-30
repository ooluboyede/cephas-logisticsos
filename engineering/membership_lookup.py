"""Non-production authoritative membership lookup; trusted primary connector required."""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from engineering.oidc_reference import AuthenticationDenied, VerifiedIdentity


class Result(Protocol):
    def fetchmany(self, size: int) -> Sequence[Sequence[object]]: ...


class Connection(Protocol):
    @property
    def autocommit(self) -> bool: ...

    def execute(self, query: str, params: tuple[object, ...] = ()) -> Result: ...

    def close(self) -> None: ...


def _denied() -> AuthenticationDenied:
    return AuthenticationDenied("authorization denied")


def _identifier(value: object) -> str:
    pattern = r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}"
    if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
        raise _denied()
    return value


@dataclass(frozen=True, slots=True)
class Membership:
    subject_id: str
    tenant_id: str
    business_unit_id: str
    generation: UUID
    revision: int


class PrimaryMembershipLookup:
    """Fresh dedicated connection per lookup; never reuse positive results."""

    def __init__(self, connect: Callable[[], Connection], *, database: str) -> None:
        self._connect = connect
        self._database = _identifier(database)

    def read(self, subject: str, tenant: str, unit: str) -> Membership:
        subject, tenant, unit = map(_identifier, (subject, tenant, unit))
        try:
            connection = self._connect()
            try:
                if connection.autocommit is not True:
                    raise _denied()
                connection.execute("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY")
                try:
                    context = connection.execute(
                        "SELECT current_database(), session_user, current_user, "
                        "pg_is_in_recovery(), current_setting('transaction_isolation'), "
                        "current_setting('transaction_read_only')"
                    ).fetchmany(2)
                    if [tuple(row) for row in context] != [
                        (
                            self._database,
                            "cephas_membership",
                            "cephas_membership",
                            False,
                            "read committed",
                            "on",
                        )
                    ]:
                        raise _denied()
                    rows = connection.execute(
                        "SELECT subject_id, tenant_id, business_unit_id, "
                        "generation, revision, active "
                        "FROM membership.subject_scope WHERE subject_id=%s AND tenant_id=%s "
                        "AND business_unit_id=%s AND active LIMIT 2",
                        (subject, tenant, unit),
                    ).fetchmany(2)
                    if len(rows) != 1 or len(rows[0]) != 6:
                        raise _denied()
                    s, t, u, generation, revision, active = rows[0]
                    if (
                        (s, t, u) != (subject, tenant, unit)
                        or not isinstance(generation, UUID)
                        or type(revision) is not int
                        or not 1 <= revision < 2**63 - 1
                        or active is not True
                    ):
                        raise _denied()
                    result = Membership(subject, tenant, unit, generation, revision)
                finally:
                    connection.execute("ROLLBACK")
            finally:
                connection.close()
        except Exception:
            raise _denied() from None
        return result


@dataclass(frozen=True, slots=True)
class InitialDecision:
    membership: Membership
    expires_at: int
    started_at: float
    operation_id: str
    checked_at: float
    wall_checked_at: float
    credential_deadline: float


class InitialAuthorization:
    """Initial decision only; not a dispatch/commit authorization or trusted context."""

    def __init__(
        self,
        verify: Callable[[str], VerifiedIdentity],
        lookup: PrimaryMembershipLookup,
        *,
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._verify = verify
        self._lookup = lookup
        self._wall = wall
        self._monotonic = monotonic

    def authorize(self, token: str, tenant: str, unit: str, operation_id: str) -> InitialDecision:
        try:
            tenant, unit, operation_id = map(_identifier, (tenant, unit, operation_id))
            start, wall_start = self._monotonic(), self._wall()
            identity = self._verify(token)
            membership = self._lookup.read(identity.subject_id, tenant, unit)
            end, wall_end = self._monotonic(), self._wall()
            if (
                not all(math.isfinite(v) for v in (start, end, wall_start, wall_end))
                or not 0 <= start <= end < start + 30
                or not 0 <= wall_start <= wall_end < identity.expires_at
            ):
                raise _denied()
            credential_deadline = min(
                start + (identity.expires_at - wall_start),
                end + (identity.expires_at - wall_end),
            )
            if not math.isfinite(credential_deadline) or end >= credential_deadline:
                raise _denied()
            return InitialDecision(
                membership,
                identity.expires_at,
                start,
                operation_id,
                end,
                wall_end,
                credential_deadline,
            )
        except Exception:
            raise _denied() from None
