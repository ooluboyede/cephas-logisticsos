"""Non-production synchronous, read-only scoped transaction broker reference."""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from engineering.authorization_freshness import FreshnessWindow, Phase
from engineering.membership_lookup import Connection, InitialDecision, Membership
from engineering.oidc_reference import AuthenticationDenied


class BrokerUncertain(RuntimeError):
    """Submission or cleanup outcome uncertain; never return an operation result."""


def _deny() -> AuthenticationDenied:
    return AuthenticationDenied("authorization denied")


def _identifier(value: str) -> bool:
    return re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value) is not None


@dataclass(frozen=True, slots=True)
class ScopeRoute:
    database: str
    role: str
    role_oid: int
    tenant_id: str
    business_unit_id: str


def _discard(connection: Connection, *, rollback: bool) -> bool:
    clean = True
    if rollback:
        try:
            connection.execute("ROLLBACK")
        except Exception:
            clean = False
    try:
        connection.close()
    except Exception:
        clean = False
    return clean


class ReadOnlyBroker:
    """One synchronous operation per instance; trusted direct connections only.

    The route resolver and connector are deployment-owned, not request inputs.
    Connector must return a new idle authenticated autocommit connection, never
    pool or queue dispatches. No raw connection or cursor leaves this class.
    """

    def __init__(
        self,
        authorize: Callable[[str, str, str, str], InitialDecision],
        read: Callable[[str, str, str], Membership],
        route: Callable[[Membership], ScopeRoute],
        connect: Callable[[ScopeRoute], Connection],
        *,
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._authorize = authorize
        self._read = read
        self._route = route
        self._connect = connect
        self._wall = wall
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._quarantined = False

    def read_entity(
        self, token: str, tenant: str, unit: str, operation_id: str, entity_id: str
    ) -> str | None:
        if not self._lock.acquire(blocking=False):
            raise _deny()
        try:
            if self._quarantined:
                raise BrokerUncertain("broker quarantined")
            return self._run(token, tenant, unit, operation_id, entity_id)
        finally:
            self._lock.release()

    def _run(
        self, token: str, tenant: str, unit: str, operation_id: str, entity_id: str
    ) -> str | None:
        connection: Connection | None = None
        window: FreshnessWindow | None = None
        commit_started = False
        result: str | None = None
        try:
            if not all(_identifier(v) for v in (tenant, unit, operation_id, entity_id)):
                raise _deny()
            decision = self._authorize(token, tenant, unit, operation_id)
            member = decision.membership
            if (
                (member.tenant_id, member.business_unit_id) != (tenant, unit)
                or decision.operation_id != operation_id
            ):
                raise _deny()
            window = FreshnessWindow(
                decision, self._read, wall=self._wall, monotonic=self._monotonic
            )
            route = self._route(member)
            if (
                (route.tenant_id, route.business_unit_id) != (tenant, unit)
                or not _identifier(route.database)
                or not _identifier(route.role)
                or type(route.role_oid) is not int
                or not 0 < route.role_oid < 2**32
            ):
                raise _deny()
            window.check(Phase.CHECKOUT)
            connection = self._connect(route)
            if connection.autocommit is not True:
                raise _deny()
            window.check(Phase.BEGIN)
            connection.execute("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY")
            window.check(Phase.DISPATCH)
            context = connection.execute(
                "SELECT current_database(), session_user, current_user, "
                "pg_is_in_recovery(), current_setting('transaction_isolation'), "
                "current_setting('transaction_read_only')"
            ).fetchmany(2)
            if [tuple(row) for row in context] != [
                (route.database, route.role, route.role, False, "read committed", "on")
            ]:
                raise _deny()
            window.check(Phase.DISPATCH)
            binding = connection.execute(
                "SELECT role_name, role_oid, tenant_id, business_unit_id, state "
                "FROM security.scope_binding WHERE role_name=SESSION_USER LIMIT 2"
            ).fetchmany(2)
            expected_binding = [(route.role, route.role_oid, tenant, unit, "active")]
            if [tuple(row) for row in binding] != expected_binding:
                raise _deny()
            scope = (member.subject_id, tenant, unit)
            window.check(Phase.DISPATCH)
            settings = connection.execute(
                "SELECT pg_catalog.set_config('cephas.subject_id', %s, true), "
                "pg_catalog.set_config('cephas.tenant_id', %s, true), "
                "pg_catalog.set_config('cephas.business_unit_id', %s, true)",
                scope,
            ).fetchmany(2)
            if [tuple(row) for row in settings] != [scope]:
                raise _deny()
            window.check(Phase.DISPATCH)
            rows = connection.execute(
                "SELECT tenant_id, business_unit_id, entity_id, "
                "CASE WHEN octet_length(payload)<=65536 THEN payload ELSE NULL END "
                "FROM ops.scoped_entity WHERE tenant_id=%s AND business_unit_id=%s "
                "AND entity_id=%s LIMIT 2",
                (tenant, unit, entity_id),
            ).fetchmany(2)
            if rows:
                if len(rows) != 1 or len(rows[0]) != 4:
                    raise _deny()
                t, u, entity, payload = rows[0]
                if (t, u, entity) != (tenant, unit, entity_id) or not isinstance(payload, str):
                    raise _deny()
                if len(payload.encode("utf-8")) > 65536:
                    raise _deny()
                result = payload
            window.check(Phase.COMMIT)
            commit_started = True
            connection.execute("COMMIT")
        except BaseException as exc:
            clean = connection is None or _discard(connection, rollback=not commit_started)
            if commit_started or not clean:
                self._quarantined = True
            if not isinstance(exc, Exception):
                raise
            if self._quarantined:
                raise BrokerUncertain("submission or cleanup uncertain") from None
            raise _deny() from None
        finally:
            if window is not None:
                window.close()
        if connection is None or not _discard(connection, rollback=False):
            self._quarantined = True
            raise BrokerUncertain("connection cleanup uncertain")
        return result
