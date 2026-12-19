"""Disposable authenticated PostgreSQL backend metadata, never process authority."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from threading import Lock
from typing import Final

import psycopg

from engineering.recovery_authorization import AuthorizationDenied
from engineering.recovery_claim_broker import ClaimTLS, ClaimUnresolved
from engineering.recovery_evidence import PrimaryBinding, _positive, _primary

_ROLE: Final = "recovery_claim_reader"
_DATABASE = "cephas_recovery_fixture"


@dataclass(frozen=True, slots=True)
class BackendIdentity:
    primary: PrimaryBinding
    database_oid: int
    role_oid: int
    pid: int
    backend_start_us: int
    postmaster_start_us: int


def _fence(conn: psycopg.Connection[tuple[object, ...]], primary: PrimaryBinding) -> None:
    if not _primary(primary) or conn.autocommit:
        raise AuthorizationDenied("backend identity requires a fenced transaction")
    conn.execute("SET LOCAL lock_timeout = '2s'")
    conn.execute("SET LOCAL statement_timeout = '4s'")
    if not conn.pgconn.ssl_in_use or conn.execute(
        "SELECT current_database(),session_user,current_user,pg_is_in_recovery()"
    ).fetchone() != (_DATABASE, _ROLE, _ROLE, False):
        raise AuthorizationDenied("backend TLS scope mismatch")
    if conn.execute(
        "SELECT recovery_primary.verify_claim_fence(%s,%s,%s)",
        (primary.deployment, primary.primary, primary.epoch),
    ).fetchone() != (True,):
        raise AuthorizationDenied("backend primary fence unavailable")


def _sample(
    conn: psycopg.Connection[tuple[object, ...]], primary: PrimaryBinding, pid: int
) -> BackendIdentity:
    # Avoid returning a cached statistics snapshot from this transaction.
    conn.execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
    row = conn.execute(
        "SELECT datid::bigint,usesysid::bigint,pid,"
        "(extract(epoch FROM backend_start)*1000000)::bigint,"
        "(extract(epoch FROM pg_catalog.pg_postmaster_start_time())*1000000)::bigint,"
        "datname,usename,backend_type FROM pg_catalog.pg_stat_activity WHERE pid=%s",
        (pid,),
    ).fetchone()
    if row is None:
        raise AuthorizationDenied("backend catalog identity missing")
    database, role, found_pid, start, postmaster = row[:5]
    if (
        row[5:] != (_DATABASE, _ROLE, "client backend")
        or type(database) is not int
        or type(role) is not int
        or type(found_pid) is not int
        or type(start) is not int
        or type(postmaster) is not int
        or not _positive(database, 2**32 - 1)
        or not _positive(role, 2**32 - 1)
        or not _positive(found_pid, 2**31 - 1)
        or found_pid != pid
        or not _positive(start)
        or not _positive(postmaster)
        or start < postmaster
    ):
        raise AuthorizationDenied("backend catalog scope or identity invalid")
    return BackendIdentity(primary, database, role, found_pid, start, postmaster)


def _self_sample(
    conn: psycopg.Connection[tuple[object, ...]], primary: PrimaryBinding
) -> BackendIdentity:
    pid = conn.info.backend_pid
    if conn.execute("SELECT pg_catalog.pg_backend_pid()").fetchone() != (pid,):
        raise AuthorizationDenied("backend connection identity mismatch")
    return _sample(conn, primary, pid)


def _observe_catalog(
    observer: psycopg.Connection[tuple[object, ...]], expected: BackendIdentity
) -> None:
    """Compare a catalog sample; not sufficient to establish a held target."""
    _fence(observer, expected.primary)
    if observer.info.backend_pid == expected.pid:
        raise AuthorizationDenied("backend observer must be a distinct connection")
    if _sample(observer, expected.primary, expected.pid) != expected:
        raise AuthorizationDenied("backend catalog identity mismatch")


class _HeldBackendSession:
    """Owned fixture connection; no numeric PID or reusable liveness capability."""

    def __init__(
        self,
        conn: psycopg.Connection[tuple[object, ...]],
        tls: ClaimTLS,
        identity: BackendIdentity,
    ) -> None:
        self._conn = conn
        self._tls = tls
        self._identity = identity
        self._lock = Lock()
        self._retired = False

    @property
    def identity(self) -> BackendIdentity:
        return self._identity

    def verify(self, expected: BackendIdentity) -> None:
        """Require exact identity and two self samples around an independent read."""
        with self._fenced_observation(expected):
            pass

    @contextmanager
    def _fenced_observation(self, expected: BackendIdentity) -> Iterator[None]:
        """Hold both fixture fences around a trusted diagnostic observation."""
        with self._lock:
            if self._retired:
                raise AuthorizationDenied("backend session retired")
            if type(expected) is not BackendIdentity or expected != self._identity:
                raise AuthorizationDenied("backend expected identity mismatch")
            try:
                with self._conn.transaction():
                    _fence(self._conn, expected.primary)
                    if _self_sample(self._conn, expected.primary) != expected:
                        raise AuthorizationDenied("backend initial identity mismatch")
                    with self._tls.connect(_ROLE) as observer:
                        _observe_catalog(observer, expected)
                        yield
                        _observe_catalog(observer, expected)
                        if _self_sample(self._conn, expected.primary) != expected:
                            raise AuthorizationDenied("backend final identity mismatch")
            except psycopg.Error:
                raise ClaimUnresolved("backend observation unavailable; no action") from None

    def _retire(self) -> None:
        with self._lock:
            self._retired = True


@contextmanager
def authenticated_backend_session(
    tls: ClaimTLS, primary: PrimaryBinding
) -> Iterator[_HeldBackendSession]:
    """Own a new disposable reader session and retire it at context exit.

    The configured TLS endpoint and fixture registry are trusted inputs.
    PostgreSQL namespace PIDs and timestamps are database-reported metadata:
    there is no OS identity mapping or independent production HA authority.
    """
    if type(tls) is not ClaimTLS or not _primary(primary):
        raise AuthorizationDenied("invalid backend trust configuration")
    try:
        with tls.connect(_ROLE) as conn:
            with conn.transaction():
                _fence(conn, primary)
                identity = _self_sample(conn, primary)
            session = _HeldBackendSession(conn, tls, identity)
            try:
                session.verify(identity)
                yield session
            finally:
                session._retire()
    except psycopg.Error:
        raise ClaimUnresolved("backend session unavailable; no action") from None
