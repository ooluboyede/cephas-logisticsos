"""Linux pidfd observation reference. No signaling or execution authority."""

import os
import select
import sys
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path
from threading import Lock
from types import TracebackType
from typing import NoReturn, SupportsIndex
from uuid import UUID, uuid4


class LifetimeUnavailable(RuntimeError):
    """A native handle could not be established safely."""


class LifetimeObservation(Enum):
    ALIVE_AT_SAMPLE = auto()
    EXIT_OBSERVED = auto()
    UNRESOLVED = auto()


@dataclass(frozen=True, slots=True)
class ProcessSnapshot:
    pid: int
    start_ticks: int


def _valid_pid(pid: object) -> bool:
    return type(pid) is int and 0 < pid < 2**31


def _valid_ticks(ticks: object) -> bool:
    return type(ticks) is int and 0 < ticks < 2**64


def _parse_stat(pid: int, raw: bytes) -> ProcessSnapshot:
    # comm can contain whitespace, newlines and parentheses; split at the final
    # delimiter and count fields from state (field 3) to starttime (field 22).
    prefix = f"{pid} (".encode("ascii")
    left, delimiter, tail = raw.rpartition(b") ")
    fields = tail.split()
    if (
        not raw.startswith(prefix)
        or not delimiter
        or len(left) < len(prefix)
        or len(fields) < 20
        or fields[0] not in (b"R", b"S", b"D", b"T", b"t", b"I", b"P", b"W")
        or not fields[19].isdigit()
    ):
        raise LifetimeUnavailable("unrecognized or non-live proc stat")
    try:
        ticks = int(fields[19])
    except ValueError:
        raise LifetimeUnavailable("invalid process starttime") from None
    if not _valid_ticks(ticks):
        raise LifetimeUnavailable("invalid process starttime")
    return ProcessSnapshot(pid, ticks)


def capture_process_snapshot(pid: int) -> ProcessSnapshot:
    """Capture a non-authoritative identity hint from trusted local procfs."""
    if sys.platform != "linux" or not _valid_pid(pid):
        raise LifetimeUnavailable("unsupported platform or invalid PID")
    try:
        raw = (Path("/proc") / str(pid) / "stat").read_bytes()
    except OSError:
        raise LifetimeUnavailable("process snapshot unavailable") from None
    return _parse_stat(pid, raw)


def _classify_events(fd: int, events: list[tuple[int, int]]) -> LifetimeObservation:
    if not events:
        return LifetimeObservation.ALIVE_AT_SAMPLE
    if len(events) != 1 or events[0][0] != fd:
        return LifetimeObservation.UNRESOLVED
    mask = events[0][1]
    if mask & ~(select.POLLIN | select.POLLHUP):
        return LifetimeObservation.UNRESOLVED
    if mask & select.POLLIN:
        return LifetimeObservation.EXIT_OBSERVED
    # A bare hangup, empty mask or any unrecognized event is not exit proof.
    return LifetimeObservation.UNRESOLVED


def _observe_fd(fd: int) -> LifetimeObservation:
    try:
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        return _classify_events(fd, poller.poll(0))
    except (OSError, ValueError):
        return LifetimeObservation.UNRESOLVED


class NativeProcessLifetime:
    """Own a single live pidfd; never expose it or act on a numeric PID.

    The caller's snapshot must come from a trusted same-namespace observer.
    A pidfd binds the lifetime selected at acquisition; metadata is only a
    mismatch guard. No claim, PostgreSQL backend, or authorization is bound here.
    Context management is mandatory; no fork or descriptor transfer is supported.
    """

    def __init__(self, expected: ProcessSnapshot) -> None:
        if hasattr(self, "_lock"):
            raise LifetimeUnavailable("lifetime handle cannot be reopened")
        if (
            sys.platform != "linux"
            or not hasattr(os, "pidfd_open")
            or type(expected) is not ProcessSnapshot
            or not _valid_pid(expected.pid)
            or not _valid_ticks(expected.start_ticks)
        ):
            raise LifetimeUnavailable("native lifetime acquisition unavailable")
        self._lock = Lock()
        self._owner_pid = os.getpid()
        self._snapshot = expected
        self._reference = uuid4()
        self._fd: int | None = None
        try:
            fd = os.pidfd_open(expected.pid, 0)
        except OSError:
            raise LifetimeUnavailable("pidfd acquisition failed") from None
        try:
            if (
                os.get_inheritable(fd)
                or _observe_fd(fd) is not LifetimeObservation.ALIVE_AT_SAMPLE
                or capture_process_snapshot(expected.pid) != expected
                or _observe_fd(fd) is not LifetimeObservation.ALIVE_AT_SAMPLE
            ):
                raise LifetimeUnavailable("live snapshot and pidfd do not agree")
        except BaseException:
            # Never retry close: Linux may have released the number even on error.
            os.close(fd)
            raise
        self._fd = fd

    @property
    def reference(self) -> UUID:
        """Ephemeral identity of this observation handle, not a capability."""
        return self._reference

    @property
    def snapshot(self) -> ProcessSnapshot:
        return self._snapshot

    def observe(self) -> LifetimeObservation:
        if os.getpid() != self._owner_pid:
            return LifetimeObservation.UNRESOLVED
        with self._lock:
            if self._fd is None:
                return LifetimeObservation.UNRESOLVED
            return _observe_fd(self._fd)

    def close(self) -> None:
        if os.getpid() != self._owner_pid:
            raise LifetimeUnavailable("foreign process cannot manage lifetime handle")
        with self._lock:
            fd, self._fd = self._fd, None
            if fd is not None:
                os.close(fd)

    def __enter__(self) -> "NativeProcessLifetime":
        if os.getpid() != self._owner_pid:
            raise LifetimeUnavailable("foreign process cannot manage lifetime handle")
        with self._lock:
            if self._fd is None:
                raise LifetimeUnavailable("closed lifetime handle")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def __reduce_ex__(self, protocol: SupportsIndex) -> NoReturn:
        raise TypeError("native lifetime handles cannot be copied or serialized")
