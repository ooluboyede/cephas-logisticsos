"""Real Linux pidfd controls; children exit by pipe readiness, never signals."""

import copy
import errno
import os
import select
import subprocess
import sys
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from threading import Barrier
from time import monotonic, sleep

import pytest

from engineering import recovery_process_lifetime as lifetime
from engineering.recovery_process_lifetime import (
    LifetimeObservation,
    LifetimeUnavailable,
    NativeProcessLifetime,
    ProcessSnapshot,
    capture_process_snapshot,
)

linux = pytest.mark.skipif(sys.platform != "linux", reason="Linux pidfd fixture")


@contextmanager
def child_process() -> Iterator[subprocess.Popen[bytes]]:
    # Fixed harmless child; no external command, customer process or signal.
    # It exits on pipe readability or a finite watchdog, even if a test fails.
    child = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", "import select,sys; select.select([sys.stdin], [], [], 15)"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        yield child
    finally:
        if child.stdin is not None:
            child.stdin.close()
        assert child.wait(timeout=20) == 0


def await_exit(handle: NativeProcessLifetime) -> None:
    deadline = monotonic() + 5
    while monotonic() < deadline:
        observation = handle.observe()
        if observation is LifetimeObservation.EXIT_OBSERVED:
            return
        assert observation is LifetimeObservation.ALIVE_AT_SAMPLE
        sleep(0.01)
    pytest.fail("real pidfd did not become exit-ready")


@linux
def test_native_lifetime_observes_only_original_process_exit() -> None:
    with child_process() as first, child_process() as control:
        with (
            NativeProcessLifetime(capture_process_snapshot(first.pid)) as original,
            NativeProcessLifetime(capture_process_snapshot(control.pid)) as unrelated,
        ):
            assert original.reference != unrelated.reference
            assert original.snapshot.pid == first.pid
            assert unrelated.snapshot.pid == control.pid
            assert original.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
            assert unrelated.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
            assert first.stdin is not None
            first.stdin.close()
            await_exit(original)
            assert unrelated.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
            assert first.wait(timeout=5) == 0
            assert original.observe() is LifetimeObservation.EXIT_OBSERVED
            assert unrelated.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
        assert original.observe() is LifetimeObservation.UNRESOLVED
        assert unrelated.observe() is LifetimeObservation.UNRESOLVED


@linux
def test_native_lifetime_rejects_starttime_mismatch_and_closes_fd(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with child_process() as child:
        snapshot = capture_process_snapshot(child.pid)
        opened: list[int] = []
        native_open = os.pidfd_open

        def track_open(pid: int, flags: int) -> int:
            fd = native_open(pid, flags)
            opened.append(fd)
            return fd

        monkeypatch.setattr(os, "pidfd_open", track_open)
        with pytest.raises(LifetimeUnavailable, match="do not agree"):
            NativeProcessLifetime(replace(snapshot, start_ticks=snapshot.start_ticks + 1))
        assert len(opened) == 1
        with pytest.raises(OSError) as error:
            os.fstat(opened[0])
        assert error.value.errno == errno.EBADF
        assert child.poll() is None


@linux
def test_native_lifetime_rejects_process_exit_during_acquisition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with child_process() as child:
        snapshot = capture_process_snapshot(child.pid)
        opened: list[int] = []
        native_open = os.pidfd_open

        def open_then_exit(pid: int, flags: int) -> int:
            fd = native_open(pid, flags)
            opened.append(fd)
            assert not os.get_inheritable(fd)
            assert child.stdin is not None
            child.stdin.close()
            assert child.wait(timeout=5) == 0
            return fd

        monkeypatch.setattr(os, "pidfd_open", open_then_exit)
        with pytest.raises(LifetimeUnavailable, match="do not agree"):
            NativeProcessLifetime(snapshot)
        assert len(opened) == 1
        with pytest.raises(OSError) as error:
            os.fstat(opened[0])
        assert error.value.errno == errno.EBADF


@linux
def test_native_lifetime_denies_unavailable_kernel_without_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot = capture_process_snapshot(os.getpid())

    def unavailable(pid: int, flags: int) -> int:
        raise OSError(errno.ENOSYS, "fixture: pidfd unavailable")

    monkeypatch.setattr(os, "pidfd_open", unavailable)
    with pytest.raises(LifetimeUnavailable, match="pidfd acquisition failed"):
        NativeProcessLifetime(snapshot)


@linux
def test_native_lifetime_is_noncopyable_nonreopenable_and_close_is_idempotent() -> None:
    with child_process() as child:
        handle = NativeProcessLifetime(capture_process_snapshot(child.pid))
        with handle:
            with pytest.raises(TypeError):
                copy.copy(handle)
            with pytest.raises(TypeError):
                copy.deepcopy(handle)
            assert handle.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
        handle.close()
        assert handle.observe() is LifetimeObservation.UNRESOLVED
        with pytest.raises(LifetimeUnavailable, match="closed"):
            with handle:
                pytest.fail("closed handle reopened")


@linux
def test_native_lifetime_close_and_observe_serialize() -> None:
    with child_process() as child:
        with NativeProcessLifetime(capture_process_snapshot(child.pid)) as handle:
            barrier = Barrier(2, timeout=5)

            def sample() -> LifetimeObservation:
                barrier.wait()
                return handle.observe()

            def close() -> None:
                barrier.wait()
                handle.close()

            with ThreadPoolExecutor(max_workers=2) as workers:
                observed = workers.submit(sample)
                closed = workers.submit(close)
                assert observed.result(timeout=5) in (
                    LifetimeObservation.ALIVE_AT_SAMPLE,
                    LifetimeObservation.UNRESOLVED,
                )
                closed.result(timeout=5)
            assert handle.observe() is LifetimeObservation.UNRESOLVED
            assert child.poll() is None


@pytest.mark.parametrize("pid", [0, -1, 2**31, True])
def test_snapshot_and_acquisition_reject_invalid_pid(pid: int) -> None:
    with pytest.raises(LifetimeUnavailable):
        capture_process_snapshot(pid)
    with pytest.raises(LifetimeUnavailable):
        NativeProcessLifetime(ProcessSnapshot(pid, 1))


def test_proc_stat_parser_uses_final_comm_delimiter_and_rejects_bad_state() -> None:
    def stat(state: bytes) -> bytes:
        # Field 3 is state, 4..21 are eighteen fields, 22 is starttime.
        return b"123 (name ) with \n parens) " + b" ".join([state, *([b"1"] * 18), b"42"])

    assert lifetime._parse_stat(123, stat(b"S")) == ProcessSnapshot(123, 42)
    for raw in (stat(b"Z"), stat(b"X"), stat(b"?"), b"123 (truncated) S 1", stat(b"S")[:-2]):
        with pytest.raises(LifetimeUnavailable):
            lifetime._parse_stat(123, raw)
    with pytest.raises(LifetimeUnavailable):
        lifetime._parse_stat(124, stat(b"S"))


@linux
def test_poll_errors_are_never_exit_evidence() -> None:
    cases = [
        ([], LifetimeObservation.ALIVE_AT_SAMPLE),
        ([(7, select.POLLIN)], LifetimeObservation.EXIT_OBSERVED),
        ([(7, select.POLLIN | select.POLLHUP)], LifetimeObservation.EXIT_OBSERVED),
        ([(7, select.POLLHUP)], LifetimeObservation.UNRESOLVED),
        ([(7, select.POLLNVAL)], LifetimeObservation.UNRESOLVED),
        ([(7, select.POLLERR | select.POLLIN)], LifetimeObservation.UNRESOLVED),
        ([(8, select.POLLIN)], LifetimeObservation.UNRESOLVED),
        ([(7, 0)], LifetimeObservation.UNRESOLVED),
    ]
    for events, expected in cases:
        assert lifetime._classify_events(7, events) is expected
