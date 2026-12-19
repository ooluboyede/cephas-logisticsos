"""Strict bounded parsing for disposable backend PID namespace evidence."""

import pytest

from engineering.recovery_backend_namespace import _namespace_pids, _top_pids
from engineering.recovery_process_lifetime import LifetimeUnavailable


def test_namespace_pids() -> None:
    assert _namespace_pids(b"Name:\tpostgres\nNSpid:\t1234\t87\n") == (1234, 87)
    assert _namespace_pids(b"NSpid:\t87\n") == (87,)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"Pid: 1234\n",
        b"NSpid:\n",
        b"NSpid: 0 1\n",
        b"NSpid: -1 2\n",
        b"NSpid: 2147483648 1\n",
        b"NSpid: 001a 2\n",
        b"NSpid: 100 1\nNSpid: 101 2\n",
    ],
)
def test_namespace_pids_invalid(raw: bytes) -> None:
    with pytest.raises(LifetimeUnavailable):
        _namespace_pids(raw)


def test_top_pids() -> None:
    assert _top_pids(b"PID\n 1234\n 1235\n") == (1234, 1235)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"PID\n",
        b"PID CMD\n1234 postgres\n",
        b"PID\n1234\n1234\n",
        b"PID\n0\n",
        b"PID\n2147483648\n",
        b"PID\n1234 other\n",
    ],
)
def test_top_pids_invalid(raw: bytes) -> None:
    with pytest.raises(LifetimeUnavailable):
        _top_pids(raw)
