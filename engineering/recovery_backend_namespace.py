"""Hosted disposable PG16 namespace mapping, not process-action authority."""

import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from engineering.recovery_authorization import AuthorizationDenied
from engineering.recovery_backend_identity import BackendIdentity, _HeldBackendSession
from engineering.recovery_process_lifetime import (
    LifetimeObservation,
    LifetimeUnavailable,
    NativeProcessLifetime,
    ProcessSnapshot,
    _parse_stat,
    _valid_pid,
    capture_process_snapshot,
)


def _pid(raw: bytes) -> int:
    if not raw.isdigit() or len(raw) > 10:
        raise LifetimeUnavailable("invalid namespace PID")
    value = int(raw)
    if not _valid_pid(value):
        raise LifetimeUnavailable("invalid namespace PID")
    return value


def _namespace_pids(raw: bytes) -> tuple[int, ...]:
    matches = [line for line in raw.splitlines() if line.startswith(b"NSpid:")]
    if len(matches) != 1:
        raise LifetimeUnavailable("namespace PID evidence missing or ambiguous")
    fields = matches[0].split()[1:]
    if not fields:
        raise LifetimeUnavailable("namespace PID evidence missing or ambiguous")
    return tuple(_pid(field) for field in fields)


def _top_pids(raw: bytes) -> tuple[int, ...]:
    rows = raw.splitlines()
    if not rows or rows[0].strip() != b"PID":
        raise LifetimeUnavailable("unexpected Docker process inventory")
    pids = tuple(_pid(row.strip()) for row in rows[1:])
    if not pids or len(pids) != len(set(pids)):
        raise LifetimeUnavailable("empty or ambiguous Docker process inventory")
    return pids


def _host_namespace_pids(pid: int) -> tuple[int, ...]:
    try:
        raw = (Path("/proc") / str(pid) / "status").read_bytes()
    except OSError:
        raise LifetimeUnavailable("host namespace evidence unavailable") from None
    return _namespace_pids(raw)


@dataclass(frozen=True, slots=True)
class BackendNamespaceMapping:
    backend: BackendIdentity
    container_id: str
    postmaster: ProcessSnapshot
    host: ProcessSnapshot
    namespace: ProcessSnapshot


class DockerBackendMapper:
    """Trust the CI Docker daemon, host procfs and the fixture container procfs.

    No host PID search outside Docker's process inventory, no sudo, namespace
    switching, arbitrary command API, numeric PID fallback, or signal operation.
    """

    def __init__(self, container_id: str, port: int) -> None:
        if (
            os.environ.get("GITHUB_ACTIONS") != "true"
            or type(container_id) is not str
            or re.fullmatch(r"[a-f0-9]{12,64}", container_id) is None
            or container_id != os.environ.get("PG16_CONTAINER_ID")
            or type(port) is not int
            or not 0 < port <= 65535
        ):
            raise LifetimeUnavailable("invalid disposable Docker fixture configuration")
        executable = shutil.which("docker")
        if executable is None or not Path(executable).is_absolute():
            raise LifetimeUnavailable("Docker executable unavailable")
        self._executable = executable
        self._container = container_id
        self.port = port

    def _docker(self, *arguments: str) -> bytes:
        # Every invocation is a fixed read-only Docker operation. The checked
        # fixture ID and validated decimal PID are separate argv elements.
        try:
            return subprocess.run(  # noqa: S603
                [self._executable, *arguments],
                check=True,
                capture_output=True,
                timeout=5,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            raise LifetimeUnavailable("disposable Docker observation unavailable") from None

    def _scope(self) -> tuple[str, ProcessSnapshot]:
        # Inspect only non-secret scope fields; never retrieve the environment.
        template = (
            "{{.Id}}\n{{.Config.Image}}\n{{.State.Running}}\n"
            "{{.State.Pid}}\n{{.HostConfig.PidMode}}\n"
            '{{range (index .NetworkSettings.Ports "5432/tcp")}}'
            "{{.HostIp}} {{.HostPort}}\n{{end}}"
        )
        fields = self._docker("inspect", "--format", template, self._container).splitlines()
        if (
            len(fields) < 6
            or re.fullmatch(rb"[a-f0-9]{64}", fields[0]) is None
            or not fields[0].startswith(self._container.encode("ascii"))
            or fields[1:3] != [b"postgres:16", b"true"]
            or fields[4] not in (b"", b"private")
            or not any(
                field in (f"0.0.0.0 {self.port}".encode(), f"127.0.0.1 {self.port}".encode())
                for field in fields[5:]
            )
        ):
            raise LifetimeUnavailable("Docker fixture identity or port mismatch")
        init_pid = _pid(fields[3])
        if _host_namespace_pids(init_pid) != (init_pid, 1):
            raise LifetimeUnavailable("Docker fixture is not in an isolated direct PID namespace")
        return fields[0].decode("ascii"), capture_process_snapshot(init_pid)

    def _resolve(self, backend: BackendIdentity) -> BackendNamespaceMapping:
        if type(backend) is not BackendIdentity or not _valid_pid(backend.pid) or backend.pid == 1:
            raise LifetimeUnavailable("invalid PostgreSQL backend PID")
        container, postmaster = self._scope()
        members = _top_pids(self._docker("top", container, "-eo", "pid"))
        if postmaster.pid not in members:
            raise LifetimeUnavailable("Docker postmaster membership missing")
        matches = []
        for pid in members:
            namespace = _host_namespace_pids(pid)
            if namespace[0] != pid:
                raise LifetimeUnavailable("host procfs namespace mismatch")
            if namespace == (pid, backend.pid):
                matches.append(pid)
        if len(matches) != 1:
            raise LifetimeUnavailable("backend namespace mapping missing or ambiguous")
        host = capture_process_snapshot(matches[0])
        proc = f"/proc/{backend.pid}"
        if _namespace_pids(
            self._docker("exec", "-u", "postgres", container, "cat", f"{proc}/status")
        ) != (backend.pid,):
            raise LifetimeUnavailable("container procfs namespace mismatch")
        inside = _parse_stat(
            backend.pid,
            self._docker("exec", "-u", "postgres", container, "cat", f"{proc}/stat"),
        )
        if inside.start_ticks != host.start_ticks:
            raise LifetimeUnavailable("host and container process start ticks disagree")
        return BackendNamespaceMapping(backend, container, postmaster, host, inside)


@contextmanager
def observed_backend_lifetime(
    target: _HeldBackendSession,
    expected: BackendIdentity,
    mapper: DockerBackendMapper,
) -> Iterator[tuple[BackendNamespaceMapping, NativeProcessLifetime]]:
    """Acquire one native observation while both authenticated DB fences are held.

    The caller may retain the read-only handle beyond normal session closure to
    observe exit, but the mapping is evidence of acquisition only. Neither a
    successful sample nor an exit authorizes any recovery operation.
    """
    if target._tls.address != "127.0.0.1" or target._tls.port != mapper.port:
        raise AuthorizationDenied("Docker fixture and TLS endpoint mismatch")
    with ExitStack() as retained:
        with target._fenced_observation(expected):
            mapping = mapper._resolve(expected)
            lifetime = retained.enter_context(NativeProcessLifetime(mapping.host))
            if (
                mapper._resolve(expected) != mapping
                or lifetime.observe() is not LifetimeObservation.ALIVE_AT_SAMPLE
            ):
                raise LifetimeUnavailable("backend mapping changed during handle acquisition")
        if lifetime.observe() is not LifetimeObservation.ALIVE_AT_SAMPLE:
            raise LifetimeUnavailable("backend lifetime not established")
        yield mapping, lifetime
