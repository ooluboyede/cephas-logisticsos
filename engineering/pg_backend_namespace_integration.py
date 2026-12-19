"""Real native pidfd observation of a disposable authenticated PG16 backend."""

import os
import sys
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from time import monotonic, sleep

import pytest

from engineering.pg_tls_integration import HOST
from engineering.recovery_authorization import AuthorizationDenied
from engineering.recovery_backend_identity import authenticated_backend_session
from engineering.recovery_backend_namespace import DockerBackendMapper, observed_backend_lifetime
from engineering.recovery_claim_broker import ClaimTLS
from engineering.recovery_process_lifetime import (
    LifetimeObservation,
    LifetimeUnavailable,
    NativeProcessLifetime,
)
from engineering.test_recovery_evidence import PRIMARY


def qualify(directory: Path) -> None:
    port = int(os.environ["CEPHAS_PG_PORT"])
    container = os.environ["PG16_CONTAINER_ID"]
    reader = ClaimTLS(
        HOST,
        "127.0.0.1",
        port,
        directory / "ca.pem",
        os.environ["CEPHAS_CLAIM_READER_PASSWORD"],
    )
    mapper = DockerBackendMapper(container, port)
    wrong_port = port - 1 if port > 1 else port + 1
    bad_mapper = DockerBackendMapper(container, wrong_port)
    with pytest.raises(LifetimeUnavailable, match="fixture identity or port mismatch"):
        bad_mapper._scope()
    with pytest.raises(LifetimeUnavailable, match="invalid disposable Docker"):
        DockerBackendMapper("0" * 64, port)

    with authenticated_backend_session(reader, PRIMARY) as other:
        with observed_backend_lifetime(other, other.identity, mapper) as (other_map, other_handle):
            with ExitStack() as retained:
                with authenticated_backend_session(reader, PRIMARY) as target:
                    identity = target.identity
                    mapping, handle = retained.enter_context(
                        observed_backend_lifetime(target, identity, mapper)
                    )
                    assert mapping.backend == identity
                    assert mapping.namespace.pid == identity.pid
                    assert mapping.postmaster.pid != 1
                    assert mapping.namespace.pid != 1
                    assert mapping.host.start_ticks == mapping.namespace.start_ticks
                    assert mapping.container_id == other_map.container_id
                    assert mapping.postmaster == other_map.postmaster
                    assert mapping.host.pid != other_map.host.pid
                    assert mapping.namespace.pid != other_map.namespace.pid
                    assert handle.snapshot == mapping.host
                    assert handle.reference != other_handle.reference
                    assert handle.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
                    assert other_handle.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
                    print("BACKEND_DOCKER_NAMESPACE_AND_REAL_PIDFD=PASS")

                    for substituted in (
                        other.identity,
                        replace(identity, backend_start_us=identity.backend_start_us + 1),
                        replace(identity, primary=replace(PRIMARY, epoch=PRIMARY.epoch + 1)),
                    ):
                        with (
                            pytest.raises(AuthorizationDenied, match="expected identity mismatch"),
                            observed_backend_lifetime(target, substituted, mapper),
                        ):
                            pytest.fail("unexpected substituted backend lifetime")
                    with (
                        pytest.raises(AuthorizationDenied, match="TLS endpoint mismatch"),
                        observed_backend_lifetime(target, identity, bad_mapper),
                    ):
                        pytest.fail("unexpected mismatched endpoint lifetime")
                    with (
                        pytest.raises(LifetimeUnavailable, match="live snapshot and pidfd"),
                        NativeProcessLifetime(
                            replace(mapping.host, start_ticks=mapping.host.start_ticks + 1)
                        ),
                    ):
                        pytest.fail("unexpected altered process starttime")
                    print("BACKEND_NAMESPACE_SCOPE_AND_SUBSTITUTION_CONTROLS=PASS")

                # The normal client close above is the only cause of fixture
                # exit. The original descriptor is retained, never reacquired.
                deadline = monotonic() + 5
                while handle.observe() is LifetimeObservation.ALIVE_AT_SAMPLE:
                    if monotonic() >= deadline:
                        raise AssertionError("native backend exit was not observed")
                    sleep(0.05)
                assert handle.observe() is LifetimeObservation.EXIT_OBSERVED
                assert other_handle.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
                other.verify(other.identity)
                with (
                    pytest.raises(AuthorizationDenied, match="session retired"),
                    observed_backend_lifetime(target, identity, mapper),
                ):
                    pytest.fail("unexpected lifetime reacquisition")
                print("BACKEND_ORIGINAL_PIDFD_EXIT_AND_UNRELATED_LIVE=PASS")
            assert handle.observe() is LifetimeObservation.UNRESOLVED
            assert other_handle.observe() is LifetimeObservation.ALIVE_AT_SAMPLE
        assert other_handle.observe() is LifetimeObservation.UNRESOLVED
    print("AUTHENTICATED_NATIVE_BACKEND_LIFETIME_FIXTURE=PASS")
    print("NO_LIVE_HA_OR_DURABLE_BACKEND_CLAIM_OR_PROCESS_EXECUTION_AUTHORITY")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("disposable qualification only")
    qualify(Path(sys.argv[1]).resolve())
