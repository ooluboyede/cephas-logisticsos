"""Synthetic evidence validation; no real database or process termination."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import UUID

import pytest

from engineering.recovery_evidence import (
    ActionEvidence,
    ExitEvidence,
    PrimaryBinding,
    RecoveryAssessment,
    RecoveryRequest,
    RecoveryTarget,
    Result,
)


def uid(n: int) -> UUID:
    return UUID(int=n)


PRIMARY = PrimaryBinding(uid(1), uid(2), 7)
TARGET = RecoveryTarget(PRIMARY, uid(3), uid(4), 100, 101, 1234, 5678, "A", "1", "op")
REQUEST = RecoveryRequest(TARGET, uid(5), uid(6), uid(7), uid(8), 10)
ACTION = ActionEvidence(REQUEST, REQUEST.controller, PRIMARY, 11, True)
EXIT = ExitEvidence(REQUEST, REQUEST.observer, PRIMARY, 12, True, True)


def assert_result(guard: RecoveryAssessment, expected: Result) -> None:
    assert guard.result is expected


def test_valid_exact_evidence() -> None:
    guard = RecoveryAssessment(REQUEST)
    assert_result(guard, Result.UNRESOLVED)
    assert guard.resolve(ACTION, EXIT, PRIMARY) is Result.EXIT_CONFIRMED
    assert_result(guard, Result.EXIT_CONFIRMED)
    with pytest.raises(ValueError, match="consumed"):
        guard.resolve(ACTION, EXIT, PRIMARY)


@pytest.mark.parametrize(
    "action,exit_evidence,primary",
    [
        (None, EXIT, PRIMARY),
        (ACTION, None, PRIMARY),
        (replace(ACTION, acknowledged=False), EXIT, PRIMARY),
        (ACTION, replace(EXIT, original_lifetime_exited=False), PRIMARY),
        (ACTION, replace(EXIT, same_primary_verified=False), PRIMARY),
        (replace(ACTION, actor=REQUEST.observer), EXIT, PRIMARY),
        (ACTION, replace(EXIT, actor=REQUEST.controller), PRIMARY),
        (ACTION, replace(EXIT, sequence=11), PRIMARY),
        (replace(ACTION, sequence=10), EXIT, PRIMARY),
        (ACTION, EXIT, replace(PRIMARY, epoch=8)),
        (ACTION, EXIT, replace(PRIMARY, primary=uid(90))),
        (replace(ACTION, primary=replace(PRIMARY, epoch=6)), EXIT, PRIMARY),
        (ACTION, replace(EXIT, primary=replace(PRIMARY, deployment=uid(91))), PRIMARY),
        (ACTION, replace(EXIT, request=replace(REQUEST, attempt_id=uid(92))), PRIMARY),
        (ACTION, replace(EXIT, request=replace(REQUEST, recovery_id=uid(93))), PRIMARY),
        (
            ACTION,
            replace(EXIT, request=replace(REQUEST, target=replace(TARGET, pid=1235))),
            PRIMARY,
        ),
        (
            ACTION,
            replace(EXIT, request=replace(REQUEST, target=replace(TARGET, backend_start_us=5679))),
            PRIMARY,
        ),
        (
            ACTION,
            replace(EXIT, request=replace(REQUEST, target=replace(TARGET, lifetime_ref=uid(94)))),
            PRIMARY,
        ),
        (
            ACTION,
            replace(EXIT, request=replace(REQUEST, target=replace(TARGET, incarnation=uid(95)))),
            PRIMARY,
        ),
        (
            ACTION,
            replace(EXIT, request=replace(REQUEST, target=replace(TARGET, tenant="B"))),
            PRIMARY,
        ),
        (
            ACTION,
            replace(EXIT, request=replace(REQUEST, target=replace(TARGET, operation="other"))),
            PRIMARY,
        ),
    ],
)
def test_mismatch_remains_unresolved(
    action: ActionEvidence | None, exit_evidence: ExitEvidence | None, primary: PrimaryBinding
) -> None:
    guard = RecoveryAssessment(REQUEST)
    assert guard.resolve(action, exit_evidence, primary) is Result.UNRESOLVED
    with pytest.raises(ValueError, match="consumed"):
        guard.resolve(ACTION, EXIT, PRIMARY)
    assert guard.result is Result.UNRESOLVED


@pytest.mark.parametrize(
    "candidate",
    [
        replace(REQUEST, controller=REQUEST.observer),
        replace(REQUEST, attempt_id=REQUEST.recovery_id),
        replace(REQUEST, recovery_id=uid(0)),
        replace(REQUEST, sequence=0),
        replace(REQUEST, target=replace(TARGET, pid=0)),
        replace(REQUEST, target=replace(TARGET, role_oid=2**32)),
        replace(REQUEST, target=replace(TARGET, unit="")),
        replace(REQUEST, target=replace(TARGET, primary=replace(PRIMARY, epoch=0))),
    ],
)
def test_invalid_request(candidate: RecoveryRequest) -> None:
    with pytest.raises(ValueError, match="invalid recovery request"):
        RecoveryAssessment(candidate)


def test_concurrent_duplicate_submission() -> None:
    guard = RecoveryAssessment(REQUEST)

    def submit() -> Result | None:
        try:
            return guard.resolve(ACTION, EXIT, PRIMARY)
        except ValueError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: submit(), range(2)))
    assert results.count(Result.EXIT_CONFIRMED) == 1
    assert results.count(None) == 1
