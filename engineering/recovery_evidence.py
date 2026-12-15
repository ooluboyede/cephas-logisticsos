"""Nonprivileged recovery evidence reference; no signaling or retry authority."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
from threading import Lock
from uuid import UUID


@dataclass(frozen=True, slots=True)
class PrimaryBinding:
    deployment: UUID
    primary: UUID
    epoch: int


@dataclass(frozen=True, slots=True)
class RecoveryTarget:
    primary: PrimaryBinding
    incarnation: UUID
    lifetime_ref: UUID
    database_oid: int
    role_oid: int
    pid: int
    backend_start_us: int
    tenant: str
    unit: str
    operation: str


@dataclass(frozen=True, slots=True)
class RecoveryRequest:
    target: RecoveryTarget
    recovery_id: UUID
    attempt_id: UUID
    controller: UUID
    observer: UUID
    sequence: int


@dataclass(frozen=True, slots=True)
class ActionEvidence:
    request: RecoveryRequest
    actor: UUID
    primary: PrimaryBinding
    sequence: int
    acknowledged: bool


@dataclass(frozen=True, slots=True)
class ExitEvidence:
    request: RecoveryRequest
    actor: UUID
    primary: PrimaryBinding
    sequence: int
    original_lifetime_exited: bool
    same_primary_verified: bool


class Result(Enum):
    UNRESOLVED = auto()
    EXIT_CONFIRMED = auto()


def _uuid(value: object) -> bool:
    return type(value) is UUID and value.int != 0


def _positive(value: object, maximum: int = 2**63 - 1) -> bool:
    return type(value) is int and 0 < value <= maximum


def _identifier(value: object) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= 128
        and value.isascii()
        and all(c.isalnum() or c in "._:-" for c in value)
    )


def _primary(value: PrimaryBinding) -> bool:
    return (
        type(value) is PrimaryBinding
        and _uuid(value.deployment)
        and _uuid(value.primary)
        and _positive(value.epoch)
    )


def _request(value: RecoveryRequest) -> bool:
    if type(value) is not RecoveryRequest or type(value.target) is not RecoveryTarget:
        return False
    t = value.target
    return (
        _primary(t.primary)
        and all(
            _uuid(v)
            for v in (
                t.incarnation,
                t.lifetime_ref,
                value.recovery_id,
                value.attempt_id,
                value.controller,
                value.observer,
            )
        )
        and value.controller != value.observer
        and value.recovery_id != value.attempt_id
        and _positive(t.database_oid, 2**32 - 1)
        and _positive(t.role_oid, 2**32 - 1)
        and _positive(t.pid, 2**31 - 1)
        and _positive(t.backend_start_us)
        and all(_identifier(v) for v in (t.tenant, t.unit, t.operation))
        and _positive(value.sequence)
    )


class RecoveryAssessment:
    """One-shot, process-local assessment of already authenticated evidence.

    Callers must establish real handle binding, authenticated actor identity,
    authoritative primary and ordered evidence externally. This class cannot
    authenticate evidence or prove operating-system process exit. A successful
    assessment never authorizes reuse, capacity release, or retry.
    """

    def __init__(self, request: RecoveryRequest) -> None:
        if not _request(request):
            raise ValueError("invalid recovery request")
        self._request = request
        self._lock = Lock()
        self._used = False
        self._result = Result.UNRESOLVED

    @property
    def result(self) -> Result:
        with self._lock:
            return self._result

    def resolve(
        self,
        action: ActionEvidence | None,
        exit_evidence: ExitEvidence | None,
        current_primary: PrimaryBinding,
    ) -> Result:
        """Consume exactly one assessment; invalid or late evidence stays unresolved."""
        with self._lock:
            if self._used:
                raise ValueError("assessment already consumed")
            self._used = True
            r = self._request
            if (
                type(action) is ActionEvidence
                and type(exit_evidence) is ExitEvidence
                and _request(action.request)
                and _request(exit_evidence.request)
                and action.request == r == exit_evidence.request
                and _primary(current_primary)
                and _primary(action.primary)
                and _primary(exit_evidence.primary)
                and current_primary == action.primary == exit_evidence.primary == r.target.primary
                and _uuid(action.actor)
                and _uuid(exit_evidence.actor)
                and action.actor == r.controller
                and exit_evidence.actor == r.observer
                and action.acknowledged is True
                and exit_evidence.original_lifetime_exited is True
                and exit_evidence.same_primary_verified is True
                and _positive(action.sequence)
                and _positive(exit_evidence.sequence)
                and r.sequence < action.sequence < exit_evidence.sequence
            ):
                self._result = Result.EXIT_CONFIRMED
            return self._result
