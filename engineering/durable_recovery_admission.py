"""Trusted fixture adapter; admission is never execution authority."""

from collections.abc import Callable
from uuid import UUID

import psycopg

from engineering.recovery_authorization import (
    AdmissionController,
    Authorization,
    AuthorizationDenied,
)
from engineering.recovery_evidence import RecoveryRequest


class JournalUnavailable(RuntimeError):
    """Database outcome is not established; never automatically retry."""


class DurableAdmission:
    """Trust the configured connection factory and independent expected request."""

    def __init__(
        self,
        issuer: UUID,
        controller: UUID,
        public_key: bytes,
        connect: Callable[[], psycopg.Connection[tuple[object, ...]]],
    ) -> None:
        self._issuer = issuer
        self._controller = controller
        self._key = public_key
        self._connect = connect

    def admit(
        self, authorization: Authorization, signature: bytes, expected: RecoveryRequest
    ) -> None:
        # Use the existing verifier for a single request. PostgreSQL owns replay state.
        verifier = AdmissionController(self._issuer, self._controller, self._key)
        verifier.admit(authorization, signature, expected)
        payload = authorization.signing_bytes()
        target = authorization.request.target
        try:
            with self._connect() as conn:
                if conn.autocommit:
                    raise JournalUnavailable("transaction required")
                conn.execute(
                    "INSERT INTO recovery_fixture.admission "
                    "(nonce, attempt_id, tenant, unit, issued_at, expires_at, payload, signature) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        authorization.nonce,
                        authorization.request.attempt_id,
                        target.tenant,
                        target.unit,
                        authorization.issued_at,
                        authorization.expires_at,
                        payload,
                        signature,
                    ),
                )
        except (psycopg.errors.UniqueViolation, psycopg.errors.InsufficientPrivilege) as exc:
            raise AuthorizationDenied("journal admission rejected") from exc
        except psycopg.Error as exc:
            raise JournalUnavailable("journal outcome unresolved") from exc
