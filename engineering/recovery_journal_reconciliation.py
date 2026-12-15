"""Read-only fixture reconciliation. No result grants execution or retry authority."""

from collections.abc import Callable
from enum import Enum, auto
from hashlib import sha256
from uuid import UUID

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_evidence import RecoveryRequest, _request, _uuid


class JournalOutcome(Enum):
    UNRESOLVED = auto()
    PERSISTED = auto()
    CONFLICT = auto()


class JournalReconciler:
    """Trust a fresh connection to the same fixture primary and independent request."""

    def __init__(
        self,
        issuer: UUID,
        controller: UUID,
        public_key: bytes,
        connect: Callable[[], psycopg.Connection[tuple[object, ...]]],
    ) -> None:
        if (
            not _uuid(issuer)
            or not _uuid(controller)
            or issuer == controller
            or type(public_key) is not bytes
            or len(public_key) != 32
        ):
            raise AuthorizationDenied("invalid reconciliation configuration")
        self._issuer = issuer
        self._controller = controller
        self._key = Ed25519PublicKey.from_public_bytes(public_key)
        self._connect = connect

    def reconcile(
        self, auth: Authorization, signature: bytes, expected: RecoveryRequest
    ) -> JournalOutcome:
        if (
            type(auth) is not Authorization
            or type(signature) is not bytes
            or len(signature) != 64
            or not _request(expected)
        ):
            raise AuthorizationDenied("invalid reconciliation input")
        payload = auth.signing_bytes()
        if (
            auth.issuer != self._issuer
            or auth.request.controller != self._controller
            or auth.request != expected
        ):
            raise AuthorizationDenied("scope or identity mismatch")
        # Historical signatures can be reconciled after expiry; never re-admitted here.
        try:
            self._key.verify(signature, payload)
        except InvalidSignature as exc:
            raise AuthorizationDenied("invalid historical signature") from exc
        target = expected.target
        wanted = (
            auth.nonce,
            expected.attempt_id,
            target.tenant,
            target.unit,
            auth.issued_at,
            auth.expires_at,
            payload,
            signature,
            sha256(payload).digest(),
        )
        try:
            with self._connect() as conn:
                if conn.autocommit:
                    return JournalOutcome.UNRESOLVED
                conn.execute("SET TRANSACTION READ ONLY")
                conn.execute("SET LOCAL statement_timeout = '3s'")
                rows = conn.execute(
                    "SELECT nonce, attempt_id, tenant, unit, issued_at, expires_at, "
                    "payload, signature, payload_sha256 FROM recovery_fixture.admission "
                    "WHERE nonce = %s OR attempt_id = %s LIMIT 3",
                    (auth.nonce, expected.attempt_id),
                ).fetchall()
        except psycopg.Error:
            return JournalOutcome.UNRESOLVED
        if not rows:
            return JournalOutcome.UNRESOLVED
        if len(rows) == 1 and rows[0] == wanted:
            return JournalOutcome.PERSISTED
        return JournalOutcome.CONFLICT
