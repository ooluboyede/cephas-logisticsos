"""Non-production TLS membership connector with an external authority contract."""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import psycopg
from psycopg.pq import TransactionStatus

from engineering.membership_lookup import Membership, PrimaryMembershipLookup
from engineering.oidc_reference import AuthenticationDenied


def _denied() -> AuthenticationDenied:
    return AuthenticationDenied("authorization denied")


def _identifier(value: str) -> bool:
    return re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value) is not None


@dataclass(frozen=True, slots=True)
class PrimaryBinding:
    deployment: str
    epoch: int
    fence_ref: str
    hostname: str
    address: str
    port: int
    database: str
    credential_version: str
    ca_file: str

    def __post_init__(self) -> None:
        try:
            address = ipaddress.IPv4Address(self.address)
            labels = self.hostname.split(".")
            valid_host = (
                len(labels) >= 2
                and len(self.hostname) <= 253
                and all(
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in labels
                )
                and not labels[-1].isdigit()
            )
            if (
                not valid_host
                or str(address) != self.address
                or address.is_unspecified
                or address.is_multicast
                or address.is_loopback
                or address.is_link_local
                or address.is_reserved
                or type(self.epoch) is not int
                or not 1 <= self.epoch < 2**63
                or type(self.port) is not int
                or not 1 <= self.port <= 65535
                or not all(
                    _identifier(value)
                    for value in (
                        self.deployment,
                        self.fence_ref,
                        self.database,
                        self.credential_version,
                    )
                )
                or not Path(self.ca_file).is_absolute()
            ):
                raise _denied()
        except (TypeError, ValueError):
            raise _denied() from None


class FencedMembershipLookup:
    """Require a fresh trusted authority record before/after connection and lookup.

    The authority adapter must independently validate actual external fencing,
    authoritative primary state and credential/CA provisioning. Equality checks
    are not themselves a distributed fence. No automatic endpoint switching.
    """

    def __init__(
        self,
        binding: PrimaryBinding,
        authority: Callable[[], PrimaryBinding],
        credential: Callable[[PrimaryBinding], str],
    ) -> None:
        self._binding = binding
        self._authority = authority
        self._credential = credential

    def _require_authority(self) -> None:
        if self._authority() != self._binding:
            raise _denied()

    def _connect(self) -> psycopg.Connection[tuple[object, ...]]:
        self._require_authority()
        binding = self._binding
        # The service must run with a trusted, immutable process environment.
        if any(name.startswith("PG") for name in os.environ):
            raise _denied()
        ca = Path(binding.ca_file)
        if not ca.is_file() or ca.is_symlink():
            raise _denied()
        password = self._credential(binding)
        if not isinstance(password, str) or not password or "\x00" in password:
            raise _denied()
        self._require_authority()
        connection = psycopg.connect(
            host=binding.hostname,
            hostaddr=binding.address,
            port=binding.port,
            dbname=binding.database,
            user="cephas_membership",
            password=password,
            sslmode="verify-full",
            sslrootcert=binding.ca_file,
            ssl_min_protocol_version="TLSv1.2",
            gssencmode="disable",
            channel_binding="require",
            target_session_attrs="read-write",
            connect_timeout=5,
            autocommit=True,
            options="-c search_path=pg_catalog -c statement_timeout=5000 -c lock_timeout=3000",
        )
        try:
            if (
                not connection.pgconn.ssl_in_use
                or connection.info.server_version // 10000 != 16
                or connection.info.transaction_status != TransactionStatus.IDLE
                or connection.info.dbname != binding.database
                or connection.info.user != "cephas_membership"
                or connection.autocommit is not True
            ):
                raise _denied()
            self._require_authority()
        except BaseException:
            connection.close()
            raise
        return connection

    def read(self, subject: str, tenant: str, unit: str) -> Membership:
        try:
            self._require_authority()
            lookup = PrimaryMembershipLookup(self._connect, database=self._binding.database)
            result = lookup.read(subject, tenant, unit)
            self._require_authority()
            return result
        except Exception:
            # Do not surface driver details or credentials to the caller.
            raise _denied() from None
