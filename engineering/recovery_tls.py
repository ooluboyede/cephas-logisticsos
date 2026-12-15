"""Verified TLS connection factory for the disposable recovery journal fixture."""

from dataclasses import dataclass, replace
from pathlib import Path
from secrets import token_hex

import psycopg


@dataclass(frozen=True, slots=True)
class RecoveryTLS:
    hostname: str
    address: str
    port: int
    ca_file: Path
    password: str

    def connect(self) -> psycopg.Connection[tuple[object, ...]]:
        conn = psycopg.connect(
            host=self.hostname,
            hostaddr=self.address,
            port=self.port,
            dbname="cephas_recovery_fixture",
            user="recovery_fixture_a",
            password=self.password,
            sslmode="verify-full",
            sslrootcert=str(self.ca_file),
            ssl_min_protocol_version="TLSv1.2",
            channel_binding="require",
            gssencmode="disable",
            target_session_attrs="read-write",
            connect_timeout=5,
        )
        try:
            if not conn.pgconn.ssl_in_use:
                raise psycopg.OperationalError("TLS required")
            identity = conn.execute(
                "SELECT current_database(), session_user, pg_is_in_recovery()"
            ).fetchone()
            if identity != ("cephas_recovery_fixture", "recovery_fixture_a", False):
                raise psycopg.OperationalError("unexpected database identity")
            conn.rollback()
        except BaseException:
            conn.close()
            raise
        return conn

    def verify_negative_controls(self, wrong_ca: Path) -> None:
        for candidate in (
            replace(self, hostname="wrong.fixture.test"),
            replace(self, ca_file=wrong_ca),
            replace(self, password=token_hex(32)),
        ):
            try:
                with candidate.connect():
                    raise AssertionError("unexpected authenticated connection")
            except psycopg.OperationalError:
                pass
