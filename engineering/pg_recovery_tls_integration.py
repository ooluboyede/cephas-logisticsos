"""Explicit CI-only TLS qualification for the recovery journal."""

import os
import sys
from pathlib import Path

import psycopg

from engineering.pg_recovery_reconciliation import qualify as reconcile
from engineering.pg_signed_recovery_integration import qualify as admit
from engineering.pg_tls_integration import HOST, generate
from engineering.recovery_tls import RecoveryTLS


def exercise(directory: Path, mode: str) -> None:
    tls = RecoveryTLS(
        HOST,
        "127.0.0.1",
        int(os.environ["CEPHAS_PG_PORT"]),
        directory / "ca.pem",
        os.environ["CEPHAS_RECOVERY_PASSWORD"],
    )
    if mode == "valid":
        with tls.connect():
            pass
        tls.verify_negative_controls(directory / "wrong.pem")
        try:
            with psycopg.connect(
                host="127.0.0.1",
                port=tls.port,
                dbname="cephas_recovery_fixture",
                user="recovery_fixture_a",
                password=tls.password,
                sslmode="disable",
                gssencmode="disable",
                connect_timeout=5,
            ):
                raise AssertionError("plaintext accepted")
        except psycopg.OperationalError as exc:
            if "rejects connection" not in str(exc).lower():
                raise AssertionError("unexpected plaintext rejection") from None
        admit(tls.connect)
        reconcile(tls.connect)
    elif mode in ("expired", "no-binding"):
        try:
            with tls.connect():
                raise AssertionError("unexpected authenticated connection")
        except psycopg.OperationalError as exc:
            expected = "certificate verify failed" if mode == "expired" else "channel binding"
            if expected not in str(exc).lower():
                raise AssertionError("unexpected TLS rejection reason") from None
    else:
        raise RuntimeError("unknown mode")
    print(f"RECOVERY_TLS_FIXTURE_{mode}=PASS")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("disposable CI only")
    directory = Path(sys.argv[2]).resolve()
    if sys.argv[1] == "generate":
        generate(directory)
    else:
        exercise(directory, sys.argv[1])
