"""Disposable TLS integration; never target a customer database."""

from __future__ import annotations

import os
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from engineering.fenced_membership import FencedMembershipLookup, PrimaryBinding
from engineering.oidc_reference import AuthenticationDenied

HOST = "db.fixture.test"
SUBJECT = "oidc-driver-fixture"
GEN = UUID("14000000-0000-4000-8000-000000000003")


def generate(directory: Path) -> None:
    now = datetime.now(UTC)

    def name(value: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])

    def ca(label: str) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name(label))
            .issuer_name(name(label))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256())
        )
        return key, cert

    key, root = ca("Fixture CA")
    _, wrong = ca("Untrusted fixture CA")
    for filename, cert in (("ca.pem", root), ("wrong.pem", wrong)):
        (directory / filename).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    server = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (directory / "server.key").write_bytes(
        server.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    for filename, expiry in (
        ("server.pem", now + timedelta(days=1)),
        ("expired.pem", now - timedelta(days=1)),
    ):
        cert = (
            x509.CertificateBuilder()
            .subject_name(name(HOST))
            .issuer_name(root.subject)
            .public_key(server.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(expiry)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256())
        )
        (directory / filename).write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def exercise(directory: Path, mode: str) -> None:
    binding = PrimaryBinding(
        "fixture",
        1,
        "fixture-fence",
        HOST,
        os.environ["CEPHAS_TLS_ADDRESS"],
        5432,
        "cephas_t02_test",
        "fixture-secret",
        str(directory / "ca.pem"),
    )
    if any(name.startswith("PG") for name in os.environ):
        raise RuntimeError("unexpected ambient PG environment in TLS fixture")
    password = os.environ["CEPHAS_PG_LOOKUP_PASSWORD"]

    def lookup(target: PrimaryBinding, secret: str = password) -> FencedMembershipLookup:
        return FencedMembershipLookup(target, lambda: target, lambda _: secret)

    def deny(candidate: FencedMembershipLookup) -> None:
        try:
            candidate.read(SUBJECT, "ASSOCA", "1")
        except AuthenticationDenied:
            return
        raise AssertionError("unexpected TLS authorization")

    def raw_denial(target: PrimaryBinding, expected: str, sslmode: str = "verify-full") -> None:
        try:
            with psycopg.connect(
                host=target.hostname,
                hostaddr=target.address,
                port=target.port,
                dbname=target.database,
                user="cephas_membership",
                password=password,
                sslmode=sslmode,
                sslrootcert=target.ca_file,
                gssencmode="disable",
                channel_binding="require" if sslmode != "disable" else "disable",
                connect_timeout=5,
            ):
                raise AssertionError("unexpected raw connection")
        except psycopg.OperationalError as exc:
            if expected not in str(exc).lower():
                raise AssertionError("unexpected TLS rejection reason") from None

    def raw_positive() -> None:
        # Independent positive control distinguishes libpq transport from connector policy.
        try:
            with psycopg.connect(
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
            ) as connection:
                assert connection.pgconn.ssl_in_use
                assert connection.execute(
                    "SELECT current_database(), session_user, pg_is_in_recovery()"
                ).fetchone() == (binding.database, "cephas_membership", False)
        except psycopg.OperationalError as exc:
            # Never emit connection strings, passwords or unclassified driver messages.
            message = str(exc).lower()
            reasons = (
                "certificate verify failed",
                "does not match",
                "channel binding",
                "password authentication failed",
                "connection refused",
                "timeout",
                "rejects connection",
            )
            reason = next((item for item in reasons if item in message), "unclassified")
            raise AssertionError(f"raw TLS positive control failed: {reason}") from None
        print("Raw TLS positive control passed")

    if mode == "expired":
        raw_denial(binding, "certificate verify failed")
        deny(lookup(binding))
    elif mode == "no-binding":
        raw_denial(binding, "channel binding")
        deny(lookup(binding))
    elif mode == "valid":
        raw_positive()
        assert lookup(binding).read(SUBJECT, "ASSOCA", "1").generation == GEN
        wrong_host = replace(binding, hostname="wrong.fixture.test")
        raw_denial(wrong_host, "does not match")
        deny(lookup(wrong_host))
        wrong_ca = replace(binding, ca_file=str(directory / "wrong.pem"))
        raw_denial(wrong_ca, "certificate verify failed")
        deny(lookup(wrong_ca))
        raw_denial(binding, "rejects connection", sslmode="disable")
        deny(lookup(binding, "incorrect-fixture-secret"))
        stale = FencedMembershipLookup(
            binding, lambda: replace(binding, epoch=2), lambda _: password
        )
        deny(stale)
        assert lookup(binding).read(SUBJECT, "ASSOCA", "1").generation == GEN
    else:
        raise RuntimeError("unknown qualification mode")
    print(f"PG16 TLS fixture passed: {mode}")


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("CEPHAS_TLS_FIXTURE") != "1":
        raise RuntimeError("disposable CI only")
    folder = Path(sys.argv[2]).resolve()
    if sys.argv[1] == "generate":
        generate(folder)
    else:
        exercise(folder, sys.argv[1])
