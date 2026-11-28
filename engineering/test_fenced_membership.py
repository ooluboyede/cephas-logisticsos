"""Transport policy and authority-boundary tests; no live TLS handshake."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, patch
from uuid import UUID

import pytest
from psycopg.pq import TransactionStatus

from engineering.fenced_membership import FencedMembershipLookup, PrimaryBinding
from engineering.oidc_reference import AuthenticationDenied


@pytest.fixture
def binding(tmp_path: Path) -> PrimaryBinding:
    ca = tmp_path / "customer-ca.pem"
    ca.write_text("simulated customer trust root", encoding="ascii")
    return PrimaryBinding(
        "deployment-1",
        1,
        "fence-1",
        "db.example.test",
        "10.20.30.40",
        5432,
        "cephas_t02_test",
        "secret-v1",
        str(ca),
    )


def driver(binding: PrimaryBinding) -> MagicMock:
    conn = MagicMock()
    conn.autocommit = True
    conn.pgconn.ssl_in_use = True
    conn.info.server_version = 160016
    conn.info.transaction_status = TransactionStatus.IDLE
    conn.info.dbname = binding.database
    conn.info.user = "cephas_membership"
    context = (
        binding.database,
        "cephas_membership",
        "cephas_membership",
        False,
        "read committed",
        "on",
    )
    row = ("oidc-subject", "T1", "B1", UUID(int=1), 1, True)
    conn.execute.return_value.fetchmany.side_effect = [[context], [row]]
    return conn


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(
            lambda b: replace(b, hostname="db.example.test,other.example.test"), id="multi-host"
        ),
        pytest.param(lambda b: replace(b, hostname="127.0.0.1"), id="ip-hostname"),
        pytest.param(lambda b: replace(b, address="127.0.0.1"), id="loopback"),
        pytest.param(lambda b: replace(b, address="169.254.169.254"), id="link-local"),
        pytest.param(lambda b: replace(b, address="10.20.30.40,10.20.30.41"), id="multi-address"),
        pytest.param(lambda b: replace(b, epoch=True), id="boolean-epoch"),
        pytest.param(lambda b: replace(b, port=0), id="invalid-port"),
        pytest.param(lambda b: replace(b, fence_ref=""), id="empty-fence"),
        pytest.param(lambda b: replace(b, ca_file="relative.pem"), id="relative-ca"),
    ],
)
def test_invalid_configuration(
    binding: PrimaryBinding, mutate: Callable[[PrimaryBinding], PrimaryBinding]
) -> None:
    with pytest.raises(AuthenticationDenied):
        mutate(binding)


def test_transport_contract(binding: PrimaryBinding) -> None:
    conn = driver(binding)
    lookup = FencedMembershipLookup(binding, lambda: binding, lambda _: "fixture")
    with (
        patch.dict("os.environ", {}, clear=True),
        patch("engineering.fenced_membership.psycopg.connect", return_value=conn) as connect,
    ):
        result = lookup.read("oidc-subject", "T1", "B1")
    kwargs = connect.call_args.kwargs
    assert kwargs["sslmode"] == "verify-full"
    assert kwargs["sslrootcert"] == binding.ca_file
    assert kwargs["ssl_min_protocol_version"] == "TLSv1.2"
    assert kwargs["channel_binding"] == "require"
    assert kwargs["gssencmode"] == "disable"
    assert kwargs["host"] == binding.hostname and kwargs["hostaddr"] == binding.address
    assert kwargs["target_session_attrs"] == "read-write"
    assert kwargs["user"] == "cephas_membership"
    assert result.generation == UUID(int=1)
    conn.close.assert_called_once()


@pytest.mark.parametrize("change_at", [1, 2, 3, 4, 5])
def test_authority_change_denies(binding: PrimaryBinding, change_at: int) -> None:
    conn = driver(binding)
    count = 0

    def authority() -> PrimaryBinding:
        nonlocal count
        count += 1
        return replace(binding, epoch=2) if count >= change_at else binding

    lookup = FencedMembershipLookup(binding, authority, lambda _: "fixture")
    with (
        patch.dict("os.environ", {}, clear=True),
        patch("engineering.fenced_membership.psycopg.connect", return_value=conn) as connect,
        pytest.raises(AuthenticationDenied),
    ):
        lookup.read("oidc-subject", "T1", "B1")
    if change_at <= 3:
        connect.assert_not_called()
    else:
        conn.close.assert_called_once()


def test_ambient_config_denies(binding: PrimaryBinding) -> None:
    lookup = FencedMembershipLookup(binding, lambda: binding, lambda _: "fixture")
    with (
        patch.dict("os.environ", {"PGSERVICE": "unexpected"}, clear=True),
        patch("engineering.fenced_membership.psycopg.connect") as connect,
        pytest.raises(AuthenticationDenied),
    ):
        lookup.read("oidc-subject", "T1", "B1")
    connect.assert_not_called()


@pytest.mark.parametrize("tls", [False, True])
def test_unqualified_connection_denies(binding: PrimaryBinding, tls: bool) -> None:
    conn = driver(binding)
    conn.pgconn.ssl_in_use = tls
    if tls:
        conn.info.transaction_status = TransactionStatus.INTRANS
    lookup = FencedMembershipLookup(binding, lambda: binding, lambda _: "fixture")
    with (
        patch.dict("os.environ", {}, clear=True),
        patch("engineering.fenced_membership.psycopg.connect", return_value=conn),
        pytest.raises(AuthenticationDenied),
    ):
        lookup.read("oidc-subject", "T1", "B1")
    conn.close.assert_called_once()
