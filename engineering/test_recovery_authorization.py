"""Synthetic admission tests; no process, database or network authority."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering.recovery_authorization import (
    AdmissionController,
    Authorization,
    AuthorizationDenied,
)
from engineering.test_recovery_evidence import REQUEST, uid


def fixture() -> tuple[Ed25519PrivateKey, AdmissionController, Authorization]:
    key = Ed25519PrivateKey.generate()
    auth = Authorization(REQUEST, uid(90), uid(91), 100, 150)
    controller = AdmissionController(
        auth.issuer, REQUEST.controller, key.public_key().public_bytes_raw(), clock=lambda: 120
    )
    return key, controller, auth


def test_valid_and_replay() -> None:
    key, controller, auth = fixture()
    sig = key.sign(auth.signing_bytes())
    controller.admit(auth, sig, REQUEST)
    with pytest.raises(AuthorizationDenied):
        controller.admit(auth, sig, REQUEST)
    renewed = replace(auth, nonce=uid(92))
    with pytest.raises(AuthorizationDenied):
        controller.admit(renewed, key.sign(renewed.signing_bytes()), REQUEST)


@pytest.mark.parametrize(
    "field", ["tenant", "unit", "operation", "pid", "incarnation", "lifetime_ref"]
)
def test_target_substitution(field: str) -> None:
    key, controller, auth = fixture()
    if field == "pid":
        target = replace(REQUEST.target, pid=1235)
    elif field == "incarnation":
        target = replace(REQUEST.target, incarnation=uid(95))
    elif field == "lifetime_ref":
        target = replace(REQUEST.target, lifetime_ref=uid(95))
    elif field == "tenant":
        target = replace(REQUEST.target, tenant="B")
    elif field == "unit":
        target = replace(REQUEST.target, unit="B")
    elif field == "operation":
        target = replace(REQUEST.target, operation="B")
    else:
        raise AssertionError(f"Unexpected substitution field: {field}")
    altered = replace(REQUEST, target=target)
    with pytest.raises(AuthorizationDenied):
        controller.admit(auth, key.sign(auth.signing_bytes()), altered)


def test_signature_and_issuer() -> None:
    key, controller, auth = fixture()
    wrong = Ed25519PrivateKey.generate()
    with pytest.raises(AuthorizationDenied):
        controller.admit(auth, wrong.sign(auth.signing_bytes()), REQUEST)
    altered = replace(auth, nonce=uid(95))
    with pytest.raises(AuthorizationDenied):
        controller.admit(altered, key.sign(auth.signing_bytes()), REQUEST)
    altered = replace(auth, issuer=uid(96))
    with pytest.raises(AuthorizationDenied):
        controller.admit(altered, key.sign(altered.signing_bytes()), REQUEST)
    controller.admit(auth, key.sign(auth.signing_bytes()), REQUEST)


@pytest.mark.parametrize("start,end", [(60, 120), (121, 150), (100, 161), (100, 100)])
def test_time_window(start: int, end: int) -> None:
    key, controller, auth = fixture()
    altered = replace(auth, issued_at=start, expires_at=end)
    with pytest.raises(AuthorizationDenied):
        controller.admit(altered, key.sign(altered.signing_bytes()), REQUEST)


def test_concurrent_replay() -> None:
    key, controller, auth = fixture()
    sig = key.sign(auth.signing_bytes())

    def attempt(_: int) -> bool:
        try:
            controller.admit(auth, sig, REQUEST)
        except AuthorizationDenied:
            return False
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(attempt, range(32))) == 1


def test_epoch_and_controller_substitution() -> None:
    key, controller, auth = fixture()
    changed_primary = replace(REQUEST.target.primary, epoch=8)
    changed_target = replace(REQUEST.target, primary=changed_primary)
    for changed in (
        replace(REQUEST, target=changed_target),
        replace(REQUEST, controller=uid(97)),
        replace(REQUEST, observer=uid(98)),
        replace(REQUEST, sequence=11),
    ):
        altered = replace(auth, request=changed)
        with pytest.raises(AuthorizationDenied):
            controller.admit(altered, key.sign(altered.signing_bytes()), REQUEST)


def test_capacity_and_clock_rollback() -> None:
    key, _, auth = fixture()
    clock = [120.0]
    controller = AdmissionController(
        auth.issuer,
        REQUEST.controller,
        key.public_key().public_bytes_raw(),
        clock=lambda: clock[0],
        capacity=1,
    )
    controller.admit(auth, key.sign(auth.signing_bytes()), REQUEST)
    request = replace(REQUEST, recovery_id=uid(100), attempt_id=uid(101))
    second = replace(auth, request=request, nonce=uid(102))
    signature = key.sign(second.signing_bytes())
    clock[0] = 119.0
    with pytest.raises(AuthorizationDenied, match="clock"):
        controller.admit(second, signature, request)
    clock[0] = 121.0
    with pytest.raises(AuthorizationDenied, match="capacity"):
        controller.admit(second, signature, request)


def test_malformed_signature_and_independent_issuer() -> None:
    key, controller, auth = fixture()
    with pytest.raises(AuthorizationDenied):
        controller.admit(auth, b"short", REQUEST)
    altered = replace(auth, issuer=REQUEST.controller)
    with pytest.raises(AuthorizationDenied):
        altered.signing_bytes()
    controller.admit(auth, key.sign(auth.signing_bytes()), REQUEST)
