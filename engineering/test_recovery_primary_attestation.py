"""Adversarial synthetic checks; no actual database or signaling authority."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering.recovery_authorization import Authorization, AuthorizationDenied
from engineering.recovery_primary_attestation import PrimaryAttestation, PrimaryAttestationCheck
from engineering.test_recovery_evidence import PRIMARY, REQUEST, uid


def fixture() -> tuple[
    PrimaryAttestationCheck, Authorization, Ed25519PrivateKey, Ed25519PrivateKey, PrimaryAttestation
]:
    issuer = Ed25519PrivateKey.generate()
    witness = Ed25519PrivateKey.generate()
    auth = Authorization(REQUEST, uid(90), uid(91), 95, 150)
    check = PrimaryAttestationCheck(
        REQUEST,
        auth.issuer,
        issuer.public_key().public_bytes_raw(),
        uid(92),
        witness.public_key().public_bytes_raw(),
        clock=lambda: 100.0,
    )
    attestation = PrimaryAttestation(
        PRIMARY, uid(92), check.challenge, sha256(auth.signing_bytes()).digest(), 100, 110
    )
    return check, auth, issuer, witness, attestation


def test_exact_evidence_one_shot() -> None:
    check, auth, issuer, witness, attestation = fixture()
    sig = issuer.sign(auth.signing_bytes())
    proof = witness.sign(attestation.signing_bytes())
    check.check(auth, sig, attestation, proof, PRIMARY)
    with pytest.raises(AuthorizationDenied, match="consumed"):
        check.check(auth, sig, attestation, proof, PRIMARY)


@pytest.mark.parametrize(
    "case",
    ["epoch", "primary", "deployment", "witness", "challenge", "digest", "future", "expired"],
)
def test_signed_mismatch(case: str) -> None:
    check, auth, issuer, witness, attestation = fixture()
    changes = {
        "epoch": replace(attestation, primary=replace(PRIMARY, epoch=8)),
        "primary": replace(attestation, primary=replace(PRIMARY, primary=uid(93))),
        "deployment": replace(attestation, primary=replace(PRIMARY, deployment=uid(93))),
        "witness": replace(attestation, witness=uid(93)),
        "challenge": replace(attestation, challenge=uid(93)),
        "digest": replace(attestation, authorization_digest=bytes(32)),
        "future": replace(attestation, issued_at=101, expires_at=110),
        "expired": replace(attestation, issued_at=90, expires_at=100),
    }
    altered = changes[case]
    with pytest.raises(AuthorizationDenied):
        check.check(
            auth,
            issuer.sign(auth.signing_bytes()),
            altered,
            witness.sign(altered.signing_bytes()),
            PRIMARY,
        )
    with pytest.raises(AuthorizationDenied, match="consumed"):
        check.check(
            auth,
            issuer.sign(auth.signing_bytes()),
            attestation,
            witness.sign(attestation.signing_bytes()),
            PRIMARY,
        )


@pytest.mark.parametrize("case", ["issuer", "witness", "stale_primary", "changed_request", "nonce"])
def test_independent_evidence(case: str) -> None:
    check, auth, issuer, witness, attestation = fixture()
    proof = witness.sign(attestation.signing_bytes())
    primary = PRIMARY
    if case == "issuer":
        issuer = Ed25519PrivateKey.generate()
    elif case == "witness":
        proof = issuer.sign(attestation.signing_bytes())
    elif case == "stale_primary":
        primary = replace(PRIMARY, epoch=8)
    elif case == "changed_request":
        auth = replace(auth, request=replace(REQUEST, attempt_id=uid(93)))
    else:
        auth = replace(auth, nonce=uid(93))
    with pytest.raises(AuthorizationDenied):
        check.check(auth, issuer.sign(auth.signing_bytes()), attestation, proof, primary)


def test_same_key_and_witness_identity_denied() -> None:
    key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(AuthorizationDenied):
        PrimaryAttestationCheck(REQUEST, uid(90), key, uid(92), key)
    for actor in (uid(90), REQUEST.controller, REQUEST.observer):
        with pytest.raises(AuthorizationDenied):
            PrimaryAttestationCheck(REQUEST, uid(90), key, actor, other)


def test_concurrent_challenge_consumption() -> None:
    check, auth, issuer, witness, attestation = fixture()
    sig = issuer.sign(auth.signing_bytes())
    proof = witness.sign(attestation.signing_bytes())

    def attempt(_: int) -> bool:
        try:
            check.check(auth, sig, attestation, proof, PRIMARY)
        except AuthorizationDenied:
            return False
        return True

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(attempt, range(16))) == 1


@pytest.mark.parametrize("now", [99.0, 111.0, float("nan"), float("inf")])
def test_invalid_clock(now: float) -> None:
    _, auth, issuer, witness, attestation = fixture()
    times = iter((100.0, now))
    check = PrimaryAttestationCheck(
        REQUEST,
        auth.issuer,
        issuer.public_key().public_bytes_raw(),
        attestation.witness,
        witness.public_key().public_bytes_raw(),
        clock=lambda: next(times),
    )
    evidence = replace(attestation, challenge=check.challenge)
    with pytest.raises(AuthorizationDenied, match="clock"):
        check.check(
            auth,
            issuer.sign(auth.signing_bytes()),
            evidence,
            witness.sign(evidence.signing_bytes()),
            PRIMARY,
        )


def test_challenge_cannot_transfer_to_reconstructed_checker() -> None:
    _, auth, issuer, witness, attestation = fixture()
    check = PrimaryAttestationCheck(
        REQUEST,
        auth.issuer,
        issuer.public_key().public_bytes_raw(),
        attestation.witness,
        witness.public_key().public_bytes_raw(),
        clock=lambda: 100.0,
    )
    with pytest.raises(AuthorizationDenied):
        check.check(
            auth,
            issuer.sign(auth.signing_bytes()),
            attestation,
            witness.sign(attestation.signing_bytes()),
            PRIMARY,
        )
