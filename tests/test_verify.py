"""Tests for verify() against synthetic tokens."""

import json

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from cca_attestation import AttestationError, Policy, Realm, add_realm, read_claims, verify
from cca_attestation.signature import key_hash
from cca_attestation.testing import NO_REMS, SAMPLE_KEY, SAMPLE_REALM, realm_claims, sample_token
from cca_attestation.token import INITIAL_MEASUREMENT, PLATFORM_TOKEN, PUBLIC_KEY, REALM_TOKEN

CHALLENGE = b"\x07" * 32
TRUSTED_KEY = key_hash(SAMPLE_KEY.public_key())
POLICY = Policy(approved_realms=(SAMPLE_REALM,), trusted_realm_keys=frozenset({TRUSTED_KEY}))


def test_accepts_valid_evidence():
    claims = verify(sample_token(realm_claims(CHALLENGE)), CHALLENGE, POLICY)
    assert claims.challenge == CHALLENGE + bytes(32)
    assert claims.rim == SAMPLE_REALM.rim
    assert claims.rems == NO_REMS


def test_rejects_other_challenge():
    with pytest.raises(AttestationError, match="challenge"):
        verify(sample_token(realm_claims(b"\x08" * 32)), CHALLENGE, POLICY)


def test_rejects_untrusted_key():
    other = ec.generate_private_key(ec.SECP384R1())
    with pytest.raises(AttestationError, match="key is not trusted"):
        verify(sample_token(realm_claims(CHALLENGE, key=other), other), CHALLENGE, POLICY)


def test_rejects_forged_signature():
    # Names the trusted key, but another one signed it.
    other = ec.generate_private_key(ec.SECP384R1())
    token = sample_token(realm_claims(CHALLENGE), other, platform_challenge=TRUSTED_KEY)
    with pytest.raises(AttestationError, match="invalid signature"):
        verify(token, CHALLENGE, POLICY)


def test_rejects_changed_claims():
    token = sample_token(realm_claims(b"\x08" * 32)).replace(b"\x08" * 32, CHALLENGE)
    with pytest.raises(AttestationError, match="invalid signature"):
        verify(token, CHALLENGE, POLICY)


def test_rejects_platform_token_for_another_key():
    token = sample_token(realm_claims(CHALLENGE), platform_challenge=bytes(32))
    with pytest.raises(AttestationError, match="another realm key"):
        verify(token, CHALLENGE, POLICY)


def test_rejects_other_algorithm():
    with pytest.raises(AttestationError, match="ES384"):
        verify(sample_token(realm_claims(CHALLENGE), algorithm=-7), CHALLENGE, POLICY)


def test_rejects_unapproved_realm():
    other = Realm("private-model", b"\x22" * 32)
    with pytest.raises(AttestationError, match="approved"):
        verify(sample_token(realm_claims(CHALLENGE, other)), CHALLENGE, POLICY)


def test_rejects_extended_measurements():
    rems = (b"\x33" * 32,) + NO_REMS[1:]
    with pytest.raises(AttestationError, match="extended"):
        verify(sample_token(realm_claims(CHALLENGE, rems=rems)), CHALLENGE, POLICY)


@pytest.mark.parametrize("claims, message", [
    ({INITIAL_MEASUREMENT: None}, "missing RIM"),
    ({INITIAL_MEASUREMENT: "text"}, "missing RIM"),
    ({PUBLIC_KEY: b""}, "realm key is not valid CBOR"),
    ({PUBLIC_KEY: cbor2.dumps({1: 2})}, "not a P-384 key"),
    ({PUBLIC_KEY: cbor2.dumps({-2: b"\1" * 48, -3: b"\1" * 48})}, "not a P-384 key"),
])
def test_rejects_malformed_claims(claims, message):
    with pytest.raises(AttestationError, match=message):
        verify(sample_token(realm_claims(CHALLENGE) | claims), CHALLENGE, POLICY)


@pytest.mark.parametrize("data, message", [
    (b"", "not valid CBOR"),
    (cbor2.dumps(1), "not a map"),
    (cbor2.dumps({}), "missing realm token"),
    (cbor2.dumps({REALM_TOKEN: cbor2.dumps([1, 2]), PLATFORM_TOKEN: b""}), "not a COSE_Sign1"),
])
def test_rejects_malformed_token(data, message):
    with pytest.raises(AttestationError, match=message):
        verify(data, CHALLENGE, POLICY)


def test_read_claims_does_not_verify():
    other = ec.generate_private_key(ec.SECP384R1())
    claims = read_claims(sample_token(realm_claims(b"\x09" * 64), other))
    assert (claims.challenge, claims.rim) == (b"\x09" * 64, SAMPLE_REALM.rim)


def test_policy_from_json(tmp_path):
    value = {"approved_realms": [SAMPLE_REALM.to_json()], "trusted_realm_keys": [TRUSTED_KEY.hex()]}
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(value))
    assert Policy.load(path) == POLICY
    with pytest.raises(ValueError, match="unknown"):
        Policy.from_json(value | {"typo": 1})
    with pytest.raises(ValueError, match="approved realm"):
        Policy.from_json(value | {"approved_realms": []})
    with pytest.raises(ValueError, match="trusted realm key"):
        Policy.from_json(value | {"trusted_realm_keys": ["00"]})


def test_add_realm():
    policy = {"approved_realms": [], "trusted_realm_keys": [TRUSTED_KEY.hex()]}
    assert add_realm(policy, SAMPLE_REALM)
    assert not add_realm(policy, SAMPLE_REALM)
    newer = Realm(SAMPLE_REALM.name, b"\x22" * 32)
    assert add_realm(policy, newer)
    assert Policy.from_json(policy).approved_realms == (SAMPLE_REALM, newer)
    newest = Realm(SAMPLE_REALM.name, b"\x33" * 32)
    assert add_realm(policy, newest, replace=True)
    assert Policy.from_json(policy).approved_realms == (newest,)
