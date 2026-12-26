"""Synthetic CCA-shaped evidence for tests and examples.

It has the structure of a real token but is signed by a key anyone can compute, so it
proves nothing about any device."""

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .policy import Realm
from .signature import ES384, key_hash
from .token import (CHALLENGE, EXTENSIBLE_MEASUREMENTS, INITIAL_MEASUREMENT, PLATFORM_TOKEN, PUBLIC_KEY,
                    REALM_TOKEN)

SAMPLE_REALM = Realm("private-model", b"\x11" * 32)
SAMPLE_KEY = ec.derive_private_key(0x5A, ec.SECP384R1())
NO_REMS = (bytes(32),) * 4


def cose_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    point = key.public_key().public_numbers()
    return cbor2.dumps({1: 2, -1: 2, -2: point.x.to_bytes(48, "big"), -3: point.y.to_bytes(48, "big")})


def sign1(claims: dict, key: ec.EllipticCurvePrivateKey, algorithm: int = ES384) -> bytes:
    """A tagged COSE_Sign1 over `claims`, signed with ES384 whatever `algorithm` it names."""
    protected, payload = cbor2.dumps({1: algorithm}), cbor2.dumps(claims)
    message = cbor2.dumps(["Signature1", protected, b"", payload])
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA384())))
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, r.to_bytes(48, "big") + s.to_bytes(48, "big")]))


def realm_claims(challenge: bytes, realm: Realm = SAMPLE_REALM, rems: tuple[bytes, ...] = NO_REMS,
                 key: ec.EllipticCurvePrivateKey = SAMPLE_KEY) -> dict:
    return {
        CHALLENGE: challenge.ljust(64, b"\0"),
        INITIAL_MEASUREMENT: realm.rim,
        EXTENSIBLE_MEASUREMENTS: list(rems),
        PUBLIC_KEY: cose_key(key),
    }


def sample_token(claims: dict, key: ec.EllipticCurvePrivateKey = SAMPLE_KEY, algorithm: int = ES384,
                 platform_challenge: bytes | None = None) -> bytes:
    """A CCA token with these realm claims, signed by `key`. The platform token names
    `key` unless `platform_challenge` says otherwise."""
    if platform_challenge is None:
        platform_challenge = key_hash(key.public_key())
    return cbor2.dumps(cbor2.CBORTag(399, {
        PLATFORM_TOKEN: sign1({CHALLENGE: platform_challenge}, ec.generate_private_key(ec.SECP384R1())),
        REALM_TOKEN: sign1(claims, key, algorithm),
    }))
