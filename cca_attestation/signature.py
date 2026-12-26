"""Realm token signature checks."""

import hashlib
from collections.abc import Mapping

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .errors import AttestationError
from .token import Token, decode

ES384 = -35


def key_hash(key: ec.EllipticCurvePublicKey) -> bytes:
    """SHA-256 of the key's uncompressed point. This is how a platform token names the key."""
    return hashlib.sha256(key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)).digest()


def check(token: Token, trusted_keys: frozenset[bytes]) -> None:
    """Checks that a trusted realm attestation key signed the realm token, and that the
    platform token names the same key.

    The platform token's own signature is not checked: OpenCCA signs it with a public
    sample key, so it would prove nothing."""
    key = _load_key(token.public_key)
    if key_hash(key) not in trusted_keys:
        raise AttestationError("realm key is not trusted")
    if token.platform_challenge != key_hash(key):
        raise AttestationError("platform token belongs to another realm key")

    header = decode(token.realm.protected, "realm token header")
    signature = token.realm.signature
    if not isinstance(header, Mapping) or header.get(1) != ES384 or len(signature) != 96:
        raise AttestationError("realm token is not signed with ES384")
    r, s = int.from_bytes(signature[:48], "big"), int.from_bytes(signature[48:], "big")
    message = cbor2.dumps(["Signature1", token.realm.protected, b"", token.realm.payload])
    try:
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        raise AttestationError("realm token has an invalid signature")


def _load_key(encoded: bytes) -> ec.EllipticCurvePublicKey:
    key = decode(encoded, "realm key")
    try:
        x, y = int.from_bytes(key[-2], "big"), int.from_bytes(key[-3], "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP384R1()).public_key()
    except (KeyError, IndexError, TypeError, ValueError):
        raise AttestationError("realm key is not a P-384 key")
