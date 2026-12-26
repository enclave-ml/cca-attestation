"""Parser for CCA attestation tokens, as the RMM specification 1.0 defines them.

    cca-token = #6.399({
        44234 => bytes,  ; platform token, a COSE_Sign1
        44241 => bytes,  ; realm token, a COSE_Sign1
    })

The realm token describes the realm and is signed by the realm attestation key. The
platform token's challenge is the hash of that key."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import cbor2

from .errors import AttestationError

PLATFORM_TOKEN = 44234
REALM_TOKEN = 44241

CHALLENGE = 10
PUBLIC_KEY = 44237
INITIAL_MEASUREMENT = 44238
EXTENSIBLE_MEASUREMENTS = 44239


@dataclass(frozen=True)
class Signed:
    """A COSE_Sign1, not verified."""
    protected: bytes
    payload: bytes
    signature: bytes


@dataclass(frozen=True)
class Token:
    challenge: bytes
    rim: bytes
    rems: tuple[bytes, ...]
    public_key: bytes  # the realm attestation key, as a COSE_Key
    platform_challenge: bytes
    realm: Signed


def parse(data: bytes) -> Token:
    """Reads the claims of both tokens. Raises AttestationError if one is missing or malformed."""
    tokens = _map(data, "token")
    realm = _sign1(_claim(tokens, REALM_TOKEN, bytes, "realm token"), "realm token")
    platform = _sign1(_claim(tokens, PLATFORM_TOKEN, bytes, "platform token"), "platform token")

    claims = _map(realm.payload, "realm token claims")
    rems = _claim(claims, EXTENSIBLE_MEASUREMENTS, Sequence, "REMs")
    if not all(isinstance(rem, bytes) for rem in rems):
        raise AttestationError("malformed token: REMs are not byte strings")
    return Token(
        challenge=_claim(claims, CHALLENGE, bytes, "challenge"),
        rim=_claim(claims, INITIAL_MEASUREMENT, bytes, "RIM"),
        rems=tuple(rems),
        public_key=_claim(claims, PUBLIC_KEY, bytes, "realm key"),
        platform_challenge=_claim(_map(platform.payload, "platform token claims"), CHALLENGE, bytes,
                                  "platform challenge"),
        realm=realm,
    )


def decode(data: bytes, field: str):
    """One CBOR item, without its tag."""
    try:
        value = cbor2.loads(data)
    except (cbor2.CBORDecodeError, ValueError, TypeError, RecursionError):
        raise AttestationError(f"malformed token: {field} is not valid CBOR")
    return value.value if isinstance(value, cbor2.CBORTag) else value


def _map(data: bytes, field: str) -> Mapping:
    value = decode(data, field)
    if not isinstance(value, Mapping):
        raise AttestationError(f"malformed token: {field} is not a map")
    return value


def _claim(claims: Mapping, label: int, kind: type, field: str):
    value = claims.get(label)
    if not isinstance(value, kind):
        raise AttestationError(f"malformed token: missing {field}")
    return value


def _sign1(data: bytes, field: str) -> Signed:
    message = decode(data, field)
    if not isinstance(message, Sequence) or len(message) != 4:
        raise AttestationError(f"malformed token: {field} is not a COSE_Sign1")
    protected, _, payload, signature = message
    if not all(isinstance(part, bytes) for part in (protected, payload, signature)):
        raise AttestationError(f"malformed token: {field} is not a COSE_Sign1")
    return Signed(protected, payload, signature)
