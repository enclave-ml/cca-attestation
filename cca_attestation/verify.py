"""Verifies CCA realm attestation evidence."""

from dataclasses import dataclass

from . import signature
from .errors import AttestationError
from .policy import Policy
from .token import parse

# A realm's challenge is 64 bytes. Shorter ones are padded with zeros.
CHALLENGE_BYTES = 64


@dataclass(frozen=True)
class Claims:
    """What verified evidence says about the realm."""
    challenge: bytes
    rim: bytes
    rems: tuple[bytes, ...]


def read_claims(data: bytes) -> Claims:
    """Parses the claims WITHOUT verifying anything. Use it to inspect evidence, for
    example to read the RIM of a new realm before approving it."""
    token = parse(data)
    return Claims(token.challenge, token.rim, token.rems)


def verify(data: bytes, challenge: bytes, policy: Policy) -> Claims:
    """Verifies a CCA token from a realm's kernel.

    Checks that a trusted key signed it, that it attests exactly `challenge`, and that
    the realm satisfies `policy`. Returns the claims or raises AttestationError naming
    the failed check."""
    token = parse(data)
    signature.check(token, policy.trusted_realm_keys)

    if token.challenge != challenge.ljust(CHALLENGE_BYTES, b"\0"):
        raise AttestationError("evidence does not attest the expected challenge")
    if token.rim not in {realm.rim for realm in policy.approved_realms}:
        raise AttestationError(f"RIM does not match an approved realm: {token.rim.hex()}")
    # The payload never extends a REM, so any value means that other code ran in the realm.
    if any(any(rem) for rem in token.rems):
        raise AttestationError("realm extended its measurements after it started")
    return Claims(token.challenge, token.rim, token.rems)
