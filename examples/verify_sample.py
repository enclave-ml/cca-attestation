"""Verifies synthetic evidence against examples/policy.json. No device needed:

    python -m examples.verify_sample

The token is generated here, so it shows the checks, not a real device."""

import hashlib
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cca_attestation import AttestationError, Policy, verify
from cca_attestation.testing import realm_claims, sample_token

policy = Policy.load(Path(__file__).with_name("policy.json"))

# Server: a fresh nonce. Realm: a fresh key, and evidence over SHA-256(nonce || key).
nonce = secrets.token_bytes(32)
realm_key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
challenge = hashlib.sha256(nonce + realm_key).digest()
token = sample_token(realm_claims(challenge))

claims = verify(token, challenge, policy)
print(f"accepted: RIM {claims.rim.hex()[:16]}...")

try:
    verify(token, hashlib.sha256(b"replayed").digest(), policy)
except AttestationError as error:
    print(f"rejected as expected: {error}")
