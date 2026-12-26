"""Verifier for Arm CCA realm attestation."""

from .errors import AttestationError
from .policy import Policy, Realm, add_realm
from .verify import Claims, read_claims, verify

__all__ = ["AttestationError", "Claims", "Policy", "Realm", "add_realm", "read_claims", "verify"]
__version__ = "0.1.0"
