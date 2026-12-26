"""What evidence the verifier accepts."""

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Realm:
    """An approved realm. `rim` is the realm initial measurement: the RMM's hash of the
    kernel, initramfs, device tree and memory layout. `name` is only a label."""
    name: str
    rim: bytes

    def to_json(self) -> dict:
        return {"name": self.name, "rim": self.rim.hex()}

    @classmethod
    def from_json(cls, value: dict) -> "Realm":
        return cls(value["name"], bytes.fromhex(value["rim"]))


@dataclass(frozen=True)
class Policy:
    """`approved_realms` lists the realms; evidence must match one's RIM exactly.
    `trusted_realm_keys` holds the SHA-256 of each realm attestation key that may sign."""
    approved_realms: tuple[Realm, ...]
    trusted_realm_keys: frozenset[bytes]

    def __post_init__(self):
        if not self.approved_realms or not all(realm.rim for realm in self.approved_realms):
            raise ValueError("policy needs at least one approved realm with a RIM")
        if not self.trusted_realm_keys or any(len(key) != 32 for key in self.trusted_realm_keys):
            raise ValueError("policy needs at least one trusted realm key, as a SHA-256")

    @classmethod
    def from_json(cls, value: dict) -> "Policy":
        unknown = set(value) - {"approved_realms", "trusted_realm_keys"}
        if unknown:
            raise ValueError(f"unknown policy fields: {sorted(unknown)}")
        return cls(tuple(Realm.from_json(realm) for realm in value["approved_realms"]),
                   frozenset(bytes.fromhex(key) for key in value["trusted_realm_keys"]))

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls.from_json(json.loads(Path(path).read_text()))


def add_realm(policy: dict, realm: Realm, replace: bool = False) -> bool:
    """Adds a realm to a policy in JSON form. With `replace`, first removes the older realms
    of the same name. Returns False if the realm was already approved."""
    entry = realm.to_json()
    realms = policy.setdefault("approved_realms", [])
    if entry in realms:
        return False
    if replace:
        realms[:] = [r for r in realms if r["name"] != realm.name]
    realms.append(entry)
    Policy.from_json(policy)  # the result must still be a valid policy
    return True
