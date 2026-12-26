"""Command line interface. Run with this repository on PYTHONPATH:

    python -m cca_attestation show EVIDENCE
    python -m cca_attestation verify EVIDENCE --policy POLICY.json --challenge HEX
    python -m cca_attestation add-realm POLICY.json EVIDENCE [--name NAME] [--replace]

EVIDENCE is either a JSON evidence object ({"format": "cca-token", "token": ...})
or a file with the token itself."""

import argparse
import base64
import json
import sys
from pathlib import Path

from . import AttestationError, Policy, Realm, add_realm, read_claims, verify


def load_evidence(path: str) -> bytes:
    data = Path(path).read_bytes()
    if data.lstrip().startswith(b"{"):
        evidence = json.loads(data)
        if evidence.get("format") != "cca-token":
            raise SystemExit(f"unsupported evidence format: {evidence.get('format')!r}")
        return base64.b64decode(evidence["token"])
    return data


def claims_json(claims) -> dict:
    return {
        "challenge": claims.challenge.hex(),
        "rim": claims.rim.hex(),
        "rems": [rem.hex() for rem in claims.rems],
    }


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m cca_attestation")
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("show", help="print the claims without verifying anything")
    show.add_argument("evidence")
    check = commands.add_parser("verify", help="verify evidence against a policy")
    check.add_argument("evidence")
    check.add_argument("--policy", required=True, help="policy JSON")
    check.add_argument("--challenge", required=True, help="expected challenge, hex")
    approve = commands.add_parser("add-realm", help="approve the realm that made some evidence")
    approve.add_argument("policy")
    approve.add_argument("evidence")
    approve.add_argument("--name", default="private-model", help="label for the realm")
    approve.add_argument("--replace", action="store_true", help="remove older realms of the same name")
    args = parser.parse_args()

    token = load_evidence(args.evidence)
    try:
        if args.command == "add-realm":
            return approve_realm(args.policy, Realm(args.name, read_claims(token).rim), args.replace)
        if args.command == "show":
            claims = read_claims(token)
        else:
            claims = verify(token, bytes.fromhex(args.challenge), Policy.load(args.policy))
    except AttestationError as error:
        print(f"rejected: {error}", file=sys.stderr)
        return 1
    print(json.dumps(claims_json(claims), indent=2))
    return 0


def approve_realm(policy_path: str, realm: Realm, replace: bool) -> int:
    path = Path(policy_path)
    policy = json.loads(path.read_text())
    if not add_realm(policy, realm, replace):
        print(f"{realm.name} with this RIM is already approved")
        return 0
    path.write_text(json.dumps(policy, indent=2) + "\n")
    print(f"Approved {realm.name}, RIM {realm.rim.hex()[:16]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
