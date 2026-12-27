"""Tests for the cca-attestation command."""

import base64
import json
import subprocess
import sys

from cca_attestation import Realm
from cca_attestation.signature import key_hash
from cca_attestation.testing import SAMPLE_KEY, SAMPLE_REALM, realm_claims, sample_token

CHALLENGE = b"\x07" * 32


def run(*args):
    return subprocess.run([sys.executable, "-m", "cca_attestation", *args], capture_output=True, text=True)


def write_inputs(tmp_path, token, realms=(SAMPLE_REALM,)):
    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps({"format": "cca-token", "token": base64.b64encode(token).decode()}))
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"approved_realms": [realm.to_json() for realm in realms],
                                  "trusted_realm_keys": [key_hash(SAMPLE_KEY.public_key()).hex()]}))
    return evidence, policy


def test_show_prints_the_rim(tmp_path):
    evidence, _ = write_inputs(tmp_path, sample_token(realm_claims(CHALLENGE)))
    result = run("show", str(evidence))
    assert result.returncode == 0
    assert json.loads(result.stdout)["rim"] == SAMPLE_REALM.rim.hex()


def test_reads_a_token_file(tmp_path):
    path = tmp_path / "token.cbor"
    path.write_bytes(sample_token(realm_claims(CHALLENGE)))
    assert run("show", str(path)).returncode == 0


def test_verify_accepts_and_rejects(tmp_path):
    evidence, policy = write_inputs(tmp_path, sample_token(realm_claims(CHALLENGE)))
    ok = run("verify", str(evidence), "--policy", str(policy), "--challenge", CHALLENGE.hex())
    assert ok.returncode == 0, ok.stderr
    bad = run("verify", str(evidence), "--policy", str(policy), "--challenge", "00" * 32)
    assert bad.returncode == 1
    assert "rejected: evidence does not attest the expected challenge" in bad.stderr


def test_add_realm_approves_the_evidence(tmp_path):
    evidence, policy = write_inputs(tmp_path, sample_token(realm_claims(CHALLENGE)), realms=())
    added = run("add-realm", str(policy), str(evidence))
    assert added.returncode == 0, added.stderr
    assert "Approved private-model" in added.stdout
    assert "already approved" in run("add-realm", str(policy), str(evidence)).stdout
    assert run("verify", str(evidence), "--policy", str(policy), "--challenge", CHALLENGE.hex()).returncode == 0


def test_add_realm_approves_a_rim(tmp_path):
    evidence, policy = write_inputs(tmp_path, sample_token(realm_claims(CHALLENGE)),
                                    realms=[Realm("other", b"\x01" * 32)])
    check = ("verify", str(evidence), "--policy", str(policy), "--challenge", CHALLENGE.hex())
    # A rejected realm's RIM is in the error, to approve it from there.
    rim = run(*check).stderr.split()[-1]
    added = run("add-realm", str(policy), "--rim", rim)
    assert added.returncode == 0, added.stderr
    assert run(*check).returncode == 0


def test_add_realm_needs_evidence_or_a_whole_rim(tmp_path):
    evidence, policy = write_inputs(tmp_path, sample_token(realm_claims(CHALLENGE)))
    rim = SAMPLE_REALM.rim.hex()
    for args in [(), (str(evidence), "--rim", rim), ("--rim", rim[:16]), ("--rim", "text")]:
        assert run("add-realm", str(policy), *args).returncode == 2
