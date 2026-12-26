# How the code is organised

The package is `cca_attestation/`. To use it, copy it or add this repository
as a submodule, and put the repository on `PYTHONPATH`.

| Module | Does |
| --- | --- |
| `verify.py` | `verify()`: runs every check in order and returns the claims. `read_claims()` reads them without checking |
| `signature.py` | Who signed: the trusted realm key, the platform token's link to it, and the realm token's signature |
| `token.py` | CBOR and COSE parser for the CCA token |
| `policy.py` | `Policy` (which realms and keys to accept) and `add_realm()` for policy files |
| `__main__.py` | The command line, `python -m cca_attestation` |
| `testing.py` | Builds synthetic tokens for tests and examples |
| `errors.py` | `AttestationError`, raised by every failed check |

`verify()` checks in this order: the token's encoding, the realm key, the
platform token's link to it, the signature, the challenge, the RIM, then the
REMs. It stops at the first failure and the error names it.
