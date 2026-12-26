# cca-attestation

Python library and CLI that verifies attestation from Arm CCA realms: the
token's signature, the challenge, and the realm's initial measurement (RIM)
against a policy of approved realms.

It is developed and tested with OpenCCA, which signs its tokens with a sample
key. The [evidence format](docs/format.md#scope) describes which checks that
allows.

## Get started

**[Startup guide](docs/startup-guide.md)**: set it up and use the command line. No phone needed.

```python
claims = verify(token, challenge, Policy.load("policy.json"))
```

```bash
python -m cca_attestation add-realm policy.json evidence.json
```

## Docs

- [Approving a realm](docs/approving-a-realm.md), [evidence format](docs/format.md)
- [Code](docs/code.md)

Apache-2.0
