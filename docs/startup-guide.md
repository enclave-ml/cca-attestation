# Startup guide

Use the command line to approve realms and check evidence. No phone is needed.
Run every command from the repository root.

## Set up once

You need Python 3.10 or later. The code is the `cca_attestation/` folder; there
is nothing to install except its two dependencies:

```bash
pip install -r requirements.txt
```

## Use it

Show what some evidence claims, without judging it:

```bash
python -m cca_attestation show evidence.json
```

Add the realm that made some evidence to a policy:

```bash
python -m cca_attestation add-realm policy.json evidence.json
```

With only its RIM, use `--rim <hex>` instead of the evidence.

Verify evidence against a policy:

```bash
python -m cca_attestation verify evidence.json --policy policy.json --challenge <hex>
```

To record real evidence from a phone, use `tools/realm.py attest` in
attested-model-delivery-cca, or run its delivery server with
`DELIVERY_SAVE_EVIDENCE` set.

From another project, add this repository as a submodule and put its folder on
`PYTHONPATH`, as attested-model-delivery-cca does.

## Tests

```bash
pip install pytest
python -m pytest
python -m examples.verify_sample
```

The sample verifies evidence made up on the spot, so it shows the checks
without a device.
