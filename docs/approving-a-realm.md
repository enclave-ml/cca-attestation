# Approving a realm

The policy lists the realms the verifier accepts, each by its realm initial
measurement (RIM). Every change to the realm gives a new RIM, so it is
rejected until you approve it.

## From a rejection

When `verify` rejects a realm only because it is not approved, the error ends
with its RIM. Approve that RIM:

```bash
python -m cca_attestation add-realm policy.json --rim <hex>
```

The signature and the challenge were already checked, so the RIM comes from a
token signed with a trusted key.

## From evidence

1. Start the realm and save one evidence object from it.
2. Look at it: `python -m cca_attestation show evidence.json` prints its RIM.
3. Approve it:

   ```bash
   python -m cca_attestation add-realm policy.json evidence.json
   ```

`show` and `add-realm` read the evidence without verifying it.

## Both ways

`--name` sets the realm's label (default `private-model`). `--replace` also
removes older realms of the same name.

The RIM is taken from the realm's first run, because this library does not
compute it from the realm's files.

## What changes the RIM

The RMM measures the realm while the host builds it:

- the guest kernel and the initramfs, with everything in it;
- the device tree, which holds the kernel's command line;
- the memory size, the number of CPUs, and the realm's other settings.

Starting the same files again with the same settings gives the same RIM.

## Policy fields

| Field | Meaning |
| --- | --- |
| `approved_realms` | The realms to accept: `name`, a label, and `rim`, in hex |
| `trusted_realm_keys` | SHA-256 of each realm attestation key that may sign, over its uncompressed P-384 point |

OpenCCA's sample key is
`b5973cb68baa9fc55558786b7ec67f69e40df5ba5aa921cd0c27f40587a011ea`.
