# Evidence format

The RMM returns a CCA attestation token. In a Linux realm the kernel gives it
to programs through configfs (`/sys/kernel/config/tsm/report`). It holds two
signed tokens. The verifier checks these parts of them:

![The claims in a CCA token, and what each is checked against](images/token.svg)

```text
cca-token = #6.399({
    44234 => bytes,   ; platform token, a COSE_Sign1
    44241 => bytes,   ; realm token, a COSE_Sign1
})
```

These are the claims this library reads. Others are ignored:

| Token | Label | Claim |
| --- | --- | --- |
| Realm | `10` | Challenge, 64 bytes. A shorter one is padded with zeros |
| Realm | `44237` | Realm attestation key, a P-384 COSE_Key |
| Realm | `44238` | Realm initial measurement (RIM) |
| Realm | `44239` | Realm extensible measurements (REMs) |
| Platform | `10` | SHA-256 of the realm attestation key's uncompressed point |

The realm token is signed with ES384. All REMs must be zero: the realm can
extend them while it runs, and an approved payload never does.

## Scope

- **Platform token.** OpenCCA returns a fixed sample token. The verifier checks
  its link to the realm key, and not its signature.
- **Realm key.** OpenCCA signs with a sample key that is part of its source
  code. The policy lists that key directly. A valid token therefore shows that
  the format and the checks are correct, and does not identify a device.
- **CCA hardware.** There, the verifier would also check the platform token's
  signature against the manufacturer's key, and its measurements against known
  firmware.

## As JSON

When evidence travels as JSON, it uses the format from the model delivery
protocol:

```json
{"format": "cca-token", "token": "<base64>"}
```

The CLI reads this, or a file with the token itself.
