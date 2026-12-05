TPM plugin for age clients
==========================

`age-plugin-tpm` is a plugin for [age](https://age-encryption.org/v1) clients
like [`age`](https://age-encryption.org) and [`rage`](https://str4d.xyz/rage),
which enables files to be encrypted to age identities sealed by the TPM.

# Features

* Post-quantum hybrid keys (`ML-KEM-768 + P-256`, `age1tagpq1...` / `mlkem768p256tagv2`, default since `--pq=true`)
* Classic P-256 keys (`age1tag1...`, `p256tagv2` & legacy `p256tag` decryption compatibility)
* P-256 ECDH key generated and kept inside the TPM; ML-KEM-768 seed sealed to the same TPM SRK & PIN
* Identity-as-recipient support (`age -e -i age-identity.txt`) with `postquantum` label
* PIN support (authorized via salted HMAC sessions, never sent in plaintext in the TPM command auth area)
* TPM session encryption (AES-128 parameter encryption on both `EncryptIn` and `EncryptOut`)

## Post-Quantum Hybrid Mode (`--pq`, default)

By default, `age-plugin-tpm --generate` creates a **Version 3 hybrid post-quantum identity** (`age1tagpq1...`, compatible with `age v1.4.0+` / `rage v0.13.0+` under `AGE_PQC_REQUIRED=YES`):

* The P-256 ECDH private key is generated and stays inside the TPM (`FixedTPM`, `FixedParent`).
* The ML-KEM-768 key pair is generated on the host CPU via Go's standard library (`crypto/mlkem`), and its 64-byte seed is sealed to the same TPM SRK and optional PIN using a TPM2 `TPM_ALG_KEYEDHASH` sealed data object (`FixedTPM`, `FixedParent`).
* During decryption, the seed is unsealed over an encrypted salted HMAC session (`EncryptOut`), verified against the stored ML-KEM-768 encapsulation key, and decapsulated on the host CPU. Explicit temporary seed and PIN byte buffers are cleared via `clear()`, though Go's `crypto/mlkem.DecapsulationKey768` retains its own internal key material in heap memory until garbage collected.
* Hybrid identities strictly unwrap `mlkem768p256tagv2` / `mlkem768p256tag` stanzas and refuse downgrade to classic `p256tag*` or `tpm-ecc`.
* **Security boundary:** Ciphertexts are protected against harvest-now-decrypt-later (HNDL) quantum attacks and stolen identity files cannot be unsealed off-device without the TPM (+ PIN). Because ML-KEM-768 generation and decapsulation run in host memory, this bridge design is weaker against a compromised host than future hardware-native PQC TPMs.

To generate a legacy non-PQ classic P-256 identity (`age1tag1...`), pass `--pq=false` (not recommended for long-term secrets).

## Installation

Install from this fork branch (`feat/tagv2-mlkem768-pq`):

```bash
git clone -b feat/tagv2-mlkem768-pq https://github.com/leoncamel/age-plugin-tpm.git
cd age-plugin-tpm
go install ./cmd/age-plugin-tpm
```

For upstream classic releases (`v1.0.1`, non-PQ), see [Foxboron/age-plugin-tpm](https://github.com/Foxboron/age-plugin-tpm/releases).

# Usage

```bash
# Create identity
$ age-plugin-tpm --generate -o age-identity.txt
$ age-plugin-tpm -y age-identity.txt > age-recipient.txt

# Encrypt / Decrypt something
$ echo 'Hack The Planet!' | age -R age-recipient.txt -o test-decrypt.txt
$ age --decrypt -i age-identity.txt -o - test-decrypt.txt
Hack The Planet!
```

You can add `--pin` when calling `--generate` to require a PIN when encrypting or decrypting.

### When used non-interactively

If you want to use a `--pin` non-interactively, you can use the `AGE_TPM_PIN` environment variable.
Please be aware that environment variables are not secure, and can be read from `/proc/$PID/environ`.

```bash
# Create identity
$ AGE_TPM_PIN=1234 age-plugin-tpm --generate --pin -o age-identity.txt
$ age-plugin-tpm -y age-identity.txt > age-recipient.txt

# Encrypt / Decrypt something
$ echo 'Hack The Planet!' | age -R age-recipient.txt -o test-decrypt.txt
$ AGE_TPM_PIN=1234 age --decrypt -i age-identity.txt -o - test-decrypt.txt
Hack The Planet!
```

## Commands

An age identity can be created with:

```
$ age-plugin-tpm --generate -o - | tee age-identity.txt
# Created: 2026-12-06 02:00:00.000000000 +0000 UTC m=+0.011592629
# Recipient: age1tagpq1...

AGE-PLUGIN-TPM-1...
```

To display the recipient of a given identity (offline, no TPM access required):

```
$ age-plugin-tpm -y age-identity.txt
age1tagpq1...
```

## License

Licensed under the MIT license. See [LICENSE](LICENSE) or http://opensource.org/licenses/MIT
