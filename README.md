TPM plugin for age clients
==========================

`age-plugin-tpm` is a plugin for [age](https://age-encryption.org/v1) clients
like [`age`](https://age-encryption.org) and [`rage`](https://str4d.xyz/rage),
which enables files to be encrypted to age identities sealed by the TPM.

# Features

* Post-quantum hybrid keys (`ML-KEM-768 + P-256`, `age1tagpq1...` / `mlkem768p256tagv2`, default since `--pq=true`)
* Classic P-256 keys (`age1tag1...`, `p256tagv2` & legacy `p256tag` decryption compatibility)
* Keys created on the TPM, sealed outside of it (ML-KEM-768 seed sealed to the same TPM SRK & PIN)
* Identity-as-recipient support (`age -e -i age-identity.txt`) with `postquantum` label
* PIN support
* TPM session encryption (AES-128 parameter encryption on both `EncryptIn` and `EncryptOut`)

## Post-Quantum Hybrid Mode (`--pq`, default)

By default, `age-plugin-tpm --generate` creates a **Version 3 hybrid post-quantum identity** (`age1tagpq1...`, compatible with `age v1.4.0+` / `rage v0.13.0+` under `AGE_PQC_REQUIRED=YES`):

* The P-256 ECDH private key is generated and stays inside the TPM (`FixedTPM`, `FixedParent`).
* The 64-byte ML-KEM-768 decapsulation seed is sealed to the same TPM SRK and optional PIN using a TPM2 `TPM_ALG_KEYEDHASH` sealed data object (`FixedTPM`, `FixedParent`), transmitted over encrypted TPM sessions, verified against the stored encapsulation key on unwrap, and zeroized in memory immediately after use.
* Hybrid identities strictly unwrap `mlkem768p256tagv2` / `mlkem768p256tag` stanzas and refuse downgrade to classic `p256tag*` or `tpm-ecc`.
* **Security boundary:** Ciphertexts are protected against harvest-now-decrypt-later (HNDL) quantum attacks and stolen identity files cannot be unsealed off-device without the TPM (+ PIN). During decryption, however, the ML-KEM-768 seed briefly enters host memory for software decapsulation, which is weaker against a compromised host than future hardware-native PQC TPMs.

To generate a legacy non-PQ classic P-256 identity (`age1tag1...`), pass `--pq=false` (not recommended for long-term secrets).

## Installation

The simplest way of installing this plugin is by running the follow go command.

`go install github.com/foxboron/age-plugin-tpm/cmd/age-plugin-tpm@latest`

Alternatively download the [pre-built binaries](https://github.com/foxboron/age-plugin-tpm/releases).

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
# Created: 2025-12-25 01:54:45.690315451 +0100 CET m=+0.011592629
# Recipient: age1tag1q096edfp3ty6n36fj5kyq0yuesp7rdcmm7sjswzdcrekh6ash8n3uys987t

AGE-PLUGIN-TPM-1QGQQQKQQYVQQKQQZQPEQQQQQZQQPJQQTQQPSQYQQYR96EDFP3TY6N36FJ5KYQ0YUESP7RDCMM7SJSWZDCREKH6ASH8N3UQPQYE4FZAPQXA3HRLELET3KX2EDSWDRF2ET4DWMTN0AWMKHUPQ8EK8SQLSQYQYMY5ZVWQYDY5D7WZ0W6KEXDWNUAP00DEVQ76AJ7HVV85TWU0DFCQQS0DA7N7E8GN55U6E4G8ECFFNRTP7XJTHD440N3CZW6STXNWQGA89WF3NF3PEDPUAPC8AW5XNZW68E4QG7X85G2CM5TZDKAP2UZ9EEAAC5LQ0R9PJEX5280SG0U47HA09EAFQ6VSVX65HCGRGNQQ3QQZL5H2W3M34CMSTWMRXLR90YRDZPZKWGZK7H7E079KLCCSSVRLFMQYEY547R
```

To display the recipient of a given identity:

```
$ age-plugin-tpm -y age-identity.txt
age1tag1q096edfp3ty6n36fj5kyq0yuesp7rdcmm7sjswzdcrekh6ash8n3uys987t
```

## License

Licensed under the MIT license. See [LICENSE](LICENSE) or http://opensource.org/licenses/MIT
