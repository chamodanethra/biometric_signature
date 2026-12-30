# Security Policy

This document describes how to report security vulnerabilities in
`biometric_signature`, which versions receive security fixes, and what falls
within the security scope of this repository.

## Supported Versions

Security fixes are backported to the latest minor release line only. Because
this plugin preserves compatibility with keys created by earlier releases,
upgrading to the latest patch/minor version is the recommended remediation path.

| Version | Supported |
| ------- | --------- |
| `14.3.x` | Yes |
| `< 14.3.0` | No (upgrade to the latest `14.3.x` release) |

> **X-Wing post-quantum preview:** `DecryptionAlgorithm.xWing` implements
> `draft-connolly-cfrg-xwing-kem-11` (an IETF Internet-Draft, not yet a
> finalized RFC or FIPS standard). Keep X-Wing scoped to preview/evaluation
> deployments until an independent cryptographic review and full device test
> matrix are complete. See [CONTRIBUTING.md](CONTRIBUTING.md) for the
> promotion checklist.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
discussions, or pull requests.**

Use one of the following private channels:

1. **Preferred:** GitHub Private Vulnerability Reporting via the repository's
   [Security Advisories](https://github.com/chamodanethra/biometric_signature/security/advisories/new)
   page.
2. **Email fallback:** `chamodananayakkara@gmail.com` with the subject prefix
   `[SECURITY] biometric_signature`.

Never include real private keys, X-Wing seeds, PINs, passwords, Primary Account
Numbers (PANs), card verification codes, production tokens, or sensitive user
payloads in a report.

Helpful details to include:

- Affected plugin version and commit hash (if built from source).
- Platform, OS version, device/hardware security level (TEE, StrongBox, Secure
  Enclave, Windows Hello), and whether `BIOMETRIC_SIGNATURE_XWING` /
  `biometricSignature.xwing` is enabled.
- Minimal reproduction steps or proof-of-concept using synthetic test data.
- Security impact assessment (e.g., confidentiality, integrity, authentication
  bypass, downgrade, side channel, memory hygiene, or supply-chain exposure).

## Response and Disclosure Process

This repository is maintained on a best-effort open-source basis. Target
timelines for valid reports are:

| Stage | Target |
| ----- | ------ |
| Initial acknowledgment | Within 3 business days |
| Triage & severity assessment | Within 7 business days |
| Remediation target (Critical / High) | 14–30 days (coordinated advisory) |
| Remediation target (Medium) | 60 days |
| Remediation target (Low / Hardening) | 90 days |

We follow coordinated vulnerability disclosure:

- Fixes are developed privately (or in a GitHub temporary private fork when
  appropriate), verified with regression tests, and published alongside release
  notes and a GitHub Security Advisory (requesting a CVE where applicable).
- Reporters receive credit in the advisory unless they request anonymity.
- If a fix depends on upstream changes (e.g., `mlkem-native`, AndroidX, Apple
  OS, or Windows WinRT), we will document interim mitigations while awaiting
  the upstream patch.

## Security Scope

### In Scope

- Dart plugin API and Pigeon boundary (`lib/`, `pigeons/`).
- Android Kotlin and JNI implementation (`android/src/main/`).
- iOS and macOS Swift sources and portable C wrapper (`ios/`, `macos/`,
  `bsig_xwing.c`, `include/bsig_xwing.h`).
- Windows C++/WinRT implementation (`windows/`).
- Vendored cryptography and integrity manifests:
  - `mlkem-native` (vendored unmodified; verified via
    `tool/check_mlkem_native.sh` and `MANIFEST.sha256`).
  - Adapted TweetNaCl X25519 (`tweetnacl/x25519.c`; verified via
    `tool/check_security_supply_chain.sh`).
- CI/CD workflows and supply-chain scripts (`.github/workflows/`, `tool/`).

### Out of Scope

- Example and demo applications (`example/`, `banking_app/`,
  `passwordless_login/`, `secure_vault/`, and `example/packages/examples_shared/`).
- Vulnerabilities in a consuming application's backend, challenge generation,
  signature verification, key registry, transport security, or CDE scope.
- Physical device compromise requiring unlocked hardware-debugger access or
  platform OS/silicon vulnerabilities outside plugin control (still welcomed as
  informational reports if they affect recommended mitigations).
- Denial-of-service solely affecting local demo UI.

## Supply-Chain Integrity & SBOM

Maintainers and downstream auditors can run the offline supply-chain checks and
emit a CycloneDX 1.5 JSON software and vendored-cryptography inventory:

```bash
bash tool/check_mlkem_native.sh
bash tool/check_security_supply_chain.sh --sbom sbom.cdx.json
```

Note that `biometric_signature` is a Flutter client plugin library, not a
standalone certified Cardholder Data Environment (CDE), data controller, or
data processor. See:

- [doc/PCI_DSS_COMPLIANCE.md](doc/PCI_DSS_COMPLIANCE.md) — PCI DSS v4.0.1
  requirement mapping, cryptographic inventory, shared responsibility matrix,
  known limitations, and hardened integration checklist.
- [doc/GDPR_COMPLIANCE.md](doc/GDPR_COMPLIANCE.md) — GDPR alignment mapping,
  Art. 9 hardware isolation analysis, shared responsibility matrix, DPIA
  inputs, and consent/inventory/erasure helper guidance.
- [doc/REGIONAL_COMPLIANCE.md](doc/REGIONAL_COMPLIANCE.md) — worldwide region
  mappings, composable framework overlays, and custom policy composition.

Downstream integrators remain responsible for committing lockfiles, generating
full application SBOMs, performing server-side verification, and satisfying
applicable PCI DSS v4.0.1 / PCI SSF, GDPR, and regional regulatory
requirements.
