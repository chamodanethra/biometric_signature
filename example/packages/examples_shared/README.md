# examples_shared

Shared code for the `biometric_signature` example apps (`example/`,
`passwordless_login/`, `banking_app/`, `secure_vault/`). It is an unpublished
local package (`publish_to: none`); the apps depend on it by path.

**This is demo code, not production code.** The "server" runs inside the app,
attestation revocation is not checked, and storage is `SharedPreferences`. It
exists to show what a real server has to verify.

## Entry points

| Library | Flutter? | What it contains |
|---|---|---|
| `package:examples_shared/crypto.dart` | no | Public-key normalization (base64 / PEM / hex → SPKI DER), DER reader/encoder, canonical JSON, signature verification (RSA PKCS#1 v1.5, ECDSA, ML-DSA; never throws), a pure-Dart ML-DSA-65 / ML-DSA-87 (FIPS 204: key generation, signing, verification), RSA-OAEP with separate MGF1 digest, Android and Apple ECIES, pure-Dart ML-KEM-768, X25519, X-Wing and HPKE with that KEM (what an X-Wing decryption key opens; reference code, not constant-time), `EncryptionTarget` (which scheme a device key needs), envelope encryption. |
| `package:examples_shared/attestation.dart` | no | X.509 parsing, Android key attestation `KeyDescription`, chain validation up to Google's roots (trusted by public-key hash), `AttestationVerifier` → `AttestationReport`. |
| `package:examples_shared/server.dart` | none | `MockTransport` (JSON round trip, latency, wire log, fault injection), `ChallengeStore`, `ReplayCache`, `KeyValueStore` (in-memory; the scenario apps add a `SharedPreferences` one, so the published `example/` doesn't pull in that plugin), `AuditLog`, `Clock`. |
| `package:examples_shared/ui.dart` | yes | Theme and `StatusColors`, widgets (`AttestationReportView`, `WireLogView`, `ErrorBanner`, `DevConsoleScaffold`, …), `currentDevicePlatform()` and `PlatformCapabilities`, `guidanceFor(BiometricError)`, `probeKey`. |
| `package:examples_shared/testing.dart` | yes | `SoftwareBiometricPlatform` (a fake plugin platform with real crypto for every `KeyType` and for X-Wing decryption keys, mirroring which types each platform can create and how `createKeys` picks from its preference lists), synthetic attestation chains, a certificate builder. |

## Ground rules the code follows

- The plugin's `publicKey` is SubjectPublicKeyInfo DER on every platform; only
  its text encoding differs. Verify against it, not `publicKeyBytes`.
- Signatures are RSA PKCS#1 v1.5 / SHA-256 (RSA-2048 and RSA-3072), DER
  ECDSA with SHA-256 (P-256) or SHA-384 (P-384), or pure ML-DSA with an empty
  context string (ML-DSA-65 and ML-DSA-87). High-S ECDSA signatures are valid
  (no platform normalizes S).
- The algorithm comes from the registered public key
  (`SignatureAlgorithm.defaultFor`), never from what a request claims.
- `decrypt()` returns UTF-8 text, so binary data (such as envelope data keys)
  is base64-encoded before encryption.
- ECIES and RSA-OAEP parameters differ between Android and Apple; use
  `EncryptionTarget.resolve` instead of choosing a scheme by hand.
- Nothing here provides non-repudiation or phishing resistance.

## Tests and tools

`test/` (not shipped) checks everything against third-party data: Google's
`android/keyattestation` test chains, OpenSSL signatures and OAEP ciphertexts,
ECIES / OAEP vectors produced by the Apple Security framework and by a JCA
port of the plugin's Android code, ML-DSA vectors from OpenSSL, CryptoKit,
NIST ACVP and a Secure Enclave, and X-Wing / HPKE vectors from Go, CryptoKit
and Bouncy Castle. `test/native_xwing_test.dart` also compiles the plugin's C
X-Wing code with the host's `cc` and checks it against the same vectors and
the Dart implementation. `tool/` (not shipped) holds the generators:

- `tool/gen_vectors.py` — OpenSSL signature and OAEP vectors; `ml-dsa` and
  `ml-dsa-acvp` modes for the ML-DSA ones.
- `tool/gen_apple_vectors.swift` — Apple ECIES / OAEP vectors and, in its
  `ml-dsa` mode, CryptoKit ML-DSA vectors (macOS).
- `tool/cross_check_ml_dsa.dart` — signs with the Dart ML-DSA code and has
  OpenSSL and CryptoKit verify it (and the other way round).
- `tool/gen_xwing_vectors.go`, `tool/gen_apple_xwing_vectors.swift`,
  `tool/XWingVectors.java` — X-Wing HPKE vectors from Go 1.26 (`crypto/hpke`),
  CryptoKit (macOS 26) and Bouncy Castle 1.86+. Each also opens a payload
  given on the command line.
- `tool/cross_check_xwing.dart` — has those three open payloads sealed by the
  Dart code and by each other.
- `tool/AndroidVectors.java` — Android ECIES / OAEP vectors (JDK 11+).
- `tool/cross_check_payloads.dart` — encrypts with the Dart code so the Swift
  and Java tools can decrypt it.
- `tool/update_google_roots.dart` — re-fetches Google's attestation roots.
