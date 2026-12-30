# PCI DSS v4.0.1 & PCI SSF Alignment Guide

> This guide covers `biometric_signature` 14.4.0, including its optional regional
> controls. Integrators can evaluate them with their assessor. The plugin is a client
> library. It does not establish PCI compliance for your application,
> backend or operating environment.

The regional policy and consent APIs below need 14.4.0 or later. Existing
applications retain their defaults until they opt in.

Review the [known limitations](#5-known-limitations) before choosing a key
policy. For privacy regulations and composable policy enforcement across
jurisdictions, see [`GDPR_COMPLIANCE.md`](GDPR_COMPLIANCE.md) and
[`REGIONAL_COMPLIANCE.md`](REGIONAL_COMPLIANCE.md). The
[security policy](../SECURITY.md) covers disclosure and support.

---

## 1. PCI DSS v4.0.1 Requirement Mapping

| Requirement | Relevance to Plugin | Concrete Implemented Controls |
| --- | --- | --- |
| **Req 3** — Protect Stored Account Data *(3.3, 3.5, 3.6, 3.7)* | Plugin stores cryptographic key material and wrapped seeds (never PAN/CVV/PIN). | • **Hardware protection & policy opt-in:** `CreateKeysConfig.requireHardwareBacked` fails closed with `BiometricError.notSupported` when hardware backing cannot be ensured (Android rejects software or unknown backing for signing and wrapping keys; Apple skips software RSA and requires Secure Enclave; Windows fails closed because Windows Hello does not expose TPM backing).<br>• **Unlocked-device requirement:** `CreateKeysConfig.unlockedDeviceRequired` enforces Android API 28+ `setUnlockedDeviceRequired(true)` on signing and wrap keys (fails closed on API < 28, and on Android 12–14 without a screen lock; see [section 5](#5-known-limitations)) and Apple `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` for non-interactive keys.<br>• **Backup & sync exclusion:** Android writes new EC wrapped private keys and public keys to `noBackupFilesDir` (with fallback read/delete from `filesDir` for legacy keys), applies `fd.sync()`, directory `fsync`, best-effort `0600` (`Os.chmod`), and chunked 4 KiB zero-overwrite on delete. Apple sets `kSecAttrSynchronizable: kCFBooleanFalse` on all `SecItemAdd` writes and sets `kSecAttrAccessible` on ML-DSA protection markers.<br>• **Legacy PKCS#1 v1.5 opt-out:** `DecryptConfig.allowLegacyRsaPkcs1: false` strictly disables RSAES-PKCS1-v1_5 fallback even on pre-v11.1.0 keys (`null` preserves legacy compatibility).<br>• **Memory hygiene (best-effort):** Dart `decryptBytes` returns a writable copy of the decrypted bytes, which `BiometricSignature.withDecryptedBytes(...)` zeroes in `finally` and `zeroizeBytes(Uint8List)` zeroes on request (the platform channel's read-only reply can't be cleared); `examples_shared`'s `openEnvelope` zeroes `dataKey` in `finally`; Android zeroes EC/HKDF/HPKE/X-Wing buffers and `String`-derived signing payload bytes; Apple uses `SecureMemory` (`memset_s`) and exact-length `HPKEKeys.hkdfExpand` output (no slice-tail leak); `bsig_xwing.c` uses `memset_s` on Apple with portable `volatile` wipe fallback elsewhere; Windows uses `SecureZeroMemory` with `ScopeExit` / `SensitiveBuffer`.<br>• **Finance companion PAN protection:** `packages/biometric_signature_finance` provides `maskAccountIdentifier` (masks strings `<= 4` chars as `••••`, longer values as `••<last4>`), uses `maskedFromAccount` in `promptDescription`, and rejects Luhn-valid 13–19 digit PAN-like sequences in the payee and in any other fields named in `cardNumberFields`. |
| **Req 4** — Protect Cardholder Data During Transmission *(4.2)* | Plugin performs local crypto only; host app and backend own transport (TLS 1.2+/1.3). | • Supports modern asymmetric signing (`mlDsa65`/`mlDsa87`, `ecdsaP384`, `ecdsaP256`, `rsa3072`, `rsa2048`) and encryption (`X-Wing` HPKE RFC 9180 preview, RSA-OAEP SHA-256, ECIES).<br>• Backend verification guidance explicitly instructs servers to read the algorithm from the registered public key rather than trusting client metadata. |
| **Req 6** — Develop and Maintain Secure Systems and Software *(6.2.4, 6.3.1, 6.3.2, 6.3.3, 6.5)* | Core SDLC, input validation, native hardening, vulnerability management, SBOM. | • **Input validation (cross-platform `kCreate` alias rules):** Rejects empty, whitespace-only, `> 128` UTF-8 bytes, NUL/ASCII controls (`0x00–0x1F`, `0x7F`), C1 controls (`0x80–0x9F`), Unicode bidi overrides (`\u061C`, `\u200E`, `\u200F`, `\u202A–\u202E`, `\u2066–\u2069`), `/`, `\`, and `.` on `createKeys` across Dart, Android, Apple, and Windows while preserving legacy aliases for existing-key ops.<br>• **Bounds & format checks:** `16 MiB` max payload cap on signing/decryption, `65,535`-byte cap on `DecryptConfig.info`, non-empty `keyTypes`, `1..128`-byte `attestationChallenge`, prompt checks (`<= 512` UTF-16 code units, no controls, line breaks or bidi overrides, embeddings and isolates; the direction marks `\u061C`, `\u200E` and `\u200F` are allowed), strict odd-length rejection in Apple `parseHex`, JNI `ExceptionCheck` in `bsig_xwing_jni.c`, Windows `MAXDWORD`/overflow/embedded-`L'\0'` checks, canonical parent-dir and `safeKeyFilename` checks on Android.<br>• **Finance validation:** `PaymentRequest.decode` guards empty input, enforces `maxWindow = Duration(hours: 24)` (`exp - iat`), validates strict standard base64 nonce and lowercase 64-char hex `deviceKey`, and sanitizes unexpected-field errors to `FormatException('Unexpected payment fields')`.<br>• **Compiler & linker hardening:** Android CMake adds `-fstack-protector-strong`, `_FORTIFY_SOURCE=2`, `-Wl,-z,relro`, `-Wl,-z,now`, `-Wl,-z,noexecstack`, `-Wl,--exclude-libs,ALL` (preserving 16 KB page alignment `-Wl,-z,max-page-size=16384`). Apple `Package.swift` adds Release `_FORTIFY_SOURCE=2` and podspecs add `-fstack-protector-strong` + Release `-D_FORTIFY_SOURCE=2` for portable X-Wing builds. Windows CMake adds `/W4 /WX /GS /guard:cf /sdl /utf-8`, `/DYNAMICBASE /NXCOMPAT /GUARD:CF`, and x64 `/HIGHENTROPYVA`.<br>• **Vulnerability disclosure & updates:** [SECURITY.md](../SECURITY.md) defines private disclosure, supported versions, and target SLAs; `.github/dependabot.yml` schedules weekly checks across `github-actions`, `pub`, and `gradle`.<br>• **Supply chain & SBOM:** `tool/check_mlkem_native.sh` verifies `mlkem-native`'s `MANIFEST.sha256` (36 files) and 41 macOS symlinks; `tool/check_security_supply_chain.sh` additionally verifies `tweetnacl/x25519.c` SHA-256, scans handwritten native sources for forbidden debug logging calls, and generates a CycloneDX 1.5 JSON SBOM via `--sbom <file>`.<br>• **CI hardening:** `.github/workflows/main.yml` and `pqc.yml` enforce `permissions: contents: read`, `persist-credentials: false`, `concurrency`, `timeout-minutes`, `dart format`, `flutter analyze`, and offline supply-chain checks. |
| **Req 8** — Identify Users and Authenticate Access *(8.3, 8.4)* | Device-bound possession key + local biometric/device-credential gating. | • Supports per-operation hardware-backed signing and decryption gated by biometric or device-credential authentication.<br>• Android uses the Keystore enrollment policy where supported, and checks that the Keystore accepts a new key's authentication policy before it deletes the key being replaced. Apple reads the enrolled biometrics before it replaces a key bound to them, and rolls back key creation if it cannot save the required enrollment settings or state.<br>• Apple `performRsaDecryption` inspects OAEP `CFError` before ever attempting PKCS#1 fallback so auth cancel/lockout/invalidation errors never fall through.<br>• `PaymentRequest.authorize` adds `requireHardwareBacked`, `requireBiometricEnrollmentBinding`, treats `isValid == null` / unknown policy as `ApprovalKeyPolicyUnknown`, and rejects `tier == 'C'` requests satisfied by `AuthenticationType.credential`.<br>• Windows `SimplePrompt` checks `open_result.Status()` explicitly, uses a 32-byte `BCryptGenRandom` nonce (wiped after use), and serializes temp-key mutations via `kTempPromptMutationKey`. |
| **Req 10** — Log and Monitor All Access *(10.2)* | Plugin does not persist or ship production audit logs; avoids secret/error leakage. | • Automated CI scan (`tool/check_security_supply_chain.sh`) enforces **0** calls to `Log.{d,v,i,w,e,wtf}`, `printStackTrace`, `NSLog`, `os_log`, or `OutputDebugString[AW]` across handwritten native plugin sources.<br>• Error sanitization: Dart `_legacyAliasError` drops raw native message/details; Android `ErrorMapper.safeErrorMessage`, `FileIOHelper`, `KeyManager.attestationFailure`, and `KEY_ALREADY_EXISTS` strip internal paths/aliases/cause chains (plus top-level `try/catch` guards on query APIs); Apple gates verbose `domain:code`/raw `OSStatus` chains behind `#if DEBUG`; Windows sanitizes `FormatWinrtError` (safe prefix + hex HRESULT only) and removes `ex.what()` from returned errors.<br>• Demo logging helpers (`WireLog`, `AuditLog`, `copyToClipboard`, `SoftwareBiometricPlatform`) carry explicit non-PCI-redacted warnings. |
| **Req 12** — Information Security Policy & Cryptographic Inventory *(12.3.3, 12.3.4, 12.10)* | Inventories, risk-analysis inputs, and incident coordination. | • Section 2 below provides the **Cryptographic Inventory (Req 3.6/3.7/12.3.3)**.<br>• Section 5 describes known limitations.<br>• [SECURITY.md](../SECURITY.md) covers coordinated vulnerability reporting and incident response touchpoints (Req 12.10). |

---

## 2. Cryptographic Inventory (PCI DSS v4.0.1 Req 3.6, 3.7, 12.3.3)

| Purpose | Algorithm / Suite | Key Size / Params | Android | iOS / macOS | Windows | Storage / Protection | Standards Status & Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Signing (default legacy) | RSASSA-PKCS1-v1_5 + SHA-256 | RSA-2048 | Keystore (check security level) | Software key wrapped by Secure Enclave P-256 ECIES | Windows Hello | Check Android backing at creation. Windows backing is unknown. Apple wraps the software key. | FIPS 186-5 compatible; prefer `ecdsaP256`/`mlDsa65` for new keys where supported. Apple RSA reports `securityLevel: software`. |
| Signing (stronger RSA) | RSASSA-PKCS1-v1_5 + SHA-256 | RSA-3072 | Keystore (no StrongBox) | Software key wrapped by Secure Enclave P-256 ECIES | Not supported | Check Android backing at creation. Apple wraps the software key. | FIPS 186-5 compatible; Apple RSA reports `securityLevel: software`. |
| Signing (recommended classical) | ECDSA + SHA-256 | NIST P-256 | Keystore (check security level) | Secure Enclave | Not supported | Check Android backing at creation. Apple uses the Secure Enclave. | FIPS 186-5 / NIST SP 800-186. Recommended classical baseline. |
| Signing (higher classical) | ECDSA + SHA-384 | NIST P-384 | Keystore (no StrongBox) | Not supported | Not supported | Check Android backing at creation | FIPS 186-5 / NIST SP 800-186. Signing only. |
| Signing (post-quantum) | ML-DSA (pure, empty context) | ML-DSA-65, ML-DSA-87 | Keystore TEE (Android 17+, KeyMint 5) | Secure Enclave (iOS 26+ / macOS 26+) | Not supported | Hardware-backed | **FIPS 204**. Signing only. |
| Decryption (RSA, default v11+) | RSAES-OAEP | SHA-256 main digest; MGF1 **SHA-1** (Android) / SHA-256 (Apple) | Keystore (check security level) | Software RSA wrapped by SE | Not supported | Same as RSA signing key | Android keeps MGF1-SHA-1 for Keystore compatibility. |
| Decryption (RSA, legacy pre-v11.1.0) | RSAES-PKCS1-v1_5 | RSA-2048 / 3072 | Legacy keys only; opt out via `allowLegacyRsaPkcs1: false` | Interactive pre-v11.1.0/migrated keys only; opt out via `allowLegacyRsaPkcs1: false` | Not supported | Same as RSA signing key | **Deprecated / legacy compatibility only.** Disable with `DecryptConfig(allowLegacyRsaPkcs1: false)`. |
| Decryption (ECIES) | P-256 ECDH + X9.63 KDF (SHA-256) + AES-GCM | **AES-128-GCM** (16-byte key, 12-byte IV, 16-byte tag) | Software EC key wrapped by Keystore AES-256-GCM master key in `noBackupFilesDir` | Secure Enclave `eciesEncryptionStandardX963SHA256AESGCM` | Not supported | Wrapped blob / SE | X-Wing is a separate preview option. |
| Decryption (post-quantum preview) | X-Wing KEM (`0x647a`) + HPKE (RFC 9180) | ML-KEM-768 + X25519; HKDF-SHA256 (`0x0001`); AES-256-GCM | Software seed wrapped by Keystore AES-256-GCM in `noBackupFilesDir` (portable C engine) | Keychain seed (CryptoKit on OS 26+, portable C engine earlier) | Not supported | Android wrapping key or Apple Keychain access control | **Preview:** `draft-connolly-cfrg-xwing-kem-11` (Internet-Draft, not finalized RFC/FIPS). ML-KEM-768 is **FIPS 203**; X25519 is **RFC 7748**; HPKE is **RFC 9180**. |
| Key wrapping (Android) | AES-GCM | AES-256-GCM (12-byte IV, 16-byte tag) | Android Keystore (decrypt-only after import) | N/A (Secure Enclave ECIES / Keychain ACL) | N/A | Keystore | Strong symmetric wrapping (SP 800-38D). |
| Hashing & alias indexing | SHA-256 | 256-bit | `MessageDigest("SHA-256")` | CryptoKit / CommonCrypto | **CNG `BCrypt*` SHA-256** | N/A | FIPS 180-4. |
| CSPRNG | Platform CSPRNG | 128–256-bit+ nonces/seeds/IVs | `java.security.SecureRandom` | `SecRandomCopyBytes` | `BCryptGenRandom` | Ephemeral / wrapped | OS-provided CSPRNGs. |

---

## 3. Shared Responsibility Matrix

| Control Area | Plugin (`biometric_signature`) | Host Application | Backend / CDE |
| --- | --- | --- | --- |
| Hardware key generation & private-key isolation | Implements platform APIs (Keystore/StrongBox, Secure Enclave, Windows Hello), enforces `requireHardwareBacked` / `unlockedDeviceRequired` when requested. | Chooses preferred `KeyType` / `DecryptionAlgorithm` and strict `CreateKeysConfig` / `DecryptConfig` flags. | Defines accepted algorithms, minimum security level, and key lifecycle/rotation policy. |
| Key attestation | Passes caller's `attestationChallenge` to Android Keystore and returns X.509 chain. | Generates zero client challenges; relays chain + challenge to server. | Issues fresh CSPRNG single-use challenge (`>= 16` bytes recommended) and validates chain to Google root set. |
| Backup & Keychain isolation | Android `noBackupFilesDir` + `0600` + chunked delete; Apple `kSecAttrSynchronizable: false` + `ThisDeviceOnly`. | Configures app-level backup/data-extraction rules (`android:allowBackup="false"` / `dataExtractionRules`), Keychain entitlements (esp. macOS). | Stores zero device private keys; protects server/HSM keys in PCI-compliant KMS/HSM. |
| PAN / SAD & prompt hygiene | Never logs secrets; `biometric_signature_finance` masks account IDs and rejects Luhn-valid PANs in the payee and in any other fields named in `cardNumberFields`. | Never places raw PAN, CVV, PIN, or secrets into prompts, `keyAlias`, analytics, crash reporters, or logs. Excludes `examples_shared` demo code from production builds. | Minimizes/tokenizes PAN/SAD; enforces CDE segmentation and Req 3 masking/truncation. |
| Memory hygiene | Best-effort wiping (`zeroizeBytes`, `withDecryptedBytes`, `memset_s`, `SecureZeroMemory`, volatile wipe). | Uses `decryptBytes` / `withDecryptedBytes` instead of `decrypt` for secrets; zeroes caller-owned copies immediately after use. | Protects server memory, avoids logging decrypted payloads or keys. |
| Challenge-response & MFA (Req 8) | Binds signing/decryption to local biometric/credential policy and tracks enrollment changes where supported. | Presents clear transaction-review UI, enforces step-up policy (`PaymentRequest.authorize`), handles lockout/invalidation re-enrollment. | Generates single-use context-bound challenges with TTL, verifies signature against registered public key, enforces server-side MFA/SCA rules and revocation. |
| Transport & runtime hardening (Req 4) | Local crypto only. | Enforces TLS 1.2+/1.3, ATS/Network Security Config, certificate pinning if required by risk model, root/jailbreak/tamper controls as risk dictates, anti-tapjacking UI. | Terminates TLS 1.2+/1.3 with strong ciphers; enforces HSTS/mTLS where applicable. |
| Audit logging (Req 10) | Zero production debug logging; sanitized errors. | Logs non-sensitive operational events (correlation ID, action, status, `BiometricError` code) without keys/plaintexts/PANs. | Maintains tamper-evident Req 10 audit logs (enrollment, key registration, auth success/failure, rotation, revocation). |
| Supply chain & SBOM (Req 6.3.2) | Minimal runtime deps, vendored crypto SHA-256 checks, CycloneDX 1.5 generator script. | Commits `pubspec.lock`, Gradle & CocoaPods/SPM lockfiles/verification metadata; generates full app SBOM; monitors [SECURITY.md](../SECURITY.md). | Scans backend/container SBOMs, runs ASV scans, pentests, and QSA assessment. |

---

## 4. Third-Party & Vendored Software Inventory (PCI DSS v4.0.1 Req 6.3.2)

Generate a machine-readable CycloneDX 1.5 JSON snapshot at any time via:

```bash
bash tool/check_security_supply_chain.sh --sbom sbom.cdx.json
```

| Component | Version / Pin | Ecosystem / Scope | License | Verification / Notes |
| --- | --- | --- | --- | --- |
| `plugin_platform_interface` | `^2.0.2` | Dart (`pub`), required | BSD-3-Clause | Root library declares constraints without a committed `pubspec.lock` (per Dart library convention); consuming apps commit lockfiles. |
| `androidx.biometric:biometric` | `1.4.0` | Android Maven, required | Apache-2.0 | Android runtime dependency. Stable since `biometric_signature` 14.3.0; 14.2.0 uses the pre-release `1.4.0-alpha05`. |
| `androidx.appcompat:appcompat` | `1.6.1` | Android Maven, required | Apache-2.0 | Android runtime dependency. |
| `org.jetbrains.kotlinx:kotlinx-coroutines-android` | `1.11.0` | Android Maven, required | Apache-2.0 | Android runtime dependency. |
| `com.android.tools.build:gradle` | `8.9.1` | Android Maven, build-only | Apache-2.0 | Excluded from app runtime bundle. |
| `org.jetbrains.kotlin:kotlin-gradle-plugin` | `2.1.0` | Android Maven, build-only | Apache-2.0 | Excluded from app runtime bundle. |
| `mlkem-native` | `v2.1.0` (`4d69d6b0358e678e3a694ea1bb8404a41770f68e`) | Vendored C, optional (`BIOMETRIC_SIGNATURE_XWING` / `biometricSignature.xwing`) | `Apache-2.0 OR ISC OR MIT` | Unmodified vendored source; 36 files verified against `MANIFEST.sha256` by `tool/check_mlkem_native.sh`. |
| `tweetnacl-x25519` | `20140427` (adapted) | Vendored C, optional (`BIOMETRIC_SIGNATURE_XWING` / `biometricSignature.xwing`) | Public Domain | Adapted X25519 slice (`tweetnacl/x25519.c`); local SHA-256 `bdca0c81e70a5202a2713e47ee037ba5665f23136261204cf5d8f34f3232c6e5` verified by `tool/check_security_supply_chain.sh`. Upstream `tweetnacl.c` SHA-256 recorded in `tweetnacl/README.md`. |

*(Note: iOS and macOS link Apple system frameworks only; Windows links `flutter`, `flutter_wrapper_plugin`, `windowsapp`, `crypt32`, `advapi32`, and `bcrypt`. `example/packages/examples_shared` and `packages/biometric_signature_finance` are unpublished helper/preview packages — do not ship `examples_shared` in production apps.)*

---

## 5. Known limitations

Include these constraints in your review of the deployment and applicable controls.

1. **Legacy wire-format compatibility (deferred breaking changes):**
   - **RSAES-PKCS1-v1_5 decryption fallback:** Preserved by default only for pre-v11.1.0 / legacy keys. **Mitigation:** Migrate existing ciphertext before disabling legacy decryption with `DecryptConfig(allowLegacyRsaPkcs1: false)`.
   - **Android RSA-OAEP MGF1-SHA-1:** Pinned for `AndroidKeyStore` compatibility across API levels. **Mitigation:** Check the server’s MGF1 setting against the registered key and platform. Keep X-Wing in preview.
   - **ECIES AES-128-GCM:** Existing ECIES keys derive a 128-bit AES-GCM key. **Mitigation:** Acceptable for classical security within key lifetime; evaluate X-Wing (AES-256-GCM + ML-KEM-768) once promoted out of preview.
   - **Software-wrapped Apple RSA:** The Secure Enclave only holds P-256 and ML-DSA keys; RSA keys on iOS/macOS are software keys wrapped by Secure Enclave ECIES (`securityLevel: software`). **Mitigation:** Pass `requireHardwareBacked: true` and prefer `[KeyType.mlDsa65, KeyType.ecdsaP256]` on Apple.
2. **Minimum OS support floors:** `minSdk = 24` (Android), `iOS 13.0`, `macOS 10.15`. Older OS versions lack newer hardware/unlocked-device/PQC capabilities (e.g., `setUnlockedDeviceRequired` requires API 28+, ML-DSA requires Android 17+ KeyMint 5 or iOS/macOS 26+). **Mitigation:** Use `requireHardwareBacked: true` and `unlockedDeviceRequired: true` so unsupported devices fail closed instead of downgrading silently.
   - **`unlockedDeviceRequired` on Android 12–14:** Android recommends the option from Android 15 because of [Keystore bugs](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUnlockedDeviceRequired(boolean)) in these versions. Without a PIN, pattern or password, the key can't be created (`passcodeNotSet`). Removing the screen lock deletes the key. Unlocking with a biometric that isn't strong leaves it locked. **Mitigation:** Handle these cases and offer re-registration, or enable the option only on Android 15 and later.
3. **macOS Keychain fallback:** Without a `keychain-access-groups` entitlement, macOS falls back to the legacy file-based Keychain rather than the data-protection Keychain. **Mitigation:** Sign macOS production apps with proper Keychain entitlements and test on entitled hardware.
4. **Windows Hello limitations:**
   - The Windows plugin supports RSA-2048 and cannot verify TPM backing. With `requireHardwareBacked: true` it returns `BiometricError.notSupported`.
   - Alias tracking uses an `HKCU` registry key scoped by executable path hash (custom SDDL/ACL hardening is intentionally deferred to preserve compatibility across user contexts and relocations).
   - CI compiles the plugin with MSVC and WinRT and runs `tool/windows_alias_index_tests.cpp` on Linux. It doesn't exercise Windows Hello, so test signing and deletion on a Windows device.
5. **X-Wing post-quantum preview:** Implements `draft-connolly-cfrg-xwing-kem-11` (Internet-Draft). Independent cryptographic review and full device test matrix results remain prerequisites for promotion out of preview (see [CONTRIBUTING.md](../CONTRIBUTING.md)).
6. **Memory zeroization limits in managed runtimes:** Zeroing buffers (`zeroizeBytes`, `withDecryptedBytes`, `SecureMemory`, `SecureZeroMemory`) is **best-effort hygiene**. Dart `String` (`decrypt()`), JVM `String`, immutable `CFData`, the platform channel's read-only reply to `decryptBytes()`, and OS paging/GC relocation can leave transient copies in memory. **Mitigation:** Always prefer `decryptBytes()` / `withDecryptedBytes()` for secrets and minimize secret lifetime.
7. **Operational CI recommendation — commit SHA pinning:** `.github/workflows/{main,pqc}.yml` enforce least-privilege `permissions: contents: read` and `persist-credentials: false`, but reference GitHub Actions by major tags (such as `@v7`) rather than immutable 40-character commit SHAs. Maintainers and enterprise forks should pin all workflow actions to verified commit SHAs and enable branch/tag protection (protecting release tags like `biometric_signature-v14.4.0` referenced by podspecs) plus required code-owner reviews.
8. **Consumer lockfiles & Gradle verification:** Dart library packages intentionally omit a root `pubspec.lock`. Downstream apps must commit `pubspec.lock`, enable Gradle dependency verification metadata / lockfiles, and lock CocoaPods/SwiftPM resolutions.

---

## 6. Hardened Production Integration Checklist

Use this checklist before shipping a PCI-scoped integration:

- [ ] **Regional and PCI policy (14.4.0 and later)** — Configure every isolate that uses the plugin. The EU preset requires explicit consent. Collect the user's decision and persist the grant before creating the payment key. Supply a verifier that reads the current record for this subject, region, purpose and notice. A missing grant blocks creation. See the [regional guide](REGIONAL_COMPLIANCE.md).
  ```dart
  void configurePayments(String subjectId, ConsentVerifier verifyGrant) {
    BiometricSignature.initialize(
      ComplianceConfig.forRegionCode(
        'EU',
        additionalFrameworks: const {ComplianceFramework.pciDss},
        consentScope: ConsentScope(
          purpose: 'payments',
          consentVersion: 'v1',
          pseudonymousSubjectId: subjectId,
        ),
        consentVerifier: verifyGrant,
      ),
    );
  }
  ```
- [ ] **Req 3.5 / 3.6 / 8.3 — Hardened key creation:** Request strong key types in preference order and fail closed when hardware backing or unlocked-device enforcement cannot be met:
  ```dart
  // After the user approves and verifyGrant can read the persisted grant.
  // Import dart:io for Platform. Choose an unused alias for each rotation.
  final biometricSignature = BiometricSignature();
  final created = await biometricSignature.createKeys(
    keyAlias: 'payment_auth_v1',
    config: CreateKeysConfig(
      keyTypes: [KeyType.mlDsa65, KeyType.ecdsaP256],
      requireHardwareBacked: true,
      unlockedDeviceRequired: true, // Limits on Android 12–14: section 5.
      requireAuthentication: true,
      enforceBiometric: true,
      setInvalidatedByBiometricEnrollment: true,
      failIfExists: true,
      attestationChallenge: Platform.isAndroid ? serverChallengeBytes : null,
    ),
  );
  if (created.code != BiometricError.success) {
    throw StateError('Key creation failed');
  }
  ```
- [ ] **Req 3.5 — Disable legacy PKCS#1 v1.5 decryption:**
  ```dart
  await biometricSignature.withDecryptedBytes<void>(
    payload: ciphertextBytes,
    keyAlias: 'vault_key_v1',
    config: DecryptConfig(
      allowLegacyRsaPkcs1: false,
    ),
    action: (decrypted) async {
      final bytes = decrypted.decryptedBytes;
      if (decrypted.code != BiometricError.success || bytes == null) {
        throw StateError('Decryption failed');
      }
      await processSecret(bytes);
    },
  );
  ```
- [ ] **Req 8.3 / 8.4 — Payment authorization policy (`biometric_signature_finance`):** Enforce hardware backing and enrollment binding where required by risk tier:
  ```dart
  final sig = await paymentRequest.authorize(
    api: biometricSignature,
    keyAlias: 'payment_auth_v1',
    allowDeviceCredentials: false,
    requireHardwareBacked: true,
    requireBiometricEnrollmentBinding: true,
  );
  ```
- [ ] **Req 3.3 / 10.2 — Zero PAN/SAD exposure:** Confirm no raw PAN, CVV, PIN, private key, seed, or decrypted payload enters prompts, `keyAlias`, app logs, crash telemetry, or analytics. Verify `examples_shared` is **not** imported in production code.
- [ ] **Req 3.7 / 4.2 — Server-side verification & lifecycle:** Issue fresh, single-use, context-bound CSPRNG challenges server-side; verify Android attestation chains to Google's root set; determine signature algorithm from the registered public key; support rotation and revocation on enrollment change.
- [ ] **Req 3.5 — App backup rules:** Set Android backup/data-extraction rules appropriately (`android:allowBackup="false"` or explicit exclusions matching your threat model) and verify Keychain access-group entitlements on Apple platforms.
- [ ] **Req 6.3.2 — Lockfiles & SBOM:** Commit `pubspec.lock`, Android/iOS/macOS dependency locks, generate your application SBOM, and archive `bash tool/check_security_supply_chain.sh --sbom sbom.cdx.json` output alongside release evidence.
- [ ] **Req 6.3.3 / 12.10 — Watch advisories:** Subscribe to GitHub Security Advisories for this repository and keep [SECURITY.md](../SECURITY.md) mapped into your vulnerability-management workflow.
- [ ] **Deployment review** Document acceptance/mitigation for Android OAEP MGF1-SHA-1, any legacy PKCS#1 keys still in rotation, Windows Hello's RSA-2048/no-TPM-attestation constraint, and whether X-Wing preview is enabled.
