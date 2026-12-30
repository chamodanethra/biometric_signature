# GDPR Alignment Guide

> This guide describes the optional regional controls in `biometric_signature`
> 14.4.0 and later. Integrators can evaluate them with their Data Protection
> Officer (DPO) and legal counsel. The plugin is a client-side library. It is **neither a data
> controller nor a data processor** under the GDPR, and using it does not
> establish GDPR compliance for your application, backend, or operating
> environment.

See [`REGIONAL_COMPLIANCE.md`](REGIONAL_COMPLIANCE.md) for the global
jurisdiction matrix and composable policy overlays,
[`PCI_DSS_COMPLIANCE.md`](PCI_DSS_COMPLIANCE.md) for cryptographic inventory
and payment-security controls, and [`../SECURITY.md`](../SECURITY.md) for
vulnerability disclosure and support.

---

## 1. Scope & Role Disclaimer

- **Plugin role:** Runs exclusively inside the host application on the end
  user's device. It performs zero network I/O, maintains no remote services,
  stores no analytics, and receives no user data.
- **Controller / Processor:** The host application operator determines the
  purposes and means of processing (GDPR Art. 4(7) controller) and any cloud
  backend or identity vendor acts on its behalf (Art. 4(8) processor).
- **Legal review:** The API helpers (`ComplianceConfig`,
  `BiometricConsentRecord`, `exportKeyInventory`, `eraseKeyData`,
  `eraseAllUserData`, and zero-PII `ComplianceAuditEvent`) implement technical
  guardrails only. They are not legal advice and do not replace lawful-basis
  assessments, privacy notices, Data Processing Agreements (DPAs), or formal
  DPIAs.

---

## 2. Biometric Data & OS Hardware Isolation (GDPR Art. 9)

Under GDPR Art. 9(1), *biometric data for the purpose of uniquely identifying a
natural person* is a special category of personal data. Whether a specific
deployment triggers Art. 9 depends on how the system processes biometric
information:

- **Raw biometric templates never enter the plugin or your backend.** Matching
  is performed locally by the operating system inside hardware-isolated
  subsystems:
  - **Android:** Android Keystore (TEE or StrongBox) via `BiometricPrompt`
    (`androidx.biometric:1.4.0`).
  - **iOS / macOS:** Secure Enclave and LocalAuthentication / Keychain (see
    note on software-wrapped RSA keys in
    [`PCI_DSS_COMPLIANCE.md`](PCI_DSS_COMPLIANCE.md#5-known-limitations)).
  - **Windows:** Windows Hello (`KeyCredentialManager`).
- **What the plugin handles:** Cryptographic keys (or hardware-wrapped key
  blobs), public keys, signatures, optional Android X.509 attestation chains,
  caller-supplied key aliases, user-facing prompt strings, and optional
  in-memory consent records.
- **Important legal nuance:** Even without raw biometric templates, **public
  keys, signatures, attestation chains, device key identifiers, and event
  logs remain personal (or pseudonymous) data under GDPR Art. 4(1)** once
  associated with a user account or device. Moreover, several EU supervisory
  authorities assess authentication flows holistically. Treat biometric-gated
  enrollment with explicit consent (or another valid Art. 6 + Art. 9(2)
  condition confirmed by counsel), and avoid placing personal identifiers in
  `keyAlias` or prompts.
- **Apple Privacy Manifests:** Both
  `ios/biometric_signature/Sources/biometric_signature/PrivacyInfo.xcprivacy`
  and
  `macos/biometric_signature/Sources/biometric_signature/PrivacyInfo.xcprivacy`
  declare:
  - `NSPrivacyTracking`: `false`
  - `NSPrivacyTrackingDomains`: empty array
  - `NSPrivacyCollectedDataTypes`: empty array
  - `NSPrivacyAccessedAPITypes`: empty array

---

## 3. Article-by-Article Mapping

| GDPR Article | Requirement Summary | Plugin Controls & Technical Support | Host App / Controller Responsibility |
| --- | --- | --- | --- |
| **Art. 5(1)(a)–(c), (e), (f)** — Principles *(minimization, storage limitation, integrity/confidentiality)* | Process minimally, retain only as needed, protect against unauthorized access. | • Zero production debug logging (verified by `tool/check_security_supply_chain.sh`).<br>• `forbidPiiInMetadata` uses best-effort pattern checks for international email addresses and Luhn-valid 13–19 digit PAN-like sequences in `keyAlias`, prompt strings, and `BiometricConsentRecord.pseudonymousSubjectId`.<br>• `ComplianceAuditEvent` reports `aliasScope` (`'default'` or `'named'`) only — never raw aliases, payloads, plaintexts, signatures, or public keys.<br>• `maxKeyRetentionAdvisory` surfaces retention guidance (e.g., 1095 days on `bipa`/`us` presets) in `ComplianceKeyInventory`.<br>• Error sanitization strips internal paths, aliases, and OS exception details across Dart, Android, Apple (non-`DEBUG`), and Windows. | Define retention schedules, rotate/delete stale keys on device and backend, avoid putting personal data in payloads/prompts/aliases, and enforce account-level retention on servers. |
| **Art. 6** — Lawfulness of processing | Every processing operation requires a valid legal basis. | • Opt-in compliance initialization (`BiometricSignature.initialize(...)`) lets the app enforce policy guardrails aligned to the chosen region and basis.<br>• Uninitialized default (`ComplianceConfig.unrestricted`) preserves legacy behavior so existing apps are unaffected until opted in. | Document and verify the Art. 6 lawful basis (e.g., explicit consent, contract performance, legal obligation) for key registration, authentication, and logging. |
| **Art. 7** — Conditions for consent | Consent must be freely given, specific, informed, unambiguous, and withdrawable. | A configured `ConsentVerifier` is authoritative. Otherwise the plugin uses an isolate-local grant. Both must match the active region, purpose, subject and any pinned notice version. Missing, expired, future, mismatched or unverifiable grants yield `BiometricError.invalidInput` and one `consentRequired` audit event. | Present separate choices, persist grants and withdrawals, and propagate withdrawal to each isolate. Use `revokeConsent` to invalidate local grants and pending checks. Delete affected keys when required. |
| **Art. 9** — Special categories *(biometric data)* | Additional safeguards for biometric data processing. | • Raw biometric templates stay strictly inside OS secure hardware (never exposed to Dart or network).<br>• Explicit consent gating (`requireExplicitConsent`) and `forbidPiiInMetadata` help minimize exposure.<br>• `ComplianceKeyInventory.biometricDataStoredByPlugin` is always `false`. | Confirm with DPO/counsel whether Art. 9 applies to your end-to-end flow and establish a valid Art. 9(2) condition (typically Art. 9(2)(a) explicit consent or applicable national law) plus non-biometric fallback where required. |
| **Art. 13** — Information to be provided | Transparent notice at collection (controller identity, purposes, retention, rights). | • Prompt strings accept concise, localized text (up to 512 UTF-16 code units; direction marks `\u061C`, `\u200E`, `\u200F` allowed for Arabic/Hebrew/Persian; control characters, line breaks, and bidi overrides rejected). | Display full privacy notice covering controller identity, purpose, legal basis, retention, recipients, cross-border transfers, and data-subject rights (not just inside the OS biometric prompt). |
| **Art. 15** — Right of access | Confirm processing and provide metadata/copies on request. | • `exportKeyInventory({bool checkValidity = false})` returns a `ComplianceKeyInventory` (`generatedAtUtc`, `region`, `frameworks`, `biometricDataStoredByPlugin: false`, optional `maxKeyRetentionAdvisory`, and per-key non-secret `ComplianceKeyInventoryEntry` metadata: `aliasScope`, `exists`, `isValid`, `keyType`, `isHybridMode`, `decryptionAlgorithm`, `securityLevel`, `requiresAuthentication`, `unlockedDeviceRequired`, `invalidatedByBiometricEnrollment`, `allowsDeviceCredentials`, `hasAttestationChain`). No raw aliases, public/private keys, or attestation bytes are exported. | Combine the plugin inventory with backend records (registered public keys, enrollment dates, audit logs, consent history) to fulfill a full Art. 15 Data Subject Access Request (DSAR). |
| **Art. 17** — Right to erasure | Delete personal data without undue delay when grounds apply. | • `eraseKeyData({String? keyAlias})` deletes a single key and returns a verified `DataErasureReceipt` (`scope: 'single'`).<br>• `eraseAllUserData({bool revokeConsent = true})` deletes all keys across all aliases, verifies `remainingKeyCount == 0` (`verifiedRemoved`), by default revokes all in-memory consent in this isolate **before** inventory or deletion (even on failure), and returns a `DataErasureReceipt` (`scope: 'all'`).<br>• **Native erasure scope:**<br>&nbsp;&nbsp;– **Android:** Removes Keystore signers, master/wrap/binding keys, unlock receipts, EC wrapped/public files & `.tmp` files across `noBackupFilesDir` and legacy `filesDir`, plus X-Wing record, alias index, and `.tmp` files using symlink-safe chunked 4 KiB zero-overwrite (`deleteAllXWingFiles` wipes records before indexes; failed-write temp files are wiped in `writeDurably`).<br>&nbsp;&nbsp;– **iOS / macOS:** Enumerates and deletes ML-DSA, X-Wing, protected seeds (`XWingSeedStore.deleteAll()`), EC, and wrapped/legacy RSA Keychain items, verifies `keyAliases().isEmpty`, and runs `removeOrphanMetadata()` across `DomainState`, `InvalidationSetting`, `KeyMetadata`, and macOS `MLDSAKeyStore.markerServiceName`. Deliberately avoids blindly deleting unscoped items from the shared macOS login keychain.<br>&nbsp;&nbsp;– **Windows:** Deletes `kDefaultKeyName` (`BiometricSignatureKey`), any leftover `kTempPromptKeyName` (`BiometricSignatureTemp`) from `SimplePrompt` under `kTempPromptMutationKey`, and all validated named markers across HKCU and packaged `ApplicationData.LocalSettings` (keeping `__default__` readable and leaving the empty, zero-PII HKCU `Aliases` subkey to prevent concurrent registry deletion races). | Delete the user's registered public keys, challenges, enrollment records, and linked logs on the **backend** and any third-party processors; retry if `DataErasureReceipt.verifiedRemoved` is `false`. Note: on Android, older X-Wing digest-only remnants without an alias index cannot be enumerated by `listKeyAliases()` (delete by original alias if known). |
| **Art. 25** — Data protection by design & by default | Embed privacy safeguards by default and minimize exposed data. | • `ComplianceConfig.forRegion(ComplianceRegion.eu)` enables `requireAuthentication`, `requireBiometricEnrollmentBinding`, `forbidLegacyRsaPkcs1`, `forbidPiiInMetadata`, `requireExplicitConsent`, and `preferHardwareKeyTypes` (`[mlDsa65, ecdsaP256, rsa3072, rsa2048]`).<br>• Policy checks apply defaults to omitted (`null`) fields on a **new** config copy without mutating caller objects, and reject explicit downgrades with `BiometricError.invalidInput` (`ComplianceAuditOutcome.policyBlocked`).<br>• `validateCreateKeys(...)` supports pre-flight compliance checks without prompting.<br>• Optional `forbidImmutableStringDecrypt` blocks `decrypt()` so callers must use mutable `decryptBytes()` / `withDecryptedBytes()`.<br>• Android stores new key files in `noBackupFilesDir` (`0600`, `fsync`); Apple sets `kSecAttrSynchronizable: false` and `ThisDeviceOnly`. | Initialize `BiometricSignature.initialize(...)` at app startup before any key call; set `android:allowBackup="false"` (or explicit `dataExtractionRules`), configure macOS `keychain-access-groups`, and consider enabling `forbidImmutableStringDecrypt: true` when decrypting sensitive data. |
| **Art. 30** — Records of processing activities *(RoPA)* | Maintain records of processing categories, purposes, and safeguards. | • `ComplianceAuditSink` receives zero-PII `ComplianceAuditEvent` records (`timestampUtc`, `operation`, `region`, `frameworks`, `outcome`, `errorCode`, `aliasScope`, `policyRule`, `securityLevel`) with `toJson()`. Sink exceptions are isolated so logging errors never disrupt crypto or erasure. | Forward non-PII events to your governance/audit pipeline as appropriate and maintain formal Art. 30 RoPA documentation covering purposes, categories, recipients, retention, and safeguards. |
| **Art. 32** — Security of processing | Risk-appropriate technical measures (encryption, resilience, testing). | • Modern asymmetric signing (`mlDsa65`/`mlDsa87`, `ecdsaP384`, `ecdsaP256`, `rsa3072`, `rsa2048`), RSA-OAEP / ECIES / X-Wing preview decryption, optional `requireHardwareBacked` and `unlockedDeviceRequired`, enrollment invalidation binding, best-effort memory wiping (`withDecryptedBytes`, `zeroizeBytes`, `memset_s`, `SecureZeroMemory`), compiler/linker hardening, and CycloneDX 1.5 SBOM generation. See [`PCI_DSS_COMPLIANCE.md`](PCI_DSS_COMPLIANCE.md#1-pci-dss-v401-requirement-mapping) and [`#2-cryptographic-inventory`](PCI_DSS_COMPLIANCE.md#2-cryptographic-inventory-pci-dss-v401-req-36-37-1233). | Enforce TLS 1.2+/1.3, server-side challenge-response verification, Android attestation chain validation, key rotation/revocation, app lockfiles, and regular security testing. |
| **Art. 35** — Data Protection Impact Assessment *(DPIA)* | Assess high-risk processing (often expected for biometric auth). | • Section 5 below supplies concrete technical DPIA inputs (data flows, storage locations, failure modes, and known platform limits). | Perform and maintain the formal DPIA, consult the DPO (and supervisory authority under Art. 36 if residual risk remains high). |
| **Art. 44–49** — International data transfers | Safeguards for transfers outside the EEA. | • **Zero network transmission:** the plugin transmits no data to any third party, cloud, or region. All key material stays local to the device unless the host app explicitly uploads public keys or attestation chains. | If your backend or processors store/process registered public keys, user identifiers, or audit events outside the EEA, implement Art. 45 adequacy decisions or Art. 46 SCCs + Transfer Impact Assessments. |

---

## 4. Shared Responsibility Matrix

| Control Area | Plugin (`biometric_signature`) | Host App / Controller | Backend / Processor |
| --- | --- | --- | --- |
| Raw biometric templates | Never reads, stores, or transmits templates; delegates strictly to OS secure hardware. | Provides alternative non-biometric auth where required by law/accessibility. | Never receives biometric templates. |
| Lawful basis & consent (Art. 6, 7, 9) | Enforces `requireExplicitConsent` gate via in-memory records or caller-supplied `ConsentVerifier`. | Collects informed consent, displays privacy notices (Art. 13), persists consent/withdrawal durably, manages legal bases. | Stores consent proof and withdrawal history per controller instructions; blocks actions on withdrawn consent. |
| Data minimization & metadata hygiene (Art. 5) | Blocks email/PAN patterns in metadata when `forbidPiiInMetadata: true`; omits raw aliases/secrets from `ComplianceAuditEvent`. | Uses opaque pseudonymous aliases and subject IDs; keeps PII/PAN out of prompts and crash logs. | Minimizes stored attributes; enforces retention/deletion schedules. |
| Access & inventory (Art. 15) | `exportKeyInventory()` exports non-secret metadata only (`biometricDataStoredByPlugin: false`). | Orchestrates DSAR fulfillment combining device and backend views. | Exports registered public keys, enrollment history, consent logs, and audit events. |
| Erasure (Art. 17) | `eraseKeyData()` / `eraseAllUserData()` removes keys/metadata/temp files (platform-specific wiping) and returns verified `DataErasureReceipt`. | Triggers erasure on account deletion or consent withdrawal; handles retry when `verifiedRemoved == false`. | Deletes public keys, active challenges, sessions, and subject-linked records across primary DBs and backups per schedule. |
| Security & key policy (Art. 25, 32) | Applies regional presets and composable overlays (`pciDss`, `psd2Sca`, `nist80063Aal3`, `hipaa`) with strictest-wins merge. | Initializes compliance config at startup; sets backup/Keychain entitlements; avoids `decrypt()` when `forbidImmutableStringDecrypt` is needed. | Validates attestations, enforces minimum algorithm policy, verifies signatures against registered keys, terminates TLS 1.2+/1.3. |
| Cross-border transfers (Art. 44–49) | Performs zero network I/O. | Governs data-residency routing and user disclosures. | Hosts data in compliant regions; executes SCCs/DPAs with subprocessors. |

---

## 5. DPIA Inputs (GDPR Art. 35)

Use these technical facts and residual risks when drafting your DPIA:

1. **Data processed locally:** Asymmetric keys (hardware-backed where supported), wrapped software decryption keys/seeds (Android `noBackupFilesDir`, Apple Keychain `ThisDeviceOnly`), Windows Hello `KeyCredentialManager` entries, optional Android X.509 attestation chains, optional in-memory `BiometricConsentRecord`, and ephemeral payloads/signatures.
2. **Data NOT processed by the plugin:** Raw fingerprints, face images/templates, voiceprints, iris scans, location, advertising IDs, or network telemetry.
3. **Platform limitations to record in residual risk:**
   - **Windows Hello** supports RSA-2048 only. It cannot confirm enrollment binding or hardware backing. Regional key creation fails preflight when binding is required. The portable `tool/windows_alias_index_tests.cpp` suite covers alias helpers only. The Windows CI job builds the full Explorer with MSVC and WinRT.
   - **Apple RSA keys:** Software keys wrapped by Secure Enclave ECIES (`securityLevel: software`). Prefer `[KeyType.mlDsa65, KeyType.ecdsaP256]` and compose `ComplianceFramework.pciDss` / `psd2Sca` where hardware backing is mandatory.
   - **Android 12–14 `unlockedDeviceRequired`:** Platform Keystore bugs can cause `passcodeNotSet` or delete keys when screen lock is removed (see [`PCI_DSS_COMPLIANCE.md`](PCI_DSS_COMPLIANCE.md#5-known-limitations)). That is why the baseline `eu` (`gdpr`) preset leaves `requireHardwareBacked` and `requireUnlockedDevice` `false` while letting integrators opt in via overlays (`pciDss`, `nist80063Aal3`, or `policyOverrides`).
   - **macOS Keychain without entitlement:** Falls back to legacy file-based Keychain without `keychain-access-groups`; `deleteAllKeys()` intentionally does not delete unscoped items from the shared login keychain.
   - **Android legacy X-Wing remnants:** Digest-only remnants created without an alias index cannot be enumerated by `listKeyAliases()`. Retain the alias mapping or delete by original alias if migrating legacy installs.
   - **X-Wing post-quantum preview:** `DecryptionAlgorithm.xWing` implements `draft-connolly-cfrg-xwing-kem-11` (not yet finalized RFC/FIPS). Keep scoped to preview/evaluation deployments.
   - **Memory zeroization limits:** Wiping buffers in managed runtimes (Dart/JVM/Swift/OS paging) is best-effort. Enable `forbidImmutableStringDecrypt: true` when decrypting sensitive data so callers use `decryptBytes()` / `withDecryptedBytes()`.
   - **In-memory consent store:** `BiometricSignature.recordConsent(...)` does not persist across app restarts. Supply a `ConsentVerifier` backed by durable storage in production.

---

## 6. Hardened GDPR Integration Guide

Call only `configureGdpr` at startup in each isolate using the plugin. Use an opaque
account identifier. The host collects consent and persists the grant **before**
enrollment. The verifier must return that account's current record for the requested
purpose, version and region (`ComplianceRegion.eu` here). A local `recordConsent`
call cannot override a configured verifier.

```dart
import 'package:biometric_signature/biometric_signature.dart';

void configureGdpr({
  required String subjectId,
  required ConsentVerifier durableConsentVerifier,
  required ComplianceAuditSink auditSink,
}) {
  BiometricSignature.initialize(
    ComplianceConfig.forRegionCode(
      'DE',
      consentScope: ConsentScope(
        purpose: 'device-key-authentication',
        consentVersion: '2026-01',
        pseudonymousSubjectId: subjectId,
      ),
      policyOverrides: CompliancePolicy(forbidImmutableStringDecrypt: true),
      consentVerifier: durableConsentVerifier,
      auditSink: auditSink,
    ),
  );
}

// Call only after the user agrees and your verifier can read the grant.
Future<void> enrollDevice(String newAlias) async {
  final client = BiometricSignature();
  final config = CreateKeysConfig(failIfExists: true);
  final check = client.validateCreateKeys(keyAlias: newAlias, config: config);
  if (!check.isCompliant) throw StateError(check.violations.first.ruleId);
  final created = await client.createKeys(
    keyAlias: newAlias,
    config: config,
    promptMessage: 'Confirm biometric key setup',
  );
  if (created.code != BiometricError.success) {
    throw StateError('Enrollment failed (${created.code?.name ?? "unknown"})');
  }
}

// This inventory covers the entire installation.
Future<ComplianceKeyInventory> inspectInstallation() =>
    BiometricSignature().exportKeyInventory(checkValidity: true);

// Resolve the alias from the authenticated account's own records.
Future<void> removeAccountKey(String alias, {required bool confirmed}) async {
  if (!confirmed) return;
  final receipt = await BiometricSignature().eraseKeyData(keyAlias: alias);
  if (!receipt.verifiedRemoved) throw StateError('Key removal incomplete');
}

// Reserve this action for an explicit reset of ALL accounts.
Future<void> resetInstallation({required bool confirmedForAllAccounts}) async {
  if (!confirmedForAllAccounts) return;
  final receipt = await BiometricSignature().eraseAllUserData();
  if (!receipt.verifiedRemoved) throw StateError('Device reset incomplete');
}
```

Treat inspection, removal and reset as separate, authorized user actions. On a
shared installation, keep a host-side account-to-alias mapping and remove only
the affected account's aliases. Never share another account's inventory.
`eraseKeyData` leaves consent intact. `eraseAllUserData` spans **every alias**,
including the default key. By default it clears this isolate's grants before any
I/O. Pass `revokeConsent: false` only when retaining them is intentional.

Persist withdrawal in your own store first, then notify other isolates and call
`BiometricSignature.revokeConsent` with the affected region, purpose and subject.
Handle thrown inventory errors and incomplete receipts by retrying cleanup.
Remove corresponding backend records separately. See the [regional guide](REGIONAL_COMPLIANCE.md)
for worker initialization and existing key migration.
