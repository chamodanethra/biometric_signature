## [14.4.0] - 2026-12-30

This minor release adds optional regional policies for privacy and payment apps, with consent checks, audit events, a key inventory and verified erasure. Nothing changes for an app that doesn't opt in, apart from the small fixes below, and existing keys keep working. The policies are technical guardrails. They don't certify compliance with any law or standard.

### Upgrade notes

* **Rebuild the app** so the Dart and native code agree on the new fields in `KeyInfo`, `CreateSignatureConfig` and `DecryptConfig`.
* **From 14.2 or earlier,** follow [Upgrading to 14.3](https://github.com/chamodanethra/biometric_signature#upgrading-to-143) first. Android apps need newer SDK and build tool versions.
* **Source change:** hand-written classes that `implements BiometricSignature` need the four new instance methods listed below.

Before you opt in to a preset, check these points. The [regional guide](https://github.com/chamodanethra/biometric_signature/blob/main/doc/REGIONAL_COMPLIANCE.md#deploying-a-stricter-policy) has the details.

* **Existing keys are checked, never changed.** A key without the required properties returns `notSupported` before any prompt. Create its replacement under a new alias. On Android, iOS and macOS, keys made with the default options meet the regional presets. The PCI DSS overlay also needs hardware backing and proof that the key requires an unlocked device, which existing Android keys usually lack.
* **The default key type changes.** If you omit `keyTypes`, a preset creates ML-DSA-65 keys on newer devices and ECDSA P-256 keys on most others, instead of RSA-2048. Make sure your server can verify both, or set `keyTypes`.
* **Windows keys can't meet a regional preset,** because Windows Hello can't tie a key to the current biometric enrollment. Creating a key and signing both fail there.
* **Email addresses and card-like numbers are rejected** in prompts and key aliases. That can include an innocent 13 to 19 digit number.
* **Unknown region codes throw `FormatException`.** Decide what your app does in a market without a preset.

### Added

* `ComplianceConfig` selects a policy by region (`forRegion`, `forRegionCode`) or from your own rules (`custom`). There are 23 regional presets, and overlays for PCI DSS, PSD2, SAMA, HIPAA and NIST AAL3. Combining policies always keeps the stricter setting.
* `BiometricSignature.initialize` sets the default policy for an isolate, and `BiometricSignature(complianceConfig: ...)` sets it for one client.
* `recordConsent`, `revokeConsent` and `activeConsent` manage consent in memory, matched by region, purpose, account and notice version. A `ConsentVerifier` can read it from your own records instead. If the verifier fails, access is denied.
* `ComplianceAuditSink` receives events without aliases, payloads or key material. Pass `config` to `recordConsent` and `revokeConsent` to send their events to a client with its own configuration. A withdrawal also reaches every other configuration that recorded a withdrawn grant.
* `validateCreateKeys` checks key options without creating a key. `exportKeyInventory` describes the stored keys without their aliases. `eraseKeyData` and `eraseAllUserData` delete keys and confirm that they are gone.
* `KeyInfo.unlockedDeviceRequired` reports whether a key needs an unlocked device, or `null` if the platform can't tell. Before Android 36.1 it can only confirm keys created by 14.4.0 or later.

### Changed

* Android overwrites its own wrapped key files before deleting them. This is best effort on flash storage.

### Fixed

* Windows builds with Visual Studio 2026 (MSVC 14.50 and later), which failed with error `STL1011`. Older toolsets still use C++17.
* Windows `deleteAllKeys` also removes a temporary credential that an interrupted `simplePrompt` could leave behind.

### Examples and release checks

* API Explorer can switch region, overlays and consent, and shows the audit events. It starts with the EU preset. Use `--dart-define=COMPLIANCE_REGION=UNRESTRICTED` for the earlier behavior.
* Added [regional](https://github.com/chamodanethra/biometric_signature/blob/main/doc/REGIONAL_COMPLIANCE.md) and [GDPR](https://github.com/chamodanethra/biometric_signature/blob/main/doc/GDPR_COMPLIANCE.md) guides, and extended the [PCI DSS guide](https://github.com/chamodanethra/biometric_signature/blob/main/doc/PCI_DSS_COMPLIANCE.md).
* CI now compiles the Windows plugin and example with MSVC.

## [14.3.0] - 2026-12-29

This minor release adds opt-in key protection policies and helpers for clearing decrypted bytes. It also tightens input checks, updates native key storage and error handling, and fixes a way to lose a key on Android. Android now uses the stable `androidx.biometric` 1.4.0, which needs newer SDK and build tool versions.

### Android: raise your SDK and build tool versions first

**Android builds fail until your app meets these minimums.** They come from `androidx.biometric` 1.4.0, which replaces the pre-release `1.4.0-alpha05`.

| Setting | 14.2.0 | 14.3.0 |
| --- | --- | --- |
| `minSdk` | 23 | **24** (Android 7.0) |
| `compileSdk` | 35 | **36**, or **36.1** with Android Gradle Plugin 9.2 and later |
| Android Gradle Plugin | 8.6.0 | **8.9.1**, which needs Gradle 8.11.1 |
| Kotlin | 2.0 | **2.1.0** |

* **Android 6 is no longer supported.**
* **`^14.2.0` also accepts 14.3.0**, so `flutter pub upgrade` can bring it into your app. If you have to support Android 6 or can't raise these versions yet, set `biometric_signature: 14.2.0`, without the caret. That version [no longer gets security fixes](https://github.com/chamodanethra/biometric_signature/blob/main/SECURITY.md).
* Apps created with Flutter 3.35 or later already meet the minimums. The exception is Android Gradle Plugin 9.2 and later, where you have to set `compileSdk` to 36.1 yourself. Flutter 3.24.5 still works once your app sets the versions above.
* The [README](https://github.com/chamodanethra/biometric_signature#required-android-build-configuration) shows the lines to change and the build error for each version that is too low.
* The minimum versions for iOS, macOS and Windows are unchanged.

### Upgrade notes

* **Rebuild the app** so the Dart and native versions of `CreateKeysConfig` and `DecryptConfig` agree. The new policies are off by default and existing keys keep their original settings.
* **Check new key names.** Alongside the existing 128-byte UTF-8 limit, `createKeys` rejects whitespace-only names, dots, slashes, backslashes, control characters and bidirectional formatting controls. Existing keys keep working under their original names, and every other call accepts the same names as before. `failIfExists: true` still returns `keyAlreadyExists` for such a key. That now includes an existing key with an empty name or one over 128 bytes, for which 14.1 and 14.2 returned `invalidInput`.
* **Check prompts and payloads.** Each prompt field, including button labels, allows up to 512 UTF-16 code units and rejects line breaks, controls and bidirectional overrides, embeddings and isolates. It allows the direction marks that localized Arabic, Hebrew and Persian amounts contain. Signing and decryption accept at most 16 MiB per payload, measured before decoding text. Hex ciphertext must contain pairs of ASCII hex digits without separators. Invalid input returns `invalidInput` without prompting.
* **iOS and macOS need available biometrics** to create a biometric-only key with `setInvalidatedByBiometricEnrollment` (the default). During a lockout, or with Face ID denied for the app, `createKeys` returns the cause and keeps the existing key.
* **Android error codes:** without a screen lock, `createKeys` returns `passcodeNotSet` for a key that needs authentication. Without a usable biometric, it returns `notEnrolled` or `notAvailable` for a biometric-only key. Both used to return `unknown`, except that `enforceBiometric` and P-256 keys that decrypt with `classical` returned `notEnrolled` even without a screen lock.
* Use error codes for recovery. Native errors now omit more internal details, including paths and aliases.

### Added

* `CreateKeysConfig.requireHardwareBacked` checks signing keys and Android wrapping keys. Apple skips software RSA, so include P-256 or a supported ML-DSA type. Windows returns `notSupported` because the plugin cannot confirm TPM backing. **Use a fresh alias with `failIfExists: true`** when rotating keys. Android can only check hardware backing after generating the key, when a previous key under the same alias may already be gone.
* `CreateKeysConfig.unlockedDeviceRequired` requires an unlocked device on Android API 28+ and restricts non-interactive keys on iOS and macOS. Android API 24–27 returns `notSupported` when this option is enabled, and Android 12 to 14 return `passcodeNotSet` without a screen lock. Android recommends the option from Android 15. The [README](https://github.com/chamodanethra/biometric_signature#createkeysconfig-options) lists its limits on Android 12 to 14.
* `DecryptConfig.allowLegacyRsaPkcs1: false` disables PKCS#1 v1.5 decryption for eligible legacy RSA keys. Existing fallback rules still apply when omitted.
* `withDecryptedBytes` overwrites the decrypted bytes after the callback completes or throws. `decryptBytes` now returns a writable copy, which you can clear with `zeroizeBytes`. Clearing is best effort and cannot erase other copies, such as the platform channel's read-only reply.

### Changed

* `androidx.biometric:biometric` goes from the pre-release `1.4.0-alpha05` to the stable `1.4.0`. Prompt buttons and error codes work as before.
* `kotlinx-coroutines-android` goes from 1.10.2 to 1.11.0, which also needs Kotlin 2.1.

### Fixed

* Android no longer loses the existing key when `createKeys` can't create its replacement because there is no screen lock or, for a biometric-only key, no enrolled biometric. It used to delete the old key first and then fail, even with default options.
* Android stores new wrapped EC keys and public keys outside app backups, still reads older files and limits bulk cleanup to plugin key files.
* Android release builds of apps with `compileSdk` 37 keep the callbacks that receive fingerprint results on Android 8.1 and older, and on Samsung devices with Android 9 for signing and decryption. R8 removed them, so prompts there couldn't react to a finger. `androidx.biometric` 1.4.0 comes with the missing R8 rule.
* iOS and macOS read the enrolled biometrics before replacing a key that depends on them, and roll back key creation if required enrollment metadata cannot be saved. Authentication errors during RSA decryption no longer trigger a legacy padding retry.
* Windows checks the result of opening a Windows Hello credential before continuing a prompt and retries registry enumeration when the alias index changes during a read.

### Examples and release checks

* API Explorer includes the new policy options in its controls and copied calls. The unpublished finance companion validates payment windows and nonces, masks account references and can require hardware backing or enrollment binding.
* Added a [security policy](https://github.com/chamodanethra/biometric_signature/blob/main/SECURITY.md), a [PCI DSS integration guide](https://github.com/chamodanethra/biometric_signature/blob/main/doc/PCI_DSS_COMPLIANCE.md) and offline checks that can generate a CycloneDX inventory. X-Wing remains in preview.

## [14.2.0] - 2026-12-25

This minor release adds a custom fallback button to biometric prompts. It fixes a crash and failing bulk deletion on iOS and macOS, and a way to lose a P-256 key on Android. It also reports more precise error codes. Some of those codes changed for every app, so read the upgrade notes first.

### Upgrade notes

* **Source change:** `BiometricError` has a new value, `userFallback`, so an exhaustive `switch` over it needs the new case or a default. More values may follow in minor releases. Existing enum indexes are unchanged.
* **Rebuild the app.** `CreateKeysConfig`, `CreateSignatureConfig`, `DecryptConfig` and `SimplePromptConfig` have a new field. Rebuild so the Dart and native code agree.
* **Android error codes:** a prompt that the system cancels (5) returns `systemCanceled` instead of `userCanceled`. Sending the app to the background usually still returns `userCanceled`. Insufficient storage (4) returns `unknown` instead of `systemCanceled`, and a sensor that becomes unavailable while the prompt is open (1) returns `notAvailable` instead of `unknown`.
* **iOS and macOS error codes:** when its prompt fails, `createKeys` with `enforceBiometric` returns the cause, such as `lockedOut`, `notEnrolled`, `passcodeNotSet` or `notAvailable` (for example, Face ID denied for the app). It used to return `userCanceled` every time. P-256 decryption and RSA key unwrapping can return `userCanceled`, `lockedOut` or `authenticationFailed` where they returned `unknown`. On macOS, a Touch ID keyboard that isn't paired or connected is `notAvailable` instead of `unknown`.
* **`attestationErrorCode` is now also set when `createKeys` fails** because the key can't be attested. It then has the same value as `code`, and `attestationError` has the details. A `notAvailable` or `notSupported` without it has another cause, such as an unavailable sensor. If your code takes a non-null `attestationErrorCode` to mean that an unattested key was created, check `code` as well.

### Added

* **Custom fallback button.** On prompts that accept only biometrics, `fallbackButtonText` labels a button for another way to continue, such as "Use PIN instead". Tapping it returns the new `BiometricError.userFallback`. On Android it takes the place of the Cancel button. iOS and macOS keep Cancel and add the button when the system offers a fallback, for example after failed Face ID scans. The option is ignored on Windows and when the device credential is allowed. [Prompt errors](https://github.com/chamodanethra/biometric_signature#prompt-errors) lists the results of each button and the keys that ignore the label on iOS and macOS.

### Fixed

* **iOS and macOS:** `simplePrompt` with an empty `promptMessage` no longer crashes the app, and neither does `createKeys` with `enforceBiometric`. A blank message now shows the default text on every prompt. On Android, an empty one made the call return `unknown` without a prompt.
* **Android:** cancelling the prompt while replacing a P-256 key that decrypts with `classical` no longer loses the old key. Creating such a key now prompts before anything is deleted, and only once: with `enforceBiometric` it used to prompt twice. The AES key that protects the decryption key is now made in app memory and imported into the Keystore, where it can only decrypt, as for X-Wing keys. Existing keys keep working.
* **iOS and macOS:** `listKeyAliases` and `deleteAllKeys` work when the app's Keychain holds an item that needs the user, such as an X-Wing key with `requireAuthentication` (the default) or a password that another library keeps behind Face ID. In 14.1.0, such an item made `listKeyAliases` throw `notAvailable` and `deleteAllKeys` return `false` without deleting anything.
* **iOS and macOS:** the `createKeys` prompt offers the passcode when `useDeviceCredentials` is true. Its passcode button was always hidden.
* **Android:** a blank `cancelButtonText` shows "Cancel".

### Examples

* Passwordless Login and Step-up Banking offer attestation choices only when attestation is what failed. When biometrics are unavailable, for example because Face ID was denied, they point to a device check instead of a retry that can't work.
* The device check in Passwordless Login no longer crashes on devices that report a fingerprint or face.
* The API Explorer has a `fallbackButtonText` field on its Keys, Sign, Decrypt and Prompt screens.

## [14.1.0] - 2026-12-15

This minor release adds post-quantum decryption keys (preview), `decryptBytes`, `DecryptConfig.info` and Android biometric hardware reporting. It also hardens key storage, migration and cleanup on every platform. It contains everything in 14.1.0-dev.1 to dev.3, listed below, plus the security fixes in this entry. Coming from 14.0.0, read the upgrade notes first. Coming from a dev build with X-Wing keys, check [Enabling X-Wing](https://github.com/chamodanethra/biometric_signature#enabling-x-wing) before updating.

### Upgrade notes

* **Rebuild the app.** The new `BiometricAvailability.biometricHardware` field changes the result format. Rebuild so the Dart and native code agree.
* **Key aliases are validated.** `createKeys` returns `invalidInput` without prompting for an empty alias, one containing a NUL character or one longer than 128 UTF-8 bytes. Keys that earlier releases created under such names (except NUL) keep working for signing, decryption, `getKeyInfo` and `deleteKeys` once the key store confirms they exist; an empty name also needs its own entry in `listKeyAliases`. Otherwise `getKeyInfo`, `biometricKeyExists` and `deleteKeys` throw `ArgumentError`, and signing and decryption return `invalidInput`. To rotate a legacy alias, create a key under a valid name and migrate data before deleting the old key.
* **Windows:** pass `null` for the default key; an empty string no longer selects it. `createKeys` returns `notAvailable` before prompting if the alias can't be recorded, `listKeyAliases` throws `notAvailable` when an alias index can't be read, and `deleteAllKeys` returns `false`. Packaged apps record aliases in app settings with a registry fallback; unpackaged apps use the registry.
* **Temporary store errors are reported.** `getKeyInfo`, `biometricKeyExists` and `listKeyAliases` can throw a `PlatformException` with code `notAvailable` where they used to report no key. Retry before treating a key as missing. `deleteAllKeys` returns `false` when cleanup is incomplete.
* **Legacy PKCS#1 v1.5 decryption is narrower.** Android tries it only when the key's Keystore entry authorizes that padding. iOS and macOS allow it only for interactive keys created before 11.1.0 or migrated from v2.x, and pin an alias to OAEP after its first successful OAEP decryption. If the plugin can't confirm or save that restriction, it returns `notAvailable` and withholds the plaintext.
* **macOS apps with `keychain-access-groups`** keep policy metadata, wrapped RSA keys and ML-DSA records bundle-scoped in the Data Protection Keychain. Records from earlier releases are read without a prompt and kept until their scoped copy is saved. Restore the entitlement before using, replacing or deleting a key that was created with it.
* Android prompts requested while the app is in the background fail with `notInteractive`. Apple keys created before 13.0.0 report `requiresAuthentication: null` and can report `authenticationType: unknown`.
* **Source changes:** an exhaustive `switch` over `DecryptionAlgorithm` needs the new `xWing` case or a default, and classes that `implements BiometricSignaturePlatform` need `decryptBytes`.

### Added

* `BiometricAvailability.biometricHardware` lists the face, fingerprint and iris hardware Android reports, regardless of enrollment or prompt strength. Android returns an empty list when it reports none of these features. Other platforms return `null`.
* **Post-quantum decryption keys (preview):** `DecryptionAlgorithm.xWing` creates an X-Wing (ML-KEM-768 + X25519) decryption key beside any signing key, used through standard HPKE (RFC 9180). Apps that don't ask for it are unaffected. Android and Apple OS versions before 26 need the opt-in portable engine. See [Post-Quantum Decryption (X-Wing)](https://github.com/chamodanethra/biometric_signature#post-quantum-decryption-x-wing). Its storage and APIs may still change before it leaves preview.
* **`decryptBytes(payload:)`** returns binary plaintext in `DecryptResult.decryptedBytes`, with every key that can decrypt.
* **`DecryptConfig.info`** binds an X-Wing payload to its purpose.

### Fixed

* Android `simplePrompt` now uses the same authenticators it checked for availability. An explicit `BiometricStrength.weak` accepts Class 2 or 3 biometrics. Previously the prompt always requested Class 3. The default and all key operations still require Class 3 for biometric authentication.
* The example's Device tab refreshes when the strength changes and shows Android hardware separately from the estimated prompt types.
* Android opens RSA decryption with the padding the key authorizes and fails closed when it can't tell. Invalidation and missing-authentication errors are no longer retried with another padding, and padding failures share one `Decryption failed` message.
* Apple authenticates and reads a v2.x RSA key before migrating it, so a cancelled prompt changes nothing, and a rollback removes the EC wrapper first. ML-DSA aliases are reserved before their key is saved and keep their marker until deletion is verified.
* Windows reserves an alias before Windows Hello prompts, never returns a partial alias list, keeps the original credential names so existing keys stay reachable, and still reads the `__default__` marker written before 13.3.0.
* The README's server verification snippets require a fresh, single-use challenge, parse Base64 strictly, accept only 2048- and 3072-bit RSA keys and return `false` on malformed input. A warning explains what `openssl dgst` doesn't check.
* The API Explorer no longer sends a payload sealed to a key that a later `createKeys` or `deleteKeys` replaced, which Android reported as `invalidInput`. Its Decrypt screen reads the new key and asks you to encrypt again. The examples' `invalidInput` guidance now names the X-Wing causes.

## [14.1.0-dev.3] - 2026-12-12

This pre-release builds on 14.1.0-dev.2 and hardens X-Wing key storage, recovery and registration. To try it, use `biometric_signature: ^14.1.0-dev.3`. If your app uses X-Wing, check the build settings below before upgrading.

### Upgrade notes

* **Portable X-Wing now requires a build opt-in.** Apps using dev.1 or dev.2 keys should set `biometricSignature.xwing=true` on Android and `BIOMETRIC_SIGNATURE_XWING=true` on Apple deployments that need the portable engine. See [Enabling X-Wing](https://github.com/chamodanethra/biometric_signature#enabling-x-wing) for Swift Package Manager and CocoaPods. Apple OS 26+ with Xcode 26+ can use CryptoKit alone. ML-DSA signing and classical decryption remain independent.
* Existing intact X-Wing pairs retain their keys, SPKI and ciphertext format. A verified decryption attempts to bind a preview pair to its current signer. Test upgrades before rollout. Older plugin versions cannot manage all new storage records. Restore a missing provider before attempting recovery.
* Rotate with a fresh alias and `failIfExists: true`. Same-alias replacement can lose the prior key once retirement starts. Keep the registered suite, generation and fingerprints on the server.

### Fixed

* Android and Apple serialize key operations across Flutter engines in one process and check the signer and decryption records together. Detected incomplete X-Wing pairs keep the alias occupied, withhold public keys and block classical fallback. Unreadable key metadata can raise a `notAvailable` platform exception. Single and bulk deletion report cleanup failures.
* Android syncs sealed records and their directory before committing the Keystore binding. If a preview upgrade lost the new file, a verified decryption can finish the upgrade from the original pair. A corrupt replacement still fails verification.
* Android lists indexed X-Wing remnants even if the signing key is gone. It distinguishes permanently unusable keys from temporary Keystore errors and reports effective enrollment behavior for credential-enabled keys.
* Android builds without the X-Wing provider keep the stored algorithm and withhold the recipient public key. The Gradle property accepts `true` or `false` regardless of case or surrounding whitespace and rejects other values.
* Android prompts always answer, so a pending prompt can't stall other key operations. A prompt requested while the app is in the background fails with `notInteractive`, one whose activity is destroyed stops waiting, and `simplePrompt` waits for other prompts instead of taking over their result.
* Apple checks individual Keychain accounts during bulk removal, separates policy and RSA metadata for the unnamed alias and the literal `default`, and rejects HPKE info before legacy RSA migration. Ambiguous old settings cannot establish how a user authenticated. An RSA signer whose public key was set aside keeps its X-Wing key, and its next signature restores the public key.
* Apple resolves duplicate metadata after an app rollback, preserves legacy v2.x RSA decryption when stale settings have no owner, and reports inaccessible ML-DSA records as `notAvailable`. Modern RSA keys still require OAEP.
* Apple keys created before 13.0.0 can report `authenticationType: unknown` even after successful authentication. When the required policy record is missing or unreadable, `getKeyInfo` leaves `requiresAuthentication` unset.
* Both Apple podspecs now use the repository’s `biometric_signature-v<version>` Git tag format for their source.
* The README senders validate the X-Wing SPKI before raw import, including Java with Bouncy Castle 1.86 and 1.87. Clarified software seed handling, enrollment limits, HPKE Base mode and the scope of signing-key attestation.

### Examples and verification

* Secure Vault binds X-Wing registration to an expiring, single-use challenge. It checks the live pair and registration before writing or replacing sealed items and preserves cached data on failed cleanup.
* The examples offer a retry when key information is unavailable and retain records after incomplete deletion. Secure Vault distinguishes a damaged X-Wing pair from a missing provider.
* Added lifecycle, provider-selection and upgrade tests, plus CI checks for vendoring, native packaging, platform key operations and sender interoperability.

## [14.1.0-dev.2] - 2026-12-12

A pre-release of 14.1.0, with everything in 14.1.0-dev.1. `flutter pub add` and a `^14.0.0` constraint keep resolving to 14.0.0; to try this version, name it: `biometric_signature: ^14.1.0-dev.2`.

### Fixed
* **Android: Flutter no longer lists this plugin as one that applies the Kotlin Gradle Plugin.** On AGP 9, Flutter 3.44 and later printed `WARNING: Your app uses the following plugins that apply Kotlin Gradle Plugin (KGP): biometric_signature` and said future versions would fail such builds. The warning came from a text match on `android/build.gradle`, not from what ran: the plugin applies `kotlin-android` only where AGP has not already supplied Kotlin. The build file now applies both plugins through `pluginManager`, which Flutter's scan does not match, so on every Flutter version the plugin keeps deciding about Kotlin itself. What gets applied is unchanged. Verified on AGP 8.9.1/Gradle 8.12/Flutter 3.24.5, and on AGP 9.1.0/Gradle 9.3.1/Flutter 3.47.9 with `android.builtInKotlin` both `false` (what Flutter's app template writes) and `true` (the AGP 9 default).

## [14.1.0-dev.1] - 2026-12-08

A pre-release of 14.1.0. `flutter pub add` and a `^14.0.0` constraint keep resolving to 14.0.0; to try this version, name it: `biometric_signature: ^14.1.0-dev.1`.

### Added
* **Post-quantum decryption keys.** RSA-OAEP and ECIES ciphertexts can be recorded today and decrypted once a large quantum computer exists. `DecryptionAlgorithm` gains `xWing`: listed in `CreateKeysConfig.decryptionAlgorithms`, it creates a decryption key for X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-11), whose ciphertexts stay confidential as long as either of the two algorithms holds. Nothing changes for an app that doesn't list it.
  * The X-Wing key is a second key beside the signing key, of any `KeyType`, ML-DSA included. `isHybridMode` is `true`, `decryptionAlgorithm` is `xWing` and `decryptingPublicKey` is a SubjectPublicKeyInfo with the OID `1.3.6.1.4.1.62253.25722`, as Bouncy Castle encodes X-Wing keys: a fixed 24-byte header, then the raw 1216-byte key.
  * It takes part in the selection like `classical`, and works beside every key type: `keyTypes: [mlDsa65, ecdsaP256]` with `decryptionAlgorithms: [xWing, classical]` gives ML-DSA-65 with X-Wing where both exist, P-256 with X-Wing where only ML-DSA is missing, and P-256 with ECIES where X-Wing is. With `xWing` as the only entry, a device without it returns `notSupported` before any prompt and before the key under the alias is deleted, never a classical key.
  * Senders use standard HPKE (RFC 9180): base mode, KEM X-Wing (`0x647a`), HKDF-SHA256, AES-256-GCM, with the payload being the 1120-byte encapsulated key followed by the ciphertext. That is what Go 1.26's `crypto/hpke`, CryptoKit on iOS 26 / macOS 26 and Bouncy Castle 1.86+ produce, so a server needs no code from this plugin.
  * An alias with an X-Wing key decrypts X-Wing payloads only. Its signing key only signs, on iOS and macOS too, and on Android it gets no decryption purpose.
  * Creating the key never prompts. Decrypting prompts with the policy the key pair was created with, and a biometric enrollment change invalidates it together with the signing key.
  * Works on every Android, iOS and macOS version the plugin supports. iOS 26 / macOS 26 and later use CryptoKit; older systems and Android use [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.1.0 and an X25519 derived from TweetNaCl, both shipped in the package. A key is the same 32-byte seed for both, so it survives an OS update.
  * **It is a software key guarded by hardware**, like the iOS/macOS RSA key and the Android hybrid EC key: no secure hardware holds X-Wing keys today. At rest the seed is encrypted under a decrypt-only Android Keystore AES key (the record is in the app's no-backup directory), or is a Keychain item behind access control on iOS/macOS. Nothing in front of it is public-key cryptography. To decrypt, it is released after authentication, used in the app's process and cleared. `securityLevel` keeps describing the signing key.
  * `supportedDecryptionAlgorithms()` reports `xWing` only after the plugin's X-Wing code has reproduced known answers on the device. Windows never reports it: its keys only sign.
* **`decryptBytes(payload:)`** takes the ciphertext as bytes and returns the plaintext bytes in the new `DecryptResult.decryptedBytes`. It works with every key that can decrypt, so binary data no longer has to be base64-encoded before it is encrypted.
* **`DecryptConfig.info`**: the HPKE `info` an X-Wing key's payload was sealed with (up to 65535 bytes), which ties a payload to its purpose. A non-empty value with a classical key returns `invalidInput`.
* **Platform interface:** `BiometricSignaturePlatform` gains `decryptBytes`. It throws `UnimplementedError` until implemented, so implementations that extend the class keep compiling. Classes that implement the interface, which mocks usually do, need the new method.

### Changed
* **`DecryptionAlgorithm` has a new value**, so an exhaustive `switch` over it needs the new case or a default.
* **Android: the plugin now builds a small native library**, `libbiometric_signature_xwing.so` (about 50 to 75 KB per ABI, C only, aligned for 16 KB pages), because Android has no X-Wing or ML-KEM API. Apps therefore run a CMake/NDK step when they build, with tools the Android Gradle Plugin downloads if they are missing. To build without it, set `biometricSignature.xwing=false` in the app's `android/gradle.properties`: X-Wing is then reported as unsupported and nothing else changes. The library is loaded only when an X-Wing key is first asked about or used.
* **iOS/macOS: the plugin now has a C target** (`biometric_signature_xwing`, Swift Package Manager) or C source file (CocoaPods) with the same code. There is nothing to configure.
* **A payload that an X-Wing key can't open returns `invalidInput`**, not `unknown`: too short to be an HPKE payload (before any prompt), not sealed to this key with this `info`, or modified (after it). `decrypt()` with an X-Wing key also returns `invalidInput` for a plaintext that isn't UTF-8 text; use `decryptBytes` for those. Classical keys behave as before.

### Documentation
* The README has a [Post-Quantum Decryption (X-Wing)](https://github.com/chamodanethra/biometric_signature#post-quantum-decryption-x-wing) section: the wire format, sealing a payload from Go, Swift and Java, what protects the key, and what moving existing data to it involves (rotating what was already sent, binding the key at registration, refusing downgrades).
* The decryption overview no longer says that secure hardware always performs the decryption: it says which keys decrypt inside it and which are released for the operation.

### Examples
* **API Explorer:** the Device screen lists X-Wing among the decryption algorithms; the Keys screen offers it in the `decryptionAlgorithms` choice and has a *Post-quantum decryption (X-Wing)* preset, and *Best available* asks for it ahead of classical decryption; the Decrypt screen can call `decryptBytes`, takes an HPKE `info`, and seals with HPKE when the key is an X-Wing key.
* **Secure Vault:** a third vault key type, X-Wing. Items are sealed with HPKE in one payload of any length and revealed with `decryptBytes`; the signing key signs a statement binding the X-Wing key at registration, which the simulated server verifies; the server refuses a classical key for a device that registered an X-Wing key; and the key status screen can move a classical vault to a post-quantum key, after saying what can't be carried over.
* `examples_shared` has pure-Dart reference implementations (not constant-time) of ML-KEM-768, X25519, X-Wing and this HPKE suite, checked against the HPKE test vectors Go ships and against payloads from Go, CryptoKit and Bouncy Castle. `EncryptionTarget.resolve` picks HPKE for an X-Wing key before anything platform-specific, and `SoftwareBiometricPlatform` creates and uses X-Wing keys.
* Device tests: `integration_test/xwing_decryption_test.dart` in the example app (`flutter test integration_test/xwing_decryption_test.dart -d <device>`), and an Android instrumented test in `BackgroundSigningTest` where Bouncy Castle seals to the key the plugin reported and a background engine opens the payload.

## [14.0.0] - 2026-12-08

A key's algorithm and size are now one value, `KeyType`, and `createKeys` takes lists in order of preference, so it picks what the device supports instead of the app asking first. The names this replaces are removed, not deprecated. Keys that already exist are not affected. [Migrating from v13 to v14](https://github.com/chamodanethra/biometric_signature#migrating-from-v13-to-v14) has a table of every replacement.

### Changed (breaking)
* **`KeyType` replaces `SignatureType`** and names the size too: `rsa` is now `rsa2048` and `ecdsa` is `ecdsaP256`. `rsa3072`, `ecdsaP384`, `mlDsa65` and `mlDsa87` keep their names.
* **`CreateKeysConfig.keyTypes` replaces `signatureType`.** It lists the key types you accept in order of preference, and `createKeys` creates the first one the device supports: `[KeyType.mlDsa65, KeyType.ecdsaP256]` gives an ML-DSA-65 key where the device has them and a P-256 key everywhere else. `KeyCreationResult.keyType` says which one it was. The default is `[KeyType.rsa2048]`, so a call without it creates what it did before. If the device supports none of the listed types, `createKeys` returns `notSupported` before any prompt and leaves the key under the alias in place. An empty list is `invalidInput`.
* **`CreateKeysConfig.decryptionAlgorithms` replaces `enableDecryption`.** It lists what the key should decrypt with, in order of preference; without it the key is created to sign. The one algorithm so far is `DecryptionAlgorithm.classical`, which is what `enableDecryption: true` asked for: RSA-OAEP for RSA keys and ECIES for P-256 keys. `createKeys` goes through `keyTypes` in order and takes the first type the device supports that can decrypt with a listed algorithm. A type that can't is passed over, so `keyTypes: [mlDsa65, ecdsaP256]` with `decryptionAlgorithms: [classical]` creates a P-256 key that decrypts with ECIES, also on a device that has ML-DSA. If no listed type can, the result is `notSupported`, before any prompt and with the existing key left in place.
* **`supportedKeyTypes([typesToCheck])` replaces `isSignatureTypeSupported`.** It returns the set of types that are supported, out of all of them or out of the ones asked about. The new `supportedDecryptionAlgorithms([algorithmsToCheck])` does the same for decryption algorithms.
* **Results report `keyType` instead of `algorithm` and `keySize`** (`KeyCreationResult`, `SignatureResult`, `KeyInfo`) **and `decryptionAlgorithm` instead of `decryptingAlgorithm` and `decryptingKeySize`** (`KeyCreationResult`, `KeyInfo`). `decryptionAlgorithm` is what the alias decrypts with, and `null` for a key that can't decrypt. It no longer describes a second key only: on Android a key reports `classical` when it was created to decrypt, whether that is an RSA key or a P-256 key with its hybrid decryption key; on iOS and macOS every RSA and P-256 key reports it, because those keys can always decrypt. It is always `null` on Windows. `isHybridMode` and `decryptingPublicKey` are unchanged.
* **Windows no longer creates an RSA key for an EC request.** `SignatureType.ecdsa` used to produce an RSA-2048 key there. `createKeys` now only creates a type that is in `keyTypes`: `[KeyType.ecdsaP256]` returns `notSupported` on Windows, and `[KeyType.ecdsaP256, KeyType.rsa2048]` creates the RSA-2048 key.
* **Asking for a key that decrypts where none can be created returns `notSupported`.** Windows used to ignore `enableDecryption` and return a key that can't decrypt. On Android, iOS and macOS, `enableDecryption` with `ecdsaP384` or an ML-DSA type used to return `invalidInput`; with only such types listed, the result is now `notSupported`.
* **Platform interface:** `BiometricSignaturePlatform` has `supportedKeyTypes` in place of `isSignatureTypeSupported`, and the new `supportedDecryptionAlgorithms`. Both throw `UnimplementedError` until implemented.

### Documentation
* The README's [Key Types](https://github.com/chamodanethra/biometric_signature#key-types) section replaces Signature Types, and a new [Creating a key that decrypts](https://github.com/chamodanethra/biometric_signature#creating-a-key-that-decrypts) section shows how the two lists combine.
* [Migrating from v13 to v14](https://github.com/chamodanethra/biometric_signature#migrating-from-v13-to-v14) lists every replacement and the behaviour that changed, and how to derive v13's `algorithm` and `keySize` values from a `KeyType` for a server or database that still expects them.

### Examples
* **API Explorer:** the Keys screen takes `keyTypes` and `decryptionAlgorithms` as ordered lists and shows which combination this device will create, or that it supports none, before the call. A *Best available* preset lists the key types strongest first. The Device screen shows `supportedKeyTypes()` and `supportedDecryptionAlgorithms()`.
* **Passwordless Login** and **Step-up Banking** create their keys with `[KeyType.ecdsaP256, KeyType.rsa2048]`, which gives each platform the key it had before. **Secure Vault** lists exactly the key type the user chose, created to decrypt.
* **Secure Vault:** *Check again*, on the setup and key status screens, no longer trips a Flutter assertion in debug builds. Its `setState` callback returned the future it assigned.
* `examples_shared`: `EncryptionTarget.resolve` takes the names of a key's `keyType` and `decryptionAlgorithm`, and `SoftwareBiometricPlatform` picks from the preference lists as the plugin does. With `decryptionAlgorithm`, the resolver no longer offers RSA-OAEP for an Android RSA key that was not created to decrypt: its public key looks the same as one that was.
* Device tests: `integration_test/signature_types_test.dart` is now `key_types_test.dart`, and the Android instrumented `SignatureTypesTest` is `KeyTypesTest`. Both cover the preference lists. The Dart test also creates RSA-2048, P-256 and RSA-3072 keys that decrypt classically and has the plugin open what `examples_shared` seals to them.

## [13.4.0] - 2026-12-08

### Added
* **Post-quantum and stronger signing keys.** `SignatureType` gains four values. `rsa` (RSA-2048) and `ecdsa` (P-256) are unchanged, and `rsa` is still the default.
  * `mlDsa65` and `mlDsa87` create ML-DSA (FIPS 204) keys, which sign with the pure variant and an empty context string. Android creates them in the keystore's TEE, on Android 17+ devices whose TEE runs KeyMint 5 or later. iOS and macOS create them in the Secure Enclave on iOS 26+ / macOS 26+, through CryptoKit, with the same access control as P-256 keys and no P-256 key alongside. `algorithm` is `"ML-DSA-65"` or `"ML-DSA-87"`, `keySize` is the public key size (15616 or 20736 bits), and `publicKey` is a SubjectPublicKeyInfo like every other key. These keys only sign.
  * `rsa3072` creates an RSA-3072 key that signs with PKCS#1 v1.5 and SHA-256, like `rsa`. Android creates it in the TEE; iOS and macOS use the same software key wrapped by a Secure Enclave key as for `rsa`.
  * `ecdsaP384` creates an ECDSA P-384 key that signs with SHA-384, in the Android TEE. It isn't available on iOS and macOS, where the Secure Enclave only holds P-256 keys, and it only signs.
  * StrongBox only implements RSA-2048 and P-256, so Android creates the new types in the TEE on every device, including those that have StrongBox. `securityLevel` reports where a key ended up.
  * Windows Hello only creates RSA-2048 keys, so Windows rejects the four new types. `ecdsa` still creates an RSA key there, as before.
* **`isSignatureTypeSupported(type)`** says whether `createKeys` can create a key of exactly that type on this device, without a prompt. ML-DSA support depends on the OS version and the secure hardware. On iOS and macOS every type needs a Secure Enclave, so a Mac without one supports none. Android checks for API 37, the `android.hardware.hardware_keystore` feature at version 500 and the keystore's ML-DSA key generator; iOS and macOS generate one throwaway Secure Enclave key per process to find out. On Windows it is `true` for `rsa` only.
* **A type the device can't create now fails with `notSupported`**, before any prompt and before the key already stored under the alias is deleted. Apart from `ecdsa` on Windows, the plugin never creates another algorithm than the one asked for. `enableDecryption` with `ecdsaP384` or an ML-DSA type returns `invalidInput` in the same way, and `decrypt()` returns `notSupported` for an ML-DSA key.
* **Platform interface:** `BiometricSignaturePlatform` gains `isSignatureTypeSupported`. It throws `UnimplementedError` until implemented, so implementations that extend the class keep compiling. Classes that implement the interface, which mocks usually do, need the new method.

### Changed
* **`SignatureType` has new values**, so an exhaustive `switch` over it needs the new cases or a default. More may follow in minor releases, as its documentation now says.
* **iOS/macOS:** the plugin now imports CryptoKit. Its ML-DSA types only exist in the Xcode 26 SDKs: with an older Xcode the plugin still builds, and reports the ML-DSA types as unsupported.
* **iOS/macOS:** `keySize` for RSA keys is read from the key instead of being a fixed 2048.

### Documentation
* The README has a [Signature Types](https://github.com/chamodanethra/biometric_signature#key-types) table (Key Types since 14.0.0), backend verification snippets that pick the algorithm from the registered key (Node.js, Python, Go and OpenSSL; RSA, ECDSA P-256 / P-384 and ML-DSA), and a guide to algorithm agility and replacing a key through key aliases.

### Examples
* **API Explorer:** the Device screen calls `isSignatureTypeSupported` for every type, and the Keys screen offers all six, says what each one is on the current platform and flags the ones the device can't create.
* **Passwordless Login:** the server's accepted algorithms and minimum RSA size are a policy instead of a fixed list, and an account's key can be upgraded to a stronger algorithm from the app: the new key is created under a fresh alias, the old key authorizes it, the new key proves possession, and only then is the old one retired.
* **Step-up Banking:** `KeySetup` takes a `signatureType`; the bank already verified with whatever algorithm the registered key has.
* `examples_shared` has a pure-Dart ML-DSA-65 / ML-DSA-87 (key generation, signing, verification), checked against OpenSSL, CryptoKit, NIST's ACVP vectors and signatures made in a Secure Enclave. Its verifier and its software test platform handle all six types.
* The example app has a device integration test for every signature type, `integration_test/signature_types_test.dart` (`flutter test integration_test/signature_types_test.dart -d <device>`), and an Android instrumented test, `SignatureTypesTest`, that does the same against the keystore directly.

## [13.3.0] - 2026-10-24

### Added
* **Where a key lives, and its effective policy.** New `KeySecurityLevel` enum (`strongBox`, `trustedEnvironment`, `secureEnclave`, `secureHardware`, `software`).
  * `KeyInfo` and `KeyCreationResult` gain `securityLevel`, so apps can tell whether a key ended up in StrongBox, the TEE, the Secure Enclave or software. Before, that depended on the device and wasn't reported. Android reads it from the keystore's `KeyInfo`. Android 9–11 can't tell StrongBox from the TEE, so keys on devices with StrongBox report `secureHardware` there. iOS/macOS report `secureEnclave` for EC keys and `software` for RSA keys, whose private key is stored encrypted by the Secure Enclave but signs in app memory. Windows reports `null`.
  * `KeyInfo` also gains `requiresAuthentication`, `invalidatedByBiometricEnrollment` and `allowsDeviceCredentials`: the key's effective policy, which can differ from what `CreateKeysConfig` asked for. For example, Android 10 and older ignore `useDeviceCredentials`, and an iOS/macOS key that accepts the passcode is never invalidated by enrollment changes.
* **`listKeyAliases()`** lists the aliases that have a key, without a prompt, with the default alias as `null`. Use it to find keys your app's records have lost, e.g. iOS/macOS keychain keys that survived an uninstall. On Windows it only finds aliases tracked in the app's settings, which an uninstall deletes, so after a reinstall only the default key is found.
* **`cancelButtonText` now works on iOS and macOS** for `createKeys` (with `enforceBiometric`), `createSignature`, `createSignatureFromBytes`, `decrypt` and `simplePrompt`, through `LAContext.localizedCancelTitle`. It used to be Android-only.
* **`biometricAuthAvailable(biometricStrength:)`.** Android checked only for strong (Class 3) biometrics, so a device whose only biometric is Class 2 reported `canAuthenticate: false` even though `simplePrompt` with `BiometricStrength.weak` works there. The default stays `strong`; iOS, macOS and Windows ignore it. Use `weak` only before `simplePrompt`: a Class 2 biometric can never unlock a key, so signing, decryption and key creation with `enforceBiometric` always need a strong one.
* **Platform interface:** `BiometricSignaturePlatform` gains `biometricAuthAvailableWithStrength` and `listKeyAliases`. Both have default implementations, so implementations that extend it keep compiling and working: `biometricAuthAvailableWithStrength` falls back to `biometricAuthAvailable()`, and `listKeyAliases` throws `UnimplementedError` until implemented. Classes that implement the interface instead, such as mocks using `MockPlatformInterfaceMixin`, need to add both, as with any new platform method.

### Fixed
* **Android: a key created with `requireAuthentication: false` couldn't sign or decrypt without a foreground activity.** `createSignature`, `createSignatureFromBytes` and `decrypt` returned `unknown` ("Foreground activity required") as soon as no activity was attached, although such a key never shows a `BiometricPrompt`. So a background `FlutterEngine`, such as one handling a notification action while the app is closed, couldn't sign with the app's silent device key. The activity check now runs only before a prompt, so these keys work with no activity attached. Keys that need authentication still return "Foreground activity required" without an activity, and `createKeys` and `simplePrompt` still need one. Because the check runs later, a missing key (`keyNotFound`) is now reported ahead of a missing activity, and so is an empty payload (`invalidInput`) when signing. ([#86](https://github.com/chamodanethra/biometric_signature/pull/86))
* **Android: decrypting with a `requireAuthentication: false` RSA key now uses the same OAEP parameters as other keys.** That path built its own cipher, which named only the SHA-256 main digest and left the MGF1 digest to an undocumented AndroidKeyStore default, the reliance 13.0.0 removed from decryption with keys that prompt. It now pins SHA-256 and MGF1 SHA-1 too, and falls back the same way when a key doesn't accept that. The parameters are the ones AndroidKeyStore applied before, so existing ciphertext still decrypts.
* **Windows: a key under the alias `__default__` was mistaken for the default key.** The plugin records each alias that has a key in the app's settings, and it recorded the default key as `__default__`, the same as a named alias of that name. So `deleteAllKeys` never deleted a key named `__default__`, `deleteKeys` on the default key stopped tracking it, and `listKeyAliases` reported it as the default alias. The default key is no longer recorded, because it is always checked directly, so every alias, `__default__` included, is handled as itself. Settings written by earlier versions keep working.

### Examples
* The example app has an Android instrumented test, `BackgroundSigningTest`, that creates `requireAuthentication: false` keys with an activity attached, then signs with an EC key and decrypts with an RSA key from a second `FlutterEngine` that never had one. Run it on a device or emulator with `./gradlew :app:connectedDebugAndroidTest` from `example/android`.
* The iOS example apps no longer crash at launch on iOS 27. iOS 27 doesn't launch an app built with Xcode 27 unless it adopts the UIScene life cycle, and the examples hadn't. Flutter's own scene support (`FlutterSceneDelegate`) isn't available in Flutter 3.24.5, which the examples also build with, so each app's `AppDelegate.swift` now runs a `FlutterEngine` that a `SceneDelegate` shows, with the scene declared in `Info.plist`. This works with Flutter 3.24.5 and newer versions alike.

## [13.2.0] - 2026-09-30

### Added
* **Optional key attestation.** New `CreateKeysConfig.attestationMode` decides what `createKeys` does when `attestationChallenge` is set but the key can't be attested:
  * `enforceOnChallenge` (default): fails, as in 13.1.0.
  * `enforceOnChallengeIfSupported`: creates an unattested key when the device or platform can't attest keys (`notSupported`, including iOS, macOS and Windows), but still fails on transient keystore failures (`notAvailable`). Android 7–12 report transient failures as `notSupported`, so this mode falls back there.
  * `preferred`: creates an unattested key on any attestation failure.
  * `disabled`: ignores the challenge.
  * When a mode falls back, the key is created in the same call, with no second prompt, and the new `KeyCreationResult.attestationErrorCode` (`notSupported` or `notAvailable`) and `attestationError` say why. Every mode except `disabled` still returns `invalidInput` for an empty or over-128-byte challenge.

### Changed
* **An invalid `attestationChallenge` now returns `invalidInput` on every platform.** An empty or over-128-byte challenge used to return `notSupported` on Android 6 (API 23), iOS, macOS and Windows. The challenge length is now checked first, in every mode except `disabled`.

## [13.1.0] - 2026-09-27

### Added
* **Android hardware key attestation.** Fixes [#69](https://github.com/chamodanethra/biometric_signature/issues/69).
  * New `CreateKeysConfig.attestationChallenge` (`Uint8List`, 1–128 bytes, Android 7.0+). When set, `createKeys` passes it to `KeyGenParameterSpec.Builder.setAttestationChallenge`, and returns the keystore's X.509 attestation chain for the new signing key in the new `KeyCreationResult.attestationCertificateChain` (`List<Uint8List>`, DER, leaf first). The plugin doesn't parse the chain; verify it on your server — see the README's "Hardware Key Attestation" section.
  * `getKeyInfo` returns the same chain in the new `KeyInfo.attestationCertificateChain` for keys created with a challenge. The chain is recognised by the key attestation extension (OID `1.3.6.1.4.1.11129.2.1.17`) on its leaf; unattested keys report `null`.
  * Attestation is an explicit opt-in, so `createKeys` fails instead of returning an unattested key:
    * `invalidInput` for an empty or over-128-byte challenge, and `notSupported` on Android 6 (API 23). Both are checked before any existing key is touched.
    * `notSupported` when the keystore can't attest the key, and `notAvailable` for a transient keystore failure (e.g. attestation keys not provisioned yet — retry later with a fresh challenge). The transient case is detected on Android 13+; older versions report `notSupported`. As with any key-creation failure, the existing key under the alias has already been deleted by then; use `failIfExists` or a fresh alias to keep it.
    * If StrongBox key generation fails, the plugin retries once in the TEE. The chain's `attestationSecurityLevel` shows which one produced the key.
  * In hybrid mode (`ecdsa` + `enableDecryption`) only the keystore EC signing key is attested; the software decryption key cannot be.
  * **iOS/macOS/Windows**: setting `attestationChallenge` returns `notSupported` without touching existing keys, instead of being ignored like other platform-specific fields — ignoring it would hand back an unattested key the caller believes is attested. Apple has no public API to attest an individual Secure Enclave key, and Windows attestation is not implemented.
  * No new `BiometricError` values.

### Fixed
* **Android: a failed hybrid-mode `createKeys` could leave a signing-only key behind.** If the AES master key failed to generate after the EC signing key was created (`ecdsa` + `enableDecryption`), `createKeys` returned an error but left the EC key under the alias, so `getKeyInfo` reported a non-hybrid EC key there (with an attestation chain, if a challenge was set). The partially created keys are now deleted before the error is returned, as they already were for failures later in key creation, and also if the Flutter engine detaches while the keys are being generated.

* **Android: a missing key was reported as `unknown` instead of `keyNotFound`.** Signing or decrypting with an alias that has no key (or whose hybrid-mode decryption key is gone) threw a generic exception that fell through to `unknown`. These cases now return `keyNotFound`, as they already did on iOS, macOS and Windows.
* **iOS/macOS: `getKeyInfo` couldn't return the public key of an RSA key, and reported it as hybrid.** In RSA mode the RSA private key is stored wrapped by the Secure Enclave key, and its public key wasn't persisted, so `getKeyInfo` returned `publicKey: null` (reading it back would have needed a prompt). The public key is now stored at creation, so `getKeyInfo` returns the same key `createKeys` did. Keys created by earlier versions store it on their next successful sign or decrypt.
  * `isHybridMode` is now `false` for these keys in both `createKeys` (previously unset) and `getKeyInfo` (previously `true`). The same RSA key signs and decrypts, so this isn't hybrid mode (separate signing and decryption keys) as the field is defined, and it now matches Android's RSA mode. Encrypt RSA-OAEP payloads against `publicKey`; the README previously said `decryptingPublicKey`, which is `null` for these keys.
* **iOS/macOS: a key invalidated by a biometric enrollment change was never reported as `keyInvalidated`.** Signing or decrypting with a `.biometryCurrentSet` key after a face/fingerprint was enrolled or removed surfaced whatever the Secure Enclave returned, usually `unknown` or `authenticationFailed`, so apps couldn't tell that the key had to be re-created. The plugin now compares the enrollment snapshot saved at key creation before prompting, and returns `keyInvalidated` without showing a prompt, as Android does. `getKeyInfo(checkValidity: true)` uses the same check, which also fixes two false reports of an invalid key:
  * A key created with `useDeviceCredentials: true` uses `.userPresence`, which the device passcode can always satisfy, so an enrollment change never invalidates it. It was nevertheless recorded as invalidatable and reported `isValid: false` after one. Such keys are no longer recorded or reported as invalidatable.
  * Biometric lockout, and keys created before v8.1.0 (always `.biometryAny` or `.userPresence`), no longer report `isValid: false`.

* **`createSignature` and `decrypt` now reject an empty payload before any prompt.**
  * **iOS/macOS `createSignature` signed an empty payload.** `createSignature(payload: '')` went on to sign zero bytes, where Android and Windows return `invalidInput`. It now returns `invalidInput` ("Payload is required") before any key lookup or prompt, as `createSignatureFromBytes` already did. Android still also rejects a whitespace-only string; iOS, macOS and Windows sign it.
  * **iOS/macOS `decrypt` checked the payload only after accessing the key**, in RSA mode after the user had authenticated. An empty or whitespace-only payload then failed with `unknown` or `invalidInput` ("Invalid payload"), depending on the format. Both now return `invalidInput` ("Payload is required") before any key lookup or prompt, as on Android.
  * **Android `decrypt` returned `unknown` for an empty payload when no activity was in the foreground**, because it checked for the activity first. It now checks the payload first, as `createSignature` does.
  * Windows `decrypt` is unchanged: it returns `notAvailable`, since Windows doesn't support decryption.
* **iOS/macOS: RSA-mode `decrypt` could return garbage as a successful result.** When RSA-OAEP decryption failed, `decrypt` fell back to PKCS#1 v1.5, for ciphertext made for keys created before v11.0.0. Current iOS and macOS releases decrypt PKCS#1 v1.5 with implicit rejection: invalid ciphertext yields pseudorandom bytes instead of an error. So corrupted or tampered OAEP ciphertext fell through to the fallback, and roughly once in 100 to 300 attempts `decrypt` returned `success` with a meaningless, often empty, string (measured on iOS 26.5, iOS 27 and macOS 27).
  * Keys created with v11.1.0 or later now decrypt RSA-OAEP only, as Android keys created since v11.0.0 always have. If your server still encrypts PKCS#1 v1.5 for such keys, switch it to RSA-OAEP with SHA-256 and MGF1-SHA-256 (see "Encrypting a payload" in the README); PKCS#1 v1.5 ciphertext now fails with `unknown`.
  * Keys created before v11.1.0, and keys migrated from v2.x, keep the PKCS#1 v1.5 fallback, so their existing ciphertext still decrypts. Keys from 11.0.x can't be told apart from older ones, so they keep it too. The fallback now checks the padding itself (RFC 8017), so invalid ciphertext is rejected instead of turning into garbage.
* **`decrypt` reported a malformed payload only after the user had authenticated.** In RSA mode on iOS/macOS, and for every key that needs authentication on Android, the payload was decoded only after the prompt. It's now decoded first: input that isn't valid for `payloadFormat` returns `invalidInput` before any key access or prompt. So does input that can't be an ECIES payload (too short, or not starting with an uncompressed ephemeral key) for Android hybrid keys and iOS/macOS EC keys, once the key checks pass. It used to fail only later, sometimes with `unknown`.
  * Base64 is decoded strictly: spaces, tabs and line breaks are still ignored, but any other character outside the standard alphabet makes the payload invalid. Both platforms used to drop such characters and decode the rest, so `A!Q==` decoded as `AQ==` and `....` as nothing.
* **README: the ECIES section said no per-platform branch was needed.** It is: Android derives a 16-byte AES key and a 12-byte GCM IV from the shared secret with empty shared info, while Apple's `eciesEncryptionStandardX963SHA256AESGCM` uses the ephemeral public key as shared info, derives only the key, and uses a 16-byte zero IV. A payload encrypted for one platform fails on the other. "Encrypting a payload" now gives both, and notes that `decrypt` returns UTF-8 text.

### Examples
* The example apps are rebuilt around what the plugin does beyond a biometric prompt; see [EXAMPLES.md](https://github.com/chamodanethra/biometric_signature/blob/main/EXAMPLES.md). `example/` is now an API Explorer covering every method, option, format and error code, and the scenario apps (`passwordless_login`, `banking_app`, and `secure_vault`, formerly `document_signer`) verify signatures and Android attestation chains in an in-process mock server instead of only checking that a signature is non-empty.
* The example apps now target iOS 15.0 and macOS 12.0, the oldest versions Xcode 27 builds for. The plugin itself still supports iOS 13.0 and macOS 10.15.
  * Xcode 27 also fails on pods that declare an older minimum, including this plugin's, so the examples' Podfiles raise pod targets to the app's in `post_install`. Flutter 3.47 and later do this for you; on older versions, an app that builds with Xcode 27 through CocoaPods needs the same step.

## [13.0.0] - 2026-07-25

### Added
* **Two new descriptive `BiometricError` causes**: `authenticationFailed` (an attempt that didn't succeed — unrecognised biometric or the platform couldn't process it; retrying usually works) and `notInteractive` (the prompt couldn't be shown, e.g. the app is backgrounded). Whether to retry or degrade is left to the consumer.

### Changed (breaking)
* Errors that used to surface as `unknown` are now classified more precisely:
  * **iOS**: `authenticationFailed` and the observed `-1000` code → `authenticationFailed`; `notInteractive` → `notInteractive`; app-cancel → `systemCanceled`; `-1018` and keychain `errSecInteractionNotAllowed` → `notAvailable`; keychain `errSecAuthFailed` → `authenticationFailed`.
  * **Android**: `UNABLE_TO_PROCESS` (2) and "key user not authenticated" → `authenticationFailed`. Pruned keystore ops and `TIMEOUT` (3) stay `unknown` with the enriched message; the retry-once for pruned ops still applies.
* Adding enum values is breaking for exhaustive `switch`es on `BiometricError`.
* **`CreateKeysConfig.setInvalidatedByBiometricEnrollment` now defaults to `true` on every platform.** The default diverged per platform: Android used `true`, iOS/macOS used `false`, so the same `createKeys` call produced keys with different lifetimes on each platform. All platforms now default to `true`, matching AndroidKeyStore's own default for auth-bound keys (`mInvalidatedByBiometricEnrollment = true`) and the flag's documented security intent. Fixes [#70](https://github.com/chamodanethra/biometric_signature/issues/70).
  * **Android**: unchanged.
  * **iOS/macOS**: a `createKeys` call that leaves the flag unset now produces a `.biometryCurrentSet` Secure Enclave key instead of `.biometryAny`, so the key is permanently invalidated when a face/fingerprint is enrolled or removed and the app must create a new key and re-enroll its public key. Pass `setInvalidatedByBiometricEnrollment: false` to keep the previous behaviour. Use `getKeyInfo(checkValidity: true)` to detect an invalidated key before signing.
  * The flag remains ignored on Windows, and is ignored when `requireAuthentication` is `false` — a key created without a user-authentication constraint carries no biometry binding, so it is neither invalidated nor reported as invalid on enrollment changes.

### Fixed
* **Android: an explicit `setInvalidatedByBiometricEnrollment: false` was silently ignored.** `KeyManager.configureInvalidation` only ever called `KeyGenParameterSpec.Builder.setInvalidatedByBiometricEnrollment(true)` and skipped the call entirely for `false`. Since AndroidKeyStore's own default is `true`, opting out left the platform default in place and the key was still permanently invalidated on the next biometric enrollment — with no error to indicate the request had been dropped. The setter is now always called with the caller's value (API 24+; API 23 has no setter and always invalidates).

* **Android: the plugin failed to configure under Android Gradle Plugin 9.** AGP 9 ships "built-in Kotlin" — it supplies the Kotlin toolchain itself — and rejects `kotlin-android` with *"The 'org.jetbrains.kotlin.android' plugin is no longer required for Kotlin support since AGP 9.0"*, so `android/build.gradle` aborted at `apply plugin: "kotlin-android"`. AGP 9 also removed `kotlinOptions {}` from the Android extension. The plugin now applies `kotlin-android` only when AGP has not already registered a `kotlin` extension, and sets the JVM target through `kotlin { compilerOptions { jvmTarget } }`, which works on both toolchains. Verified building on AGP 8.9.1/Gradle 8.12/Flutter 3.24.5, and on AGP 9.3.1/Gradle 9.6.1/Flutter 3.44.8 with `android.builtInKotlin` both `true` (the AGP 9 default) and `false` (what Flutter's AGP 9 migrator writes). Fixes [#78](https://github.com/chamodanethra/biometric_signature/issues/78).
  * `compileSdk` stays at `35`: a library's `compileSdk` is a floor for its consumers, not a ceiling, so apps on `compileSdk` 36/37 already build against it. Raising it would force every consuming app to raise theirs.
  * On AGP 9, Flutter prints `WARNING: ... plugins that apply Kotlin Gradle Plugin (KGP): biometric_signature`. It is a text match on this plugin's build file, not a reflection of what runs, and is safe to ignore — see the README.
* `lintOptions {}` (deprecated) replaced with the equivalent `lint {}` block.

### Fixed(android): pin RSA-OAEP MGF1 digest to SHA-1 for decryption

AndroidKeyStore defaults to SHA-1 for the MGF1 digest in RSA-OAEP, even when SHA-256 is used as the main digest. To prevent future platform changes from making existing ciphertexts undecryptable, this change explicitly pins the RSA-OAEP parameters.

## [12.1.0] - 2026-06-24

### Changed
* **Signing failures now report a meaningful error code instead of `unknown` (iOS/macOS).** `createSignature` previously hard-coded `code: .unknown` on every `SecKeyCreateSignature` failure, discarding the real cause. `classifySigningError` now walks the `CFError`'s `NSUnderlyingErrorKey` chain and maps the first layer it recognises — `LAErrorDomain` via `mapLAError`, `NSOSStatusErrorDomain` (e.g. `errSecUserCanceled` / -128) via `mapSecError` — so a cancelled or unavailable signing prompt surfaces `BiometricError.userCanceled` / `BiometricError.notAvailable` regardless of whether the cancel arrives as the top-level `CFError`, an OSStatus layer, or a nested `LAError` (e.g. a localized `"Authentifizierung abgebrochen."` cancel). The `"Signing Error: …"` message is additionally enriched with the full `domain:code` chain (e.g. `… [CryptoTokenKit:-4 -> com.apple.LocalAuthentication:-2]`) so any still-unmapped failure is self-describing in logs. Both the RSA and EC signing paths are covered.
* **Android `UNKNOWN` errors are no longer flattened to a constant string.** `ErrorMapper.safeErrorMessage` used to collapse every unmapped failure to `"Biometric operation failed"`, throwing away both the numeric `BiometricPrompt` code and the original `errString`. The `UNKNOWN` branch now appends whatever context is available, e.g. `"Biometric operation failed (code=3 msg=…)"`, keeping failures diagnosable in logs without an API/schema change.

### Added

* **Non-interactive (no user authentication) keys via `CreateKeysConfig.requireAuthentication`.** Defaults to `true` (existing behaviour). When set to `false`, the key pair is created without a use-time user-authentication constraint and can be used to sign/decrypt **without any biometric or device-credential prompt** — useful for a device-bound key that lives alongside an interactive (biometric) key under a different `keyAlias`.
  * **Android**: the keystore key is generated without `setUserAuthenticationRequired(true)` (and without per-operation auth / invalidation), and `createSignature`/`decrypt` detect the key's `KeyInfo.isUserAuthenticationRequired` and skip the `BiometricPrompt` entirely.
  * **iOS/macOS**: the Secure Enclave key is created with only `.privateKeyUsage` access control (no `.biometryAny`/`.userPresence`) and `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so signing/decryption never prompt while the device is unlocked.
  * **Windows**: ignored — Windows Hello always authenticates.
  * **Security note**: a non-interactive key provides device binding ("something you have") only; it does not verify user presence and cannot satisfy inherence-based SCA requirements.

* **New `createSignatureFromBytes` method:** Introduced a high-level API to request biometric signatures directly over raw binary payloads (`Uint8List`), supporting secure challenge-response and transaction validation patterns across Android, iOS/macOS and Windows.
* **Binary Challenge-Response Demo Card:** Added a demonstration card inside the example app showcasing the complete secure random nonce generation and direct signing workflow.
* **Android: three more `BiometricPrompt` error codes are classified.** `ErrorMapper.mapToBiometricError` now maps `ERROR_NO_BIOMETRICS` (11) → `notEnrolled`, `ERROR_HW_NOT_PRESENT` (12) → `notAvailable`, and `ERROR_SECURITY_UPDATE_REQUIRED` (15) → `securityUpdateRequired`. `ERROR_TIMEOUT` (3) and `ERROR_VENDOR` (8) intentionally remain enriched-`UNKNOWN` so their volume can be observed before assigning a dedicated bucket.
* **Android: error-source markers.** Failures now carry a short source tag so a "couldn't even show the prompt" failure isn't mistaken for a signing failure: `[src=prompt cred=<allowDeviceCredentials>]` for real `onAuthenticationError` callbacks, `[src=availability]` for `canAuthenticate` pre-checks, and `[src=launch]` for setup/launch failures (e.g. the host is not a `FragmentActivity`). `CancellationException` is passed through unchanged so coroutine cancellation semantics and its `userCanceled` classification are preserved.

### Fixed
* **Android: transient Keystore operation pruning during signing is now retried.** The crypto-bound signing operation is opened at `prepareSignature()` and held open across the entire `BiometricPrompt` interaction. While a device-credential (PIN/pattern) prompt is showing, the app is backgrounded and its operation has the lowest pruning resistance, so `keystore2` can evict it (`INVALID_OPERATION_HANDLE` / `"outcome: Pruned"`) whenever another operation needs a slot — which previously surfaced as a hard `"Biometric operation failed"`. Since the key is intact, `createSignature` now detects this specific transient failure (`ErrorMapper.isPrunedOperationError`) and transparently re-runs begin → authenticate → sign once before giving up. Pruning is contention-based, not a timeout, so it can strike no matter how long the user takes on the credential screen.

## [12.0.1] - 2026-05-28

### Fixed
* **Android prompt customization fields are now honored on `createKeys`, `createSignature`, and `decrypt`.** The Dart API and Pigeon schema have always exposed `promptSubtitle`, `promptDescription`, and `cancelButtonText` on `CreateKeysConfig` / `CreateSignatureConfig` / `DecryptConfig`, and the README documented them, but the Android plugin was silently dropping them — `createKeys` and `decrypt` hard-coded `null, null, "Cancel"` into the `BiometricPrompt`, and `createSignature` hard-coded `null` for the description. All three are now threaded through to `BiometricPrompt.PromptInfo.Builder`. Fixes [#67](https://github.com/chamodanethra/biometric_signature/issues/67).
* **Release-build biometric type detection on Android.** Added ProGuard/R8 keep rules for `androidx.biometric.BiometricManager#getStrings(int)` and `BiometricManager$Strings#getButtonLabel()` / `getPromptMessage()` / `getSettingButtonLabel()`, which are invoked via reflection by `BiometricPromptHelper.detectBiometricTypes` to disambiguate face/fingerprint/iris on devices that advertise multiple BIOMETRIC_STRONG modalities. Without these rules, R8 would rename or strip the methods in release builds and the label-matching path would silently fall back to feature-flag-only detection.

## [12.0.0] - 2026-05-09

### Changed
* **Lowered minimum Flutter to `3.24.5` / Dart to `3.5.0`.** The plugin resolves on Flutter 3.24.5 with a small Android build-config override in the consuming app — Flutter 3.24.5's defaults (`flutter.compileSdkVersion = 34`, `flutter.ndkVersion = "23.1.7779620"`, `flutter.minSdkVersion = 21`) are below what `androidx.biometric:1.4.0-alpha05` and modern AndroidX plugins require. Set `compileSdk = 35`, `ndkVersion = "27.0.12077973"`, and `minSdk = 23` in your app's `android/app/build.gradle.kts`. See README → "Required Android build configuration" for the exact snippet.
* **Android `minSdk` lowered to 23**, the floor required by `androidx.biometric` for `BiometricPrompt`.
* **Android `compileSdk` lowered to 35** (from 36). The plugin no longer requires Android SDK Platform 36 or AGP 8.9.1 — `compileSdk = 35` and AGP `8.6.0` are sufficient.
* **`androidx.biometric:biometric` downgraded from `1.4.0-alpha06` → `1.4.0-alpha05`**, which only requires `compileSdk 35` and AGP `8.6.0`. Plugin's buildscript classpath also dropped to AGP `8.6.0` to match.
* **Pigeon dev dependency loosened** from `25.3.2` → `^25.3.2`.

### Fixed
* **iOS `shouldMigrate: true` against an existing EC key no longer errors.** Previously, setting `shouldMigrate: true` on `CreateSignatureConfig` / `DecryptConfig` against a v10+ EC-only key (no legacy v2.x RSA in the keychain) triggered a misfired migration that returned `RSA private key not found in Keychain`. The migration is now auto-detected from keychain state instead of a caller-supplied flag, so the misfire scenario is structurally unreachable. Fixes [#65](https://github.com/chamodanethra/biometric_signature/issues/65).

### Removed (Breaking)
* **Custom fallback options on the biometric prompt (Android 15+).** The `androidx.biometric` API for `Fallback.CustomOption`, `Fallback.ICON_TYPE_*`, and `AuthenticationResult.CustomFallbackSelected` only exists in `1.4.0-alpha06+`, which forced `compileSdk = 36`. Removed entirely so the plugin can run on broader tooling.
  * Removed `BiometricFallbackOption` class.
  * Removed `BiometricError.fallbackSelected` enum value.
  * Removed `fallbackOptions` field from `CreateKeysConfig`, `CreateSignatureConfig`, `DecryptConfig`, and `SimplePromptConfig`.
  * Removed `selectedFallbackIndex` and `selectedFallbackText` fields from `SignatureResult`, `DecryptResult`, and `SimplePromptResult`.
* **`shouldMigrate` flag on `CreateSignatureConfig` and `DecryptConfig`.** The iOS Secure Enclave migration from v2.x unwrapped RSA keys is now auto-detected (see Fixed above). Apps no longer need to opt in — and no longer can opt in incorrectly. Pigeon-bridged removal, so existing call sites that pass `shouldMigrate: true` or `shouldMigrate: false` will fail to compile until the parameter is dropped.

### Migration from 11.x
* If you were using `BiometricFallbackOption` to render Android 15+ custom fallback buttons, you now need to drive that fallback behaviour from your own UI (e.g. catch the negative-button cancel, then present a Flutter sheet listing the alternatives). The plugin's standard `cancelButtonText` and `allowDeviceCredentials` flow still work everywhere they did before.
* If you were branching on `BiometricError.fallbackSelected` or reading `selectedFallback*` fields, those code paths can be deleted — they will never fire from the new plugin version.
* Delete the `shouldMigrate:` line from any `CreateSignatureConfig(...)` / `DecryptConfig(...)` constructor calls. The plugin auto-detects whether a legacy v2.x RSA key exists and migrates it on the first sign/decrypt call when appropriate.

## [11.1.0] - 2026-04-17

### Added
* **`isDeviceLockSet()` API:** New method on `BiometricSignature` to check whether a device-lock credential is configured. Android uses `KeyguardManager.isDeviceSecure()` (authoritative). iOS/macOS evaluate `LAPolicy.deviceOwnerAuthentication`; `true` means "set or indeterminate" — a stronger guarantee surfaces via the reactive `BiometricError.passcodeNotSet` during the next operation. Windows reports Windows Hello availability via `KeyCredentialManager.IsSupportedAsync()`, not a generic screen-lock state — see the dartdoc for details.
* **`AuthenticationType` reporting:** New `AuthenticationType` enum (`credential`, `biometric`, `unknown`) plus an `authenticationType` field on `KeyCreationResult`, `SignatureResult`, `DecryptResult`, and `SimplePromptResult`. Authoritative on Android (from `BiometricPrompt.AuthenticationResult`). Inferred on Apple platforms from the key's stored `useDeviceCredentials` flag and biometric hardware availability; returns `.unknown` when the stored flag is unavailable rather than falsely reporting `.biometric`. Always `.unknown` on Windows.
* **`BiometricError.passcodeNotSet`:** Dedicated error code for "device has no screen lock / passcode configured", distinct from `notAvailable`.

### Fixed
* **iOS/macOS `authenticationType` inference:** The `useDeviceCredentials` flag is now persisted in the keychain at key-creation time and read during sign/decrypt, replacing the previous signing-time heuristic that could not produce an accurate result.
* **iOS/macOS keychain accessibility:** The `DeviceCredentialsSetting` keychain item is now created with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, matching the lifetime of the Secure Enclave key it accompanies and keeping the flag device-local.
*  https://github.com/chamodanethra/biometric_signature/issues/62 was fixed.

### Changed
* **Breaking (behavioural) — Android error mapping:** `ERROR_NO_DEVICE_CREDENTIAL` (cause code 14) now maps to `BiometricError.passcodeNotSet` instead of `BiometricError.notAvailable`. Consumers that were pattern-matching on `BiometricError.notAvailable` to drive a "no screen lock" UX must update their switch statements to handle `BiometricError.passcodeNotSet`. This is a minor-version bump because the Dart API surface is unchanged; only the runtime error value differs.
* **Breaking (behavioural) — iOS/macOS error mapping:** `kLAErrorPasscodeNotSet` now maps to `BiometricError.passcodeNotSet` instead of `BiometricError.notAvailable`. Same migration guidance as above.

## [11.0.2] - 2026-04-02

* Documentation updates.
* Bug fixes.

## [11.0.1] - 2026-03-28

### Fixed
* Fixed macOS SPM issue.

## [11.0.0] - 2026-03-28

### Added
* **Named Key Aliases:** All key operations (`createKeys`, `createSignature`, `decrypt`, `deleteKeys`, `getKeyInfo`, `biometricKeyExists`) now accept an optional `keyAlias` parameter, allowing apps to manage multiple independent key pairs (e.g., one for auth, one for payment signing).
* **Key Overwrite Protection:** `CreateKeysConfig.failIfExists` prevents accidental key replacement. When `true`, `createKeys()` fails with `BiometricError.keyAlreadyExists` if a key with the specified alias already exists.
* **Delete All Keys:** New `deleteAllKeys()` method removes all plugin-managed keys across all aliases.
* **Custom Fallback Options (Android 15+):** All config classes (`CreateKeysConfig`, `CreateSignatureConfig`, `DecryptConfig`, `SimplePromptConfig`) now support `fallbackOptions` — a list of `BiometricFallbackOption` items that appear as custom buttons on the biometric prompt. When the user taps a fallback option, the result contains `BiometricError.fallbackSelected` with `selectedFallbackIndex` and `selectedFallbackText`.
* **OAEP Padding for RSA:** RSA encryption now uses OAEP padding with PKCS#1 v1.5 fallback for improved security.
* **Atomic File Writing:** Sensitive key material writes use atomic file operations to prevent data corruption.

### Fixed
* **`KEY_INVALIDATED` Error Mapping:** `BiometricError.keyInvalidated` is now correctly returned when keys have been invalidated by biometric enrollment changes on Android.
* **Android Coroutine Dispatching:** Key management operations now use proper coroutine dispatchers (IO for file/crypto operations).
* **CancellationException Handling:** Structured concurrency is preserved — `CancellationException` is always rethrown, preventing callbacks to a detached Flutter engine.
* **Hybrid Key Cleanup:** If the second biometric authentication fails during hybrid key creation, partially-created keys are now cleaned up.

### Changed
* **Modularized Android Architecture:** Extracted Android plugin into focused helper classes (`BiometricPromptHelper`, `CryptoOperations`, `ErrorMapper`, `FileIOHelper`, `FormatUtils`, `KeyManager`).
* **Unified macOS/iOS Plugin:** Consolidated Swift plugin code using conditional compilation (`#if os(macOS)`) to support both platforms from a single source file.
* **Refined ProGuard Rules:** Updated Android ProGuard/R8 rules for better compatibility.

## [10.2.0] - 2026-03-03

* Enhance biometric key security on iOS/macOS.
* Enforce CryptoObject usage for Android signatures.
* Add Android ProGuard rules.

## [10.1.0] - 2026-02-19

* Added Swift Package Manager (SPM) support for iOS and macOS plugin integration.
* Migrated iOS/macOS native source layout to `Package.swift` + `Sources/<plugin_name>/`.
* Updated Pigeon generation output paths for Darwin host code to match the SPM layout.
* Updated CocoaPods podspecs to remain compatible alongside SPM.
* Updated package and platform version references/documentation.
* **Fix:** Enhanced biometric type detection for android.

## [10.0.0] - 2026-02-06

* **Breaking:** Added new `BiometricError` enum values; consumers using exhaustive switches must handle the new cases(security update required, not supported, system canceled, prompt error).
* **Feature:** Added `simplePrompt()` for lightweight biometric authentication without cryptographic operations.
* **Fix:** Improved Android error handling and prompt robustness.
* **Fix:** Aligned iOS/macOS error mapping with Android.
* **Docs:** Updated README and usage examples.

## [9.0.3] - 2026-01-25

* Reduced published package size by ~45%.

## [9.0.2] - 2026-01-24

* **Package Optimization:** Reduced published package size significantly:
  - Converted `assets/logo.png` (1.0 MB) to `assets/logo.jpeg` (120 KB), reducing image size by ~90%
  - Added `.pubignore` to exclude example applications (`banking_app`, `document_signer`, `passwordless_login`) from published package
  - Total package size reduced from ~2 MB to ~535 KB
* **Maintenance:** Updated version references across all platform files and documentation.
* Minor bug fix.
* Enhanced the passwordless login example.
* Added "Migration Guide" section to the README.md.

## [9.0.1] - 2025-12-21

* **Feature:** Added "Biometric Decryption" section to `README.md` with a detailed lifecycle diagram (`usecase-2.png`) and process description.
* **Improved:** Enhanced Windows platform documentation to clarify `KeyCredentialManager` usage, TPM backing, RSA-2048 constraints, and lack of decryption support.
* **Metadata:** Updated `pubspec.yaml` description to explicitly include supported platforms and Windows Hello.
* **Maintenance:** Updated Android native dependency.

## [9.0.0] - 2025-12-18

* **Breaking**: Method signature changes:
  - `createKeys()` now takes `config`, `keyFormat`, `promptMessage` parameters
  - `createSignature()` now takes `payload`, `config`, `signatureFormat`, `keyFormat`, `promptMessage` parameters
  - `decrypt()` now takes `payload`, `payloadFormat`, `config`, `promptMessage` parameters

* Moved cross-platform parameters into unified config objects:
  - `signatureType`, `enforceBiometric`, `setInvalidatedByBiometricEnrollment`, `useDeviceCredentials` now in `CreateKeysConfig`
  - Each field is documented with which platform(s) it applies to

### Architecture - Type-safe Communication with Pigeon
* **Breaking**: Migrated entire platform communication layer to [Pigeon](https://pub.dev/packages/pigeon).
* **Breaking**: Replaced raw string/map returns with structured strongly-typed objects:
  - `KeyCreationResult`: Contains `publicKey`, `error`, and `code`.
  - `SignatureResult`: Contains `signature`, `publicKey`, `error`, and `code`.
  - `DecryptResult`: Contains `decryptedData`, `error`, and `code`.
  - `BiometricAvailability`: detailed availability status including enrolled biometric types and error reasons.
* **Breaking**: Standardized `BiometricError` enum across all platforms.

### API Improvements
* **Breaking**: `biometricAuthAvailable()` now returns a `BiometricAvailability` object instead of a raw string.
* Removed legacy `signature_options.dart`, `decryption_options.dart` and old config classes.
* Enhanced error handling with specific error codes (e.g., `userCanceled`, `notEnrolled`, `lockedOut`) instead of generic strings.
* **New `getKeyInfo()` method**: Retrieve detailed information about existing biometric keys without creating a signature.
    - Returns `KeyInfo` object with: `exists`, `isValid`, `algorithm`, `keySize`, `isHybridMode`, `publicKey`, `decryptingPublicKey`.
    - Accepts `checkValidity` parameter to verify key hasn't been invalidated by biometric changes.
    - Accepts `keyFormat` parameter to specify output format (base64, pem, hex).
* **New `KeyInfo` class**: Exported via Pigeon for type-safe key metadata.
* `biometricKeyExists()` is now a convenience wrapper around `getKeyInfo()`.

### Improved
* Cleaner, simpler API with fewer method parameters
* Better documentation of platform-specific options
* Updated all example projects to use new API

## [8.5.0] - 2025-12-09

### Added - macOS Platform Support

#### Platform Integration
* **Full macOS support** for biometric authentication using Touch ID.
* Native macOS implementation via `BiometricSignaturePlugin.swift`.
* Support for macOS 10.15 (Catalina) and later.
* CocoaPods integration for seamless dependency management.

#### API and Configuration
* New `MacosConfig` class for platform-specific configuration:
  - `useDeviceCredentials`: Enable device credentials (passcode) fallback
  - `signatureType`: Support for both `MacosSignatureType.RSA` and `MacosSignatureType.ECDSA`
  - `biometryCurrentSet`: Bind keys to current Touch ID enrollment state
* **New Parameter**: Added optional `promptMessage` parameter to `createKeys()` method across all platforms
  - Allows customization of the authentication prompt when `enforceBiometric` is `true`
  - Defaults to `"Authenticate to create keys"` for backward compatibility
  - Provides context-specific instructions to users during key generation

#### Security Features
* **App-specific keychain isolation**: Keychain identifiers now incorporate bundle identifier to prevent cross-app conflicts on macOS
  - Each app's keys are completely isolated: `{bundleId}.eckey`, `{bundleId}.biometric_key`, etc.
  - Solves the issue where multiple apps using the plugin would share the same keychain items
  - iOS implementation remains unchanged as it already has proper sandboxing
* Secure Enclave integration for EC key storage and operations
* Hardware-backed cryptographic operations using macOS Security framework
* Domain state tracking for biometric enrollment changes

#### Cryptographic Features
* **RSA Mode**: 
  - RSA-2048 hardware-backed signing
  - Hybrid mode with software RSA decryption key wrapped via ECIES
* **EC Mode**: 
  - P-256 (secp256r1) hardware-backed signing in Secure Enclave
  - Native ECIES decryption using `SecKeyAlgorithm.eciesEncryptionStandardX963SHA256AESGCM`
  - Support for EC-only mode and hybrid EC mode

#### Implementation Details
* Biometry change detection via `LAContext.evaluatedPolicyDomainState`
* Automatic key invalidation when Touch ID enrollment changes (when `biometryCurrentSet` is `true`)
* Support for all key formats: BASE64, PEM, RAW, HEX
* Consistent error handling and Flutter method channel integration

### Changed
* Updated platform interface to distinguish macOS from iOS
* Enhanced `BiometricSignaturePlatform` to properly handle macOS-specific parameters
* Updated documentation with macOS integration steps and examples
* Added macOS to platform support table (macOS 10.15+)

## [8.4.0] - 2025-11-28
### Added
* **ECIES decryption** on Android and iOS.
* X9.63-SHA256 KDF and AES-128-GCM support for elliptic-curve decryption.
* RSA decryption support via `decrypt()` on Android and iOS.
* `enableDecryption` option in `AndroidConfig` to generate RSA keys with decryption capability.
* Cross-platform ECIES support for P-256 (secp256r1) keys.

### Android
* Manual ECIES implementation using ECDH, X9.63 KDF, and AES-GCM.
* Software EC private key for decryption is encrypted using a biometric-protected AES-256 master key (Keystore/StrongBox).
* Wrapped EC private key blob is stored in app-private files with MODE_PRIVATE permissions.
* All sensitive key material is zeroized after use.

### iOS
* Native ECIES support through SecKeyAlgorithm.eciesEncryptionStandardX963SHA256AESGCM.
* Hybrid RSA mode: software RSA key for decryption encrypted via ECIES with Secure Enclave EC public key.

### Architecture

* Updated hybrid EC design:
    * Android: hardware EC signing key + AES-wrapped software EC decryption key
    * iOS: hardware EC signing key + ECIES-wrapped software RSA key

### Misc

* Expanded documentation and updated examples.
* Improved test coverage across decryption and hybrid modes.

## [8.3.1] - 2025-11-20

* Optimize iOS createKeys implementation.
* ReadMe.md was updated.

## [8.3.0] - 2025-11-20

* Added `enforceBiometric` parameter to `createKeys()` method to require biometric authentication before generating the key-pair.
* Added an optional subtitle parameter to Android biometric prompts via `AndroidSignatureOptions`.
* ReadMe.md and example updates.

## [8.2.0] - 2025-11-13

* Upgraded Flutter from 3.32.8 to 3.35.7
* Upgraded Dart SDK from ^3.8.1 to ^3.9.2
* iOS minimum deployment target upgraded from 12.0 to 13.0
* Android minimum SDK upgraded from 23 to 24
* Upgraded Android Gradle Plugin from 8.7.3 to 8.9.1
* Upgraded Android compileSdk from 35 to 36
* Refactored Android native code to use internal objects for error constants and key aliases
* Code quality improvements: formatting and style consistency updates across example projects

## [8.1.1] - 2025-11-09

* A small [bug](https://github.com/chamodanethra/biometric_signature/pull/46#discussion_r2507781143) was fixed.

# [8.1.0] - 2025-11-09

* Added an optional parameter to configure whether the key should be invalidated on new biometric enrollment when creating the key.

## [8.0.0] - 2025-10-15

* **Breaking**: `createKeys` now returns a `KeyCreationResult` instead of a plain base64 string, enabling configurable output formats.
* **Breaking**: `createSignature` returns a `SignatureResult` that includes both the formatted signature and public key metadata.
* Added `KeyFormat` support across Dart, Android, and iOS with BASE64, PEM, RAW (DER/bytes), and HEX representations.
* Android: refactored native layer to emit structured maps, generate PEM blocks directly, and expose raw DER bytes when requested.
* iOS: aligned public key formatting with SubjectPublicKeyInfo, added PEM/RAW/HEX conversions, and unified signature responses.
* Updated documentation, examples, and helper classes to illustrate working with `FormattedValue` utilities.
* Removed `createSignatureFromLegacyOptions` helper.

## [7.0.4] - 2025-10-03
* ReadMe.md updates.
* Reverting back to previous iOS IPHONEOS_DEPLOYMENT_TARGET(12.0).
* Added 3 practical-world examples.

## [7.0.3] - 2025-09-28
* Updating documentations.
* Minor bug fixes.

## [7.0.2] - 2025-09-26
* Fix formatting errors.

## [7.0.1] - 2025-09-26
* Updating documentations.

## [7.0.0] - 2025-09-26

* **Breaking**: Replace the map-based `createSignature` API with typed `SignatureOptions`, plus platform-specific option classes.
* Added `createSignatureFromLegacyOptions` helper to ease migration from the legacy API.
* Fixed Android `allowDeviceCredentials` parsing so boolean values are honoured.
* Updated the iOS plugin to accept native booleans for `shouldMigrate`.
* Improved Android native Kotlin coroutines implementation.
* Updated native dependencies.

## [6.4.2] - 2025-09-21

* The migrate path for iOS from 5.x is preserved.
* ReadMe.md updates.

## [6.4.1] - 2025-09-18

* Suggesting a fix for [issue](https://github.com/chamodanethra/biometric_signature/issues/39).

## [6.4.0] - 2025-09-17

* Suggesting a fix for [issue](https://github.com/chamodanethra/biometric_signature/issues/36) using Kotlin coroutines.

## [6.3.1] - 2025-09-02

* fix dart formatting errors.

## [6.3.0] - 2025-09-02

* Upgrading Flutter from 3.27.2 to 3.32.8.
* Updating the README.md file descriptions.
* Adding ECDSA Key support for cryptographic operations.
* Suggesting a fix for [issue](https://github.com/chamodanethra/biometric_signature/issues/30).

## [6.2.1] - 2025-09-17

* Suggesting a fix for [issue](https://github.com/chamodanethra/biometric_signature/issues/39).

## [6.2.0] - 2025-01-15

* Upgrading Flutter from 3.27.0 to 3.27.2.
* Updating the README.md file descriptions.
* Device Credentials' fallback support for compatible devices can be configured.

## [6.1.0] - 2025-01-06

* Feature - Allow Device Credentials as a fallback for biometric authentication.

## [6.0.0] - 2024-12-29

* Upgrading Flutter from 3.19.6 to 3.27.0

## [5.1.4] - 2025-08-28

* A [bug](https://github.com/chamodanethra/biometric_signature/issues/31) fix for key user not authenticated android crash.

## [5.1.3] - 2024-12-03

* A [bug](https://github.com/chamodanethra/biometric_signature/issues/24) fix for android KeyStoreException crash.

## [5.1.2] - 2024-11-19

* A [bug](https://github.com/chamodanethra/biometric_signature/issues/20) fix in iOS createKeys() flow.

## [5.1.1] - 2024-09-20

* ReadMe.md updates.

## [5.1.0] - 2024-09-19

* **Feature** Secure Enclave migration from Key Chain.

## [5.0.0] - 2024-09-15

* Secure Enclave integration in iOS.

## [4.2.0] - 2024-09-14

* Fix [iOs issue: biometricKeyExists always false ](https://github.com/chamodanethra/biometric_signature/issues/12).

## [4.1.1] - 2024-08-26

* Fix linting issues.

## [4.1.0] - 2024-08-25

* **Feature** Use StrongBox in compatible android devices.
* Refactor key creation to use AndroidConfig object.

## [4.0.3] - 2024-07-27

* fix Local Authentication bypass in iOS when calling createSignature().

## [4.0.2] - 2024-07-22

* fix Biometric portal not coming up in iOS simulators when calling createSignature().
* General improvements.

## [4.0.1] - 2024-06-30

* A crash on Android devices below API level 28 was fixed.
* General improvements.

## [4.0.0] - 2024-06-12

* Fixed a bug in createKeys() for iOS.
* Fixed a bug in createSignature() for android.
* Error codes were updated to maintain consistency.
* Updated README.md and Licence content.
* Hardcoded default payload was removed.
* Improved error handling.

## [3.0.0] - 2024-06-02

### New Features:

* The plugin offers more flexibility for advanced use cases, such as handling different biometric modalities and customizing the signature generation process.

### Bug Fixes:

* Improved the handling of biometric prompt cancellations.
* Enhanced the accuracy of biometric authentication on some devices.

### Other Changes:

* Updated the plugin's documentation to reflect the new features and improvements.
* Migrated the plugin to use the latest Flutter development tools.
* Improved the overall performance and stability of the plugin.
* This version is now compatible with AGP >=7.3 including 8.x support.

### Breaking Changes:

* The minimum supported Flutter version has been increased to 3.3.0.

## [2.1.2] - 2024-06-14

### Fixed:

- **Android**: Fixed the issue with the `createSignature()` method, ensuring it doesn't encode the payload to base64.
- **iOS**: Corrected the public key header in `createKeys()` method to align with standard RSA key formats.

### Other Changes:

* Updated README.md and Licence content.

## [2.1.1] - 2024-05-25

* Removes a redundant code push in Android native code.
* Updates README.md and the Example.

## [2.1.0] - 2024-05-24

* Returns "biometric" for Android devices with multiple BIOMETRIC_STRONG options when called
  biometricAuthAvailable().
* Let createSignature() accept a "payload" keyValue pair in options arg.
* updates dependencies.
* updates README.md and the Example.

## [2.0.0] - 2023-04-29

* Consistent Platform error handling.
* Upgrade dependencies.

## [1.0.5] - 2023-04-17

* improved documentation.

## [1.0.4] - 2023-04-16

* upgrading flutter sdk to 3.7.11.
* improved documentation.

## [1.0.3] - 2023-03-15

* upgrading dependencies.
* refactoring.

## [1.0.2] - 2023-02-07

* fixing createSignature's options param.

## [1.0.1] - 2023-01-29

* downgrade min Dart Sdk.

## [1.0.0] - 2023-01-29

* improved documentation.

## [0.0.1] - 2023-01-29

* initial release.
