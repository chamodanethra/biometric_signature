# Biometric Signature Explorer

The API Explorer for [`biometric_signature`](https://pub.dev/packages/biometric_signature).
Every method, every config field, every output format and every error code is reachable from
its screens, and every call is recorded with its arguments, its full result and a runnable
"Copy as Dart" snippet.

For end-to-end stories with a mock server (registration, login, transaction signing, sealed
secrets), see the [scenario apps](#scenario-apps).

## Screens

| Screen | Plugin API | What to look at |
|--------|------------|-----------------|
| **Device** | `biometricAuthAvailable`, `isDeviceLockSet`, `supportedKeyTypes`, `supportedDecryptionAlgorithms`, `BiometricSignature.initialize`, `recordConsent`, `exportKeyInventory`, `eraseAllUserData` | `biometricStrength` (strong or weak, Android), every availability field, what `isDeviceLockSet` means on each platform, which key types and decryption algorithms this device can create keys for, interactive **Regional Compliance & GDPR** controls (region presets, PCI DSS / PSD2 SCA / NIST AAL3 overlays, Art. 7 consent, Art. 15 key inventory, Art. 17 verified erasure), and a capability matrix (key types, decryption, attestation, silent keys, invalidation, `authenticationType`). |
| **Keys** | `createKeys` | Alias, `keyTypes` and `decryptionAlgorithms` as lists in order of preference (tap the six key types and the two algorithms in the order you want them; each key type says what it is on this platform), with a preview of the combination this device would create or a warning that it supports none. All four `KeyFormat`s (including how `publicKeyBytes` differs per platform) and every other `CreateKeysConfig` field: `requireAuthentication`, `enforceBiometric`, `useDeviceCredentials`, `setInvalidatedByBiometricEnrollment`, `failIfExists`, the prompt texts and `attestationChallenge` (none / 32 / 128 / 129 bytes — 129 shows `invalidInput`). On Android an attestation chain is inspected locally and can be copied as PEM. |
| **Sign** | `createSignature`, `createSignatureFromBytes` | Text or byte payloads (random 32-byte nonce or hex), every `SignatureFormat` and `KeyFormat`, `CreateSignatureConfig`, `authenticationType`, and **Verify locally** against the returned key and the key recorded at creation (plus a tampered message that must fail). |
| **Decrypt** | `decrypt`, `decryptBytes` | The encryption scheme is derived from the real key (`getKeyInfo`) and platform — Android hybrid ECIES, Apple ECIES, RSA-OAEP with the platform's MGF1 digest, or HPKE for an X-Wing key. Encrypt locally or paste ciphertext, pick the method and `PayloadFormat` (`raw` is base64-decoded natively), set `DecryptConfig` (including the HPKE `info`), and check the round trip. |
| **Inventory** | `listKeyAliases`, `getKeyInfo`, `biometricKeyExists`, `deleteKeys`, `deleteAllKeys` | Which aliases have a key on the device, then the known aliases (`default`, `explorer_a`, `explorer_b`, `explorer_silent`) plus one custom alias. `checkValidity`, key format, where each key lives (`securityLevel`) and its effective policy, attestation chains, and `deleteAllKeys` behind a confirmation. |
| **Prompt** | `simplePrompt` | Every `SimplePromptConfig` field, including `biometricStrength.weak` and device credentials. To try `userFallback`, disable device credentials, set `fallbackButtonText`, run the prompt and tap the labeled button when offered. |
| **Errors** | all 19 `BiometricError` codes | Meaning, recovery, platforms that emit each code and how to trigger it. One-tap triggers for `keyAlreadyExists`, `invalidInput`, `notSupported`, `keyNotFound` and `userCanceled`; walkthroughs for `keyInvalidated` and `lockedOut`. |

The **call log** (app bar icon) has three tabs: **Calls** (every plugin call with its
duration, arguments, every non-null result field, error code, and a runnable "Copy as Dart"
snippet), **Compliance** (live zero-PII `ComplianceAuditEvent` feed), and **About**. When a
regional policy other than `unrestricted` is active, a compact region badge appears in the app
bar. Launch with a specific region preset using `--dart-define=COMPLIANCE_REGION=DE` (defaults
to `EU`). Overlay toggles retain the original subdivision and its retention
advisory. The displayed requirements are requested settings. Inspect the stored
key in Inventory to see which properties the platform can confirm.

The regional controls need plugin version 14.4.0 or later. Grant consent on the
Device screen before enrollment under a privacy preset. The demo grant lives in this
isolate only. For the original unrestricted flow, including Windows Hello
without current-enrollment binding, use `--dart-define=COMPLIANCE_REGION=UNRESTRICTED`.
A full reset removes every alias. See the [integration example](example.md#8-regional-compliance--gdpr).

Controls that a platform ignores are tagged (for example *Android only*). On Windows, EC keys,
decryption and attestation are disabled with an explanation, because Windows Hello keys are
RSA-only and cannot decrypt.

> **Local checks are demos.** Signature verification and attestation inspection run inside the
> app so you can see what a server sees. A real server issues the challenges, stores the public
> key at registration, verifies there, and checks attestation revocation. The app never gets to
> decide whether its own key is trusted.

## Run it

```bash
cd example
flutter pub get
flutter run
```

The Explorer depends on the plugin and on the shared example helpers
(`packages/examples_shared`) by path, so it always runs against the code in this repository.

### Android

- Use a device or emulator with a screen lock and an enrolled fingerprint (or Class 3 face).
  On an emulator: *Settings → Security → Fingerprint*, then *Extended controls → Fingerprint*
  to touch the sensor.
- `MainActivity` extends `FlutterFragmentActivity`, which `BiometricPrompt` requires — your
  app needs the same change. The manifest declares `android.permission.USE_BIOMETRIC`.
- Key attestation needs Android 7+. Emulators attest with a software root, so the local
  inspection reports the chain as untrusted — use a physical device to see a TEE or StrongBox
  result.
- See the plugin README for the Android build settings Flutter 3.24.5 needs.

### iOS

- `NSFaceIDUsageDescription` is set in `ios/Runner/Info.plist`; your app needs one too.
- On an iPhone with iOS 26 or later, run debug builds with Flutter 3.35 or later. Older
  Flutter debug builds stop at launch because iOS blocks the memory-protection change their
  Dart VM needs; use `flutter run --profile` or `--release` with those versions instead.
- Prefer a physical device: Secure Enclave keys may not be available in the Simulator. In the
  Simulator, enroll Face ID with *Features → Face ID → Enrolled* and answer prompts with
  *Matching Face* / *Non-matching Face*.
- Key attestation is Android-only: any `attestationChallenge` returns `notSupported`.
- The app adopts the UIScene life cycle, which iOS 27 requires of apps built with Xcode 27.
  `ios/Runner/AppDelegate.swift` runs a `FlutterEngine` and shows it from a `SceneDelegate`,
  which also works on Flutter versions without `FlutterSceneDelegate`, such as 3.24.5.

### macOS

Run on a Mac with Touch ID (or a paired Magic Keyboard with Touch ID). The Secure Enclave is
used the same way as on iOS.

### Windows

Set up Windows Hello with a PIN. Keys are RSA-2048, every use prompts (even
`requireAuthentication: false` keys), `authenticationType` is always `unknown`, and `decrypt`
returns `notAvailable`.

## Tests

```bash
cd example
flutter test
```

The widget tests install `SoftwareBiometricPlatform` — a software fake of the plugin platform
with real cryptography — and drive the Explorer as Android, iOS, macOS and Windows:
create keys, sign and verify, decrypt with each scheme, inspect a synthetic attestation chain,
run error triggers, and copy a call as Dart. `test/version_test.dart` keeps the version shown in
the app in step with the plugin's `pubspec.yaml`.

On Android, an instrumented test runs the real plugin on a device or emulator:

```bash
cd example/android
./gradlew :app:connectedDebugAndroidTest
```

`BackgroundSigningTest` creates `requireAuthentication: false` keys with an activity attached,
then uses them from a second `FlutterEngine` that never had one, as a background engine
handling a notification action would: it signs with an EC key and verifies the signature,
decrypts an RSA-OAEP payload with an RSA key, and opens an HPKE payload that Bouncy Castle (a
test-only dependency) sealed to an X-Wing key, from nothing but the public key the plugin
reported.

`KeyTypesTest` runs every `KeyType` against the device's keystore. A type the device supports
has to create a key of exactly that algorithm that signs and verifies; any other type has to
be rejected without touching the key already there. It also checks the preference lists: the
first supported type of `keyTypes` is the one created, and a request for classical decryption
passes over the types that only sign. The ML-DSA tests skip on devices without it, which
includes the emulator.

The same checks run from Dart on any platform, through the whole plugin:

```bash
cd example
flutter test integration_test/key_types_test.dart -d <device>
```

That test also creates RSA-2048, P-256 and RSA-3072 keys that decrypt classically, seals to each
with the scheme `examples_shared` works out from the result, and has the plugin open it.

Add `--dart-define=BIOMETRIC=true` on a device with a screen lock and an enrolled fingerprint
or face to also create keys that require authentication. Approve each prompt: one per key
type, then those of a P-256 key that decrypts (one to decrypt and, on Android, one to create
it).

`integration_test/xwing_decryption_test.dart` does the same for X-Wing decryption keys: it
creates one beside every key type the device supports, seals HPKE payloads to it in
Dart and has the plugin open them, and checks what must be refused (another `info`, a
modified or short payload, a classical ciphertext). It takes the same `BIOMETRIC` option,
and `--dart-define=DEVICE_CREDENTIAL=true` to create those keys so that the device PIN or
passcode unlocks them.

## Code layout

```
lib/
  main.dart, app.dart          app shell: bottom bar on phones, rail on wide screens
  version.dart                 plugin version shown in the app (checked by a test)
  state/                       ExplorerState, one controller per screen, the call log,
                               TracedApi (the plugin API with every call recorded)
  screens/                     one file per destination
  widgets/                     form controls, result cards, alias picker, call log view
packages/examples_shared/      helpers shared with the scenario apps (crypto, attestation,
                               UI kit, fake platform)
```

## Scenario apps

The repository also has three scenario apps with an in-process mock server. They are not
included in the pub.dev package.

- [Passwordless Login](https://github.com/chamodanethra/biometric_signature/tree/main/passwordless_login) —
  attested device binding and replay-resistant challenge-response sign-in.
- [Step-up Banking](https://github.com/chamodanethra/biometric_signature/tree/main/banking_app) —
  a silent device key signs every request; a biometric key approves transfers.
- [Secure Vault](https://github.com/chamodanethra/biometric_signature/tree/main/secure_vault) —
  secrets sealed to the device key (ECIES or RSA-OAEP) and revealed by biometric decryption.

[EXAMPLES.md](https://github.com/chamodanethra/biometric_signature/blob/main/EXAMPLES.md) walks
through each of them.
