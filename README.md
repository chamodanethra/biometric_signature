# biometric_signature

**Stop just unlocking the UI. Start proving the identity.**

Standard biometric integrations typically return only a boolean indicating whether authentication succeeded.
`biometric_signature` provides a complete biometric solution:

1.  **Cryptographic Proof (Core Feature):** Generates a **verifiable cryptographic signature** using a private key stored in hardware (Secure Enclave / StrongBox). This allows your backend to mathematically verify the user's identity, preventing replay attacks and API hooks.
2.  **Simple Authentication:** Supports standard biometric prompts (returning success/failure) for local UI gating or quick re-authentication, with full support for Android biometric strength levels and device credentials.

Even if an attacker bypasses or hooks biometric APIs, your backend will still reject the request because **the attacker cannot forge a hardware-backed signature without the private key**.

## Features

- **Cryptographic Proof Of Identity:** Hardware-backed RSA (Android) or ECDSA (all platforms) signatures that your backend can independently verify.
- **Post-Quantum And Stronger Keys:** ML-DSA-65 / ML-DSA-87 (FIPS 204) keys in the Secure Enclave (iOS 26+, macOS 26+) and the Android keystore (Android 17+), plus RSA-3072 and ECDSA P-384. `isSignatureTypeSupported()` says which ones a device can create. See [Signature Types](#signature-types).
- **Decryption Support:** 
  - **RSA**: RSA-OAEP with a SHA-256 main digest (Android native, iOS/macOS via wrapped software key). The MGF1 digest differs by platform — see [Encrypting a payload](#encrypting-a-payload).
  - **EC**: ECIES over P-256 with AES-GCM (Apple's `eciesEncryptionStandardX963SHA256AESGCM` on iOS/macOS). The key derivation differs on Android — see [Encrypting a payload](#encrypting-a-payload).
- **Hardware Security:** Uses Secure Enclave (iOS/macOS) and Keystore/StrongBox (Android).
- **Key Attestation (Android):** Pass a server challenge when creating keys and get the keystore's X.509 attestation chain, so your backend can verify the key was generated in the TEE or StrongBox. See [Hardware Key Attestation](#hardware-key-attestation).
- **Hybrid Architectures:**
  - **Android Hybrid EC:** Hardware EC signing + software ECIES decryption. Software EC private key is AES-wrapped using a Keystore/StrongBox AES-256 master key that requires biometric authentication for every unwrap.
  - **iOS/macOS Hybrid RSA:** Software RSA key for **both signing and decryption**, wrapped using ECIES with Secure Enclave EC public key. Hardware EC is only used for wrapping/unwrapping, so these keys report `isHybridMode: false` (one key signs and decrypts).
- **Named Key Aliases:** Manage multiple independent key pairs per app (e.g., one for auth, one for payment signing) via optional `keyAlias` parameter, and find them again with `listKeyAliases()`.
- **Key Security Level & Policy:** `getKeyInfo()` reports where a key lives (StrongBox, TEE, Secure Enclave or software) and its effective authentication policy. See [Key security level and policy](#key-security-level-and-policy).
- **Key Overwrite Protection:** Prevent accidental key replacement with `failIfExists` option.
- **Key Invalidation:** Keys can be bound to biometric enrollment state (fingerprint/Face ID changes).
- **Device Credentials:** Optional PIN/Pattern/Password fallback on Android.
- **Simple Prompt (No Crypto):** Verify user presence without key operations. Supports device-credential fallback and Android biometric strength selection.


## Example apps

The repository has four example apps. Each scenario app runs a mock "server" in-process, so you
can see, and tamper with, everything a real backend has to check. See
[EXAMPLES.md](https://github.com/chamodanethra/biometric_signature/blob/main/EXAMPLES.md) for a
walkthrough of each.

| App | What it shows |
|-----|---------------|
| [API Explorer](https://github.com/chamodanethra/biometric_signature/tree/main/example) | Every method, option, output format and error code, with local signature verification and attestation-chain inspection |
| [Passwordless Login](https://github.com/chamodanethra/biometric_signature/tree/main/passwordless_login) | Per-account keys, Android key attestation verified by the server, replay-resistant challenge-response sign-in, re-binding after a biometric enrollment change, and a server algorithm policy with in-app upgrades to a stronger key type |
| [Step-up Banking](https://github.com/chamodanethra/biometric_signature/tree/main/banking_app) | A silent device key that signs every API request, a biometric key that approves transfers, and risk tiers that require an attested biometric-only key for large amounts |
| [Secure Vault](https://github.com/chamodanethra/biometric_signature/tree/main/secure_vault) | Secrets sealed to the device key and revealed only by biometric decryption (ECIES or RSA-OAEP), sharing between devices, and what an enrollment change does to sealed data |

## Security Architecture

### Signature Types

`CreateKeysConfig.signatureType` picks the algorithm of the signing key:

| `SignatureType` | Signs with | Android | iOS / macOS | Windows |
|-----------------|------------|---------|-------------|---------|
| `rsa` (default) | RSA-2048, PKCS#1 v1.5, SHA-256 | Keystore (TEE or StrongBox) | Software key wrapped by a Secure Enclave key | Windows Hello |
| `ecdsa` | ECDSA P-256, SHA-256 | Keystore (TEE or StrongBox) | Secure Enclave | Creates an RSA-2048 key instead |
| `rsa3072` | RSA-3072, PKCS#1 v1.5, SHA-256 | Keystore, TEE only | Software key wrapped by a Secure Enclave key | Not supported |
| `ecdsaP384` | ECDSA P-384, SHA-384 | Keystore, TEE only | Not supported | Not supported |
| `mlDsa65`, `mlDsa87` | ML-DSA (FIPS 204), pure variant, empty context | Keystore TEE, Android 17+ with KeyMint 5 | Secure Enclave, iOS 26+ / macOS 26+ | Not supported |

The newer types depend on the OS version and the device's secure hardware, so ask before offering one:

```dart
Future<SignatureType> pickSignatureType(BiometricSignature plugin) async {
  // Your order of preference. The device decides what is possible.
  for (final type in [SignatureType.mlDsa65, SignatureType.ecdsa]) {
    if (await plugin.isSignatureTypeSupported(type)) return type;
  }
  return SignatureType.rsa;
}
```

`createKeys` never substitutes another algorithm: a type the device can't create fails with `BiometricError.notSupported`, before any prompt and without touching the key already stored under the alias. (Windows creating an RSA key for `ecdsa` is the one, long-standing exception.)

What to weigh when choosing:

- **StrongBox only implements RSA-2048 and P-256.** `rsa3072`, `ecdsaP384` and ML-DSA keys always live in the TEE, even on devices that have StrongBox, so on those devices you choose between the stronger algorithm and the separate secure element. `securityLevel` reports where a key ended up.
- **The Secure Enclave only holds P-256 and ML-DSA keys.** RSA keys of either size are software keys that a Secure Enclave key wraps (`securityLevel: software`), and there is no P-384 option on iOS/macOS.
- **P-384 and ML-DSA keys only sign.** `enableDecryption` with them returns `invalidInput`, and `decrypt()` returns `notSupported` for an ML-DSA key.
- **ML-DSA is big.** An ML-DSA-65 public key is 1952 bytes and a signature 3309 bytes; ML-DSA-87 needs 2592 and 4627. Check size limits wherever you carry them (HTTP headers, QR codes, database columns).
- **ML-DSA on iOS/macOS needs Xcode 26 or newer to build.** With an older Xcode the plugin still builds and reports these types as unsupported.

### Key Modes

The plugin supports different operational modes depending on the platform:

#### Android

Android supports four key modes:

1. **RSA Mode** (`SignatureType.rsa`, `SignatureType.rsa3072`):
   - Hardware-backed RSA-2048 signing (Keystore/StrongBox), or RSA-3072 (TEE)
   - Optional RSA decryption (OAEP padding, SHA-256 main digest, SHA-1 MGF1 digest)
   - Private key never leaves secure hardware

2. **EC Signing-Only** (`SignatureType.ecdsa` with `enableDecryption: false`, `SignatureType.ecdsaP384`):
   - Hardware-backed P-256 key in Keystore/StrongBox, or P-384 key in the TEE
   - ECDSA signing only (SHA-256 for P-256, SHA-384 for P-384)
   - No decryption support

3. **Hybrid EC Mode** (`SignatureType.ecdsa`, `enableDecryption: true`):
   - Hardware EC key for signing
   - Software EC key for ECIES decryption
   - Software EC private key encrypted using AES-256 GCM master key (Keystore/StrongBox)
   - Per-operation biometric authentication required for decryption

4. **ML-DSA Mode** (`SignatureType.mlDsa65`, `SignatureType.mlDsa87`):
   - Hardware-backed ML-DSA key in the TEE (Android 17+, KeyMint 5)
   - Signing only
   - Supports [key attestation](#hardware-key-attestation) like the other keystore keys

#### iOS / macOS

Apple platforms support three key modes (the Secure Enclave holds P-256 keys and, from iOS 26 / macOS 26, ML-DSA keys):

1. **EC Mode** (`SignatureType.ecdsa`):
   - Hardware-backed P-256 key in Secure Enclave
   - ECDSA signing
   - Native ECIES decryption (`eciesEncryptionStandardX963SHA256AESGCM`)
   - Single key for both operations

2. **RSA Mode** (`SignatureType.rsa`, `SignatureType.rsa3072`) - Hybrid Architecture:
   - Software RSA-2048 or RSA-3072 key for **both signing and decryption**
   - RSA private key wrapped using ECIES with Secure Enclave EC public key
   - Hardware EC key is **only** used for wrapping/unwrapping the RSA key
   - Wrapped RSA key stored in Keychain as `kSecClassGenericPassword`
   - Per-operation biometric authentication required to unwrap RSA key

3. **ML-DSA Mode** (`SignatureType.mlDsa65`, `SignatureType.mlDsa87`):
   - ML-DSA key generated in the Secure Enclave (CryptoKit `SecureEnclave.MLDSA65` / `MLDSA87`), with the same access control as the EC key
   - Signing only; no P-256 key is involved
   - The Secure Enclave returns the key as an opaque blob only it can use, which the plugin stores in the Keychain



### Workflow Overview

1.  **Enrollment**

    User authenticates → hardware generates a signing key.

    Hybrid modes additionally generate a software decryption key, which is then encrypted using secure hardware.
2.  **Signing** 

    Biometric prompt is shown

    Hardware unlocks the signing key, and a verifiable signature is produced.
3.  **Decryption**

    A biometric prompt is shown again.

    Hybrid modes unwrap the software private key using hardware-protected AES-GCM, then decrypt the payload.
4.  **Backend Verification** 

    The backend verifies signatures using the registered public key.

    Verification **must not** be performed on the client.



## Backend Verification

Perform verification on the server, against the public key you registered at enrollment.

Which algorithm to verify with follows from that key:

| Registered key | Signature | Verify as |
|----------------|-----------|-----------|
| RSA (2048 or 3072 bits) | RSASSA-PKCS1-v1_5, 256 or 384 bytes | SHA-256 with RSA |
| EC P-256 | ECDSA, DER-encoded (`r`, `s`) | ECDSA with SHA-256 |
| EC P-384 | ECDSA, DER-encoded (`r`, `s`) | ECDSA with SHA-384 |
| ML-DSA-65 / ML-DSA-87 | 3309 / 4627 bytes | ML-DSA (FIPS 204), pure variant, empty context string |

Take the algorithm from the registered key, never from a field sent along with a signature, and only accept the key types you expect. `publicKey` is a standard X.509 SubjectPublicKeyInfo on every platform, so every library below can tell the key type itself.

The snippets take the plugin's `publicKey` (with `KeyFormat.pem`), the payload you asked the client to sign, and its `signature` (Base64).

### Node.js
```javascript
const crypto = require('crypto');

function verifySignature(publicKeyPem, payload, signatureBase64) {
  const key = crypto.createPublicKey(publicKeyPem);
  const signature = Buffer.from(signatureBase64, 'base64');
  const data = Buffer.from(payload); // The original string you sent to the plugin

  switch (key.asymmetricKeyType) {
    case 'rsa': // RSA-2048 and RSA-3072
      return crypto.verify('sha256', data, key, signature);
    case 'ec': {
      // SHA-256 for P-256, SHA-384 for P-384
      const digest = { prime256v1: 'sha256', secp384r1: 'sha384' }[
        key.asymmetricKeyDetails.namedCurve
      ];
      return digest ? crypto.verify(digest, data, key, signature) : false;
    }
    case 'ml-dsa-65':
    case 'ml-dsa-87': // Node.js 24.7 or newer
      return crypto.verify(null, data, key, signature);
    default:
      return false; // Not a key type the plugin creates
  }
}
```
### Python
```python
import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

def verify_signature(public_key_pem_str, payload_str, signature_base64_str):
    public_key = serialization.load_pem_public_key(public_key_pem_str.encode())
    signature = base64.b64decode(signature_base64_str)
    data = payload_str.encode()

    try:
        if isinstance(public_key, rsa.RSAPublicKey):  # RSA-2048 and RSA-3072
            public_key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            # SHA-256 for P-256, SHA-384 for P-384
            digests = {"secp256r1": hashes.SHA256(), "secp384r1": hashes.SHA384()}
            if public_key.curve.name not in digests:
                return False
            public_key.verify(signature, data, ec.ECDSA(digests[public_key.curve.name]))
        else:
            return False  # See below for ML-DSA
        return True
    except InvalidSignature:
        return False
```

Recent `cryptography` releases also load ML-DSA public keys (`cryptography.hazmat.primitives.asymmetric.mldsa`). Verify with their `verify(signature, data)`, without a context string.

### Go
```go
import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
)

func verify(pubPemStr, payload, sigBase64 string) error {
	block, _ := pem.Decode([]byte(pubPemStr))
	if block == nil {
		return errors.New("not a PEM public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(sigBase64)
	if err != nil {
		return err
	}

	switch key := pub.(type) {
	case *rsa.PublicKey: // RSA-2048 and RSA-3072
		hashed := sha256.Sum256([]byte(payload))
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, hashed[:], sig)
	case *ecdsa.PublicKey: // SHA-256 for P-256, SHA-384 for P-384
		var hashed []byte
		switch key.Curve {
		case elliptic.P256():
			sum := sha256.Sum256([]byte(payload))
			hashed = sum[:]
		case elliptic.P384():
			sum := sha512.Sum384([]byte(payload))
			hashed = sum[:]
		default:
			return errors.New("unsupported curve")
		}
		if !ecdsa.VerifyASN1(key, hashed, sig) {
			return errors.New("invalid signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported key type %T", pub)
	}
}
```

Go's standard library gained ML-DSA with `crypto/mldsa` in Go 1.27. Go 1.26 and older reject an ML-DSA key in `ParsePKIXPublicKey` ("unknown public key algorithm").

### OpenSSL
```bash
# RSA (2048 or 3072 bits) and ECDSA P-256
openssl dgst -sha256 -verify public_key.pem -signature signature.bin payload.txt

# ECDSA P-384
openssl dgst -sha384 -verify public_key.pem -signature signature.bin payload.txt

# ML-DSA-65 and ML-DSA-87 (OpenSSL 3.5 or newer)
openssl pkeyutl -verify -pubin -inkey public_key.pem -rawin -in payload.txt -sigfile signature.bin
```

## Algorithm Agility And Key Rotation

Signing keys can be replaced without a flag day. A forged signature only helps an attacker while your server still trusts the key it was forged for, so what protects you when an algorithm weakens is how quickly you can move users to another one. Two things make that possible.

**On the server**

- Store each registered public key as you received it and derive the algorithm from it, as in [Backend Verification](#backend-verification). Don't hard-code one algorithm in your schema or your verification code.
- Keep the list of accepted algorithms (and a minimum RSA size) in configuration. Switching one off should tell the affected clients to upgrade their key, not just fail their sign-ins.
- Refuse a replacement key that is weaker than the one it replaces.

**In the app**, replace a key with named key aliases (the `keyAlias` parameter), so the old key keeps working until the server has accepted the new one:

```dart
const oldAlias = 'login-2025';
const newAlias = 'login-2026';

// 1. Create the new key next to the old one. Nothing is replaced yet.
final created = await biometricSignature.createKeys(
  keyAlias: newAlias,
  keyFormat: KeyFormat.pem,
  config: CreateKeysConfig(
    signatureType: await pickSignatureType(biometricSignature),
    failIfExists: true,
  ),
);
if (created.code != BiometricError.success) return; // The old key still works.

// 2. Sign a server challenge together with the new public key, with both keys.
//    Each signature shows one prompt.
final message = jsonEncode({
  'challenge': challengeFromServer,
  'newPublicKey': created.publicKey,
});
final byOldKey = await biometricSignature.createSignature(
  payload: message,
  keyAlias: oldAlias,
);
final byNewKey = await biometricSignature.createSignature(
  payload: message,
  keyAlias: newAlias,
);

// 3. Send the message and both signatures. The server checks the old key's
//    signature (the registered key authorizes exactly this replacement) and the
//    new key's (the client holds it, and the server can verify its algorithm),
//    applies its policy, then swaps the keys.

// 4. Only once the server has confirmed:
await biometricSignature.deleteKeys(keyAlias: oldAlias);
```

If step 2 or 3 fails, delete the new alias and keep using the old key. `listKeyAliases()` finds a key that a crash left behind in between.

The [Passwordless Login](https://github.com/chamodanethra/biometric_signature/tree/main/passwordless_login) example implements this flow end to end, with a server-side algorithm policy.

## Getting Started

To get started with Biometric Signature, follow these steps:

1. Add the package to your project by including it in your `pubspec.yaml` file:

```yaml
dependencies:
  biometric_signature: ^13.4.0
```

|             | Android | iOS   | macOS  | Windows |
|-------------|---------|-------|--------|--------|
| **Support** | SDK 23+ | 13.0+ | 10.15+ | 10+    |

Minimum Flutter SDK: `3.24.5` (Dart `3.5.0`).

ML-DSA keys need Android 17, iOS 26 or macOS 26 (see [Signature Types](#signature-types)). The minimum versions above are unchanged: on older systems those key types are simply reported as unsupported.

#### Required Android build configuration

The plugin transitively depends on `androidx.biometric:1.4.0-alpha05`, whose AAR
metadata enforces `minCompileSdk = 35`. Flutter 3.24.5 ships with
`flutter.compileSdkVersion = 34` and `flutter.ndkVersion = "23.1.7779620"` by
default, which are below what this plugin (and other modern AndroidX libraries)
need. Your app's `android/app/build.gradle.kts` therefore needs to override
those values explicitly:

```kts
android {
    // androidx.biometric:1.4.0-alpha05 requires compileSdk >= 35.
    compileSdk = 35

    // Many recent plugins (shared_preferences_android, etc.) require NDK 27.
    ndkVersion = "27.0.12077973"

    defaultConfig {
        // Floor for androidx.biometric BiometricPrompt.
        minSdk = 23
        // ...
    }
}
```

If you skip those, Gradle fails with:

> `Dependency 'androidx.biometric:biometric:1.4.0-alpha05' requires libraries`
> `and applications that depend on it to compile against version 35 or later`
> `of the Android APIs.`

The plugin itself compiles against `compileSdk = 35` and ships a buildscript
pinned to AGP `8.6.0`. AGP `8.6.0` is one minor above Flutter 3.24.5's
`maxKnownAndSupportedAgpVersion` (`8.4.0`), which produces a verbose-only trace
log — the build succeeds normally on default Flutter 3.24.5 tooling.

`compileSdk = 35` is a *floor* for consumers, not a ceiling — your app can
compile and target SDK 36 or 37 against this plugin without changes.

#### Android Gradle Plugin 9 (built-in Kotlin)

AGP 9 supplies the Kotlin toolchain itself ("built-in Kotlin") and removes
`kotlinOptions {}` from the Android extension, so a plugin that unconditionally
applies `kotlin-android` fails to configure. This plugin picks the right path at
configuration time and is verified on:

| Toolchain | Status |
| --- | --- |
| AGP 8.9.1 / Gradle 8.12 / Flutter 3.24.5 | ✅ |
| AGP 9.3.1 / Gradle 9.6.1 / Flutter 3.44.8, `android.builtInKotlin=true` (AGP 9 default) | ✅ |
| AGP 9.3.1 / Gradle 9.6.1 / Flutter 3.44.8, `android.builtInKotlin=false` (what Flutter's AGP 9 migrator writes) | ✅ |

On AGP 9 the build still prints:

> `WARNING: Your app uses the following plugins that apply Kotlin Gradle Plugin`
> `(KGP): biometric_signature`

**This warning is safe to ignore.** It comes from Flutter searching the plugin's
`android/build.gradle` for a literal `apply plugin: "kotlin-android"` line — it
does not reflect what actually runs. That line is guarded by a runtime check and
is skipped under built-in Kotlin, but it has to stay in the file verbatim:
without it, Flutter applies KGP to the plugin itself, which breaks the default
AGP 9 build.

### iOS Integration

This plugin works with Touch ID **or** Face ID. To use Face ID in available devices,
you need to add:

```xml

<dict>
    <key>NSFaceIDUsageDescription</key>
    <string>This app is using FaceID for authentication</string>
</dict>
```

to your Info.plist file.

**iOS 27 and the UIScene life cycle.** An app built with Xcode 27 doesn't launch on iOS 27 unless it adopts the UIScene life cycle. This is a requirement for the app, not the plugin, which works in scene-based apps. Recent Flutter versions migrate an app that uses the default `AppDelegate` when it builds; see Flutter's [UIScene migration guide](https://flutter.dev/to/uiscene-migration). Flutter versions without `FlutterSceneDelegate`, such as 3.24.5, can't. The example apps show a setup that works on those too: `ios/Runner/AppDelegate.swift` runs a `FlutterEngine` and shows it from a `SceneDelegate`, which `Info.plist` declares under `UIApplicationSceneManifest`.

### Android Integration

#### Activity Changes

This plugin requires the use of a `FragmentActivity` instead of `Activity`. Update your `MainActivity.kt` to extend `FlutterFragmentActivity`:

```kotlin
import io.flutter.embedding.android.FlutterFragmentActivity

class MainActivity : FlutterFragmentActivity() {
}
```

Calls that can show a prompt need that activity in the foreground: `createKeys`, `simplePrompt`, and signing or decrypting with a key that requires authentication return `unknown` ("Foreground activity required") without one. Signing and decrypting with a `requireAuthentication: false` key never prompt, so they also work from a `FlutterEngine` with no activity attached, such as a background engine handling a notification action.

#### Permissions

Update your project's `AndroidManifest.xml` file to include the
`USE_BIOMETRIC` permission.

```xml

<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
    <uses-permission android:name="android.permission.USE_BIOMETRIC" />
</manifest>
```

### macOS Integration

This plugin works with Touch ID on supported Macs. To use Touch ID, you need to:

1. Add the required entitlements to your macOS app.

Open your macOS project's entitlements file (typically located at `macos/Runner/DebugProfile.entitlements` and `macos/Runner/Release.entitlements`) and ensure it includes:

```xml
<key>com.apple.security.device.usb</key>
<false/>
<key>com.apple.security.device.bluetooth</key>
<false/>
<key>keychain-access-groups</key>
<array>
    <string>$(AppIdentifierPrefix)com.yourdomain.yourapp</string>
</array>
```

Replace `com.yourdomain.yourapp` with your actual bundle identifier.

2. Ensure CocoaPods is properly configured in your `macos/Podfile`. The plugin requires macOS 10.15 or later:

```ruby
platform :osx, '10.15'
```

### Windows Integration

### Windows Integration

This plugin uses **Windows Hello** (`Windows.Security.Credentials.KeyCredentialManager`) for biometric authentication on Windows 10 and later. Keys are typically backed by the device's **TPM (Trusted Platform Module)** for hardware-grade security.

**Platform Limitations:**
- **Key Type**: Windows Hello only supports **RSA-2048** keys. `SignatureType.ecdsa` requests are automatically promoted to RSA; the other signature types return `notSupported`, and `isSignatureTypeSupported` is only `true` for `rsa`.
- **Authentication**: Windows Hello **always authenticates** during key creation (`enforceBiometric` is effectively always `true`).
- **Configuration**: `setInvalidatedByBiometricEnrollment` and `useDeviceCredentials` arguments are ignored on this platform.
- **Decryption**: **Not supported**. The Windows Hello API is designed primarily for authentication (signing) and does not expose general decryption capabilities for these keys.

No additional configuration is required. The plugin will automatically use Windows Hello when available.

### Common Setup

1. Import the package in your Dart code:

```dart
import 'package:biometric_signature/biometric_signature.dart';
```

2. Initialize the Biometric Signature instance:

```dart

final biometricSignature = BiometricSignature();
```

## Usage

This package simplifies server authentication using biometrics. The following image from Android Developers Blog illustrates the basic use case:

![biometric_signature](https://raw.githubusercontent.com/chamodanethra/biometric_signature/main/assets/usecase.png)

When a user enrolls in biometrics, a key pair is generated. The private key is securely stored on the device, while the public key is sent to a server for registration. To authenticate, the user is prompted to use their biometrics, unlocking the private key. A cryptographic signature is then generated and sent to the server for verification. If the server successfully verifies the signature, it returns an appropriate response, authorizing the user.

### Biometric Decryption

The plugin also supports secure decryption, ensuring that sensitive data transmitted from the server can only be accessed by the authenticated user on their specific device.

![Biometric Decryption Lifecycle](https://raw.githubusercontent.com/chamodanethra/biometric_signature/main/assets/usecase-2.jpeg)

1.  **Key Creation**: The device generates a key pair (EC or RSA) in secure hardware. Only `rsa`, `rsa3072` and `ecdsa` keys can decrypt; P-384 and ML-DSA keys only sign.
2.  **Registration**: The public key is sent to the backend server.
3.  **Encryption**: The server encrypts the sensitive payload using the public key.
4.  **Authentication**: The encrypted payload is sent to the device. The user must authenticate biometrically to proceed.
5.  **Decryption**: Once authenticated, the secure hardware uses the private key to decrypt the payload, revealing the plaintext data to the app.

#### Encrypting a payload

Step 3 above has to match the scheme the device decrypts with. For RSA keys that is OAEP with a
SHA-256 main digest on every platform — but the **MGF1 digest differs**, because each platform's
crypto API fixes it:

| Platform | Scheme | Main digest | MGF1 digest | Label |
|----------|--------|-------------|-------------|-------|
| Android | RSA-OAEP | SHA-256 | **SHA-1** | empty |
| iOS / macOS | RSA-OAEP | SHA-256 | **SHA-256** | empty |

Android Keystore applies SHA-1 for MGF1, while Apple's `SecKeyAlgorithm`
`.rsaEncryptionOAEPSHA256` uses SHA-256 for both digests. From v12.1.1 the plugin states Android's
parameters explicitly instead of inheriting the provider default, and pins SHA-1 on the key itself
where the platform allows it (API 35+), so a backend can rely on the values above rather than on
whatever the device happens to default to. Select the MGF1 digest from the client platform you
issued the public key to:

```python
# Python (cryptography) — Android
ciphertext = public_key.encrypt(
    plaintext,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA1()),
        algorithm=hashes.SHA256(),
        label=None,
    ),
)

# Python (cryptography) — iOS / macOS
ciphertext = public_key.encrypt(
    plaintext,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    ),
)
```

RSA-2048 with a SHA-256 OAEP digest leaves 190 bytes of plaintext capacity; wrap a symmetric key
rather than the payload itself if you need more.

iOS/macOS keys created with `SignatureType.rsa` sign and decrypt with the same RSA key (the Secure
Enclave key only wraps it), so encrypt RSA-OAEP payloads against the RSA key returned in
`publicKey`; `getKeyInfo` returns the same key.

For EC keys the payload is ECIES over P-256 with AES-128-GCM: the sender's 65-byte uncompressed
ephemeral public key, then the ciphertext, then the 16-byte tag. The key derivation (ANSI X9.63
KDF with SHA-256 over the ECDH shared secret) **differs by platform**, so encrypt for the platform
you issued the key to:

| Platform | Encrypt against | KDF shared info | KDF output | AES key | GCM IV |
|----------|-----------------|-----------------|------------|---------|--------|
| Android (`ecdsa` + `enableDecryption`) | `decryptingPublicKey` | empty | 28 bytes | first 16 bytes | last 12 bytes |
| iOS / macOS (`ecdsa`) | `publicKey` | the 65-byte ephemeral public key | 16 bytes | all 16 bytes | 16 zero bytes |

The iOS/macOS form is Apple's `eciesEncryptionStandardX963SHA256AESGCM`. A Dart reference
implementation of both, used by the example apps, is in
[`ecies.dart`](https://github.com/chamodanethra/biometric_signature/blob/main/example/packages/examples_shared/lib/src/crypto/ecies.dart).

`decrypt` returns the plaintext as a UTF-8 string, so encrypt text; base64-encode binary data
(e.g. an AES key that wraps a larger payload) before encrypting it.

> Keys created before v11.0.0 authorise PKCS#1 v1.5 instead of OAEP. The plugin still decrypts
> PKCS#1 v1.5 ciphertext for those keys, so existing ciphertext keeps working. Newer keys decrypt
> OAEP only: on Android they don't allow PKCS#1 v1.5, and on iOS/macOS the fallback is limited to
> keys created before v11.1.0 (keys from 11.0.x can't be told apart from older ones).

## Hardware Key Attestation

A signature proves possession of a private key. Key attestation also lets your server verify
*where* that key lives. On Android 7.0+ you can pass a server-issued challenge to `createKeys`,
and the keystore returns an X.509 certificate chain for the new signing key. The chain embeds your
challenge and describes the key: its security level (TEE or StrongBox), its user-authentication
requirements, the app that created it, and the device's boot state. The plugin returns the chain
as raw DER bytes and leaves parsing and verification to your server.

```dart
// Random, single-use, at most 128 bytes, issued by your server.
final Uint8List challenge = await api.fetchAttestationChallenge();

final result = await biometricSignature.createKeys(
  keyAlias: 'payment_key',
  promptMessage: 'Create an attested key',
  config: CreateKeysConfig(
    signatureType: SignatureType.ecdsa,
    attestationChallenge: Platform.isAndroid ? challenge : null,
  ),
);

if (result.code == BiometricError.success) {
  // DER X.509 certificates, leaf first (null on iOS/macOS/Windows).
  final chain = result.attestationCertificateChain?.map(base64Encode).toList();
  await api.registerKey(publicKey: result.publicKey, attestationChain: chain);
} else if (result.code == BiometricError.notAvailable) {
  // Transient keystore failure: retry later with a fresh challenge.
} else if (result.code == BiometricError.notSupported) {
  // This device can't attest keys: apply your server's policy.
}
```

Attestation is an explicit opt-in, so by default `createKeys` fails instead of returning an
unattested key (see [Falling back to an unattested key](#falling-back-to-an-unattested-key) to
relax this):

| Code | Cause | Existing key under the alias |
|------|-------|------------------------------|
| `invalidInput` | The challenge is empty or longer than 128 bytes | Untouched |
| `notSupported` | Android 6 (API 23) | Untouched |
| `notSupported` | The device's keystore can't attest the key | Deleted, as with any key-creation failure |
| `notAvailable` | A transient keystore failure, e.g. attestation keys not provisioned yet. Retry later with a fresh challenge. Detected on Android 13+; older versions report `notSupported`. | Deleted |
| `notSupported` | iOS, macOS or Windows | Untouched |

- A failed attempt never leaves an unattested key behind. To keep an existing key if creation
  fails, pass `failIfExists: true` (checked first) or use a fresh `keyAlias`.
- If StrongBox key generation fails, the plugin retries once in the TEE. The chain's
  `attestationSecurityLevel` tells your server which one produced the key.
- In hybrid mode (`ecdsa` + `enableDecryption`) only the keystore EC signing key is attested; the
  software decryption key cannot be.
- `getKeyInfo` returns the same chain for a key created with a challenge, e.g. to retry a failed
  upload. The chain still embeds the original challenge, so your server decides whether to accept
  it.
- **iOS/macOS**: Apple has no public API to attest an individual Secure Enclave key. App Attest
  vouches for your app and device with a separate Apple-managed key, not for the plugin's keys.
  **Windows**: not implemented; Windows Hello's `KeyCredential.GetAttestationAsync` is TPM-based
  and takes no caller-supplied challenge. On these platforms setting `attestationChallenge`
  returns `notSupported` rather than being ignored, so an unattested key is never mistaken for an
  attested one. Only set it on Android, as in the example above, or pick an `attestationMode` that
  falls back.

### Falling back to an unattested key

`CreateKeysConfig.attestationMode` decides what happens when a challenge is set but the key can't
be attested. In the modes that fall back, the plugin creates the key without attestation in the
same call, after the same prompt, and reports why in `KeyCreationResult.attestationErrorCode`
(`notSupported` or `notAvailable`) and `attestationError`.

| Mode | Can't attest (`notSupported`) | Transient failure (`notAvailable`) | Invalid challenge |
|------|-------------------------------|------------------------------------|-------------------|
| `enforceOnChallenge` (default) | Fails | Fails | `invalidInput` |
| `enforceOnChallengeIfSupported` | Unattested key | Fails | `invalidInput` |
| `preferred` | Unattested key | Unattested key | `invalidInput` |
| `disabled` | Challenge ignored, unattested key | Challenge ignored, unattested key | Ignored |

```dart
final result = await biometricSignature.createKeys(
  keyAlias: 'payment_key',
  config: CreateKeysConfig(
    signatureType: SignatureType.ecdsa,
    attestationChallenge: challenge, // on every platform
    attestationMode: AttestationMode.enforceOnChallengeIfSupported,
  ),
);

if (result.code == BiometricError.success) {
  await api.registerKey(
    publicKey: result.publicKey,
    attestationChain: result.attestationCertificateChain?.map(base64Encode).toList(),
    // null when attested; notSupported on iOS/macOS/Windows and non-attesting Android keystores.
    attestationErrorCode: result.attestationErrorCode?.name,
  );
}
```

- Falling back only changes what the client returns. Your server still decides whether an
  unattested key is acceptable, so enforce that policy there.
- Android 7–12 can't tell a transient failure from an unsupported keystore and report both as
  `notSupported`, so `enforceOnChallengeIfSupported` falls back on transient failures there.
- `disabled` lets you keep passing the challenge and switch attestation off remotely, e.g. from a
  feature flag.
- More modes may be added in minor releases, so avoid exhaustive switches over `AttestationMode`.

### Verifying the chain on your server

Google recommends its [key attestation verification library](https://github.com/android/keyattestation)
(Kotlin) over custom verifiers; see also
[Verify hardware-backed key pairs with key attestation](https://developer.android.com/privacy-and-security/security-key-attestation).
At a minimum:

1. Validate the chain up to one of Google's attestation roots, published at
   `https://android.googleapis.com/attestation/root`. Trust the whole published set rather than
   pinning one certificate: a new ECDSA P-384 root has signed chains since February 2026,
   alongside the older RSA root.
2. Reject certificates listed as revoked or suspended at
   `https://android.googleapis.com/attestation/status`.
3. Traverse the validated chain from the trusted root toward the leaf and select the first
   certificate containing the key description extension (OID `1.3.6.1.4.1.11129.2.1.17`). Reject
   the chain if none exists. Do not assume this certificate is the leaf: an attacker can append
   certificates with fabricated attestation extensions. Parse only the selected certificate's
   extension and require its `attestationChallenge` to equal the challenge you issued. Accept
   each challenge only once.
4. In that same extension, require `attestationSecurityLevel` to be `TrustedEnvironment` or
   `StrongBox`. Reject `Software`: emulators and devices without hardware attestation produce
   software-rooted chains.
5. Require the selected attestation certificate's public key to match the public key returned
   by `createKeys`; reject a mismatch instead of using a later certificate's public key.
6. In the selected certificate's extension, optionally check `attestationApplicationId` (package
   name and signing-certificate digest), `rootOfTrust` (verified boot state, locked bootloader)
   and the key's authorizations, e.g. that user authentication is required.

The [Passwordless Login](https://github.com/chamodanethra/biometric_signature/tree/main/passwordless_login)
and [Step-up Banking](https://github.com/chamodanethra/biometric_signature/tree/main/banking_app)
examples perform checks 1 and 3–6 in Dart, in their mock server, to show what each one catches
([`attestation_verifier.dart`](https://github.com/chamodanethra/biometric_signature/blob/main/example/packages/examples_shared/lib/src/attestation/attestation_verifier.dart)).
They skip the revocation check (2). That code is for illustration; on a real server, use Google's
library.

## Class: BiometricSignaturePlugin

This class provides methods to manage and utilize biometric authentication for secure server interactions. It supports both Android and iOS platforms.

### `createKeys({ keyAlias, config, keyFormat, promptMessage })`

Generates a new key pair (RSA, ECDSA or ML-DSA; see [Signature Types](#signature-types)) for biometric authentication. The private key is securely stored on the device.

- **Parameters**:
  - `keyAlias`: Optional name for this key pair. Different aliases create independent key pairs. When `null`, the default alias is used.
  - `config`: `CreateKeysConfig` with platform options (see below)
  - `keyFormat`: Output format (`KeyFormat.base64`, `pem`, `hex`)
  - `promptMessage`: Custom authentication prompt message

- **Returns**: `Future<KeyCreationResult>`.
  - `publicKey`: The formatted public key string (Base64 or PEM).
  - `code`: `BiometricError` code (e.g., `success`, `userCanceled`, `keyAlreadyExists`, `notSupported`).
  - `error`: Descriptive error message.
  - `algorithm` / `keySize`: what was created, as `getKeyInfo` reports it.
  - `attestationCertificateChain`: DER X.509 attestation chain of the new key, leaf first. Android only, and only when `attestationChallenge` was set; see [Hardware Key Attestation](#hardware-key-attestation).
  - `attestationErrorCode` / `attestationError`: why the key was created without attestation although `attestationChallenge` was set. Only when `attestationMode` fell back; see [Falling back to an unattested key](#falling-back-to-an-unattested-key).
  - `securityLevel`: where the new key lives; see [Key security level and policy](#key-security-level-and-policy).

#### CreateKeysConfig Options

| Option | Platforms | Default | Description |
|--------|-----------|---------|-------------|
| `signatureType` | All | `SignatureType.rsa` | `rsa`, `ecdsa`, `rsa3072`, `ecdsaP384`, `mlDsa65` or `mlDsa87`. Returns `notSupported` for a type the device can't create; see [Signature Types](#signature-types) |
| `enforceBiometric` | Android/iOS/macOS | `false` | Require biometric during key creation |
| `setInvalidatedByBiometricEnrollment` | Android/iOS/macOS | `true` | Invalidate key on biometric changes |
| `useDeviceCredentials` | Android/iOS/macOS | `false` | Allow PIN/passcode fallback |
| `requireAuthentication` | Android/iOS/macOS | `true` | Require authentication at signing/decryption time. With `false`, the key signs and decrypts without a prompt, which on Android also works without a foreground activity |
| `enableDecryption` | Android | `false` | Enable decryption capability. Returns `invalidInput` with `ecdsaP384` and the ML-DSA types, which only sign |
| `failIfExists` | All | `false` | Fail with `keyAlreadyExists` if key already exists |
| `promptSubtitle` | Android | none | Subtitle for biometric prompt |
| `promptDescription` | Android | none | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | `"Cancel"` (Android), system default (iOS/macOS) | Cancel button text. iOS/macOS only prompt at creation with `enforceBiometric` |
| `attestationChallenge` | Android 7.0+ | none | Server challenge (1–128 bytes) for [hardware key attestation](#hardware-key-attestation); the chain is returned in `attestationCertificateChain`. Returns `notSupported` on iOS/macOS/Windows unless `attestationMode` falls back |
| `attestationMode` | All | `AttestationMode.enforceOnChallenge` | Whether a key that can't be attested fails or is created unattested; see [Falling back to an unattested key](#falling-back-to-an-unattested-key) |

**On `setInvalidatedByBiometricEnrollment`:** the default is `true` on every platform that
supports it — a key created without the flag is bound to the biometric set enrolled at
creation time, and enrolling or removing a fingerprint/face permanently invalidates it. Your
app must then create a new key and re-enroll its public key with the server. Signing or
decrypting with an invalidated key returns `keyInvalidated` without showing a prompt, and
`getKeyInfo(checkValidity: true)` detects it ahead of time. Pass `false` to opt out and keep
keys usable across enrollment changes.

It maps to `KeyGenParameterSpec.Builder.setInvalidatedByBiometricEnrollment(...)` on Android
(API 23 has no such setter, so keys there are always invalidated) and selects
`.biometryCurrentSet` vs `.biometryAny` on the Secure Enclave key for iOS/macOS. It is ignored
on Windows, and ignored when `requireAuthentication` is `false` — a key with no
user-authentication constraint is not tied to the enrolled biometric set. On iOS/macOS it is
also ignored when `useDeviceCredentials` is `true`: that key uses `.userPresence`, which the
device passcode can always satisfy, so an enrollment change doesn't invalidate it.

```dart
final result = await biometricSignature.createKeys(
  keyAlias: 'payment_key',  // Optional: named alias
  keyFormat: KeyFormat.pem,
  promptMessage: 'Authenticate to create keys',
  config: CreateKeysConfig(
    signatureType: SignatureType.rsa,
    enforceBiometric: true,
    setInvalidatedByBiometricEnrollment: true,
    useDeviceCredentials: false,
    enableDecryption: true, // Android only
    failIfExists: true,     // Prevent overwriting existing key
  ),
);

if (result.code == BiometricError.success) {
   print('Public Key: ${result.publicKey}');
} else if (result.code == BiometricError.keyAlreadyExists) {
   print('Key already exists for this alias');
}
```

### `createSignature({ payload, keyAlias, config, signatureFormat, keyFormat, promptMessage })`

Prompts the user for biometric authentication and generates a cryptographic signature.

- **Parameters**:
  - `payload`: The data to sign, encoded as UTF-8. An empty payload returns `invalidInput` without a prompt; Android also rejects a whitespace-only one.
  - `keyAlias`: Which key to sign with. Defaults to the default alias.
  - `config`: `CreateSignatureConfig` with platform options
  - `signatureFormat`: Output format for signature
  - `keyFormat`: Output format for public key
  - `promptMessage`: Custom authentication prompt

#### CreateSignatureConfig Options

| Option | Platforms | Description |
|--------|-----------|-------------|
| `allowDeviceCredentials` | Android | Allow PIN/pattern fallback |
| `promptSubtitle` | Android | Subtitle for biometric prompt |
| `promptDescription` | Android | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | Cancel button text (`"Cancel"` on Android, the system default on iOS/macOS when unset) |

- **Returns**: `Future<SignatureResult>`.
  - `signature`: The signed payload.
  - `publicKey`: The public key.
  - `code`: `BiometricError` code.

```dart
final result = await biometricSignature.createSignature(
  payload: 'Data to sign',
  keyAlias: 'payment_key',  // Optional: use named key
  promptMessage: 'Please authenticate',
  signatureFormat: SignatureFormat.base64,
  keyFormat: KeyFormat.base64,
  config: CreateSignatureConfig(
    allowDeviceCredentials: false,
  ),
);
```

### `createSignatureFromBytes({ payload, keyAlias, config, signatureFormat, keyFormat, promptMessage })`

Prompts the user for biometric authentication and generates a cryptographic signature over raw binary data. This is ideal for challenge-response authentication flows where a random nonce is generated as raw bytes.

- **Parameters**:
  - `payload`: The raw byte data (`Uint8List`) to sign. An empty payload returns `invalidInput` without a prompt.
  - `keyAlias`: Which key to sign with. Defaults to the default alias.
  - `config`: `CreateSignatureConfig` with platform options
  - `signatureFormat`: Output format for signature
  - `keyFormat`: Output format for public key
  - `promptMessage`: Custom authentication prompt

#### CreateSignatureConfig Options

| Option | Platforms | Description |
|--------|-----------|-------------|
| `allowDeviceCredentials` | Android | Allow PIN/pattern fallback |
| `promptSubtitle` | Android | Subtitle for biometric prompt |
| `promptDescription` | Android | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | Cancel button text (`"Cancel"` on Android, the system default on iOS/macOS when unset) |

- **Returns**: `Future<SignatureResult>`.
  - `signature`: The signed payload.
  - `signatureBytes`: The raw signature bytes.
  - `publicKey`: The public key.
  - `code`: `BiometricError` code.

```dart
final random = Random.secure();
final nonceBytes = Uint8List.fromList(
  List<int>.generate(32, (_) => random.nextInt(256)),
);

final result = await biometricSignature.createSignatureFromBytes(
  payload: nonceBytes,
  keyAlias: 'payment_key',  // Optional: use named key
  promptMessage: 'Please authenticate',
  signatureFormat: SignatureFormat.base64,
  keyFormat: KeyFormat.base64,
  config: CreateSignatureConfig(
    allowDeviceCredentials: false,
  ),
);
```

### `decrypt({ payload, payloadFormat, keyAlias, config, promptMessage })`

Decrypts the given payload using the private key and biometrics.

- **Parameters**:
  - `payload`: The encrypted data. See [Encrypting a payload](#encrypting-a-payload) for the exact scheme the backend must use. A payload that is empty, whitespace-only or can't be decoded as `payloadFormat` returns `invalidInput` without a prompt. Base64 uses the standard alphabet: spaces, tabs and line breaks are ignored, and any other character outside it makes the payload invalid.
  - `payloadFormat`: Format of encrypted data (`PayloadFormat.base64`, `hex`)
  - `keyAlias`: Which key to decrypt with. Defaults to the default alias.
  - `config`: `DecryptConfig` with platform options
  - `promptMessage`: Custom authentication prompt

#### DecryptConfig Options

| Option | Platforms | Description |
|--------|-----------|-------------|
| `allowDeviceCredentials` | Android | Allow PIN/pattern fallback |
| `promptSubtitle` | Android | Subtitle for biometric prompt |
| `promptDescription` | Android | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | Cancel button text (`"Cancel"` on Android, the system default on iOS/macOS when unset) |

> **Note**: Decryption is not supported on Windows. On iOS, if a legacy
> v2.x-era unwrapped RSA private key exists in the keychain (default alias,
> no modern EC key), it is automatically migrated to the Secure Enclave on
> the first signing/decryption call. v11.x had a `shouldMigrate` flag for
> this; v12 auto-detects.

- **Returns**: `Future<DecryptResult>`.
  - `decryptedData`: The plaintext string.
  - `code`: `BiometricError` code.

```dart
final result = await biometricSignature.decrypt(
  payload: encryptedBase64,
  payloadFormat: PayloadFormat.base64,
  keyAlias: 'payment_key',  // Optional: use named key
  promptMessage: 'Authenticate to decrypt',
  config: DecryptConfig(
    allowDeviceCredentials: false,
  ),
);
```

### `deleteKeys({ keyAlias })`

Deletes biometric key material for a specific alias from the device's secure storage.

- **Parameters**:
  - `keyAlias`: Which key to delete. When `null`, deletes the default alias only. Other aliases are not affected.

- **Returns**: `Future<bool>`.
  - `true`: Keys were successfully deleted, or no keys existed (idempotent).
  - `false`: Deletion failed due to a system error.

> **Note**: This operation is idempotent—calling `deleteKeys()` when no keys exist will still return `true`. This allows safe "logout" or "reset" flows without checking key existence first.

```dart
// Delete a specific named key
final deleted = await biometricSignature.deleteKeys(keyAlias: 'payment_key');

// Delete the default key
final defaultDeleted = await biometricSignature.deleteKeys();
```

### `deleteAllKeys()`

Deletes all biometric key material across all aliases. This is a destructive operation — use `deleteKeys()` with a specific alias for targeted deletion.

- **Returns**: `Future<bool>`.
  - `true`: All keys were successfully deleted.
  - `false`: Deletion failed due to a system error.

```dart
final deleted = await biometricSignature.deleteAllKeys();
if (deleted) {
  print('All biometric keys removed across all aliases');
}
```

### `listKeyAliases()`

Lists the aliases that currently have a key, without prompting. The default alias (`keyAlias: null`) is listed as `null`, first; named aliases follow in sorted order.

Use it to find keys your app's own records have lost track of. On iOS/macOS, keychain keys survive an uninstall that clears the app's preferences, so after a reinstall the keys are still there but your list of aliases isn't.

- **Returns**: `Future<List<String?>>`.

> **Windows**: Windows Hello can't enumerate keys, so the plugin tracks aliases in the app's local settings. An uninstall deletes those settings but not the Windows Hello keys, so after a reinstall only the default key is listed.

```dart
final aliases = await biometricSignature.listKeyAliases();
for (final alias in aliases) {
  final info = await biometricSignature.getKeyInfo(keyAlias: alias);
  print('${alias ?? 'default'}: ${info.algorithm} in ${info.securityLevel}');
}
```


### `biometricAuthAvailable({ biometricStrength })`

Checks if biometric authentication is available on the device and returns a structured response.

- **Parameters**:
  - `biometricStrength` (Android): the class of biometric to check for. Keep the default, `BiometricStrength.strong` (Class 3), before creating or using keys. **`BiometricStrength.weak` is only for `simplePrompt`:** a Class 2 biometric, such as some face unlock implementations, can never unlock a key. Signing, decryption, and the prompt `createKeys` shows with `enforceBiometric` always need a strong biometric, or the device credential where allowed. So a `weak` check that reports `canAuthenticate: true` doesn't mean keys can be used. iOS, macOS and Windows ignore the parameter.
- **Returns**: `Future<BiometricAvailability>`.
  - `canAuthenticate`: `bool` indicating if auth is possible.
  - `hasEnrolledBiometrics`: `bool` indicating if user has enrolled biometrics.
  - `availableBiometrics`: `List<BiometricType>` (e.g., `fingerprint`, `face`).
  - `reason`: String explanation if unavailable.

```dart
final availability = await biometricSignature.biometricAuthAvailable();
if (availability.canAuthenticate) {
  print('Biometrics available: ${availability.availableBiometrics}');
} else {
  print('Not available: ${availability.reason}');
}
```

### `isSignatureTypeSupported(type)`

Whether `createKeys` can create a key of exactly this `SignatureType` on this device. It never prompts and creates nothing that persists.

- **Parameters**:
  - `type`: The `SignatureType` to ask about.
- **Returns**: `Future<bool>`.
  - **Android**: `mlDsa65` and `mlDsa87` need Android 17 and a TEE running KeyMint 5 or later. Every other type is supported.
  - **iOS/macOS**: `mlDsa65` and `mlDsa87` need iOS 26 / macOS 26 and a Secure Enclave that can generate them. `ecdsaP384` is never supported.
  - **Windows**: only `rsa`. (`createKeys` still accepts `ecdsa` there, but creates an RSA-2048 key for it.)

It only looks at the algorithm, not at biometric enrollment or the screen lock: use `biometricAuthAvailable()` and `isDeviceLockSet()` for those.

```dart
final type = await biometricSignature.isSignatureTypeSupported(SignatureType.mlDsa65)
    ? SignatureType.mlDsa65
    : SignatureType.ecdsa;
final result = await biometricSignature.createKeys(
  config: CreateKeysConfig(signatureType: type),
);
```

### `getKeyInfo({ keyAlias, checkValidity, keyFormat })`

Retrieves detailed information about existing biometric keys without prompting for authentication.

- **Parameters**:
  - `keyAlias`: Which key to query. Defaults to the default alias.
  - `checkValidity`: Whether to verify the key hasn't been invalidated by biometric changes. Default is `false`.
  - `keyFormat`: Output format for public keys (`KeyFormat.base64`, `pem`, `hex`). Default is `base64`.
- **Returns**: `Future<KeyInfo>`.
  - `exists`: Whether any biometric key exists.
  - `isValid`: Key validity status (only populated when `checkValidity: true`).
  - `algorithm`: `"RSA"`, `"EC"`, `"ML-DSA-65"` or `"ML-DSA-87"`.
  - `keySize`: Key size in bits: the modulus for RSA (2048 or 3072), the curve for EC (256 or 384), and the public key for ML-DSA (15616 for ML-DSA-65, 20736 for ML-DSA-87).
  - `isHybridMode`: Whether using hybrid signing/decryption keys.
  - `publicKey`: The signing public key.
  - `decryptingPublicKey`: Decryption key (hybrid mode only).
  - `attestationCertificateChain`: Attestation chain of a key created with `attestationChallenge` (Android only; `null` for unattested keys).
  - `securityLevel`, `requiresAuthentication`, `invalidatedByBiometricEnrollment`, `allowsDeviceCredentials`: where the key lives and what it takes to use it; see below.

```dart
final info = await biometricSignature.getKeyInfo(
  keyAlias: 'payment_key',  // Optional: query named key
  checkValidity: true,
  keyFormat: KeyFormat.pem,
);

if (info.exists && (info.isValid ?? true)) {
  print('Algorithm: ${info.algorithm}, Size: ${info.keySize}');
  print('Hybrid Mode: ${info.isHybridMode}');
  print('Stored in: ${info.securityLevel}');
}
```

#### Key security level and policy

`securityLevel` (also on `KeyCreationResult`) says where the signing key is stored and used:

| `KeySecurityLevel` | Platforms | Meaning |
|--------------------|-----------|---------|
| `strongBox` | Android 9+ | A StrongBox secure element (a separate chip). Only RSA-2048 and P-256 keys can be there. |
| `trustedEnvironment` | Android | The Trusted Execution Environment. |
| `secureHardware` | Android | Secure hardware the OS can't name further. Android 9–11 can't tell StrongBox from the TEE, so keys on devices that have StrongBox report this there. |
| `secureEnclave` | iOS/macOS | The Secure Enclave (P-256 and ML-DSA keys). |
| `software` | Android, iOS/macOS | Outside secure hardware. On iOS/macOS this is every RSA key: the Secure Enclave can't hold RSA keys, so the RSA private key is stored encrypted by a Secure Enclave key but signs and decrypts in app memory. |

It is `null` on Windows (Windows Hello doesn't say whether the TPM holds the key). In Android hybrid mode it describes the signing key; the decryption key is a software key wrapped by a keystore AES key. New values may be added in minor releases, so avoid exhaustive switches over `KeySecurityLevel`.

The other three fields report the key's **effective** policy, which can differ from what `CreateKeysConfig` asked for:

- `requiresAuthentication`: `false` for keys created with `requireAuthentication: false`. Always `true` on Windows.
- `invalidatedByBiometricEnrollment`: whether enrolling or removing a biometric invalidates the key. Android 6 always invalidates, and on iOS/macOS a key that accepts the passcode never is.
- `allowsDeviceCredentials`: whether the device PIN, pattern or passcode can unlock the key. Android 10 and older can't bind a key to both a biometric and the device credential, so `useDeviceCredentials` is ignored there and this is `false`.

The last two are `null` when the key needs no authentication and on Windows. On iOS/macOS they can also be `null` for keys created by older plugin versions that didn't record them.

A server that requires StrongBox or the TEE should not rely on `securityLevel` alone: a modified client can report anything. Use [Hardware Key Attestation](#hardware-key-attestation) for proof.

### `biometricKeyExists({ keyAlias, checkValidity })`

Convenience method that wraps `getKeyInfo()` and returns a simple boolean.

- **Parameters**:
  - `keyAlias`: Which key to check. Defaults to the default alias.
  - `checkValidity`: Whether to check key validity. Default is `false`.
- **Returns**: `Future<bool>` - `true` if key exists and is valid.

```dart
final exists = await biometricSignature.biometricKeyExists(
  keyAlias: 'payment_key',
  checkValidity: true,
);
```

### `simplePrompt({ promptMessage, config })`

Performs biometric authentication without performing any cryptographic operation. Useful for quick re-authentication or gating sensitive UI.

#### SimplePromptConfig Options

| Option | Platforms | Description |
|--------|-----------|-------------|
| `subtitle` | Android | Subtitle for biometric prompt |
| `description` | Android | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | Cancel button text (`"Cancel"` on Android, the system default on iOS/macOS when unset) |
| `allowDeviceCredentials` | Android/iOS/macOS | Allow PIN/pattern/passcode fallback |
| `biometricStrength` | Android | `BiometricStrength.strong` or `BiometricStrength.weak`. `simplePrompt` is the only call that accepts `weak`: a Class 2 biometric can never unlock a key |

```dart
final result = await biometricSignature.simplePrompt(
  promptMessage: 'Verify your identity',
  config: SimplePromptConfig(
    subtitle: 'Access secure features',
    allowDeviceCredentials: true,
    biometricStrength: BiometricStrength.strong,
  ),
);

if (result.success == true) {
  // Authenticated
} else {
  print('Failed: ${result.code} - ${result.error}');
}
```

---

## Migration Guide

This section covers breaking changes and migration steps for upgrading between major versions. It assumes familiarity with the plugin’s core concepts (key creation, signing, biometric availability).

### Migrating from v5/v6 to v7

**v7.0.0** replaced the legacy map-based `createSignature()` API with typed `SignatureOptions`.

#### `createSignature()` API Change

**Before (v5/v6):**
```dart
final signature = await biometricSignature.createSignature(
  options: {
    'payload': 'data to sign',
    'promptMessage': 'Authenticate',
    'cancelButtonText': 'Cancel',          // Android
    'allowDeviceCredentials': 'false',     // Android
    'shouldMigrate': 'true',               // iOS
  },
);
```

**After (v7):**
```dart
final signature = await biometricSignature.createSignature(
  SignatureOptions(
    payload: 'data to sign',
    promptMessage: 'Authenticate',
    androidOptions: AndroidSignatureOptions(
      cancelButtonText: 'Cancel',
      allowDeviceCredentials: false,
    ),
    iosOptions: IosSignatureOptions(
      shouldMigrate: true,
    ),
  ),
);
```

> [!NOTE]
> v7 provided a temporary helper `createSignatureFromLegacyOptions()` for migration, but this was removed in v8.

---

### Migrating from v7 to v8

**v8.0.0** introduced structured return types and configurable key/signature formats.

#### Return Types Changed

**Before (v7):** Methods returned `String?` or `bool?`.

**After (v8):** Methods return structured result objects with metadata.

| Method | v7 Return Type | v8 Return Type |
|--------|---------------|----------------|
| `createKeys()` | `String?` | `KeyCreationResult?` |
| `createSignature()` | `String?` | `SignatureResult?` |

#### `createKeys()` Changes

**Before (v7):**
```dart
final publicKey = await biometricSignature.createKeys(
  androidConfig: AndroidConfig(useDeviceCredentials: false),
  iosConfig: IosConfig(useDeviceCredentials: false),
);
// publicKey is a String?
```

**After (v8):**
```dart
final result = await biometricSignature.createKeys(
  androidConfig: AndroidConfig(useDeviceCredentials: false),
  iosConfig: IosConfig(useDeviceCredentials: false),
  keyFormat: KeyFormat.pem,  // NEW: choose output format
);
// result.publicKey, result.algorithm, result.keySize available
```

#### `createSignature()` Changes

**Before (v7):**
```dart
final signature = await biometricSignature.createSignature(options);
// signature is a String?
```

**After (v8):**
```dart
final result = await biometricSignature.createSignature(
  SignatureOptions(
    payload: 'data',
    promptMessage: 'Sign',
    keyFormat: KeyFormat.base64,  // NEW: output format
  ),
);
// result.signature, result.publicKey available
```

#### New Features in v8

- **Key Formats:** `KeyFormat.base64`, `KeyFormat.pem`, `KeyFormat.hex`, `KeyFormat.raw`
- **enforceBiometric:** Require biometric authentication during key creation
- **setInvalidatedByBiometricEnrollment:** Bind keys to biometric enrollment state
- **Decryption support (v8.4+):** RSA and ECIES decryption via `decrypt()`
- **macOS support (v8.5):** Touch ID support on Mac via `MacosConfig`

---

### Migrating from v8 to v9

**v9.0.0** is a major refactoring that unifies platform configurations and migrates to Pigeon for type-safe platform communication.

#### Key Architecture Changes

1. **Pigeon Migration:** All platform communication now uses strongly-typed Pigeon interfaces
2. **Unified Config Objects:** Platform-specific configs (`AndroidConfig`, `IosConfig`, `MacosConfig`) consolidated into single config classes
3. **Standardized Error Handling:** All methods return result objects with `BiometricError` enum codes
4. **New Methods:** `getKeyInfo()` for detailed key inspection, `deleteKeys()` returns `Future<bool>`

#### `createKeys()` Changes

**Before (v8):**
```dart
final result = await biometricSignature.createKeys(
  androidConfig: AndroidConfig(
    useDeviceCredentials: false,
    signatureType: AndroidSignatureType.RSA,
    enforceBiometric: true,
    setInvalidatedByBiometricEnrollment: true,
    enableDecryption: true,
  ),
  iosConfig: IosConfig(
    useDeviceCredentials: false,
    signatureType: IOSSignatureType.RSA,
    enforceBiometric: true,
    setInvalidatedByBiometricEnrollment: true,
  ),
  macosConfig: MacosConfig(
    useDeviceCredentials: false,
    signatureType: MacosSignatureType.RSA,
  ),
  keyFormat: KeyFormat.pem,
);
```

**After (v9):**
```dart
final result = await biometricSignature.createKeys(
  keyFormat: KeyFormat.pem,
  promptMessage: 'Authenticate to create keys',  // NEW: top-level
  config: CreateKeysConfig(
    signatureType: SignatureType.rsa,            // Unified enum
    enforceBiometric: true,
    setInvalidatedByBiometricEnrollment: true,
    useDeviceCredentials: false,
    enableDecryption: true,                      // Android only
    promptSubtitle: 'Subtitle',                  // Android only
    promptDescription: 'Description',            // Android only
    cancelButtonText: 'Cancel',                  // Android only
  ),
);

if (result.code == BiometricError.success) {
  print('Public Key: ${result.publicKey}');
} else {
  print('Error: ${result.code} - ${result.error}');
}
```

#### `createSignature()` Changes

**Before (v8):**
```dart
final result = await biometricSignature.createSignature(
  SignatureOptions(
    payload: 'data to sign',
    promptMessage: 'Authenticate',
    keyFormat: KeyFormat.base64,
    androidOptions: AndroidSignatureOptions(
      cancelButtonText: 'Cancel',
      allowDeviceCredentials: false,
    ),
    iosOptions: IosSignatureOptions(
      shouldMigrate: true,
    ),
  ),
);
```

**After (v9):**
```dart
final result = await biometricSignature.createSignature(
  payload: 'data to sign',                        // Top-level parameter
  promptMessage: 'Authenticate',                  // Top-level parameter
  signatureFormat: SignatureFormat.base64,        // NEW: separate format
  keyFormat: KeyFormat.base64,                    // Public key format
  config: CreateSignatureConfig(
    allowDeviceCredentials: false,                // Android
    promptSubtitle: 'Subtitle',                   // Android
    promptDescription: 'Description',             // Android
    cancelButtonText: 'Cancel',                   // Android
    shouldMigrate: true,                          // iOS
  ),
);

if (result.code == BiometricError.success) {
  print('Signature: ${result.signature}');
}
```

#### `biometricAuthAvailable()` Changes

**Before (v8):**
```dart
final availability = await biometricSignature.biometricAuthAvailable();
// Returns String? like "fingerprint", "face", "none", etc.
```

**After (v9):**
```dart
final availability = await biometricSignature.biometricAuthAvailable();
// Returns BiometricAvailability object

if (availability.canAuthenticate ?? false) {
  print('Biometrics available: ${availability.availableBiometrics}');
  // availableBiometrics is List<BiometricType>
} else {
  print('Not available: ${availability.reason}');
}
```

#### `decrypt()` Changes (v8.4+ → v9)

**Before (v8):**
```dart
final result = await biometricSignature.decrypt(
  DecryptionOptions(
    payload: encryptedBase64,
    promptMessage: 'Decrypt',
    androidOptions: AndroidDecryptionOptions(
      allowDeviceCredentials: false,
    ),
    iosOptions: IosDecryptionOptions(
      shouldMigrate: true,
    ),
  ),
);
```

**After (v9):**
```dart
final result = await biometricSignature.decrypt(
  payload: encryptedBase64,
  payloadFormat: PayloadFormat.base64,    // NEW: explicit format
  promptMessage: 'Decrypt',
  config: DecryptConfig(
    allowDeviceCredentials: false,        // Android
    shouldMigrate: true,                  // iOS
  ),
);

if (result.code == BiometricError.success) {
  print('Decrypted: ${result.decryptedData}');
}
```

#### New `getKeyInfo()` Method

v9 introduces `getKeyInfo()` for inspecting existing keys without authentication:

```dart
final info = await biometricSignature.getKeyInfo(
  checkValidity: true,      // Check if key was invalidated
  keyFormat: KeyFormat.pem,
);

if (info.exists ?? false) {
  print('Algorithm: ${info.algorithm}');      // "RSA" or "EC"
  print('Key Size: ${info.keySize}');         // 2048, 256, etc.
  print('Hybrid Mode: ${info.isHybridMode}'); // Separate decrypt key?
  print('Valid: ${info.isValid}');            // Not invalidated?
}
```

> [!TIP]
> `biometricKeyExists()` is now a convenience wrapper around `getKeyInfo()`.

#### Summary of v9 Breaking Changes

| Change | v8 | v9 |
|--------|----|----|
| Platform configs | `AndroidConfig`, `IosConfig`, `MacosConfig` | `CreateKeysConfig`, `CreateSignatureConfig`, `DecryptConfig` |
| Signature type enum | `AndroidSignatureType.RSA` | `SignatureType.rsa` |
| Error handling | Check for `null` | Check `result.code == BiometricError.success` |
| biometricAuthAvailable | Returns `String?` | Returns `BiometricAvailability` |
| Platform communication | MethodChannel with maps | Pigeon with typed classes |
| Windows support | ❌ | ✅ (v9.0.0+) |

#### Import Changes

**Before (v8):**
```dart
import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature/android_config.dart';
import 'package:biometric_signature/ios_config.dart';
import 'package:biometric_signature/signature_options.dart';
```

**After (v9):**
```dart
import 'package:biometric_signature/biometric_signature.dart';
// All types exported from single import
```

### Migrating from v9 to v10

**v10.0.0** refines error handling and introduces non-cryptographic authentication.

#### Breaking: `BiometricError` Changes

**Values Added**: New error codes were added to cover more edge cases:
-   `BiometricError.securityUpdateRequired`
-   `BiometricError.notSupported`
-   `BiometricError.systemCanceled`
-   `BiometricError.promptError`
-   **Impact**: If you use exhaustive switch statements (e.g., in Dart 3.0+), you must add cases for these new values.

#### New Feature: `simplePrompt()`

v10 adds `simplePrompt()` for scenarios where you only need to verify the user's presence without cryptographic operations. See the [Usage](#usage) section for details.

---

### Migrating from v10 to v11

**v11.0.0** adds named key aliases, key overwrite protection, and internal architecture improvements. (Custom fallback options were also introduced in v11 but removed in v12 — see "Migrating from v11 to v12" below.)

#### New: Named Key Aliases

All key operations now accept an optional `keyAlias` parameter:

```dart
// Before (v10.2) — single default key
final result = await biometricSignature.createKeys(...);

// After (v11.0) — multiple named keys
final authKey = await biometricSignature.createKeys(keyAlias: 'auth', ...);
final paymentKey = await biometricSignature.createKeys(keyAlias: 'payment', ...);
```

Methods updated: `createKeys`, `createSignature`, `decrypt`, `deleteKeys`, `getKeyInfo`, `biometricKeyExists`.

#### New: Key Overwrite Protection

```dart
final result = await biometricSignature.createKeys(
  keyAlias: 'payment',
  config: CreateKeysConfig(failIfExists: true),
);

if (result.code == BiometricError.keyAlreadyExists) {
  // Key already exists — handle accordingly
}
```

#### New: `deleteAllKeys()`

```dart
// Delete all keys across all aliases
await biometricSignature.deleteAllKeys();
```

#### New Breaking: `BiometricError` Values

- `BiometricError.keyAlreadyExists` — returned when `failIfExists: true` and key exists.
- **Impact**: If you use exhaustive switch statements (e.g., in Dart 3.0+), you must add a case for this new value.

---

### Migrating from v11 to v12

**v12.0.0** lowers the minimum Flutter to **3.24.5** so the plugin builds out of the box on a much wider range of host projects. To make this possible, the Android-only **custom fallback options** feature added in v11 was removed (it required `compileSdk = 36` / AGP `8.9.1` via `androidx.biometric:1.4.0-alpha06`).

Symbols removed:

- `BiometricFallbackOption` class
- `BiometricError.fallbackSelected`
- `fallbackOptions` field on `CreateKeysConfig`, `CreateSignatureConfig`, `DecryptConfig`, `SimplePromptConfig`
- `selectedFallbackIndex` / `selectedFallbackText` on `SignatureResult`, `DecryptResult`, `SimplePromptResult`
- **`shouldMigrate` field** on `CreateSignatureConfig` and `DecryptConfig` — the iOS Secure Enclave migration is now auto-detected (issue [#65](https://github.com/chamodanethra/biometric_signature/issues/65)).

If you were rendering Android 15+ custom fallback buttons via `fallbackOptions`, you can replicate the UX in Flutter: catch the cancel/`userCanceled` outcome and present your own bottom-sheet listing the alternative actions. The standard `cancelButtonText` and `allowDeviceCredentials` flow continues to work everywhere it did before.

#### `shouldMigrate` removal — what changed and why

In v11.x and earlier, callers had to opt into the legacy v2.x → Secure Enclave RSA migration by passing `shouldMigrate: true` on `CreateSignatureConfig` / `DecryptConfig`. Two problems:

1. **It misfired against v10+ EC keys.** When an app already had an EC key (created via `signatureType: SignatureType.ecdsa`) and the caller still passed `shouldMigrate: true`, the iOS code would search for a non-existent legacy RSA key and fail with `RSA private key not found in Keychain`. Reported as issue #65.
2. **It was a foot-gun.** Apps couldn't reliably tell from Dart whether a legacy key existed, so they either always set `true` (risking #1) or never set it (orphaning legacy keys).

v12 removes the flag. The iOS plugin now checks the keychain itself: a migration is performed only when *(a)* `keyAlias == nil`, *(b)* no modern EC key exists, and *(c)* a legacy unwrapped RSA private key is actually present. If any of those is false, the call routes straight to the EC path (or, if a wrapped RSA already exists, the hybrid RSA path). Apps no longer need to know or care.

If you were already passing `shouldMigrate: false`, deleting the line is a no-op. If you were passing `shouldMigrate: true`, deleting the line is also safe — the auto-detection will run the migration in exactly the same scenarios where it would have succeeded under v11.x, and skip it cleanly in the scenarios where v11.x would have errored.

### Migrating from v12 to v13

**v13.0.0** has two breaking changes. Everything added since (13.1 to 13.4) is opt-in, but some
of it needs a line or two in code that switches over enums or implements the platform interface.

#### Breaking in 13.0.0

- **`setInvalidatedByBiometricEnrollment` now defaults to `true` on every platform.** Android
  already behaved that way. On iOS and macOS, a `createKeys` call that leaves the flag unset now
  creates a `.biometryCurrentSet` key, which is permanently invalidated when a face or
  fingerprint is enrolled or removed. Keys that already exist are not affected. To keep the old
  behaviour for new keys, pass it explicitly:

  ```dart
  CreateKeysConfig(setInvalidatedByBiometricEnrollment: false)
  ```

  Otherwise, handle `BiometricError.keyInvalidated` by creating a new key and registering its
  public key again; `getKeyInfo(checkValidity: true)` detects it ahead of time.
- **`BiometricError` has two new values**, `authenticationFailed` and `notInteractive`, and
  several failures that used to be `unknown` are now reported as these, as `systemCanceled` or
  as `notAvailable`. Add the cases to exhaustive `switch`es, and check code that treated
  `unknown` as "try again": a failed biometric attempt is now `authenticationFailed`.

#### Behaviour that changed in 13.1 to 13.4

- **iOS/macOS RSA keys** report `isHybridMode: false` and return their key in `publicKey` from
  `getKeyInfo` (13.1.0). Encrypt RSA-OAEP payloads against `publicKey`, not
  `decryptingPublicKey`. Keys created with 11.1.0 or later decrypt RSA-OAEP only.
- **`decrypt` and `createSignature` validate their input before any prompt** (13.1.0): an
  empty, malformed or impossible payload is `invalidInput`, and base64 is decoded strictly.
- **A missing key is `keyNotFound` on Android too** (13.1.0), and an invalidated key is
  `keyInvalidated` on iOS/macOS without a prompt.
- **An invalid `attestationChallenge` is `invalidInput` on every platform** (13.2.0).
- **A key type the device can't create is `notSupported`** (13.4.0), before any prompt and
  before the key under the alias is deleted. Only `ecdsa` on Windows still creates an RSA key.

#### Source changes you may need

- **Exhaustive switches:** `SignatureType` gained `rsa3072`, `ecdsaP384`, `mlDsa65` and `mlDsa87`
  (13.4.0), and `KeySecurityLevel` and `AttestationMode` are new enums that may gain values in
  minor releases. Give such switches a default.
- **Classes that `implements BiometricSignaturePlatform`** (usually mocks) need the methods added
  since v12: `biometricAuthAvailableWithStrength` and `listKeyAliases` (13.3.0), and
  `isSignatureTypeSupported` (13.4.0). Classes that `extends` it keep compiling.

#### New in v13, all opt-in

- Android [hardware key attestation](#hardware-key-attestation) with `attestationChallenge` and
  `attestationMode` (13.1.0, 13.2.0).
- `securityLevel` and the key's effective policy in `getKeyInfo`, `listKeyAliases()`,
  `cancelButtonText` on iOS/macOS and `biometricAuthAvailable(biometricStrength:)` (13.3.0).
- RSA-3072, ECDSA P-384 and ML-DSA [signature types](#signature-types) with
  `isSignatureTypeSupported()` (13.4.0).
