# biometric_signature

**Stop just unlocking the UI. Start proving the identity.**

Standard biometric integrations typically return only a boolean indicating whether authentication succeeded.
`biometric_signature` provides a complete biometric solution:

1.  **Cryptographic proof** lets your backend verify a signature against a registered public key. Sign a fresh, single-use server challenge and bind it to the requested operation.
2.  **Simple Authentication:** Supports standard biometric prompts (returning success/failure) for local UI gating or quick re-authentication, with full support for Android biometric strength levels and device credentials.

Key protection depends on the platform and algorithm. See [Key security level and policy](#key-security-level-and-policy) for what the device can report and [Hardware Key Attestation](#hardware-key-attestation) for what your server can verify about an Android key.

## Features

- **Signing keys** support RSA on all platforms and ECDSA on Android, iOS and macOS. Use `requireHardwareBacked` when your app must reject software or unknown backing.
- **Post-Quantum And Stronger Keys:** ML-DSA-65 / ML-DSA-87 (FIPS 204) keys in the Secure Enclave (iOS 26+, macOS 26+) and the Android keystore (Android 17+), plus RSA-3072 and ECDSA P-384. List the key types you accept in order of preference and `createKeys` creates the first one the device supports; `supportedKeyTypes()` says which ones those are. See [Key Types](#key-types).
- **Decryption Support:** 
  - **RSA**: RSA-OAEP with a SHA-256 main digest (Android native, iOS/macOS via wrapped software key). The MGF1 digest differs by platform — see [Encrypting a payload](#encrypting-a-payload).
  - **EC**: ECIES over P-256 with AES-GCM (Apple's `eciesEncryptionStandardX963SHA256AESGCM` on iOS/macOS). The key derivation differs on Android — see [Encrypting a payload](#encrypting-a-payload).
- **Post-Quantum Decryption (preview):** An X-Wing (ML-KEM-768 + X25519) decryption key beside any signing key, used through standard HPKE (RFC 9180), so ciphertexts recorded today stay confidential even if a quantum computer later breaks RSA and elliptic curves. Ask for it with a classical fallback behind it, and `createKeys` reports which one the device got. `decryptBytes()` returns binary plaintext. See [Post-Quantum Decryption (X-Wing)](#post-quantum-decryption-x-wing).
- **Hardware Security:** Uses Secure Enclave (iOS/macOS) and Keystore/StrongBox (Android).
- **Key Attestation (Android):** Pass a server challenge when creating keys and get the keystore's X.509 attestation chain, so your backend can verify the key was generated in the TEE or StrongBox. See [Hardware Key Attestation](#hardware-key-attestation).
- **Hybrid Architectures:**
  - **Android Hybrid EC:** Hardware EC signing + software ECIES decryption. Software EC private key is AES-wrapped using a Keystore AES-256 master key that requires biometric authentication for every unwrap.
  - **iOS/macOS Hybrid RSA:** Software RSA key for **both signing and decryption**, wrapped using ECIES with Secure Enclave EC public key. Hardware EC is only used for wrapping/unwrapping, so these keys report `isHybridMode: false` (one key signs and decrypts).
- **Named Key Aliases:** Manage multiple independent key pairs per app (e.g., one for auth, one for payment signing) via optional `keyAlias` parameter, and find them again with `listKeyAliases()`.
- **Key Security Level & Policy:** `getKeyInfo()` reports where a key lives (StrongBox, TEE, Secure Enclave or software) and its effective authentication policy. See [Key security level and policy](#key-security-level-and-policy).
- **Key Overwrite Protection:** Prevent accidental key replacement with `failIfExists` option.
- **Key Invalidation:** Keys can be bound to biometric enrollment state (fingerprint/Face ID changes).
- **Device Credentials:** Optional PIN/Pattern/Password fallback on Android.
- **Regional Policies (optional):** Presets for 23 regions and overlays such as PCI DSS and PSD2 set stricter key defaults, check consent and report audit events. They are technical guardrails and don't certify compliance. See [Regional policies](#regional-policies).
- **Simple Prompt (No Crypto):** Verify user presence without key operations. Supports device-credential fallback and Android biometric strength selection.


## Payment authorization preview

The [finance companion package](https://github.com/chamodanethra/biometric_signature/tree/main/packages/biometric_signature_finance)
checks a bank-issued payment against the selected transaction and signs the
reviewed bytes. The banking example includes simulated invoice proposals.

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
| [Secure Vault](https://github.com/chamodanethra/biometric_signature/tree/main/secure_vault) | Secrets sealed to the device key and revealed only by biometric decryption (ECIES, RSA-OAEP or post-quantum HPKE with X-Wing), sharing between devices, moving a vault to a post-quantum key, and what an enrollment change does to sealed data |

## Security Architecture

### Key Types

A `KeyType` names a signing key's algorithm and size in one value. `CreateKeysConfig.keyTypes` lists the types you accept, in order of preference, and `createKeys` creates the first one the device supports:

| `KeyType` | Signs with | Android | iOS / macOS | Windows |
|-----------|------------|---------|-------------|---------|
| `rsa2048` (default) | RSA-2048, PKCS#1 v1.5, SHA-256 | Keystore (TEE or StrongBox) | Software key wrapped by a Secure Enclave key | Windows Hello |
| `ecdsaP256` | ECDSA P-256, SHA-256 | Keystore (TEE or StrongBox) | Secure Enclave | Not supported |
| `rsa3072` | RSA-3072, PKCS#1 v1.5, SHA-256 | Keystore, TEE only | Software key wrapped by a Secure Enclave key | Not supported |
| `ecdsaP384` | ECDSA P-384, SHA-384 | Keystore, TEE only | Not supported | Not supported |
| `mlDsa65`, `mlDsa87` | ML-DSA (FIPS 204), pure variant, empty context | Keystore TEE, Android 17+ with KeyMint 5 | Secure Enclave, iOS 26+ / macOS 26+ | Not supported |

The newer types depend on the OS version and the device's secure hardware, so put the ones you would rather have first and something every device has behind them:

```dart
final created = await biometricSignature.createKeys(
  config: CreateKeysConfig(
    // Your order of preference. The device decides what is possible.
    keyTypes: [KeyType.mlDsa65, KeyType.ecdsaP256, KeyType.rsa2048],
  ),
);
// created.keyType says which one it is: mlDsa65 where the device has it,
// otherwise ecdsaP256, and rsa2048 on Windows.
```

`createKeys` never creates a type that isn't in the list. If the device supports none of them it fails with `BiometricError.notSupported`, before any prompt and without touching the key already stored under the alias; an empty list is `invalidInput`. Without `keyTypes` the list is `[KeyType.rsa2048]`.

`supportedKeyTypes()` returns the set of types a device can create, for when you want to show the choice or decide before calling. The same value describes a key afterwards: `getKeyInfo()` reports it as `keyType`, and so does every signature result. It is there for your app's own logic. Your server should still read the algorithm from the registered public key, as in [Backend Verification](#backend-verification).

What to weigh when choosing:

- **StrongBox only implements RSA-2048 and P-256.** `rsa3072`, `ecdsaP384` and ML-DSA keys always live in the TEE, even on devices that have StrongBox, so on those devices you choose between the stronger algorithm and the separate secure element. `securityLevel` reports where a key ended up.
- **The Secure Enclave only holds P-256 and ML-DSA keys.** RSA keys of either size are software keys that a Secure Enclave key wraps (`securityLevel: software`), and there is no P-384 option on iOS/macOS.
- **Windows Hello only creates RSA-2048 keys.** Keep `rsa2048` in the list if your app runs on Windows: nothing else is created in its place.
- **P-384 and ML-DSA keys only sign.** They can't decrypt with RSA-OAEP or ECIES, so `createKeys` passes over them when a key that decrypts that way is asked for (see [Creating a key that decrypts](#creating-a-key-that-decrypts)), and `decrypt()` returns `notSupported` for an ML-DSA key. They can have an [X-Wing decryption key](#post-quantum-decryption-x-wing) beside them.
- **ML-DSA is big.** An ML-DSA-65 public key is 1952 bytes and a signature 3309 bytes; ML-DSA-87 needs 2592 and 4627. Check size limits wherever you carry them (HTTP headers, QR codes, database columns).
- **ML-DSA on iOS/macOS needs Xcode 26 or newer to build.** With an older Xcode the plugin still builds and reports these types as unsupported.

### Key Modes

The plugin supports different operational modes depending on the platform:

#### Android

Android supports four key modes:

1. **RSA Mode** (`KeyType.rsa2048`, `KeyType.rsa3072`):
   - Hardware-backed RSA-2048 signing (Keystore/StrongBox), or RSA-3072 (TEE)
   - RSA decryption when created with `DecryptionAlgorithm.classical` (OAEP padding, SHA-256 main digest, SHA-1 MGF1 digest)
   - Private key never leaves secure hardware

2. **EC Signing-Only** (`KeyType.ecdsaP256` without `decryptionAlgorithms`, `KeyType.ecdsaP384`):
   - Hardware-backed P-256 key in Keystore/StrongBox, or P-384 key in the TEE
   - ECDSA signing only (SHA-256 for P-256, SHA-384 for P-384)
   - No decryption support

3. **Hybrid EC Mode** (`KeyType.ecdsaP256` created with `DecryptionAlgorithm.classical`):
   - Hardware EC key for signing
   - Software EC key for ECIES decryption
   - Software EC private key encrypted using AES-256 GCM master key (Keystore)
   - Per-operation biometric authentication required for decryption
   - Creating the key always prompts once, unless `requireAuthentication` is `false`. The prompt
     comes before an existing key is replaced, so cancelling it keeps that key.
   - The master key is made in app memory, used once to encrypt the private key, and imported into
     the Keystore. After that it can only decrypt, and only inside the Keystore.

4. **ML-DSA Mode** (`KeyType.mlDsa65`, `KeyType.mlDsa87`):
   - Hardware-backed ML-DSA key in the TEE (Android 17+, KeyMint 5)
   - Signing only
   - Supports [key attestation](#hardware-key-attestation) like the other keystore keys

Any of these can have an **X-Wing decryption key** beside it (created with `DecryptionAlgorithm.xWing`):
   - A software X-Wing (ML-KEM-768 + X25519) key that opens HPKE payloads; the signing key then only signs
   - Its 32-byte seed is encrypted with AES-256-GCM under a decrypt-only Keystore key with the signing key's authentication policy
   - See [Post-Quantum Decryption (X-Wing)](#post-quantum-decryption-x-wing)

#### iOS / macOS

Apple platforms support three key modes (the Secure Enclave holds P-256 keys and, from iOS 26 / macOS 26, ML-DSA keys):

1. **EC Mode** (`KeyType.ecdsaP256`):
   - Hardware-backed P-256 key in Secure Enclave
   - ECDSA signing
   - Native ECIES decryption (`eciesEncryptionStandardX963SHA256AESGCM`)
   - Single key for both operations

2. **RSA Mode** (`KeyType.rsa2048`, `KeyType.rsa3072`) - Hybrid Architecture:
   - Software RSA-2048 or RSA-3072 key for **both signing and decryption**
   - RSA private key wrapped using ECIES with Secure Enclave EC public key
   - Hardware EC key is **only** used for wrapping/unwrapping the RSA key
   - Wrapped RSA key stored in Keychain as `kSecClassGenericPassword`
   - Per-operation biometric authentication required to unwrap RSA key

3. **ML-DSA Mode** (`KeyType.mlDsa65`, `KeyType.mlDsa87`):
   - ML-DSA key generated in the Secure Enclave (CryptoKit `SecureEnclave.MLDSA65` / `MLDSA87`), with the same access control as the EC key
   - Signing only; no P-256 key is involved
   - The Secure Enclave returns the key as an opaque blob only it can use, which the plugin stores in the Keychain

Any of these can have an **X-Wing decryption key** beside it (created with `DecryptionAlgorithm.xWing`):
   - A software X-Wing (ML-KEM-768 + X25519) key that opens HPKE payloads, and the only key of the alias that decrypts
   - Its 32-byte seed is a Keychain item behind the access control the signing key has
   - CryptoKit does the arithmetic on iOS 26 / macOS 26 and later, older systems need the optional portable engine
   - See [Post-Quantum Decryption (X-Wing)](#post-quantum-decryption-x-wing)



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

### Compliance and security guidance

`biometric_signature` is a client-side Flutter plugin. Using it does not
establish PCI DSS, GDPR, or other regulatory compliance for an application or
its operating environment.

Regional policies are optional and need 14.4.0 or later. Existing clients keep
their defaults until they opt in. Initialize each isolate that uses the plugin,
or route calls through one configured isolate. [Regional policies](#regional-policies)
lists the API.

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

Obtain and persist consent before enrollment. The verifier must return a current
record for the matching region, purpose, account and notice. Without a verifier,
`recordConsent` stores a grant in the current isolate only. Existing keys must
meet the active policy before signing or decryption. Plan for key rotation and
check [platform limits](doc/REGIONAL_COMPLIANCE.md#deploying-a-stricter-policy)
before enabling a preset.

- **[`doc/PCI_DSS_COMPLIANCE.md`](doc/PCI_DSS_COMPLIANCE.md)** — PCI DSS
  v4.0.1 requirement mapping, cryptographic and software inventories,
  shared responsibilities, known limitations and an integration checklist.
- **[`doc/GDPR_COMPLIANCE.md`](doc/GDPR_COMPLIANCE.md)** — non-controller /
  non-processor scope disclaimer, Art. 9 hardware isolation analysis,
  article-by-article mapping (incl. consent, `exportKeyInventory`, and
  verified `eraseKeyData` / `eraseAllUserData`), DPIA inputs, and integration
  guide.
- **[`doc/REGIONAL_COMPLIANCE.md`](doc/REGIONAL_COMPLIANCE.md)** — global
  jurisdiction matrix, ISO-3166 code mappings, composable framework overlays
  (`pciDss`, `psd2Sca`, `hipaa`, `nist80063Aal3`, and regional presets),
  strictest-wins composition, and custom policy guide.
- **[`SECURITY.md`](SECURITY.md)** — private vulnerability disclosure policy,
  supported versions, target SLAs, X-Wing preview scope, and supply-chain
  verification instructions (`bash tool/check_security_supply_chain.sh --sbom sbom.cdx.json`).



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

`payload` **must** be a fresh, single-use, expiring, context-bound server challenge (or canonical transaction bound to a server nonce) that your server consumes on verification to prevent replay attacks.

The snippets take the plugin's `publicKey` (with `KeyFormat.pem`), the payload you asked the client to sign, and its `signature` (Base64).

### Node.js
```javascript
const crypto = require('crypto');

function verifySignature(publicKeyPem, payload, signatureBase64) {
  // Ensure `payload` is a fresh, single-use, context-bound server challenge consumed on verification.
  if (typeof signatureBase64 !== 'string') return false;
  const normalizedSig = signatureBase64.replace(/[ \t\r\n]+/g, '');
  if (
    normalizedSig.length === 0 ||
    normalizedSig.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(normalizedSig)
  ) {
    return false;
  }

  try {
    const key = crypto.createPublicKey(publicKeyPem);
    const signature = Buffer.from(normalizedSig, 'base64');
    const data = Buffer.from(payload); // The original challenge/payload you sent to the plugin

    switch (key.asymmetricKeyType) {
      case 'rsa': { // RSA-2048 and RSA-3072
        const bits = key.asymmetricKeyDetails?.modulusLength;
        if (bits !== 2048 && bits !== 3072) return false;
        return crypto.verify('sha256', data, key, signature);
      }
      case 'ec': {
        // SHA-256 for P-256, SHA-384 for P-384
        const digest = { prime256v1: 'sha256', secp384r1: 'sha384' }[
          key.asymmetricKeyDetails?.namedCurve
        ];
        return digest ? crypto.verify(digest, data, key, signature) : false;
      }
      case 'ml-dsa-65':
      case 'ml-dsa-87': // Node.js 24.7 or newer
        return crypto.verify(null, data, key, signature);
      default:
        return false; // Not a key type the plugin creates
    }
  } catch {
    return false;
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
    # Ensure `payload_str` is a fresh, single-use, context-bound server challenge consumed on verification.
    data = payload_str.encode()

    try:
        public_key = serialization.load_pem_public_key(public_key_pem_str.encode())
        if not signature_base64_str:
            return False
        signature = base64.b64decode(signature_base64_str, validate=True)

        if isinstance(public_key, rsa.RSAPublicKey):  # RSA-2048 and RSA-3072
            if public_key.key_size not in (2048, 3072):
                return False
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
    except (ValueError, InvalidSignature):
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
	// Ensure `payload` is a fresh, single-use, context-bound server challenge consumed on verification.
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
		if bits := key.N.BitLen(); bits != 2048 && bits != 3072 {
			return fmt.Errorf("unsupported RSA key size: %d", bits)
		}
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

> [!WARNING]
> `openssl dgst` does **not** enforce key type, curve, or minimum RSA key size (for example, it can verify an EC P-384 key with `-sha256` or accept a weak RSA-1024 key). Use the typed programmatic verifiers above in production; if you use the OpenSSL CLI, inspect the public key's algorithm, curve, and bit size beforehand.

```bash
# Inspect key algorithm, curve, and bit size before verifying
openssl pkey -pubin -in public_key.pem -text -noout

# Ensure payload.txt holds a fresh, single-use, context-bound server challenge consumed on verification.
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
    // Strongest first; the device creates the first one it supports.
    keyTypes: [KeyType.mlDsa65, KeyType.ecdsaP256, KeyType.rsa2048],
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
  biometric_signature: ^14.4.0
```

|             | Android | iOS   | macOS  | Windows |
|-------------|---------|-------|--------|--------|
| **Support** | SDK 24+ | 13.0+ | 10.15+ | 10+    |

Minimum Flutter SDK: `3.24.5` (Dart `3.5.0`).

ML-DSA keys need Android 17, iOS 26 or macOS 26 (see [Key Types](#key-types)). Older systems report those key types as unsupported. For X-Wing, see [Enabling X-Wing](#enabling-x-wing).

Before updating an existing app, read [Upgrading to 14.4](#upgrading-to-144). From 14.2 or earlier,
start with [Upgrading to 14.3](#upgrading-to-143): Android apps need newer SDK and build tool
versions. For 13.x, see [Migrating from v13 to v14](#migrating-from-v13-to-v14).

#### Required Android build configuration

The plugin uses `androidx.biometric:1.4.0`, which sets these minimums for your app:

| Setting | Minimum | Set in |
| --- | --- | --- |
| `minSdk` | 24 (Android 7.0) | `android/app/build.gradle.kts` |
| `compileSdk` | 36, or 36.1 with Android Gradle Plugin 9.2 and later | `android/app/build.gradle.kts` |
| Android Gradle Plugin | 8.9.1, which needs Gradle 8.11.1 | `android/settings.gradle.kts`, `android/gradle/wrapper/gradle-wrapper.properties` |
| Kotlin | 2.1.0 | `android/settings.gradle.kts` |

Apps created with Flutter 3.35 or later already meet them, except with Android
Gradle Plugin 9.2 and later (see below). Apps created with an older Flutter don't,
and updating Flutter doesn't change the versions in `settings.gradle` and
`gradle-wrapper.properties`. Flutter 3.24.5 creates apps with `compileSdk` 34,
`minSdk` 21, Android Gradle Plugin 8.1.0, Gradle 8.3 and Kotlin 1.8.22, so there
you need to raise all of them. Older apps have Groovy files (`build.gradle`,
`settings.gradle`), where these lines work too.

`android/app/build.gradle.kts`:

```kts
android {
    // androidx.biometric:1.4.0 requires compileSdk >= 36.
    compileSdk = 36

    // Many recent plugins (shared_preferences_android, etc.) require NDK 27.
    ndkVersion = "27.0.12077973"

    defaultConfig {
        // Floor for androidx.biometric:1.4.0.
        minSdk = 24
        // ...
    }
}
```

`android/settings.gradle.kts`:

```kts
plugins {
    id("dev.flutter.flutter-plugin-loader") version "1.0.0"
    id("com.android.application") version "8.9.1" apply false
    id("org.jetbrains.kotlin.android") version "2.1.0" apply false
}
```

`android/gradle/wrapper/gradle-wrapper.properties`:

```properties
distributionUrl=https\://services.gradle.org/distributions/gradle-8.12-all.zip
```

**Android Gradle Plugin 9.2 and later** also check the minor API level, and
`androidx.biometric:1.4.0` asks for API 36.1. Flutter's default is still 36 (as of
3.47.9), so set it yourself:

```kts
android {
    compileSdk {
        version = release(36) { minorApiLevel = 1 }
    }
}
```

If a version is too low, the build stops with one of these errors:

| Error | Raise |
| --- | --- |
| `uses-sdk:minSdkVersion 23 cannot be smaller than version 24 declared in library [:biometric_signature]` | `minSdk` |
| `Dependency 'androidx.biometric:biometric:1.4.0' requires libraries and applications that depend on it to compile against version 36 or later of the Android APIs` (or `36.1`) | `compileSdk` |
| `Dependency 'androidx.biometric:biometric:1.4.0' requires Android Gradle plugin 8.9.1 or higher` | Android Gradle Plugin |
| `Minimum supported Gradle version is 8.11.1` | Gradle |
| `Module was compiled with an incompatible version of Kotlin. The binary version of its metadata is 2.2.0, expected version is 2.0.0` | Kotlin |

These are *floors*, not ceilings. The plugin itself compiles against API 36 (36.1
with Android Gradle Plugin 9.2 and later), and your app can compile and target SDK
37 without changes.

#### Enabling X-Wing

X-Wing decryption is in preview. Starting with `14.1.0-dev.3`, the plugin uses
platform crypto by default. The portable engine was included by default in
dev.1 and dev.2.

iOS 26+ and macOS 26+ support X-Wing with CryptoKit when built with Xcode 26 or
later. Android and older Apple deployments need the **optional portable engine**.
ML-DSA signing and `decryptBytes` with classical keys work independently of this setting.

**Upgrading from 14.1.0-dev.1 or dev.2** — Keep the portable engine enabled on every
platform that needs it **before** updating an app with existing X-Wing keys. Omitting
the provider leaves those keys stored but unusable on devices without platform support.
Restore the provider to open existing ciphertext. Avoid replacing an existing alias or
enabling a classical fallback as a recovery step.

**Android** — Add this line to the app's `android/gradle.properties` and rebuild.

```properties
biometricSignature.xwing=true
```

The Android Gradle Plugin uses the NDK and CMake to build
`libbiometric_signature_xwing.so` (about 50–75 KB per ABI, 16 KB page alignment).
The API Explorer and Secure Vault examples enable it. Omit the property or set it
to `false` to skip this native build. Gradle ignores surrounding whitespace
and letter case. Other values fail the build so a typo cannot silently disable
X-Wing.

**Apple with CocoaPods** — Add `ENV['BIOMETRIC_SIGNATURE_XWING'] = 'true'` near
the start of the app's Podfile and run `pod install` in the corresponding platform
directory. Repeat for each platform that needs the portable engine.

**Apple with Swift Package Manager** — Export `BIOMETRIC_SIGNATURE_XWING=true`
in the environment running package resolution and the build, for example
`BIOMETRIC_SIGNATURE_XWING=true flutter build ios`. A Dart define or a launch
argument comes too late. When changing the setting, resolve packages in a clean
build environment and verify the expected capability on the oldest supported OS.

The portable engine uses [mlkem-native](https://github.com/pq-code-package/mlkem-native)
v2.1.0 and an X25519 implementation derived from TweetNaCl. Its sources ship in the
package. Only opted-in builds compile them. Check `supportedDecryptionAlgorithms()`
before registration. To require X-Wing, list only `DecryptionAlgorithm.xWing`.
An unsupported request then returns `notSupported` and preserves the existing alias.

#### Android Gradle Plugin 9 (built-in Kotlin)

AGP 9 supplies the Kotlin toolchain itself ("built-in Kotlin") and removes
`kotlinOptions {}` from the Android extension, so a plugin that unconditionally
applies `kotlin-android` fails to configure. This plugin picks the right path at
configuration time and is verified on:

| Toolchain | Status |
| --- | --- |
| AGP 8.9.1 / Gradle 8.12 / Flutter 3.24.5 | ✅ |
| AGP 9.1.0 / Gradle 9.3.1 / Flutter 3.47.9, `android.builtInKotlin=false` (what Flutter's app template writes) | ✅ |
| AGP 9.1.0 / Gradle 9.3.1 / Flutter 3.47.9, `android.builtInKotlin=true` (AGP 9 default) | ✅ |
| AGP 9.2.0 / Gradle 9.6.1 / Flutter 3.47.9, `android.builtInKotlin=false`, `compileSdk` 36.1 | ✅ |
| AGP 9.5.3 / Gradle 9.6.1 / Flutter 3.47.9, `android.builtInKotlin=true`, `compileSdk` 36.1 | ✅ |

Flutter doesn't list this plugin in its "plugins that apply Kotlin Gradle Plugin
(KGP)" warning. The plugin applies `kotlin-android` itself, and only where AGP
hasn't already supplied Kotlin. Its `android/build.gradle` is written so that
Flutter, which decides from the file's text, leaves that choice to the plugin.
Flutter 3.44 reads the file the same way as 3.47, so it leaves it alone too.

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

This plugin uses **Windows Hello** (`Windows.Security.Credentials.KeyCredentialManager`) for biometric authentication on Windows 10 and later. Keys are typically backed by the device's **TPM (Trusted Platform Module)** for hardware-grade security.

**Platform Limitations:**
- **Key Type**: Windows Hello only supports **RSA-2048** keys. `supportedKeyTypes()` returns `{KeyType.rsa2048}`, and `createKeys` returns `notSupported` unless `keyTypes` includes it (the default does). No other type is turned into an RSA key.
- **Authentication**: Windows Hello **always authenticates** during key creation (`enforceBiometric` is effectively always `true`).
- **Configuration**: `setInvalidatedByBiometricEnrollment` and `useDeviceCredentials` arguments are ignored on this platform.
- **Decryption**: **Not supported**. The Windows Hello API is designed primarily for authentication (signing) and does not expose general decryption capabilities for these keys. `supportedDecryptionAlgorithms()` is empty, and `createKeys` returns `notSupported` when `decryptionAlgorithms` asks for a key that decrypts.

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

1.  **Key Creation**: The device creates an EC or RSA key pair configured for decryption (see [Creating a key that decrypts](#creating-a-key-that-decrypts)). Only `rsa2048`, `rsa3072` and `ecdsaP256` keys can decrypt themselves; P-384 and ML-DSA keys only sign. Any type can have a post-quantum [X-Wing decryption key](#post-quantum-decryption-x-wing) beside it instead.
2.  **Registration**: The public key is sent to the backend server.
3.  **Encryption**: The server encrypts the sensitive payload using the public key.
4.  **Authentication**: The encrypted payload is sent to the device. The user must authenticate biometrically to proceed.
5.  **Decryption**: Once authenticated, the payload is decrypted and the plaintext returned to the app. Secure Enclave P-256 and Android Keystore RSA keys decrypt through platform APIs. Software keys (iOS/macOS RSA, Android hybrid EC, X-Wing) decrypt in the app's process.

#### Creating a key that decrypts

`CreateKeysConfig.decryptionAlgorithms` lists what the key should decrypt with, in order of
preference. Leave it out for a key that only needs to sign.

```dart
final created = await biometricSignature.createKeys(
  keyAlias: 'vault',
  config: CreateKeysConfig(
    keyTypes: [KeyType.ecdsaP256, KeyType.rsa2048],
    decryptionAlgorithms: [
      DecryptionAlgorithm.xWing, // post-quantum, where the device can
      DecryptionAlgorithm.classical, // ECIES or RSA-OAEP everywhere else
    ],
  ),
);
// created.keyType and created.decryptionAlgorithm say what was created.
// Register both with the public keys: they tell your server how to encrypt.
```

| `DecryptionAlgorithm` | Works with | Senders encrypt to | With |
|-----------------------|------------|--------------------|------|
| `classical` | `rsa2048`, `rsa3072` | `publicKey` | RSA-OAEP, see [Encrypting a payload](#encrypting-a-payload) |
| `classical` | `ecdsaP256` | `decryptingPublicKey` on Android, `publicKey` on iOS/macOS | ECIES, see [Encrypting a payload](#encrypting-a-payload) |
| `xWing` | every key type | `decryptingPublicKey` | HPKE, see [Post-Quantum Decryption (X-Wing)](#post-quantum-decryption-x-wing) |

`createKeys` goes through `keyTypes` in order and, for each type the device supports, takes the
first entry of `decryptionAlgorithms` that works with it. The key type therefore decides first:

| Request | Device | Created |
|---------|--------|---------|
| `keyTypes: [mlDsa65, ecdsaP256]`, `decryptionAlgorithms: [xWing, classical]` | has ML-DSA and X-Wing | ML-DSA-65 with an X-Wing key |
| | has X-Wing, no ML-DSA | P-256 with an X-Wing key |
| | has ML-DSA, no X-Wing | P-256 with ECIES: ML-DSA-65 can't decrypt classically, so it is passed over |
| `keyTypes: [ecdsaP384]`, `decryptionAlgorithms: [classical]` | any | Nothing: `notSupported` |

- When nothing in the two lists fits, `createKeys` returns `notSupported` before any prompt and
  leaves the key already under the alias alone. It never hands back a key that only signs when
  you asked for one that decrypts. That is always the outcome on Windows, whose keys can't
  decrypt.
- `decryptionAlgorithm` in the result, and in `getKeyInfo()`, is what the alias decrypts with;
  `null` means it can't decrypt. One alias decrypts with one algorithm.
- On Android a key decrypts only if it was created to. On iOS and macOS an RSA or P-256 key can
  always decrypt, so it reports `classical` whether you asked or not, unless it has an X-Wing key
  beside it.
- `supportedDecryptionAlgorithms()` returns what a device can do, without creating anything.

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

iOS/macOS RSA keys (`KeyType.rsa2048`, `KeyType.rsa3072`) sign and decrypt with the same RSA key
(the Secure Enclave key only wraps it), so encrypt RSA-OAEP payloads against the RSA key returned
in `publicKey`; `getKeyInfo` returns the same key.

For EC keys the payload is ECIES over P-256 with AES-128-GCM: the sender's 65-byte uncompressed
ephemeral public key, then the ciphertext, then the 16-byte tag. The key derivation (ANSI X9.63
KDF with SHA-256 over the ECDH shared secret) **differs by platform**, so encrypt for the platform
you issued the key to:

| Platform | Encrypt against | KDF shared info | KDF output | AES key | GCM IV |
|----------|-----------------|-----------------|------------|---------|--------|
| Android (`ecdsaP256` created with `classical`) | `decryptingPublicKey` | empty | 28 bytes | first 16 bytes | last 12 bytes |
| iOS / macOS (`ecdsaP256`) | `publicKey` | the 65-byte ephemeral public key | 16 bytes | all 16 bytes | 16 zero bytes |

The iOS/macOS form is Apple's `eciesEncryptionStandardX963SHA256AESGCM`. A Dart reference
implementation of both, used by the example apps, is in
[`ecies.dart`](https://github.com/chamodanethra/biometric_signature/blob/main/example/packages/examples_shared/lib/src/crypto/ecies.dart).

`decrypt` returns the plaintext as a UTF-8 string, so encrypt text, or call `decryptBytes`, which
takes the ciphertext as bytes and returns the plaintext bytes themselves (e.g. an AES key that
wraps a larger payload) with every key that can decrypt.

> Keys created before v11.0.0 authorise PKCS#1 v1.5 instead of OAEP. The plugin still decrypts
> PKCS#1 v1.5 ciphertext for those legacy keys, so existing ciphertext keeps working. Newer keys
> decrypt OAEP only: on Android, keys created from v11.0.0+ enforce OAEP in Keystore and the plugin
> inspects `KeyInfo.encryptionPaddings` before permitting legacy PKCS#1 v1.5; on iOS/macOS, the
> PKCS#1 v1.5 fallback is limited to interactive (`requireAuthentication: true`) keys created before
> v11.1.0 (or migrated from v2.x), never runs on `requireAuthentication: false` keys, and
> auto-pins to OAEP-only after the first successful OAEP decryption. If the plugin cannot
> confirm or save the OAEP restriction, it returns `notAvailable` and withholds the plaintext.
> Pass `DecryptConfig(allowLegacyRsaPkcs1: false)` to disable this fallback for
> an individual call. This option does not affect RSA signatures.

### Post-Quantum Decryption (X-Wing)

RSA-OAEP and ECIES ciphertexts can be recorded today and decrypted once a large quantum computer
exists ("harvest now, decrypt later"). Signatures aren't exposed that way: a forged signature only
helps while the key is still trusted. So for data that has to stay secret for years, the
decryption key is the one to move first.

Listing `DecryptionAlgorithm.xWing` in `decryptionAlgorithms` creates a decryption key for
[X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), a KEM that combines
ML-KEM-768 (FIPS 203) with X25519: a ciphertext stays confidential as long as *either* of the two
holds. Senders use it through standard [HPKE (RFC 9180)](https://www.rfc-editor.org/rfc/rfc9180),
which Go, CryptoKit and Bouncy Castle implement, so your server needs no code from this plugin.

```dart
final biometricSignature = BiometricSignature();

final created = await biometricSignature.createKeys(
  keyAlias: 'vault',
  config: CreateKeysConfig(
    keyTypes: [KeyType.ecdsaP256], // any types the device may have
    decryptionAlgorithms: [DecryptionAlgorithm.xWing],
  ),
);
if (created.code == BiometricError.success) {
  // created.publicKey            the signing key, as always
  // created.decryptingPublicKey  the X-Wing key: register it with your server
  // created.decryptionAlgorithm  DecryptionAlgorithm.xWing
} else if (created.code == BiometricError.notSupported) {
  // No X-Wing keys on this device, and nothing was created or replaced.
  // List DecryptionAlgorithm.classical behind xWing to get a classical key
  // on such a device instead.
}

// Later, with a payload your server sealed to decryptingPublicKey:
final opened = await biometricSignature.decryptBytes(
  payload: payload, // Uint8List
  keyAlias: 'vault',
  config: DecryptConfig(info: utf8.encode('my-app/v1/session-key')),
  promptMessage: 'Authenticate to open',
);
if (opened.code == BiometricError.success) {
  final plaintext = opened.decryptedBytes!;
}
```

How it behaves:

- The X-Wing key is a **second key beside the signing key**, whatever the signing key's type
  (`isHybridMode: true`). Paired with `mlDsa65` or `mlDsa87`, both keys of the alias are
  post-quantum.
- An alias with an X-Wing key decrypts X-Wing payloads only. The signing key beside it only
  signs, on iOS and macOS too, and on Android it gets no decryption purpose at all.
- Creating the key never prompts (unless you ask for `enforceBiometric`). Opening a payload
  prompts like any other decryption, with the policy the key pair was created with
  (`requireAuthentication`, `useDeviceCredentials`, `setInvalidatedByBiometricEnrollment`).
- Where it isn't supported, `createKeys` moves on to the next algorithm you listed. With `xWing`
  as the only one it returns `notSupported`, before any prompt and before the key already under
  the alias is deleted: it never creates a classical key you didn't list.
- See [Enabling X-Wing](#enabling-x-wing) for the required provider on Android and older Apple systems.
  Windows Hello keys only sign, so Windows reports X-Wing as unsupported.

#### Sealing a payload (HPKE)

| | |
|---|---|
| Mode | Base, one message per encapsulation ("single-shot") |
| KEM | X-Wing, `0x647a` |
| KDF | HKDF-SHA256, `0x0001` |
| AEAD | AES-256-GCM, `0x0002` |
| Payload | the 1120-byte encapsulated key, then the ciphertext, which ends with its 16-byte tag |
| `info` | optional; the device has to be given the same bytes as `DecryptConfig.info` |
| Associated data | none |

`decryptingPublicKey` is a SubjectPublicKeyInfo with the OID `1.3.6.1.4.1.62253.25722`, which is
the one the X-Wing draft assigns and the encoding Bouncy Castle uses for X-Wing keys. It is always
1240 bytes of DER. Check the full 24-byte header before importing the last 1216 bytes.
The header includes the algorithm identifier, lengths and BIT STRING padding count.

```go
// Go 1.26+ (crypto/hpke)
func sealForDevice(decryptingPublicKey string, info, plaintext []byte) ([]byte, error) {
	spki, err := base64.StdEncoding.DecodeString(decryptingPublicKey)
	if err != nil {
		return nil, err
	}
	header, err := base64.StdEncoding.DecodeString("MIIE1DANBgsrBgEEAYPmLYHIegOCBMEA")
	if err != nil || len(spki) != 1240 || !bytes.HasPrefix(spki, header) {
		return nil, errors.New("not an X-Wing SubjectPublicKeyInfo")
	}
	publicKey, err := hpke.MLKEM768X25519().NewPublicKey(spki[len(header):])
	if err != nil {
		return nil, err
	}
	// Returns the encapsulated key followed by the ciphertext: the payload.
	return hpke.Seal(publicKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info, plaintext)
}
```

```swift
// Swift, CryptoKit (iOS 26+, macOS 26+)
func sealForDevice(decryptingPublicKey: String, info: Data, plaintext: Data) throws -> Data {
    guard let header = Data(base64Encoded: "MIIE1DANBgsrBgEEAYPmLYHIegOCBMEA"),
          let spki = Data(base64Encoded: decryptingPublicKey),
          spki.count == 1240, spki.starts(with: header) else {
        throw CocoaError(.coderInvalidValue)
    }
    let publicKey = try XWingMLKEM768X25519.PublicKey(rawRepresentation: spki.dropFirst(header.count))
    var sender = try HPKE.Sender(
        recipientKey: publicKey,
        ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
        info: info)
    let ciphertext = try sender.seal(plaintext)
    return sender.encapsulatedKey + ciphertext
}
```

```java
// Java, Bouncy Castle 1.86+ (org.bouncycastle:bcprov-jdk18on)
static byte[] sealForDevice(String decryptingPublicKey, byte[] info, byte[] plaintext)
        throws Exception {
    byte[] spki = Base64.getDecoder().decode(decryptingPublicKey);
    byte[] header = Base64.getDecoder().decode("MIIE1DANBgsrBgEEAYPmLYHIegOCBMEA");
    if (spki.length != 1240 || !Arrays.areEqual(header, Arrays.copyOfRange(spki, 0, header.length))) {
        throw new IllegalArgumentException("Expected an X-Wing SubjectPublicKeyInfo");
    }
    HPKE hpke = new HPKE(
        HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256);
    // PublicKeyFactory only recognizes this OID from 1.87. Use org.bouncycastle.util.Arrays.
    AsymmetricKeyParameter publicKey =
        hpke.deserializePublicKey(Arrays.copyOfRange(spki, header.length, spki.length));
    HPKEContextWithEncapsulation sender = hpke.setupBaseS(publicKey, info);
    byte[] ciphertext = sender.seal(new byte[0], plaintext);
    return Arrays.concatenate(sender.getEncapsulation(), ciphertext);
}
```

Use `info` to bind a payload to its purpose, such as `my-app/v1/session-key`. Include any
account, record identifier and version the recipient should check, using an unambiguous
encoding agreed by both ends. `decryptBytes()` accepts binary data and `decrypt()` accepts
UTF-8 text. Set application size limits before buffering a message.

Anyone with the public key can seal a message. Authenticate the sender separately and
reject replays in the application. Compromise of the recipient seed can expose past
messages too. See [RFC 9180, sections 9.1 and 9.7](https://www.rfc-editor.org/rfc/rfc9180.html#section-9).

X-Wing is still an Internet-Draft (draft-connolly-cfrg-xwing-kem-11 when this was written). The
three libraries above open each other's payloads and the plugin's at that version; the examples'
[test fixtures](https://github.com/chamodanethra/biometric_signature/tree/main/example/packages/examples_shared/test/fixtures/xwing)
hold vectors from each. If the construction ever changes, that will be a new
`DecryptionAlgorithm` value and new keys, not a change to what `xWing` means.

A pure-Dart reference of the whole scheme, used by the example apps and not constant-time, is in
[`hpke.dart`](https://github.com/chamodanethra/biometric_signature/blob/main/example/packages/examples_shared/lib/src/crypto/hpke.dart).

#### What protects an X-Wing key

X-Wing is a **software key**. Its 32-byte seed enters app memory during creation and
decryption. The plugin clears temporary buffers where possible. Copies may remain, and
an attacker controlling the app process during either operation could recover the seed.

- On Android, the app generates an AES-256 key in memory, seals the seed with AES-GCM
  and imports the AES key into Android Keystore for decryption only. The encrypted record
  lives in the app's no-backup directory. A separate Keystore HMAC binds the record to
  the alias and signer. [Hardware enforcement](https://developer.android.com/privacy-and-security/keystore#security-features)
  depends on the device and key. The plugin doesn't measure it for either symmetric key.
- On Apple, the seed is a Data Protection Keychain item, and a separate device-only record
  binds the alias, the signing key and the X-Wing public key. On macOS (with
  `keychain-access-groups`), X-Wing seeds, X-Wing bindings, policy metadata, wrapped RSA blobs, and
  ML-DSA records are stored bundle-scoped in the Data Protection Keychain, while the non-secret
  X-Wing public record remains readable in the app's bundle-scoped keychain so a Mac temporarily
  missing the entitlement still detects occupied X-Wing aliases and refuses to orphan the seed.
  For ML-DSA the plugin also keeps a non-secret alias marker in the file-based keychain.
  Restore the entitlement before using, replacing or deleting a marked key. The
  seed and the Android AES key follow the configured authentication policy; with
  `requireAuthentication: false` either can be used without a prompt.
- `securityLevel` and [attestation](#hardware-key-attestation) describe only the signer.
  [Enrollment behavior](#createkeysconfig-options) depends on whether device credentials are allowed.

CryptoKit and the [optional portable engine](#enabling-x-wing) use the same seed format.
Before reporting support, the plugin runs startup self-tests: X-Wing KEM known-answer tests on
Android and Apple `< 26` (plus HKDF key-schedule checks on Apple portable builds), and full
cross-engine HPKE verification on Apple 26+ when both engines are built.

#### Moving existing data to X-Wing

A new key protects what is sealed from now on. It does nothing for what was already sent.

1. **Rotate what was already sent.** Anything encrypted to an RSA or EC key and kept by someone
   who saw it is exposed once that key can be broken. Sealing the same secret again to an X-Wing
   key doesn't change that: replace long-lived secrets at their source (tokens, recovery codes,
   data keys).
2. **Rotate under a fresh alias** with `failIfExists: true`. Verify decryption and move the
   data while the old key still works. [Retire the old key](#algorithm-agility-and-key-rotation)
   only after the server accepts the replacement. Operations are serialized within a process.
   Replacing the same alias can still lose the old key if the process stops or storage fails
   after deletion begins. Check the result of `deleteKeys` or `deleteAllKeys` and retry failed
   cleanup. A failed deletion may have removed some components.
3. **Bind both public keys at registration.** Have the signing key sign an unambiguous
   encoding of the account, device, generation, suite, both public-key fingerprints and
   an expiring single-use server challenge. Authenticate the account separately and verify
   the signature before accepting the binding. Enforce the minimum suite server-side.
   If both properties must be post-quantum, offer only ML-DSA signers and X-Wing decryption
   and verify both returned algorithms. A classical fallback explicitly permits that choice.
4. **Don't go back.** Once a device has registered an X-Wing key, the server should refuse a
   classical decryption key for it.

Keep the approved registration independently. Check it against `getKeyInfo(checkValidity: true)`
before writing to a cached key. An incomplete X-Wing pair occupies the alias, reports
`isValid: false` and withholds its public keys. Stop writes and recover the pair. Retry a
temporary `notAvailable` storage error or restore a missing provider before considering
replacement. A local validity check cannot prove that an authenticated operation will succeed.

Intact dev.1 and dev.2 pairs keep their wire format. After successful decryption, the plugin
tries to bind the existing pair to its current signer. This cannot verify the original
registration retroactively. If **all** X-Wing records have disappeared, a remaining signer
can look like a standalone key. Never accept a suite or fingerprint change on that basis.
Test the upgrade on a copy of your deployment setup. Older plugin versions do not understand
the new records and should not manage upgraded keys.

On Apple, earlier builds shared some metadata between the unnamed alias and one
literally named `default`. If both exist, the plugin sets aside ambiguous metadata
instead of assigning it to either key. An old RSA signer then reports no `publicKey`
until its next signature restores it from the private key. Its X-Wing key keeps working.
Check both registrations and retain a recovery path before upgrading.
5. **Mind the other copies.** Backups, logs and caches that hold ciphertext for the old key, or
   the plaintext, can be harvested like the network. The transport is your app's and server's
   choice; with X-Wing, the payload's confidentiality no longer depends on it.

The [Secure Vault](https://github.com/chamodanethra/biometric_signature/tree/main/secure_vault)
example implements steps 2 to 4 against its simulated server.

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
    keyTypes: [KeyType.ecdsaP256, KeyType.rsa2048], // RSA-2048 for Windows
    attestationChallenge: Platform.isAndroid ? challenge : null,
  ),
);

if (result.code == BiometricError.success) {
  // DER X.509 certificates, leaf first (null on iOS/macOS/Windows).
  final chain = result.attestationCertificateChain?.map(base64Encode).toList();
  await api.registerKey(publicKey: result.publicKey, attestationChain: chain);
} else if (result.attestationErrorCode == BiometricError.notAvailable) {
  // Transient keystore failure: retry later with a fresh challenge.
} else if (result.attestationErrorCode == BiometricError.notSupported) {
  // This device can't attest keys: apply your server's policy.
} else {
  // Not about attestation, e.g. a cancelled prompt: handle result.code.
}
```

Attestation is an explicit opt-in, so by default `createKeys` fails instead of returning an
unattested key (see [Falling back to an unattested key](#falling-back-to-an-unattested-key) to
relax this):

| Code | Cause | Existing key under the alias |
|------|-------|------------------------------|
| `invalidInput` | The challenge is empty or longer than 128 bytes | Untouched |
| `notSupported` | The device's keystore can't attest the key | Deleted, because only generating the new key shows this |
| `notAvailable` | A transient keystore failure, e.g. attestation keys not provisioned yet. Retry later with a fresh challenge. Detected on Android 13+; older versions report `notSupported`. | Deleted |
| `notSupported` | iOS, macOS or Windows | Untouched |

- `notSupported` and `notAvailable` have other causes too: an unavailable biometric sensor, or Face
  ID denied for the app, is also `notAvailable`. If creation failed because of attestation,
  `attestationErrorCode` has the same value as `code`. If it failed for another reason,
  `attestationErrorCode` is `null`.
- A failed attempt never leaves an unattested key behind. To keep an existing key if creation
  fails, pass `failIfExists: true` or use a fresh `keyAlias`.
- During attested key creation (`attestationChallenge != null`), if StrongBox key generation fails,
  the plugin retries once in the TEE. The chain's `attestationSecurityLevel` tells your server
  which one produced the key.
- With a separate decryption key (the hybrid mode of a P-256 key that decrypts, or an X-Wing key)
  only the keystore signing key is attested; the software decryption key cannot be.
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
    keyTypes: [KeyType.ecdsaP256, KeyType.rsa2048], // RSA-2048 for Windows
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

## BiometricSignature API

The `BiometricSignature` class supports Android, iOS, macOS and Windows.
The tables below list platform-specific options.

### `createKeys({ keyAlias, config, keyFormat, promptMessage })`

Generates a new key pair (RSA, ECDSA or ML-DSA; see [Key Types](#key-types)) for biometric authentication. The private key is securely stored on the device.

- **Parameters**:
  - `keyAlias` selects an independent key pair. Pass `null` for the default. A new name must contain a non-whitespace character and fit in 128 UTF-8 bytes. Dots, slashes, backslashes, control characters and bidirectional formatting controls return `BiometricError.invalidInput`. See [existing legacy aliases](#listkeyaliases).
  - `config`: `CreateKeysConfig` with platform options (see below)
  - `keyFormat`: Output format (`KeyFormat.base64`, `pem`, `hex`)
  - `promptMessage`: Custom authentication prompt message

- **Returns**: `Future<KeyCreationResult>`.
  - `publicKey`: The formatted public key string (Base64 or PEM).
  - `code`: `BiometricError` code (e.g., `success`, `userCanceled`, `keyAlreadyExists`, `notSupported`).
  - `error`: Descriptive error message.
  - `keyType`: the `KeyType` that was created: the first entry of `keyTypes` the device could create.
  - `decryptionAlgorithm`: what the new key decrypts with (`classical` or `xWing`), `null` if it only signs; see [Creating a key that decrypts](#creating-a-key-that-decrypts).
  - `decryptingPublicKey` / `isHybridMode`: the separate decryption key, when there is one: the Android hybrid EC key, or an X-Wing key on any platform.
  - `attestationCertificateChain`: DER X.509 attestation chain of the new key, leaf first. Android only, and only when `attestationChallenge` was set; see [Hardware Key Attestation](#hardware-key-attestation).
  - `attestationErrorCode` / `attestationError`: why the key couldn't be attested although `attestationChallenge` was set. Set when creation [failed because of it](#hardware-key-attestation), or when `attestationMode` [fell back to an unattested key](#falling-back-to-an-unattested-key).
  - `securityLevel`: where the new key lives; see [Key security level and policy](#key-security-level-and-policy).

#### CreateKeysConfig Options

| Option | Platforms | Default | Description |
|--------|-----------|---------|-------------|
| `keyTypes` | All | `[KeyType.rsa2048]` | The signing key types you accept, in order of preference: `rsa2048`, `ecdsaP256`, `rsa3072`, `ecdsaP384`, `mlDsa65`, `mlDsa87`. The first one the device supports is created. Returns `notSupported` if it supports none of them and `invalidInput` for an empty list; see [Key Types](#key-types) |
| `enforceBiometric` | Android/iOS/macOS | `false` | Require biometric during key creation. On Android, a P-256 key that decrypts with `classical` asks for it either way |
| `setInvalidatedByBiometricEnrollment` | Android/iOS/macOS | `true` | Invalidate key on biometric changes |
| `useDeviceCredentials` | Android/iOS/macOS | `false` | Allow PIN/passcode fallback |
| `requireAuthentication` | Android/iOS/macOS | `true` | Require authentication at signing/decryption time. With `false`, the key signs and decrypts without a prompt, which on Android also works without a foreground activity |
| `requireHardwareBacked` | All | `false` | Require hardware backing for the signing key and any Android wrapping key. Apple skips RSA. Windows returns `notSupported` because the plugin cannot verify TPM backing. See [Key security level and policy](#key-security-level-and-policy). |
| `unlockedDeviceRequired` | Android/iOS/macOS | `false` | Require an unlocked device for key use. Android applies this to signing and wrapping keys from API 28 and returns `notSupported` on older versions. See the limits on Android 12 to 14 below. Apple restricts non-interactive keys to use while unlocked. |
| `decryptionAlgorithms` | Android/iOS/macOS | none | What the key should decrypt with, in order of preference: `classical` (RSA-OAEP or P-256 ECIES) and `xWing` (a post-quantum [X-Wing](#post-quantum-decryption-x-wing) key beside the signing key). None asks for a key that signs. Returns `notSupported` when no listed key type can be created with a listed algorithm, which is every such request on Windows; see [Creating a key that decrypts](#creating-a-key-that-decrypts) |
| `failIfExists` | All | `false` | Fail with `keyAlreadyExists` if key already exists |
| `promptSubtitle` | Android | none | Subtitle for biometric prompt |
| `promptDescription` | Android | none | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | `"Cancel"` (Android), system default (iOS/macOS) | Cancel button text. iOS/macOS only prompt at creation with `enforceBiometric` |
| `fallbackButtonText` | Android/iOS/macOS | `null` | Optional [fallback button label](#prompt-errors). Ignored when `useDeviceCredentials` is true. |
| `attestationChallenge` | Android 7.0+ | none | Server challenge (1–128 bytes) for [hardware key attestation](#hardware-key-attestation); the chain is returned in `attestationCertificateChain`. Returns `notSupported` on iOS/macOS/Windows unless `attestationMode` falls back |
| `attestationMode` | All | `AttestationMode.enforceOnChallenge` | Whether a key that can't be attested fails or is created unattested; see [Falling back to an unattested key](#falling-back-to-an-unattested-key) |

**Enrollment changes** — `setInvalidatedByBiometricEnrollment` defaults to `true` for
biometric-only keys. Plan for recovery and re-registration after invalidation.

- [Android](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean))
  invalidates these keys when a biometric is added or all are removed. Android ignores
  device credential fallback for these keys through API 29. On API 30+, a key accepting
  the device credential can survive enrollment changes.
  A biometric-only key can only be created while a strong biometric is enrolled, and
  every key that needs authentication requires a screen lock. Otherwise `createKeys`
  returns the cause (`passcodeNotSet`, `notEnrolled` or `notAvailable`) and keeps the
  existing key.
- Apple uses `.biometryCurrentSet` when enabled and `.biometryAny` when disabled.
  Allowing the passcode selects `.userPresence` and permits changes to the enrolled set.
  A `.biometryCurrentSet` key can only be created while biometrics are available. Otherwise
  `createKeys` returns the cause (`lockedOut`, `notEnrolled`, `passcodeNotSet` or
  `notAvailable`) and keeps the existing key.
- Windows and keys created with `requireAuthentication: false` ignore the setting.

**Unlocked devices on Android** — While the phone is locked, signing and decryption with an
`unlockedDeviceRequired` key return `authenticationFailed`, and `getKeyInfo` with
`checkValidity: true` throws `notAvailable`. The key is intact and works again after unlocking.
[Android recommends the option from Android 15](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUnlockedDeviceRequired(boolean)),
because of bugs in Android 12 to 14:

- Without a PIN, pattern or password, these keys can't be created. `createKeys` returns
  `passcodeNotSet` and keeps the existing key.
- Removing the screen lock deletes these keys.
- Unlocking the phone with a biometric that isn't strong, such as face unlock on many phones,
  leaves these keys locked. In a work profile that shares the phone's lock, any biometric does.

```dart
final result = await biometricSignature.createKeys(
  keyAlias: 'payment_key',  // Optional: named alias
  keyFormat: KeyFormat.pem,
  promptMessage: 'Authenticate to create keys',
  config: CreateKeysConfig(
    keyTypes: [KeyType.ecdsaP256, KeyType.rsa2048],
    enforceBiometric: true,
    setInvalidatedByBiometricEnrollment: true,
    useDeviceCredentials: false,
    failIfExists: true,     // Prevent overwriting existing key
  ),
);

if (result.code == BiometricError.success) {
   print('Created ${result.keyType}: ${result.publicKey}');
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
| `allowDeviceCredentials` | Android/iOS/macOS | Android: allow PIN/pattern fallback. iOS/macOS: `true` only turns off `fallbackButtonText`; the key's `useDeviceCredentials` decides whether the passcode is allowed |
| `promptSubtitle` | Android | Subtitle for biometric prompt |
| `promptDescription` | Android | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | Cancel button text (`"Cancel"` on Android, the system default on iOS/macOS when unset) |
| `fallbackButtonText` | Android/iOS/macOS | Optional [fallback button label](#prompt-errors). Ignored when `allowDeviceCredentials` is true. |

- **Returns**: `Future<SignatureResult>`.
  - `signature`: The signed payload.
  - `publicKey`: The public key.
  - `keyType`: The `KeyType` of the key that signed.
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
| `allowDeviceCredentials` | Android/iOS/macOS | Android: allow PIN/pattern fallback. iOS/macOS: `true` only turns off `fallbackButtonText`; the key's `useDeviceCredentials` decides whether the passcode is allowed |
| `promptSubtitle` | Android | Subtitle for biometric prompt |
| `promptDescription` | Android | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | Cancel button text (`"Cancel"` on Android, the system default on iOS/macOS when unset) |
| `fallbackButtonText` | Android/iOS/macOS | Optional [fallback button label](#prompt-errors). Ignored when `allowDeviceCredentials` is true. |

- **Returns**: `Future<SignatureResult>`.
  - `signature`: The signed payload.
  - `signatureBytes`: The raw signature bytes.
  - `publicKey`: The public key.
  - `keyType`: The `KeyType` of the key that signed.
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
  - `payloadFormat` accepts `PayloadFormat.base64` or `PayloadFormat.hex`. Hex requires pairs of ASCII hex digits without separators.
  - `keyAlias`: Which key to decrypt with. Defaults to the default alias.
  - `config`: `DecryptConfig` with platform options
  - `promptMessage`: Custom authentication prompt

#### DecryptConfig Options

| Option | Platforms | Description |
|--------|-----------|-------------|
| `allowDeviceCredentials` | Android/iOS/macOS | Android: allow PIN/pattern fallback. iOS/macOS: `true` only turns off `fallbackButtonText`; the key's `useDeviceCredentials` decides whether the passcode is allowed |
| `promptSubtitle` | Android | Subtitle for biometric prompt |
| `promptDescription` | Android | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | Cancel button text (`"Cancel"` on Android, the system default on iOS/macOS when unset) |
| `info` | Android/iOS/macOS | HPKE `info` (up to 65535 bytes) the payload was sealed with, for X-Wing keys. A non-empty value with a classical key returns `invalidInput` |
| `allowLegacyRsaPkcs1` | Android/iOS/macOS | Set to `false` to require OAEP for RSA decryption. The default preserves compatibility with eligible legacy keys. Setting it to `true` cannot enable a padding mode the key disallows. |
| `fallbackButtonText` | Android/iOS/macOS | Optional [fallback button label](#prompt-errors). Ignored when `allowDeviceCredentials` is true. |

> **Note**: Decryption is not supported on Windows. On iOS, if a legacy
> v2.x-era unwrapped RSA private key exists in the keychain (default alias,
> no modern EC key), it is automatically migrated to the Secure Enclave on
> the first signing/decryption call. v11.x had a `shouldMigrate` flag for
> this; v12 auto-detects.

- **Returns**: `Future<DecryptResult>`.
  - `decryptedData`: The plaintext string.
  - `code`: `BiometricError` code.

With an X-Wing key the payload is an HPKE payload (see
[Sealing a payload](#sealing-a-payload-hpke)), and the alias decrypts nothing else. A payload
shorter than 1136 bytes returns `invalidInput` before any prompt; one that wasn't sealed to this
key with this `info`, or was modified, returns `invalidInput` after it. A plaintext that isn't
UTF-8 text also returns `invalidInput`: use `decryptBytes` for it.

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

### `decryptBytes({ payload, keyAlias, config, promptMessage })`

`decrypt` for binary data: takes the ciphertext as bytes and returns the plaintext bytes
themselves. It works with every key that can decrypt, and is the natural call for X-Wing keys,
whose HPKE plaintexts can be any bytes.

- **Parameters**:
  - `payload`: The ciphertext (`Uint8List`), in the scheme the key decrypts: see [Encrypting a payload](#encrypting-a-payload) and [Sealing a payload](#sealing-a-payload-hpke). An empty payload returns `invalidInput` without a prompt.
  - `keyAlias`, `config`, `promptMessage`: as for `decrypt`.
- **Returns**: `Future<DecryptResult>`.
  - `decryptedBytes`: The plaintext. `decryptedData` stays `null`.
  - `code`: `BiometricError` code.

```dart
final result = await biometricSignature.decryptBytes(
  payload: sealedBytes,
  keyAlias: 'vault',
  promptMessage: 'Authenticate to open',
  config: DecryptConfig(
    info: utf8.encode('my-app/v1/session-key'), // X-Wing keys only
  ),
);
if (result.code == BiometricError.success) {
  final plaintext = result.decryptedBytes!;
}
```

### `withDecryptedBytes` and `zeroizeBytes`

`withDecryptedBytes` passes the entire `DecryptResult` to a synchronous or
asynchronous callback, including on decryption failure. When the callback
finishes or throws, it overwrites `decryptedBytes` with zeros.

```dart
await biometricSignature.withDecryptedBytes<void>(
  payload: sealedBytes,
  keyAlias: 'vault',
  action: (result) async {
    final bytes = result.decryptedBytes;
    if (result.code != BiometricError.success || bytes == null) {
      throw StateError('Decryption failed (${result.code})');
    }
    await useSecret(bytes);
  },
);
```

Finish using the bytes inside the callback, and call `zeroizeBytes(buffer)` on any
copy you make. This clears the copies your app holds. It can't clear the platform
channel's own reply, which is read-only, or strings and other copies in the
runtime. Treat clearing as hygiene, not a guarantee.

### `deleteKeys({ keyAlias })`

Deletes biometric key material for a specific alias from the device's secure storage.

- **Parameters**:
  - `keyAlias`: Which key to delete. When `null`, deletes the default alias only. Other aliases are not affected. An empty name, one with a NUL character or one over 128 UTF-8 bytes throws `ArgumentError`, with an exception for [existing legacy aliases](#listkeyaliases).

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
  - `false`: Cleanup was incomplete. Some keys may have been deleted. Keep your records and retry before resetting account or server data.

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
- A temporary store error can throw `PlatformException` with code `notAvailable`. Retry before assuming the list is empty.
- Android keeps an X-Wing alias index in app-private, no-backup storage so you can find and delete incomplete pairs even when the signer is gone. Older remnants with only a digest and no index have no recoverable alias name. Use `deleteKeys(keyAlias: ...)` if you know it.

**Existing legacy aliases.** Keys whose names `createKeys` no longer accepts, such as names with dots, remain usable for signing, decryption, lookup and targeted deletion. `createKeys` with `failIfExists: true` still reports them as `keyAlreadyExists`. For an empty name or one over 128 UTF-8 bytes, the store must confirm the key exists, and an empty name also requires a distinct empty entry in the inventory. On Windows use `null` for the default key, even if an older client passed an empty name. NUL characters are always rejected. To rotate a legacy key, create a fresh valid alias and migrate any encrypted data before deleting the old key.

**Windows.** Windows Hello can't enumerate keys. Packaged apps combine `ApplicationData.LocalSettings` with fallback markers in the per-executable `HKCU` registry index. Unpackaged apps use the registry alone. If neither store can record an alias, creation returns `notAvailable` before prompting. If an index cannot be read, listing reports `notAvailable` and bulk deletion returns `false`. Losing all markers (for example, on reinstall) leaves only the default key discoverable.

```dart
final aliases = await biometricSignature.listKeyAliases();
for (final alias in aliases) {
  final info = await biometricSignature.getKeyInfo(keyAlias: alias);
  print('${alias ?? 'default'}: ${info.keyType} in ${info.securityLevel}');
}
```


### `biometricAuthAvailable({ biometricStrength })`

Checks if biometric authentication is available on the device and returns a structured response.

- **Parameters**:
  - `biometricStrength` sets the minimum [Android biometric class](https://developer.android.com/reference/android/hardware/biometrics/BiometricManager.Authenticators#BIOMETRIC_WEAK). Keep the default, `BiometricStrength.strong` (Class 3), before creating or using keys. **Use `BiometricStrength.weak` only before a `simplePrompt` that accepts Class 2 or 3.** A Class 2 biometric cannot unlock a key. Signing, decryption and the prompt `createKeys` shows with `enforceBiometric` require a strong biometric or the device credential where allowed. iOS, macOS and Windows ignore the parameter.
- **Returns**: `Future<BiometricAvailability>`.
  - `canAuthenticate`: `bool` indicating if auth is possible.
  - `hasEnrolledBiometrics`: `bool` indicating if user has enrolled biometrics.
  - `availableBiometrics` (`List<BiometricType?>?`) estimates which types Android can offer in a prompt using system labels and hardware features. Use `canAuthenticate` to check availability at the requested strength.
  - `reason`: String explanation if unavailable.
  - `biometricHardware` (`List<BiometricType>?`) lists the face, fingerprint and iris features Android reports, even if `canAuthenticate` is false. The list is independent of enrollment and strength. Android returns `[]` when it reports none of these features. Other platforms return `null`.

For example, [Pixel 7 Face Unlock](https://support.google.com/pixelphone/answer/9517039?hl=en) is Class 1. It can unlock the phone but cannot authenticate an app. With Face Unlock and a Class 3 fingerprint enrolled, both `strong` and `weak` can return `[face, fingerprint]` in `biometricHardware` and `[fingerprint]` in `availableBiometrics`.

```dart
final availability = await biometricSignature.biometricAuthAvailable();
final hardware = availability.biometricHardware;
if (hardware != null) {
  print('Android reports ${hardware.map((type) => type.name).toList()}');
}
if (availability.canAuthenticate == true) {
  print('Biometrics available: ${availability.availableBiometrics}');
} else {
  print('Not available: ${availability.reason}');
}
```

### `supportedKeyTypes([typesToCheck])`

The key types `createKeys` can create on this device. It never prompts and creates nothing that persists.

- **Parameters**:
  - `typesToCheck`: Optional `Set<KeyType>` that limits the answer to those types. Without it every type is checked. Checking fewer can be cheaper: on iOS and macOS the first ML-DSA check of a process generates a throwaway Secure Enclave key.
- **Returns**: `Future<Set<KeyType>>`, the types that are supported.
  - **Android**: `mlDsa65` and `mlDsa87` need Android 17 and a TEE running KeyMint 5 or later. Every other type is supported.
  - **iOS/macOS**: every type needs a Secure Enclave. `mlDsa65` and `mlDsa87` also need iOS 26 / macOS 26 and a Secure Enclave that can generate them. `ecdsaP384` is never supported.
  - **Windows**: only `rsa2048`.

It only looks at the algorithms, not at biometric enrollment or the screen lock: use `biometricAuthAvailable()` and `isDeviceLockSet()` for those.

You don't need it to pick a key type: list your preferences in `CreateKeysConfig.keyTypes` and `createKeys` takes the first one that works. Use it to show what a device offers, or to decide before you call:

```dart
final supported = await biometricSignature.supportedKeyTypes();
final hasPostQuantum = supported.contains(KeyType.mlDsa65);

// One type only:
final hasP384 = (await biometricSignature.supportedKeyTypes({KeyType.ecdsaP384}))
    .isNotEmpty;
```

`KeyType` may gain values in minor releases, so give switches over it a default.

### `supportedDecryptionAlgorithms([algorithmsToCheck])`

The decryption algorithms `createKeys` can create a key for on this device. It never prompts and creates nothing.

- **Parameters**:
  - `algorithmsToCheck`: Optional `Set<DecryptionAlgorithm>` that limits the answer to those algorithms. Without it every algorithm is checked.
- **Returns**: `Future<Set<DecryptionAlgorithm>>`: `classical` (RSA-OAEP or P-256 ECIES with the signing key, or the key beside it in Android hybrid mode) and `xWing`, where supported.
  - **Android**: `classical` is always supported. `xWing` needs the plugin's native library, enabled with `biometricSignature.xwing=true`.
  - **iOS/macOS**: both need a Secure Enclave. On macOS (with `keychain-access-groups`), X-Wing seeds, X-Wing bindings, policy metadata, wrapped RSA blobs, and ML-DSA records are stored bundle-scoped in the Data Protection Keychain, while the non-secret X-Wing public record remains readable in the app's bundle-scoped keychain so a Mac temporarily missing the entitlement still detects occupied X-Wing aliases and refuses to orphan the seed; `xWing` also needs [an available provider](#enabling-x-wing).
  - **Windows**: none. Windows Hello keys only sign.

`xWing` is reported only after the startup self-tests pass (X-Wing KEM known-answer tests on Android and Apple `< 26`, plus HKDF key-schedule checks on Apple portable builds, and full cross-engine HPKE verification on Apple 26+ when both engines are built). Which algorithm a particular key gets also depends on its type; see [Creating a key that decrypts](#creating-a-key-that-decrypts). Like `KeyType`, `DecryptionAlgorithm` may gain values in minor releases.

```dart
final algorithms = await biometricSignature.supportedDecryptionAlgorithms();
if (!algorithms.contains(DecryptionAlgorithm.xWing)) {
  // Tell the user this device can't create a post-quantum decryption key.
}
```

### `getKeyInfo({ keyAlias, checkValidity, keyFormat })`

Retrieves detailed information about existing biometric keys without prompting for authentication.

A temporary store error can throw `PlatformException` with code `notAvailable`. Retry before deciding whether to replace a key. A permanently broken key can still occupy its alias with `exists: true` and `isValid: false` when checked. A damaged X-Wing pair withholds both public keys.

If an Android build lacks the X-Wing provider, an intact pair still reports `decryptionAlgorithm: xWing` and its signing public key. The plugin withholds `decryptingPublicKey` until you restore the provider. Check `supportedDecryptionAlgorithms()` before encrypting new data.

- **Parameters**:
  - `keyAlias`: Which key to query. Defaults to the default alias. An empty name, one with a NUL character or one over 128 UTF-8 bytes throws `ArgumentError`, with an exception for [existing legacy aliases](#listkeyaliases).
  - `checkValidity`: Whether to verify the key hasn't been invalidated by biometric changes. Default is `false`. On Android, this probes the signing key and X-Wing key store (it does not probe the Hybrid EC wrapping master key separately).
  - `keyFormat`: Output format for public keys (`KeyFormat.base64`, `pem`, `hex`). Default is `base64`; passing `KeyFormat.raw` returns Base64 in `publicKey` (since `KeyInfo` has no `publicKeyBytes` field).
- **Returns**: `Future<KeyInfo>`.
  - `exists`: Whether any biometric key exists.
  - `isValid`: Key validity status (only populated when `checkValidity: true`).
  - `keyType`: The signing key's `KeyType`, e.g. `KeyType.ecdsaP256`; see [Key Types](#key-types).
  - `decryptionAlgorithm`: What the alias decrypts with: `classical` (RSA-OAEP to `publicKey` for an RSA key; for a P-256 key, ECIES to `decryptingPublicKey` on Android and to `publicKey` on iOS/macOS) or `xWing` (HPKE to `decryptingPublicKey`). `null` if it can't decrypt. On Android only a key created to decrypt reports one; on iOS/macOS every RSA and P-256 key without an X-Wing key reports `classical`. Always `null` on Windows.
  - `isHybridMode`: Whether a separate key decrypts: Android hybrid EC mode, or an X-Wing key on any platform.
  - `publicKey`: The signing public key.
  - `decryptingPublicKey`: The separate decryption key, when there is one.
  - `attestationCertificateChain`: Attestation chain of a key created with `attestationChallenge` (Android only; `null` for unattested keys).
  - `securityLevel`, `requiresAuthentication`, `invalidatedByBiometricEnrollment`, `allowsDeviceCredentials`, `unlockedDeviceRequired`: where the key lives and what it takes to use it; see below.

```dart
final info = await biometricSignature.getKeyInfo(
  keyAlias: 'payment_key',  // Optional: query named key
  checkValidity: true,
  keyFormat: KeyFormat.pem,
);

if (info.exists == true && info.isValid == true) {
  print('Key type: ${info.keyType}');
  print('Decrypts with: ${info.decryptionAlgorithm}');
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

It is `null` on Windows. In hybrid mode it describes only the signer. The separate ECIES or [X-Wing](#what-protects-an-x-wing-key) decryption key operates in software. New values may be added in minor releases, so avoid exhaustive switches over `KeySecurityLevel`.

When `requireHardwareBacked` is true, include a supported P-256 or ML-DSA key
in `keyTypes` on Apple platforms. The default RSA-only preference will fail.
On Android the plugin checks backing **after generation**. A failed policy
check during replacement can therefore leave the alias without a key. Rotate
under a fresh alias with `failIfExists: true` and verify the new key before
retiring its predecessor.

The other fields report the key's **effective** policy, which can differ from what `CreateKeysConfig` asked for:

- `requiresAuthentication`: `false` for keys created with `requireAuthentication: false`. Always `true` on Windows.
- `invalidatedByBiometricEnrollment` indicates whether the key is tied to biometric enrollment. It is false when Android API 30+ or Apple keys accept device credentials.
- `allowsDeviceCredentials`: whether the device PIN, pattern or passcode can unlock the key. Android 10 and older can't bind a key to both a biometric and the device credential, so `useDeviceCredentials` is ignored there and this is `false`.
- `unlockedDeviceRequired`: whether the key works only while the device is unlocked, or `null` if the platform can't tell. Android reports it from 36.1. On older versions it is `true` for keys created with the option by 14.4.0 or later, and `null` for all others. On iOS and macOS it is `true` for every key that needs authentication, and on Windows it is always `true`.

`invalidatedByBiometricEnrollment` and `allowsDeviceCredentials` are `null` when the key needs no authentication and on Windows. On iOS/macOS they can also be `null` for keys created by older plugin versions that didn't record them. If a legacy Apple key's authentication policy cannot be verified, `requiresAuthentication` is `null` and a successful signature or decryption can report `authenticationType: unknown`.

A server that requires StrongBox or the TEE should not rely on `securityLevel` alone: a modified client can report anything. Use [Hardware Key Attestation](#hardware-key-attestation) for proof.

### `biometricKeyExists({ keyAlias, checkValidity })`

Convenience method that wraps `getKeyInfo()` and returns a simple boolean. The same temporary store errors can throw `PlatformException` with code `notAvailable`. Retry before treating a key as missing.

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

#### Prompt errors

Check `result.code` to see how the user closed the prompt.

| User action | Android | iOS and macOS | Result |
| --- | --- | --- | --- |
| Dismiss the prompt | Back, tap outside, or tap the default or custom Cancel button | Cancel | `BiometricError.userCanceled` |
| Choose fallback | Negative button configured with `fallbackButtonText` | Fallback button titled with `fallbackButtonText`, when the system shows it | `BiometricError.userFallback` |

Only a nonblank `fallbackButtonText` on a biometric-only prompt can produce `userFallback`. The plugin ignores the label when `allowDeviceCredentials` is true, or when `useDeviceCredentials` is true for key creation.

- **Android** uses one negative button. An active `fallbackButtonText` overrides `cancelButtonText`, even if the labels are identical. Otherwise, a blank or missing `cancelButtonText` defaults to "Cancel".
- **iOS and macOS** keep Cancel separate. The system decides when to show the fallback button. Where the passcode is allowed, the system's own button opens the passcode screen and the prompt continues. On biometric-only prompts without an active label, `simplePrompt` and `createKeys` hide the button. Signing and decryption leave it to the system: with Face ID on iOS 27, only Cancel appears. If a button does appear, tapping it returns `userCanceled`, except in the two cases below.
- **Windows** ignores this option.

For signing and decryption on iOS and macOS, the plugin uses the label only when the stored key policy confirms biometrics are required without device credentials. It ignores the label for older keys (before 11.1.0), migrated v2.x keys and keys with unreadable settings. X-Wing decryption and legacy RSA migration ignore it too. If the system shows its own button there for a biometric-only key, tapping it returns `authenticationFailed`: those Keychain reads can't tell a fallback tap from a failed attempt.

Some error codes changed when this option was added, even for apps that don't use it. See [Error codes that changed in 14.2](#error-codes-that-changed-in-142).

`BiometricError` may gain values in minor releases, so give switches over it a default.

#### SimplePromptConfig Options

| Option | Platforms | Description |
|--------|-----------|-------------|
| `subtitle` | Android | Subtitle for biometric prompt |
| `description` | Android | Description for biometric prompt |
| `cancelButtonText` | Android/iOS/macOS | Cancel button text (`"Cancel"` on Android, the system default on iOS/macOS when unset) |
| `fallbackButtonText` | Android/iOS/macOS | Optional [fallback button label](#prompt-errors). Ignored when `allowDeviceCredentials` is true. |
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

### Regional policies

Optional, from 14.4.0. Without a configuration every call behaves as described above.
The [regional guide](doc/REGIONAL_COMPLIANCE.md) lists the presets, overlays and limits.

| API | What it does |
|-----|--------------|
| `ComplianceConfig.forRegionCode(code)`, `.forRegion(region)`, `.custom(...)` | Selects a policy. Add overlays with `additionalFrameworks`, such as `ComplianceFramework.pciDss`. Unknown codes throw `FormatException` |
| `BiometricSignature.initialize(config)` | Sets the default policy for this isolate |
| `BiometricSignature(complianceConfig: config)` | Sets the policy for one client, for example one per account |
| `BiometricSignature.recordConsent(record, config: ...)`, `.revokeConsent(...)`, `.activeConsent(...)` | Manage consent kept in memory. Use a `consentVerifier` in the configuration to read it from your own records |
| `validateCreateKeys(...)` | Checks key options against the policy without creating a key |
| `exportKeyInventory(...)` | Describes the stored keys without their aliases |
| `eraseKeyData(...)`, `eraseAllUserData(...)` | Delete one key, or every key and recorded consent on the device, and confirm the result |

Under a policy, a request that breaks a rule or lacks consent returns `invalidInput`, and an
existing key without the required properties returns `notSupported`. Neither shows a prompt.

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

If you were rendering Android 15+ custom fallback buttons via `fallbackOptions`, you can replicate the UX in Flutter: set `fallbackButtonText`, handle `userFallback` and present your own bottom-sheet listing the alternative actions. The standard `cancelButtonText` and `allowDeviceCredentials` flow continues to work everywhere it did before.

#### `shouldMigrate` removal — what changed and why

In v11.x and earlier, callers had to opt into the legacy v2.x → Secure Enclave RSA migration by passing `shouldMigrate: true` on `CreateSignatureConfig` / `DecryptConfig`. Two problems:

1. **It misfired against v10+ EC keys.** When an app already had an EC key (created via `signatureType: SignatureType.ecdsa`) and the caller still passed `shouldMigrate: true`, the iOS code would search for a non-existent legacy RSA key and fail with `RSA private key not found in Keychain`. Reported as issue #65.
2. **It was a foot-gun.** Apps couldn't reliably tell from Dart whether a legacy key existed, so they either always set `true` (risking #1) or never set it (orphaning legacy keys).

v12 removes the flag. The iOS plugin now checks the keychain itself: a migration is performed only when *(a)* `keyAlias == nil`, *(b)* no modern EC key exists, and *(c)* a legacy unwrapped RSA private key is actually present. If any of those is false, the call routes straight to the EC path (or, if a wrapped RSA already exists, the hybrid RSA path). Apps no longer need to know or care.

If you were already passing `shouldMigrate: false`, deleting the line is a no-op. If you were passing `shouldMigrate: true`, deleting the line is also safe — the auto-detection will run the migration in exactly the same scenarios where it would have succeeded under v11.x, and skip it cleanly in the scenarios where v11.x would have errored.

### Migrating from v12 to v13

**v13.0.0** has two breaking changes. Everything added since (13.1 to 13.4) is opt-in, but some
of it needs a line or two in code that switches over enums or implements the platform interface.

This section uses v13's names. v14 renamed `SignatureType` and `isSignatureTypeSupported`; see
[Migrating from v13 to v14](#migrating-from-v13-to-v14).

#### Breaking in 13.0.0

- **`setInvalidatedByBiometricEnrollment` now defaults to `true` on every platform.** Android
  already behaved that way. On iOS and macOS, a biometric-only `createKeys` call with the flag unset now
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
- RSA-3072, ECDSA P-384 and ML-DSA [key types](#key-types) with
  `isSignatureTypeSupported()` (13.4.0).

### Migrating from v13 to v14

**v14.0.0** changes how a key is chosen and described. A key's algorithm and size become one
value, `KeyType`, and `createKeys` takes lists in order of preference, so it can pick what the
device supports instead of your app asking first. The old names are removed, not deprecated: the
compiler points at every place to change.

Keys that already exist are not affected. They keep signing and decrypting, and `getKeyInfo`
describes them with the new fields.

#### What to replace

| v13 | v14 |
|-----|-----|
| `SignatureType.rsa` | `KeyType.rsa2048` |
| `SignatureType.ecdsa` | `KeyType.ecdsaP256` |
| `SignatureType.rsa3072`, `.ecdsaP384`, `.mlDsa65`, `.mlDsa87` | The same names on `KeyType` |
| `CreateKeysConfig(signatureType: type)` | `CreateKeysConfig(keyTypes: [type])`, or several in order of preference |
| `CreateKeysConfig(enableDecryption: true)` | `CreateKeysConfig(decryptionAlgorithms: [DecryptionAlgorithm.classical])` |
| `isSignatureTypeSupported(type)` | `(await supportedKeyTypes({type})).isNotEmpty`, or one `supportedKeyTypes()` call for all of them |
| `algorithm` and `keySize` on `KeyCreationResult`, `SignatureResult` and `KeyInfo` | `keyType` |
| `decryptingAlgorithm` and `decryptingKeySize` on `KeyCreationResult` and `KeyInfo` | `decryptionAlgorithm` |

A call without a config is unchanged: `createKeys()` still creates an RSA-2048 key.

**Before (v13):**
```dart
final type = await biometricSignature.isSignatureTypeSupported(SignatureType.mlDsa65)
    ? SignatureType.mlDsa65
    : SignatureType.ecdsa;

final created = await biometricSignature.createKeys(
  config: CreateKeysConfig(signatureType: type),
);
print('${created.algorithm} ${created.keySize}');
```

**After (v14):**
```dart
final created = await biometricSignature.createKeys(
  config: CreateKeysConfig(
    keyTypes: [KeyType.mlDsa65, KeyType.ecdsaP256],
  ),
);
print(created.keyType);
```

With decryption the two differ on a device that has ML-DSA. In v13 the code above with
`enableDecryption: true` failed there with `invalidInput`, because an ML-DSA key can't decrypt.
In v14, with `decryptionAlgorithms: [DecryptionAlgorithm.classical]`, that device gets the P-256
key; see [Creating a key that decrypts](#creating-a-key-that-decrypts).

#### Behaviour that changed

- **Windows no longer creates an RSA key for an EC request.** v13 answered `SignatureType.ecdsa`
  with an RSA-2048 key on Windows. v14 only creates what `keyTypes` lists, so
  `keyTypes: [KeyType.ecdsaP256]` is `notSupported` there. If your app runs on Windows and relied
  on that, list both: `keyTypes: [KeyType.ecdsaP256, KeyType.rsa2048]`.
- **Asking for a key that decrypts where none can be created is `notSupported`**, before any
  prompt and without touching the existing key. That includes Windows, where v13 ignored
  `enableDecryption` and returned a key that couldn't decrypt, and decryption with only P-384 or
  ML-DSA types listed, which was `invalidInput`. Only pass `decryptionAlgorithms` where you need
  a key that decrypts.
- **`decryptionAlgorithm` describes the alias, not only a second key.** v13's
  `decryptingAlgorithm` was set only when a separate key decrypted (`"EC"` in Android hybrid
  mode). `decryptionAlgorithm` is `classical` for every key that decrypts with RSA-OAEP or ECIES,
  including RSA keys and iOS/macOS P-256 keys, which decrypt themselves. Use `isHybridMode` or
  `decryptingPublicKey` to tell whether there is a second key.
- **An empty `keyTypes` list is `invalidInput`.** Leave the field out for the default.

#### If you stored or sent the old values

`keyType` carries what `algorithm` and `keySize` did. If a server or a database of yours still
expects the old pair, derive it:

| `keyType` | v13 `algorithm` | v13 `keySize` |
|-----------|-----------------|---------------|
| `rsa2048` | `"RSA"` | 2048 |
| `ecdsaP256` | `"EC"` | 256 |
| `rsa3072` | `"RSA"` | 3072 |
| `ecdsaP384` | `"EC"` | 384 |
| `mlDsa65` | `"ML-DSA-65"` | 15616 |
| `mlDsa87` | `"ML-DSA-87"` | 20736 |

v13's `decryptingAlgorithm` / `decryptingKeySize` were `"EC"` / 256 for an Android hybrid key,
which now reports `classical` with `isHybridMode: true`.

If you persisted `SignatureType` by name, `rsa` is now `rsa2048` and `ecdsa` is `ecdsaP256`; the
other names are unchanged. A server should keep reading the algorithm from the registered public
key itself, as in [Backend Verification](#backend-verification).

#### Other source changes

- **Classes that `implements BiometricSignaturePlatform`** (usually mocks) replace
  `isSignatureTypeSupported` with `supportedKeyTypes` and need the new
  `supportedDecryptionAlgorithms`. Both take an optional `Set` and return a `Set`.
- **`KeyType` and `DecryptionAlgorithm` may gain values in minor releases.** Give switches over
  them a default.

#### Added in 14.1, opt-in

- [Post-quantum decryption](#post-quantum-decryption-x-wing): `DecryptionAlgorithm.xWing` in
  `decryptionAlgorithms`, `decryptBytes()` and `DecryptConfig.info`.
- **Source changes it may need:** an exhaustive `switch` over `DecryptionAlgorithm` needs the
  new case or a default, and classes that `implements BiometricSignaturePlatform` need
  `decryptBytes`.
- **X-Wing builds** on Android and older Apple platforms need the portable engine.
  See [Enabling X-Wing](#enabling-x-wing) before upgrading a preview build.

#### Added in 14.2, opt-in

- A [custom fallback button](#prompt-errors) on biometric prompts: `fallbackButtonText`, which
  returns the new `BiometricError.userFallback`.

#### Error codes that changed in 14.2

- **`BiometricError` has a new value**, `userFallback`, returned only when `fallbackButtonText` is
  used. Add the case to exhaustive `switch`es, or a default: more values may follow in minor
  releases. Existing enum indexes are unchanged.
- On Android, system cancellation (5) now returns `systemCanceled` and insufficient storage (4) returns `unknown`. Sending the app to the background usually still returns `userCanceled`, because Android reports it as a user cancellation.
- On Android, a sensor that becomes unavailable while the prompt is open (1) now returns `notAvailable` instead of `unknown`.
- On iOS and macOS, `createKeys` with `enforceBiometric` now reports specific failures such as `lockedOut`, `notEnrolled`, `passcodeNotSet` and `notAvailable` (for example, Face ID denied for the app) instead of treating them as cancellations.
- On macOS, a Touch ID keyboard that isn't paired or connected now returns `notAvailable` instead of `unknown`.
- On iOS and macOS, P-256 decryption and RSA key unwrapping now report more specific errors such as `userCanceled`, `lockedOut` and `authenticationFailed` when available. Earlier versions could return `unknown`.
- `createKeys` now also sets `attestationErrorCode` and `attestationError` when it fails because the key can't be attested. If your code reads every `notAvailable` or `notSupported` from `createKeys` as an attestation problem, check `attestationErrorCode` instead. If it takes a non-null `attestationErrorCode` to mean that an unattested key was created, check `code` as well.

#### Prompts that changed in 14.2

- On Android, creating a P-256 key that decrypts with `classical` prompts before it deletes the key it replaces, so cancelling keeps the old key. With `enforceBiometric` it prompts once instead of twice.
- On iOS and macOS, the `createKeys` prompt now offers the passcode when `useDeviceCredentials` is true.
- A blank `promptMessage` now shows the default text. `simplePrompt` with an empty message used to crash on iOS and macOS, and to return `unknown` without a prompt on Android.

#### Upgrading to 14.3

**On Android, raise your SDK and build tool versions first**, or the build fails. 14.3.0 replaces the
pre-release `androidx.biometric:1.4.0-alpha05` with the stable `1.4.0`, which needs newer versions:

| Setting | 14.2 | 14.3 |
|---------|------|------|
| `minSdk` | 23 | 24, which drops Android 6 |
| `compileSdk` | 35 | 36, or 36.1 with Android Gradle Plugin 9.2 and later |
| Android Gradle Plugin | 8.6.0 | 8.9.1, which needs Gradle 8.11.1 |
| Kotlin | 2.0 | 2.1.0 |

[Required Android build configuration](#required-android-build-configuration) shows where to set them.
`^14.2.0` also accepts 14.3.0, so `flutter pub upgrade` can bring it into your app. If you have to
support Android 6 or can't raise these versions yet, set `biometric_signature: 14.2.0`, without the
caret. That version [no longer gets security fixes](SECURITY.md).

Then check these changes:

- Rebuild the app so Dart and native code agree on the new `CreateKeysConfig`
  and `DecryptConfig` fields. The new policy options are opt-in.
- Check any alias generator against the [creation rules](#biometricsignature-api).
  For example, replace dots in **new** aliases. Keep using the original name
  to access an existing key. Every call except `createKeys` accepts the same
  names as before. With `failIfExists: true`, `createKeys` returns
  `keyAlreadyExists` if such a key exists. 14.1 and 14.2 returned `invalidInput`
  for an existing key with an empty name or one over 128 UTF-8 bytes.
- Keep each prompt field, including button labels, to 512 UTF-16 code units.
  Remove line breaks, control characters and bidirectional overrides, embeddings
  and isolates. The direction marks U+200E, U+200F and U+061C are allowed:
  localized Arabic, Hebrew and Persian amounts contain them.
- On iOS and macOS, a biometric-only key with `setInvalidatedByBiometricEnrollment`
  (the default) can only be created while biometrics are available. During a
  lockout, or with Face ID denied for the app, `createKeys` returns `lockedOut`
  or `notAvailable` and keeps the existing key. 14.2 created a key whose later
  invalidation it couldn't report.
- On Android, `createKeys` returns `passcodeNotSet` without a screen lock, and
  `notEnrolled` or `notAvailable` without a biometric that a biometric-only key
  needs. It keeps the existing key. Earlier versions deleted that key and
  returned `unknown`. With `enforceBiometric`, and for a P-256 key that decrypts
  with `classical`, they returned `notEnrolled` for a missing screen lock.
- Signing and decryption accept up to 16 MiB per payload. Strings count as UTF-8
  bytes before decoding Base64 or hex. Send hex as pairs of ASCII digits
  from `0–9`, `A–F` and `a–f`. Use at most 65,535 bytes for `DecryptConfig.info`.
- Invalid input returns `invalidInput` before a prompt. Handle failures by
  error code because native error messages now omit more internal details.

#### Upgrading to 14.4

From 14.2 or earlier, make the [14.3 changes](#upgrading-to-143) first.

- Rebuild the app so the Dart and native message definitions match. Existing
  keys, aliases, storage formats and defaults stay the same.
- Classes that `implements BiometricSignature` need `validateCreateKeys`,
  `exportKeyInventory`, `eraseKeyData` and `eraseAllUserData`.

[Regional policies](#regional-policies) are off until you configure one. Before
you enable a preset:

- Decide which isolates and accounts it covers, and where consent is stored.
- Check your existing keys with `getKeyInfo`. A policy never changes a key. One
  that doesn't meet it returns `notSupported` without a prompt. Create the
  replacement under a new alias with `failIfExists: true`, verify it and migrate
  any data before you delete the old key.
- Prepare your server for ML-DSA-65 and ECDSA P-256 keys, or set `keyTypes`. A
  preset prefers these types over the usual RSA-2048 default.
- Plan a fallback for Windows, whose keys can't meet a regional preset, and for
  regions without one. `forRegionCode` throws `FormatException` for those.

See the [regional guide](doc/REGIONAL_COMPLIANCE.md#deploying-a-stricter-policy) for
platform limits and the [GDPR example](doc/GDPR_COMPLIANCE.md#6-hardened-gdpr-integration-guide)
for separate enrollment and removal actions.
