# Secure Vault

Secure Vault demonstrates how to seal secrets to a public key and open them
after authentication with [`biometric_signature`](../README.md).

**Use sample data only.** The simulated server runs inside this app and saves
its own plaintext secrets on the same device. Registration demonstrates key
binding and replay protection but does not authenticate the account or device.

- A **provisioning server** seals secrets (a Wi-Fi password, an API token,
  recovery codes) to the device's vault key. The client stores ciphertext
  and clear metadata.
- **Reveal** calls `decrypt()` or `decryptBytes()`. The app hides plaintext
  after 30 seconds or when it moves to the background.
- **X-Wing** combines ML-KEM-768 and X25519 for hybrid post-quantum
  confidentiality. Registration uses a separate, classical P-256 signature.
- **Add note** checks the registered key and seals to its public half without
  prompting. Reading a note requires authentication.
- **Biometric-only keys** request invalidation on enrollment changes. A key
  that accepts the device credential can survive a new fingerprint or face.
  Check the effective policy in **Key status**.
- **Share**: export a "vault address" (public data only), seal a secret for
  someone else's vault, and import items sealed to yours. Senders need no key
  and no prompt, so a Windows PC can seal too.

The server is an in-process mock behind a simulated network. Open the server
console (terminal icon) to see its records, audit log and wire log, and to
inject faults. See
[What a real server must add](#what-a-real-server-must-add).

## How it works

```text
 Provisioning server (in-process demo)            This device
 ─────────────────────────────────────            ────────────────────────────────────────
                                                   createKeys(keyAlias: 'vault',
                                                     decryptionAlgorithms: [...], ...)
                                                     → key material for the selected scheme
 POST /vault/register/challenge (X-Wing) ◄───────  deviceId
    nonce, challenge ID and generation ─────────►  sign the key binding
 POST /vault/register  ◄─────────────────────────  publicKey, decryptingPublicKey,
   EncryptionTarget.resolve(platform, key)           keyType, decryptionAlgorithm,
                                                     isHybridMode, platform,
                                                     challengeId and signature (X-Wing)
   → scheme (never from a UI toggle)
 POST /vault/sync      ─────────────────────────►  sealed items → stored as ciphertext
   seals each secret with the scheme                 (title, size, dates stay in the clear)

                                                   Reveal:
                                                     decrypt(payload, payloadFormat) ─ prompt
                                                     └─ plaintext on screen for 30 s,
                                                        hidden on app pause

                                                   Add note:
                                                     check the live alias and registration
                                                     seal to the vault's own public key
                                                     (pure Dart, no prompt, no private key)
```

Items up to 190 bytes are sealed directly. Longer ones use an envelope: the
text is encrypted with AES-256-GCM under a random data key, and only that data
key is sealed to the vault key. `decrypt()` returns the data key and the app
opens the content in Dart. 190 bytes is the RSA-2048 OAEP limit; the app uses
the same rule for both classical schemes.

An X-Wing vault needs neither: HPKE is itself a KEM plus AES-256-GCM, so every
item is one payload of any length, opened with `decryptBytes()`, and no data
key ever reaches Dart.

## Encryption scheme per platform

The scheme depends on the platform **and** the key. The server records it at
registration (`EncryptionTarget.resolve` in `examples_shared`).

| Platform | Setup choice | Key(s) created | Seal to | Scheme |
|---|---|---|---|---|
| Android | **EC** (default) | Hybrid mode (`isHybridMode: true`) with a P-256 signing key and a software EC P-256 decryption key wrapped by an authentication-bound Android Keystore AES key | `decryptingPublicKey` | ECIES, Android variant |
| Android | **RSA-OAEP** | Android Keystore RSA-2048 key with the decrypt purpose | `publicKey` | RSA-OAEP, SHA-256, MGF1-SHA-1 |
| iOS, macOS | **EC** (default) | One Secure Enclave P-256 key that signs and decrypts | `publicKey` | ECIES, Apple variant (`eciesEncryptionStandardX963SHA256AESGCM`) |
| iOS, macOS | **RSA-OAEP** | An RSA-2048 key, stored wrapped by a Secure Enclave key; it signs and decrypts (`isHybridMode: false`) | `publicKey` | RSA-OAEP, SHA-256, MGF1-SHA-256 |
| Android, iOS, macOS | **X-Wing (post-quantum)** | P-256 signing key plus a software X-Wing decryption key (`isHybridMode: true`, `decryptionAlgorithm: xWing`) | `decryptingPublicKey` | HPKE with X-Wing, HKDF-SHA256, AES-256-GCM, and the info `secure-vault/item/v1` |
| Windows | — | None: Windows Hello keys only sign, so `createKeys` returns `notSupported` for a key that decrypts | — | None: `decrypt()` returns `notAvailable` |

The vault asks for the key with one entry in each list: `keyTypes` is
`[ecdsaP256]` or `[rsa2048]`, and `decryptionAlgorithms` is `[classical]` or
`[xWing]`. The user chose a key type, so nothing else may be created in its
place. (An app that just wants the best key a device has would list several of
each, in order of preference, and read what it got from `keyType` and
`decryptionAlgorithm`.)

`[classical]` changes what is created only on Android, where a key doesn't
decrypt unless it is created to: an EC key becomes a hybrid key and an RSA key
gets the decrypt purpose. iOS and macOS RSA and P-256 keys always decrypt.

A vault key has to decrypt. The plugin's `ecdsaP384`, `mlDsa65` and `mlDsa87`
types only sign on their own: `createKeys` passes over them when `classical`
is asked for, and `decrypt()` returns `notSupported` for an ML-DSA key. Any of
them could have an X-Wing key beside it, though; the vault pairs X-Wing with
P-256 because every device has that. (`rsa3072` decrypts exactly like
`rsa2048`; the vault keeps RSA-2048 so the 190-byte OAEP limit below holds.)

The X-Wing choice is offered only where `supportedDecryptionAlgorithms()`
includes `DecryptionAlgorithm.xWing`. Where it doesn't, `createKeys` with
`[xWing]` returns `notSupported` rather than a classical key.

Prompts at setup: Android hybrid EC shows one prompt during `createKeys`, to
wrap the decryption key. Android RSA and Apple keys are created without a
prompt. An X-Wing key is created without one too, then the app shows one to
sign the key binding (see below). Every reveal prompts.

### The X-Wing key binding

Before registration, the client sends its device ID to
`/vault/register/challenge`. The server issues a random 32-byte nonce for
that device's next registration generation. The challenge expires in two
minutes. The client signs canonical JSON with the vault signing key
(`lib/models/key_binding.dart`). A first registration uses generation 1.

```json
{"challenge":"<base64 nonce>","challengeId":"…","decryptionAlgorithm":"xWing","decryptionKey":"<sha256 of the X-Wing SPKI>","deviceId":"…","generation":1,"signingKey":"<sha256 of the signing SPKI>","type":"secure-vault/key-binding","v":2}
```

The client submits the challenge ID, signature and key material to
`/vault/register`. The server consumes the challenge, reconstructs the
statement from its stored nonce, the next generation and the two received
public keys, then checks the signature. A failed signature check consumes the
challenge too. A retry uses a fresh challenge and prompt. The server rejects
replays, including an unused challenge issued before another successful
registration, and refuses later classical registrations for the same device
(`downgrade_refused`). The client also checks the returned generation and
sealing key fingerprint. Version 2 changes only the X-Wing registration
exchange. Existing stored registrations and sealed items keep their formats.

The signature demonstrates possession of the proposed signing key. Anyone
can still request a fresh challenge and supply their own pair of keys for a
device ID. A production service must authorize initial registration and key
replacement independently, verify a trusted signing key, and check and
advance the generation atomically across all server instances. The demo has
one in-process server and loses outstanding challenges when it restarts.

### Moving a vault to X-Wing

Key status → **Move to a post-quantum key** deletes the vault key, creates an
X-Wing one and registers it; the server seals its secrets again with HPKE.
There is no conversion, and nothing sealed to the old key can be carried over
without opening it first:

- Notes and shared items that exist only on the device become unreadable for
  good, exactly as after any re-provisioning. Reveal and save what you need
  first.
- Whatever was already delivered under the old key stays exposed to anyone who
  recorded it. A real deployment rotates those secrets at their source; sealing
  the same value again protects only the new copy.

On Windows, setup shows a banner instead of a create button, because there is
nothing to reveal. You can still use **Seal a secret for another vault**.

## Plugin APIs and options used

| API / option | Where | Why |
|---|---|---|
| `biometricAuthAvailable()`, `isDeviceLockSet()` | Setup preflight | Shows `passcodeNotSet` / `notEnrolled` guidance before key creation |
| `supportedDecryptionAlgorithms({DecryptionAlgorithm.xWing})` | Setup preflight, key status | Whether to offer the X-Wing key |
| `createKeys(keyAlias: 'vault', ...)` with `CreateKeysConfig(keyTypes: [ecdsaP256] \| [rsa2048], decryptionAlgorithms: [classical] \| [xWing], setInvalidatedByBiometricEnrollment: true, useDeviceCredentials, failIfExists: true, promptSubtitle, promptDescription, cancelButtonText)` | Setup, re-provision | The vault key. `failIfExists` never silently overwrites a key that survived a reinstall |
| `KeyCreationResult.publicKey`, `decryptingPublicKey`, `keyType`, `decryptionAlgorithm`, `isHybridMode` | Registration | The server resolves the scheme from these |
| `createSignature(payload, keyAlias: 'vault', ...)` | Registration of an X-Wing key | Signs the key binding |
| `getKeyInfo(keyAlias: 'vault', checkValidity: true)` | Launch, key status, registration, before adding a note and after unexpected decryption failures | Checks the current keys, validity and authentication policy |
| `getKeyInfo(keyFormat: KeyFormat.pem)` | Share → My address | The address carries the PEM public key |
| `biometricKeyExists(checkValidity: true)` | Key status | |
| `decrypt(payload, payloadFormat: base64 \| hex, keyAlias: 'vault', promptMessage, config: DecryptConfig(promptSubtitle, promptDescription, cancelButtonText, allowDeviceCredentials))` | Reveal | The cryptographic gate. The item ciphertext has a base64 / hex toggle |
| `decryptBytes(payload, keyAlias: 'vault', promptMessage, config: DecryptConfig(info, ...))` | Reveal, X-Wing vault | The same gate for HPKE payloads: bytes in, bytes out, bound to the vault's `info` |
| `DecryptResult.authenticationType` | Reveal | Biometric or PIN / passcode. Reported by Android, inferred on Apple |
| `simplePrompt(promptMessage, config: SimplePromptConfig(...))` | "Hide titles until unlocked" | A UI gate, shown next to Reveal for contrast |
| `deleteKeys(keyAlias: 'vault')` | Re-provision, replace an existing key | |
| `deleteAllKeys()` | Server console → Reset demo | |

Error codes handled: `keyInvalidated` (crypto-shredding), `keyNotFound` (key
lost), `keyAlreadyExists` (register or replace), `passcodeNotSet`,
`notEnrolled`, `notAvailable` (including temporary key-store failures),
`notSupported` (no X-Wing here),
`userCanceled`, and `unknown` and `invalidInput` (both with a key health
check). Every other code gets the shared `guidanceFor` message.

### Retrying a vault key check

If a key-store read throws a `PlatformException`, the vault keeps its
registration and ciphertext. **Retry key check** reads the alias again
without deleting keys or restarting the demo. This works on first launch
and after a failed reveal. A build without X-Wing also shows the unavailable
state. Restore X-Wing support before retrying.

When X-Wing is available and the platform explicitly reports an invalid
pair, the vault offers **Re-provision** even if both public keys are
withheld. Re-provisioning replaces the key and restores server secrets.
Device-only notes and shared items sealed to the old key cannot be recovered.

Prompt texts: `promptSubtitle`, `promptDescription`, `cancelButtonText` and
`allowDeviceCredentials` apply on Android only. iOS and macOS show only
`promptMessage`, for example `Reveal "Office Wi-Fi password"`. When titles are
hidden, the prompt says `Reveal a vault item` instead, so the title does not
appear in the system dialog.

## Run it

```sh
cd secure_vault
flutter run            # Android, iOS or macOS; Windows shows the explanation
```

This example opts into the portable Android implementation with
`biometricSignature.xwing=true` in [android/gradle.properties](android/gradle.properties).
Apple builds use CryptoKit by default where supported on iOS 26 and macOS 26
or later. Older systems need the portable implementation enabled at build
time. See the [plugin build instructions](../README.md). The app checks
`supportedDecryptionAlgorithms()` before offering X-Wing.

Use a physical device for the full story. The iOS Simulator has no Secure
Enclave, so key creation may fail there. An Android emulator with an enrolled
fingerprint works, with a software-backed keystore.

## Try this

1. **Create vault key** with EC. Note the scheme on the vault card: *ECIES
   (Android hybrid)* or *ECIES (Apple Secure Enclave)*.
2. Open **Office Wi-Fi password** and tap **Reveal**. Authenticate; the secret
   shows for 30 seconds with the authentication type. Switch the ciphertext to
   **hex** and reveal again (`payloadFormat: hex`). Send the app to the
   background: the secret hides.
3. Open **Account recovery codes**. It is an envelope: `decrypt()` only sees the
   wrapped data key.
4. **Add note**. Saving does not prompt. Revealing the note does.
5. Turn on **Hide titles until unlocked** and tap **Show titles**. That is
   `simplePrompt`: a UI gate. The titles were in plain text all along.
6. Server console → **Faults** → *Tamper with the next delivery: the ciphertext
   the device decrypts*. Tap **Sync** and reveal the Wi-Fi password. The
   decryption fails, the app checks the key, finds it healthy and blames the
   ciphertext. **Sync a fresh copy** repairs it. The *envelope content* fault
   shows the second layer: you authenticate, then the AES-GCM tag rejects the
   content.
7. **Share** → *My address* → copy. *Seal for someone* → paste your own
   address → **Check address** → **Seal** → copy. *Import* → paste → reveal it.
8. Check **Key status** for the device credential and enrollment settings.
   Run `flutter test test/invalidation_test.dart` to simulate enrollment
   changes and re-provisioning without changing the device's biometrics.
9. Server console → *Reset demo*, then *Fail the next registration*, then
   **Create vault key**. The key now exists on the device but the server never
   heard of it; **Retry registration** re-reads it with `getKeyInfo`, with no
   new key. For X-Wing the app requests another challenge and signature.
10. Key status → **Move to a post-quantum key** (where X-Wing is supported).
    Read what the dialog says is lost, confirm, and approve the prompt that
    signs the key binding. The vault card now says *HPKE (X-Wing)*; open
    **Account recovery codes** again: one HPKE payload, no envelope. From here
    the app only ever asks for another X-Wing key; the server's refusal of a
    classical one is exercised by `test/xwing_test.dart`.
11. **Reset demo** when done. The app clears both stores only after
    `deleteAllKeys()` succeeds. If deletion fails, some keys may already
    be gone. The app keeps the ciphertext and registration records and
    offers **Retry reset**.

## What this does and does not protect

- **Client storage** contains sealed bodies and clear titles, sizes, origins
  and dates (SharedPreferences under `client.`). The demo server stores its
  own plaintext under `server.`.
- **Plaintext enters app memory** when composing or revealing a secret.
  Hiding text drops UI references. Dart strings cannot be wiped reliably.
- **Envelopes put the data key in Dart memory** for a moment, the same way.
  HPKE items don't: the plugin derives and uses their key natively.
- **Software decryption keys** include X-Wing, Android hybrid EC and Apple
  RSA. X-Wing seed material enters the app process during key creation and
  decryption. At rest, Android protects it with a Keystore wrapping key and
  Apple uses Keychain access controls. A signing key's reported security
  level and any attestation apply only to that key.
- **Adding a note** requires no authentication. The client checks the live
  alias before sealing a note and both before and after a server sync. Sync
  verifies the registration generation and each item's recipient fingerprint
  before replacing cached ciphertext. A missing public
  key or a build without the required algorithm blocks new notes and keeps
  existing sealed items. An older Apple RSA key can restore its cached public
  key when you reveal an existing item.
- **Enrollment changes** can permanently invalidate biometric-only keys.
  This example requests `setInvalidatedByBiometricEnrollment: true`.
  Enabling device credentials on Android 11 or later, iOS or macOS allows
  the key to survive a biometric enrollment change. On Android 10 and
  earlier this request is ignored. **Key status** shows the plugin's
  effective `allowsDeviceCredentials` and `invalidatedByBiometricEnrollment`
  values. A replacement key can receive freshly sealed server secrets.
  Device-only items remain bound to their original key.
- **`simplePrompt` is a UI gate.** It proves nothing to a server and protects no
  data.
- **`authenticationType` is a client claim.** Android reports it; Apple
  platforms infer it; nothing signs it.
- **Shared items are not authenticated.** Anyone with your address can seal to
  it, and the "from" field is just text. To authenticate the sender, have them
  sign the item as well (for example with `createSignature` and a key you have
  registered).

## What a real server must add

- **Authenticated key registration.** Here anyone can register any key for any
  device id. Bind the vault key to an authenticated account and device: for
  example, sign the registration with a key registered through attested device
  binding (see [`passwordless_login`](../passwordless_login/)). The app's check
  that the server echoes the same key fingerprint catches accidents, not an
  attacker who controls the connection.
- **Android key attestation.** Pass an `attestationChallenge` and verify the
  chain before sealing anything. In hybrid EC mode only the hardware *signing*
  key is attested; the software decryption key cannot be. The same holds for an
  X-Wing key, which is why the attested signing key should sign for it (the
  key binding above, with a server challenge in it). In RSA mode the attested
  RSA key is the one that decrypts. Apple platforms have no per-key
  attestation.
- **TLS**, rate limits and access control on every endpoint.
- **Secret storage in a KMS or HSM**, with an audit trail of every seal. This
  demo keeps the plaintext in SharedPreferences under `server.`.
- **Key rotation and revocation.** Re-seal on a new key (as the demo does) and
  retire the old registration.
- **Persistence and backups** that never assume device keys can be restored:
  keystore and Secure Enclave keys never leave the device.

## Encryption parameters

This is for a backend that seals to a device. The Dart reference is in
`example/packages/examples_shared/lib/src/crypto/`: `EncryptionTarget.resolve`,
`eciesEncrypt`, `rsaOaepEncrypt` and `sealEnvelope`.

`decrypt()` returns the plaintext as **UTF-8 text**, so only encrypt UTF-8.
Base64 binary data (such as a data key) first, or use `decryptBytes()`, which
takes and returns bytes. Send the ciphertext as base64
(`payloadFormat: base64`) or hex (`payloadFormat: hex`). Every `publicKey`
string the plugin returns is SubjectPublicKeyInfo DER, in base64, PEM or hex.

**HPKE to an X-Wing key** is the same on every platform: RFC 9180 base mode,
KEM X-Wing (`0x647a`), HKDF-SHA256, AES-256-GCM, no AAD, and this app's info
`secure-vault/item/v1`. The payload is the 1120-byte encapsulated key followed
by the ciphertext and its 16-byte tag, sealed to `decryptingPublicKey` (whose
last 1216 bytes are the raw key). The plugin's README shows how to seal one
from Go, Swift and Java; the Dart reference here is `HpkeXWing.seal`.

**ECIES wire format (both variants):** `ephemeral public key (65 bytes, 04‖X‖Y)
‖ AES-GCM ciphertext ‖ 16-byte tag`. Z is the x-coordinate of
ECDH(ephemeral private key, recipient public key) on P-256. There is no AAD.

| Scheme | Recipient key | Key derivation | Cipher |
|---|---|---|---|
| ECIES, Android hybrid | `decryptingPublicKey` | ANSI X9.63 KDF, SHA-256, shared info **empty**, 28 bytes: bytes 0–15 = AES key, bytes 16–27 = 12-byte IV | AES-128-GCM, 128-bit tag |
| ECIES, Apple (`eciesEncryptionStandardX963SHA256AESGCM`) | `publicKey` | ANSI X9.63 KDF, SHA-256, shared info = **the 65-byte ephemeral public key**, 16 bytes = AES key | AES-128-GCM, **16 zero bytes** as IV, 128-bit tag |
| RSA-OAEP, Android keystore | `publicKey` | — | RSA-2048 OAEP, SHA-256 digest, **MGF1 with SHA-1**, empty label, ≤ 190 bytes |
| RSA-OAEP, Apple (`rsaEncryptionOAEPSHA256`) | `publicKey` | — | RSA-2048 OAEP, SHA-256 digest, **MGF1 with SHA-256**, empty label, ≤ 190 bytes |

A payload for one variant does not decrypt on the other platform.

RSA-OAEP with common tools:

```python
# Python `cryptography`
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

android = padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA256(), label=None)
apple = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
ciphertext = public_key.encrypt(plaintext_utf8, android)
```

```sh
# OpenSSL, Android keystore key (use rsa_mgf1_md:sha256 for Apple)
openssl pkeyutl -encrypt -pubin -inkey vault.pem \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 \
  -pkeyopt rsa_mgf1_md:sha1 -in secret.txt | base64
```

**This app's envelope** (an app format, not a plugin format):

```json
{
  "v": 1,
  "alg": "A256GCM",
  "scheme": "ECIES (Android hybrid)",
  "wrappedKey": "<base64: the device scheme's ciphertext of base64(dataKey)>",
  "iv": "<base64: 12 random bytes>",
  "ciphertext": "<base64: AES-256-GCM(dataKey, iv, content) ‖ 16-byte tag, no AAD>"
}
```

`dataKey` is 32 random bytes. The device passes `wrappedKey` to `decrypt()`,
base64-decodes the returned text and opens `ciphertext` with it.

**Vault address** (Share → My address):

```json
{
  "type": "secure-vault/address",
  "v": 1,
  "platform": "ios",
  "isHybridMode": false,
  "scheme": { "type": "ecies", "variant": "apple", "publicKeySpki": "<base64>" },
  "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n…",
  "fingerprint": "<sha256 of the SPKI, hex>"
}
```

A sender re-derives the scheme from `platform`, `isHybridMode` and
`publicKeyPem`, and rejects the address if `scheme` disagrees. For an X-Wing
vault, `isHybridMode` is `true`, `publicKeyPem` is the X-Wing key and `scheme`
is `{ "type": "hpkeXWing", "info": "<base64>", "publicKeySpki": "<base64>" }`.

## Code map

| Path | What |
|---|---|
| `lib/server/provisioning_server.dart` | `/vault/register/challenge`, `/vault/register`, `/vault/sync` and the audit log |
| `lib/server/in_transit_tamper.dart` | Simulated attacker that flips a bit in a delivered item |
| `lib/client/vault_key_manager.dart` | Preflight, `createKeys`, `getKeyInfo`, `probeKey`, `deleteKeys` for alias `vault` |
| `lib/client/reveal_service.dart` | `decrypt()` + envelope opening, or `decryptBytes()` for HPKE items; classifies failures |
| `lib/client/sharing.dart` | Vault address, seal for a recipient, import |
| `lib/client/vault_repository.dart` | Device storage (`client.` prefix) |
| `lib/client/vault_controller.dart` | Use cases: provision, reconcile, reveal, re-provision, reset |
| `lib/models/` | `SealedItem` (the stored and shared item format), `VaultKeyRecord`, the X-Wing key-binding statement |
| `lib/screens/` | setup, vault, item, add note, share, key status, server console |

## Tests

```sh
flutter test
```

The tests run against `SoftwareBiometricPlatform`, a software fake of the
plugin with real cryptography. They cover:

- each scheme: Android hybrid ECIES, Android RSA-OAEP (MGF1-SHA-1), Apple ECIES
  and Apple RSA-OAEP (MGF1-SHA-256), through the real `decrypt()` API with base64
  and hex payloads;
- an X-Wing vault on Android, iOS and macOS: HPKE items of any length through
  `decryptBytes()`, the key binding (expiry, replay, stale generation,
  different device, forged signature and a swapped decryption key), downgrade
  refusal, moving a classical vault over, and an unavailable X-Wing build;
- incomplete aliases, stale keys during note creation and effective
  credential policies on simulated Android 11+, iOS and macOS;
- envelopes and prompt-free notes;
- Windows (no vault key is created: `createKeys` returns `notSupported`, and
  `decrypt()` `notAvailable`);
- invalidation → `keyInvalidated` → re-provisioning, with server secrets
  restored and device notes lost;
- a missing key (`keyNotFound`) and a key that survived a reinstall
  (`keyAlreadyExists`);
- sharing between simulated Android and Apple devices, and inconsistent
  addresses;
- tampering in transit, and failed registration or sync;
- widget flows (setup → reveal → auto-hide, hide on background) and every
  screen at phone and desktop widths.
