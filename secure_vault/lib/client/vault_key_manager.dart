import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/ui.dart';

import '../models/sealed_item.dart';
import '../models/vault_key_record.dart';
import 'provisioning_client.dart';

/// Result of [VaultKeyManager.preflight].
class Preflight {
  /// Creates a result.
  const Preflight({
    required this.platform,
    required this.availability,
    required this.deviceLockSet,
    required this.xWingSupported,
  });

  /// Platform checked.
  final DevicePlatform platform;

  /// `biometricAuthAvailable()`.
  final BiometricAvailability availability;

  /// `isDeviceLockSet()` (Windows: whether Windows Hello is set up).
  final bool deviceLockSet;

  /// Whether `supportedDecryptionAlgorithms()` includes X-Wing: whether the
  /// post-quantum vault key can be offered here.
  final bool xWingSupported;

  /// The error key creation would most likely return, or `null`.
  BiometricError? get blocker {
    if (!deviceLockSet) {
      return platform == DevicePlatform.windows
          ? BiometricError.notAvailable
          : BiometricError.passcodeNotSet;
    }
    if (availability.hasEnrolledBiometrics == false) {
      return BiometricError.notEnrolled;
    }
    if (availability.canAuthenticate == false) {
      return BiometricError.notAvailable;
    }
    return null;
  }

  /// Enrolled biometric types, e.g. `fingerprint, face`.
  String get biometricsLabel {
    final types = [
      for (final t
          in availability.availableBiometrics ?? const <BiometricType?>[])
        if (t != null && t != BiometricType.unavailable) t.name,
    ];
    return types.isEmpty ? 'none reported' : types.join(', ');
  }
}

/// Owns the vault key (alias `vault`) on this device.
class VaultKeyManager {
  /// Creates a manager.
  const VaultKeyManager({required this.api, required this.platform});

  /// The single alias this app uses. Aliases are limited to `[a-z0-9_-]`.
  static const String alias = 'vault';

  /// The plugin.
  final BiometricSignature api;

  /// The platform (decides the encryption scheme).
  final DevicePlatform platform;

  /// `biometricAuthAvailable()`, `isDeviceLockSet()` and
  /// `supportedDecryptionAlgorithms()`.
  Future<Preflight> preflight() async {
    final availability = await api.biometricAuthAvailable();
    final lockSet = await api.isDeviceLockSet();
    return Preflight(
      platform: platform,
      availability: availability,
      deviceLockSet: lockSet,
      xWingSupported: await isXWingSupported(),
    );
  }

  /// Whether this device can create an X-Wing decryption key. Ask before
  /// offering one: where it can't, `createKeys` returns `notSupported`
  /// rather than a classical key.
  Future<bool> isXWingSupported() async =>
      (await api.supportedDecryptionAlgorithms({DecryptionAlgorithm.xWing}))
          .isNotEmpty;

  /// Creates the vault key. Never replaces an existing one
  /// (`failIfExists: true` returns `keyAlreadyExists` instead).
  Future<KeyCreationResult> create({
    required VaultKeyChoice choice,
    required bool useDeviceCredentials,
  }) {
    final xWing = choice == VaultKeyChoice.xWing;
    return api.createKeys(
      keyAlias: alias,
      keyFormat: KeyFormat.base64,
      promptMessage: 'Create your vault key',
      config: CreateKeysConfig(
        // One entry in each list: the user chose a key type, so nothing else
        // may be created in its place. (An app that just wants the best key
        // a device has lists several, in order of preference.)
        keyTypes: [
          choice == VaultKeyChoice.rsa ? KeyType.rsa2048 : KeyType.ecdsaP256,
        ],
        // A vault key has to decrypt. X-Wing is a second key beside the
        // signing key, which then only signs (here: the key binding sent
        // with the registration); it is the same on every platform and is
        // created without a prompt. Classical decryption on Android makes
        // an EC key hybrid (hardware signing key + a software EC decryption
        // key wrapped by a biometric-bound AES key) and gives an RSA key the
        // OAEP decrypt purpose; iOS/macOS RSA and P-256 keys always decrypt.
        decryptionAlgorithms: [
          xWing ? DecryptionAlgorithm.xWing : DecryptionAlgorithm.classical,
        ],
        // A new fingerprint or face permanently disables the key: items
        // sealed to it become unreadable (crypto-shredding).
        setInvalidatedByBiometricEnrollment: true,
        useDeviceCredentials: useDeviceCredentials,
        failIfExists: true,
        // Android prompt texts. Hybrid EC creation prompts once, to wrap the
        // decryption key.
        promptSubtitle: 'Secure Vault',
        promptDescription:
            'Confirm to bind the new vault key to your biometrics.',
        cancelButtonText: 'Not now',
      ),
    );
  }

  /// `getKeyInfo` for the vault key.
  Future<KeyInfo> keyInfo({
    KeyFormat format = KeyFormat.base64,
    bool checkValidity = false,
  }) =>
      api.getKeyInfo(
          keyAlias: alias, keyFormat: format, checkValidity: checkValidity);

  /// `getKeyInfo(checkValidity: true)`: missing, invalidated or healthy.
  Future<KeyHealth> probe() => probeKey(api, alias: alias);

  /// `biometricKeyExists(checkValidity: true)`.
  Future<bool> existsAndValid() =>
      api.biometricKeyExists(keyAlias: alias, checkValidity: true);

  /// `deleteKeys` for the vault alias only.
  Future<bool> delete() => api.deleteKeys(keyAlias: alias);

  /// Resolves how to seal items for [key] on this platform.
  EncryptionScheme resolveScheme(KeyMaterial key) => EncryptionTarget.resolve(
        platform: platform,
        keyType: key.keyType,
        publicKey: key.publicKey,
        decryptingPublicKey: key.decryptingPublicKey,
        decryptionAlgorithm: key.decryptionAlgorithm,
        isHybridMode: key.isHybridMode,
        hpkeInfo: vaultHpkeInfo,
      );

  /// Signs the key-binding [statement] with the vault's signing key
  /// (prompts): how the device vouches for its X-Wing decryption key at
  /// registration. See `vaultKeyBindingStatement`.
  Future<SignatureResult> signKeyBinding(
    String statement, {
    required bool allowDeviceCredentials,
  }) =>
      api.createSignature(
        payload: statement,
        keyAlias: alias,
        promptMessage: 'Confirm your new vault key',
        config: CreateSignatureConfig(
          promptSubtitle: 'Secure Vault',
          promptDescription:
              'Signs a statement that binds the post-quantum decryption key '
              'to this device, so the server only seals to a key you '
              'confirmed.',
          cancelButtonText: 'Not now',
          allowDeviceCredentials: allowDeviceCredentials,
        ),
      );

  /// Key material from a `createKeys` result.
  static KeyMaterial materialFromCreation(KeyCreationResult r) => KeyMaterial(
        keyType: r.keyType?.name,
        publicKey: r.publicKey,
        decryptingPublicKey: r.decryptingPublicKey,
        decryptionAlgorithm: r.decryptionAlgorithm?.name,
        isHybridMode: r.isHybridMode,
      );

  /// Key material from a `getKeyInfo` result.
  static KeyMaterial materialFromInfo(KeyInfo i) => KeyMaterial(
        keyType: i.keyType?.name,
        publicKey: i.publicKey,
        decryptingPublicKey: i.decryptingPublicKey,
        decryptionAlgorithm: i.decryptionAlgorithm?.name,
        isHybridMode: i.isHybridMode,
      );

  /// What [choice] creates on [platform], before any key exists.
  static String expectedSchemeSummary(
    DevicePlatform platform,
    VaultKeyChoice choice,
  ) {
    if (choice == VaultKeyChoice.xWing && platform.supportsXWingSummary) {
      return 'A post-quantum decryption key (X-Wing: ML-KEM-768 + X25519) '
          'beside a ${platform == DevicePlatform.android ? 'hardware' : 'Secure Enclave'} '
          'P-256 signing key. Items are sealed with HPKE to '
          'decryptingPublicKey, any length in one payload, and stay '
          'confidential even if a quantum computer later breaks RSA and '
          'elliptic curves. The X-Wing key is a software key: its seed is '
          'sealed by ${platform == DevicePlatform.android ? 'a biometric-bound keystore key' : 'the keychain behind the same biometric check'} '
          'and is in app memory only while an item is opened. Creating it '
          'shows one prompt: the signing key signs a statement binding the '
          'two keys for the server.';
    }
    switch (platform) {
      case DevicePlatform.android:
        return choice == VaultKeyChoice.ec
            ? 'Hybrid mode: a hardware EC P-256 signing key plus a software '
                'EC P-256 decryption key that is wrapped by a biometric-bound '
                'AES key in the Android keystore. Items are sealed with ECIES '
                'to decryptingPublicKey. Creating it shows one prompt (to '
                'wrap the decryption key).'
            : 'A hardware RSA-2048 keystore key with decryption enabled. '
                'Items are sealed with RSA-OAEP (SHA-256, MGF1-SHA-1) to '
                'publicKey: at most 190 bytes each, so longer items use an '
                'envelope.';
      case DevicePlatform.ios:
      case DevicePlatform.macos:
        return choice == VaultKeyChoice.ec
            ? 'One Secure Enclave P-256 key that signs and decrypts. Items are '
                "sealed with Apple's ECIES (X9.63-SHA256, AES-GCM) to "
                'publicKey. It decrypts whether asked to or not.'
            : 'An RSA-2048 key stored wrapped by a Secure Enclave key; it '
                'signs and decrypts. Items are sealed with RSA-OAEP (SHA-256, '
                'MGF1-SHA-256) to publicKey: at most 190 bytes each, so longer '
                'items use an envelope.';
      case DevicePlatform.windows:
        return 'Windows Hello keys cannot decrypt: decrypt() returns '
            'notAvailable, so there is nothing to seal to.';
      case DevicePlatform.other:
        return 'The plugin does not support this platform.';
    }
  }
}

extension on DevicePlatform {
  /// The platforms where an X-Wing vault key can exist.
  bool get supportsXWingSummary => this == DevicePlatform.android || isApple;
}
