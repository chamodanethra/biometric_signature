import 'dart:convert';
import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature_platform_interface.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'package:pointycastle/api.dart' show SecureRandom;

import '../crypto/ecies.dart';
import '../crypto/hpke.dart';
import '../crypto/ml_dsa.dart';
import '../crypto/oaep.dart';
import '../crypto/public_key.dart';
import '../crypto/software_keys.dart';
import '../encoding/bytes.dart';
import '../encoding/der.dart';
import '../encoding/pem.dart';
import '../platform/biometric_availability.dart';
import '../platform/device_platform.dart';
import 'rsa_test_keys.dart';
import 'synthetic_attestation.dart';

/// The longest HPKE `info` value the plugin's `decrypt` accepts.
const int _maxHpkeInfoBytes = 65535;

/// Operations whose result can be scripted with
/// [SoftwareBiometricPlatform.enqueueResult].
enum FakeOperation {
  /// `createKeys`.
  createKeys,

  /// `createSignature` and `createSignatureFromBytes`.
  sign,

  /// `decrypt`.
  decrypt,

  /// `simplePrompt`.
  simplePrompt,
}

/// What the fake returns for `attestationChallenge` on Android when no
/// [SoftwareBiometricPlatform.cannedAttestationChain] is set.
enum FakeAttestationMode {
  /// A structurally real chain signed by [SyntheticAttestation]'s root
  /// (trust it explicitly in tests).
  synthetic,

  /// `notSupported`, like a keystore that cannot attest. As on a device,
  /// an existing key under the alias has already been deleted by then.
  notSupported,

  /// `notAvailable`, like a keystore whose attestation keys are not
  /// provisioned yet.
  transientFailure,
}

/// A call the fake received.
class FakeCall {
  /// Creates a record.
  const FakeCall(this.method, {this.keyAlias, this.arguments = const {}});

  /// Platform-interface method name, e.g. `createKeys`.
  final String method;

  /// Alias passed (`null` = default).
  final String? keyAlias;

  /// Other arguments (configs, formats, prompt message).
  final Map<String, Object?> arguments;

  @override
  String toString() => 'FakeCall($method, alias: $keyAlias)';
}

/// A key held by the fake. Exposes private material for assertions.
class FakeKey {
  FakeKey._({
    required this.alias,
    required this.keyType,
    required this.requireAuthentication,
    required this.useDeviceCredentials,
    required this.invalidatedByEnrollment,
    required this.decryptsClassically,
    this.unlockedDeviceRequired = false,
    this.ecKey,
    this.rsaKey,
    this.mlDsaKey,
    this.decryptingKey,
    this.xWingKey,
    this.attestationChain,
  });

  /// Alias (`null` = default).
  final String? alias;

  /// The type the key was created as: the first entry of
  /// `CreateKeysConfig.keyTypes` the simulated device could create.
  final KeyType keyType;

  /// Whether the signing key is an RSA key (2048 or 3072 bits).
  bool get isRsa => rsaKey != null;

  /// Whether the signing key is an ML-DSA key.
  bool get isMlDsa => mlDsaKey != null;

  /// `requireAuthentication` at creation (silent key when `false`).
  final bool requireAuthentication;

  /// `useDeviceCredentials` at creation.
  final bool useDeviceCredentials;

  /// `setInvalidatedByBiometricEnrollment` at creation.
  final bool invalidatedByEnrollment;

  /// `unlockedDeviceRequired` at creation.
  final bool unlockedDeviceRequired;

  /// Simulates a pre-v11.1.0 key that only supports legacy RSAES-PKCS1-v1_5
  /// decryption (for testing `DecryptConfig.allowLegacyRsaPkcs1`).
  bool legacyRsaPkcs1Only = false;

  /// Whether the signing key decrypts RSA-OAEP or ECIES payloads, itself or
  /// through [decryptingKey]: when asked to at creation on Android, always
  /// for RSA and P-256 keys on iOS and macOS, and never beside an X-Wing key.
  final bool decryptsClassically;

  /// EC signing key (and Apple decryption key).
  final SoftwareEcKeyPair? ecKey;

  /// RSA key (signs and, where enabled, decrypts).
  final SoftwareRsaKeyPair? rsaKey;

  /// ML-DSA signing key.
  final SoftwareMlDsaKeyPair? mlDsaKey;

  /// Android hybrid-mode decryption key.
  final SoftwareEcKeyPair? decryptingKey;

  /// X-Wing decryption key (`DecryptionAlgorithm.xWing`). An alias that has
  /// one decrypts HPKE payloads for it and nothing else.
  final SoftwareXWingKeyPair? xWingKey;

  /// Attestation chain returned at creation (Android only).
  final List<Uint8List>? attestationChain;

  /// Whether the key was invalidated by a (simulated) enrollment change.
  bool invalidated = false;

  /// The signing key's public key.
  ParsedPublicKey get signingPublicKey =>
      rsaKey?.publicKey ?? ecKey?.publicKey ?? mlDsaKey!.publicKey;

  /// SPKI DER of the signing key.
  Uint8List get signingSpki => signingPublicKey.spki;

  /// The signing key's algorithm as its public key names it: `RSA`, `EC`,
  /// `ML-DSA-65` or `ML-DSA-87`.
  String get algorithm => signingPublicKey.algorithm;

  /// The signing key's size in bits.
  int get keySize => signingPublicKey.keySizeBits;

  /// The `decryptionAlgorithm` the plugin reports: what the alias decrypts
  /// with, or `null` if it can't decrypt.
  DecryptionAlgorithm? get decryptionAlgorithm => xWingKey != null
      ? DecryptionAlgorithm.xWing
      : decryptsClassically
          ? DecryptionAlgorithm.classical
          : null;
}

/// A software implementation of [BiometricSignaturePlatform] with real
/// cryptography, for tests and demos without a device.
///
/// **Demo/test only — not PCI-compliant:** stores software private keys and
/// call logs unredacted in memory with no secure hardware or authentication
/// enforcement. Never install or ship this fake in production apps.
///
/// It mirrors each platform's observable behaviour (algorithms, hybrid
/// mode, formats, error codes) but has no secure hardware and never
/// prompts. Install it with
/// `BiometricSignaturePlatform.instance = SoftwareBiometricPlatform(...)`.
///
/// Simplifications: RSA keys come from a small pool of pre-generated keys
/// (so two RSA aliases may share a key), enrollment invalidation is
/// approximated (see [simulateBiometricEnrollmentChange]), and without
/// `keyTypes` it creates an ECDSA P-256 key where the plugin creates RSA-2048
/// (except on Windows, which only has RSA-2048).
class SoftwareBiometricPlatform extends BiometricSignaturePlatform {
  /// Creates the fake.
  SoftwareBiometricPlatform({
    this.simulatedPlatform = DevicePlatform.android,
    this.authenticationTypeToReport = AuthenticationType.biometric,
    this.deviceLockSet = true,
    BiometricAvailability? availability,
    this.cannedAttestationChain,
    this.attestationMode = FakeAttestationMode.synthetic,
    SyntheticAttestation? syntheticAttestation,
    this.attestedPackageName = 'com.example.app',
    this.operationDelay = Duration.zero,
    this.random,
    this.androidSecurityLevel = KeySecurityLevel.trustedEnvironment,
    this.mlDsaSupported = true,
    this.xWingSupported = true,
  })  : availability = availability ??
            BiometricAvailability(
              canAuthenticate: true,
              hasEnrolledBiometrics: true,
              availableBiometrics: [
                simulatedPlatform == DevicePlatform.ios
                    ? BiometricType.face
                    : BiometricType.fingerprint,
              ],
            ),
        syntheticAttestation = syntheticAttestation ?? SyntheticAttestation();

  /// Which platform's behaviour to mirror.
  DevicePlatform simulatedPlatform;

  /// `authenticationType` reported for operations that "prompt".
  AuthenticationType authenticationTypeToReport;

  /// Returned by `isDeviceLockSet`; `false` makes authenticated key
  /// creation fail with `passcodeNotSet`.
  bool deviceLockSet;

  /// Returned by `biometricAuthAvailable`. Without usable biometrics, creating
  /// a key that needs them fails and keeps the existing one.
  BiometricAvailability availability;

  /// Returned as the attestation chain on Android when set (its leaf will
  /// not match the generated key).
  List<Uint8List>? cannedAttestationChain;

  /// Attestation behaviour when [cannedAttestationChain] is `null`.
  FakeAttestationMode attestationMode;

  /// Signs synthetic attestation chains.
  final SyntheticAttestation syntheticAttestation;

  /// Package name put in synthetic attestations.
  String attestedPackageName;

  /// Artificial delay before each operation.
  Duration operationDelay;

  /// Randomness for key generation and signing (defaults to secure).
  final SecureRandom? random;

  /// `securityLevel` reported for Android keys. A StrongBox level only
  /// applies to RSA-2048 and P-256 keys, the only ones StrongBox holds: the
  /// other types report `trustedEnvironment` then. Apple platforms report
  /// `secureEnclave` for EC and ML-DSA keys and `software` for RSA keys,
  /// Windows `null`.
  KeySecurityLevel? androidSecurityLevel;

  /// Whether the simulated Android, iOS or macOS device can create ML-DSA
  /// keys: Android 17 with a KeyMint 5 TEE, or iOS 26 / macOS 26. Set it to
  /// `false` to mirror an older device.
  bool mlDsaSupported;

  /// Whether the simulated Android, iOS or macOS device can create X-Wing
  /// decryption keys. Set it to `false` to mirror an app built without the
  /// plugin's native library, or a device where its self-test fails.
  bool xWingSupported;

  /// Whether the simulated Android device supports `unlockedDeviceRequired`
  /// (API 28+). Set to `false` to mirror API 24–27 devices.
  bool androidSupportsUnlockedDeviceRequired = true;

  /// Whether the simulated Android device can only create keys with
  /// `unlockedDeviceRequired` while it has a screen lock ([deviceLockSet]).
  /// Set to `true` to mirror Android 12 to 14.
  bool androidUnlockedDeviceRequiredNeedsLock = false;

  /// Simulate unavailable key inventory and bulk deletion.
  bool storeUnavailable = false;

  /// Simulate changes between a successful preflight and the signing result.
  void Function()? onSign;

  /// Report incomplete bulk deletion, leaving the keys for a retry.
  bool deleteAllFails = false;

  /// The strength of the last `biometricAuthAvailable` check.
  BiometricStrength? lastBiometricStrength;

  /// Every call received, oldest first.
  final List<FakeCall> calls = [];

  final Map<String, FakeKey> _keys = {};
  final Map<FakeOperation, List<(BiometricError, String?, {bool attestation})>>
      _scripted = {};
  static List<SoftwareRsaKeyPair>? _rsaPool;
  static int _rsaNext = 0;
  static List<SoftwareRsaKeyPair>? _rsa3072Pool;
  static int _rsa3072Next = 0;

  /// SPKI SHA-256 of the synthetic attestation root: pass it in
  /// `trustedRootSpkiSha256` to make synthetic chains verify.
  String get syntheticRootSpkiSha256 => syntheticAttestation.rootSpkiSha256;

  /// Makes the next [operation] return [code] (FIFO per operation).
  ///
  /// [attestation] is for `createKeys`: the key could not be attested, so
  /// `attestationErrorCode` and `attestationError` are set as well.
  void enqueueResult(FakeOperation operation, BiometricError code,
      {String? message, bool attestation = false}) {
    (_scripted[operation] ??= [])
        .add((code, message, attestation: attestation));
  }

  /// The key under [alias], if any.
  FakeKey? keyFor(String? alias) => _keys[_k(alias)];

  /// Aliases with keys (`null` for the default alias).
  List<String?> get aliases =>
      [for (final k in _keys.keys) k.isEmpty ? null : k];

  /// Invalidates the key under [alias] unconditionally: later sign and
  /// decrypt return `keyInvalidated`, `getKeyInfo(checkValidity: true)`
  /// reports `isValid: false`. Returns whether a key existed.
  bool invalidate({String? alias}) {
    final key = _keys[_k(alias)];
    key?.invalidated = true;
    return key != null;
  }

  /// Simulates enrolling a new fingerprint or face: invalidates keys that
  /// require authentication and were created with
  /// `setInvalidatedByBiometricEnrollment` (default `true`). Keys accepting
  /// a device credential survive on iOS, macOS and the Android 11+ model
  /// simulated here. Windows keys are unaffected.
  void simulateBiometricEnrollmentChange() {
    if (simulatedPlatform == DevicePlatform.windows) return;
    for (final key in _keys.values) {
      if (!key.requireAuthentication || !key.invalidatedByEnrollment) continue;
      if (key.useDeviceCredentials) continue;
      key.invalidated = true;
    }
  }

  static String _k(String? alias) => alias ?? '';

  (BiometricError, String?, {bool attestation})? _nextScripted(
      FakeOperation op) {
    final queue = _scripted[op];
    if (queue == null || queue.isEmpty) return null;
    return queue.removeAt(0);
  }

  Future<void> _delay() async {
    if (operationDelay > Duration.zero) {
      await Future<void>.delayed(operationDelay);
    }
  }

  static SoftwareRsaKeyPair _nextRsaKey() {
    final pool = _rsaPool ??= [
      for (final k in rsaTestKeysPkcs1)
        SoftwareRsaKeyPair.fromPkcs1Der(base64.decode(k)),
    ];
    return pool[_rsaNext++ % pool.length];
  }

  static SoftwareRsaKeyPair _nextRsa3072Key() {
    final pool = _rsa3072Pool ??= [
      for (final k in rsa3072TestKeysPkcs1)
        SoftwareRsaKeyPair.fromPkcs1Der(base64.decode(k)),
    ];
    return pool[_rsa3072Next++ % pool.length];
  }

  /// Whether the simulated platform creates keys of [type], as
  /// `supportedKeyTypes` reports it.
  bool supportsKeyType(KeyType type) => switch (simulatedPlatform) {
        DevicePlatform.android => switch (type) {
            KeyType.mlDsa65 || KeyType.mlDsa87 => mlDsaSupported,
            _ => true,
          },
        // The Secure Enclave only holds P-256 (and, from iOS 26, ML-DSA)
        // keys; RSA keys are software keys it wraps.
        DevicePlatform.ios || DevicePlatform.macos => switch (type) {
            KeyType.ecdsaP384 => false,
            KeyType.mlDsa65 || KeyType.mlDsa87 => mlDsaSupported,
            _ => true,
          },
        // Windows Hello only creates RSA-2048 keys.
        DevicePlatform.windows => type == KeyType.rsa2048,
        DevicePlatform.other => false,
      };

  /// Whether a key of [type] can decrypt: RSA keys do it themselves, a
  /// P-256 key through ECIES. P-384 and ML-DSA keys only sign.
  static bool _canDecrypt(KeyType type) => switch (type) {
        KeyType.rsa2048 || KeyType.ecdsaP256 || KeyType.rsa3072 => true,
        _ => false,
      };

  String _formatKey(Uint8List spki, KeyFormat format) => switch (format) {
        KeyFormat.base64 || KeyFormat.raw => base64.encode(spki),
        KeyFormat.pem => spkiToPem(spki),
        KeyFormat.hex => toHex(spki),
      };

  /// What `publicKeyBytes` holds on each platform: SPKI DER on Android and
  /// Windows, the bare key on Apple (04||X||Y for EC, PKCS#1 RSAPublicKey
  /// for RSA, the raw key for ML-DSA).
  Uint8List _publicKeyBytes(FakeKey key) {
    if (!simulatedPlatform.isApple) return key.signingSpki;
    if (key.isRsa) {
      return DerEncoder.sequence([
        DerEncoder.integer(key.rsaKey!.modulus),
        DerEncoder.integer(key.rsaKey!.publicExponent),
      ]);
    }
    if (key.isMlDsa) return key.mlDsaKey!.publicKey.rawKey;
    return key.ecKey!.publicKey.uncompressedPoint;
  }

  KeySecurityLevel? _securityLevelFor(FakeKey key) =>
      switch (simulatedPlatform) {
        DevicePlatform.android =>
          androidSecurityLevel == KeySecurityLevel.strongBox &&
                  key.keyType != KeyType.rsa2048 &&
                  key.keyType != KeyType.ecdsaP256
              ? KeySecurityLevel.trustedEnvironment
              : androidSecurityLevel,
        DevicePlatform.ios || DevicePlatform.macos => key.isRsa
            ? KeySecurityLevel.software
            : KeySecurityLevel.secureEnclave,
        DevicePlatform.windows || DevicePlatform.other => null,
      };

  AuthenticationType _authTypeFor(FakeKey key) {
    if (simulatedPlatform == DevicePlatform.windows) {
      return AuthenticationType.unknown;
    }
    return key.requireAuthentication
        ? authenticationTypeToReport
        : AuthenticationType.unknown;
  }

  @override
  Future<BiometricAvailability> biometricAuthAvailable() async {
    calls.add(const FakeCall('biometricAuthAvailable'));
    return availability;
  }

  /// Records [biometricStrength] in [lastBiometricStrength], then answers
  /// like [biometricAuthAvailable], whatever the strength.
  @override
  Future<BiometricAvailability> biometricAuthAvailableWithStrength(
    BiometricStrength biometricStrength,
  ) {
    lastBiometricStrength = biometricStrength;
    return biometricAuthAvailable();
  }

  @override
  Future<bool> isDeviceLockSet() async {
    calls.add(const FakeCall('isDeviceLockSet'));
    return deviceLockSet;
  }

  @override
  Future<Set<KeyType>> supportedKeyTypes(Set<KeyType>? typesToCheck) async {
    calls.add(FakeCall('supportedKeyTypes',
        arguments: {'typesToCheck': typesToCheck}));
    return {
      for (final type in typesToCheck ?? KeyType.values)
        if (supportsKeyType(type)) type,
    };
  }

  /// Whether the simulated platform creates keys that decrypt with
  /// [algorithm], as `supportedDecryptionAlgorithms` reports it.
  bool supportsDecryptionAlgorithm(DecryptionAlgorithm algorithm) =>
      switch (simulatedPlatform) {
        DevicePlatform.android ||
        DevicePlatform.ios ||
        DevicePlatform.macos =>
          switch (algorithm) {
            DecryptionAlgorithm.classical => true,
            DecryptionAlgorithm.xWing => xWingSupported,
          },
        // Windows Hello keys only sign.
        DevicePlatform.windows || DevicePlatform.other => false,
      };

  @override
  Future<Set<DecryptionAlgorithm>> supportedDecryptionAlgorithms(
    Set<DecryptionAlgorithm>? algorithmsToCheck,
  ) async {
    calls.add(FakeCall('supportedDecryptionAlgorithms',
        arguments: {'algorithmsToCheck': algorithmsToCheck}));
    return {
      for (final algorithm in algorithmsToCheck ?? DecryptionAlgorithm.values)
        if (supportsDecryptionAlgorithm(algorithm)) algorithm,
    };
  }

  @override
  Future<KeyCreationResult> createKeys(
    String? keyAlias,
    CreateKeysConfig? config,
    KeyFormat keyFormat,
    String? promptMessage,
  ) async {
    calls.add(FakeCall('createKeys', keyAlias: keyAlias, arguments: {
      'config': config,
      'keyFormat': keyFormat,
      'promptMessage': promptMessage,
    }));
    await _delay();
    // Like the plugin, says in the attestation fields as well when it was
    // attestation that failed.
    KeyCreationResult error(BiometricError code, String message,
            {bool attestation = false}) =>
        KeyCreationResult(
          code: code,
          error: message,
          attestationErrorCode: attestation ? code : null,
          attestationError: attestation ? message : null,
        );

    final scripted = _nextScripted(FakeOperation.createKeys);
    if (scripted != null) {
      return error(scripted.$1, scripted.$2 ?? 'Scripted ${scripted.$1.name}',
          attestation: scripted.attestation);
    }
    final platform = simulatedPlatform;
    if (platform == DevicePlatform.other) {
      return error(BiometricError.notSupported, 'Unsupported platform');
    }
    final aliasError = _validateCreateKeyAlias(keyAlias);
    if (aliasError != null) {
      return error(BiometricError.invalidInput, aliasError);
    }
    final requireHardwareBacked = config?.requireHardwareBacked ?? false;
    final unlockedDeviceRequired = config?.unlockedDeviceRequired ?? false;
    if (unlockedDeviceRequired &&
        platform == DevicePlatform.android &&
        !androidSupportsUnlockedDeviceRequired) {
      return error(
        BiometricError.notSupported,
        'unlockedDeviceRequired requires Android 9 (API 28) or newer',
      );
    }
    if (requireHardwareBacked) {
      if (platform == DevicePlatform.windows) {
        return error(
          BiometricError.notSupported,
          'Windows Hello does not expose hardware-backing guarantees',
        );
      }
      if (platform == DevicePlatform.android &&
          (androidSecurityLevel == null ||
              androidSecurityLevel == KeySecurityLevel.software)) {
        return error(
          BiometricError.notSupported,
          'Hardware-backed key storage is not available on this device',
        );
      }
    }
    final attestationMode =
        config?.attestationMode ?? AttestationMode.enforceOnChallenge;
    bool allowsFallback({required bool transient}) => switch (attestationMode) {
          AttestationMode.enforceOnChallenge => false,
          AttestationMode.enforceOnChallengeIfSupported => !transient,
          AttestationMode.preferred || AttestationMode.disabled => true,
        };
    var challenge = attestationMode == AttestationMode.disabled
        ? null
        : config?.attestationChallenge;
    (BiometricError, String)? attestationFailure;
    if (challenge != null) {
      if (challenge.isEmpty || challenge.length > 128) {
        return error(BiometricError.invalidInput,
            'attestationChallenge must be 1-128 bytes');
      }
      if (platform != DevicePlatform.android) {
        final unsupported = 'Key attestation (attestationChallenge) is not '
            'supported on ${platform.label}.';
        if (!allowsFallback(transient: false)) {
          return error(BiometricError.notSupported, unsupported,
              attestation: true);
        }
        attestationFailure = (BiometricError.notSupported, unsupported);
        challenge = null;
      }
    }
    final exists = _keys.containsKey(_k(keyAlias));
    if (config?.failIfExists == true && exists) {
      return error(BiometricError.keyAlreadyExists,
          'A key with the specified alias already exists');
    }
    // Like the plugin: the first of `keyTypes` the device supports that can
    // decrypt with one of `decryptionAlgorithms`, when any are asked for,
    // with the first algorithm that works for it. Nothing outside the lists
    // is created, and a request nothing satisfies fails before anything is
    // deleted.
    final keyTypes = config?.keyTypes ?? const [KeyType.rsa2048];
    final decryptionAlgorithms =
        config?.decryptionAlgorithms ?? const <DecryptionAlgorithm>[];
    if (keyTypes.isEmpty) {
      return error(BiometricError.invalidInput,
          'keyTypes must name at least one key type');
    }
    KeyType? selectedType;
    DecryptionAlgorithm? selectedDecryption;
    selection:
    for (final candidate in keyTypes) {
      if (!supportsKeyType(candidate)) continue;
      if (requireHardwareBacked &&
          platform.isApple &&
          (candidate == KeyType.rsa2048 || candidate == KeyType.rsa3072)) {
        continue;
      }
      if (decryptionAlgorithms.isEmpty) {
        selectedType = candidate;
        break;
      }
      for (final algorithm in decryptionAlgorithms) {
        final works = supportsDecryptionAlgorithm(algorithm) &&
            switch (algorithm) {
              // A second key, beside any signing key.
              DecryptionAlgorithm.xWing => true,
              DecryptionAlgorithm.classical => _canDecrypt(candidate),
            };
        if (works) {
          selectedType = candidate;
          selectedDecryption = algorithm;
          break selection;
        }
      }
    }
    if (selectedType == null) {
      final types = keyTypes.map((t) => t.name).join(', ');
      return error(
          BiometricError.notSupported,
          decryptionAlgorithms.isEmpty
              ? 'None of the requested key types ($types) is supported on '
                  'this device'
              : 'No requested key type ($types) is supported on this device '
                  'together with a requested decryption algorithm '
                  '(${decryptionAlgorithms.map((a) => a.name).join(', ')})');
    }
    final type = selectedType;
    final xWing = selectedDecryption == DecryptionAlgorithm.xWing;
    // Whether the signing key decrypts, itself (RSA) or through a software
    // ECIES key beside it (P-256 on Android). Never with an X-Wing key.
    final enableDecryption =
        selectedDecryption == DecryptionAlgorithm.classical;

    final requireAuth = platform == DevicePlatform.windows ||
        (config?.requireAuthentication ?? true);
    if (unlockedDeviceRequired &&
        platform == DevicePlatform.android &&
        androidUnlockedDeviceRequiredNeedsLock &&
        !deviceLockSet) {
      return error(BiometricError.passcodeNotSet,
          'unlockedDeviceRequired requires a screen lock on Android 12 to 14');
    }
    if (requireAuth && !deviceLockSet) {
      return platform == DevicePlatform.windows
          ? error(BiometricError.notAvailable,
              'Windows Hello is not configured on this device')
          : error(BiometricError.passcodeNotSet, 'No screen lock configured');
    }
    final biometricOnly = requireAuth && config?.useDeviceCredentials != true;
    // Android's Keystore refuses a biometric-only key while nothing is
    // enrolled. It doesn't mind a sensor that is only unavailable for now.
    if (platform == DevicePlatform.android && biometricOnly) {
      if (availability.needsEnrollment) {
        return error(BiometricError.notEnrolled, 'No biometrics enrolled');
      }
      if (availability.reason == 'BIOMETRIC_ERROR_NO_HARDWARE') {
        return error(BiometricError.notAvailable, 'Biometrics unavailable');
      }
    }
    // iOS and macOS bind such a key to the enrolled biometrics, which they can
    // only read while biometrics are available.
    final bindsEnrollment = platform.isApple &&
        biometricOnly &&
        config?.setInvalidatedByBiometricEnrollment != false;
    if ((config?.enforceBiometric == true || bindsEnrollment) &&
        platform != DevicePlatform.windows) {
      if (availability.needsEnrollment) {
        return error(BiometricError.notEnrolled, 'No biometrics enrolled');
      }
      if (availability.canAuthenticate == false) {
        return error(BiometricError.notAvailable, 'Biometrics unavailable');
      }
    }

    // Like the plugin, creation replaces any existing key under the alias.
    _keys.remove(_k(keyAlias));

    final rsaKey = switch (type) {
      KeyType.rsa2048 => _nextRsaKey(),
      KeyType.rsa3072 => _nextRsa3072Key(),
      _ => null,
    };
    final ecKey = switch (type) {
      KeyType.ecdsaP256 => SoftwareEcKeyPair.generate(random: random),
      KeyType.ecdsaP384 =>
        SoftwareEcKeyPair.generate(curve: EcCurve.p384, random: random),
      _ => null,
    };
    final mlDsaKey = switch (type) {
      KeyType.mlDsa65 => SoftwareMlDsaKeyPair.generate(random: random),
      KeyType.mlDsa87 => SoftwareMlDsaKeyPair.generate(
          parameterSet: MlDsaParameterSet.mlDsa87, random: random),
      _ => null,
    };
    // Android hybrid mode: a P-256 signing key with a separate ECIES key.
    final decryptingKey = platform == DevicePlatform.android &&
            type == KeyType.ecdsaP256 &&
            enableDecryption
        ? SoftwareEcKeyPair.generate(random: random)
        : null;
    final xWingKey =
        xWing ? SoftwareXWingKeyPair.generate(random: random) : null;
    final signingSpki = (rsaKey?.spki ?? ecKey?.spki ?? mlDsaKey?.spki)!;

    List<Uint8List>? chain;
    if (challenge != null) {
      chain = cannedAttestationChain;
      final failure = chain != null
          ? null
          : switch (this.attestationMode) {
              FakeAttestationMode.synthetic => null,
              FakeAttestationMode.notSupported => (
                  BiometricError.notSupported,
                  'This keystore cannot attest keys',
                ),
              FakeAttestationMode.transientFailure => (
                  BiometricError.notAvailable,
                  'Key attestation is temporarily unavailable, retry later',
                ),
            };
      if (failure != null) {
        if (!allowsFallback(
            transient: failure.$1 == BiometricError.notAvailable)) {
          return error(failure.$1, failure.$2, attestation: true);
        }
        attestationFailure = failure;
      } else {
        chain ??= syntheticAttestation.chainFor(
          attestedSpki: signingSpki,
          challenge: challenge,
          properties: SyntheticKeyProperties(
            noAuthRequired: !requireAuth,
            userAuthType: (config?.useDeviceCredentials ?? false) ? 3 : 2,
            packageName: attestedPackageName,
          ),
        );
      }
    }

    final key = FakeKey._(
      alias: keyAlias,
      keyType: type,
      requireAuthentication: requireAuth,
      useDeviceCredentials: config?.useDeviceCredentials ?? false,
      invalidatedByEnrollment:
          config?.setInvalidatedByBiometricEnrollment ?? true,
      unlockedDeviceRequired: unlockedDeviceRequired,
      decryptsClassically:
          !xWing && (enableDecryption || platform.isApple) && _canDecrypt(type),
      ecKey: ecKey,
      rsaKey: rsaKey,
      mlDsaKey: mlDsaKey,
      decryptingKey: decryptingKey,
      xWingKey: xWingKey,
      attestationChain: chain,
    );
    _keys[_k(keyAlias)] = key;
    // Either way, a second key next to the signing key.
    final secondSpki = xWingKey?.spki ?? decryptingKey?.spki;

    final prompted =
        platform == DevicePlatform.windows || config?.enforceBiometric == true;
    return KeyCreationResult(
      publicKey: _formatKey(signingSpki, keyFormat),
      publicKeyBytes: _publicKeyBytes(key),
      code: BiometricError.success,
      keyType: key.keyType,
      decryptingPublicKey:
          secondSpki == null ? null : _formatKey(secondSpki, keyFormat),
      decryptionAlgorithm: key.decryptionAlgorithm,
      isHybridMode: secondSpki != null,
      authenticationType: prompted ? _authTypeFor(key) : null,
      attestationCertificateChain: chain,
      attestationErrorCode: attestationFailure?.$1,
      attestationError: attestationFailure?.$2,
      securityLevel: _securityLevelFor(key),
    );
  }

  @override
  Future<SignatureResult> createSignature(
    String payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat,
    KeyFormat keyFormat,
    String? promptMessage,
  ) {
    calls.add(FakeCall('createSignature', keyAlias: keyAlias, arguments: {
      'payload': payload,
      'config': config,
      'signatureFormat': signatureFormat,
      'keyFormat': keyFormat,
      'promptMessage': promptMessage,
    }));
    // Android rejects a blank string (Kotlin isBlank); iOS, macOS and
    // Windows reject only an empty one, which _sign covers.
    return _sign(Uint8List.fromList(utf8.encode(payload)), keyAlias,
        signatureFormat, keyFormat,
        rejectAsBlank: simulatedPlatform == DevicePlatform.android &&
            payload.trim().isEmpty);
  }

  @override
  Future<SignatureResult> createSignatureFromBytes(
    Uint8List payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat,
    KeyFormat keyFormat,
    String? promptMessage,
  ) {
    calls.add(
        FakeCall('createSignatureFromBytes', keyAlias: keyAlias, arguments: {
      'payload': payload,
      'config': config,
      'signatureFormat': signatureFormat,
      'keyFormat': keyFormat,
      'promptMessage': promptMessage,
    }));
    return _sign(payload, keyAlias, signatureFormat, keyFormat);
  }

  Future<SignatureResult> _sign(
    Uint8List message,
    String? keyAlias,
    SignatureFormat signatureFormat,
    KeyFormat keyFormat, {
    bool rejectAsBlank = false,
  }) async {
    await _delay();
    SignatureResult error(BiometricError code, String message) =>
        SignatureResult(code: code, error: message);
    onSign?.call();
    final scripted = _nextScripted(FakeOperation.sign);
    if (scripted != null) {
      return error(scripted.$1, scripted.$2 ?? 'Scripted ${scripted.$1.name}');
    }
    if (message.isEmpty || rejectAsBlank) {
      return error(BiometricError.invalidInput, 'Payload is required');
    }
    final key = _keys[_k(keyAlias)];
    if (key == null) {
      return error(BiometricError.keyNotFound, 'Signing key not found');
    }
    if (key.invalidated) {
      return error(
          BiometricError.keyInvalidated, 'Biometric key has been invalidated');
    }
    // As the plugin signs: RSA PKCS#1 v1.5 with SHA-256, ECDSA with SHA-256
    // (P-256) or SHA-384 (P-384), pure ML-DSA with an empty context.
    final signature = key.rsaKey?.sign(message) ??
        key.ecKey?.sign(message, random: random) ??
        key.mlDsaKey!.sign(message, random: random);
    return SignatureResult(
      signature: signatureFormat == SignatureFormat.hex
          ? toHex(signature)
          : base64.encode(signature),
      signatureBytes: signature,
      publicKey: _formatKey(key.signingSpki, keyFormat),
      code: BiometricError.success,
      keyType: key.keyType,
      authenticationType: _authTypeFor(key),
    );
  }

  @override
  Future<DecryptResult> decrypt(
    String payload,
    String? keyAlias,
    PayloadFormat payloadFormat,
    DecryptConfig? config,
    String? promptMessage,
  ) async {
    calls.add(FakeCall('decrypt', keyAlias: keyAlias, arguments: {
      'payload': payload,
      'payloadFormat': payloadFormat,
      'config': config,
      'promptMessage': promptMessage,
    }));
    return _decrypt(keyAlias,
        asText: true,
        info: config?.info,
        allowLegacyRsaPkcs1: config?.allowLegacyRsaPkcs1, decodePayload: () {
      if (payload.trim().isEmpty) return (null, 'Payload is required');
      // Like the plugin, decode before touching the key, so malformed input,
      // or input that decodes to nothing, is invalidInput before any prompt.
      if (payloadFormat == PayloadFormat.hex && !isHexString(payload)) {
        return (null, 'Invalid payload');
      }
      try {
        final data = payloadFormat == PayloadFormat.hex
            ? fromHex(payload)
            : _decodeBase64(payload);
        return data.isEmpty ? (null, 'Invalid payload') : (data, null);
      } on FormatException {
        return (null, 'Invalid payload');
      }
    });
  }

  @override
  Future<DecryptResult> decryptBytes(
    Uint8List payload,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  ) async {
    calls.add(FakeCall('decryptBytes', keyAlias: keyAlias, arguments: {
      'payload': payload,
      'config': config,
      'promptMessage': promptMessage,
    }));
    return _decrypt(
      keyAlias,
      asText: false,
      info: config?.info,
      allowLegacyRsaPkcs1: config?.allowLegacyRsaPkcs1,
      decodePayload: () => payload.isEmpty
          ? (null, 'Payload is required')
          : (Uint8List.fromList(payload), null),
    );
  }

  /// What `decrypt` and `decryptBytes` share. [decodePayload] returns the
  /// ciphertext, or why the payload is invalid; [asText] says whether the
  /// plaintext is returned as text (and must then be UTF-8) or as bytes.
  Future<DecryptResult> _decrypt(
    String? keyAlias, {
    required bool asText,
    required Uint8List? info,
    required bool? allowLegacyRsaPkcs1,
    required (Uint8List?, String?) Function() decodePayload,
  }) async {
    await _delay();
    DecryptResult error(BiometricError code, String message) =>
        DecryptResult(code: code, error: message);
    final platform = simulatedPlatform;
    if (platform == DevicePlatform.windows ||
        platform == DevicePlatform.other) {
      return error(BiometricError.notAvailable,
          'Decryption is not supported on ${platform.label}.');
    }
    final scripted = _nextScripted(FakeOperation.decrypt);
    if (scripted != null) {
      return error(scripted.$1, scripted.$2 ?? 'Scripted ${scripted.$1.name}');
    }
    final (data, problem) = decodePayload();
    if (data == null) {
      return error(BiometricError.invalidInput, problem ?? 'Invalid payload');
    }
    if (info != null && info.length > _maxHpkeInfoBytes) {
      return error(BiometricError.invalidInput,
          'info must be at most $_maxHpkeInfoBytes bytes');
    }
    final key = _keys[_k(keyAlias)];
    if (key == null) {
      return error(BiometricError.keyNotFound, 'Keys not found');
    }
    // An X-Wing key is the alias's decryption key, whatever signs for it,
    // and its only one.
    final xWingKey = key.xWingKey;
    if (xWingKey != null) {
      // Like the plugin: too short to be an HPKE payload is settled before
      // the prompt, a payload that doesn't open after it. Both are the
      // caller's input, not the key's fault.
      if (data.length < HpkeXWing.minimumPayloadLength) {
        return error(
            BiometricError.invalidInput,
            'Invalid X-Wing payload: too short (${data.length} bytes, at '
            'least ${HpkeXWing.minimumPayloadLength})');
      }
      if (key.invalidated) {
        return error(BiometricError.keyInvalidated,
            'Biometric key has been invalidated');
      }
      final Uint8List opened;
      try {
        opened = xWingKey.open(data, info: info);
      } on HpkeOpenException catch (e) {
        return error(BiometricError.invalidInput, e.message);
      }
      if (!asText) {
        return DecryptResult(
          // Read-only, like every reply from the engine.
          decryptedBytes: opened.asUnmodifiableView(),
          code: BiometricError.success,
          authenticationType: _authTypeFor(key),
        );
      }
      // HPKE plaintexts are bytes; `decrypt` returns text.
      final String text;
      try {
        text = utf8.decode(opened);
      } on FormatException {
        return error(BiometricError.invalidInput,
            'The decrypted data is not valid UTF-8 text: use decryptBytes');
      }
      return DecryptResult(
        decryptedData: text,
        code: BiometricError.success,
        authenticationType: _authTypeFor(key),
      );
    }
    if (key.isMlDsa) {
      return error(BiometricError.notSupported, 'ML-DSA keys can only sign');
    }
    if (key.invalidated) {
      return error(
          BiometricError.keyInvalidated, 'Biometric key has been invalidated');
    }
    // `info` is an HPKE input: RSA-OAEP and ECIES have nothing to bind it to.
    if (info != null && info.isNotEmpty) {
      return error(BiometricError.invalidInput,
          'info is only supported for X-Wing keys');
    }
    // Also like the plugin: after the key checks but before the prompt, reject
    // input too short to be ECIES (65-byte ephemeral key + 16-byte tag).
    final usesEcies = platform == DevicePlatform.android
        ? key.decryptingKey != null
        : !key.isRsa;
    if (usesEcies && (data.length < 65 + 16 || data[0] != 0x04)) {
      return error(BiometricError.invalidInput, 'Invalid payload');
    }
    if (key.isRsa && key.legacyRsaPkcs1Only && allowLegacyRsaPkcs1 == false) {
      return error(
        BiometricError.notSupported,
        'Legacy RSAES-PKCS1-v1_5 decryption is disabled',
      );
    }

    Uint8List plain;
    try {
      if (platform == DevicePlatform.android) {
        if (key.decryptingKey != null) {
          plain = eciesReferenceDecrypt(
              key.decryptingKey!.d, data, EciesVariant.android);
        } else if (key.isRsa) {
          if (!key.decryptsClassically) {
            return error(
                BiometricError.unknown, 'Key was not created to decrypt');
          }
          plain = rsaOaepDecrypt(
              key: key.rsaKey!,
              ciphertext: data,
              params: RsaOaepParameters.android);
        } else {
          return error(BiometricError.unknown,
              'Decryption not enabled for EC signing-only mode');
        }
      } else if (key.isRsa) {
        plain = rsaOaepDecrypt(
            key: key.rsaKey!,
            ciphertext: data,
            params: RsaOaepParameters.apple);
      } else {
        plain = eciesReferenceDecrypt(key.ecKey!.d, data, EciesVariant.apple);
      }
    } catch (e) {
      return error(BiometricError.unknown, 'Decryption Error: $e');
    }
    if (!asText) {
      return DecryptResult(
        decryptedBytes: plain.asUnmodifiableView(),
        code: BiometricError.success,
        authenticationType: _authTypeFor(key),
      );
    }
    final String text;
    try {
      text = utf8.decode(plain);
    } on FormatException {
      return error(BiometricError.unknown, 'Decryption Error: Invalid UTF-8');
    }
    return DecryptResult(
      decryptedData: text,
      code: BiometricError.success,
      authenticationType: _authTypeFor(key),
    );
  }

  @override
  Future<bool> deleteKeys(String? keyAlias) async {
    calls.add(FakeCall('deleteKeys', keyAlias: keyAlias));
    _keys.remove(_k(keyAlias));
    return true;
  }

  @override
  Future<bool> deleteAllKeys() async {
    calls.add(const FakeCall('deleteAllKeys'));
    if (storeUnavailable) throw PlatformException(code: 'notAvailable');
    if (deleteAllFails) return false;
    _keys.clear();
    return true;
  }

  @override
  Future<List<String?>> listKeyAliases() async {
    calls.add(const FakeCall('listKeyAliases'));
    if (storeUnavailable) throw PlatformException(code: 'notAvailable');
    final named = [
      for (final k in _keys.keys)
        if (k.isNotEmpty) k,
    ]..sort();
    return [if (_keys.containsKey('')) null, ...named];
  }

  @override
  Future<KeyInfo> getKeyInfo(
    String? keyAlias,
    bool checkValidity,
    KeyFormat keyFormat,
  ) async {
    calls.add(FakeCall('getKeyInfo', keyAlias: keyAlias, arguments: {
      'checkValidity': checkValidity,
      'keyFormat': keyFormat,
    }));
    final key = _keys[_k(keyAlias)];
    if (storeUnavailable) throw PlatformException(code: 'notAvailable');
    if (key == null) return KeyInfo(exists: false);
    final secondSpki = key.xWingKey?.spki ?? key.decryptingKey?.spki;
    // The effective policy each platform reports: Windows always
    // authenticates and reports nothing more. A key that accepts the device
    // credential survives enrollment changes.
    final policyApplies = key.requireAuthentication &&
        simulatedPlatform != DevicePlatform.windows;
    return KeyInfo(
      exists: true,
      isValid: checkValidity ? !key.invalidated : null,
      keyType: key.keyType,
      isHybridMode: secondSpki != null,
      publicKey: _formatKey(key.signingSpki, keyFormat),
      decryptingPublicKey:
          secondSpki == null || (key.xWingKey != null && !xWingSupported)
              ? null
              : _formatKey(secondSpki, keyFormat),
      decryptionAlgorithm: key.decryptionAlgorithm,
      attestationCertificateChain: key.attestationChain,
      securityLevel: _securityLevelFor(key),
      requiresAuthentication: key.requireAuthentication,
      unlockedDeviceRequired: key.unlockedDeviceRequired ||
          simulatedPlatform == DevicePlatform.windows ||
          (simulatedPlatform.isApple && key.requireAuthentication),
      invalidatedByBiometricEnrollment: policyApplies
          ? key.invalidatedByEnrollment && !key.useDeviceCredentials
          : null,
      allowsDeviceCredentials: policyApplies ? key.useDeviceCredentials : null,
    );
  }

  @override
  Future<SimplePromptResult> simplePrompt(
    String promptMessage,
    SimplePromptConfig? config,
  ) async {
    calls.add(FakeCall('simplePrompt', arguments: {
      'promptMessage': promptMessage,
      'config': config,
    }));
    await _delay();
    final scripted = _nextScripted(FakeOperation.simplePrompt);
    if (scripted != null) {
      return SimplePromptResult(
        success: false,
        code: scripted.$1,
        error: scripted.$2 ?? 'Scripted ${scripted.$1.name}',
      );
    }
    if (availability.canAuthenticate == false &&
        config?.allowDeviceCredentials != true) {
      return SimplePromptResult(
        success: false,
        code: BiometricError.notAvailable,
        error: 'Biometrics unavailable',
      );
    }
    return SimplePromptResult(
      success: true,
      code: BiometricError.success,
      authenticationType: simulatedPlatform == DevicePlatform.windows
          ? AuthenticationType.unknown
          : authenticationTypeToReport,
    );
  }
}

final RegExp _base64Payload = RegExp(r'^[A-Za-z0-9+/]*={0,2}$');
final RegExp _unsafeAliasChars = RegExp(
  r'[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]',
  unicode: true,
);

String? _validateCreateKeyAlias(String? keyAlias) {
  if (keyAlias == null) return null;
  if (keyAlias.isEmpty) {
    return 'keyAlias must not be empty; pass null for the default alias';
  }
  if (keyAlias.codeUnits.contains(0)) {
    return 'keyAlias must not contain NUL characters';
  }
  if (utf8.encode(keyAlias).length > 128) {
    return 'keyAlias must be at most 128 UTF-8 bytes';
  }
  if (keyAlias.trim().isEmpty) {
    return 'keyAlias must not be whitespace-only';
  }
  if (_unsafeAliasChars.hasMatch(keyAlias)) {
    return 'keyAlias must not contain control or bidirectional override characters';
  }
  if (keyAlias.contains('/') ||
      keyAlias.contains('\\') ||
      keyAlias.contains('.')) {
    return 'keyAlias must not contain path separators or dots';
  }
  return null;
}

/// Decodes a base64 payload the way the plugin does: whitespace, such as the
/// line breaks of wrapped base64, is ignored, and any other character outside
/// the standard alphabet is a [FormatException]. (`base64.decode` alone would
/// reject the whitespace but accept base64url's `-` and `_`.)
Uint8List _decodeBase64(String payload) {
  final compact = payload.replaceAll(RegExp(r'[ \t\r\n]'), '');
  if (!_base64Payload.hasMatch(compact)) {
    throw const FormatException('Invalid base64');
  }
  return base64.decode(compact);
}
