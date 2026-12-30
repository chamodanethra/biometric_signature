import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature/biometric_signature_platform_interface.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'package:flutter_test/flutter_test.dart';
import 'package:plugin_platform_interface/plugin_platform_interface.dart';

/// A platform written before `biometricAuthAvailableWithStrength`,
/// `listKeyAliases`, `supportedKeyTypes`, `decryptBytes` and
/// `supportedDecryptionAlgorithms` existed: it only overrides
/// `biometricAuthAvailable()`.
class LegacyBiometricSignaturePlatform extends BiometricSignaturePlatform {
  @override
  Future<BiometricAvailability> biometricAuthAvailable() async =>
      BiometricAvailability(canAuthenticate: true, reason: 'legacy');
}

class MockBiometricSignaturePlatform
    with MockPlatformInterfaceMixin
    implements BiometricSignaturePlatform {
  BiometricAvailability _authAvailableResult = BiometricAvailability(
    canAuthenticate: true,
    hasEnrolledBiometrics: true,
    availableBiometrics: [BiometricType.fingerprint],
    reason: null,
  );
  bool _shouldThrowError = false;

  /// The types this fake device can create, as a real one reports them.
  Set<KeyType> supportedTypes = KeyType.values.toSet();

  // Track which aliases have been "created" to test failIfExists
  final Set<String> _createdAliases = {};
  final Set<String> orphanedAliases = {};
  final List<(String?, bool, KeyFormat)> keyInfoRequests = [];
  int inventoryRequests = 0;
  bool metadataUnavailable = false;
  // Track deletion calls
  final List<String?> deletedAliases = [];
  bool deleteAllKeysCalled = false;

  // Key attestation: aliases created with a challenge, and the chain the mock
  // keystore reports for them.
  final Set<String> _attestedAliases = {};
  final List<Uint8List> attestationChain = [
    Uint8List.fromList([0x30, 0x82, 0x01, 0x01]),
    Uint8List.fromList([0x30, 0x82, 0x02, 0x02]),
  ];
  CreateKeysConfig? lastCreateKeysConfig;
  BiometricStrength? lastBiometricStrength;

  void setAuthAvailableResult(BiometricAvailability result) {
    _authAvailableResult = result;
  }

  void setShouldThrowError(bool value) {
    _shouldThrowError = value;
  }

  void addCreatedAlias(String alias) {
    _createdAliases.add(alias);
  }

  @override
  Future<BiometricAvailability> biometricAuthAvailable() async {
    if (_shouldThrowError) throw Exception('Auth check failed');
    return _authAvailableResult;
  }

  @override
  Future<BiometricAvailability> biometricAuthAvailableWithStrength(
    BiometricStrength biometricStrength,
  ) {
    lastBiometricStrength = biometricStrength;
    return biometricAuthAvailable();
  }

  @override
  Future<KeyInfo> getKeyInfo(
    String? keyAlias,
    bool checkValidity,
    KeyFormat keyFormat,
  ) async {
    final effectiveAlias = keyAlias ?? 'biometric_key';
    keyInfoRequests.add((keyAlias, checkValidity, keyFormat));
    if (metadataUnavailable) throw PlatformException(code: 'notAvailable');
    if (!_createdAliases.contains(effectiveAlias)) {
      return KeyInfo(exists: false);
    }
    return KeyInfo(
      exists: true,
      isValid: true,
      keyType: KeyType.rsa2048,
      isHybridMode: false,
      publicKey: 'test_public_key_$effectiveAlias',
      attestationCertificateChain:
          _attestedAliases.contains(effectiveAlias) ? attestationChain : null,
    );
  }

  @override
  Future<KeyCreationResult> createKeys(
    String? keyAlias,
    CreateKeysConfig? config,
    KeyFormat keyFormat,
    String? promptMessage,
  ) async {
    if (_shouldThrowError) throw Exception('Key creation failed');

    lastCreateKeysConfig = config;
    final effectiveAlias = keyAlias ?? 'biometric_key';
    final failIfExists = config?.failIfExists ?? false;

    if (failIfExists && _createdAliases.contains(effectiveAlias)) {
      return KeyCreationResult(
        code: BiometricError.keyAlreadyExists,
        error: 'Key with alias "$effectiveAlias" already exists',
      );
    }

    _createdAliases.add(effectiveAlias);
    final attested = config?.attestationChallenge != null;
    if (attested) {
      _attestedAliases.add(effectiveAlias);
    } else {
      _attestedAliases.remove(effectiveAlias);
    }

    // Like the plugin: the first requested type the device can create.
    final requested = config?.keyTypes ?? const [KeyType.rsa2048];
    final type = requested.where(supportedTypes.contains).firstOrNull;
    if (type == null) {
      _createdAliases.remove(effectiveAlias);
      return KeyCreationResult(code: BiometricError.notSupported);
    }
    return KeyCreationResult(
      publicKey: 'test_public_key_$effectiveAlias',
      code: BiometricError.success,
      keyType: type,
      attestationCertificateChain: attested ? attestationChain : null,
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
  ) async {
    if (_shouldThrowError) throw Exception('Signing failed');

    final effectiveAlias = keyAlias ?? 'biometric_key';
    return SignatureResult(
      signature: 'test_signature_$effectiveAlias',
      publicKey: 'test_public_key_$effectiveAlias',
      code: BiometricError.success,
      keyType: KeyType.rsa2048,
    );
  }

  @override
  Future<SignatureResult> createSignatureFromBytes(
    Uint8List payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat,
    KeyFormat keyFormat,
    String? promptMessage,
  ) async {
    if (_shouldThrowError) throw Exception('Signing failed');

    final effectiveAlias = keyAlias ?? 'biometric_key';
    return SignatureResult(
      signature: 'test_signature_bytes_$effectiveAlias',
      publicKey: 'test_public_key_$effectiveAlias',
      code: BiometricError.success,
      keyType: KeyType.rsa2048,
    );
  }

  @override
  Future<bool> deleteKeys(String? keyAlias) {
    deletedAliases.add(keyAlias);
    orphanedAliases.remove(keyAlias);
    _createdAliases.remove(keyAlias ?? 'biometric_key');
    _attestedAliases.remove(keyAlias ?? 'biometric_key');
    return Future.value(true);
  }

  @override
  Future<bool> deleteAllKeys() {
    deleteAllKeysCalled = true;
    orphanedAliases.clear();
    _createdAliases.clear();
    _attestedAliases.clear();
    return Future.value(true);
  }

  @override
  Future<List<String?>> listKeyAliases() async {
    inventoryRequests++;
    final named = _createdAliases.where((a) => a != 'biometric_key').toList()
      ..addAll(orphanedAliases)
      ..sort();
    return [if (_createdAliases.contains('biometric_key')) null, ...named];
  }

  @override
  Future<DecryptResult> decrypt(
    String payload,
    String? keyAlias,
    PayloadFormat payloadFormat,
    DecryptConfig? config,
    String? promptMessage,
  ) async {
    if (_shouldThrowError) throw Exception('Decryption failed');

    final effectiveAlias = keyAlias ?? 'biometric_key';
    return DecryptResult(
      decryptedData: 'decrypted_${effectiveAlias}_$payload',
      code: BiometricError.success,
    );
  }

  /// What the last `decryptBytes` call was asked to decrypt, and with which
  /// key.
  Uint8List? lastDecryptBytesPayload;
  String? lastDecryptBytesAlias;

  /// "Decrypts" by reversing the payload, so a test can tell that the bytes
  /// went through unchanged in both directions. The result is read-only, like
  /// every reply the engine delivers.
  @override
  Future<DecryptResult> decryptBytes(
    Uint8List payload,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  ) async {
    if (_shouldThrowError) throw Exception('Decryption failed');

    lastDecryptBytesPayload = payload;
    lastDecryptBytesAlias = keyAlias;
    return DecryptResult(
      decryptedBytes:
          Uint8List.fromList(payload.reversed.toList()).asUnmodifiableView(),
      code: BiometricError.success,
    );
  }

  @override
  Future<SimplePromptResult> simplePrompt(
    String promptMessage,
    SimplePromptConfig? config,
  ) async {
    if (_shouldThrowError) throw Exception('Simple prompt failed');

    return SimplePromptResult(
      success: true,
      error: null,
      code: BiometricError.success,
    );
  }

  @override
  Future<bool> isDeviceLockSet() {
    // TODO: implement isDeviceLockSet
    throw UnimplementedError();
  }

  @override
  Future<Set<KeyType>> supportedKeyTypes(Set<KeyType>? typesToCheck) async =>
      typesToCheck == null
          ? {...supportedTypes}
          : supportedTypes.intersection(typesToCheck);

  /// The decryption algorithms this fake device can create keys for.
  Set<DecryptionAlgorithm> decryptionAlgorithms = {
    DecryptionAlgorithm.classical,
  };

  @override
  Future<Set<DecryptionAlgorithm>> supportedDecryptionAlgorithms(
    Set<DecryptionAlgorithm>? algorithmsToCheck,
  ) async =>
      algorithmsToCheck == null
          ? {...decryptionAlgorithms}
          : decryptionAlgorithms.intersection(algorithmsToCheck);
}

void main() {
  // The Pigeon wire-format tests below talk to a mock binary messenger.
  TestWidgetsFlutterBinding.ensureInitialized();

  final BiometricSignaturePlatform initialPlatform =
      BiometricSignaturePlatform.instance;

  test('\$BiometricSignaturePlatform is the default instance', () {
    expect(initialPlatform, isInstanceOf<BiometricSignaturePlatform>());
  });

  group('biometricAuthAvailable', () {
    test('returns availability info', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.biometricAuthAvailable();
      expect(result.canAuthenticate, true);
      expect(result.hasEnrolledBiometrics, true);
      expect(result.availableBiometrics, contains(BiometricType.fingerprint));
    });

    test('handles unavailable biometrics', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      fakePlatform.setAuthAvailableResult(
        BiometricAvailability(
          canAuthenticate: false,
          hasEnrolledBiometrics: false,
          availableBiometrics: [BiometricType.unavailable],
          reason: 'No biometric hardware',
        ),
      );
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.biometricAuthAvailable();
      expect(result.canAuthenticate, false);
      expect(result.reason, 'No biometric hardware');
    });

    test('checks strong biometrics unless asked for weak', () async {
      final biometricSignature = BiometricSignature();
      final fakePlatform = MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      await biometricSignature.biometricAuthAvailable();
      expect(fakePlatform.lastBiometricStrength, BiometricStrength.strong);

      await biometricSignature.biometricAuthAvailable(
        biometricStrength: BiometricStrength.weak,
      );
      expect(fakePlatform.lastBiometricStrength, BiometricStrength.weak);
    });

    test('works with a platform that predates the strength option', () async {
      BiometricSignaturePlatform.instance = LegacyBiometricSignaturePlatform();

      final result = await BiometricSignature().biometricAuthAvailable(
        biometricStrength: BiometricStrength.weak,
      );

      expect(result.canAuthenticate, isTrue);
      expect(result.reason, 'legacy');
      expect(result.biometricHardware, isNull);
      await expectLater(
        BiometricSignature().listKeyAliases(),
        throwsUnimplementedError,
      );
      await expectLater(
        BiometricSignature().supportedKeyTypes(),
        throwsUnimplementedError,
      );
      await expectLater(
        BiometricSignature().decryptBytes(payload: Uint8List.fromList([1])),
        throwsUnimplementedError,
      );
      await expectLater(
        BiometricSignature().supportedDecryptionAlgorithms(),
        throwsUnimplementedError,
      );
    });
  });

  group('supportedKeyTypes', () {
    late BiometricSignature biometricSignature;
    late MockBiometricSignaturePlatform fakePlatform;

    setUp(() {
      biometricSignature = BiometricSignature();
      fakePlatform = MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;
    });

    test('reports the types the platform does, as a set', () async {
      fakePlatform.supportedTypes = {
        KeyType.rsa2048,
        KeyType.ecdsaP256,
        KeyType.mlDsa65,
      };

      expect(await biometricSignature.supportedKeyTypes(), {
        KeyType.rsa2048,
        KeyType.ecdsaP256,
        KeyType.mlDsa65,
      });
    });

    test('typesToCheck limits the answer', () async {
      fakePlatform.supportedTypes = {KeyType.rsa2048, KeyType.mlDsa65};

      expect(
        await biometricSignature.supportedKeyTypes(
          {KeyType.mlDsa65, KeyType.mlDsa87},
        ),
        {KeyType.mlDsa65},
      );
      expect(await biometricSignature.supportedKeyTypes({}), isEmpty);
    });

    test('createKeys reports the type it created', () async {
      final created = <KeyType, KeyType?>{};
      for (final type in KeyType.values) {
        final result = await biometricSignature.createKeys(
          config: CreateKeysConfig(keyTypes: [type]),
        );
        created[type] = result.keyType;
      }

      expect(created, {for (final type in KeyType.values) type: type});
    });

    test('createKeys takes the first type of the list the device has',
        () async {
      fakePlatform.supportedTypes = {KeyType.ecdsaP256, KeyType.rsa2048};

      final result = await biometricSignature.createKeys(
        config: CreateKeysConfig(
          keyTypes: [KeyType.mlDsa87, KeyType.ecdsaP256, KeyType.rsa2048],
        ),
      );
      expect(result.code, BiometricError.success);
      expect(result.keyType, KeyType.ecdsaP256);

      final none = await biometricSignature.createKeys(
        config: CreateKeysConfig(keyTypes: [KeyType.mlDsa87, KeyType.mlDsa65]),
      );
      expect(none.code, BiometricError.notSupported);
      expect(none.keyType, isNull);
    });
  });

  group('supportedDecryptionAlgorithms', () {
    test('reports the algorithms the platform does, as a set', () async {
      final fakePlatform = MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;
      final biometricSignature = BiometricSignature();

      expect(
        await biometricSignature.supportedDecryptionAlgorithms(),
        {DecryptionAlgorithm.classical},
      );
      expect(
        await biometricSignature
            .supportedDecryptionAlgorithms({DecryptionAlgorithm.xWing}),
        isEmpty,
      );

      fakePlatform.decryptionAlgorithms = {
        DecryptionAlgorithm.classical,
        DecryptionAlgorithm.xWing,
      };
      expect(
        await biometricSignature.supportedDecryptionAlgorithms(),
        {DecryptionAlgorithm.classical, DecryptionAlgorithm.xWing},
      );
    });
  });

  group('listKeyAliases', () {
    late BiometricSignature biometricSignature;

    setUp(() {
      biometricSignature = BiometricSignature();
      BiometricSignaturePlatform.instance = MockBiometricSignaturePlatform();
    });

    test('is empty without keys', () async {
      expect(await biometricSignature.listKeyAliases(), isEmpty);
    });

    test('lists the default alias as null, then named aliases', () async {
      await biometricSignature.createKeys(keyAlias: 'payment');
      await biometricSignature.createKeys();
      await biometricSignature.createKeys(keyAlias: 'auth');

      expect(
        await biometricSignature.listKeyAliases(),
        [null, 'auth', 'payment'],
      );
    });

    test('drops deleted aliases', () async {
      await biometricSignature.createKeys(keyAlias: 'payment');
      await biometricSignature.createKeys(keyAlias: 'auth');
      await biometricSignature.deleteKeys(keyAlias: 'payment');

      expect(await biometricSignature.listKeyAliases(), ['auth']);

      await biometricSignature.deleteAllKeys();
      expect(await biometricSignature.listKeyAliases(), isEmpty);
    });
  });

  group('createKeys', () {
    test('RSA keys (default)', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createKeys();
      expect(result.publicKey, 'test_public_key_biometric_key');
      expect(result.keyType, KeyType.rsa2048);
      expect(result.code, BiometricError.success);
    });

    test('EC keys', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createKeys(
        config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]),
      );
      expect(result.keyType, KeyType.ecdsaP256);
    });

    test('with config options', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createKeys(
        config: CreateKeysConfig(
          decryptionAlgorithms: [DecryptionAlgorithm.classical],
          promptSubtitle: 'Test subtitle',
          enforceBiometric: true,
          setInvalidatedByBiometricEnrollment: true,
        ),
      );
      expect(result.code, BiometricError.success);
    });

    test('Error handling', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      fakePlatform.setShouldThrowError(true);
      BiometricSignaturePlatform.instance = fakePlatform;

      expect(() => biometricSignature.createKeys(), throwsException);
    });
  });

  group('createSignature', () {
    test('Success with default options', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createSignature(
        payload: 'test_data',
      );
      expect(result.signature, 'test_signature_biometric_key');
      expect(result.publicKey, 'test_public_key_biometric_key');
      expect(result.code, BiometricError.success);
    });

    test('with custom prompt message', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createSignature(
        payload: 'test_data',
        promptMessage: 'Please authenticate',
        config: CreateSignatureConfig(allowDeviceCredentials: false),
      );
      expect(result.code, BiometricError.success);
    });

    test('Error handling', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      fakePlatform.setShouldThrowError(true);
      BiometricSignaturePlatform.instance = fakePlatform;

      expect(
        () => biometricSignature.createSignature(payload: 'test'),
        throwsException,
      );
    });
  });

  group('createSignatureFromBytes', () {
    test('Success with default options', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createSignatureFromBytes(
        payload: Uint8List.fromList([1, 2, 3, 4]),
      );
      expect(result.signature, 'test_signature_bytes_biometric_key');
      expect(result.publicKey, 'test_public_key_biometric_key');
      expect(result.code, BiometricError.success);
    });

    test('with custom prompt message', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createSignatureFromBytes(
        payload: Uint8List.fromList([5, 6, 7]),
        promptMessage: 'Please authenticate',
        config: CreateSignatureConfig(allowDeviceCredentials: false),
      );
      expect(result.code, BiometricError.success);
    });

    test('Error handling', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      fakePlatform.setShouldThrowError(true);
      BiometricSignaturePlatform.instance = fakePlatform;

      expect(
        () => biometricSignature.createSignatureFromBytes(
            payload: Uint8List.fromList([1])),
        throwsException,
      );
    });
  });

  test('deleteKeys', () async {
    BiometricSignature biometricSignature = BiometricSignature();
    MockBiometricSignaturePlatform fakePlatform =
        MockBiometricSignaturePlatform();
    BiometricSignaturePlatform.instance = fakePlatform;

    expect(await biometricSignature.deleteKeys(), true);
  });

  test('biometricKeyExists', () async {
    BiometricSignature biometricSignature = BiometricSignature();
    MockBiometricSignaturePlatform fakePlatform =
        MockBiometricSignaturePlatform();
    fakePlatform.addCreatedAlias('biometric_key');
    BiometricSignaturePlatform.instance = fakePlatform;

    expect(await biometricSignature.biometricKeyExists(), true);
  });

  group('decrypt', () {
    test('Success', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.decrypt(
        payload: 'encrypted_payload',
        payloadFormat: PayloadFormat.base64,
      );
      expect(result.decryptedData, 'decrypted_biometric_key_encrypted_payload');
      expect(result.code, BiometricError.success);
    });

    test('with config options', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.decrypt(
        payload: 'encrypted_payload',
        payloadFormat: PayloadFormat.base64,
        config: DecryptConfig(allowDeviceCredentials: false),
      );
      expect(result.code, BiometricError.success);
    });

    test('Error handling', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      fakePlatform.setShouldThrowError(true);
      BiometricSignaturePlatform.instance = fakePlatform;

      expect(
        () => biometricSignature.decrypt(
          payload: 'encrypted_payload',
          payloadFormat: PayloadFormat.base64,
        ),
        throwsException,
      );
    });
  });

  group('decryptBytes', () {
    late BiometricSignature biometricSignature;
    late MockBiometricSignaturePlatform fakePlatform;

    // Not valid UTF-8 in either direction: `decrypt` could not return it.
    final payload = Uint8List.fromList([0x00, 0xff, 0xfe, 0x80, 0x01]);

    setUp(() {
      biometricSignature = BiometricSignature();
      fakePlatform = MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;
    });

    test('passes the payload as bytes and returns the plaintext as bytes',
        () async {
      final result = await biometricSignature.decryptBytes(payload: payload);

      expect(fakePlatform.lastDecryptBytesPayload, payload);
      expect(fakePlatform.lastDecryptBytesAlias, isNull);
      expect(result.code, BiometricError.success);
      expect(result.decryptedBytes, [0x01, 0x80, 0xfe, 0xff, 0x00]);
      expect(result.decryptedData, isNull);
    });

    test('passes the alias and the config', () async {
      final result = await biometricSignature.decryptBytes(
        payload: payload,
        keyAlias: 'vault',
        config: DecryptConfig(allowDeviceCredentials: true),
        promptMessage: 'Open the vault',
      );

      expect(fakePlatform.lastDecryptBytesAlias, 'vault');
      expect(result.code, BiometricError.success);
    });

    test('Error handling', () async {
      fakePlatform.setShouldThrowError(true);

      expect(
        () => biometricSignature.decryptBytes(payload: payload),
        throwsException,
      );
    });
  });

  group('simplePrompt', () {
    test('Success', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.simplePrompt(
        promptMessage: 'Verify identity',
      );
      expect(result.success, true);
      expect(result.code, BiometricError.success);
    });

    test('with config options', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.simplePrompt(
        promptMessage: 'Verify identity',
        config: SimplePromptConfig(
          subtitle: 'Test subtitle',
          allowDeviceCredentials: true,
        ),
      );
      expect(result.success, true);
    });

    test('Error handling', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      fakePlatform.setShouldThrowError(true);
      BiometricSignaturePlatform.instance = fakePlatform;

      expect(
        () => biometricSignature.simplePrompt(promptMessage: 'Verify'),
        throwsException,
      );
    });
  });

  // ============================================================
  // Step 2: Named Key Aliases
  // ============================================================

  group('named key aliases', () {
    test('createKeys with custom alias', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createKeys(
        keyAlias: 'payment_signing',
      );
      expect(result.publicKey, 'test_public_key_payment_signing');
      expect(result.code, BiometricError.success);
    });

    test('createKeys with null alias uses default', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createKeys();
      expect(result.publicKey, 'test_public_key_biometric_key');
    });

    test('multiple independent aliases', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final authResult = await biometricSignature.createKeys(keyAlias: 'auth');
      final paymentResult = await biometricSignature.createKeys(
        keyAlias: 'payment',
      );

      expect(authResult.publicKey, 'test_public_key_auth');
      expect(paymentResult.publicKey, 'test_public_key_payment');
      expect(authResult.publicKey, isNot(paymentResult.publicKey));
    });

    test('createSignature with alias', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createSignature(
        payload: 'test_data',
        keyAlias: 'payment',
      );
      expect(result.signature, 'test_signature_payment');
      expect(result.publicKey, 'test_public_key_payment');
    });

    test('decrypt with alias', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.decrypt(
        payload: 'ciphertext',
        payloadFormat: PayloadFormat.base64,
        keyAlias: 'payment',
      );
      expect(result.decryptedData, 'decrypted_payment_ciphertext');
    });

    test('getKeyInfo with alias', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      fakePlatform.addCreatedAlias('payment');
      BiometricSignaturePlatform.instance = fakePlatform;

      final info = await biometricSignature.getKeyInfo(keyAlias: 'payment');
      expect(info.exists, true);
      expect(info.publicKey, 'test_public_key_payment');
    });

    test('getKeyInfo with unknown alias returns exists=false', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final info = await biometricSignature.getKeyInfo(keyAlias: 'nonexistent');
      expect(info.exists, false);
    });

    test('biometricKeyExists with alias', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      fakePlatform.addCreatedAlias('payment');
      BiometricSignaturePlatform.instance = fakePlatform;

      expect(
        await biometricSignature.biometricKeyExists(keyAlias: 'payment'),
        true,
      );
      expect(
        await biometricSignature.biometricKeyExists(keyAlias: 'nonexistent'),
        false,
      );
    });
  });

  // ============================================================
  // Step 3: Key Overwrite Protection & Safe Deletion
  // ============================================================

  group('key overwrite protection', () {
    test('failIfExists prevents overwriting existing key', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      // Create a key first
      final first = await biometricSignature.createKeys(keyAlias: 'payment');
      expect(first.code, BiometricError.success);

      // Try to create again with failIfExists
      final second = await biometricSignature.createKeys(
        keyAlias: 'payment',
        config: CreateKeysConfig(failIfExists: true),
      );
      expect(second.code, BiometricError.keyAlreadyExists);
      expect(second.error, contains('already exists'));
    });

    test('failIfExists allows creation when key does not exist', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.createKeys(
        keyAlias: 'new_key',
        config: CreateKeysConfig(failIfExists: true),
      );
      expect(result.code, BiometricError.success);
      expect(result.publicKey, 'test_public_key_new_key');
    });

    test('default failIfExists=false allows overwrite', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      await biometricSignature.createKeys(keyAlias: 'payment');
      final second = await biometricSignature.createKeys(keyAlias: 'payment');
      expect(second.code, BiometricError.success);
    });

    test('failIfExists on default alias', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      await biometricSignature.createKeys();
      final second = await biometricSignature.createKeys(
        config: CreateKeysConfig(failIfExists: true),
      );
      expect(second.code, BiometricError.keyAlreadyExists);
    });
  });

  group('safe deletion', () {
    test('deleteKeys with alias deletes only that alias', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      await biometricSignature.createKeys(keyAlias: 'auth');
      await biometricSignature.createKeys(keyAlias: 'payment');

      await biometricSignature.deleteKeys(keyAlias: 'auth');

      expect(fakePlatform.deletedAliases, ['auth']);

      // 'payment' should still exist
      final paymentInfo = await biometricSignature.getKeyInfo(
        keyAlias: 'payment',
      );
      expect(paymentInfo.exists, true);

      // 'auth' should be gone
      final authInfo = await biometricSignature.getKeyInfo(keyAlias: 'auth');
      expect(authInfo.exists, false);
    });

    test('deleteKeys with no alias deletes default', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      await biometricSignature.deleteKeys();
      expect(fakePlatform.deletedAliases, [null]);
    });

    test('deleteAllKeys clears everything', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      await biometricSignature.createKeys(keyAlias: 'auth');
      await biometricSignature.createKeys(keyAlias: 'payment');

      await biometricSignature.deleteAllKeys();
      expect(fakePlatform.deleteAllKeysCalled, true);

      // All keys should be gone
      final authInfo = await biometricSignature.getKeyInfo(keyAlias: 'auth');
      expect(authInfo.exists, false);
      final paymentInfo = await biometricSignature.getKeyInfo(
        keyAlias: 'payment',
      );
      expect(paymentInfo.exists, false);
    });

    test('deleting nonexistent key is idempotent', () async {
      BiometricSignature biometricSignature = BiometricSignature();
      MockBiometricSignaturePlatform fakePlatform =
          MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;

      final result = await biometricSignature.deleteKeys(
        keyAlias: 'nonexistent',
      );
      expect(result, true);
    });
  });

  group('key attestation', () {
    late BiometricSignature biometricSignature;
    late MockBiometricSignaturePlatform fakePlatform;
    final challenge = Uint8List.fromList(List<int>.generate(32, (i) => i));

    setUp(() {
      biometricSignature = BiometricSignature();
      fakePlatform = MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;
    });

    test('createKeys passes the challenge through and returns the chain',
        () async {
      final result = await biometricSignature.createKeys(
        config: CreateKeysConfig(
          keyTypes: [KeyType.ecdsaP256],
          attestationChallenge: challenge,
        ),
      );

      expect(
        fakePlatform.lastCreateKeysConfig?.attestationChallenge,
        challenge,
      );
      expect(result.code, BiometricError.success);
      expect(result.attestationCertificateChain, fakePlatform.attestationChain);
    });

    test('createKeys without a challenge returns no chain', () async {
      final result = await biometricSignature.createKeys();

      expect(fakePlatform.lastCreateKeysConfig?.attestationChallenge, isNull);
      expect(result.attestationCertificateChain, isNull);
    });

    test('getKeyInfo reports the chain only for attested keys', () async {
      await biometricSignature.createKeys(
        keyAlias: 'attested',
        config: CreateKeysConfig(attestationChallenge: challenge),
      );
      await biometricSignature.createKeys(keyAlias: 'plain');

      final attested = await biometricSignature.getKeyInfo(
        keyAlias: 'attested',
      );
      final plain = await biometricSignature.getKeyInfo(keyAlias: 'plain');

      expect(
        attested.attestationCertificateChain,
        fakePlatform.attestationChain,
      );
      expect(plain.attestationCertificateChain, isNull);
    });
  });

  // Exercises the real Pigeon codec and channel plumbing (not the mock
  // platform), so a field missing from the generated classes or encoded at
  // the wrong position fails here.
  group('Pigeon wire format', () {
    const codec = BiometricSignatureApi.pigeonChannelCodec;
    const channelPrefix =
        'dev.flutter.pigeon.biometric_signature.BiometricSignatureApi';

    test('14.3.0 channel message tags remain stable', () {
      final messages = <Object, int>{
        CreateKeysConfig(): 145,
        CreateSignatureConfig(): 146,
        DecryptConfig(): 147,
        SimplePromptConfig(): 148,
        SimplePromptResult(): 149,
      };
      for (final entry in messages.entries) {
        expect(codec.encodeMessage(entry.key)!.getUint8(0), entry.value,
            reason: entry.key.runtimeType.toString());
      }
    });

    test('stored key requirements are optional and survive the channel codec',
        () {
      T roundTrip<T>(T value) =>
          codec.decodeMessage(codec.encodeMessage(value)) as T;
      final requirements = KeyUseRequirements(
          authentication: true,
          hardware: true,
          unlocked: false,
          enrollment: true,
          biometricOnly: false);
      expect(roundTrip(CreateSignatureConfig()).keyUseRequirements, isNull);
      expect(roundTrip(DecryptConfig()).keyUseRequirements, isNull);
      expect(
          roundTrip(CreateSignatureConfig(keyUseRequirements: requirements))
              .keyUseRequirements,
          requirements);
      expect(
          roundTrip(DecryptConfig(keyUseRequirements: requirements))
              .keyUseRequirements,
          requirements);
      expect(
          roundTrip(KeyInfo(exists: true, unlockedDeviceRequired: true))
              .unlockedDeviceRequired,
          isTrue);
    });

    test('fallback labels round-trip for every prompt configuration', () {
      T roundTrip<T>(T config) =>
          codec.decodeMessage(codec.encodeMessage(config)) as T;
      expect(
          roundTrip(CreateKeysConfig(fallbackButtonText: 'Other'))
              .fallbackButtonText,
          'Other');
      final hardKeys = roundTrip(CreateKeysConfig(
        requireHardwareBacked: true,
        unlockedDeviceRequired: true,
      ));
      expect(hardKeys.requireHardwareBacked, isTrue);
      expect(hardKeys.unlockedDeviceRequired, isTrue);
      expect(
        roundTrip(CreateKeysConfig()).requireHardwareBacked,
        isNull,
      );
      expect(
        roundTrip(CreateKeysConfig()).unlockedDeviceRequired,
        isNull,
      );
      expect(
          roundTrip(CreateSignatureConfig(fallbackButtonText: 'Other'))
              .fallbackButtonText,
          'Other');
      expect(
          roundTrip(DecryptConfig(fallbackButtonText: 'Other'))
              .fallbackButtonText,
          'Other');
      expect(
        roundTrip(DecryptConfig(allowLegacyRsaPkcs1: false))
            .allowLegacyRsaPkcs1,
        isFalse,
      );
      expect(roundTrip(DecryptConfig()).allowLegacyRsaPkcs1, isNull);
      final prompt = roundTrip(SimplePromptConfig(
        cancelButtonText: 'Close',
        fallbackButtonText: 'Other',
      ));
      expect(prompt.cancelButtonText, 'Close');
      expect(prompt.fallbackButtonText, 'Other');
      expect(roundTrip(SimplePromptConfig()).fallbackButtonText, isNull);
    });

    test('prompt outcomes keep distinct wire indexes', () {
      expect(BiometricError.userCanceled.index, 1);
      expect(BiometricError.notInteractive.index, 17);
      expect(BiometricError.userFallback.index, 18);
      for (final code in [
        BiometricError.userCanceled,
        BiometricError.userFallback,
      ]) {
        final data = codec.encodeMessage(SimplePromptResult(code: code));
        expect((codec.decodeMessage(data) as SimplePromptResult).code, code);
      }
    });

    final challenge = Uint8List.fromList(
      List<int>.generate(128, (i) => 255 - i),
    );
    final chain = [
      Uint8List.fromList([0x30, 0x82, 0x01, 0x0a]),
      Uint8List.fromList([0x30, 0x82, 0x02, 0x0b]),
      Uint8List.fromList([0x30, 0x82, 0x03, 0x0c]),
    ];

    TestDefaultBinaryMessenger messenger() =>
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

    setUp(() {
      // Earlier tests leave a mock platform installed.
      BiometricSignaturePlatform.instance = initialPlatform;
    });

    tearDown(() {
      for (final method in [
        'createKeys',
        'createSignature',
        'createSignatureFromBytes',
        'getKeyInfo',
        'biometricAuthAvailable',
        'listKeyAliases',
        'supportedKeyTypes',
        'decrypt',
        'decryptBytes',
        'supportedDecryptionAlgorithms',
      ]) {
        messenger().setMockMessageHandler('$channelPrefix.$method', null);
      }
    });

    test('only opted-in clients send stored key checks on all four methods',
        () async {
      final received = <KeyUseRequirements?>[];
      for (final method in [
        'createSignature',
        'createSignatureFromBytes',
        'decrypt',
        'decryptBytes',
      ]) {
        messenger().setMockMessageHandler('$channelPrefix.$method',
            (message) async {
          final args = codec.decodeMessage(message)! as List<Object?>;
          final signing = method.startsWith('createSignature');
          final config = args[method == 'decrypt' ? 3 : 2];
          received.add(signing
              ? (config as CreateSignatureConfig?)?.keyUseRequirements
              : (config as DecryptConfig?)?.keyUseRequirements);
          return codec.encodeMessage(<Object?>[
            if (signing)
              SignatureResult(code: BiometricError.success)
            else
              DecryptResult(code: BiometricError.success),
          ]);
        });
      }
      Future<void> exercise(BiometricSignature client) async {
        final bytes = Uint8List.fromList([1]);
        await client.createSignature(payload: 'text');
        await client.createSignatureFromBytes(payload: bytes);
        await client.decrypt(
            payload: 'YQ==', payloadFormat: PayloadFormat.base64);
        await client.decryptBytes(payload: bytes);
      }

      await exercise(BiometricSignature());
      expect(received, [null, null, null, null]);
      received.clear();
      await exercise(BiometricSignature(
        complianceConfig: ComplianceConfig.forRegion(
          ComplianceRegion.unrestricted,
          additionalFrameworks: {ComplianceFramework.nist80063Aal3},
        ),
      ));
      expect(received, hasLength(4));
      expect(
          received,
          everyElement(KeyUseRequirements(
            authentication: true,
            hardware: true,
            unlocked: true,
            enrollment: true,
            biometricOnly: true,
          )));
    });

    test('createKeys sends attestationChallenge and decodes the chain',
        () async {
      CreateKeysConfig? sentConfig;
      messenger().setMockMessageHandler('$channelPrefix.createKeys', (
        ByteData? message,
      ) async {
        final args = codec.decodeMessage(message)! as List<Object?>;
        sentConfig = args[1] as CreateKeysConfig?;
        return codec.encodeMessage(<Object?>[
          KeyCreationResult(
            code: BiometricError.success,
            attestationCertificateChain: chain,
          ),
        ]);
      });

      final result = await BiometricSignature().createKeys(
        config: CreateKeysConfig(attestationChallenge: challenge),
      );

      expect(sentConfig?.attestationChallenge, challenge);
      expect(result.code, BiometricError.success);
      expect(result.attestationCertificateChain, chain);
    });

    test('createKeys sends every attestationMode', () async {
      final sentModes = <AttestationMode?>[];
      messenger().setMockMessageHandler('$channelPrefix.createKeys', (
        ByteData? message,
      ) async {
        final args = codec.decodeMessage(message)! as List<Object?>;
        sentModes.add((args[1] as CreateKeysConfig?)?.attestationMode);
        return codec.encodeMessage(<Object?>[
          KeyCreationResult(code: BiometricError.success),
        ]);
      });

      for (final mode in AttestationMode.values) {
        await BiometricSignature().createKeys(
          config: CreateKeysConfig(
            attestationChallenge: challenge,
            attestationMode: mode,
          ),
        );
      }
      await BiometricSignature().createKeys(
        config: CreateKeysConfig(attestationChallenge: challenge),
      );

      expect(sentModes, [...AttestationMode.values, null]);
    });

    test('createKeys decodes the attestation fallback reason', () async {
      messenger().setMockMessageHandler('$channelPrefix.createKeys', (
        ByteData? message,
      ) async {
        return codec.encodeMessage(<Object?>[
          KeyCreationResult(
            code: BiometricError.success,
            publicKey: 'unattested',
            attestationErrorCode: BiometricError.notAvailable,
            attestationError: 'Key attestation is temporarily unavailable',
          ),
        ]);
      });

      final result = await BiometricSignature().createKeys(
        config: CreateKeysConfig(
          attestationChallenge: challenge,
          attestationMode: AttestationMode.preferred,
        ),
      );

      expect(result.code, BiometricError.success);
      expect(result.publicKey, 'unattested');
      expect(result.attestationCertificateChain, isNull);
      expect(result.attestationErrorCode, BiometricError.notAvailable);
      expect(
        result.attestationError,
        'Key attestation is temporarily unavailable',
      );
    });

    test('getKeyInfo decodes the chain', () async {
      messenger().setMockMessageHandler('$channelPrefix.getKeyInfo', (
        ByteData? message,
      ) async {
        return codec.encodeMessage(<Object?>[
          KeyInfo(exists: true, attestationCertificateChain: chain),
        ]);
      });

      final info = await BiometricSignature().getKeyInfo();

      expect(info.exists, isTrue);
      expect(info.attestationCertificateChain, chain);
    });

    test('createKeys decodes the security level', () async {
      messenger().setMockMessageHandler('$channelPrefix.createKeys', (
        ByteData? message,
      ) async {
        return codec.encodeMessage(<Object?>[
          KeyCreationResult(
            code: BiometricError.success,
            securityLevel: KeySecurityLevel.strongBox,
          ),
        ]);
      });

      final result = await BiometricSignature().createKeys();

      expect(result.securityLevel, KeySecurityLevel.strongBox);
    });

    test('getKeyInfo decodes the security level and policy', () async {
      for (final level in KeySecurityLevel.values) {
        messenger().setMockMessageHandler('$channelPrefix.getKeyInfo', (
          ByteData? message,
        ) async {
          return codec.encodeMessage(<Object?>[
            KeyInfo(
              exists: true,
              attestationCertificateChain: chain,
              securityLevel: level,
              requiresAuthentication: true,
              invalidatedByBiometricEnrollment: false,
              allowsDeviceCredentials: true,
            ),
          ]);
        });

        final info = await BiometricSignature().getKeyInfo();

        expect(info.securityLevel, level);
        expect(info.attestationCertificateChain, chain);
        expect(info.requiresAuthentication, isTrue);
        expect(info.invalidatedByBiometricEnrollment, isFalse);
        expect(info.allowsDeviceCredentials, isTrue);
      }
    });

    test('biometricAuthAvailable keeps hardware separate at both strengths',
        () async {
      final sent = <Object?>[];
      final hardware = [BiometricType.face, BiometricType.fingerprint];
      messenger().setMockMessageHandler('$channelPrefix.biometricAuthAvailable',
          (ByteData? message) async {
        final args = codec.decodeMessage(message)! as List<Object?>;
        sent.add(args[0]);
        return codec.encodeMessage(<Object?>[
          BiometricAvailability(
            canAuthenticate: true,
            availableBiometrics: [BiometricType.fingerprint],
            biometricHardware: hardware,
          ),
        ]);
      });

      final strong = await BiometricSignature().biometricAuthAvailable();
      final weak = await BiometricSignature().biometricAuthAvailable(
        biometricStrength: BiometricStrength.weak,
      );

      expect(sent, [BiometricStrength.strong, BiometricStrength.weak]);
      for (final result in [strong, weak]) {
        expect(result.canAuthenticate, isTrue);
        expect(result.availableBiometrics, [BiometricType.fingerprint]);
        expect(result.biometricHardware, hardware);
      }
    });

    test('hardware can be present, empty or unreported when unavailable', () {
      for (final hardware in <List<BiometricType>?>[
        [BiometricType.iris],
        [],
        null,
      ]) {
        final encoded = codec.encodeMessage(BiometricAvailability(
          canAuthenticate: false,
          availableBiometrics: [],
          reason: 'unavailable',
          biometricHardware: hardware,
        ));
        final result = codec.decodeMessage(encoded) as BiometricAvailability;
        expect(result.biometricHardware, hardware);
        expect(result.availableBiometrics, isEmpty);
        expect(result.reason, 'unavailable');
      }
    });

    test('the generated API still accepts biometricAuthAvailable()', () async {
      final sent = <Object?>[];
      messenger().setMockMessageHandler('$channelPrefix.biometricAuthAvailable',
          (ByteData? message) async {
        sent.add((codec.decodeMessage(message)! as List<Object?>)[0]);
        return codec.encodeMessage(<Object?>[
          BiometricAvailability(canAuthenticate: true),
        ]);
      });

      await BiometricSignatureApi().biometricAuthAvailable();

      expect(sent, [null]);
    });

    test('KeyType keeps its wire indices', () {
      // The codec sends the index, so values may only ever be appended.
      expect(KeyType.values.map((type) => type.name), [
        'rsa2048',
        'ecdsaP256',
        'rsa3072',
        'ecdsaP384',
        'mlDsa65',
        'mlDsa87',
      ]);
    });

    test('createKeys sends keyTypes in order, and decodes the chosen type',
        () async {
      final sentTypes = <List<KeyType>?>[];
      messenger().setMockMessageHandler('$channelPrefix.createKeys', (
        ByteData? message,
      ) async {
        final args = codec.decodeMessage(message)! as List<Object?>;
        final keyTypes = (args[1] as CreateKeysConfig?)?.keyTypes;
        sentTypes.add(keyTypes);
        return codec.encodeMessage(<Object?>[
          KeyCreationResult(
            code: BiometricError.success,
            keyType: keyTypes?.last,
          ),
        ]);
      });

      final preference = [KeyType.mlDsa87, KeyType.ecdsaP384, KeyType.rsa2048];
      final chosen = await BiometricSignature().createKeys(
        config: CreateKeysConfig(keyTypes: preference),
      );
      for (final type in KeyType.values) {
        final result = await BiometricSignature().createKeys(
          config: CreateKeysConfig(keyTypes: [type]),
        );
        expect(result.keyType, type);
      }
      final unset = await BiometricSignature().createKeys(
        config: CreateKeysConfig(),
      );

      expect(sentTypes, [
        preference,
        for (final type in KeyType.values) [type],
        null,
      ]);
      expect(chosen.keyType, KeyType.rsa2048);
      expect(unset.keyType, isNull);
    });

    test('supportedKeyTypes sends the types to check and decodes the answer',
        () async {
      final sent = <Object?>[];
      messenger().setMockMessageHandler('$channelPrefix.supportedKeyTypes', (
        ByteData? message,
      ) async {
        final args = codec.decodeMessage(message)! as List<Object?>;
        sent.add(args.single);
        return codec.encodeMessage(<Object?>[
          <KeyType>[KeyType.rsa2048, KeyType.mlDsa87],
        ]);
      });

      final all = await BiometricSignature().supportedKeyTypes();
      final some = await BiometricSignature().supportedKeyTypes(
        {KeyType.mlDsa87, KeyType.mlDsa65},
      );

      expect(sent, [
        null,
        [KeyType.mlDsa87, KeyType.mlDsa65],
      ]);
      expect(all, {KeyType.rsa2048, KeyType.mlDsa87});
      expect(some, {KeyType.rsa2048, KeyType.mlDsa87});
    });

    test('listKeyAliases decodes null for the default alias', () async {
      messenger().setMockMessageHandler('$channelPrefix.listKeyAliases', (
        ByteData? message,
      ) async {
        return codec.encodeMessage(<Object?>[
          <Object?>[null, 'auth', 'payment'],
        ]);
      });

      expect(
        await BiometricSignature().listKeyAliases(),
        [null, 'auth', 'payment'],
      );
    });

    test('decryptBytes sends the payload as bytes and decodes the plaintext',
        () async {
      // Bytes a string could not carry.
      final ciphertext = Uint8List.fromList([0xff, 0x00, 0xc3, 0x28]);
      final plaintext = Uint8List.fromList([0x80, 0x00, 0xff]);
      List<Object?>? sent;
      messenger().setMockMessageHandler('$channelPrefix.decryptBytes', (
        ByteData? message,
      ) async {
        sent = codec.decodeMessage(message)! as List<Object?>;
        return codec.encodeMessage(<Object?>[
          DecryptResult(
            decryptedBytes: plaintext,
            code: BiometricError.success,
            authenticationType: AuthenticationType.biometric,
          ),
        ]);
      });

      final result = await BiometricSignature().decryptBytes(
        payload: ciphertext,
        keyAlias: 'vault',
        config: DecryptConfig(cancelButtonText: 'Not now'),
        promptMessage: 'Open',
      );

      expect(sent, hasLength(4));
      expect(sent![0], ciphertext);
      expect(sent![1], 'vault');
      expect((sent![2] as DecryptConfig?)?.cancelButtonText, 'Not now');
      expect(sent![3], 'Open');
      expect(result.code, BiometricError.success);
      expect(result.decryptedBytes, plaintext);
      expect(result.decryptedData, isNull);
      expect(result.authenticationType, AuthenticationType.biometric);
    });

    test('decrypted bytes from a read-only reply can be cleared', () async {
      final plaintext = Uint8List.fromList([0x80, 0x00, 0xff]);
      Uint8List? delivered;
      messenger().setMockMessageHandler('$channelPrefix.decryptBytes', (
        ByteData? message,
      ) async {
        // The engine hands every reply to Dart as unmodifiable data.
        final reply = codec.encodeMessage(<Object?>[
          DecryptResult(
            decryptedBytes: plaintext,
            code: BiometricError.success,
          ),
        ])!.asUnmodifiableView();
        delivered = ((codec.decodeMessage(reply)! as List<Object?>)[0]!
                as DecryptResult)
            .decryptedBytes;
        return reply;
      });
      final payload = Uint8List.fromList([1]);

      final result = await BiometricSignature().decryptBytes(payload: payload);
      expect(result.decryptedBytes, plaintext);
      zeroizeBytes(result.decryptedBytes!);
      expect(result.decryptedBytes, [0, 0, 0]);

      late Uint8List seen;
      await BiometricSignature().withDecryptedBytes<void>(
        payload: payload,
        action: (result) {
          seen = result.decryptedBytes!;
          expect(seen, plaintext);
        },
      );
      expect(seen, [0, 0, 0]);

      // What the plugin works around: the reply itself can't be overwritten.
      expect(() => delivered!.fillRange(0, 3, 0), throwsUnsupportedError);
    });

    test('DecryptionAlgorithm keeps its wire indices', () {
      // Pigeon sends an enum as its index: values may only be appended.
      expect(DecryptionAlgorithm.values, [
        DecryptionAlgorithm.classical,
        DecryptionAlgorithm.xWing,
      ]);
    });

    test('createKeys sends decryptionAlgorithms in order', () async {
      final sent = <List<DecryptionAlgorithm>?>[];
      messenger().setMockMessageHandler('$channelPrefix.createKeys', (
        ByteData? message,
      ) async {
        final args = codec.decodeMessage(message)! as List<Object?>;
        sent.add((args[1] as CreateKeysConfig?)?.decryptionAlgorithms);
        return codec.encodeMessage(<Object?>[
          KeyCreationResult(
            code: BiometricError.success,
            keyType: KeyType.mlDsa65,
            isHybridMode: true,
            decryptionAlgorithm: DecryptionAlgorithm.xWing,
            decryptingPublicKey: 'spki',
          ),
        ]);
      });

      const preference = [
        DecryptionAlgorithm.xWing,
        DecryptionAlgorithm.classical,
      ];
      KeyCreationResult? last;
      for (final algorithms in [preference, <DecryptionAlgorithm>[], null]) {
        last = await BiometricSignature().createKeys(
          config: CreateKeysConfig(
            keyTypes: [KeyType.mlDsa65],
            decryptionAlgorithms: algorithms,
          ),
        );
      }

      expect(sent, [preference, <DecryptionAlgorithm>[], null]);
      expect(last?.isHybridMode, isTrue);
      expect(last?.keyType, KeyType.mlDsa65);
      expect(last?.decryptionAlgorithm, DecryptionAlgorithm.xWing);
      expect(last?.decryptingPublicKey, 'spki');
    });

    test('supportedDecryptionAlgorithms sends what to check', () async {
      final sent = <Object?>[];
      messenger().setMockMessageHandler(
          '$channelPrefix.supportedDecryptionAlgorithms', (
        ByteData? message,
      ) async {
        final args = codec.decodeMessage(message)! as List<Object?>;
        sent.add(args.single);
        return codec.encodeMessage(<Object?>[
          <DecryptionAlgorithm>[DecryptionAlgorithm.xWing],
        ]);
      });

      final all = await BiometricSignature().supportedDecryptionAlgorithms();
      final one = await BiometricSignature().supportedDecryptionAlgorithms(
        {DecryptionAlgorithm.classical},
      );

      expect(sent, [
        null,
        [DecryptionAlgorithm.classical],
      ]);
      expect(all, {DecryptionAlgorithm.xWing});
      expect(one, {DecryptionAlgorithm.xWing});
    });

    test('decrypt and decryptBytes send the HPKE info', () async {
      final info = Uint8List.fromList('vault/v1'.codeUnits);
      final sentInfo = <Uint8List?>[];
      for (final method in ['decrypt', 'decryptBytes']) {
        messenger().setMockMessageHandler('$channelPrefix.$method', (
          ByteData? message,
        ) async {
          final args = codec.decodeMessage(message)! as List<Object?>;
          sentInfo.add(args.whereType<DecryptConfig>().single.info);
          return codec.encodeMessage(<Object?>[
            DecryptResult(code: BiometricError.success),
          ]);
        });
      }

      await BiometricSignature().decrypt(
        payload: 'AA==',
        payloadFormat: PayloadFormat.base64,
        config: DecryptConfig(info: info),
      );
      await BiometricSignature().decryptBytes(
        payload: Uint8List.fromList([0]),
        config: DecryptConfig(info: info),
      );
      await BiometricSignature().decryptBytes(
        payload: Uint8List.fromList([0]),
        config: DecryptConfig(cancelButtonText: 'No'),
      );

      expect(sentInfo, [info, info, null]);
    });

    test('decrypt still decodes a text result', () async {
      messenger().setMockMessageHandler('$channelPrefix.decrypt', (
        ByteData? message,
      ) async {
        return codec.encodeMessage(<Object?>[
          DecryptResult(decryptedData: 'hello', code: BiometricError.success),
        ]);
      });

      final result = await BiometricSignature().decrypt(
        payload: 'AA==',
        payloadFormat: PayloadFormat.base64,
      );

      expect(result.decryptedData, 'hello');
      expect(result.decryptedBytes, isNull);
    });
  });

  group('keyAlias validation', () {
    late BiometricSignature biometricSignature;
    late MockBiometricSignaturePlatform fakePlatform;
    // 64 * 2 UTF-8 bytes = 128 bytes (accepted); + 1 ASCII byte = 129 bytes (rejected).
    final valid128Utf8Alias = 'é' * 64;
    final invalid129Utf8Alias = '${'é' * 64}a';

    setUp(() {
      biometricSignature = BiometricSignature();
      fakePlatform = MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;
    });

    test('rejects empty, NUL, and long aliases with no legacy key', () async {
      fakePlatform.setShouldThrowError(true);
      final invalidCases = <String, String>{
        '': 'keyAlias must not be empty; pass null for the default alias',
        '\u0000': 'keyAlias must not contain NUL characters',
        'key\u0000alias': 'keyAlias must not contain NUL characters',
        'a' * 129: 'keyAlias must be at most 128 UTF-8 bytes',
        invalid129Utf8Alias: 'keyAlias must be at most 128 UTF-8 bytes',
      };

      for (final entry in invalidCases.entries) {
        final alias = entry.key;
        final expectedError = entry.value;

        final created = await biometricSignature.createKeys(keyAlias: alias);
        expect(created.code, BiometricError.invalidInput);
        expect(created.error, expectedError);

        final signed = await biometricSignature.createSignature(
          payload: 'data',
          keyAlias: alias,
        );
        expect(signed.code, BiometricError.invalidInput);
        expect(signed.error, expectedError);

        final signedBytes = await biometricSignature.createSignatureFromBytes(
          payload: Uint8List.fromList([1, 2, 3]),
          keyAlias: alias,
        );
        expect(signedBytes.code, BiometricError.invalidInput);
        expect(signedBytes.error, expectedError);

        final decrypted = await biometricSignature.decrypt(
          payload: 'AA==',
          payloadFormat: PayloadFormat.base64,
          keyAlias: alias,
        );
        expect(decrypted.code, BiometricError.invalidInput);
        expect(decrypted.error, expectedError);

        final decryptedBytes = await biometricSignature.decryptBytes(
          payload: Uint8List.fromList([1, 2, 3]),
          keyAlias: alias,
        );
        expect(decryptedBytes.code, BiometricError.invalidInput);
        expect(decryptedBytes.error, expectedError);

        await expectLater(
          biometricSignature.deleteKeys(keyAlias: alias),
          throwsArgumentError,
        );
        await expectLater(
          biometricSignature.getKeyInfo(keyAlias: alias),
          throwsArgumentError,
        );
        await expectLater(
          biometricSignature.biometricKeyExists(keyAlias: alias),
          throwsArgumentError,
        );
      }
    });

    test('legacy aliases allow access and removal without allowing replacement',
        () async {
      await biometricSignature.createKeys();
      for (final alias in ['', 'a' * 129, invalid129Utf8Alias]) {
        fakePlatform.addCreatedAlias(alias);
        expect((await biometricSignature.createKeys(keyAlias: alias)).code,
            BiometricError.invalidInput);
        expect(fakePlatform.keyInfoRequests, isEmpty);
        final info = await biometricSignature.getKeyInfo(
          keyAlias: alias,
          checkValidity: true,
          keyFormat: KeyFormat.pem,
        );
        expect(info.publicKey, 'test_public_key_$alias');
        expect(fakePlatform.keyInfoRequests, [(alias, true, KeyFormat.pem)]);
        expect(await biometricSignature.biometricKeyExists(keyAlias: alias),
            isTrue);

        final signed = await biometricSignature.createSignature(
          payload: 'data',
          keyAlias: alias,
        );
        expect(signed.signature, 'test_signature_$alias');
        final signedBytes = await biometricSignature.createSignatureFromBytes(
          payload: Uint8List.fromList([1, 2, 3]),
          keyAlias: alias,
        );
        expect(signedBytes.signature, 'test_signature_bytes_$alias');

        final decrypted = await biometricSignature.decrypt(
          payload: 'AA==',
          payloadFormat: PayloadFormat.base64,
          keyAlias: alias,
        );
        expect(decrypted.decryptedData, 'decrypted_${alias}_AA==');
        final decryptedBytes = await biometricSignature.decryptBytes(
          payload: Uint8List.fromList([1, 2, 3]),
          keyAlias: alias,
        );
        expect(decryptedBytes.code, BiometricError.success);
        expect(fakePlatform.lastDecryptBytesAlias, alias);
        expect(await biometricSignature.deleteKeys(keyAlias: alias), isTrue);
        expect(fakePlatform.deletedAliases.last, alias);
        // Neither a stale lookup nor the default key authorizes another use.
        await expectLater(biometricSignature.getKeyInfo(keyAlias: alias),
            throwsArgumentError);
        expect(await biometricSignature.biometricKeyExists(), isTrue);
        fakePlatform.keyInfoRequests.clear();
      }
      expect(await biometricSignature.listKeyAliases(), [null]);
    });

    test(
        'interrupted cleanup can retire a listed legacy alias without a signer',
        () async {
      for (final alias in ['', invalid129Utf8Alias]) {
        fakePlatform.orphanedAliases.add(alias);
        final signed = await biometricSignature.createSignature(
          keyAlias: alias,
          payload: 'challenge',
        );
        expect(signed.code, BiometricError.invalidInput);
        expect(await biometricSignature.deleteKeys(keyAlias: alias), isTrue);
        expect(fakePlatform.orphanedAliases, isEmpty);
        expect(fakePlatform.deletedAliases.last, alias);
      }
    });

    test('an empty alias cannot select a default key or look it up', () async {
      await biometricSignature.createKeys();
      await expectLater(
          biometricSignature.deleteKeys(keyAlias: ''), throwsArgumentError);
      expect(fakePlatform.inventoryRequests, 1);
      final created = await biometricSignature.createKeys(
        keyAlias: '',
        config: CreateKeysConfig(failIfExists: true),
      );
      expect(created.code, BiometricError.invalidInput);
      expect(fakePlatform.inventoryRequests, 2);
      expect(fakePlatform.keyInfoRequests, isEmpty);
      expect(fakePlatform.deletedAliases, isEmpty);
    });

    test('NUL aliases never cross the channel even with a stored name',
        () async {
      const alias = 'key\u0000name';
      fakePlatform.addCreatedAlias(alias);
      await expectLater(
          biometricSignature.deleteKeys(keyAlias: alias), throwsArgumentError);
      final created = await biometricSignature.createKeys(
        keyAlias: alias,
        config: CreateKeysConfig(failIfExists: true),
      );
      expect(created.code, BiometricError.invalidInput);
      expect(created.error, 'keyAlias must not contain NUL characters');
      expect(fakePlatform.inventoryRequests, 0);
      expect(fakePlatform.keyInfoRequests, isEmpty);
      expect(fakePlatform.deletedAliases, isEmpty);
    });

    test('legacy lookup failure preserves temporary store errors', () async {
      final alias = invalid129Utf8Alias;
      fakePlatform.addCreatedAlias(alias);
      fakePlatform.metadataUnavailable = true;
      final signed = await biometricSignature.createSignature(
        payload: 'data',
        keyAlias: alias,
      );
      expect(signed.code, BiometricError.notAvailable);
      final decrypted = await biometricSignature.decryptBytes(
        payload: Uint8List.fromList([1]),
        keyAlias: alias,
      );
      expect(decrypted.code, BiometricError.notAvailable);
      expect(fakePlatform.lastDecryptBytesPayload, isNull);
      final created = await biometricSignature.createKeys(
        keyAlias: alias,
        config: CreateKeysConfig(failIfExists: true),
      );
      expect(created.code, BiometricError.notAvailable);
      await expectLater(
        biometricSignature.getKeyInfo(keyAlias: alias),
        throwsA(isA<PlatformException>()
            .having((e) => e.code, 'code', 'notAvailable')),
      );
      expect(await biometricSignature.deleteKeys(keyAlias: alias), isFalse);
      expect(fakePlatform.deletedAliases, isEmpty);
    });

    test('accepts 128-byte UTF-8 aliases across all keyAlias methods',
        () async {
      for (final alias in ['a' * 128, valid128Utf8Alias]) {
        final created = await biometricSignature.createKeys(keyAlias: alias);
        expect(created.code, BiometricError.success);

        final signed = await biometricSignature.createSignature(
          payload: 'data',
          keyAlias: alias,
        );
        expect(signed.code, BiometricError.success);

        final signedBytes = await biometricSignature.createSignatureFromBytes(
          payload: Uint8List.fromList([1, 2, 3]),
          keyAlias: alias,
        );
        expect(signedBytes.code, BiometricError.success);

        final decrypted = await biometricSignature.decrypt(
          payload: 'AA==',
          payloadFormat: PayloadFormat.base64,
          keyAlias: alias,
        );
        expect(decrypted.code, BiometricError.success);

        final decryptedBytes = await biometricSignature.decryptBytes(
          payload: Uint8List.fromList([1, 2, 3]),
          keyAlias: alias,
        );
        expect(decryptedBytes.code, BiometricError.success);

        final info = await biometricSignature.getKeyInfo(keyAlias: alias);
        expect(info.exists, isTrue);

        expect(
          await biometricSignature.biometricKeyExists(keyAlias: alias),
          isTrue,
        );
        expect(await biometricSignature.deleteKeys(keyAlias: alias), isTrue);
      }
      // Only getKeyInfo and biometricKeyExists should inspect metadata.
      expect(fakePlatform.keyInfoRequests, hasLength(4));
      expect(fakePlatform.inventoryRequests, 0);
    });

    test('rejects whitespace, control, bidi, path, and dot aliases on create',
        () async {
      final invalidAliases = [
        '   ',
        '\t\n',
        'bad\nname',
        'bad\x01name',
        'bad\x7fname',
        'bad\u0085name',
        'bad\u061cname',
        'bad\u200ename',
        'bad\u202ename',
        'bad\u2066name',
        'a/b',
        r'a\b',
        '.',
        '..',
        'legacy.key',
      ];
      for (final alias in invalidAliases) {
        final created = await biometricSignature.createKeys(keyAlias: alias);
        expect(created.code, BiometricError.invalidInput, reason: alias);
      }

      // Confirmed legacy alias with dot still works for use and deletion.
      fakePlatform.addCreatedAlias('legacy.key');
      final signed = await biometricSignature.createSignature(
        keyAlias: 'legacy.key',
        payload: 'ok',
      );
      expect(signed.code, BiometricError.success);
      expect(
          await biometricSignature.deleteKeys(keyAlias: 'legacy.key'), isTrue);
    });

    test('names that only createKeys refuses are looked up like any other',
        () async {
      for (final alias in [
        'com.example.login',
        'user@example.com',
        'a/b',
        r'a\b',
        '   ',
        'bad\nname',
        'bad\u200ename',
      ]) {
        // No such key: the same answers as for a name createKeys accepts.
        expect((await biometricSignature.getKeyInfo(keyAlias: alias)).exists,
            isFalse,
            reason: alias);
        expect(await biometricSignature.biometricKeyExists(keyAlias: alias),
            isFalse,
            reason: alias);
        expect(await biometricSignature.deleteKeys(keyAlias: alias), isTrue,
            reason: alias);
        expect(fakePlatform.deletedAliases.last, alias);

        // The platform answers signing and decryption, without a lookup first.
        fakePlatform.keyInfoRequests.clear();
        final signed = await biometricSignature.createSignature(
          payload: 'data',
          keyAlias: alias,
        );
        expect(signed.signature, 'test_signature_$alias');
        final signedBytes = await biometricSignature.createSignatureFromBytes(
          payload: Uint8List.fromList([1]),
          keyAlias: alias,
        );
        expect(signedBytes.signature, 'test_signature_bytes_$alias');
        final decrypted = await biometricSignature.decrypt(
          payload: 'AA==',
          payloadFormat: PayloadFormat.base64,
          keyAlias: alias,
        );
        expect(decrypted.decryptedData, 'decrypted_${alias}_AA==');
        await biometricSignature.decryptBytes(
          payload: Uint8List.fromList([1]),
          keyAlias: alias,
        );
        expect(fakePlatform.lastDecryptBytesAlias, alias);
        expect(fakePlatform.keyInfoRequests, isEmpty);
      }
      expect(fakePlatform.inventoryRequests, 0);
    });

    test('failIfExists finds a key under a name that createKeys now refuses',
        () async {
      const alias = 'com.example.login';
      final ifNone = CreateKeysConfig(failIfExists: true);

      final refused =
          await biometricSignature.createKeys(keyAlias: alias, config: ifNone);
      expect(refused.code, BiometricError.invalidInput);
      expect(
          refused.error, 'keyAlias must not contain path separators or dots');

      fakePlatform.addCreatedAlias(alias);
      final existing =
          await biometricSignature.createKeys(keyAlias: alias, config: ifNone);
      expect(existing.code, BiometricError.keyAlreadyExists);
      expect(existing.error, 'A key with this alias already exists');

      // Replacing it would create a new key under a refused name.
      final replaced = await biometricSignature.createKeys(keyAlias: alias);
      expect(replaced.code, BiometricError.invalidInput);
      expect(
          await biometricSignature.biometricKeyExists(keyAlias: alias), isTrue);

      // A store that can't answer is not the same as "no such key".
      fakePlatform.metadataUnavailable = true;
      final unknown =
          await biometricSignature.createKeys(keyAlias: alias, config: ifNone);
      expect(unknown.code, BiometricError.notAvailable);

      // None of these calls reached the platform's createKeys.
      expect(fakePlatform.lastCreateKeysConfig, isNull);
    });

    test('failIfExists finds a key under an empty name or one over 128 bytes',
        () async {
      final ifNone = CreateKeysConfig(failIfExists: true);
      for (final (alias, reason) in [
        ('', 'keyAlias must not be empty; pass null for the default alias'),
        ('a' * 129, 'keyAlias must be at most 128 UTF-8 bytes'),
        (invalid129Utf8Alias, 'keyAlias must be at most 128 UTF-8 bytes'),
      ]) {
        // Without such a key, the name is refused as before.
        final refused = await biometricSignature.createKeys(
            keyAlias: alias, config: ifNone);
        expect(refused.code, BiometricError.invalidInput);
        expect(refused.error, reason);

        fakePlatform.addCreatedAlias(alias);
        final existing = await biometricSignature.createKeys(
            keyAlias: alias, config: ifNone);
        expect(existing.code, BiometricError.keyAlreadyExists, reason: reason);
        expect(existing.error, 'A key with this alias already exists');

        // It still can't be replaced under that name.
        final replaced = await biometricSignature.createKeys(keyAlias: alias);
        expect(replaced.code, BiometricError.invalidInput);
        expect(replaced.error, reason);
        expect(await biometricSignature.biometricKeyExists(keyAlias: alias),
            isTrue);
      }
      expect(fakePlatform.lastCreateKeysConfig, isNull);
    });
  });

  group('input bounds and prompt validation', () {
    late BiometricSignature biometricSignature;
    late MockBiometricSignaturePlatform fakePlatform;

    setUp(() {
      biometricSignature = BiometricSignature();
      fakePlatform = MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;
    });

    test('validates keyTypes and attestationChallenge in createKeys', () async {
      expect(
        (await biometricSignature.createKeys(
          config: CreateKeysConfig(keyTypes: []),
        ))
            .code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.createKeys(
          config: CreateKeysConfig(attestationChallenge: Uint8List(0)),
        ))
            .code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.createKeys(
          config: CreateKeysConfig(attestationChallenge: Uint8List(129)),
        ))
            .code,
        BiometricError.invalidInput,
      );
      // Disabled mode ignores the challenge length check.
      expect(
        (await biometricSignature.createKeys(
          config: CreateKeysConfig(
            attestationChallenge: Uint8List(0),
            attestationMode: AttestationMode.disabled,
          ),
        ))
            .code,
        BiometricError.success,
      );
    });

    test('validates empty and oversized payloads plus HPKE info', () async {
      final oversizedBytes = Uint8List(16 * 1024 * 1024 + 1);
      final oversizedString = 'a' * (16 * 1024 * 1024 + 1);

      expect(
        (await biometricSignature.createSignature(payload: '')).code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.createSignature(payload: oversizedString))
            .code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.createSignatureFromBytes(
          payload: Uint8List(0),
        ))
            .code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.createSignatureFromBytes(
          payload: oversizedBytes,
        ))
            .code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.decrypt(
          payload: '   ',
          payloadFormat: PayloadFormat.base64,
        ))
            .code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.decrypt(
          payload: oversizedString,
          payloadFormat: PayloadFormat.base64,
        ))
            .code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.decryptBytes(payload: Uint8List(0))).code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.decryptBytes(payload: oversizedBytes)).code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.decrypt(
          payload: 'AA==',
          payloadFormat: PayloadFormat.base64,
          config: DecryptConfig(info: Uint8List(65536)),
        ))
            .code,
        BiometricError.invalidInput,
      );
      expect(
        (await biometricSignature.decryptBytes(
          payload: Uint8List.fromList([1]),
          config: DecryptConfig(info: Uint8List(65536)),
        ))
            .code,
        BiometricError.invalidInput,
      );
    });

    test('rejects unsafe or overly long prompt strings', () async {
      final badPrompts = [
        'line1\nline2',
        'bad\x00prompt',
        'bad\x7fprompt',
        'bad\u0085prompt',
        'bad\u2028prompt',
        'bad\u2029prompt',
        'bad\u202eprompt',
        'a' * 513,
      ];
      for (final prompt in badPrompts) {
        expect(
          (await biometricSignature.createKeys(promptMessage: prompt)).code,
          BiometricError.invalidInput,
        );
        expect(
          (await biometricSignature.createKeys(
            config: CreateKeysConfig(promptDescription: prompt),
          ))
              .code,
          BiometricError.invalidInput,
        );
        expect(
          (await biometricSignature.createSignature(
            payload: 'ok',
            config: CreateSignatureConfig(fallbackButtonText: prompt),
          ))
              .code,
          BiometricError.invalidInput,
        );
        expect(
          (await biometricSignature.createSignatureFromBytes(
            payload: Uint8List.fromList([1]),
            config: CreateSignatureConfig(cancelButtonText: prompt),
          ))
              .code,
          BiometricError.invalidInput,
        );
        expect(
          (await biometricSignature.decrypt(
            payload: 'AA==',
            payloadFormat: PayloadFormat.base64,
            config: DecryptConfig(promptSubtitle: prompt),
          ))
              .code,
          BiometricError.invalidInput,
        );
        expect(
          (await biometricSignature.decryptBytes(
            payload: Uint8List.fromList([1]),
            promptMessage: prompt,
          ))
              .code,
          BiometricError.invalidInput,
        );
        expect(
          (await biometricSignature.simplePrompt(
            promptMessage: 'Verify',
            config: SimplePromptConfig(description: prompt),
          ))
              .code,
          BiometricError.invalidInput,
        );
      }
    });
  });

  test('prompts accept the direction marks of Arabic, Hebrew and Persian text',
      () async {
    final biometricSignature = BiometricSignature();
    BiometricSignaturePlatform.instance = MockBiometricSignaturePlatform();
    // Amounts as package:intl formats them for he, fa and ar_EG, and an Arabic
    // letter mark.
    for (final text in [
      'Pay \u200f1,250.00\u00a0\u200f\u20aa',
      'Pay \u200e\u0631\u06cc\u0627\u0644\u06f1\u066c\u06f2\u06f5\u06f0',
      'Pay \u200f\u0661\u066c\u0662\u0665\u0660',
      'Pay \u061c-1,250.00',
    ]) {
      expect((await biometricSignature.createKeys(promptMessage: text)).code,
          BiometricError.success);
      expect(
          (await biometricSignature.createSignature(
            payload: 'ok',
            promptMessage: text,
            config: CreateSignatureConfig(
              promptSubtitle: text,
              promptDescription: text,
              cancelButtonText: text,
              fallbackButtonText: text,
            ),
          ))
              .code,
          BiometricError.success);
      expect(
          (await biometricSignature.decryptBytes(
            payload: Uint8List.fromList([1]),
            promptMessage: text,
          ))
              .code,
          BiometricError.success);
      expect((await biometricSignature.simplePrompt(promptMessage: text)).code,
          BiometricError.success);
    }
    // Overrides, embeddings and isolates can disguise a prompt.
    for (final unsafe in [
      0x202a, 0x202b, 0x202c, 0x202d, 0x202e, //
      0x2066, 0x2067, 0x2068, 0x2069,
    ]) {
      expect(
          (await biometricSignature.simplePrompt(
                  promptMessage: 'Pay ${String.fromCharCode(unsafe)}1'))
              .code,
          BiometricError.invalidInput,
          reason: unsafe.toRadixString(16));
    }
  });

  group('zeroizeBytes and withDecryptedBytes', () {
    late BiometricSignature biometricSignature;
    late MockBiometricSignaturePlatform fakePlatform;

    setUp(() {
      biometricSignature = BiometricSignature();
      fakePlatform = MockBiometricSignaturePlatform();
      BiometricSignaturePlatform.instance = fakePlatform;
    });

    test('zeroizeBytes clears mutable buffers and ignores unmodifiable views',
        () {
      final buf = Uint8List.fromList([1, 2, 3, 4]);
      zeroizeBytes(buf);
      expect(buf, [0, 0, 0, 0]);

      zeroizeBytes(Uint8List(0));
      final ro = Uint8List.fromList([9, 8]).asUnmodifiableView();
      zeroizeBytes(ro);
      expect(ro, [9, 8]);
    });

    test('withDecryptedBytes zeroizes plaintext on success and error',
        () async {
      Uint8List? seen;
      final out = await biometricSignature.withDecryptedBytes(
        payload: Uint8List.fromList([1, 2, 3]),
        action: (result) {
          seen = result.decryptedBytes;
          expect(seen, [3, 2, 1]);
          return seen!.length;
        },
      );
      expect(out, 3);
      expect(seen, [0, 0, 0]);

      Uint8List? seenOnError;
      await expectLater(
        biometricSignature.withDecryptedBytes<void>(
          payload: Uint8List.fromList([4, 5]),
          action: (result) {
            seenOnError = result.decryptedBytes;
            throw StateError('boom');
          },
        ),
        throwsStateError,
      );
      expect(seenOnError, [0, 0]);
    });

    test('clears the original buffer after an async callback replaces it',
        () async {
      late Uint8List original;
      final replacement = Uint8List.fromList([42]);
      await biometricSignature.withDecryptedBytes<void>(
        payload: Uint8List.fromList([1, 2]),
        action: (result) async {
          original = result.decryptedBytes!;
          result.decryptedBytes = replacement;
          await Future<void>.delayed(Duration.zero);
          expect(original, [2, 1]);
        },
      );
      expect(original, [0, 0]);
      expect(replacement, [42]);
    });

    test('sanitizes unexpected PlatformException during legacy alias lookup',
        () async {
      final throwing = _ThrowingMetadataPlatform();
      BiometricSignaturePlatform.instance = throwing;

      await expectLater(
        biometricSignature.createSignature(
          keyAlias: 'a' * 129,
          payload: 'data',
        ),
        throwsA(
          isA<PlatformException>()
              .having((e) => e.code, 'code', 'internalError')
              .having((e) => e.message, 'message', 'Key metadata lookup failed')
              .having((e) => e.details, 'details', isNull),
        ),
      );
    });
  });
}

class _ThrowingMetadataPlatform extends MockBiometricSignaturePlatform {
  @override
  Future<KeyInfo> getKeyInfo(
    String? keyAlias,
    bool checkValidity,
    KeyFormat keyFormat,
  ) async {
    throw PlatformException(
      code: 'internalError',
      message: 'secret native detail',
      details: {'path': '/secret'},
    );
  }
}
