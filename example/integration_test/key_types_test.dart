// Every KeyType against the device's real key storage, with keys that
// need no user authentication so nothing prompts.
//
// Run it on a device, simulator or desktop:
//
//   flutter test integration_test/key_types_test.dart -d <device>
//
// A type the device supports must create a key of exactly that algorithm
// whose signature verifies with the (independent, pure-Dart) verifier in
// examples_shared. A type it doesn't support must be rejected without
// touching the key already stored under the alias. Which tests run therefore
// depends on the device: they print what they skipped.
// On a known target, set --dart-define=EXPECT_ML_DSA=true or false to
// catch an unexpected capability change before any tests can skip.
//
// A key created to decrypt classically (RSA and P-256 keys can) must open
// what examples_shared seals to it, with the scheme a sender works out from
// the result alone.
//
// The keys that require authentication need a person: a device with a screen
// lock and an enrolled fingerprint or face, and someone to approve each
// prompt: one per supported type, then those of a P-256 key that decrypts
// (one to decrypt and, on Android, one to create it). Those tests only run
// when asked for:
//
//   flutter test integration_test/key_types_test.dart -d <device> \
//       --dart-define=BIOMETRIC=true
//
// (Simulators can't run them: they have no passcode, so no key that requires
// authentication can be created there, whatever its type.)
import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature/biometric_signature_platform_interface.dart'
    show BiometricSignaturePlatform;
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/ui.dart' show currentDevicePlatform;
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

const _alias = 'key_types_integration_test';

/// Whether to run the tests that prompt for a fingerprint or face.
const _biometric = bool.fromEnvironment('BIOMETRIC');

/// What the public key of each type says it is, when parsed.
const _expected = <KeyType, String>{
  KeyType.rsa2048: 'RSA 2048',
  KeyType.ecdsaP256: 'EC P-256',
  KeyType.rsa3072: 'RSA 3072',
  KeyType.ecdsaP384: 'EC P-384',
  KeyType.mlDsa65: 'ML-DSA-65',
  KeyType.mlDsa87: 'ML-DSA-87',
};

/// The types whose keys can decrypt classically: RSA with OAEP, P-256 with
/// ECIES.
const _decryptsClassically = [
  KeyType.rsa2048,
  KeyType.ecdsaP256,
  KeyType.rsa3072,
];

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final plugin = BiometricSignature();
  final isWindows = defaultTargetPlatform == TargetPlatform.windows;
  final isApple = defaultTargetPlatform == TargetPlatform.iOS ||
      defaultTargetPlatform == TargetPlatform.macOS;

  /// What a key created without asking for decryption reports: on iOS and
  /// macOS an RSA or P-256 key decrypts whether asked to or not; everywhere
  /// else such a key only signs.
  DecryptionAlgorithm? withoutAsking(KeyType type) =>
      isApple && _decryptsClassically.contains(type)
          ? DecryptionAlgorithm.classical
          : null;

  /// What a sender does with a `createKeys` or `getKeyInfo` result: work out
  /// the scheme from the names of the key's type and decryption algorithm.
  EncryptionScheme schemeFor({
    required KeyType? keyType,
    required String? publicKey,
    required String? decryptingPublicKey,
    required DecryptionAlgorithm? decryptionAlgorithm,
    required bool? isHybridMode,
  }) =>
      EncryptionTarget.resolve(
        platform: currentDevicePlatform(),
        keyType: keyType?.name,
        publicKey: publicKey,
        decryptingPublicKey: decryptingPublicKey,
        decryptionAlgorithm: decryptionAlgorithm?.name,
        isHybridMode: isHybridMode,
      );

  EncryptionScheme schemeOf(KeyCreationResult key) => schemeFor(
        keyType: key.keyType,
        publicKey: key.publicKey,
        decryptingPublicKey: key.decryptingPublicKey,
        decryptionAlgorithm: key.decryptionAlgorithm,
        isHybridMode: key.isHybridMode,
      );

  Future<KeyCreationResult> createAny(
    List<KeyType> keyTypes, {
    List<DecryptionAlgorithm>? decryptionAlgorithms,
  }) =>
      plugin.createKeys(
        keyAlias: _alias,
        config: CreateKeysConfig(
          keyTypes: keyTypes,
          requireAuthentication: false,
          decryptionAlgorithms: decryptionAlgorithms,
        ),
      );

  Future<KeyCreationResult> create(KeyType type) => createAny([type]);

  late Set<KeyType> supported;

  setUpAll(() async {
    supported = await plugin.supportedKeyTypes();
    if (const bool.hasEnvironment('EXPECT_ML_DSA')) {
      for (final type in [KeyType.mlDsa65, KeyType.mlDsa87]) {
        expect(supported.contains(type),
            const bool.fromEnvironment('EXPECT_ML_DSA'),
            reason: 'Unexpected support for $type');
      }
    }
    debugPrint('Supported key types: ${supported.map((t) => t.name).toList()}');
  });

  setUp(() => plugin.deleteKeys(keyAlias: _alias));
  tearDown(() => plugin.deleteKeys(keyAlias: _alias));

  testWidgets('every type is in the table', (_) async {
    expect(_expected.keys, KeyType.values);
  });

  testWidgets('native creation enforces the alias rules without Dart checks',
      (_) async {
    final platform = BiometricSignaturePlatform.instance;
    final alias = _alias.padRight(128, 'x');
    Future<KeyCreationResult> createDirectly(String name) =>
        platform.createKeys(
          name,
          CreateKeysConfig(
            keyTypes: [KeyType.rsa2048],
            requireAuthentication: false,
            failIfExists: true,
          ),
          KeyFormat.base64,
          null,
        );

    final created = await createDirectly(alias);
    expect(created.code, BiometricError.success, reason: created.error);
    addTearDown(() => platform.deleteKeys(alias));
    for (final invalid in ['${alias}x', '$_alias.invalid']) {
      final result = await createDirectly(invalid);
      if (result.code == BiometricError.success) {
        addTearDown(() => platform.deleteKeys(invalid));
      }
      expect(result.code, BiometricError.invalidInput, reason: result.error);
    }
    expect((await plugin.getKeyInfo(keyAlias: alias)).publicKey,
        created.publicKey);
  }, skip: isWindows);

  testWidgets('Apple skips RSA when a hardware-backed key is required',
      (_) async {
    Future<KeyCreationResult> createHardwareKey(List<KeyType>? types) =>
        plugin.createKeys(
          keyAlias: _alias,
          config: CreateKeysConfig(
            keyTypes: types,
            requireHardwareBacked: true,
            unlockedDeviceRequired: true,
            requireAuthentication: false,
          ),
        );
    final created =
        await createHardwareKey([KeyType.rsa2048, KeyType.ecdsaP256]);
    expect(created.code, BiometricError.success, reason: created.error);
    expect(created.keyType, KeyType.ecdsaP256);
    expect(created.securityLevel, KeySecurityLevel.secureEnclave);

    // The default RSA-only preference cannot satisfy the policy. Rejection
    // must happen before the existing key under the alias is replaced.
    expect((await createHardwareKey(null)).code, BiometricError.notSupported);
    expect((await plugin.getKeyInfo(keyAlias: _alias)).publicKey,
        created.publicKey);
  }, skip: !isApple);

  for (final type in KeyType.values) {
    final description = _expected[type]!;

    testWidgets('$type creates a $description key that signs and verifies',
        (_) async {
      // Asking about one type gives the same answer as asking about all.
      expect(await plugin.supportedKeyTypes({type}),
          supported.contains(type) ? {type} : isEmpty);
      if (!supported.contains(type)) {
        markTestSkipped('$type is not supported on this device');
        return;
      }

      final created = await create(type);
      expect(created.code, BiometricError.success, reason: created.error);
      expect(created.keyType, type);
      expect(created.decryptionAlgorithm, withoutAsking(type));
      expect(created.publicKey, isNotEmpty);
      // The key is what its type says.
      expect(
          ParsedPublicKey.parse(created.publicKey!).description, description);

      final info = await plugin.getKeyInfo(keyAlias: _alias);
      expect(info.exists, isTrue);
      expect(info.keyType, type);
      expect(info.decryptionAlgorithm, withoutAsking(type));
      expect(info.publicKey, created.publicKey);
      expect(info.securityLevel, created.securityLevel);
      expect(info.requiresAuthentication, isFalse);
      expect(await plugin.listKeyAliases(), contains(_alias));

      final payload = Uint8List.fromList(utf8.encode('payload for $type'));
      final signed = await plugin.createSignatureFromBytes(
        payload: payload,
        keyAlias: _alias,
      );
      expect(signed.code, BiometricError.success, reason: signed.error);
      expect(signed.keyType, type);
      expect(signed.publicKey, created.publicKey);

      final outcome = verifySignature(
        publicKey: created.publicKey!,
        message: payload,
        signature: signed.signatureBytes!,
      );
      expect(outcome.isValid, isTrue, reason: outcome.message);

      final tampered = verifySignature(
        publicKey: created.publicKey!,
        message: [...payload, 0],
        signature: signed.signatureBytes!,
      );
      expect(tampered.isValid, isFalse);

      debugPrint('$type: ${created.securityLevel}, '
          '${signed.signatureBytes!.length}-byte signature verified');

      await plugin.deleteKeys(keyAlias: _alias);
      expect((await plugin.getKeyInfo(keyAlias: _alias)).exists, isFalse);
      expect(await plugin.listKeyAliases(), isNot(contains(_alias)));
    });
  }

  testWidgets('an unsupported type is rejected and changes nothing', (_) async {
    // On Windows that includes P-256: no type is replaced by another.
    final unsupported = KeyType.values.toSet().difference(supported);
    if (unsupported.isEmpty) {
      markTestSkipped('This device supports every key type');
      return;
    }

    final existing = await create(KeyType.rsa2048);
    expect(existing.code, BiometricError.success, reason: existing.error);

    for (final type in unsupported) {
      final rejected = await create(type);
      expect(rejected.code, BiometricError.notSupported, reason: '$type');
      expect(rejected.publicKey, isNull);
    }
    final none = await createAny(unsupported.toList());
    expect(none.code, BiometricError.notSupported);
    final empty = await createAny([]);
    expect(empty.code, BiometricError.invalidInput);

    final info = await plugin.getKeyInfo(keyAlias: _alias);
    expect(info.exists, isTrue);
    expect(info.publicKey, existing.publicKey);
  });

  testWidgets('createKeys takes the first key type the device supports',
      (_) async {
    // Every type, strongest first: whatever this device has, it gets the
    // first one of them.
    const preference = [
      KeyType.mlDsa87,
      KeyType.mlDsa65,
      KeyType.ecdsaP384,
      KeyType.rsa3072,
      KeyType.ecdsaP256,
      KeyType.rsa2048,
    ];
    final expected = preference.firstWhere(supported.contains);
    final created = await createAny(preference);
    expect(created.code, BiometricError.success, reason: created.error);
    expect(created.keyType, expected);
    expect((await plugin.getKeyInfo(keyAlias: _alias)).keyType, expected);

    // Unsupported types in front are skipped, in any number.
    final unsupported = KeyType.values.toSet().difference(supported);
    final behind = await createAny([...unsupported, KeyType.rsa2048]);
    expect(behind.code, BiometricError.success, reason: behind.error);
    expect(behind.keyType, KeyType.rsa2048);
    debugPrint('First supported of ${preference.map((t) => t.name).toList()}: '
        '${expected.name}');
  });

  testWidgets('classical decryption skips the types that only sign', (_) async {
    const classical = [DecryptionAlgorithm.classical];
    final decryption = await plugin.supportedDecryptionAlgorithms();
    if (isWindows) {
      // Windows Hello keys never decrypt: asking for it creates nothing.
      expect(decryption, isEmpty);
      final refused =
          await createAny([KeyType.rsa2048], decryptionAlgorithms: classical);
      expect(refused.code, BiometricError.notSupported);
      return;
    }
    expect(decryption, contains(DecryptionAlgorithm.classical));
    final existing = await create(KeyType.rsa2048);
    expect(existing.code, BiometricError.success, reason: existing.error);

    // None of these can decrypt that way, so nothing is created, and no
    // signing-only key takes their place.
    final rejected = await createAny(
      [KeyType.ecdsaP384, KeyType.mlDsa65, KeyType.mlDsa87],
      decryptionAlgorithms: classical,
    );
    expect(rejected.code, BiometricError.notSupported);
    expect((await plugin.getKeyInfo(keyAlias: _alias)).publicKey,
        existing.publicKey);

    // With a type that can behind them, that one is created.
    final created = await createAny(
      [KeyType.mlDsa65, KeyType.ecdsaP384, KeyType.rsa2048],
      decryptionAlgorithms: classical,
    );
    expect(created.code, BiometricError.success, reason: created.error);
    expect(created.keyType, KeyType.rsa2048);
    expect(created.decryptionAlgorithm, DecryptionAlgorithm.classical);
    expect((await plugin.getKeyInfo(keyAlias: _alias)).decryptionAlgorithm,
        DecryptionAlgorithm.classical);
  });

  for (final type in _decryptsClassically) {
    testWidgets('$type created to decrypt classically opens what is sealed',
        (_) async {
      if (isWindows) {
        markTestSkipped('Windows Hello keys cannot decrypt');
        return;
      }
      if (!supported.contains(type)) {
        markTestSkipped('$type is not supported on this device');
        return;
      }
      final created = await createAny(
        [type],
        decryptionAlgorithms: const [DecryptionAlgorithm.classical],
      );
      expect(created.code, BiometricError.success, reason: created.error);
      expect(created.keyType, type);
      expect(created.decryptionAlgorithm, DecryptionAlgorithm.classical);

      final scheme = schemeOf(created);
      expect(scheme.isSupported, isTrue, reason: scheme.description);

      // getKeyInfo describes the same key: a sender gets the same scheme
      // from it.
      final info = await plugin.getKeyInfo(keyAlias: _alias);
      expect(info.keyType, type);
      expect(info.decryptionAlgorithm, DecryptionAlgorithm.classical);
      expect(
        schemeFor(
          keyType: info.keyType,
          publicKey: info.publicKey,
          decryptingPublicKey: info.decryptingPublicKey,
          decryptionAlgorithm: info.decryptionAlgorithm,
          isHybridMode: info.isHybridMode,
        ).toJson(),
        scheme.toJson(),
      );

      final secret = 'sealed for ${type.name} ✓';
      final opened = await plugin.decrypt(
        payload: scheme.encryptToBase64(secret),
        payloadFormat: PayloadFormat.base64,
        keyAlias: _alias,
      );
      expect(opened.code, BiometricError.success, reason: opened.error);
      expect(opened.decryptedData, secret);

      // The alias still signs.
      final payload = Uint8List.fromList(utf8.encode('signed by $type'));
      final signed = await plugin.createSignatureFromBytes(
        payload: payload,
        keyAlias: _alias,
      );
      expect(signed.code, BiometricError.success, reason: signed.error);
      expect(signed.keyType, type);
      final outcome = verifySignature(
        publicKey: created.publicKey!,
        message: payload,
        signature: signed.signatureBytes!,
      );
      expect(outcome.isValid, isTrue, reason: outcome.message);
      debugPrint('$type: opened ${scheme.label}');
    });
  }

  // On Android such a key has two parts, and creating one that requires
  // authentication prompts.
  group('replacing a P-256 key that decrypts', () {
    const classical = [DecryptionAlgorithm.classical];
    final isAndroid = defaultTargetPlatform == TargetPlatform.android;

    Future<void> expectOpens(KeyCreationResult key) async {
      final opened = await plugin.decrypt(
        payload: schemeOf(key).encryptToBase64('sealed'),
        payloadFormat: PayloadFormat.base64,
        keyAlias: _alias,
      );
      expect(opened.code, BiometricError.success, reason: opened.error);
      expect(opened.decryptedData, 'sealed');
    }

    testWidgets('leaves the alias with the new key', (_) async {
      if (!isAndroid) {
        markTestSkipped('Android only');
        return;
      }
      final first =
          await createAny([KeyType.ecdsaP256], decryptionAlgorithms: classical);
      final second =
          await createAny([KeyType.ecdsaP256], decryptionAlgorithms: classical);
      expect(second.code, BiometricError.success, reason: second.error);
      expect(second.decryptingPublicKey, isNot(first.decryptingPublicKey));
      await expectOpens(second);
    });

    testWidgets('keeps the old key if the prompt cannot be shown', (_) async {
      if (!isAndroid) {
        markTestSkipped('Android only');
        return;
      }
      if ((await plugin.biometricAuthAvailable()).canAuthenticate == true) {
        markTestSkipped('A fingerprint or face is enrolled: it would prompt');
        return;
      }
      final existing =
          await createAny([KeyType.ecdsaP256], decryptionAlgorithms: classical);
      expect(existing.code, BiometricError.success, reason: existing.error);
      final refused = await plugin.createKeys(
        keyAlias: _alias,
        config: CreateKeysConfig(
          keyTypes: [KeyType.ecdsaP256],
          decryptionAlgorithms: classical,
        ),
      );
      expect(refused.code, isNot(BiometricError.success));
      await expectOpens(existing);
    });
  });

  group('with authentication (approve each prompt)', () {
    for (final type in KeyType.values) {
      testWidgets('$type signs after one prompt', (_) async {
        if (!supported.contains(type)) {
          markTestSkipped('$type is not supported on this device');
          return;
        }

        // Creating the key must not prompt: only using it does.
        final created = await plugin.createKeys(
          keyAlias: _alias,
          config: CreateKeysConfig(keyTypes: [type]),
        );
        expect(created.code, BiometricError.success, reason: created.error);
        expect(created.keyType, type);

        final info = await plugin.getKeyInfo(
          keyAlias: _alias,
          checkValidity: true,
        );
        expect(info.exists, isTrue);
        expect(info.isValid, isTrue);
        expect(info.keyType, type);
        expect(info.requiresAuthentication, isTrue);
        if (!isWindows) {
          expect(info.invalidatedByBiometricEnrollment, isTrue);
          expect(info.allowsDeviceCredentials, isFalse);
        }

        final payload = Uint8List.fromList(utf8.encode('signed by a person'));
        final signed = await plugin.createSignatureFromBytes(
          payload: payload,
          keyAlias: _alias,
          promptMessage: 'Approve to sign with ${type.name}',
        );
        expect(signed.code, BiometricError.success, reason: signed.error);
        expect(signed.keyType, type);
        if (!isWindows) {
          expect(signed.authenticationType, AuthenticationType.biometric);
        }
        final outcome = verifySignature(
          publicKey: created.publicKey!,
          message: payload,
          signature: signed.signatureBytes!,
        );
        expect(outcome.isValid, isTrue, reason: outcome.message);
      }, timeout: const Timeout(Duration(minutes: 3)));
    }

    testWidgets('a P-256 key created to decrypt classically decrypts',
        (_) async {
      if (isWindows) {
        markTestSkipped('Windows Hello keys cannot decrypt');
        return;
      }
      if (!supported.contains(KeyType.ecdsaP256)) {
        markTestSkipped('KeyType.ecdsaP256 is not supported on this device');
        return;
      }
      // On Android this is a hybrid key: creating it prompts once, before
      // anything is replaced. On iOS and macOS only decrypting prompts.
      final created = await plugin.createKeys(
        keyAlias: _alias,
        promptMessage: 'Approve to create a key that decrypts',
        config: CreateKeysConfig(
          keyTypes: [KeyType.ecdsaP256],
          decryptionAlgorithms: [DecryptionAlgorithm.classical],
        ),
      );
      expect(created.code, BiometricError.success, reason: created.error);
      expect(created.keyType, KeyType.ecdsaP256);
      expect(created.decryptionAlgorithm, DecryptionAlgorithm.classical);

      final scheme = schemeOf(created);
      expect(scheme.isSupported, isTrue, reason: scheme.description);
      const secret = 'opened by a person';
      final opened = await plugin.decrypt(
        payload: scheme.encryptToBase64(secret),
        payloadFormat: PayloadFormat.base64,
        keyAlias: _alias,
        promptMessage: 'Approve to decrypt',
      );
      expect(opened.code, BiometricError.success, reason: opened.error);
      expect(opened.decryptedData, secret);
    }, timeout: const Timeout(Duration(minutes: 3)));
  },
      skip: _biometric
          ? false
          : 'Needs a person: pass --dart-define=BIOMETRIC=true');

  testWidgets('an ML-DSA key cannot decrypt', (_) async {
    if (!supported.contains(KeyType.mlDsa65)) {
      markTestSkipped('ML-DSA is not supported on this device');
      return;
    }
    final created = await create(KeyType.mlDsa65);
    expect(created.code, BiometricError.success, reason: created.error);

    final decrypted = await plugin.decrypt(
      payload: base64Encode(List<int>.filled(256, 1)),
      payloadFormat: PayloadFormat.base64,
      keyAlias: _alias,
    );
    expect(decrypted.code, BiometricError.notSupported);
  });
}
