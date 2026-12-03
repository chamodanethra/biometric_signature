// Every SignatureType against the device's real key storage, with keys that
// need no user authentication so nothing prompts.
//
// Run it on a device, simulator or desktop:
//
//   flutter test integration_test/signature_types_test.dart -d <device>
//
// A type the device supports must create a key of exactly that algorithm
// whose signature verifies with the (independent, pure-Dart) verifier in
// examples_shared. A type it doesn't support must be rejected without
// touching the key already stored under the alias. Which tests run therefore
// depends on the device: they print what they skipped.
//
// The keys that require authentication need a person: a device with a screen
// lock and an enrolled fingerprint or face, and someone to approve one prompt
// per supported type. Those tests only run when asked for:
//
//   flutter test integration_test/signature_types_test.dart -d <device> \
//       --dart-define=BIOMETRIC=true
//
// (Simulators can't run them: they have no passcode, so no key that requires
// authentication can be created there, whatever its type.)
import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

const _alias = 'signature_types_integration_test';

/// Whether to run the tests that prompt for a fingerprint or face.
const _biometric = bool.fromEnvironment('BIOMETRIC');

/// What a key of each type reports about itself.
const _expected = <SignatureType, (String algorithm, int keySize)>{
  SignatureType.rsa: ('RSA', 2048),
  SignatureType.ecdsa: ('EC', 256),
  SignatureType.rsa3072: ('RSA', 3072),
  SignatureType.ecdsaP384: ('EC', 384),
  SignatureType.mlDsa65: ('ML-DSA-65', 15616),
  SignatureType.mlDsa87: ('ML-DSA-87', 20736),
};

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final plugin = BiometricSignature();
  final isWindows = defaultTargetPlatform == TargetPlatform.windows;

  Future<KeyCreationResult> create(
    SignatureType type, {
    bool enableDecryption = false,
  }) =>
      plugin.createKeys(
        keyAlias: _alias,
        config: CreateKeysConfig(
          signatureType: type,
          requireAuthentication: false,
          enableDecryption: enableDecryption,
        ),
      );

  setUp(() => plugin.deleteKeys(keyAlias: _alias));
  tearDown(() => plugin.deleteKeys(keyAlias: _alias));

  testWidgets('every type is in the table', (_) async {
    expect(_expected.keys, SignatureType.values);
  });

  for (final type in SignatureType.values) {
    final (algorithm, keySize) = _expected[type]!;

    testWidgets('$type creates a $algorithm key that signs and verifies',
        (_) async {
      if (!await plugin.isSignatureTypeSupported(type)) {
        markTestSkipped('$type is not supported on this device');
        return;
      }

      final created = await create(type);
      expect(created.code, BiometricError.success, reason: created.error);
      expect(created.algorithm, algorithm);
      expect(created.keySize, keySize);
      expect(created.publicKey, isNotEmpty);

      final info = await plugin.getKeyInfo(keyAlias: _alias);
      expect(info.exists, isTrue);
      expect(info.algorithm, algorithm);
      expect(info.keySize, keySize);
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
      expect(signed.algorithm, algorithm);
      expect(signed.keySize, keySize);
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
    final unsupported = <SignatureType>[
      for (final type in SignatureType.values)
        if (!await plugin.isSignatureTypeSupported(type)) type,
    ];
    // Windows creates an RSA key for ecdsa, as it always has.
    if (isWindows) unsupported.remove(SignatureType.ecdsa);
    if (unsupported.isEmpty) {
      markTestSkipped('This device supports every signature type');
      return;
    }

    final existing = await create(SignatureType.rsa);
    expect(existing.code, BiometricError.success, reason: existing.error);

    for (final type in unsupported) {
      final rejected = await create(type);
      expect(rejected.code, BiometricError.notSupported, reason: '$type');
      expect(rejected.publicKey, isNull);
    }

    final info = await plugin.getKeyInfo(keyAlias: _alias);
    expect(info.exists, isTrue);
    expect(info.publicKey, existing.publicKey);
  });

  testWidgets('a type that cannot decrypt rejects enableDecryption', (_) async {
    if (isWindows) {
      markTestSkipped('Windows ignores enableDecryption');
      return;
    }
    final existing = await create(SignatureType.rsa);
    expect(existing.code, BiometricError.success, reason: existing.error);

    for (final type in [
      SignatureType.ecdsaP384,
      SignatureType.mlDsa65,
      SignatureType.mlDsa87,
    ]) {
      final rejected = await create(type, enableDecryption: true);
      expect(rejected.code, BiometricError.invalidInput, reason: '$type');
    }

    final info = await plugin.getKeyInfo(keyAlias: _alias);
    expect(info.publicKey, existing.publicKey);
  });

  group('with authentication (approve each prompt)', () {
    for (final type in SignatureType.values) {
      final (algorithm, keySize) = _expected[type]!;

      testWidgets('$type signs after one prompt', (_) async {
        if (!await plugin.isSignatureTypeSupported(type)) {
          markTestSkipped('$type is not supported on this device');
          return;
        }

        // Creating the key must not prompt: only using it does.
        final created = await plugin.createKeys(
          keyAlias: _alias,
          config: CreateKeysConfig(signatureType: type),
        );
        expect(created.code, BiometricError.success, reason: created.error);
        expect(created.algorithm, algorithm);
        expect(created.keySize, keySize);

        final info = await plugin.getKeyInfo(
          keyAlias: _alias,
          checkValidity: true,
        );
        expect(info.exists, isTrue);
        expect(info.isValid, isTrue);
        expect(info.algorithm, algorithm);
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
        expect(signed.algorithm, algorithm);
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
  },
      skip: _biometric
          ? false
          : 'Needs a person: pass --dart-define=BIOMETRIC=true');

  testWidgets('an ML-DSA key cannot decrypt', (_) async {
    if (!await plugin.isSignatureTypeSupported(SignatureType.mlDsa65)) {
      markTestSkipped('ML-DSA is not supported on this device');
      return;
    }
    final created = await create(SignatureType.mlDsa65);
    expect(created.code, BiometricError.success, reason: created.error);

    final decrypted = await plugin.decrypt(
      payload: base64Encode(List<int>.filled(256, 1)),
      payloadFormat: PayloadFormat.base64,
      keyAlias: _alias,
    );
    expect(decrypted.code, BiometricError.notSupported);
  });
}
