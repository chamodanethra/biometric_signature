// X-Wing decryption keys (DecryptionAlgorithm.xWing) against the device's real
// key storage, with keys that need no user authentication so nothing prompts.
//
// Run it on a device, simulator or desktop:
//
//   flutter test integration_test/xwing_decryption_test.dart -d <device>
//
// Payloads are sealed here, in Dart, with the HPKE implementation of
// examples_shared, which is tested against Go, CryptoKit and Bouncy Castle.
// The plugin has to open them: that exercises the platform's whole path, from
// the stored seed through X-Wing and HPKE to the plaintext. Where X-Wing keys
// aren't supported (Windows, or an Android build without the native
// library), the tests check that the request is refused cleanly instead.
// CI passes --dart-define=EXPECT_XWING=true (or false) to fail if a broken
// build would otherwise report unsupported and skip every decryption.
//
// The keys that require authentication need a person: a device with a screen
// lock and an enrolled fingerprint or face, and someone to approve each
// prompt. Those tests only run when asked for:
//
//   flutter test integration_test/xwing_decryption_test.dart -d <device> \
//       --dart-define=BIOMETRIC=true
//
// Add --dart-define=DEVICE_CREDENTIAL=true to create those keys so that the
// PIN, pattern or password unlocks them too: on an emulator with a screen
// lock but no fingerprint, the prompt then asks for the PIN.
import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

const _alias = 'xwing_integration_test';

/// Whether to run the tests that prompt for a fingerprint or face.
const _biometric = bool.fromEnvironment('BIOMETRIC');

/// Whether the keys that require authentication also accept the device
/// credential.
const _deviceCredential = bool.fromEnvironment('DEVICE_CREDENTIAL');

/// What precedes the raw key in an X-Wing SubjectPublicKeyInfo: the OID
/// 1.3.6.1.4.1.62253.25722 and the BIT STRING header.
const _spkiPrefix = '308204d4300d060b2b0601040183e62d81c87a038204c100';

/// The raw X-Wing public key inside the base64 SubjectPublicKeyInfo the
/// plugin reports.
Uint8List _rawPublicKey(String? decryptingPublicKey) {
  final spki = base64.decode(decryptingPublicKey!);
  expect(spki, hasLength(24 + XWing.publicKeyLength));
  expect(toHex(spki.sublist(0, 24)), _spkiPrefix);
  return Uint8List.sublistView(spki, 24);
}

Uint8List _utf8(String text) => Uint8List.fromList(utf8.encode(text));

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final plugin = BiometricSignature();

  Future<KeyCreationResult> create({
    KeyType type = KeyType.ecdsaP256,
    List<DecryptionAlgorithm> algorithms = const [DecryptionAlgorithm.xWing],
    bool requireAuthentication = false,
  }) =>
      plugin.createKeys(
        keyAlias: _alias,
        config: CreateKeysConfig(
          keyTypes: [type],
          requireAuthentication: requireAuthentication,
          useDeviceCredentials: requireAuthentication && _deviceCredential,
          decryptionAlgorithms: algorithms,
        ),
      );

  late bool supported;
  late Set<KeyType> supportedKeyTypes;

  setUpAll(() async {
    supported = (await plugin.supportedDecryptionAlgorithms())
        .contains(DecryptionAlgorithm.xWing);
    if (const bool.hasEnvironment('EXPECT_XWING')) {
      expect(supported, const bool.fromEnvironment('EXPECT_XWING'),
          reason: 'Unexpected X-Wing provider availability');
    }
    supportedKeyTypes = await plugin.supportedKeyTypes();
    debugPrint('X-Wing decryption keys supported: $supported');
  });
  setUp(() => plugin.deleteKeys(keyAlias: _alias));
  tearDown(() => plugin.deleteKeys(keyAlias: _alias));

  testWidgets('an unsupported X-Wing request is refused and changes nothing',
      (_) async {
    if (supported) {
      markTestSkipped('X-Wing keys are supported on this device');
      return;
    }
    final before = await create(algorithms: const []);
    final refused = await create();
    expect(refused.code, BiometricError.notSupported);
    expect(refused.error, isNotEmpty);
    expect(refused.decryptingPublicKey, isNull);
    // The key that was there is still there, unchanged.
    if (before.code == BiometricError.success) {
      final info = await plugin.getKeyInfo(keyAlias: _alias);
      expect(info.exists, isTrue);
      expect(info.publicKey, before.publicKey);
    }
  });

  for (final type in KeyType.values) {
    testWidgets('an X-Wing key beside a $type key decrypts HPKE payloads',
        (_) async {
      if (!supported) {
        markTestSkipped('X-Wing keys are not supported on this device');
        return;
      }
      if (!supportedKeyTypes.contains(type)) {
        markTestSkipped('$type is not supported on this device');
        return;
      }

      final created = await create(type: type);
      expect(created.code, BiometricError.success, reason: created.error);
      expect(created.isHybridMode, isTrue);
      expect(created.keyType, type);
      expect(created.decryptionAlgorithm, DecryptionAlgorithm.xWing);
      expect(created.decryptingPublicKey, isNot(created.publicKey));
      final publicKey = _rawPublicKey(created.decryptingPublicKey);

      // getKeyInfo reports the same keys, without a prompt.
      final info = await plugin.getKeyInfo(keyAlias: _alias);
      expect(info.exists, isTrue);
      expect(info.keyType, type);
      expect(info.publicKey, created.publicKey);
      expect(info.isHybridMode, isTrue);
      expect(info.decryptionAlgorithm, DecryptionAlgorithm.xWing);
      expect(info.decryptingPublicKey, created.decryptingPublicKey);
      final checked =
          await plugin.getKeyInfo(keyAlias: _alias, checkValidity: true);
      expect(checked.isValid, isTrue);
      expect(await plugin.listKeyAliases(), contains(_alias));

      // Bytes in, bytes out: a plaintext no string could carry.
      final binary = Uint8List.fromList([0x00, 0xff, 0xfe, 0x80, 0x01]);
      final asBytes = await plugin.decryptBytes(
        payload: HpkeXWing.seal(publicKey, binary),
        keyAlias: _alias,
      );
      expect(asBytes.code, BiometricError.success, reason: asBytes.error);
      expect(asBytes.decryptedBytes, binary);
      expect(asBytes.decryptedData, isNull);

      // Text through decrypt(), in every payload format.
      for (final format in PayloadFormat.values) {
        final sealed =
            HpkeXWing.seal(publicKey, _utf8('secret ✓ ${format.name}'));
        final asText = await plugin.decrypt(
          payload: format == PayloadFormat.hex
              ? toHex(sealed)
              : base64.encode(sealed),
          payloadFormat: format,
          keyAlias: _alias,
        );
        expect(asText.code, BiometricError.success, reason: asText.error);
        expect(asText.decryptedData, 'secret ✓ ${format.name}');
        expect(asText.decryptedBytes, isNull);
      }

      // An empty plaintext and a long one.
      for (final length in [0, 100000]) {
        final plaintext =
            Uint8List.fromList(List.generate(length, (i) => (i * 31) & 0xff));
        final result = await plugin.decryptBytes(
          payload: HpkeXWing.seal(publicKey, plaintext),
          keyAlias: _alias,
        );
        expect(result.code, BiometricError.success, reason: result.error);
        expect(result.decryptedBytes, plaintext);
      }
    });
  }

  testWidgets('the HPKE info has to match', (_) async {
    if (!supported) {
      markTestSkipped('X-Wing keys are not supported on this device');
      return;
    }
    final publicKey = _rawPublicKey((await create()).decryptingPublicKey);
    final info = _utf8('integration-test/v1');
    final plaintext = _utf8('bound to its purpose');
    final bound = HpkeXWing.seal(publicKey, plaintext, info: info);

    final opened = await plugin.decryptBytes(
      payload: bound,
      keyAlias: _alias,
      config: DecryptConfig(info: info),
    );
    expect(opened.code, BiometricError.success, reason: opened.error);
    expect(opened.decryptedBytes, plaintext);

    final without = await plugin.decryptBytes(payload: bound, keyAlias: _alias);
    expect(without.code, BiometricError.invalidInput);
    expect(without.decryptedBytes, isNull);

    final wrong = await plugin.decryptBytes(
      payload: bound,
      keyAlias: _alias,
      config: DecryptConfig(info: _utf8('integration-test/v2')),
    );
    expect(wrong.code, BiometricError.invalidInput);

    // An empty info is the same as none.
    final unbound = HpkeXWing.seal(publicKey, plaintext);
    final empty = await plugin.decryptBytes(
      payload: unbound,
      keyAlias: _alias,
      config: DecryptConfig(info: Uint8List(0)),
    );
    expect(empty.code, BiometricError.success, reason: empty.error);

    final tooLong = await plugin.decryptBytes(
      payload: unbound,
      keyAlias: _alias,
      config: DecryptConfig(info: Uint8List(65536)),
    );
    expect(tooLong.code, BiometricError.invalidInput);
  });

  testWidgets('what is not a payload for this key is invalid input', (_) async {
    if (!supported) {
      markTestSkipped('X-Wing keys are not supported on this device');
      return;
    }
    final publicKey = _rawPublicKey((await create()).decryptingPublicKey);
    final sealed = HpkeXWing.seal(publicKey, _utf8('tamper'));

    Future<void> rejected(Uint8List payload, String what) async {
      final result =
          await plugin.decryptBytes(payload: payload, keyAlias: _alias);
      expect(result.code, BiometricError.invalidInput, reason: what);
      expect(result.decryptedBytes, isNull, reason: what);
    }

    await rejected(Uint8List(0), 'empty');
    await rejected(Uint8List(1135), 'shorter than a key and a tag');
    await rejected(sealed.sublist(0, sealed.length - 1), 'truncated');
    // The ML-KEM ciphertext, the X25519 share, the ciphertext, the tag.
    for (final index in [0, 1087, 1088, 1119, 1120, sealed.length - 1]) {
      await rejected(
          Uint8List.fromList(sealed)..[index] ^= 1, 'byte $index changed');
    }
    // Sealed to another X-Wing key.
    final other = XWing.publicKey(Uint8List(32));
    await rejected(HpkeXWing.seal(other, _utf8('x')), 'sealed to another key');

    // decrypt() returns text, and says so when the plaintext isn't.
    final notText = await plugin.decrypt(
      payload: base64
          .encode(HpkeXWing.seal(publicKey, Uint8List.fromList([0xff, 0xfe]))),
      payloadFormat: PayloadFormat.base64,
      keyAlias: _alias,
    );
    expect(notText.code, BiometricError.invalidInput);
    expect(notText.decryptedData, isNull);
  });

  testWidgets('the alias decrypts X-Wing payloads only', (_) async {
    if (!supported) {
      markTestSkipped('X-Wing keys are not supported on this device');
      return;
    }
    // With or without classical decryption as a second choice: X-Wing is
    // listed first and supported, so it is what the alias decrypts with.
    for (final algorithms in const [
      [DecryptionAlgorithm.xWing],
      [DecryptionAlgorithm.xWing, DecryptionAlgorithm.classical],
    ]) {
      final created =
          await create(type: KeyType.rsa2048, algorithms: algorithms);
      expect(created.code, BiometricError.success, reason: created.error);
      expect(created.decryptionAlgorithm, DecryptionAlgorithm.xWing);
      expect(created.keyType, KeyType.rsa2048);

      // What a sender would encrypt to the RSA signing key is refused.
      final rsa = ParsedPublicKey.parse(created.publicKey!);
      final oaep = rsaOaepEncrypt(
        key: rsa as RsaPublicKeyInfo,
        message: _utf8('classical'),
        params: defaultTargetPlatform == TargetPlatform.android
            ? RsaOaepParameters.android
            : RsaOaepParameters.apple,
      );
      final classical =
          await plugin.decryptBytes(payload: oaep, keyAlias: _alias);
      expect(classical.code, BiometricError.invalidInput);

      // And the RSA key still signs.
      final signed = await plugin.createSignature(
        payload: 'still signs',
        keyAlias: _alias,
      );
      expect(signed.code, BiometricError.success, reason: signed.error);
    }
  });

  testWidgets('a classical key rejects an HPKE info', (_) async {
    if (!(await plugin.supportedDecryptionAlgorithms())
        .contains(DecryptionAlgorithm.classical)) {
      markTestSkipped('This platform has no decryption at all');
      return;
    }
    final created = await create(
      type: KeyType.rsa2048,
      algorithms: const [DecryptionAlgorithm.classical],
    );
    expect(created.code, BiometricError.success, reason: created.error);
    expect(created.decryptionAlgorithm, DecryptionAlgorithm.classical);
    final result = await plugin.decryptBytes(
      payload: Uint8List(256),
      keyAlias: _alias,
      config: DecryptConfig(info: _utf8('x')),
    );
    expect(result.code, BiometricError.invalidInput);
  });

  testWidgets('deleting or replacing the key removes the X-Wing key',
      (_) async {
    if (!supported) {
      markTestSkipped('X-Wing keys are not supported on this device');
      return;
    }
    final first = await create();
    final firstKey = _rawPublicKey(first.decryptingPublicKey);

    // A new key under the same alias gets a new X-Wing key.
    final second = await create();
    final secondKey = _rawPublicKey(second.decryptingPublicKey);
    expect(secondKey, isNot(firstKey));
    final stale = await plugin.decryptBytes(
      payload: HpkeXWing.seal(firstKey, _utf8('for the old key')),
      keyAlias: _alias,
    );
    expect(stale.code, BiometricError.invalidInput);

    // A classical key under the same alias has none.
    final classical =
        await create(algorithms: const [DecryptionAlgorithm.classical]);
    expect(classical.code, BiometricError.success, reason: classical.error);
    expect(classical.decryptionAlgorithm, DecryptionAlgorithm.classical);
    final info = await plugin.getKeyInfo(keyAlias: _alias);
    expect(info.decryptionAlgorithm, DecryptionAlgorithm.classical);

    // And after deletion nothing is left.
    await create();
    expect(await plugin.deleteKeys(keyAlias: _alias), isTrue);
    expect((await plugin.getKeyInfo(keyAlias: _alias)).exists, isFalse);
    final gone = await plugin.decryptBytes(
      payload: HpkeXWing.seal(secondKey, _utf8('x')),
      keyAlias: _alias,
    );
    expect(gone.code, BiometricError.keyNotFound);
    expect(await plugin.listKeyAliases(), isNot(contains(_alias)));
  });

  testWidgets('concurrent failIfExists creates exactly one consistent pair',
      (_) async {
    if (!supported) {
      markTestSkipped('X-Wing keys are not supported on this device');
      return;
    }
    final attempts = await Future.wait(List.generate(
      3,
      (_) => plugin.createKeys(
        keyAlias: _alias,
        config: CreateKeysConfig(
          keyTypes: [KeyType.ecdsaP256],
          requireAuthentication: false,
          decryptionAlgorithms: [DecryptionAlgorithm.xWing],
          failIfExists: true,
        ),
      ),
    ));
    expect(
        attempts.map((r) => r.code),
        unorderedEquals([
          BiometricError.success,
          BiometricError.keyAlreadyExists,
          BiometricError.keyAlreadyExists,
        ]));
    final first = attempts.singleWhere((r) => r.code == BiometricError.success);
    final stored =
        await plugin.getKeyInfo(keyAlias: _alias, checkValidity: true);
    expect(stored.publicKey, first.publicKey);
    expect(stored.decryptingPublicKey, first.decryptingPublicKey);
    expect(stored.isValid, isTrue);
    final message = _utf8('concurrent create');
    final payload =
        HpkeXWing.seal(_rawPublicKey(first.decryptingPublicKey), message);
    final opened =
        await plugin.decryptBytes(payload: payload, keyAlias: _alias);
    expect(opened.decryptedBytes, message, reason: opened.error);
  });

  group('with authentication (approve each prompt)', () {
    testWidgets('an X-Wing key decrypts after one prompt', (_) async {
      if (!supported) {
        markTestSkipped('X-Wing keys are not supported on this device');
        return;
      }
      // No prompt to create it.
      final created = await create(requireAuthentication: true);
      expect(created.code, BiometricError.success, reason: created.error);
      final publicKey = _rawPublicKey(created.decryptingPublicKey);
      final info =
          await plugin.getKeyInfo(keyAlias: _alias, checkValidity: true);
      expect(info.requiresAuthentication, isTrue);
      expect(info.isValid, isTrue);
      if (info.allowsDeviceCredentials == true) {
        expect(info.invalidatedByBiometricEnrollment, isFalse);
      }

      // A payload that can't be one is refused before any prompt.
      final short = await plugin.decryptBytes(
        payload: Uint8List(100),
        keyAlias: _alias,
        promptMessage: 'This prompt should not appear',
      );
      expect(short.code, BiometricError.invalidInput);

      final plaintext = Uint8List.fromList([0x00, 0xff, 0x10]);
      final result = await plugin.decryptBytes(
        payload: HpkeXWing.seal(publicKey, plaintext),
        keyAlias: _alias,
        promptMessage: 'Approve to decrypt with the X-Wing key',
        config: DecryptConfig(allowDeviceCredentials: _deviceCredential),
      );
      expect(result.code, BiometricError.success, reason: result.error);
      expect(result.decryptedBytes, plaintext);
      // Apple cannot always distinguish a biometric from the passcode
      // when either is allowed on this key.
      if (!_deviceCredential ||
          defaultTargetPlatform == TargetPlatform.android) {
        expect(result.authenticationType, isNot(AuthenticationType.unknown));
      }
    });
  },
      skip: _biometric
          ? false
          : 'needs a person: pass --dart-define=BIOMETRIC=true');
}
