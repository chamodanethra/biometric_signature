import 'dart:convert';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fixtures.dart';

void main() {
  final keys = fixtureJson('vectors/openssl_vectors.json')['keys']
      as Map<String, dynamic>;
  final rsa = (keys['rsa2048'] as Map<String, dynamic>)['spki'] as String;
  final ec = (keys['p256'] as Map<String, dynamic>)['spki'] as String;
  final ec2 = SoftwareEcKeyPair.generate().publicKey.base64;

  group('Android', () {
    test('hybrid mode → Android ECIES to decryptingPublicKey', () {
      final s = EncryptionTarget.resolve(
        platform: DevicePlatform.android,
        keyType: 'ecdsaP256',
        publicKey: ec,
        decryptingPublicKey: ec2,
        decryptionAlgorithm: 'classical',
        isHybridMode: true,
      );
      expect(s, isA<EciesScheme>());
      s as EciesScheme;
      expect(s.variant, EciesVariant.android);
      expect(s.publicKeySpki, base64.decode(ec2));
      expect(s.description, contains('empty shared info'));
    });

    test('RSA created to decrypt → OAEP SHA-256 / MGF1-SHA-1', () {
      final s = EncryptionTarget.resolve(
        platform: DevicePlatform.android,
        keyType: 'rsa2048',
        publicKey: rsa,
        decryptionAlgorithm: 'classical',
      );
      expect(s, isA<RsaOaepScheme>());
      expect((s as RsaOaepScheme).mgf1, RsaOaepMgf1.sha1);
      expect(s.description, contains('decryptionAlgorithms'));
      expect(s.description, contains('MGF1 with SHA-1'));
    });

    test('RSA key that was not created to decrypt is unsupported', () {
      // Its public key looks the same as one that decrypts: only what the
      // plugin reports as decryptionAlgorithm tells them apart, and nothing
      // may be sealed to a key that can't open it.
      for (final keyType in ['rsa2048', 'rsa3072', null]) {
        final s = EncryptionTarget.resolve(
            platform: DevicePlatform.android, keyType: keyType, publicKey: rsa);
        expect(s, isA<UnsupportedScheme>(), reason: '$keyType');
        expect(s.description, contains('signing-only'));
        expect(s.description, contains('decryptionAlgorithms'));
        expect(() => s.encrypt('x'), throwsUnsupportedError);
      }
      // And an algorithm an RSA key can't have is not a reason to seal.
      expect(
          EncryptionTarget.resolve(
            platform: DevicePlatform.android,
            keyType: 'rsa2048',
            publicKey: rsa,
            decryptionAlgorithm: 'other',
          ),
          isA<UnsupportedScheme>());
    });

    test('EC signing-only key is unsupported', () {
      final s = EncryptionTarget.resolve(
          platform: DevicePlatform.android,
          keyType: 'ecdsaP256',
          publicKey: ec,
          isHybridMode: false);
      expect(s, isA<UnsupportedScheme>());
      expect(s.description, contains('decryptionAlgorithms'));
      expect(() => s.encrypt('x'), throwsUnsupportedError);
    });

    test('hybrid flag without the decrypting key is unsupported', () {
      final s = EncryptionTarget.resolve(
          platform: DevicePlatform.android,
          keyType: 'ecdsaP256',
          publicKey: ec,
          isHybridMode: true);
      expect(s, isA<UnsupportedScheme>());
    });
  });

  group('Apple', () {
    for (final platform in [DevicePlatform.ios, DevicePlatform.macos]) {
      test('${platform.label} EC → Apple ECIES to publicKey', () {
        final s = EncryptionTarget.resolve(
            platform: platform, keyType: 'ecdsaP256', publicKey: ec);
        expect((s as EciesScheme).variant, EciesVariant.apple);
        expect(s.publicKeySpki, base64.decode(ec));
      });

      test('${platform.label} RSA → OAEP MGF1-SHA-256 to publicKey', () {
        final s = EncryptionTarget.resolve(
            platform: platform, keyType: 'rsa2048', publicKey: rsa);
        expect((s as RsaOaepScheme).mgf1, RsaOaepMgf1.sha256);
        expect(s.publicKeySpki, base64.decode(rsa));
      });
    }

    test('RSA prefers decryptingPublicKey when present (pre-13.1 iOS)', () {
      final s = EncryptionTarget.resolve(
        platform: DevicePlatform.ios,
        keyType: 'rsa2048',
        publicKey: null,
        decryptingPublicKey: rsa,
        isHybridMode: true,
      );
      expect(s, isA<RsaOaepScheme>());
    });

    test('algorithm is inferred from the key when missing', () {
      expect(
          EncryptionTarget.resolve(platform: DevicePlatform.ios, publicKey: ec),
          isA<EciesScheme>());
      expect(
          EncryptionTarget.resolve(
              platform: DevicePlatform.macos,
              publicKey: spkiToPem(base64.decode(rsa))),
          isA<RsaOaepScheme>());
    });
  });

  group('X-Wing decryption keys', () {
    final xWing = SoftwareXWingKeyPair.generate();
    final xWingKey = xWing.publicKey.base64;
    final mlDsa = SoftwareMlDsaKeyPair.generate().publicKey;

    test('HPKE to decryptingPublicKey, on every platform, beside any key', () {
      for (final platform in [
        DevicePlatform.android,
        DevicePlatform.ios,
        DevicePlatform.macos,
      ]) {
        for (final (keyType, publicKey) in [
          ('ecdsaP256', ec),
          ('rsa2048', rsa),
          ('mlDsa65', mlDsa.base64),
        ]) {
          final s = EncryptionTarget.resolve(
            platform: platform,
            keyType: keyType,
            publicKey: publicKey,
            decryptingPublicKey: xWingKey,
            decryptionAlgorithm: 'xWing',
            isHybridMode: true,
          );
          expect(s, isA<HpkeXWingScheme>(), reason: '$platform $keyType');
          s as HpkeXWingScheme;
          expect(s.publicKeySpki, xWing.spki);
          expect(s.info, isEmpty);
          expect(s.description, contains('ML-KEM-768'));
        }
      }
    });

    test('the key decides, even when its algorithm name is missing', () {
      final s = EncryptionTarget.resolve(
        platform: DevicePlatform.ios,
        keyType: 'ecdsaP256',
        publicKey: ec,
        decryptingPublicKey: xWingKey,
      );
      expect(s, isA<HpkeXWingScheme>());
    });

    test('a key called X-Wing never gets a classical scheme', () {
      for (final decryptingPublicKey in [null, ec2, rsa, 'zz!']) {
        for (final platform in [DevicePlatform.android, DevicePlatform.ios]) {
          final s = EncryptionTarget.resolve(
            platform: platform,
            keyType: 'ecdsaP256',
            publicKey: ec,
            decryptingPublicKey: decryptingPublicKey,
            decryptionAlgorithm: 'xWing',
            isHybridMode: true,
          );
          expect(s, isA<UnsupportedScheme>(), reason: '$decryptingPublicKey');
        }
      }
    });

    test('Windows stays unsupported', () {
      final s = EncryptionTarget.resolve(
        platform: DevicePlatform.windows,
        keyType: 'rsa2048',
        publicKey: rsa,
        decryptingPublicKey: xWingKey,
        decryptionAlgorithm: 'xWing',
      );
      expect(s, isA<UnsupportedScheme>());
    });

    test('seals any bytes, bound to the info', () {
      final info = Uint8List.fromList(utf8.encode('example/v1'));
      final s = EncryptionTarget.resolve(
        platform: DevicePlatform.android,
        decryptingPublicKey: xWingKey,
        decryptionAlgorithm: 'xWing',
        hpkeInfo: info,
      ) as HpkeXWingScheme;
      expect(s.info, info);
      expect(s.description, contains('DecryptConfig.info'));
      final binary = Uint8List.fromList([0, 255, 254, 128, 1]);
      for (final plaintext in [Uint8List(0), binary, Uint8List(5000)]) {
        final payload = s.encryptBytes(plaintext);
        expect(payload, hasLength(1120 + plaintext.length + 16));
        expect(xWing.open(payload, info: info), plaintext);
        expect(() => xWing.open(payload), throwsA(isA<HpkeOpenException>()));
      }
      expect(
          utf8.decode(xWing.open(s.encrypt('text ✓'), info: info)), 'text ✓');
    });
  });

  test('Windows and other platforms are unsupported', () {
    for (final p in [DevicePlatform.windows, DevicePlatform.other]) {
      final s = EncryptionTarget.resolve(
          platform: p, keyType: 'rsa2048', publicKey: rsa);
      expect(s.isSupported, isFalse);
    }
    expect(
        EncryptionTarget.resolve(
                platform: DevicePlatform.windows, publicKey: rsa)
            .description,
        contains('notAvailable'));
  });

  test('bad keys are unsupported, not exceptions', () {
    expect(
        EncryptionTarget.resolve(
            platform: DevicePlatform.ios,
            keyType: 'ecdsaP256',
            publicKey: 'zz!'),
        isA<UnsupportedScheme>());
    expect(
        EncryptionTarget.resolve(
            platform: DevicePlatform.ios, keyType: 'ecdsaP256', publicKey: rsa),
        isA<UnsupportedScheme>());
    expect(EncryptionTarget.resolve(platform: DevicePlatform.android),
        isA<UnsupportedScheme>());
  });

  test('schemes survive JSON', () {
    for (final s in <EncryptionScheme>[
      EciesScheme(EciesVariant.apple, base64.decode(ec)),
      RsaOaepScheme(RsaOaepMgf1.sha1, base64.decode(rsa)),
      HpkeXWingScheme(SoftwareXWingKeyPair.generate().spki),
      HpkeXWingScheme(SoftwareXWingKeyPair.generate().spki,
          info: Uint8List.fromList([1, 2, 3])),
      const UnsupportedScheme('nope'),
    ]) {
      final restored = EncryptionScheme.fromJson(
          jsonDecode(jsonEncode(s.toJson())) as Map<String, dynamic>);
      expect(restored.toJson(), s.toJson());
      expect(restored.label, s.label);
    }
  });
}
