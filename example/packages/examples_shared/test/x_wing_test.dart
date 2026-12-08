import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fixtures.dart';

List<Map<String, dynamic>> hpkePqVectors() =>
    (fixtureJson('xwing/hpke_pq_vectors.json')['vectors'] as List<dynamic>)
        .cast<Map<String, dynamic>>();

Uint8List hex(Object? value) => fromHex(value! as String);

void main() {
  final vectors = hpkePqVectors();

  group('ML-KEM-768', () {
    final d = Uint8List.fromList(List.generate(32, (i) => i));
    final z = Uint8List.fromList(List.generate(32, (i) => 255 - i));
    final m = Uint8List.fromList(List.generate(32, (i) => 3 * i + 1));
    final keys = MlKem768.keyGen(d, z);

    test('sizes', () {
      expect(MlKem768.encapsulationKeyLength, 1184);
      expect(MlKem768.decapsulationKeyLength, 2400);
      expect(MlKem768.ciphertextLength, 1088);
      expect(keys.encapsulationKey, hasLength(1184));
      expect(keys.decapsulationKey, hasLength(2400));
    });

    test('key generation is a function of the seeds', () {
      final again = MlKem768.keyGen(d, z);
      expect(again.encapsulationKey, keys.encapsulationKey);
      expect(again.decapsulationKey, keys.decapsulationKey);
      final other = MlKem768.keyGen(z, d);
      expect(other.encapsulationKey, isNot(keys.encapsulationKey));
      // The decapsulation key ends with z.
      expect(keys.decapsulationKey.sublist(2400 - 32), z);
    });

    test('decapsulation recovers the encapsulated secret', () {
      final sent = MlKem768.encaps(keys.encapsulationKey, m);
      expect(sent.ciphertext, hasLength(1088));
      expect(sent.sharedSecret, hasLength(32));
      expect(MlKem768.decaps(keys.decapsulationKey, sent.ciphertext),
          sent.sharedSecret);
    });

    test('a modified ciphertext is rejected implicitly', () {
      final sent = MlKem768.encaps(keys.encapsulationKey, m);
      for (final index in [0, 500, 1087]) {
        final tampered = Uint8List.fromList(sent.ciphertext)..[index] ^= 1;
        final secret = MlKem768.decaps(keys.decapsulationKey, tampered);
        expect(secret, hasLength(32));
        expect(secret, isNot(sent.sharedSecret));
        // The fallback secret is J(z ‖ c), the same every time.
        expect(secret, shake256([...z, ...tampered], 32));
      }
    });

    test('the encapsulation key check rejects unreduced coefficients', () {
      expect(MlKem768.isValidEncapsulationKey(keys.encapsulationKey), isTrue);
      expect(
          MlKem768.isValidEncapsulationKey(
              keys.encapsulationKey.sublist(0, 1183)),
          isFalse);
      // 0xfff, the largest 12-bit value, is not below q = 3329.
      final unreduced = Uint8List.fromList(keys.encapsulationKey)
        ..[0] = 0xff
        ..[1] |= 0x0f;
      expect(MlKem768.isValidEncapsulationKey(unreduced), isFalse);
      expect(() => MlKem768.encaps(unreduced, m), throwsArgumentError);
    });

    test('rejects inputs of the wrong length', () {
      expect(() => MlKem768.keyGen(Uint8List(31), z), throwsArgumentError);
      expect(() => MlKem768.encaps(keys.encapsulationKey, Uint8List(31)),
          throwsArgumentError);
      expect(() => MlKem768.decaps(keys.decapsulationKey, Uint8List(1087)),
          throwsArgumentError);
      expect(() => MlKem768.decaps(Uint8List(2399), Uint8List(1088)),
          throwsArgumentError);
    });
  });

  group('X-Wing', () {
    test('sizes', () {
      expect(XWing.seedLength, 32);
      expect(XWing.publicKeyLength, 1216);
      expect(XWing.ciphertextLength, 1120);
      expect(XWing.sharedSecretLength, 32);
    });

    test('the HPKE post-quantum vectors: key, encapsulation, decapsulation',
        () {
      expect(vectors, hasLength(2));
      for (final vector in vectors) {
        final seed = hex(vector['skRm']);
        final publicKey = hex(vector['pkRm']);
        final ciphertext = hex(vector['enc']);
        final sharedSecret = hex(vector['shared_secret']);

        expect(XWing.publicKey(seed), publicKey);
        // ikmE is the encapsulation randomness: 32 bytes for ML-KEM, then
        // the ephemeral X25519 key.
        final sent = XWing.encapsulateDerand(publicKey, hex(vector['ikmE']));
        expect(sent.ciphertext, ciphertext);
        expect(sent.sharedSecret, sharedSecret);
        expect(XWing.decapsulate(seed, ciphertext), sharedSecret);
      }
    });

    test('random encapsulations decapsulate', () {
      final seed = Uint8List.fromList(List.generate(32, (i) => 7 * i));
      final publicKey = XWing.publicKey(seed);
      final first = XWing.encapsulate(publicKey);
      final second = XWing.encapsulate(publicKey);
      expect(first.ciphertext, isNot(second.ciphertext));
      expect(XWing.decapsulate(seed, first.ciphertext), first.sharedSecret);
      expect(XWing.decapsulate(seed, second.ciphertext), second.sharedSecret);
    });

    test('a ciphertext changed in either half gives another secret', () {
      final vector = vectors.first;
      final seed = hex(vector['skRm']);
      final ciphertext = hex(vector['enc']);
      final sharedSecret = hex(vector['shared_secret']);
      // The ML-KEM part, then the X25519 part.
      for (final index in [0, 1087, 1088, 1119]) {
        final tampered = Uint8List.fromList(ciphertext)..[index] ^= 1;
        expect(XWing.decapsulate(seed, tampered), isNot(sharedSecret),
            reason: 'byte $index');
      }
    });

    test('a ciphertext for another key gives another secret', () {
      final vector = vectors.first;
      final other = Uint8List.fromList(hex(vector['skRm']))..[0] ^= 1;
      expect(XWing.decapsulate(other, hex(vector['enc'])),
          isNot(hex(vector['shared_secret'])));
    });

    test('rejects inputs of the wrong length', () {
      final seed = Uint8List(32);
      expect(() => XWing.publicKey(Uint8List(31)), throwsArgumentError);
      expect(
          () => XWing.decapsulate(seed, Uint8List(1119)), throwsArgumentError);
      expect(() => XWing.encapsulate(Uint8List(1215)), throwsArgumentError);
      expect(
          () => XWing.encapsulateDerand(XWing.publicKey(seed), Uint8List(63)),
          throwsArgumentError);
    });

    test('rejects a public key whose ML-KEM part is not reduced', () {
      final publicKey = XWing.publicKey(Uint8List(32))
        ..[0] = 0xff
        ..[1] |= 0x0f;
      expect(() => XWing.encapsulate(publicKey), throwsArgumentError);
    });
  });
}
