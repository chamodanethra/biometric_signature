import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('X25519 (RFC 7748)', () {
    test('section 5.2 test vectors', () {
      expect(
        toHex(X25519.call(
          fromHex(
              'a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'),
          fromHex(
              'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'),
        )),
        'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552',
      );
      // This u-coordinate has its top bit set, which must be ignored.
      expect(
        toHex(X25519.call(
          fromHex(
              '4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d'),
          fromHex(
              'e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493'),
        )),
        '95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957',
      );
    });

    test('section 5.2 iterated: 1 and 1,000 rounds', () {
      var k = Uint8List.fromList(X25519.basePoint);
      var u = Uint8List.fromList(X25519.basePoint);
      for (var round = 1; round <= 1000; round++) {
        final next = X25519.call(k, u);
        u = k;
        k = next;
        if (round == 1) {
          expect(toHex(k),
              '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079');
        }
      }
      expect(toHex(k),
          '684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51');
    });

    test('section 6.1 Diffie-Hellman', () {
      final alice = fromHex(
          '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
      final bob = fromHex(
          '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
      final alicePublic = X25519.publicKey(alice);
      final bobPublic = X25519.publicKey(bob);
      expect(toHex(alicePublic),
          '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
      expect(toHex(bobPublic),
          'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
      const shared =
          '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
      expect(toHex(X25519.call(alice, bobPublic)), shared);
      expect(toHex(X25519.call(bob, alicePublic)), shared);
    });

    test('a point of small order gives all zeros', () {
      final scalar = fromHex(
          '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
      expect(X25519.call(scalar, Uint8List(32)), Uint8List(32));
      expect(X25519.call(scalar, Uint8List(32)..[0] = 1), Uint8List(32));
    });

    test('rejects inputs of the wrong length', () {
      expect(
          () => X25519.call(Uint8List(31), Uint8List(32)), throwsArgumentError);
      expect(
          () => X25519.call(Uint8List(32), Uint8List(33)), throwsArgumentError);
    });
  });
}
