import 'dart:convert';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fixtures.dart';

Uint8List hex(Object? value) => fromHex(value! as String);

Uint8List utf8Bytes(String text) => Uint8List.fromList(utf8.encode(text));

void main() {
  final vectors =
      (fixtureJson('xwing/hpke_pq_vectors.json')['vectors'] as List<dynamic>)
          .cast<Map<String, dynamic>>();

  group('HPKE key schedule', () {
    test('matches the HPKE post-quantum vector for X-Wing with HKDF-SHA256',
        () {
      // The published vector uses ChaCha20-Poly1305 (AEAD 3), whose key and
      // nonce lengths are AES-256-GCM's. The schedule differs only in the
      // AEAD identifier it mixes in.
      final vector = vectors.singleWhere((v) => v['kdf_id'] == 1);
      expect(vector['kem_id'], HpkeXWing.kemId);
      expect(vector['mode'], 0);
      final keys = hpkeKeySchedule(
        sharedSecret: hex(vector['shared_secret']),
        info: hex(vector['info']),
        kemId: vector['kem_id'] as int,
        kdfId: vector['kdf_id'] as int,
        aeadId: vector['aead_id'] as int,
      );
      expect(toHex(keys.key), vector['key']);
      expect(toHex(keys.baseNonce), vector['base_nonce']);
      expect(toHex(keys.exporterSecret), vector['exporter_secret']);
    });

    test('every identifier and the info change the keys', () {
      final secret = Uint8List.fromList(List.generate(32, (i) => i));
      HpkeKeys schedule({
        int kem = HpkeXWing.kemId,
        int kdf = HpkeXWing.kdfId,
        int aead = HpkeXWing.aeadId,
        String info = '',
      }) =>
          hpkeKeySchedule(
            sharedSecret: secret,
            info: utf8Bytes(info),
            kemId: kem,
            kdfId: kdf,
            aeadId: aead,
          );
      final base = schedule();
      expect(schedule().key, base.key);
      for (final other in [
        schedule(kem: 0x0020),
        schedule(kdf: 0x0002),
        schedule(aead: 0x0003),
        schedule(info: 'x'),
      ]) {
        expect(other.key, isNot(base.key));
        expect(other.baseNonce, isNot(base.baseNonce));
      }
    });
  });

  // Payloads sealed by three independent implementations of the suite the
  // plugin decrypts, each for the same two seeds.
  const generators = ['go', 'apple', 'bouncy_castle'];
  List<Map<String, dynamic>> casesOf(String generator) =>
      (fixtureJson('xwing/${generator}_vectors.json')['cases'] as List<dynamic>)
          .cast<Map<String, dynamic>>();

  group('Go, CryptoKit and Bouncy Castle', () {
    test('use the suite the Dart code does', () {
      for (final generator in generators) {
        final suite = fixtureJson('xwing/${generator}_vectors.json')['suite']
            as Map<String, dynamic>;
        expect(suite['kem'], HpkeXWing.kemId, reason: generator);
        expect(suite['kdf'], HpkeXWing.kdfId, reason: generator);
        expect(suite['aead'], HpkeXWing.aeadId, reason: generator);
      }
    });

    test('derive the public key the Dart code derives from a seed', () {
      for (final generator in generators) {
        final cases = casesOf(generator);
        expect(cases, hasLength(4), reason: generator);
        for (final c in cases) {
          expect(toHex(XWing.publicKey(hex(c['seed']))), c['publicKey'],
              reason: generator);
        }
      }
      // So all three agree with each other as well.
      for (var i = 0; i < 4; i++) {
        expect({for (final g in generators) casesOf(g)[i]['publicKey']},
            hasLength(1));
      }
    });

    test('seal payloads the Dart code opens', () {
      for (final generator in generators) {
        for (final c in casesOf(generator)) {
          final payload = hex(c['payload']);
          final plaintext = hex(c['plaintext']);
          expect(payload, hasLength(1120 + plaintext.length + 16),
              reason: generator);
          expect(HpkeXWing.open(hex(c['seed']), payload, info: hex(c['info'])),
              plaintext,
              reason: generator);
        }
      }
    });

    test('decapsulate to the shared secret the Dart code does', () {
      for (final generator in generators) {
        for (final c in casesOf(generator)) {
          final encapsulated = hex(c['payload']).sublist(0, 1120);
          expect(toHex(XWing.decapsulate(hex(c['seed']), encapsulated)),
              c['sharedSecret'],
              reason: generator);
        }
      }
    });

    test('payloads fail to open with the other info or seed', () {
      for (final generator in generators) {
        final cases = casesOf(generator);
        // Cases 0 and 1 share a seed and differ in info; 2 and 3 likewise.
        expect(
            () => HpkeXWing.open(
                hex(cases[0]['seed']), hex(cases[0]['payload']),
                info: hex(cases[1]['info'])),
            throwsA(isA<HpkeOpenException>()),
            reason: generator);
        expect(
            () => HpkeXWing.open(
                hex(cases[2]['seed']), hex(cases[0]['payload']),
                info: hex(cases[0]['info'])),
            throwsA(isA<HpkeOpenException>()),
            reason: generator);
      }
    });
  });

  group('HpkeXWing', () {
    final seed = Uint8List.fromList(List.generate(32, (i) => 31 - i));
    final publicKey = XWing.publicKey(seed);
    final info = utf8Bytes('examples/hpke-test');

    test('sizes', () {
      expect(HpkeXWing.minimumPayloadLength, 1136);
    });

    test('seals and opens text, binary and empty plaintexts', () {
      for (final plaintext in [
        utf8Bytes('a secret ✓'),
        Uint8List.fromList([0x00, 0xff, 0xfe, 0x80]),
        Uint8List(0),
        Uint8List.fromList(List.generate(5000, (i) => i & 0xff)),
      ]) {
        final payload = HpkeXWing.seal(publicKey, plaintext);
        expect(payload, hasLength(1120 + plaintext.length + 16));
        expect(HpkeXWing.open(seed, payload), plaintext);

        final bound = HpkeXWing.seal(publicKey, plaintext, info: info);
        expect(HpkeXWing.open(seed, bound, info: info), plaintext);
      }
    });

    test('an empty info is the same as none', () {
      final plaintext = utf8Bytes('x');
      final payload = HpkeXWing.seal(publicKey, plaintext);
      expect(HpkeXWing.open(seed, payload, info: Uint8List(0)), plaintext);
      final explicit = HpkeXWing.seal(publicKey, plaintext, info: Uint8List(0));
      expect(HpkeXWing.open(seed, explicit), plaintext);
    });

    test('the same randomness gives the same payload', () {
      final eseed = Uint8List.fromList(List.generate(64, (i) => 2 * i));
      final plaintext = utf8Bytes('deterministic');
      expect(
        HpkeXWing.sealDerand(publicKey, plaintext, eseed, info: info),
        HpkeXWing.sealDerand(publicKey, plaintext, eseed, info: info),
      );
    });

    test('opening fails with the wrong info', () {
      final payload = HpkeXWing.seal(publicKey, utf8Bytes('x'), info: info);
      expect(() => HpkeXWing.open(seed, payload),
          throwsA(isA<HpkeOpenException>()));
      expect(() => HpkeXWing.open(seed, payload, info: utf8Bytes('other')),
          throwsA(isA<HpkeOpenException>()));
    });

    test('opening fails with another key', () {
      final payload = HpkeXWing.seal(publicKey, utf8Bytes('x'));
      final other = Uint8List.fromList(seed)..[5] ^= 1;
      expect(() => HpkeXWing.open(other, payload),
          throwsA(isA<HpkeOpenException>()));
    });

    test('opening fails when any part was modified', () {
      final payload = HpkeXWing.seal(publicKey, utf8Bytes('tamper'));
      // ML-KEM ciphertext, X25519 share, AEAD ciphertext, tag.
      for (final index in [0, 1087, 1088, 1119, 1120, payload.length - 1]) {
        final tampered = Uint8List.fromList(payload)..[index] ^= 1;
        expect(() => HpkeXWing.open(seed, tampered),
            throwsA(isA<HpkeOpenException>()),
            reason: 'byte $index');
      }
    });

    test('opening fails for payloads that are too short', () {
      final payload = HpkeXWing.seal(publicKey, Uint8List(0));
      expect(payload, hasLength(HpkeXWing.minimumPayloadLength));
      expect(() => HpkeXWing.open(seed, payload.sublist(0, payload.length - 1)),
          throwsA(isA<HpkeOpenException>()));
      expect(() => HpkeXWing.open(seed, Uint8List(0)),
          throwsA(isA<HpkeOpenException>()));
    });
  });
}
