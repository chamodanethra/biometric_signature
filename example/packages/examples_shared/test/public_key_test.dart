import 'dart:convert';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fixtures.dart';

void main() {
  final keys = fixtureJson('vectors/openssl_vectors.json')['keys']
      as Map<String, dynamic>;
  Uint8List spki(String name) =>
      b64((keys[name] as Map<String, dynamic>)['spki']);

  group('publicKeyToSpki normalizes every plugin format', () {
    final der = spki('p256');

    test('base64 (KeyFormat.base64 and KeyFormat.raw)', () {
      final b64String = base64.encode(der);
      expect(b64String.startsWith('M'), isTrue);
      expect(detectPublicKeyEncoding(b64String), PublicKeyEncoding.base64);
      expect(publicKeyToSpki(b64String), der);
    });

    test('PEM, including Android-style 64-column lines', () {
      final pem = spkiToPem(der);
      expect(pem, startsWith('-----BEGIN PUBLIC KEY-----\n'));
      expect(detectPublicKeyEncoding(pem), PublicKeyEncoding.pem);
      expect(publicKeyToSpki(pem), der);
      expect(publicKeyToSpki('  $pem\n'), der);
    });

    test('hex, either case', () {
      expect(detectPublicKeyEncoding(toHex(der)), PublicKeyEncoding.hex);
      expect(publicKeyToSpki(toHex(der)), der);
      expect(publicKeyToSpki(toHex(der).toUpperCase()), der);
    });

    test('rejects garbage', () {
      expect(() => publicKeyToSpki(''), throwsFormatException);
      expect(() => publicKeyToSpki('!!!'), throwsFormatException);
      expect(
          () => publicKeyToSpki('-----BEGIN CERTIFICATE-----\nAAAA\n'
              '-----END CERTIFICATE-----'),
          throwsFormatException);
    });
  });

  test('parses RSA and EC keys with fingerprints', () {
    final rsa = ParsedPublicKey.fromSpki(spki('rsa2048'));
    expect(rsa, isA<RsaPublicKeyInfo>());
    expect(rsa.description, 'RSA 2048');
    expect((rsa as RsaPublicKeyInfo).exponent, BigInt.from(65537));
    expect(rsa.fingerprint, sha256Hex(spki('rsa2048')));

    final p256 = ParsedPublicKey.fromSpki(spki('p256'));
    expect(p256.description, 'EC P-256');
    expect((p256 as EcPublicKeyInfo).uncompressedPoint.length, 65);

    final p384 = ParsedPublicKey.fromSpki(spki('p384'));
    expect(p384.description, 'EC P-384');
  });

  test('re-encoding yields identical SPKI DER', () {
    final p256 = ParsedPublicKey.fromSpki(spki('p256')) as EcPublicKeyInfo;
    expect(encodeEcSpki(EcCurve.p256, p256.uncompressedPoint), spki('p256'));
    final rsa = ParsedPublicKey.fromSpki(spki('rsa2048')) as RsaPublicKeyInfo;
    expect(encodeRsaSpki(rsa.modulus, rsa.exponent), spki('rsa2048'));
  });

  test('sameKeyAs compares key material', () {
    final a = ParsedPublicKey.fromSpki(spki('p256'));
    expect(a.sameKeyAs(ParsedPublicKey.parse(spkiToPem(spki('p256')))), isTrue);
    expect(a.sameKeyAs(ParsedPublicKey.fromSpki(spki('p384'))), isFalse);
    expect(a.sameKeyAs(ParsedPublicKey.fromSpki(spki('rsa2048'))), isFalse);
  });

  test('rejects an EC point that is not on the curve', () {
    final p256 = ParsedPublicKey.fromSpki(spki('p256')) as EcPublicKeyInfo;
    final point = Uint8List.fromList(p256.uncompressedPoint);
    point[64] ^= 1;
    expect(() => ParsedPublicKey.fromSpki(encodeEcSpki(EcCurve.p256, point)),
        throwsFormatException);
  });

  test('post-quantum public keys require byte-aligned BIT STRINGs', () {
    for (final (oid, length) in [
      (KeyOids.mlDsa65, 1952),
      (KeyOids.mlDsa87, 2592),
      (KeyOids.xWing, 1216),
    ]) {
      final spki = DerEncoder.sequence([
        DerEncoder.sequence([DerEncoder.oid(oid)]),
        DerEncoder.bitString(Uint8List(length), unusedBits: 1),
      ]);
      expect(() => ParsedPublicKey.fromSpki(spki), throwsFormatException);
    }
  });

  group('ML-DSA keys', () {
    final seed = Uint8List.fromList(List<int>.generate(32, (i) => i));

    test('parse with their parameter set, from every plugin format', () {
      for (final (set, spkiLength) in [
        (MlDsaParameterSet.mlDsa65, 1974),
        (MlDsaParameterSet.mlDsa87, 2614),
      ]) {
        final pair = SoftwareMlDsaKeyPair.fromSeed(set, seed);
        expect(pair.spki, hasLength(spkiLength));
        for (final encoded in [
          base64.encode(pair.spki),
          spkiToPem(pair.spki),
          toHex(pair.spki),
        ]) {
          final key = ParsedPublicKey.parse(encoded);
          expect(key, isA<MlDsaPublicKeyInfo>());
          key as MlDsaPublicKeyInfo;
          expect(key.parameterSet, set);
          expect(key.rawKey, hasLength(set.publicKeyLength));
          expect(key.algorithm, set.label);
          expect(key.keySizeBits, set.publicKeyLength * 8);
          expect(key.description, set.label);
          expect(key.sameKeyAs(pair.publicKey), isTrue);
        }
      }
    });

    test('the SPKI is the OID without parameters, then the raw key', () {
      final pair =
          SoftwareMlDsaKeyPair.fromSeed(MlDsaParameterSet.mlDsa65, seed);
      // SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, BIT STRING }
      expect(
        toHex(pair.spki.sublist(0, 22)),
        '308207b2' '300b' '0609608648016503040312' '038207a1' '00',
      );
      expect(pair.spki.sublist(22), pair.publicKey.rawKey);
      expect(
        MlDsaPublicKeyInfo.fromRawKey(
                MlDsaParameterSet.mlDsa65, pair.publicKey.rawKey)
            .spki,
        pair.spki,
      );
    });

    test('different keys and parameter sets are not the same key', () {
      final a = SoftwareMlDsaKeyPair.fromSeed(MlDsaParameterSet.mlDsa65, seed);
      final b = SoftwareMlDsaKeyPair.fromSeed(
          MlDsaParameterSet.mlDsa65, Uint8List(32));
      final c = SoftwareMlDsaKeyPair.fromSeed(MlDsaParameterSet.mlDsa87, seed);
      expect(a.publicKey.sameKeyAs(b.publicKey), isFalse);
      expect(a.publicKey.sameKeyAs(c.publicKey), isFalse);
      expect(a.publicKey.sameKeyAs(ParsedPublicKey.fromSpki(spki('p256'))),
          isFalse);
      expect(a.publicKey.fingerprint, isNot(b.publicKey.fingerprint));
    });

    test('a wrong key length or algorithm parameters is malformed', () {
      Uint8List spkiWith(List<Uint8List> algorithm, int keyLength) =>
          DerEncoder.sequence([
            DerEncoder.sequence(algorithm),
            DerEncoder.bitString(Uint8List(keyLength)),
          ]);
      final oid65 = DerEncoder.oid(KeyOids.mlDsa65);
      expect(ParsedPublicKey.fromSpki(spkiWith([oid65], 1952)),
          isA<MlDsaPublicKeyInfo>());
      expect(() => ParsedPublicKey.fromSpki(spkiWith([oid65], 1951)),
          throwsFormatException);
      // An ML-DSA-87 key under the ML-DSA-65 OID.
      expect(() => ParsedPublicKey.fromSpki(spkiWith([oid65], 2592)),
          throwsFormatException);
      expect(
          () => ParsedPublicKey.fromSpki(
              spkiWith([oid65, DerEncoder.nullValue()], 1952)),
          throwsFormatException);
    });

    test('ML-DSA-44 is not supported', () {
      final key = ParsedPublicKey.fromSpki(DerEncoder.sequence([
        DerEncoder.sequence([DerEncoder.oid('2.16.840.1.101.3.4.3.17')]),
        DerEncoder.bitString(Uint8List(1312)),
      ]));
      expect(key, isA<UnsupportedPublicKey>());
      expect(key.algorithm, 'ML-DSA-44');
    });
  });

  group('X-Wing keys', () {
    final seed = Uint8List.fromList(List<int>.generate(32, (i) => 255 - i));
    final pair = SoftwareXWingKeyPair.fromSeed(seed);

    test('parse from every plugin format', () {
      expect(pair.spki, hasLength(1240));
      for (final encoded in [
        base64.encode(pair.spki),
        spkiToPem(pair.spki),
        toHex(pair.spki),
      ]) {
        final key = ParsedPublicKey.parse(encoded);
        expect(key, isA<XWingPublicKeyInfo>());
        key as XWingPublicKeyInfo;
        expect(key.rawKey, hasLength(1216));
        expect(key.algorithm, 'X-Wing');
        expect(key.keySizeBits, 9728);
        expect(key.description, 'X-Wing');
        expect(key.sameKeyAs(pair.publicKey), isTrue);
      }
    });

    test('the SPKI is the fixed 24-byte prefix, then the raw key', () {
      // The prefix the plugin's native code prepends on each platform, and
      // the encoding Bouncy Castle gives an X-Wing key.
      const prefix = '308204d4300d060b2b0601040183e62d81c87a038204c100';
      final vectors = fixtureJson('xwing/bouncy_castle_vectors.json');
      for (final c in (vectors['cases'] as List).cast<Map<String, dynamic>>()) {
        final raw = fromHex(c['publicKey'] as String);
        final key = XWingPublicKeyInfo.fromRawKey(raw);
        expect(toHex(key.spki), prefix + toHex(raw));
        expect(key.rawKey, raw);
      }
    });

    test('different keys are not the same key, nor any other type', () {
      final other = SoftwareXWingKeyPair.fromSeed(Uint8List(32)).publicKey;
      expect(pair.publicKey.sameKeyAs(other), isFalse);
      expect(pair.publicKey.sameKeyAs(SoftwareEcKeyPair.generate().publicKey),
          isFalse);
    });

    test('a wrong length, parameters or an invalid ML-KEM key is malformed',
        () {
      final raw = pair.publicKey.rawKey;
      Uint8List spkiOf(List<int> key, {bool withNull = false}) =>
          DerEncoder.sequence([
            DerEncoder.sequence([
              DerEncoder.oid(KeyOids.xWing),
              if (withNull) DerEncoder.nullValue(),
            ]),
            DerEncoder.bitString(key),
          ]);
      expect(ParsedPublicKey.fromSpki(spkiOf(raw)), isA<XWingPublicKeyInfo>());
      expect(() => ParsedPublicKey.fromSpki(spkiOf(raw.sublist(1))),
          throwsFormatException);
      expect(() => ParsedPublicKey.fromSpki(spkiOf([...raw, 0])),
          throwsFormatException);
      expect(() => ParsedPublicKey.fromSpki(spkiOf(raw, withNull: true)),
          throwsFormatException);
      // The first ML-KEM coefficient set to 4095, which is not below q.
      final unreduced = Uint8List.fromList(raw)
        ..[0] = 0xff
        ..[1] |= 0x0f;
      expect(() => ParsedPublicKey.fromSpki(spkiOf(unreduced)),
          throwsFormatException);
    });

    test('an X-Wing key signs nothing', () {
      expect(SignatureAlgorithm.defaultFor(pair.publicKey), isNull);
      final outcome = verifySignatureWithKey(pair.publicKey,
          message: [1, 2, 3], signature: [4, 5, 6]);
      expect(outcome.isValid, isFalse);
    });
  });

  test('unknown algorithms become UnsupportedPublicKey', () {
    final ed25519 = DerEncoder.sequence([
      DerEncoder.sequence([DerEncoder.oid('1.3.101.112')]),
      DerEncoder.bitString(Uint8List(32)),
    ]);
    final key = ParsedPublicKey.fromSpki(ed25519);
    expect(key, isA<UnsupportedPublicKey>());
    expect(key.algorithm, 'Ed25519');
  });

  test('malformed SPKI throws FormatException, never other errors', () {
    final der = spki('rsa2048');
    for (var i = 0; i < der.length; i += 7) {
      expect(() => ParsedPublicKey.fromSpki(Uint8List.sublistView(der, 0, i)),
          throwsFormatException);
    }
  });
}
