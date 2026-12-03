import 'dart:convert';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fixtures.dart';

/// Looks a parameter set up by its fixture label (`ML-DSA-65`).
MlDsaParameterSet setFor(Object? label) =>
    MlDsaParameterSet.values.singleWhere((set) => set.label == label);

/// The per-parameter-set sections of a generated fixture file.
Map<MlDsaParameterSet, Map<String, dynamic>> parameterSets(String fixture) {
  final sets =
      fixtureJson('ml_dsa/$fixture')['parameterSets'] as Map<String, dynamic>;
  return {
    for (final entry in sets.entries)
      setFor(entry.key): entry.value as Map<String, dynamic>,
  };
}

List<Map<String, dynamic>> maps(Object? list) =>
    (list! as List<dynamic>).cast<Map<String, dynamic>>();

/// A copy of [bytes] with one bit flipped.
Uint8List flipBit(Uint8List bytes, int index, [int bit = 0]) =>
    Uint8List.fromList(bytes)..[index] ^= 1 << bit;

/// A copy of [bytes] with the byte at [index] replaced.
Uint8List withByte(Uint8List bytes, int index, int value) =>
    Uint8List.fromList(bytes)..[index] = value;

Uint8List utf8Bytes(String text) => Uint8List.fromList(utf8.encode(text));

void main() {
  final openssl = parameterSets('openssl_vectors.json');
  final apple = parameterSets('apple_vectors.json');
  final edgeCases = parameterSets('edge_cases.json');
  final acvp = fixtureJson('ml_dsa/acvp_vectors.json');

  /// ACVP test groups of [mode] (`keyGen`, `sigGen`, `sigVer`).
  List<Map<String, dynamic>> acvpGroups(String mode) => maps(acvp[mode]);

  group('MlDsaParameterSet', () {
    test('matches FIPS 204 Table 1 and Table 2', () {
      const s65 = MlDsaParameterSet.mlDsa65;
      expect(s65.label, 'ML-DSA-65');
      expect(s65.oid, '2.16.840.1.101.3.4.3.18');
      expect([s65.k, s65.l, s65.eta, s65.tau, s65.omega], [6, 5, 4, 49, 55]);
      expect([s65.beta, s65.lambda, s65.cTildeLength], [196, 192, 48]);
      expect(s65.publicKeyLength, 1952);
      expect(s65.secretKeyLength, 4032);
      expect(s65.signatureLength, 3309);

      const s87 = MlDsaParameterSet.mlDsa87;
      expect(s87.label, 'ML-DSA-87');
      expect(s87.oid, '2.16.840.1.101.3.4.3.19');
      expect([s87.k, s87.l, s87.eta, s87.tau, s87.omega], [8, 7, 2, 60, 75]);
      expect([s87.beta, s87.lambda, s87.cTildeLength], [120, 256, 64]);
      expect(s87.publicKeyLength, 2592);
      expect(s87.secretKeyLength, 4896);
      expect(s87.signatureLength, 4627);

      for (final set in MlDsaParameterSet.values) {
        expect(set.gamma1, 1 << 19);
        expect(set.gamma2, (8380417 - 1) ~/ 32);
        // The encoded sizes follow from the other parameters.
        final etaBits = set.eta == 2 ? 3 : 4;
        expect(set.publicKeyLength, 32 + 320 * set.k);
        expect(set.secretKeyLength,
            128 + 32 * ((set.k + set.l) * etaBits + 13 * set.k));
        expect(set.signatureLength,
            set.cTildeLength + 640 * set.l + set.omega + set.k);
      }
    });

    test('fromPublicKeyLength', () {
      expect(MlDsaParameterSet.fromPublicKeyLength(1952),
          MlDsaParameterSet.mlDsa65);
      expect(MlDsaParameterSet.fromPublicKeyLength(2592),
          MlDsaParameterSet.mlDsa87);
      // ML-DSA-44 (1312 bytes) is not implemented.
      for (final length in [0, 32, 1312, 1951, 1953, 2591, 4032, 4896]) {
        expect(MlDsaParameterSet.fromPublicKeyLength(length), isNull,
            reason: '$length bytes');
      }
    });

    test('fromOid', () {
      for (final set in MlDsaParameterSet.values) {
        expect(MlDsaParameterSet.fromOid(set.oid), set);
      }
      expect(MlDsaParameterSet.fromOid('2.16.840.1.101.3.4.3.17'), isNull);
      expect(MlDsaParameterSet.fromOid('1.2.840.10045.4.3.2'), isNull);
    });
  });

  for (final set in MlDsaParameterSet.values) {
    final label = set.label;
    final opensslSet = openssl[set]!;
    final opensslKeys = maps(opensslSet['keys']);
    final opensslSignatures = maps(opensslSet['signatures']);
    final appleSet = apple[set]!;
    final appleKeys = maps(appleSet['keys']);

    Uint8List opensslPublicKey(Map<String, dynamic> signature) =>
        b64(opensslKeys[signature['key'] as int]['publicKey']);
    Uint8List opensslSecretKey(Map<String, dynamic> signature) =>
        b64(opensslKeys[signature['key'] as int]['secretKey']);

    // Signature layout: c̃ || z (l polynomials of 640 bytes) || hint. The
    // hint is ω position bytes, then for each of the k polynomials the index
    // one past its last position.
    final zOffset = set.cTildeLength;
    final hintOffset = zOffset + 640 * set.l;
    List<int> hintEnds(Uint8List signature) => [
          for (var i = 0; i < set.k; i++) signature[hintOffset + set.omega + i],
        ];

    /// ‖z‖∞ of an encoded signature.
    int maxAbsZ(Uint8List signature) {
      var max = 0;
      for (var i = 0; i < 256 * set.l; i++) {
        // Coefficient i is the 20 bits from bit 20·i on, stored as γ1 − z.
        final at = zOffset + (20 * i) ~/ 8;
        final window =
            signature[at] | signature[at + 1] << 8 | signature[at + 2] << 16;
        final packed = (window >> ((20 * i) % 8)) & 0xfffff;
        final magnitude = (set.gamma1 - packed).abs();
        if (magnitude > max) max = magnitude;
      }
      return max;
    }

    /// The deterministic signature by OpenSSL key 0 of the digest vector
    /// picked for the rare signing [path], checked against OpenSSL's digest.
    ({Uint8List message, Uint8List signature}) rarePathSignature(String path) {
      final vector = maps(opensslSet['signatureDigests'])
          .singleWhere((digest) => digest['exercises'] == path);
      final message = b64(vector['message']);
      final signature =
          MlDsa.sign(set, b64(opensslKeys[0]['secretKey']), message);
      expect(sha256Hex(signature), vector['signatureSha256']);
      return (message: message, signature: signature);
    }

    group('$label OpenSSL vectors', () {
      test('keyGen: seed gives the same public and private key bytes', () {
        expect(opensslKeys, hasLength(2));
        for (final key in opensslKeys) {
          final pair = MlDsa.keyGen(set, b64(key['seed']));
          expect(pair.parameterSet, set);
          expect(pair.publicKey, b64(key['publicKey']));
          expect(pair.secretKey, b64(key['secretKey']));
          // The SubjectPublicKeyInfo ends with the raw public key.
          final spki = b64(key['spki']);
          expect(
              spki.sublist(spki.length - set.publicKeyLength), pair.publicKey);
        }
      });

      test('keyGen: more seeds, compared by SHA-256', () {
        final digests = maps(opensslSet['keyDigests']);
        expect(digests, hasLength(8));
        for (final key in digests) {
          final pair = MlDsa.keyGen(set, b64(key['seed']));
          expect(sha256Hex(pair.publicKey), key['publicKeySha256']);
          expect(sha256Hex(pair.secretKey), key['secretKeySha256']);
        }
      });

      test(
          'sign: deterministic and explicit-randomness signatures are '
          'byte-identical', () {
        expect(opensslSignatures.map((s) => s['name']), [
          'deterministic',
          'deterministic_context',
          'deterministic_max_context',
          'deterministic_empty_message',
          'explicit_randomness',
          'deterministic_second_key',
        ]);
        for (final vector in opensslSignatures) {
          final randomness = vector['randomness'];
          final signature = MlDsa.sign(
            set,
            opensslSecretKey(vector),
            b64(vector['message']),
            context: b64(vector['context']),
            randomness: randomness == null ? null : b64(randomness),
          );
          expect(signature, b64(vector['signature']),
              reason: '${vector['name']}');
        }
      });

      test('sign: more deterministic signatures, compared by SHA-256', () {
        // 24 ordinary messages and 7 picked because signing them takes a
        // rare path (ML_DSA_EDGE_MESSAGES in tool/gen_vectors.py).
        final digests = maps(opensslSet['signatureDigests']);
        expect(digests, hasLength(31));
        expect(digests.map((d) => d['exercises']).whereType<String>().toSet(), {
          'z_norm_at_bound',
          'r0_norm_at_bound',
          'hint_weight_above_omega',
          'hint_weight_equals_omega',
          'decompose_r0_equals_gamma2',
          'low_bits_corner_case',
          'empty_hint_polynomial',
        });
        final publicKey = b64(opensslKeys[0]['publicKey']);
        final secretKey = b64(opensslKeys[0]['secretKey']);
        for (final vector in digests) {
          final message = b64(vector['message']);
          final context = b64(vector['context']);
          final reason = '${utf8.decode(message)} (${vector['exercises']})';
          final signature =
              MlDsa.sign(set, secretKey, message, context: context);
          expect(sha256Hex(signature), vector['signatureSha256'],
              reason: reason);
          expect(
            MlDsa.verify(set, publicKey, message, signature, context: context),
            isTrue,
            reason: reason,
          );
        }
      });

      test('sign: hints with exactly ω ones and with an empty polynomial', () {
        final full = rarePathSignature('hint_weight_equals_omega');
        expect(hintEnds(full.signature).last, set.omega);
        final ends =
            hintEnds(rarePathSignature('empty_hint_polynomial').signature);
        expect(
          [for (var i = 1; i < set.k; i++) ends[i] == ends[i - 1]],
          contains(true),
        );
      });

      test('verify accepts every signature', () {
        for (final vector in opensslSignatures) {
          expect(
            MlDsa.verify(
              set,
              opensslPublicKey(vector),
              b64(vector['message']),
              b64(vector['signature']),
              context: b64(vector['context']),
            ),
            isTrue,
            reason: '${vector['name']}',
          );
        }
      });
    });

    group('$label CryptoKit vectors', () {
      test('keyGen: seed gives the same public key', () {
        expect(appleKeys, hasLength(3));
        for (final key in appleKeys) {
          expect(MlDsa.keyGen(set, b64(key['seed'])).publicKey,
              b64(key['publicKey']));
        }
        // Key 0 uses the same seed as OpenSSL's key 0.
        expect(appleKeys[0]['seed'], opensslKeys[0]['seed']);
        expect(appleKeys[0]['publicKey'], opensslKeys[0]['publicKey']);
      });

      test('verify accepts the hedged signatures', () {
        final signatures = maps(appleSet['signatures']);
        expect(signatures.map((s) => s['name']),
            ['no_context', 'context', 'empty_message', 'max_context']);
        for (final vector in signatures) {
          final publicKey = b64(appleKeys[vector['key'] as int]['publicKey']);
          final message = b64(vector['message']);
          final signature = b64(vector['signature']);
          final context = b64(vector['context']);
          expect(
            MlDsa.verify(set, publicKey, message, signature, context: context),
            isTrue,
            reason: '${vector['name']}',
          );
          // An absent context is the empty context.
          expect(
            MlDsa.verify(set, publicKey, message, signature),
            context.isEmpty,
            reason: '${vector['name']} without context',
          );
        }
      });
    });

    group('$label NIST ACVP vectors', () {
      List<Map<String, dynamic>> groups(String mode) => acvpGroups(mode)
          .where((group) => group['parameterSet'] == label)
          .toList();

      test('keyGen', () {
        final tests = maps(groups('keyGen').single['tests']);
        expect(tests, hasLength(2));
        for (final vector in tests) {
          final pair = MlDsa.keyGen(set, fromHex(vector['seed'] as String));
          final reason = 'tcId ${vector['tcId']}';
          expect(pair.publicKey, fromHex(vector['pk'] as String),
              reason: reason);
          expect(pair.secretKey, fromHex(vector['sk'] as String),
              reason: reason);
        }
      });

      test('sigGen: deterministic and with given rnd', () {
        var deterministic = 0;
        var randomized = 0;
        var emptyContext = 0;
        for (final group in groups('sigGen')) {
          expect(group['signatureInterface'], 'external');
          expect(group['preHash'], 'pure');
          for (final vector in maps(group['tests'])) {
            final rnd = vector['rnd'] as String?;
            expect(rnd == null, group['deterministic']);
            final context = fromHex(vector['context'] as String);
            final signature = MlDsa.sign(
              set,
              fromHex(vector['sk'] as String),
              fromHex(vector['message'] as String),
              context: context,
              randomness: rnd == null ? null : fromHex(rnd),
            );
            expect(signature, fromHex(vector['signature'] as String),
                reason: 'tcId ${vector['tcId']}');
            rnd == null ? deterministic++ : randomized++;
            if (context.isEmpty) emptyContext++;
          }
        }
        expect([deterministic, randomized, emptyContext], [3, 1, 1]);
      });

      test('sigVer: valid and every kind of modified signature', () {
        final group = groups('sigVer').single;
        expect(group['signatureInterface'], 'external');
        expect(group['preHash'], 'pure');
        final reasons = <String>{};
        for (final vector in maps(group['tests'])) {
          final reason = vector['reason'] as String;
          reasons.add(reason);
          expect(
            MlDsa.verify(
              set,
              fromHex(vector['pk'] as String),
              fromHex(vector['message'] as String),
              fromHex(vector['signature'] as String),
              context: fromHex(vector['context'] as String),
            ),
            vector['testPassed'],
            reason: 'tcId ${vector['tcId']}: $reason',
          );
        }
        expect(reasons, {
          'valid signature and message - signature should verify successfully',
          'modified message',
          'modified signature - commitment',
          'modified signature - z',
          'modified signature - hint',
        });
      });
    });

    group('$label verify rejects', () {
      // OpenSSL's deterministic signature with the context "examples_shared".
      final vector = opensslSignatures
          .singleWhere((s) => s['name'] == 'deterministic_context');
      final publicKey = opensslPublicKey(vector);
      final message = b64(vector['message']);
      final context = b64(vector['context']);
      final signature = b64(vector['signature']);

      bool verify(
        Uint8List candidate, {
        Uint8List? key,
        Uint8List? ofMessage,
        Uint8List? withContext,
      }) =>
          MlDsa.verify(
            set,
            key ?? publicKey,
            ofMessage ?? message,
            candidate,
            context: withContext ?? context,
          );

      setUp(() {
        // Every negative below starts from a signature that verifies.
        expect(verify(signature), isTrue);
      });

      test('a flipped bit in c̃', () {
        for (final index in [0, set.cTildeLength ~/ 2, set.cTildeLength - 1]) {
          for (final bit in [0, 7]) {
            expect(verify(flipBit(signature, index, bit)), isFalse,
                reason: 'byte $index bit $bit');
          }
        }
      });

      test('a flipped bit in z', () {
        // First, middle and last byte of every polynomial of z.
        for (var j = 0; j < set.l; j++) {
          for (final index in [0, 320, 639]) {
            expect(verify(flipBit(signature, zOffset + 640 * j + index, 3)),
                isFalse,
                reason: 'z[$j] byte $index');
          }
        }
      });

      test('a z coefficient overwritten with γ1', () {
        // 20 zero bits decode to γ1 − 0 = γ1.
        final tooLarge = Uint8List.fromList(signature)
          ..[zOffset] = 0
          ..[zOffset + 1] = 0
          ..[zOffset + 2] &= 0xf0;
        expect(maxAbsZ(signature), lessThan(set.gamma1 - set.beta));
        expect(maxAbsZ(tooLarge), set.gamma1);
        expect(verify(tooLarge), isFalse);
      });

      test('a signature whose only defect is ‖z‖∞ ≥ γ1 − β', () {
        // Made by a signer without the ‖z‖∞ rejection, so c̃, the hint and
        // the verification equation are all consistent (see the fixtures
        // README); OpenSSL and CryptoKit reject it too.
        final edge = edgeCases[set]!['zNormViolation'] as Map<String, dynamic>;
        final pair = MlDsa.keyGen(set, b64(edge['seed']));
        final edgeMessage = b64(edge['message']);
        final invalid = b64(edge['signature']);
        expect(maxAbsZ(invalid), edge['maxAbsZ']);
        expect(maxAbsZ(invalid), greaterThanOrEqualTo(set.gamma1 - set.beta));
        expect(
            MlDsa.verify(set, pair.publicKey, edgeMessage, invalid), isFalse);
        // The honest signature of the same message stays below the bound.
        final honest = MlDsa.sign(set, pair.secretKey, edgeMessage);
        expect(maxAbsZ(honest), lessThan(set.gamma1 - set.beta));
        expect(MlDsa.verify(set, pair.publicKey, edgeMessage, honest), isTrue);
      });

      test('a flipped bit in the hint', () {
        for (var index = hintOffset; index < set.signatureLength; index++) {
          expect(verify(flipBit(signature, index)), isFalse,
              reason: 'hint byte ${index - hintOffset}');
        }
      });

      test('the wrong message', () {
        expect(verify(signature, ofMessage: flipBit(message, 0)), isFalse);
        expect(verify(signature, ofMessage: Uint8List(0)), isFalse);
        expect(
          verify(signature, ofMessage: Uint8List.fromList([...message, 0])),
          isFalse,
        );
      });

      test('the wrong context', () {
        expect(MlDsa.verify(set, publicKey, message, signature), isFalse);
        expect(verify(signature, withContext: Uint8List(0)), isFalse);
        expect(verify(signature, withContext: flipBit(context, 0)), isFalse);
        expect(
          verify(signature, withContext: utf8Bytes('examples_shared ')),
          isFalse,
        );
        // The context bytes moved to the front of the message.
        expect(
          MlDsa.verify(set, publicKey,
              Uint8List.fromList([...context, ...message]), signature),
          isFalse,
        );
      });

      test('a context longer than 255 bytes', () {
        final pair = MlDsa.keyGen(set, Uint8List(32));
        final longest = Uint8List(255)..fillRange(0, 255, 0x5a);
        final signed =
            MlDsa.sign(set, pair.secretKey, message, context: longest);
        expect(
          MlDsa.verify(set, pair.publicKey, message, signed, context: longest),
          isTrue,
        );
        final tooLong = Uint8List(256)..fillRange(0, 256, 0x5a);
        expect(
          MlDsa.verify(set, pair.publicKey, message, signed, context: tooLong),
          isFalse,
        );
        // If the length byte were allowed to wrap to 0, M′ would be
        // 0x00 || 0x00 || context || message: exactly what signing
        // context || message with an empty context hashes.
        final joined = Uint8List.fromList([...tooLong, ...message]);
        final wrapped = MlDsa.sign(set, pair.secretKey, joined);
        expect(MlDsa.verify(set, pair.publicKey, joined, wrapped), isTrue);
        expect(
          MlDsa.verify(set, pair.publicKey, message, wrapped, context: tooLong),
          isFalse,
        );
      });

      test('a truncated or extended signature', () {
        expect(verify(Uint8List(0)), isFalse);
        expect(verify(signature.sublist(0, signature.length - 1)), isFalse);
        expect(verify(signature.sublist(1)), isFalse);
        expect(verify(signature.sublist(0, set.cTildeLength)), isFalse);
        expect(verify(Uint8List.fromList([...signature, 0])), isFalse);
        expect(verify(Uint8List.fromList([0, ...signature])), isFalse);
      });

      test('garbage of the right length', () {
        expect(verify(Uint8List(set.signatureLength)), isFalse);
        expect(
          verify(Uint8List(set.signatureLength)
            ..fillRange(0, set.signatureLength ~/ 2, 0xff)),
          isFalse,
        );
        expect(
          verify(Uint8List.fromList(List.filled(set.signatureLength, 0xff))),
          isFalse,
        );
        expect(verify(shake256(utf8Bytes('garbage'), set.signatureLength)),
            isFalse);
      });

      test('a public key of the wrong length', () {
        for (final key in [
          Uint8List(0),
          publicKey.sublist(0, publicKey.length - 1),
          publicKey.sublist(1),
          Uint8List.fromList([...publicKey, 0]),
          b64(opensslKeys[0]['spki']),
        ]) {
          expect(verify(signature, key: key), isFalse,
              reason: '${key.length} bytes');
        }
      });

      test('another public key', () {
        expect(
          verify(signature, key: b64(opensslKeys[1]['publicKey'])),
          isFalse,
        );
        // A modified ρ (first 32 bytes) or t1.
        expect(verify(signature, key: flipBit(publicKey, 0)), isFalse);
        expect(verify(signature, key: flipBit(publicKey, 32)), isFalse);
        expect(
          verify(signature, key: flipBit(publicKey, publicKey.length - 1)),
          isFalse,
        );
      });

      test('keys and signatures of the other parameter set', () {
        final other = MlDsaParameterSet.values.firstWhere((s) => s != set);
        final otherKey = b64(maps(openssl[other]!['keys'])[0]['publicKey']);
        expect(verify(signature, key: otherKey), isFalse);
        expect(
          MlDsa.verify(other, publicKey, message, signature, context: context),
          isFalse,
        );
        expect(
          MlDsa.verify(other, otherKey, message, signature, context: context),
          isFalse,
        );
      });

      group('non-canonical hint encodings (HintBitUnpack):', () {
        final ends = hintEnds(signature);
        final total = ends.last;
        int start(int polynomial) => polynomial == 0 ? 0 : ends[polynomial - 1];
        // A polynomial with at least two hint positions.
        final crowded = Iterable<int>.generate(set.k)
            .firstWhere((i) => ends[i] - start(i) >= 2, orElse: () => -1);

        test('the vector has room for the mutations below', () {
          expect(total, inInclusiveRange(2, set.omega - 1));
          expect(crowded, isNot(-1));
        });

        test('positions out of order', () {
          // Swapping two positions of one polynomial describes the same hint;
          // only the strictly-increasing rule rejects it.
          final first = hintOffset + start(crowded);
          final swapped = Uint8List.fromList(signature)
            ..[first] = signature[first + 1]
            ..[first + 1] = signature[first];
          expect(verify(swapped), isFalse);
        });

        test('a repeated position', () {
          // A position written twice, with the rest moved up by one byte
          // and the counts raised to match, still describes the same hint;
          // only the strictly-increasing rule rejects it.
          final first = hintOffset + start(crowded);
          final repeated = Uint8List.fromList(signature)
            ..setRange(first + 1, hintOffset + set.omega, signature, first);
          for (var i = crowded; i < set.k; i++) {
            repeated[hintOffset + set.omega + i]++;
          }
          expect(hintEnds(repeated).last, total + 1);
          expect(verify(repeated), isFalse);
          // Overwriting the next position instead also changes the hint.
          expect(verify(withByte(signature, first + 1, signature[first])),
              isFalse);
        });

        test('non-zero padding after the last position', () {
          // The padding is not part of the hint; only the trailing-zero rule
          // rejects these.
          expect(verify(withByte(signature, hintOffset + total, 1)), isFalse);
          expect(
            verify(withByte(signature, hintOffset + set.omega - 1, 255)),
            isFalse,
          );
        });

        test('a count above ω', () {
          final last = hintOffset + set.omega + set.k - 1;
          expect(verify(withByte(signature, last, set.omega + 1)), isFalse);
          expect(verify(withByte(signature, last, 255)), isFalse);
          // Every count above ω, with the positions left in place.
          final all = Uint8List.fromList(signature)
            ..fillRange(hintOffset + set.omega, set.signatureLength, 0xff);
          expect(verify(all), isFalse);
          // Increasing positions and counts all the way to the last byte: a
          // decoder that did not bound the counts by ω would run past the
          // end of the signature.
          final runaway = Uint8List.fromList(signature);
          for (var i = 0; i < set.omega; i++) {
            runaway[hintOffset + i] = i + 1;
          }
          for (var i = 0; i < set.k; i++) {
            runaway[hintOffset + set.omega + i] = 200 + i;
          }
          expect(verify(runaway), isFalse);
        });

        test('a count below the previous polynomial\'s', () {
          final polynomial =
              Iterable<int>.generate(set.k).firstWhere((i) => start(i) > 0);
          expect(
            verify(withByte(signature, hintOffset + set.omega + polynomial,
                start(polynomial) - 1)),
            isFalse,
          );
        });

        test('a lower count for a polynomial without positions', () {
          // There is nothing to read for that polynomial either way, so the
          // lower count describes the same hint; only the rule that counts
          // never decrease rejects it.
          final edge = rarePathSignature('empty_hint_polynomial');
          final edgeKey = b64(opensslKeys[0]['publicKey']);
          final edgeEnds = hintEnds(edge.signature);
          final empty = Iterable<int>.generate(set.k)
              .firstWhere((i) => i > 0 && edgeEnds[i] == edgeEnds[i - 1]);
          expect(
              MlDsa.verify(set, edgeKey, edge.message, edge.signature), isTrue);
          for (final count in [edgeEnds[empty] - 1, 0]) {
            final lowered =
                withByte(edge.signature, hintOffset + set.omega + empty, count);
            expect(MlDsa.verify(set, edgeKey, edge.message, lowered), isFalse,
                reason: 'count $count');
          }
        });

        test('a final count that leaves positions in the padding', () {
          final counts = hintOffset + set.omega;
          final shortened = Uint8List.fromList(signature);
          for (var i = 0; i < set.k; i++) {
            if (shortened[counts + i] == total) {
              shortened[counts + i] = total - 1;
            }
          }
          // The dropped position must not be 0, which would read as padding
          // (the hint would then differ and c̃ no longer match, which the
          // bit-flip test covers).
          expect(signature[hintOffset + total - 1], isNot(0));
          expect(verify(shortened), isFalse);
        });
      });
    });

    group('$label sign', () {
      final secretKey = b64(opensslKeys[0]['secretKey']);
      final message = utf8Bytes('message');

      test('rejects malformed arguments', () {
        expect(() => MlDsa.keyGen(set, Uint8List(31)), throwsArgumentError);
        expect(() => MlDsa.keyGen(set, Uint8List(33)), throwsArgumentError);
        expect(
          () => MlDsa.sign(set, secretKey, message, context: Uint8List(256)),
          throwsArgumentError,
        );
        expect(
          () => MlDsa.sign(set, secretKey, message, randomness: Uint8List(31)),
          throwsArgumentError,
        );
        expect(
          () => MlDsa.sign(
              set, secretKey.sublist(0, secretKey.length - 1), message),
          throwsArgumentError,
        );
        // The seed and the public key are not private keys.
        expect(() => MlDsa.sign(set, b64(opensslKeys[0]['seed']), message),
            throwsArgumentError);
        expect(() => MlDsa.sign(set, b64(opensslKeys[0]['publicKey']), message),
            throwsArgumentError);
      });

      test('rejects a private key with s1 / s2 coefficients outside [−η, η]',
          () {
        // All-ones packs b − w = 2^bits − 1, i.e. w below −η, in s1 (first
        // byte after ρ || K || tr) and in the last polynomial of s2.
        final etaBytes = 32 * (set.eta == 2 ? 3 : 4);
        expect(() => MlDsa.sign(set, withByte(secretKey, 128, 0xff), message),
            throwsArgumentError);
        expect(
          () => MlDsa.sign(
              set,
              withByte(secretKey, 128 + etaBytes * (set.l + set.k) - 1, 0xff),
              message),
          throwsArgumentError,
        );
      });

      test('null randomness is the deterministic variant (32 zero bytes)', () {
        final deterministic = MlDsa.sign(set, secretKey, message);
        expect(MlDsa.sign(set, secretKey, message), deterministic);
        expect(MlDsa.sign(set, secretKey, message, randomness: Uint8List(32)),
            deterministic);
        expect(MlDsa.sign(set, secretKey, message, context: Uint8List(0)),
            deterministic);
        expect(
          MlDsa.sign(set, secretKey, message, context: utf8Bytes('context')),
          isNot(deterministic),
        );
      });

      test('round trip with a random seed, hedged and deterministic', () {
        final seed = secureRandomBytes(32);
        final reason = '$label seed ${toHex(seed)}';
        final pair = MlDsa.keyGen(set, seed);
        expect(pair.publicKey, hasLength(set.publicKeyLength));
        expect(pair.secretKey, hasLength(set.secretKeyLength));
        expect(
            MlDsaParameterSet.fromPublicKeyLength(pair.publicKey.length), set);

        final context = utf8Bytes('round trip');
        final signatures = <Uint8List>[
          MlDsa.sign(set, pair.secretKey, message),
          MlDsa.sign(set, pair.secretKey, message, context: context),
          for (var i = 0; i < 3; i++)
            MlDsa.sign(set, pair.secretKey, message,
                context: context, randomness: secureRandomBytes(32)),
        ];
        // Hedged signatures differ from each other and from the
        // deterministic one.
        expect(signatures.map(toHex).toSet(), hasLength(signatures.length),
            reason: reason);
        for (final (index, signature) in signatures.indexed) {
          expect(signature, hasLength(set.signatureLength));
          final signedContext = index == 0 ? null : context;
          expect(
            MlDsa.verify(set, pair.publicKey, message, signature,
                context: signedContext),
            isTrue,
            reason: '$reason, signature $index',
          );
          expect(
            MlDsa.verify(set, pair.publicKey, utf8Bytes('other'), signature,
                context: signedContext),
            isFalse,
            reason: '$reason, signature $index',
          );
          expect(
            MlDsa.verify(set, pair.publicKey, message, signature,
                context: utf8Bytes('other context')),
            isFalse,
            reason: '$reason, signature $index',
          );
        }
      });
    });

    group('$label MlDsaPublicKey', () {
      final vector = opensslSignatures.first;
      final publicKey = opensslPublicKey(vector);
      final message = b64(vector['message']);
      final signature = b64(vector['signature']);

      test('tryParse checks the length only', () {
        expect(MlDsaPublicKey.tryParse(set, Uint8List(0)), isNull);
        expect(
          MlDsaPublicKey.tryParse(
              set, publicKey.sublist(0, publicKey.length - 1)),
          isNull,
        );
        final other = MlDsaParameterSet.values.firstWhere((s) => s != set);
        expect(MlDsaPublicKey.tryParse(other, publicKey), isNull);
        final parsed = MlDsaPublicKey.tryParse(set, publicKey)!;
        expect(parsed.parameterSet, set);
        expect(parsed.bytes, publicKey);
      });

      test('verifies repeatedly and keeps its own copy of the key', () {
        final bytes = Uint8List.fromList(publicKey);
        final parsed = MlDsaPublicKey.tryParse(set, bytes)!;
        bytes.fillRange(0, bytes.length, 0);
        parsed.bytes.fillRange(0, 32, 0);
        for (var i = 0; i < 3; i++) {
          expect(parsed.verify(message, signature), isTrue);
          expect(parsed.verify(message, flipBit(signature, 0)), isFalse);
          expect(
            parsed.verify(message, signature, context: utf8Bytes('context')),
            isFalse,
          );
        }
        expect(parsed.bytes, publicKey);
      });

      test('MlDsa.verify stays correct while keys rotate through its cache',
          () {
        // More keys than the cache holds, each used several times.
        final pairs = [
          for (final key in maps(opensslSet['keyDigests']).take(6))
            MlDsa.keyGen(set, b64(key['seed'])),
        ];
        final signatures = [
          for (final pair in pairs) MlDsa.sign(set, pair.secretKey, message),
        ];
        for (var round = 0; round < 3; round++) {
          for (var i = 0; i < pairs.length; i++) {
            final next = (i + 1) % pairs.length;
            expect(
              MlDsa.verify(set, pairs[i].publicKey, message, signatures[i]),
              isTrue,
            );
            expect(
              MlDsa.verify(set, pairs[i].publicKey, message, signatures[next]),
              isFalse,
            );
            expect(
              MlDsa.verify(set, pairs[next].publicKey, message, signatures[i]),
              isFalse,
            );
          }
        }
      });
    });
  }

  group('Shake', () {
    // Reference values from Python's hashlib (shake_128 / shake_256).
    final pattern =
        Uint8List.fromList([for (var i = 0; i < 500; i++) (i * 7 + 1) & 0xff]);

    test('SHAKE128 known answers', () {
      expect(
        toHex(shake128(const [], 32)),
        '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26',
      );
      expect(
        toHex(shake128(pattern, 16)),
        '5aec851c18a4139dda75e224c777a00e',
      );
      expect(
        sha256Hex(shake128(pattern, 1000)),
        '75e82d59f45d745ed08b3ac361befc04434591a2e979fe734b9bdaef37e820e8',
      );
    });

    test('SHAKE256 known answers', () {
      expect(
        toHex(shake256(const [], 32)),
        '46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f',
      );
      expect(
        toHex(shake256(pattern, 16)),
        '69e4571a8c92bfc3f2ecb3d571083f6f',
      );
      expect(
        sha256Hex(shake256(pattern, 1000)),
        '5b823499eb8f9e2708569d6d41c166ee2d281d99001ce9d9c7a4cc38485e5ad5',
      );
    });

    test('absorbing and squeezing in pieces matches one shot', () {
      for (final create in [Shake.shake128, Shake.shake256]) {
        final oneShot = (create()..absorb(pattern)).squeeze(1000);
        final xof = create();
        expect(xof.rate, anyOf(168, 136));
        // Pieces that straddle the rate in both directions.
        var offset = 0;
        for (final size in [0, 1, 135, 1, 31, 168, 164]) {
          xof.absorb(Uint8List.sublistView(pattern, offset, offset + size));
          offset += size;
        }
        expect(offset, pattern.length);
        final out = Uint8List(1000);
        offset = 0;
        for (final size in [0, 3, 5, 128, 1, 167, 168, 169, 359]) {
          xof.squeezeInto(out, offset, offset + size);
          offset += size;
        }
        expect(offset, out.length);
        expect(out, oneShot);
      }
    });

    test('rates and misuse', () {
      expect(Shake.shake128().rate, 168);
      expect(Shake.shake256().rate, 136);
      final xof = Shake.shake256()..absorb([1, 2, 3]);
      expect(xof.squeeze(8), shake256([1, 2, 3], 8));
      expect(() => xof.absorb([4]), throwsStateError);
      expect(() => xof.squeezeInto(Uint8List(4), 2, 8), throwsRangeError);
    });
  });
}
