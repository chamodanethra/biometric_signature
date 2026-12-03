import 'dart:convert';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fixtures.dart';

void main() {
  final v = fixtureJson('vectors/openssl_vectors.json');
  final keys = v['keys'] as Map<String, dynamic>;
  final sigs = v['signatures'] as Map<String, dynamic>;
  final message = b64(v['message']);
  String spki(String name) =>
      (keys[name] as Map<String, dynamic>)['spki'] as String;

  group('openssl vectors', () {
    test('RSA PKCS#1 v1.5 SHA-256 (plugin default) verifies', () {
      final outcome = verifySignature(
        publicKey: spki('rsa2048'),
        message: message,
        signature: b64(sigs['rsa_sha256']),
      );
      expect(outcome, isA<VerifyValid>());
      expect(outcome.isValid, isTrue);
    });

    test('RSA SHA-384 and SHA-512 verify with explicit algorithm', () {
      expect(
        verifySignature(
          publicKey: spki('rsa2048'),
          message: message,
          signature: b64(sigs['rsa_sha384']),
          algorithm: SignatureAlgorithm.rsaPkcs1Sha384,
        ).isValid,
        isTrue,
      );
      expect(
        verifySignature(
          publicKey: spki('rsa2048'),
          message: message,
          signature: b64(sigs['rsa_sha512']),
          algorithm: SignatureAlgorithm.rsaPkcs1Sha512,
        ).isValid,
        isTrue,
      );
    });

    test('RSA signature with the wrong hash is invalid', () {
      final outcome = verifySignature(
        publicKey: spki('rsa2048'),
        message: message,
        signature: b64(sigs['rsa_sha384']),
      );
      expect(outcome, isA<VerifyInvalid>());
    });

    test('ECDSA P-256 low-S and high-S both verify', () {
      final low = b64(sigs['p256_sha256_lowS']);
      final high = b64(sigs['p256_sha256_highS']);
      final curve = EcCurve.p256;
      expect(EcdsaSignatureValue.fromDer(low).isHighS(curve), isFalse);
      expect(EcdsaSignatureValue.fromDer(high).isHighS(curve), isTrue);
      for (final sig in [low, high]) {
        expect(
          verifySignature(
                  publicKey: spki('p256'), message: message, signature: sig)
              .isValid,
          isTrue,
        );
      }
      // Flipping S keeps a signature valid (malleability is expected).
      final flipped = EcdsaSignatureValue.fromDer(low).flipS(curve).toDer();
      expect(
        verifySignature(
                publicKey: spki('p256'), message: message, signature: flipped)
            .isValid,
        isTrue,
      );
    });

    test('ECDSA P-256 with SHA-384 (hash truncation) verifies', () {
      expect(
        verifySignature(
          publicKey: spki('p256'),
          message: message,
          signature: b64(sigs['p256_sha384']),
          algorithm: SignatureAlgorithm.ecdsaSha384,
        ).isValid,
        isTrue,
      );
    });

    test('ECDSA P-384 defaults to SHA-384', () {
      expect(
        verifySignature(
          publicKey: spki('p384'),
          message: message,
          signature: b64(sigs['p384_sha384']),
        ).isValid,
        isTrue,
      );
    });

    test('accepts PEM and hex encodings of the same key', () {
      final der = base64.decode(spki('p256'));
      for (final encoded in [spkiToPem(der), toHex(der), base64.encode(der)]) {
        expect(
          verifySignature(
            publicKey: encoded,
            message: message,
            signature: b64(sigs['p256_sha256_lowS']),
          ).isValid,
          isTrue,
        );
      }
    });
  });

  group('ML-DSA', () {
    final seed = Uint8List.fromList(List<int>.generate(32, (i) => 255 - i));
    final message65 = utf8.encode('ML-DSA message');

    test('software key signatures verify, with either parameter set', () {
      for (final set in MlDsaParameterSet.values) {
        final pair = SoftwareMlDsaKeyPair.fromSeed(set, seed);
        final signature = pair.sign(message65);
        expect(signature, hasLength(set.signatureLength));
        expect(
          verifySignature(
            publicKey: pair.publicKey.base64,
            message: message65,
            signature: signature,
          ),
          isA<VerifyValid>(),
          reason: set.label,
        );
        // Randomized by default, reproducible on request.
        expect(pair.sign(message65), isNot(signature));
        expect(pair.sign(message65, deterministic: true),
            pair.sign(message65, deterministic: true));
      }
    });

    test('the key picks its own algorithm', () {
      final pair65 =
          SoftwareMlDsaKeyPair.fromSeed(MlDsaParameterSet.mlDsa65, seed);
      final pair87 =
          SoftwareMlDsaKeyPair.fromSeed(MlDsaParameterSet.mlDsa87, seed);
      expect(SignatureAlgorithm.defaultFor(pair65.publicKey),
          SignatureAlgorithm.mlDsa65);
      expect(SignatureAlgorithm.defaultFor(pair87.publicKey),
          SignatureAlgorithm.mlDsa87);
      expect(SignatureAlgorithm.fromOid(KeyOids.mlDsa87),
          SignatureAlgorithm.mlDsa87);
      expect(SignatureAlgorithm.mlDsa65.hash, isNull);
      expect(SignatureAlgorithm.mlDsa65.isMlDsa, isTrue);
      expect(SignatureAlgorithm.ecdsaSha256.isMlDsa, isFalse);
    });

    test('signatures made in a Secure Enclave verify', () {
      final vectors = fixtureJson('ml_dsa/secure_enclave_vectors.json');
      final enclaveMessage = b64(vectors['message']);
      final enclaveKeys = vectors['keys'] as Map<String, dynamic>;
      for (final set in MlDsaParameterSet.values) {
        final entry = enclaveKeys[set.label] as Map<String, dynamic>;
        final key = MlDsaPublicKeyInfo.fromRawKey(set, b64(entry['publicKey']));
        final signature = b64(entry['signature']);
        expect(
          verifySignatureWithKey(key,
              message: enclaveMessage, signature: signature),
          isA<VerifyValid>(),
          reason: set.label,
        );
        expect(
          verifySignatureWithKey(key,
                  message: [...enclaveMessage, 0x78], signature: signature)
              .isValid,
          isFalse,
          reason: set.label,
        );
      }
    });

    test('tampering, wrong lengths and mismatched algorithms are invalid', () {
      final pair =
          SoftwareMlDsaKeyPair.fromSeed(MlDsaParameterSet.mlDsa65, seed);
      final other = SoftwareMlDsaKeyPair.fromSeed(
          MlDsaParameterSet.mlDsa65, Uint8List(32));
      final signature = pair.sign(message65);
      VerifyOutcome check({
        ParsedPublicKey? key,
        List<int>? message,
        List<int>? sig,
        SignatureAlgorithm? algorithm,
      }) =>
          verifySignatureWithKey(
            key ?? pair.publicKey,
            message: message ?? message65,
            signature: sig ?? signature,
            algorithm: algorithm,
          );

      expect(check(), isA<VerifyValid>());
      expect(
          check(message: utf8.encode('ML-DSA messagf')), isA<VerifyInvalid>());
      expect(check(key: other.publicKey), isA<VerifyInvalid>());
      final flipped = Uint8List.fromList(signature)..[100] ^= 1;
      expect(check(sig: flipped), isA<VerifyInvalid>());
      expect(check(sig: signature.sublist(1)).message, contains('3309 bytes'));
      expect(check(sig: const []), isA<VerifyInvalid>());
      // The wrong parameter set, and algorithms of other key types.
      for (final algorithm in [
        SignatureAlgorithm.mlDsa87,
        SignatureAlgorithm.ecdsaSha256,
        SignatureAlgorithm.rsaPkcs1Sha256,
      ]) {
        final outcome = check(algorithm: algorithm);
        expect(outcome, isA<VerifyInvalid>());
        expect(outcome.message, contains('does not match'));
      }
      // And an ML-DSA algorithm with a key of another type.
      expect(
        verifySignature(
          publicKey: spki('p256'),
          message: message65,
          signature: signature,
          algorithm: SignatureAlgorithm.mlDsa65,
        ).message,
        contains('does not match'),
      );
    });
  });

  group('failures never throw', () {
    test('tampered message', () {
      final tampered = Uint8List.fromList(message)..[0] ^= 1;
      expect(
        verifySignature(
                publicKey: spki('p256'),
                message: tampered,
                signature: b64(sigs['p256_sha256_lowS']))
            .isValid,
        isFalse,
      );
      expect(
        verifySignature(
                publicKey: spki('rsa2048'),
                message: tampered,
                signature: b64(sigs['rsa_sha256']))
            .isValid,
        isFalse,
      );
    });

    test('garbage inputs return invalid outcomes', () {
      expect(
        verifySignature(
            publicKey: 'not a key', message: message, signature: [1]),
        isA<VerifyInvalid>(),
      );
      expect(
        verifySignature(
            publicKey: spki('p256'), message: message, signature: [1, 2]),
        isA<VerifyInvalid>(),
      );
      expect(
        verifySignature(
            publicKey: spki('rsa2048'), message: message, signature: [1, 2]),
        isA<VerifyInvalid>(),
      );
    });

    test('key/algorithm mismatch is invalid', () {
      final outcome = verifySignature(
        publicKey: spki('p256'),
        message: message,
        signature: b64(sigs['rsa_sha256']),
        algorithm: SignatureAlgorithm.rsaPkcs1Sha256,
      );
      expect(outcome, isA<VerifyInvalid>());
    });

    test('software key signatures round-trip', () {
      final ec = SoftwareEcKeyPair.generate();
      final sig = ec.sign(message);
      expect(
        verifySignature(
                publicKey: ec.publicKey.base64,
                message: message,
                signature: sig)
            .isValid,
        isTrue,
      );
      final rsa = SoftwareRsaKeyPair.fromPkcs8Der(
          b64((keys['rsa2048'] as Map<String, dynamic>)['pkcs8']));
      expect(
        verifySignature(
                publicKey: rsa.publicKey.toPem(),
                message: message,
                signature: rsa.sign(message))
            .isValid,
        isTrue,
      );
      // The software RSA signature is byte-identical to openssl's
      // (PKCS#1 v1.5 is deterministic).
      expect(rsa.sign(message), b64(sigs['rsa_sha256']));
    });
  });
}
