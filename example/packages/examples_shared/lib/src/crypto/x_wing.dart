import 'dart:typed_data';

import 'package:pointycastle/api.dart' show SecureRandom;
import 'package:pointycastle/digests/sha3.dart';

import '../encoding/bytes.dart';
import 'ml_kem.dart';
import 'shake.dart';
import 'x25519.dart';

/// X-Wing, the hybrid KEM that combines ML-KEM-768 with X25519
/// (draft-connolly-cfrg-xwing-kem-11): what a key created with
/// `DecryptionAlgorithm.xWing` decapsulates with.
///
/// A shared secret is safe as long as either of the two algorithms is, so a
/// ciphertext recorded today stays confidential even if a quantum computer
/// later breaks X25519. Section numbers in the comments are the draft's.
///
/// Reference code for the examples and their tests, **not constant-time**.
/// A real sender uses a library: HPKE with this KEM is in Go 1.26
/// (`crypto/hpke`), CryptoKit (iOS/macOS 26) and Bouncy Castle 1.86+. See
/// `HpkeXWing`.
abstract final class XWing {
  /// Length of a decapsulation (private) key: a seed everything else is
  /// derived from.
  static const int seedLength = 32;

  /// Length of an encapsulation (public) key: the ML-KEM-768 key, then the
  /// X25519 key.
  static const int publicKeyLength =
      MlKem768.encapsulationKeyLength + X25519.length;

  /// Length of a ciphertext: the ML-KEM-768 ciphertext, then the sender's
  /// ephemeral X25519 key.
  static const int ciphertextLength = MlKem768.ciphertextLength + X25519.length;

  /// Length of the shared secret.
  static const int sharedSecretLength = 32;

  /// Length of the randomness [encapsulateDerand] takes.
  static const int encapsulationSeedLength = 64;

  /// `\./` + `/^\`: the label that ends the combiner's input (section 5.3).
  static const List<int> _label = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

  /// The public key of the key pair [seed] expands to
  /// (`GenerateKeyPairDerand`, section 5.2).
  static Uint8List publicKey(Uint8List seed) {
    final expanded = _expand(seed);
    return concatBytes(
        [expanded.mlKem.encapsulationKey, expanded.x25519Public]);
  }

  /// Encapsulates to [publicKey] with fresh randomness (`Encapsulate`, section
  /// 5.4).
  ///
  /// Throws [ArgumentError] if [publicKey] isn't an X-Wing public key.
  static XWingEncapsulation encapsulate(Uint8List publicKey,
          {SecureRandom? random}) =>
      encapsulateDerand(
        publicKey,
        (random ?? createSecureRandom()).nextBytes(encapsulationSeedLength),
      );

  /// Encapsulates to [publicKey] with the 64 bytes [eseed] as all of the
  /// randomness (`EncapsulateDerand`): the first half goes to ML-KEM, the
  /// second is the ephemeral X25519 key. For tests with known answers; use
  /// [encapsulate] otherwise.
  static XWingEncapsulation encapsulateDerand(
      Uint8List publicKey, Uint8List eseed) {
    if (publicKey.length != publicKeyLength) {
      throw ArgumentError(
          'An X-Wing public key has $publicKeyLength bytes, got ${publicKey.length}');
    }
    if (eseed.length != encapsulationSeedLength) {
      throw ArgumentError(
          'X-Wing encapsulation needs $encapsulationSeedLength random bytes');
    }
    final mlKemKey =
        Uint8List.sublistView(publicKey, 0, MlKem768.encapsulationKeyLength);
    final x25519Key =
        Uint8List.sublistView(publicKey, MlKem768.encapsulationKeyLength);
    final ephemeral = Uint8List.sublistView(eseed, 32, 64);

    final x25519Ciphertext = X25519.publicKey(ephemeral);
    final x25519Secret = X25519.call(ephemeral, x25519Key);
    final mlKem =
        MlKem768.encaps(mlKemKey, Uint8List.sublistView(eseed, 0, 32));
    return XWingEncapsulation(
      ciphertext: concatBytes([mlKem.ciphertext, x25519Ciphertext]),
      sharedSecret: _combine(
          mlKem.sharedSecret, x25519Secret, x25519Ciphertext, x25519Key),
    );
  }

  /// The shared secret [ciphertext] carries for the key pair [seed] expands
  /// to (`Decapsulate`, section 5.5).
  ///
  /// A ciphertext made for another key doesn't fail: like ML-KEM it yields a
  /// different secret, and whatever was encrypted under the real one then
  /// fails to authenticate.
  static Uint8List decapsulate(Uint8List seed, Uint8List ciphertext) {
    if (ciphertext.length != ciphertextLength) {
      throw ArgumentError(
          'An X-Wing ciphertext has $ciphertextLength bytes, got ${ciphertext.length}');
    }
    final expanded = _expand(seed);
    final mlKemCiphertext =
        Uint8List.sublistView(ciphertext, 0, MlKem768.ciphertextLength);
    final x25519Ciphertext =
        Uint8List.sublistView(ciphertext, MlKem768.ciphertextLength);
    return _combine(
      MlKem768.decaps(expanded.mlKem.decapsulationKey, mlKemCiphertext),
      X25519.call(expanded.x25519Secret, x25519Ciphertext),
      x25519Ciphertext,
      expanded.x25519Public,
    );
  }

  /// `expandDecapsulationKey` (section 5.2): SHAKE256 stretches the seed to 96
  /// bytes, 64 for ML-KEM key generation and 32 as the X25519 private key.
  static ({MlKemKeyPair mlKem, Uint8List x25519Secret, Uint8List x25519Public})
      _expand(Uint8List seed) {
    if (seed.length != seedLength) {
      throw ArgumentError(
          'An X-Wing seed has $seedLength bytes, got ${seed.length}');
    }
    final expanded = shake256(seed, 96);
    final x25519Secret = Uint8List.sublistView(expanded, 64, 96);
    return (
      mlKem: MlKem768.keyGen(
        Uint8List.sublistView(expanded, 0, 32),
        Uint8List.sublistView(expanded, 32, 64),
      ),
      x25519Secret: x25519Secret,
      x25519Public: X25519.publicKey(x25519Secret),
    );
  }

  /// The combiner (section 5.3):
  /// `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)`.
  static Uint8List _combine(Uint8List mlKemSecret, Uint8List x25519Secret,
          Uint8List x25519Ciphertext, Uint8List x25519Public) =>
      SHA3Digest(256).process(concatBytes([
        mlKemSecret,
        x25519Secret,
        x25519Ciphertext,
        x25519Public,
        _label,
      ]));
}

/// An X-Wing ciphertext and the shared secret it carries, as
/// [XWing.encapsulate] returns them.
class XWingEncapsulation {
  /// Creates the pair.
  const XWingEncapsulation({
    required this.ciphertext,
    required this.sharedSecret,
  });

  /// What the recipient decapsulates (1120 bytes).
  final Uint8List ciphertext;

  /// The 32-byte shared secret. Both sides derive keys from it; it is never
  /// used as a key directly.
  final Uint8List sharedSecret;
}
