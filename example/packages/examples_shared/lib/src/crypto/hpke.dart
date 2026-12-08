import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/api.dart' show KeyParameter, SecureRandom;
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/macs/hmac.dart';

import '../encoding/bytes.dart';
import 'aes_gcm.dart';
import 'x_wing.dart';

/// HPKE (RFC 9180) as a key created with `DecryptionAlgorithm.xWing` uses it:
/// base mode, one message per encapsulation, with
///
/// | | | id |
/// |---|---|---|
/// | KEM | X-Wing (ML-KEM-768 + X25519) | `0x647a` |
/// | KDF | HKDF-SHA256 | `0x0001` |
/// | AEAD | AES-256-GCM | `0x0002` |
///
/// A sealed payload is the encapsulated key (1120 bytes) followed by the
/// AEAD ciphertext, which ends with its 16-byte tag. There is no associated
/// data. That is exactly what Go's `hpke.Seal(pk, hpke.HKDFSHA256(),
/// hpke.AES256GCM(), info, plaintext)` returns, and what CryptoKit's
/// `HPKE.Sender` produces with
/// `.XWingMLKEM768X25519_SHA256_AES_GCM_256` once the encapsulated key is put
/// in front.
///
/// Reference code for the examples and their tests, **not constant-time**.
abstract final class HpkeXWing {
  /// HPKE KEM identifier of X-Wing.
  static const int kemId = 0x647a;

  /// HPKE KDF identifier of HKDF-SHA256.
  static const int kdfId = 0x0001;

  /// HPKE AEAD identifier of AES-256-GCM.
  static const int aeadId = 0x0002;

  /// Length of the AEAD tag that ends every payload.
  static const int tagLength = 16;

  /// The shortest payload there is: an encapsulated key and the tag of an
  /// empty plaintext.
  static const int minimumPayloadLength = XWing.ciphertextLength + tagLength;

  /// Seals [plaintext] to the raw X-Wing [publicKey] (1216 bytes).
  ///
  /// [info] ties the payload to its purpose: the recipient must pass the same
  /// bytes to open it. Leave it out for none.
  static Uint8List seal(
    Uint8List publicKey,
    Uint8List plaintext, {
    Uint8List? info,
    SecureRandom? random,
  }) =>
      _seal(XWing.encapsulate(publicKey, random: random), plaintext, info);

  /// [seal] with the encapsulation randomness given as [eseed]
  /// ([XWing.encapsulateDerand]): for tests with known answers.
  static Uint8List sealDerand(
    Uint8List publicKey,
    Uint8List plaintext,
    Uint8List eseed, {
    Uint8List? info,
  }) =>
      _seal(XWing.encapsulateDerand(publicKey, eseed), plaintext, info);

  static Uint8List _seal(
      XWingEncapsulation encapsulation, Uint8List plaintext, Uint8List? info) {
    final keys = hpkeKeySchedule(
      sharedSecret: encapsulation.sharedSecret,
      info: info ?? Uint8List(0),
      kemId: kemId,
      kdfId: kdfId,
      aeadId: aeadId,
    );
    return concatBytes([
      encapsulation.ciphertext,
      // The first (and only) message of a context: sequence number 0, so the
      // nonce is the base nonce itself.
      aesGcmEncrypt(key: keys.key, iv: keys.baseNonce, plaintext: plaintext),
    ]);
  }

  /// Opens a [payload] sealed to the key pair that the 32-byte X-Wing [seed]
  /// expands to: what the plugin does after the user authenticated.
  ///
  /// Throws [HpkeOpenException] if the payload is too short, wasn't sealed to
  /// this key with this [info], or was modified.
  static Uint8List open(Uint8List seed, Uint8List payload, {Uint8List? info}) {
    if (payload.length < minimumPayloadLength) {
      throw HpkeOpenException(
          'An X-Wing HPKE payload has at least $minimumPayloadLength bytes, '
          'got ${payload.length}');
    }
    final encapsulated =
        Uint8List.sublistView(payload, 0, XWing.ciphertextLength);
    final keys = hpkeKeySchedule(
      sharedSecret: XWing.decapsulate(seed, encapsulated),
      info: info ?? Uint8List(0),
      kemId: kemId,
      kdfId: kdfId,
      aeadId: aeadId,
    );
    try {
      return aesGcmDecrypt(
        key: keys.key,
        iv: keys.baseNonce,
        ciphertextWithTag:
            Uint8List.sublistView(payload, XWing.ciphertextLength),
      );
    } on AesGcmAuthenticationException {
      throw const HpkeOpenException(
          'The payload was not sealed to this key with this info, or it was '
          'modified');
    }
  }
}

/// What HPKE's key schedule derives for one context.
class HpkeKeys {
  /// Creates the set.
  const HpkeKeys({
    required this.key,
    required this.baseNonce,
    required this.exporterSecret,
  });

  /// The AEAD key.
  final Uint8List key;

  /// The AEAD nonce of the first message.
  final Uint8List baseNonce;

  /// The secret HPKE's export interface derives from. Unused here, but part
  /// of the published test vectors.
  final Uint8List exporterSecret;
}

/// HPKE's `KeySchedule` (RFC 9180, section 5.1) in base mode, for a KDF that
/// is HKDF-SHA256: turns the KEM's [sharedSecret] and the application's
/// [info] into the AEAD key and nonce.
///
/// The three identifiers go into every derivation, so two suites never share
/// keys. [keyLength] and [nonceLength] are the AEAD's `Nk` and `Nn`; the
/// defaults fit AES-256-GCM and ChaCha20-Poly1305.
HpkeKeys hpkeKeySchedule({
  required Uint8List sharedSecret,
  required Uint8List info,
  required int kemId,
  required int kdfId,
  required int aeadId,
  int keyLength = 32,
  int nonceLength = 12,
}) {
  final suiteId = Uint8List.fromList([
    ...ascii.encode('HPKE'),
    kemId >> 8, kemId & 0xff, //
    kdfId >> 8, kdfId & 0xff, //
    aeadId >> 8, aeadId & 0xff, //
  ]);
  Uint8List labeledExtract(Uint8List salt, String label, Uint8List ikm) =>
      _hkdfExtract(
        salt,
        concatBytes(
            [ascii.encode('HPKE-v1'), suiteId, ascii.encode(label), ikm]),
      );
  Uint8List labeledExpand(
          Uint8List prk, String label, Uint8List context, int length) =>
      _hkdfExpand(
        prk,
        concatBytes([
          [length >> 8, length & 0xff],
          ascii.encode('HPKE-v1'),
          suiteId,
          ascii.encode(label),
          context,
        ]),
        length,
      );

  final empty = Uint8List(0);
  // Base mode: no pre-shared key, so both of its inputs are empty.
  final context = concatBytes([
    [0x00], // mode_base
    labeledExtract(empty, 'psk_id_hash', empty),
    labeledExtract(empty, 'info_hash', info),
  ]);
  final secret = labeledExtract(sharedSecret, 'secret', empty);
  return HpkeKeys(
    key: labeledExpand(secret, 'key', context, keyLength),
    baseNonce: labeledExpand(secret, 'base_nonce', context, nonceLength),
    exporterSecret: labeledExpand(secret, 'exp', context, 32),
  );
}

const int _hashLength = 32;

Uint8List _hmacSha256(Uint8List key, Uint8List data) {
  final mac = HMac(SHA256Digest(), 64)..init(KeyParameter(key));
  return mac.process(data);
}

/// HKDF-Extract (RFC 5869). An empty salt stands for a string of zeros as
/// long as the hash, as the RFC defines it: spelled out here because not
/// every HMAC implementation accepts an empty key.
Uint8List _hkdfExtract(Uint8List salt, Uint8List ikm) =>
    _hmacSha256(salt.isEmpty ? Uint8List(_hashLength) : salt, ikm);

/// HKDF-Expand (RFC 5869).
Uint8List _hkdfExpand(Uint8List prk, Uint8List info, int length) {
  final out = BytesBuilder();
  var block = Uint8List(0);
  for (var counter = 1; out.length < length; counter++) {
    block = _hmacSha256(
        prk,
        concatBytes([
          block,
          info,
          [counter]
        ]));
    out.add(block);
  }
  return Uint8List.sublistView(out.toBytes(), 0, length);
}

/// An HPKE payload could not be opened.
class HpkeOpenException implements Exception {
  /// Creates the exception.
  const HpkeOpenException(this.message);

  /// Why.
  final String message;

  @override
  String toString() => 'HpkeOpenException: $message';
}
