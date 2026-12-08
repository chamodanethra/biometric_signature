import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/api.dart' show SecureRandom;

import '../platform/device_platform.dart';
import 'ecies.dart';
import 'hash.dart';
import 'hpke.dart';
import 'oaep.dart';
import 'public_key.dart';

/// How to encrypt data so that a specific device key can `decrypt()` it.
///
/// Obtain one with [EncryptionTarget.resolve]. The scheme depends on the
/// platform *and* the key, never on a UI toggle.
sealed class EncryptionScheme {
  const EncryptionScheme();

  /// Restores a scheme stored with [toJson].
  factory EncryptionScheme.fromJson(Map<String, dynamic> json) {
    final type = json['type'];
    switch (type) {
      case 'ecies':
        return EciesScheme(
          EciesVariant.values.byName(json['variant'] as String),
          base64.decode(json['publicKeySpki'] as String),
        );
      case 'rsaOaep':
        return RsaOaepScheme(
          (json['mgf1'] as String) == 'sha1'
              ? RsaOaepMgf1.sha1
              : RsaOaepMgf1.sha256,
          base64.decode(json['publicKeySpki'] as String),
        );
      case 'hpkeXWing':
        final info = json['info'] as String?;
        return HpkeXWingScheme(
          base64.decode(json['publicKeySpki'] as String),
          info: info == null ? null : base64.decode(info),
        );
      default:
        return UnsupportedScheme(
            json['reason'] as String? ?? 'Unknown scheme "$type"');
    }
  }

  /// Whether [encrypt] can be used.
  bool get isSupported => this is! UnsupportedScheme;

  /// A short name, e.g. `ECIES (Android)`.
  String get label;

  /// A human explanation of the exact parameters.
  String get description;

  /// Encrypts the UTF-8 bytes of [utf8Plaintext].
  ///
  /// The plugin's `decrypt()` always returns UTF-8 text, so binary data must
  /// be base64-encoded first (see `sealEnvelope`) or opened with
  /// `decryptBytes()`. Throws [UnsupportedError] for an
  /// [UnsupportedScheme].
  Uint8List encrypt(String utf8Plaintext, {SecureRandom? random}) =>
      encryptBytes(Uint8List.fromList(utf8.encode(utf8Plaintext)),
          random: random);

  /// Encrypts raw bytes. `decrypt()` returns a string, so open anything
  /// that isn't UTF-8 text with `decryptBytes()`.
  Uint8List encryptBytes(Uint8List plaintext, {SecureRandom? random});

  /// [encrypt] then base64, ready for `decrypt(payloadFormat: base64)`.
  String encryptToBase64(String utf8Plaintext, {SecureRandom? random}) =>
      base64.encode(encrypt(utf8Plaintext, random: random));

  /// JSON form, e.g. for a server that records the scheme at registration.
  Map<String, dynamic> toJson();
}

/// ECIES to an EC P-256 key.
final class EciesScheme extends EncryptionScheme {
  /// Creates the scheme.
  const EciesScheme(this.variant, this.publicKeySpki);

  /// Android or Apple key derivation.
  final EciesVariant variant;

  /// Recipient SubjectPublicKeyInfo DER.
  final Uint8List publicKeySpki;

  @override
  String get label => variant == EciesVariant.android
      ? 'ECIES (Android hybrid)'
      : 'ECIES (Apple Secure Enclave)';

  @override
  String get description => variant.description;

  @override
  Uint8List encryptBytes(Uint8List plaintext, {SecureRandom? random}) =>
      eciesEncrypt(publicKeySpki, plaintext, variant, random: random);

  @override
  Map<String, dynamic> toJson() => {
        'type': 'ecies',
        'variant': variant.name,
        'publicKeySpki': base64.encode(publicKeySpki),
      };
}

/// MGF1 digest choice for [RsaOaepScheme].
enum RsaOaepMgf1 {
  /// Android keystore.
  sha1,

  /// Apple.
  sha256,
}

/// RSA-OAEP with SHA-256 and the platform's MGF1 digest.
final class RsaOaepScheme extends EncryptionScheme {
  /// Creates the scheme.
  const RsaOaepScheme(this.mgf1, this.publicKeySpki);

  /// MGF1 digest.
  final RsaOaepMgf1 mgf1;

  /// Recipient SubjectPublicKeyInfo DER.
  final Uint8List publicKeySpki;

  /// The OAEP parameters.
  RsaOaepParameters get parameters => RsaOaepParameters(
        mgf1Hash: mgf1 == RsaOaepMgf1.sha1
            ? HashAlgorithm.sha1
            : HashAlgorithm.sha256,
      );

  @override
  String get label => mgf1 == RsaOaepMgf1.sha1
      ? 'RSA-OAEP (Android keystore)'
      : 'RSA-OAEP (Apple)';

  @override
  String get description {
    final base = '${parameters.description}; at most 190 bytes per message '
        'with RSA-2048';
    return mgf1 == RsaOaepMgf1.sha1
        ? '$base. Works only if the key was created to decrypt '
            '(decryptionAlgorithms: [DecryptionAlgorithm.classical]).'
        : '$base.';
  }

  @override
  Uint8List encryptBytes(Uint8List plaintext, {SecureRandom? random}) {
    final key = ParsedPublicKey.fromSpki(publicKeySpki);
    if (key is! RsaPublicKeyInfo) {
      throw ArgumentError('RSA-OAEP needs an RSA public key');
    }
    return rsaOaepEncrypt(
      key: key,
      message: plaintext,
      params: parameters,
      random: random,
    );
  }

  @override
  Map<String, dynamic> toJson() => {
        'type': 'rsaOaep',
        'mgf1': mgf1.name,
        'publicKeySpki': base64.encode(publicKeySpki),
      };
}

/// HPKE (RFC 9180) to an X-Wing key: what a key created with
/// `DecryptionAlgorithm.xWing` opens, the same on every platform.
///
/// X-Wing combines ML-KEM-768 with X25519, so a ciphertext recorded today
/// stays confidential even if a quantum computer later breaks X25519 (and
/// with it every classical scheme here).
///
/// There is no length limit and the plaintext can be any bytes: open it with
/// `decryptBytes()`, passing the same [info] in `DecryptConfig.info`.
/// (`decrypt()` works too when the plaintext is UTF-8 text.)
final class HpkeXWingScheme extends EncryptionScheme {
  /// Creates the scheme. [info] ties every ciphertext to its purpose: the
  /// device must be given the same bytes to open it. Leave it out for none.
  HpkeXWingScheme(this.publicKeySpki, {Uint8List? info})
      : info = info ?? Uint8List(0);

  /// Recipient SubjectPublicKeyInfo DER.
  final Uint8List publicKeySpki;

  /// The HPKE `info` sealed with (empty for none).
  final Uint8List info;

  @override
  String get label => 'HPKE (X-Wing)';

  @override
  String get description =>
      'HPKE base mode (RFC 9180) with X-Wing (ML-KEM-768 + X25519), '
      'HKDF-SHA256 and AES-256-GCM. The payload is the 1120-byte '
      'encapsulated key followed by the ciphertext; any length. '
      '${info.isEmpty ? 'No info.' : 'Bound to an info of ${info.length} '
          'bytes, which decryption needs as DecryptConfig.info.'}';

  @override
  Uint8List encryptBytes(Uint8List plaintext, {SecureRandom? random}) {
    final key = ParsedPublicKey.fromSpki(publicKeySpki);
    if (key is! XWingPublicKeyInfo) {
      throw ArgumentError('HPKE with X-Wing needs an X-Wing public key');
    }
    return HpkeXWing.seal(key.rawKey, plaintext, info: info, random: random);
  }

  @override
  Map<String, dynamic> toJson() => {
        'type': 'hpkeXWing',
        if (info.isNotEmpty) 'info': base64.encode(info),
        'publicKeySpki': base64.encode(publicKeySpki),
      };
}

/// The key cannot decrypt on this platform.
final class UnsupportedScheme extends EncryptionScheme {
  /// Creates the scheme.
  const UnsupportedScheme(this.reason);

  /// Why decryption is not possible.
  final String reason;

  @override
  String get label => 'Not supported';

  @override
  String get description => reason;

  @override
  Uint8List encryptBytes(Uint8List plaintext, {SecureRandom? random}) =>
      throw UnsupportedError(reason);

  @override
  Map<String, dynamic> toJson() => {'type': 'unsupported', 'reason': reason};
}

/// Picks the encryption scheme for a device key.
abstract final class EncryptionTarget {
  /// Resolves the scheme from what `createKeys` / `getKeyInfo` returned.
  ///
  /// [keyType] and [decryptionAlgorithm] are the names of the plugin's
  /// `KeyType` and `DecryptionAlgorithm` values (`result.keyType?.name`,
  /// `result.decryptionAlgorithm?.name`): strings, as a server receives
  /// them, so that this file needs nothing from the plugin. [keyType] is
  /// optional, since the keys themselves say what they are. So is
  /// [decryptionAlgorithm], with one exception: the public key of an Android
  /// RSA key can't say whether the key was created to decrypt, so without
  /// `classical` it counts as signing-only. A [decryptionAlgorithm] the keys
  /// contradict is unsupported.
  ///
  /// - **Windows**: unsupported (`decrypt()` returns `notAvailable`).
  /// - **Android**: hybrid mode (`isHybridMode` or a `decryptingPublicKey`)
  ///   → Android ECIES to `decryptingPublicKey`; an RSA key created to
  ///   decrypt (`decryptionAlgorithm: "classical"`) → OAEP SHA-256 /
  ///   MGF1-SHA-1 to `publicKey`; an RSA key that wasn't, and an EC key
  ///   without a decrypting key, are signing-only.
  /// - **iOS / macOS**: EC → Apple ECIES to `publicKey`; RSA → OAEP
  ///   SHA-256 / MGF1-SHA-256 to `decryptingPublicKey ?? publicKey`.
  /// - **Android / iOS / macOS with an X-Wing decryption key**
  ///   (`decryptionAlgorithm: "xWing"`): HPKE to `decryptingPublicKey`,
  ///   whatever the signing key is. This is decided first: such a key opens
  ///   nothing else, and a sender must never fall back to a classical scheme
  ///   for it. [hpkeInfo] is the HPKE `info` to seal with (only used here).
  static EncryptionScheme resolve({
    required DevicePlatform platform,
    String? keyType,
    String? publicKey,
    String? decryptingPublicKey,
    String? decryptionAlgorithm,
    bool? isHybridMode,
    Uint8List? hpkeInfo,
  }) {
    if (platform != DevicePlatform.windows &&
        platform != DevicePlatform.other) {
      final xWing = _xWing(decryptingPublicKey, decryptionAlgorithm, hpkeInfo);
      if (xWing != null) return xWing;
    }
    switch (platform) {
      case DevicePlatform.windows:
        return const UnsupportedScheme(
          'Windows Hello keys cannot decrypt: decrypt() returns '
          'notAvailable on Windows.',
        );
      case DevicePlatform.other:
        return const UnsupportedScheme(
            'The plugin does not support this platform.');
      case DevicePlatform.android:
        final hybrid = isHybridMode == true || decryptingPublicKey != null;
        if (hybrid) {
          if (decryptingPublicKey == null) {
            return const UnsupportedScheme(
              'Hybrid mode key without a decryptingPublicKey. Read it again '
              'with getKeyInfo().',
            );
          }
          if (decryptionAlgorithm != null &&
              decryptionAlgorithm != _classical) {
            return UnsupportedScheme(
                'Unexpected decryption algorithm "$decryptionAlgorithm".');
          }
          return _ecies(decryptingPublicKey, EciesVariant.android);
        }
        final family = _family(keyType, publicKey);
        if (family == _KeyFamily.rsa) {
          // The one case the key itself can't settle: an Android RSA key
          // decrypts only if it was created to, and what the plugin reports
          // as its decryptionAlgorithm is the only place that says so.
          if (decryptionAlgorithm == null) {
            return const UnsupportedScheme(
              'RSA signing-only key: it was not created to decrypt. Recreate '
              'it with decryptionAlgorithms: [DecryptionAlgorithm.classical] '
              'to decrypt RSA-OAEP.',
            );
          }
          if (decryptionAlgorithm != _classical) {
            return UnsupportedScheme(
                'Unexpected decryption algorithm "$decryptionAlgorithm".');
          }
          return _oaep(publicKey!, RsaOaepMgf1.sha1);
        }
        if (family == _KeyFamily.ec) {
          return const UnsupportedScheme(
            'EC signing-only key: it has no decryption key. Recreate it with '
            'decryptionAlgorithms: [DecryptionAlgorithm.classical] to get a '
            'hybrid ECIES key.',
          );
        }
        return _noKey(publicKey);
      case DevicePlatform.ios:
      case DevicePlatform.macos:
        final family = _family(keyType, publicKey);
        if (family == _KeyFamily.ec) {
          return _ecies(publicKey!, EciesVariant.apple);
        }
        if (family == _KeyFamily.rsa) {
          return _oaep(decryptingPublicKey ?? publicKey!, RsaOaepMgf1.sha256);
        }
        if (decryptingPublicKey != null) {
          return _oaep(decryptingPublicKey, RsaOaepMgf1.sha256);
        }
        return _noKey(publicKey);
    }
  }

  /// The scheme for an X-Wing decryption key, or `null` if the key isn't
  /// one. A key that says it is X-Wing but can't be used as one is
  /// unsupported, never something else.
  static EncryptionScheme? _xWing(
    String? decryptingPublicKey,
    String? decryptionAlgorithm,
    Uint8List? info,
  ) {
    final named = decryptionAlgorithm == _xWingName;
    if (decryptingPublicKey == null) {
      return named
          ? const UnsupportedScheme(
              'X-Wing key without a decryptingPublicKey. Read it again with '
              'getKeyInfo().',
            )
          : null;
    }
    final ParsedPublicKey key;
    try {
      key = ParsedPublicKey.parse(decryptingPublicKey);
    } on FormatException catch (e) {
      return named
          ? UnsupportedScheme('Public key could not be parsed: ${e.message}')
          : null;
    }
    if (key is! XWingPublicKeyInfo) {
      return named
          ? UnsupportedScheme(
              'HPKE with X-Wing needs an X-Wing key, got ${key.description}.')
          : null;
    }
    return HpkeXWingScheme(key.spki, info: info);
  }

  static EncryptionScheme _noKey(String? publicKey) => UnsupportedScheme(
        publicKey == null
            ? 'No public key available for this key.'
            : 'Unrecognised key algorithm.',
      );

  /// `DecryptionAlgorithm.classical.name` and `DecryptionAlgorithm.xWing.name`.
  static const String _classical = 'classical';
  static const String _xWingName = 'xWing';

  /// The family a `KeyType` name belongs to (`rsa2048`, `rsa3072`,
  /// `ecdsaP256`, ...), or what the key itself says when there is no name or
  /// it isn't one that decrypts.
  static _KeyFamily? _family(String? keyType, String? publicKey) {
    if (publicKey == null) return null;
    if (keyType != null) {
      final upper = keyType.toUpperCase();
      if (upper.startsWith('RSA')) return _KeyFamily.rsa;
      if (upper.startsWith('EC')) return _KeyFamily.ec;
    }
    try {
      return switch (ParsedPublicKey.parse(publicKey)) {
        RsaPublicKeyInfo() => _KeyFamily.rsa,
        EcPublicKeyInfo() => _KeyFamily.ec,
        // A signature-only algorithm: nothing can be encrypted to it.
        MlDsaPublicKeyInfo() => null,
        // Never a signing key; as a decryption key it was handled first.
        XWingPublicKeyInfo() => null,
        UnsupportedPublicKey() => null,
      };
    } on FormatException {
      return null;
    }
  }

  static EncryptionScheme _ecies(String publicKey, EciesVariant variant) {
    final ParsedPublicKey key;
    try {
      key = ParsedPublicKey.parse(publicKey);
    } on FormatException catch (e) {
      return UnsupportedScheme('Public key could not be parsed: ${e.message}');
    }
    if (key is! EcPublicKeyInfo || key.curve != EcCurve.p256) {
      return UnsupportedScheme(
          'ECIES needs an EC P-256 key, got ${key.description}.');
    }
    return EciesScheme(variant, key.spki);
  }

  static EncryptionScheme _oaep(String publicKey, RsaOaepMgf1 mgf1) {
    final ParsedPublicKey key;
    try {
      key = ParsedPublicKey.parse(publicKey);
    } on FormatException catch (e) {
      return UnsupportedScheme('Public key could not be parsed: ${e.message}');
    }
    if (key is! RsaPublicKeyInfo) {
      return UnsupportedScheme(
          'RSA-OAEP needs an RSA key, got ${key.description}.');
    }
    return RsaOaepScheme(mgf1, key.spki);
  }
}

enum _KeyFamily { rsa, ec }
