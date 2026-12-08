import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';

/// The key `createKeys` makes for a [KeyType], as the server sees it:
/// what the algorithm policy and `keyStrengthRank` will say about a key of
/// that type before one exists.
extension KeyTypeDetails on KeyType {
  /// Display name, e.g. `ECDSA P-384`.
  String get label => switch (this) {
        KeyType.rsa2048 => 'RSA-2048',
        KeyType.ecdsaP256 => 'ECDSA P-256',
        KeyType.rsa3072 => 'RSA-3072',
        KeyType.ecdsaP384 => 'ECDSA P-384',
        KeyType.mlDsa65 => 'ML-DSA-65',
        KeyType.mlDsa87 => 'ML-DSA-87',
      };

  /// The algorithm the plugin signs with for a key of this type
  /// (`SignatureAlgorithm.defaultFor`).
  SignatureAlgorithm get algorithm => switch (this) {
        KeyType.rsa2048 || KeyType.rsa3072 => SignatureAlgorithm.rsaPkcs1Sha256,
        KeyType.ecdsaP256 => SignatureAlgorithm.ecdsaSha256,
        KeyType.ecdsaP384 => SignatureAlgorithm.ecdsaSha384,
        KeyType.mlDsa65 => SignatureAlgorithm.mlDsa65,
        KeyType.mlDsa87 => SignatureAlgorithm.mlDsa87,
      };

  /// The RSA modulus size in bits, or `null` for a type that is not RSA.
  int? get rsaBits => switch (this) {
        KeyType.rsa2048 => 2048,
        KeyType.rsa3072 => 3072,
        _ => null,
      };

  /// The server's `keyStrengthRank` of a key of this type.
  int get strengthRank => switch (this) {
        KeyType.rsa2048 => 1,
        KeyType.ecdsaP256 || KeyType.rsa3072 => 2,
        KeyType.ecdsaP384 => 3,
        KeyType.mlDsa65 => 4,
        KeyType.mlDsa87 => 5,
      };
}
