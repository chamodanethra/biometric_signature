import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';

/// The key `createKeys` makes for a [SignatureType], as the server sees it:
/// what the algorithm policy and `keyStrengthRank` will say about a key of
/// that type before one exists.
extension SignatureTypeKey on SignatureType {
  /// Display name, e.g. `ECDSA P-384`.
  String get label => switch (this) {
        SignatureType.rsa => 'RSA-2048',
        SignatureType.ecdsa => 'ECDSA P-256',
        SignatureType.rsa3072 => 'RSA-3072',
        SignatureType.ecdsaP384 => 'ECDSA P-384',
        SignatureType.mlDsa65 => 'ML-DSA-65',
        SignatureType.mlDsa87 => 'ML-DSA-87',
      };

  /// The algorithm the plugin signs with for a key of this type
  /// (`SignatureAlgorithm.defaultFor`).
  SignatureAlgorithm get algorithm => switch (this) {
        SignatureType.rsa ||
        SignatureType.rsa3072 =>
          SignatureAlgorithm.rsaPkcs1Sha256,
        SignatureType.ecdsa => SignatureAlgorithm.ecdsaSha256,
        SignatureType.ecdsaP384 => SignatureAlgorithm.ecdsaSha384,
        SignatureType.mlDsa65 => SignatureAlgorithm.mlDsa65,
        SignatureType.mlDsa87 => SignatureAlgorithm.mlDsa87,
      };

  /// The RSA modulus size in bits, or `null` for a type that is not RSA.
  int? get rsaBits => switch (this) {
        SignatureType.rsa => 2048,
        SignatureType.rsa3072 => 3072,
        _ => null,
      };

  /// The server's `keyStrengthRank` of a key of this type.
  int get strengthRank => switch (this) {
        SignatureType.rsa => 1,
        SignatureType.ecdsa || SignatureType.rsa3072 => 2,
        SignatureType.ecdsaP384 => 3,
        SignatureType.mlDsa65 => 4,
        SignatureType.mlDsa87 => 5,
      };
}
