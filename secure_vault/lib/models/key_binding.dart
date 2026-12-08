import 'package:examples_shared/crypto.dart';

/// The statement a vault's signing key signs to vouch for its X-Wing
/// decryption key at registration.
///
/// An X-Wing key is a second key beside the signing key, and the plugin
/// reports the two as separate public keys. Without something tying them
/// together, whoever can alter a registration in transit could swap in a
/// decryption key of their own and read everything the server seals. So the
/// device signs this statement with the signing key (one prompt), and the
/// server only seals to a decryption key whose statement verifies.
///
/// That moves the question to the signing key: the binding is worth as much
/// as the server's reason to trust *that* key (an attested key, or one bound
/// to an account, as in the passwordless_login example). In this demo the
/// signing key arrives in the same unauthenticated request, so the binding
/// shows the mechanism rather than adding security on its own.
///
/// Both sides build the statement from the keys they hold, as canonical
/// JSON, so only the signature travels.
String vaultKeyBindingStatement({
  required String deviceId,
  required String signingKeyFingerprint,
  required String decryptionKeyFingerprint,
}) =>
    canonicalJson({
      'type': 'secure-vault/key-binding',
      'v': 1,
      'deviceId': deviceId,
      'signingKey': signingKeyFingerprint,
      'decryptionKey': decryptionKeyFingerprint,
    });

/// [vaultKeyBindingStatement] for the base64 SPKI keys a device reports, or
/// `null` if either key is missing or malformed.
String? vaultKeyBindingStatementFor({
  required String deviceId,
  required String? publicKey,
  required String? decryptingPublicKey,
}) {
  if (publicKey == null || decryptingPublicKey == null) return null;
  try {
    return vaultKeyBindingStatement(
      deviceId: deviceId,
      signingKeyFingerprint: ParsedPublicKey.parse(publicKey).fingerprint,
      decryptionKeyFingerprint:
          ParsedPublicKey.parse(decryptingPublicKey).fingerprint,
    );
  } on FormatException {
    return null;
  }
}
