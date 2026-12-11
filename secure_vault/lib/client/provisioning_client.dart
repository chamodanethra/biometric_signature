import 'package:examples_shared/server.dart';

import '../models/key_binding.dart';
import '../models/sealed_item.dart';
import '../models/vault_key_record.dart';
import '../server/provisioning_server.dart';

/// Public key material as returned by `createKeys` or `getKeyInfo`
/// (base64 SPKI strings).
class KeyMaterial {
  /// Creates key material.
  const KeyMaterial({
    required this.keyType,
    required this.publicKey,
    required this.decryptingPublicKey,
    required this.decryptionAlgorithm,
    required this.isHybridMode,
  });

  /// The name of the signing key's `keyType`, e.g. `ecdsaP256`.
  final String? keyType;

  /// `publicKey`.
  final String? publicKey;

  /// `decryptingPublicKey` (Android hybrid mode, or an X-Wing key).
  final String? decryptingPublicKey;

  /// The name of the key's `decryptionAlgorithm` (`classical` or `xWing`),
  /// or `null` if it can't decrypt.
  final String? decryptionAlgorithm;

  /// `isHybridMode`.
  final bool? isHybridMode;
}

/// The server's answer to a registration.
sealed class RegisterResponse {
  const RegisterResponse();
}

/// Registered.
final class Registered extends RegisterResponse {
  /// Creates the response.
  const Registered({
    required this.generation,
    required this.keyFingerprint,
    required this.schemeLabel,
  });

  /// Registration count for this device.
  final int generation;

  /// Fingerprint of the key the server will seal to.
  final String keyFingerprint;

  /// Scheme the server resolved.
  final String schemeLabel;
}

/// The server refused the key.
final class RegistrationRejected extends RegisterResponse {
  /// Creates the response.
  const RegistrationRejected(this.error, this.reason);

  /// Machine-readable error.
  final String error;

  /// Explanation.
  final String reason;
}

/// Calls the provisioning server over the mock transport.
///
/// Transport failures surface as [TransportException].
class ProvisioningClient {
  /// Creates a client.
  const ProvisioningClient(this.transport);

  /// The "network".
  final MockTransport transport;

  /// Requests a fresh nonce for an X-Wing registration.
  Future<VaultKeyChallenge> requestKeyChallenge(String deviceId) async {
    final response = await transport
        .call(ProvisioningServer.challengeRoute, {'deviceId': deviceId});
    final id = response['challengeId'];
    final nonce = response['challenge'];
    final generation = response['generation'];
    if (response['ok'] != true ||
        id is! String ||
        id.isEmpty ||
        nonce is! String ||
        nonce.isEmpty ||
        generation is! int ||
        generation < 1) {
      throw const FormatException('Invalid registration challenge.');
    }
    return (id: id, nonce: nonce, generation: generation);
  }

  /// Registers the vault key's public half.
  ///
  /// [keyBindingSignature] is the signing key's base64 signature over the
  /// key-binding statement (see `vaultKeyBindingStatement`): the server
  /// requires it for an X-Wing decryption key.
  Future<RegisterResponse> register({
    required String deviceId,
    required DevicePlatform platform,
    required VaultKeyChoice choice,
    required KeyMaterial key,
    String? challengeId,
    String? keyBindingSignature,
  }) async {
    final response = await transport.call(ProvisioningServer.registerRoute, {
      'deviceId': deviceId,
      'platform': platform.name,
      'keyChoice': choice.name,
      'keyType': key.keyType,
      'publicKey': key.publicKey,
      'decryptingPublicKey': key.decryptingPublicKey,
      'decryptionAlgorithm': key.decryptionAlgorithm,
      'isHybridMode': key.isHybridMode,
      if (challengeId != null) 'challengeId': challengeId,
      if (keyBindingSignature != null)
        'keyBindingSignature': keyBindingSignature,
    });
    if (response['ok'] != true) {
      return RegistrationRejected(
        response['error'] as String? ?? 'rejected',
        response['reason'] as String? ?? 'The server refused the key.',
      );
    }
    return Registered(
      generation: response['generation'] as int,
      keyFingerprint: response['keyFingerprint'] as String,
      schemeLabel: response['schemeLabel'] as String? ?? '',
    );
  }

  /// Fetches the server's secrets, sealed to the registered key.
  ///
  /// Returns the items, or throws [SyncRejected].
  Future<List<SealedItem>> sync({
    required String deviceId,
    required int generation,
    required String keyFingerprint,
  }) async {
    final response = await transport.call(ProvisioningServer.syncRoute, {
      'deviceId': deviceId,
      'generation': generation,
      'keyFingerprint': keyFingerprint,
    });
    if (response['ok'] != true) {
      throw SyncRejected(response['reason'] as String? ?? 'Sync refused.');
    }
    if (response['generation'] != generation) {
      throw SyncRejected('The delivery belongs to another registration.');
    }
    final items = response['items'];
    if (items is! List) throw const FormatException('Missing item list.');
    final sealed = <SealedItem>[];
    for (final raw in items) {
      if (raw is! Map<String, dynamic>) {
        throw const FormatException('Invalid server item.');
      }
      final item = SealedItem.fromJson(raw);
      if (item.origin != ItemOrigin.server ||
          item.recipientKey != keyFingerprint) {
        throw SyncRejected(
            'The delivery contains an item for a different vault.');
      }
      sealed.add(item);
    }
    return sealed;
  }
}

/// The server refused a sync.
class SyncRejected implements Exception {
  /// Creates the exception.
  const SyncRejected(this.reason);

  /// Explanation.
  final String reason;

  @override
  String toString() => 'SyncRejected: $reason';
}
