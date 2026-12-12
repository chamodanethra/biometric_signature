import 'package:biometric_signature/biometric_signature.dart';
import 'package:flutter/services.dart' show PlatformException;

/// The state of a device key.
enum KeyHealthStatus {
  /// No key under the alias.
  missing,

  /// The plugin reports that the key exists but can no longer be used.
  invalidated,

  /// The key exists and is valid (or validity was not reported).
  healthy,

  /// The key store could not be queried. Retry before deciding on recovery.
  unavailable,
}

/// Result of [probeKey].
class KeyHealth {
  /// Creates a result.
  const KeyHealth({required this.status, required this.info, this.alias});

  /// Status.
  final KeyHealthStatus status;

  /// The raw `getKeyInfo` result, or empty metadata for an unavailable store.
  final KeyInfo info;

  /// The alias probed (`null` = default alias).
  final String? alias;

  /// Whether the key can be used.
  bool get isHealthy => status == KeyHealthStatus.healthy;

  /// A one-line summary.
  String get summary => switch (status) {
        KeyHealthStatus.missing => 'No key on this device',
        KeyHealthStatus.invalidated => 'The device reports an invalid key',
        KeyHealthStatus.healthy => 'Key present and valid',
        KeyHealthStatus.unavailable =>
          'Key information is unavailable. Try again.',
      };
}

/// Checks the key under [alias] with `getKeyInfo(checkValidity: true)`.
///
/// Call it on launch and after an unexpected failure, as defence in depth
/// next to the `keyNotFound` / `keyInvalidated` error codes.
Future<KeyHealth> probeKey(BiometricSignature api, {String? alias}) async {
  final KeyInfo info;
  try {
    info = await api.getKeyInfo(keyAlias: alias, checkValidity: true);
  } on PlatformException {
    return KeyHealth(
        status: KeyHealthStatus.unavailable, info: KeyInfo(), alias: alias);
  }
  final KeyHealthStatus status;
  if (info.exists != true) {
    status = KeyHealthStatus.missing;
  } else if (info.isValid == false) {
    status = KeyHealthStatus.invalidated;
  } else {
    status = KeyHealthStatus.healthy;
  }
  return KeyHealth(status: status, info: info, alias: alias);
}
