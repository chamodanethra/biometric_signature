import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/ui.dart' show DevicePlatform;
import 'package:flutter/services.dart';

import 'controller_base.dart';

/// Device screen: `biometricAuthAvailable`, `isDeviceLockSet`,
/// `supportedKeyTypes` and `supportedDecryptionAlgorithms`.
class DeviceController extends ExplorerController {
  /// Creates the controller.
  DeviceController(super.state);

  /// Operation id for [checkAvailability].
  static const String availabilityOp = 'availability';

  /// Operation id for [checkDeviceLock].
  static const String lockOp = 'deviceLock';

  /// `biometricAuthAvailable(biometricStrength:)`.
  BiometricStrength biometricStrength = BiometricStrength.strong;

  /// Last `biometricAuthAvailable` result.
  BiometricAvailability? availability;

  /// Android system features, independent of the plugin's prompt check.
  List<String>? androidHardware;

  /// Last `isDeviceLockSet` result.
  bool? deviceLockSet;

  /// Operation id for [checkKeyTypes].
  static const String keyTypesOp = 'keyTypes';

  /// Whether each type was in the last `supportedKeyTypes` result.
  /// The Keys screen reads it to warn about a type this device can't create.
  final Map<KeyType, bool> keyTypeSupport = {};

  /// Operation id for [checkDecryptionAlgorithms].
  static const String decryptionAlgorithmsOp = 'decryptionAlgorithms';

  /// Whether each algorithm was in the last `supportedDecryptionAlgorithms`
  /// result. The Keys screen reads it to warn about one this device can't
  /// create a key for.
  final Map<DecryptionAlgorithm, bool> decryptionAlgorithmSupport = {};

  /// Discard the previous strength's result before starting the new check.
  Future<void> selectStrength(BiometricStrength strength) async {
    if (isBusy(availabilityOp) || strength == biometricStrength) return;
    biometricStrength = strength;
    availability = null;
    await checkAvailability();
  }

  /// Calls `biometricAuthAvailable`.
  Future<void> checkAvailability() => run(availabilityOp, () async {
        availability = await api.biometricAuthAvailable(
          biometricStrength: biometricStrength,
        );
      });

  /// Calls `isDeviceLockSet`.
  Future<void> checkDeviceLock() => run(lockOp, () async {
        deviceLockSet = await api.isDeviceLockSet();
      });

  /// Calls `supportedKeyTypes` and records the answer per type.
  Future<void> checkKeyTypes() => run(keyTypesOp, () async {
        final supported = await api.supportedKeyTypes();
        for (final type in KeyType.values) {
          keyTypeSupport[type] = supported.contains(type);
        }
      });

  /// Calls `supportedDecryptionAlgorithms` and records the answer per
  /// algorithm.
  Future<void> checkDecryptionAlgorithms() =>
      run(decryptionAlgorithmsOp, () async {
        final supported = await api.supportedDecryptionAlgorithms();
        for (final algorithm in DecryptionAlgorithm.values) {
          decryptionAlgorithmSupport[algorithm] = supported.contains(algorithm);
        }
      });

  /// Runs every check (on launch and from the refresh button).
  Future<void> refresh() async {
    await checkAvailability();
    await checkDeviceLock();
    await checkKeyTypes();
    await checkDecryptionAlgorithms();
    if (state.platform == DevicePlatform.android) {
      await run('biometricHardware', () async {
        const channel =
            OptionalMethodChannel('biometric_signature_example/device');
        androidHardware =
            await channel.invokeListMethod<String>('biometricHardware');
      });
    }
  }
}
