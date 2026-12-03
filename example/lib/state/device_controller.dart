import 'package:biometric_signature/biometric_signature.dart';

import 'controller_base.dart';

/// Device screen: `biometricAuthAvailable`, `isDeviceLockSet` and
/// `isSignatureTypeSupported`.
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

  /// Last `isDeviceLockSet` result.
  bool? deviceLockSet;

  /// Operation id for [checkSignatureTypes].
  static const String signatureTypesOp = 'signatureTypes';

  /// Last `isSignatureTypeSupported` result for each type checked so far.
  /// The Keys screen reads it to warn about a type this device can't create.
  final Map<SignatureType, bool> signatureTypeSupport = {};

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

  /// Calls `isSignatureTypeSupported` for every type.
  Future<void> checkSignatureTypes() => run(signatureTypesOp, () async {
        for (final type in SignatureType.values) {
          signatureTypeSupport[type] = await api.isSignatureTypeSupported(type);
        }
      });

  /// Runs every check (on launch and from the refresh button).
  Future<void> refresh() async {
    await checkAvailability();
    await checkDeviceLock();
    await checkSignatureTypes();
  }
}
