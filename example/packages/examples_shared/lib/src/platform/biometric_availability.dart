import 'package:biometric_signature/biometric_signature.dart';

/// Reads the result of `biometricAuthAvailable()`.
extension BiometricEnrollment on BiometricAvailability {
  /// Whether the user has to enroll a fingerprint or face first.
  ///
  /// [hasEnrolledBiometrics] alone doesn't say so. On Android it is also
  /// `false` if the sensor is missing or unavailable, or if there is no
  /// activity, and only [reason] tells these cases apart.
  bool get needsEnrollment =>
      hasEnrolledBiometrics == false &&
      !const {
        'BIOMETRIC_ERROR_HW_UNAVAILABLE',
        'BIOMETRIC_ERROR_NO_HARDWARE',
        'NO_ACTIVITY',
      }.contains(reason);
}
