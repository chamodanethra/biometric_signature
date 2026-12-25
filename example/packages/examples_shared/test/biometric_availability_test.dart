import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('needsEnrollment is true only if nothing is enrolled', () {
    // What the plugin reports.
    for (final (reason, enrolled: enrolled, needed: needed) in [
      (null, enrolled: true, needed: false),
      // Android
      ('BIOMETRIC_ERROR_NONE_ENROLLED', enrolled: false, needed: true),
      ('BIOMETRIC_ERROR_HW_UNAVAILABLE', enrolled: false, needed: false),
      ('BIOMETRIC_ERROR_NO_HARDWARE', enrolled: false, needed: false),
      ('NO_ACTIVITY', enrolled: false, needed: false),
      ('BIOMETRIC_ERROR_UNSUPPORTED', enrolled: true, needed: false),
      // iOS and macOS: a text in the user's language
      ('No identities are enrolled.', enrolled: false, needed: true),
      ('Biometry is not available.', enrolled: true, needed: false),
    ]) {
      final availability = BiometricAvailability(
          canAuthenticate: reason == null,
          hasEnrolledBiometrics: enrolled,
          reason: reason);
      expect(availability.needsEnrollment, needed, reason: reason);
    }
  });
}
