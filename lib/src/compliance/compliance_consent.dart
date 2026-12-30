import 'dart:async';

import 'compliance_region.dart';
import 'pii_detector.dart';

/// Record of explicit user consent for biometric key operations.
///
/// The plugin stores this only in memory for the current process lifecycle;
/// apps are responsible for persisting consent records securely if required.
class BiometricConsentRecord {
  /// Creates a validated [BiometricConsentRecord].
  ///
  /// Throws [ArgumentError] if [consentVersion] or [purpose] is blank, or if
  /// [pseudonymousSubjectId] contains a raw email address or Luhn-valid PAN.
  factory BiometricConsentRecord({
    required String consentVersion,
    required String purpose,
    DateTime? grantedAt,
    ComplianceRegion? region,
    DateTime? expiresAt,
    String? pseudonymousSubjectId,
  }) {
    final trimmedVersion = consentVersion.trim();
    if (trimmedVersion.isEmpty) {
      throw ArgumentError.value(
        consentVersion,
        'consentVersion',
        'consentVersion must not be empty',
      );
    }
    final trimmedPurpose = purpose.trim();
    if (trimmedPurpose.isEmpty) {
      throw ArgumentError.value(
        purpose,
        'purpose',
        'purpose must not be empty',
      );
    }
    String? normalizedSubjectId;
    if (pseudonymousSubjectId != null) {
      final trimmedSubject = pseudonymousSubjectId.trim();
      if (trimmedSubject.isEmpty) {
        throw ArgumentError.value(
          '',
          'pseudonymousSubjectId',
          'pseudonymousSubjectId must not be empty or whitespace-only',
        );
      }
      if (containsPii(trimmedSubject)) {
        throw ArgumentError(
          'pseudonymousSubjectId must not contain raw email addresses or payment card numbers',
        );
      }
      normalizedSubjectId = trimmedSubject;
    }
    return BiometricConsentRecord._(
      consentVersion: trimmedVersion,
      purpose: trimmedPurpose,
      grantedAt: (grantedAt ?? DateTime.now().toUtc()).toUtc(),
      region: region,
      expiresAt: expiresAt?.toUtc(),
      pseudonymousSubjectId: normalizedSubjectId,
    );
  }

  const BiometricConsentRecord._({
    required this.consentVersion,
    required this.purpose,
    required this.grantedAt,
    required this.region,
    required this.expiresAt,
    required this.pseudonymousSubjectId,
  });

  /// Identifier of the consent notice/version presented to the user.
  final String consentVersion;

  /// Specific processing purpose covered by this consent.
  final String purpose;

  /// UTC timestamp when consent was granted.
  final DateTime grantedAt;

  /// Optional compliance region in effect when consent was recorded.
  final ComplianceRegion? region;

  /// Optional UTC expiration timestamp after which consent is no longer valid.
  final DateTime? expiresAt;

  /// Optional non-PII pseudonymous subject identifier.
  final String? pseudonymousSubjectId;

  /// Returns `true` when this consent record is active at [now].
  bool isValidAt(DateTime now) {
    final nowUtc = now.toUtc();
    if (nowUtc.isBefore(grantedAt)) {
      return false;
    }
    final expiry = expiresAt;
    if (expiry != null && !nowUtc.isBefore(expiry)) {
      return false;
    }
    return true;
  }

  /// Serializes this record to a JSON-compatible map.
  Map<String, Object?> toJson() {
    return <String, Object?>{
      'consentVersion': consentVersion,
      'purpose': purpose,
      'grantedAt': grantedAt.toUtc().toIso8601String(),
      if (region != null) 'region': region!.code,
      if (expiresAt != null) 'expiresAt': expiresAt!.toUtc().toIso8601String(),
      if (pseudonymousSubjectId != null)
        'pseudonymousSubjectId': pseudonymousSubjectId,
    };
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    return other is BiometricConsentRecord &&
        consentVersion == other.consentVersion &&
        purpose == other.purpose &&
        grantedAt == other.grantedAt &&
        region == other.region &&
        expiresAt == other.expiresAt &&
        pseudonymousSubjectId == other.pseudonymousSubjectId;
  }

  @override
  int get hashCode => Object.hash(
        consentVersion,
        purpose,
        grantedAt,
        region,
        expiresAt,
        pseudonymousSubjectId,
      );
}

/// Request context passed to a [ConsentVerifier] before a gated operation.
class ConsentCheckRequest {
  /// Creates a [ConsentCheckRequest].
  ConsentCheckRequest({
    required this.region,
    required Set<ComplianceFramework> frameworks,
    required this.operation,
    this.purpose,
  }) : frameworks = Set<ComplianceFramework>.unmodifiable(frameworks);

  /// Effective compliance region for the operation.
  final ComplianceRegion region;

  /// Effective compliance frameworks governing the operation.
  final Set<ComplianceFramework> frameworks;

  /// Operation name being evaluated (e.g. `createKeys`, `createSignature`).
  final String operation;

  /// Optional processing purpose hint.
  final String? purpose;
}

/// Callback invoked to verify explicit user consent prior to a gated operation.
///
/// Return a valid [BiometricConsentRecord] to permit the operation, or `null`
/// (or an expired record) to block it with `BiometricError.invalidInput`.
typedef ConsentVerifier = FutureOr<BiometricConsentRecord?> Function(
  ConsentCheckRequest request,
);
