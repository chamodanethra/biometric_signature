import '../../biometric_signature_platform_interface.dart'
    show BiometricError, KeySecurityLevel;
import 'compliance_region.dart';

/// Biometric and compliance operations reported to a [ComplianceAuditSink].
enum ComplianceOperation {
  /// Creating a new biometric key pair.
  createKeys,

  /// Creating a signature over a string payload.
  createSignature,

  /// Creating a signature over a raw byte payload.
  createSignatureFromBytes,

  /// Decrypting data to a UTF-8 string.
  decrypt,

  /// Decrypting data to mutable raw bytes.
  decryptBytes,

  /// Deleting a single key alias.
  deleteKeys,

  /// Deleting all keys across all aliases.
  deleteAllKeys,

  /// Verified erasure of a single key alias (GDPR Art. 17 helper).
  eraseKeyData,

  /// Verified erasure of all keys and optionally consent (GDPR Art. 17 helper).
  eraseAllData,

  /// Exporting non-secret key inventory metadata (GDPR Art. 15 helper).
  exportInventory,

  /// Performing a non-cryptographic biometric prompt.
  simplePrompt,

  /// Recording an explicit user consent record.
  recordConsent,

  /// Revoking recorded consent.
  revokeConsent,
}

/// Outcome of an audited [ComplianceOperation].
enum ComplianceAuditOutcome {
  /// The operation completed successfully.
  succeeded,

  /// The operation failed or threw an error.
  failed,

  /// The operation was blocked before invoking the platform due to policy.
  policyBlocked,

  /// The operation was blocked because valid explicit consent was missing.
  consentRequired,
}

/// Zero-PII audit event emitted to a [ComplianceAuditSink].
///
/// Events never contain raw key aliases, payloads, signatures, plaintext,
/// public keys, or prompt strings.
class ComplianceAuditEvent {
  /// Creates an immutable [ComplianceAuditEvent].
  ComplianceAuditEvent({
    required DateTime timestampUtc,
    required this.operation,
    required this.region,
    required Set<ComplianceFramework> frameworks,
    required this.outcome,
    this.errorCode,
    this.aliasScope,
    this.policyRule,
    this.securityLevel,
  })  : timestampUtc = timestampUtc.toUtc(),
        frameworks = Set<ComplianceFramework>.unmodifiable(frameworks);

  /// UTC timestamp when the event was emitted.
  final DateTime timestampUtc;

  /// Operation associated with this event.
  final ComplianceOperation operation;

  /// Effective compliance region.
  final ComplianceRegion region;

  /// Effective compliance frameworks.
  final Set<ComplianceFramework> frameworks;

  /// Outcome of the operation.
  final ComplianceAuditOutcome outcome;

  /// Optional standardized [BiometricError] code.
  final BiometricError? errorCode;

  /// `'default'` or `'named'` for alias-scoped operations; `null` otherwise.
  ///
  /// Never contains a raw key alias string.
  final String? aliasScope;

  /// Optional rule identifier when blocked by compliance policy or consent.
  final String? policyRule;

  /// Optional signing key storage security level reported by the platform.
  final KeySecurityLevel? securityLevel;

  /// Serializes this event to a JSON-compatible zero-PII map.
  Map<String, Object?> toJson() {
    final sortedFrameworkNames = frameworks.map((f) => f.name).toList()..sort();
    return <String, Object?>{
      'timestampUtc': timestampUtc.toUtc().toIso8601String(),
      'operation': operation.name,
      'region': region.code,
      'frameworks': sortedFrameworkNames,
      'outcome': outcome.name,
      if (errorCode != null) 'errorCode': errorCode!.name,
      if (aliasScope != null) 'aliasScope': aliasScope,
      if (policyRule != null) 'policyRule': policyRule,
      if (securityLevel != null) 'securityLevel': securityLevel!.name,
    };
  }
}

/// Callback invoked with zero-PII [ComplianceAuditEvent] records.
///
/// Exceptions thrown by the sink are swallowed so logging failures can never
/// disrupt cryptographic or erasure operations.
typedef ComplianceAuditSink = void Function(ComplianceAuditEvent event);
