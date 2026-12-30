import '../../biometric_signature_platform_interface.dart'
    show CreateKeysConfig, DecryptionAlgorithm, KeySecurityLevel, KeyType;
import 'compliance_region.dart';

/// Non-secret metadata entry describing a single key in a
/// [ComplianceKeyInventory].
///
/// Contains no raw key alias, public key material, private key material, or
/// biometric templates.
class ComplianceKeyInventoryEntry {
  /// Creates a [ComplianceKeyInventoryEntry].
  const ComplianceKeyInventoryEntry({
    required this.aliasScope,
    required this.exists,
    this.isValid,
    this.keyType,
    this.isHybridMode,
    this.decryptionAlgorithm,
    this.securityLevel,
    this.requiresAuthentication,
    this.unlockedDeviceRequired,
    this.invalidatedByBiometricEnrollment,
    this.allowsDeviceCredentials,
    this.hasAttestationChain = false,
  });

  /// `'default'` for the default alias or `'named'` for a named alias.
  final String aliasScope;

  /// Whether the platform reports this key as existing.
  final bool exists;

  /// Optional local validity check result when `checkValidity: true`.
  final bool? isValid;

  /// Signing key algorithm and size, if known.
  final KeyType? keyType;

  /// Whether the alias uses separate signing and decryption keys.
  final bool? isHybridMode;

  /// Decryption algorithm associated with this key, if any.
  final DecryptionAlgorithm? decryptionAlgorithm;

  /// Storage security level reported for the signing key, if available.
  final KeySecurityLevel? securityLevel;

  /// Whether user authentication is required to use this key.
  final bool? requiresAuthentication;

  /// Whether unlocked-device protection could be confirmed.
  final bool? unlockedDeviceRequired;

  /// Whether biometric enrollment changes invalidate this key.
  final bool? invalidatedByBiometricEnrollment;

  /// Whether device credentials can unlock this key.
  final bool? allowsDeviceCredentials;

  /// Whether an attestation certificate chain is present (bytes omitted).
  final bool hasAttestationChain;

  /// Serializes this entry to a JSON-compatible non-secret map.
  Map<String, Object?> toJson() {
    return <String, Object?>{
      'aliasScope': aliasScope,
      'exists': exists,
      if (isValid != null) 'isValid': isValid,
      if (keyType != null) 'keyType': keyType!.name,
      if (isHybridMode != null) 'isHybridMode': isHybridMode,
      if (decryptionAlgorithm != null)
        'decryptionAlgorithm': decryptionAlgorithm!.name,
      if (securityLevel != null) 'securityLevel': securityLevel!.name,
      if (requiresAuthentication != null)
        'requiresAuthentication': requiresAuthentication,
      if (unlockedDeviceRequired != null)
        'unlockedDeviceRequired': unlockedDeviceRequired,
      if (invalidatedByBiometricEnrollment != null)
        'invalidatedByBiometricEnrollment': invalidatedByBiometricEnrollment,
      if (allowsDeviceCredentials != null)
        'allowsDeviceCredentials': allowsDeviceCredentials,
      'hasAttestationChain': hasAttestationChain,
    };
  }
}

/// GDPR Art. 15-style non-secret inventory of keys managed by this plugin.
class ComplianceKeyInventory {
  /// Creates a [ComplianceKeyInventory].
  ComplianceKeyInventory({
    required DateTime generatedAtUtc,
    required this.region,
    required Set<ComplianceFramework> frameworks,
    this.maxKeyRetentionAdvisory,
    required List<ComplianceKeyInventoryEntry> keys,
  })  : generatedAtUtc = generatedAtUtc.toUtc(),
        frameworks = Set<ComplianceFramework>.unmodifiable(frameworks),
        biometricDataStoredByPlugin = false,
        keys = List<ComplianceKeyInventoryEntry>.unmodifiable(keys);

  /// UTC timestamp when this inventory was generated.
  final DateTime generatedAtUtc;

  /// Active compliance region.
  final ComplianceRegion region;

  /// Active compliance frameworks.
  final Set<ComplianceFramework> frameworks;

  /// Always `false`: biometric templates remain strictly in OS secure storage
  /// and are never stored by this plugin.
  final bool biometricDataStoredByPlugin;

  /// Advisory maximum key retention period from the active policy, if any.
  final Duration? maxKeyRetentionAdvisory;

  /// Non-secret metadata entries for each discovered key.
  final List<ComplianceKeyInventoryEntry> keys;

  /// Serializes this inventory to a JSON-compatible non-secret map.
  Map<String, Object?> toJson() {
    final sortedFrameworkNames = frameworks.map((f) => f.name).toList()..sort();
    return <String, Object?>{
      'generatedAtUtc': generatedAtUtc.toUtc().toIso8601String(),
      'region': region.code,
      'frameworks': sortedFrameworkNames,
      'biometricDataStoredByPlugin': biometricDataStoredByPlugin,
      if (maxKeyRetentionAdvisory != null)
        'maxKeyRetentionAdvisoryDays': maxKeyRetentionAdvisory!.inDays,
      'keys': keys.map((e) => e.toJson()).toList(),
    };
  }
}

/// GDPR Art. 17-style receipt confirming attempted and verified key erasure.
class DataErasureReceipt {
  /// Creates a [DataErasureReceipt].
  DataErasureReceipt({
    required DateTime erasedAtUtc,
    required this.region,
    required Set<ComplianceFramework> frameworks,
    required this.scope,
    required this.deleteSucceeded,
    required this.verifiedRemoved,
    required this.priorKeyCount,
    required this.remainingKeyCount,
    required this.consentRevoked,
  })  : erasedAtUtc = erasedAtUtc.toUtc(),
        frameworks = Set<ComplianceFramework>.unmodifiable(frameworks);

  /// UTC timestamp when erasure verification finished.
  final DateTime erasedAtUtc;

  /// Active compliance region.
  final ComplianceRegion region;

  /// Active compliance frameworks.
  final Set<ComplianceFramework> frameworks;

  /// `'all'` for full erasure or `'single'` for targeted alias erasure.
  final String scope;

  /// Whether the underlying delete call reported success.
  final bool deleteSucceeded;

  /// Whether post-deletion inventory verified that target key(s) were removed.
  final bool verifiedRemoved;

  /// Number of key aliases discovered immediately before deletion.
  final int priorKeyCount;

  /// Number of key aliases remaining immediately after deletion.
  final int remainingKeyCount;

  /// Whether in-memory consent records were revoked as part of erasure.
  final bool consentRevoked;

  /// Serializes this receipt to a JSON-compatible zero-PII map.
  Map<String, Object?> toJson() {
    final sortedFrameworkNames = frameworks.map((f) => f.name).toList()..sort();
    return <String, Object?>{
      'erasedAtUtc': erasedAtUtc.toUtc().toIso8601String(),
      'region': region.code,
      'frameworks': sortedFrameworkNames,
      'scope': scope,
      'deleteSucceeded': deleteSucceeded,
      'verifiedRemoved': verifiedRemoved,
      'priorKeyCount': priorKeyCount,
      'remainingKeyCount': remainingKeyCount,
      'consentRevoked': consentRevoked,
    };
  }
}

/// Describes a single compliance policy violation detected during pre-flight
/// validation.
class ComplianceViolation {
  /// Creates a [ComplianceViolation].
  const ComplianceViolation({
    required this.ruleId,
    required this.message,
    this.framework,
  });

  /// Stable identifier for the violated rule.
  final String ruleId;

  /// Compliance framework associated with this rule, if applicable.
  final ComplianceFramework? framework;

  /// Non-PII description of the violation.
  final String message;

  /// Serializes this violation to a JSON-compatible map.
  Map<String, Object?> toJson() {
    return <String, Object?>{
      'ruleId': ruleId,
      if (framework != null) 'framework': framework!.name,
      'message': message,
    };
  }
}

/// Result of pre-flight compliance validation (e.g. `validateCreateKeys`).
class ComplianceValidationResult {
  /// Creates a [ComplianceValidationResult].
  ComplianceValidationResult({
    required this.isCompliant,
    required List<ComplianceViolation> violations,
    this.resolvedConfig,
  }) : violations = List<ComplianceViolation>.unmodifiable(violations);

  /// Whether the requested configuration satisfies the effective policy.
  final bool isCompliant;

  /// List of violations preventing compliance (empty when [isCompliant]).
  final List<ComplianceViolation> violations;

  /// Copy of the configuration with compliance defaults applied to omitted
  /// (`null`) fields.
  final CreateKeysConfig? resolvedConfig;
}
