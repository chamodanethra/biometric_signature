import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart'
    show TargetPlatform, defaultTargetPlatform;
import 'package:flutter/services.dart' show PlatformException;

import 'biometric_signature_platform_interface.dart';
import 'src/compliance/compliance_audit.dart';
import 'src/compliance/compliance_config.dart';
import 'src/compliance/compliance_consent.dart';
import 'src/compliance/compliance_policy.dart';
import 'src/compliance/compliance_region.dart';
import 'src/compliance/compliance_reports.dart';
import 'src/compliance/pii_detector.dart';

export 'biometric_signature_platform_interface.dart'
    show
        AttestationMode,
        AuthenticationType,
        CreateKeysConfig,
        CreateSignatureConfig,
        DecryptConfig,
        DecryptionAlgorithm,
        KeyType,
        KeyFormat,
        SignatureFormat,
        PayloadFormat,
        BiometricError,
        BiometricType,
        BiometricStrength,
        BiometricAvailability,
        KeyCreationResult,
        SignatureResult,
        DecryptResult,
        KeyInfo,
        KeySecurityLevel,
        SimplePromptConfig,
        SimplePromptResult;
export 'src/compliance/compliance_audit.dart'
    show
        ComplianceAuditEvent,
        ComplianceAuditOutcome,
        ComplianceAuditSink,
        ComplianceOperation;
export 'src/compliance/compliance_config.dart' show ComplianceConfig;
export 'src/compliance/compliance_consent.dart'
    show
        BiometricConsentRecord,
        ConsentCheckRequest,
        ConsentScope,
        ConsentVerifier;
export 'src/compliance/compliance_policy.dart' show CompliancePolicy;
export 'src/compliance/compliance_region.dart'
    show ComplianceFramework, ComplianceRegion;
export 'src/compliance/compliance_reports.dart'
    show
        ComplianceKeyInventory,
        ComplianceKeyInventoryEntry,
        ComplianceValidationResult,
        ComplianceViolation,
        DataErasureReceipt;

/// Best-effort in-place zeroization of a mutable byte buffer.
///
/// Overwriting a [Uint8List] clears the caller's copy in memory, but cannot
/// remove copies created earlier by the platform channel, OS, or runtime GC.
/// Unmodifiable views cannot be overwritten in-place and are silently skipped
/// so calling this helper inside a `finally` block never masks a result or
/// exception.
void zeroizeBytes(Uint8List bytes) {
  if (bytes.isEmpty) {
    return;
  }
  try {
    bytes.fillRange(0, bytes.length, 0);
  } on UnsupportedError {
    // Unmodifiable views cannot be cleared in-place.
  }
}

typedef _AccessCheck = ({
  ComplianceConfig config,
  ComplianceOperation operation,
  String? aliasScope,
  int generation,
  BiometricConsentRecord? grant,
  BiometricError? keyFailure,
});

/// High-level API for interacting with the Biometric Signature plugin.
class BiometricSignature {
  /// Creates a [BiometricSignature] client.
  ///
  /// When [complianceConfig] is omitted (`null`), the client dynamically reads
  /// the isolate-local [BiometricSignature.complianceConfig].
  BiometricSignature({ComplianceConfig? complianceConfig})
      : _instanceComplianceConfig = complianceConfig;

  final ComplianceConfig? _instanceComplianceConfig;

  static ComplianceConfig _globalComplianceConfig =
      ComplianceConfig.unrestricted;
  // Each scope has at most one current notice. Replacing a record cannot
  // resurrect its previous version on expiry or withdrawal. Each grant keeps
  // the configuration that recorded it, so its sink also hears the withdrawal.
  static final _consents = <(ComplianceRegion, String, String?),
      ({BiometricConsentRecord record, ComplianceConfig config})>{};
  static int _revocationGeneration = 0;

  /// Configures clients in this isolate that have no per-instance override.
  /// Initialize each background isolate separately before using the plugin.
  static void initialize(ComplianceConfig config) {
    _globalComplianceConfig = config;
  }

  /// The default configuration in the current isolate.
  static ComplianceConfig get complianceConfig => _globalComplianceConfig;

  /// Restores unrestricted behavior and forgets this isolate's grants.
  static void resetCompliance() {
    _globalComplianceConfig = ComplianceConfig.unrestricted;
    _consents.clear();
    _revocationGeneration++;
  }

  /// Records permission for one purpose, subject and region.
  ///
  /// For a client with its own configuration, pass the same [config] so the
  /// event reaches that client's audit sink. Without it, the isolate default
  /// is used. A record without a region is bound to the region of the
  /// configuration used. That configuration's sink also hears about the
  /// withdrawal, whoever withdraws the grant.
  static void recordConsent(
    BiometricConsentRecord record, {
    ComplianceConfig? config,
  }) {
    final cfg = config ?? _globalComplianceConfig;
    final key = (
      record.region ?? cfg.region,
      record.purpose,
      record.pseudonymousSubjectId
    );
    _consents.remove(key);
    _consents[key] = (record: record, config: cfg);
    _emitAudit(cfg, ComplianceOperation.recordConsent,
        ComplianceAuditOutcome.succeeded);
  }

  /// Withdraws matching in-memory grants. Omitted filters match all values.
  /// Also invalidate in-flight consent decisions. Durable verifiers must
  /// separately honor withdrawal in their own store.
  ///
  /// For a client with its own configuration, pass the same [config] so the
  /// event reaches that client's audit sink. Without it, the isolate default
  /// is used. [config] never narrows which grants are withdrawn.
  ///
  /// The event also reaches every other configuration that recorded a
  /// withdrawn grant. Without filters it always reaches the isolate default.
  /// A sink that several configurations share hears once per region.
  static void revokeConsent({
    String? purpose,
    ComplianceRegion? region,
    String? pseudonymousSubjectId,
    ComplianceConfig? config,
  }) {
    _revocationGeneration++;
    final concerned = [
      config ?? _globalComplianceConfig,
      if (purpose == null && region == null && pseudonymousSubjectId == null)
        _globalComplianceConfig,
    ];
    _consents.removeWhere((key, grant) {
      final withdrawn = (region == null || region == key.$1) &&
          (purpose == null || purpose.trim() == key.$2) &&
          (pseudonymousSubjectId == null ||
              pseudonymousSubjectId.trim() == key.$3);
      if (withdrawn) concerned.add(grant.config);
      return withdrawn;
    });
    // Report only now that every grant is gone. A sink can call back in here.
    final notified = <(ComplianceAuditSink?, ComplianceRegion)>{};
    for (final cfg in concerned) {
      if (notified.add((cfg.auditSink, cfg.region))) {
        _emitAudit(cfg, ComplianceOperation.revokeConsent,
            ComplianceAuditOutcome.succeeded);
      }
    }
  }

  /// Inspects the latest active grant in this region for this subject.
  /// Omit [purpose] for display only. Operations always specify a purpose.
  static BiometricConsentRecord? activeConsent({
    String? purpose,
    ComplianceRegion? region,
    String? pseudonymousSubjectId,
    String? consentVersion,
  }) {
    final now = DateTime.now().toUtc();
    final boundRegion = region ?? complianceConfig.region;
    final subject = pseudonymousSubjectId?.trim();
    bool valid(BiometricConsentRecord record) =>
        (consentVersion == null ||
            record.consentVersion == consentVersion.trim()) &&
        record.isValidAt(now);
    if (purpose != null) {
      final record = _consents[(boundRegion, purpose.trim(), subject)]?.record;
      return record != null && valid(record) ? record : null;
    }
    for (final entry in _consents.entries.toList().reversed) {
      if (entry.key.$1 == boundRegion &&
          entry.key.$3 == subject &&
          valid(entry.value.record)) {
        return entry.value.record;
      }
    }
    return null;
  }

  ComplianceConfig get _effectiveComplianceConfig =>
      _instanceComplianceConfig ?? _globalComplianceConfig;

  static bool _isFastPath(ComplianceConfig cfg) {
    return cfg.region == ComplianceRegion.unrestricted &&
        cfg.policy == CompliancePolicy.unrestricted &&
        cfg.auditSink == null;
  }

  static String _aliasScope(String? keyAlias) =>
      keyAlias == null ? 'default' : 'named';

  static void _emitAudit(
    ComplianceConfig cfg,
    ComplianceOperation operation,
    ComplianceAuditOutcome outcome, {
    BiometricError? errorCode,
    String? aliasScope,
    String? policyRule,
    KeySecurityLevel? securityLevel,
  }) {
    final sink = cfg.auditSink;
    if (sink == null) {
      return;
    }
    final event = ComplianceAuditEvent(
      timestampUtc: DateTime.now().toUtc(),
      operation: operation,
      region: cfg.region,
      frameworks: cfg.policy.frameworks,
      outcome: outcome,
      errorCode: errorCode,
      aliasScope: aliasScope,
      policyRule: policyRule,
      securityLevel: securityLevel,
    );
    try {
      sink(event);
    } catch (_) {
      // Audit sink failures must never disrupt crypto or erasure operations.
    }
  }

  static ComplianceFramework? _frameworkForRule(
    CompliancePolicy policy,
    bool Function(CompliancePolicy overlay) matches,
  ) {
    for (final framework in policy.frameworks) {
      if (matches(CompliancePolicy.forFramework(framework))) {
        return framework;
      }
    }
    return policy.frameworks.isEmpty ? null : policy.frameworks.first;
  }

  static bool _metadataContainsPii({
    String? keyAlias,
    String? promptMessage,
    String? subtitle,
    String? description,
    String? cancelButtonText,
    String? fallbackButtonText,
  }) {
    for (final value in <String?>[
      keyAlias,
      promptMessage,
      subtitle,
      description,
      cancelButtonText,
      fallbackButtonText,
    ]) {
      if (value != null && containsPii(value)) {
        return true;
      }
    }
    return false;
  }

  static const String _piiViolationMessage =
      'Metadata must not contain raw email addresses or payment card numbers';

  static const String _consentRequiredMessage =
      'Explicit, valid biometric consent is required under active compliance policy';

  Future<_AccessCheck> _checkAccess(
    ComplianceConfig cfg,
    ComplianceOperation operation, {
    String? keyAlias,
    KeyUseRequirements? requirements,
  }) async {
    final generation = _revocationGeneration;
    final scope = cfg.consentScope;
    final verifier = cfg.consentVerifier;
    BiometricConsentRecord? grant;
    if (cfg.policy.requireExplicitConsent) {
      if (verifier == null) {
        grant = activeConsent(
          purpose: scope.purpose,
          region: cfg.region,
          consentVersion: scope.consentVersion,
          pseudonymousSubjectId: scope.pseudonymousSubjectId,
        );
      } else {
        try {
          grant = await verifier(ConsentCheckRequest(
            region: cfg.region,
            frameworks: cfg.policy.frameworks,
            operation: operation.name,
            purpose: scope.purpose,
            consentVersion: scope.consentVersion,
            pseudonymousSubjectId: scope.pseudonymousSubjectId,
          ));
        } catch (_) {
          // Treat verifier errors like missing grants. Never expose the error.
        }
      }
    }
    BiometricError? keyFailure;
    if (requirements != null &&
        !BiometricSignaturePlatform.instance.checksKeyUseNatively &&
        _consentIsCurrent(cfg, generation, grant)) {
      keyFailure =
          await _checkStoredKey(cfg, operation, keyAlias, requirements);
    }
    return (
      config: cfg,
      operation: operation,
      aliasScope: operation == ComplianceOperation.simplePrompt
          ? null
          : _aliasScope(keyAlias),
      generation: generation,
      grant: grant,
      keyFailure: keyFailure,
    );
  }

  bool _consentIsCurrent(
      ComplianceConfig cfg, int generation, BiometricConsentRecord? grant) {
    if (!cfg.policy.requireExplicitConsent) return true;
    if (generation != _revocationGeneration ||
        !identical(_effectiveComplianceConfig, cfg) ||
        grant == null ||
        !cfg.consentScope.accepts(grant, DateTime.now().toUtc())) {
      return false;
    }
    if (cfg.consentVerifier != null) return grant.region == cfg.region;
    final key = (cfg.region, grant.purpose, grant.pseudonymousSubjectId);
    return identical(grant, _consents[key]?.record);
  }

  // Run synchronously after the last await, immediately before dispatch.
  // A verifier or a third-party metadata read can outlive a withdrawal.
  ({BiometricError code, String message})? _accessFailure(_AccessCheck check) {
    if (check.keyFailure != null) {
      return (
        code: check.keyFailure!,
        message: 'Required key properties could not be verified'
      );
    }
    if (_consentIsCurrent(check.config, check.generation, check.grant)) {
      return null;
    }
    _emitAudit(
      check.config,
      check.operation,
      ComplianceAuditOutcome.consentRequired,
      errorCode: BiometricError.invalidInput,
      aliasScope: check.aliasScope,
      policyRule: 'requireExplicitConsent',
    );
    return (
      code: BiometricError.invalidInput,
      message: _consentRequiredMessage
    );
  }

  static KeyUseRequirements? _requirements(CompliancePolicy policy) {
    if (!(policy.requireAuthentication ||
        policy.requireHardwareBacked ||
        policy.requireUnlockedDevice ||
        policy.requireBiometricEnrollmentBinding ||
        policy.forbidDeviceCredentialsFallback)) {
      return null;
    }
    return KeyUseRequirements(
      authentication: policy.requireAuthentication ||
          policy.requireBiometricEnrollmentBinding,
      hardware: policy.requireHardwareBacked,
      unlocked: policy.requireUnlockedDevice,
      enrollment: policy.requireBiometricEnrollmentBinding,
      biometricOnly: policy.forbidDeviceCredentialsFallback,
    );
  }

  // The bundled native implementations check the key under their operation
  // lock. Older third-party platforms and test doubles only expose KeyInfo.
  static Future<BiometricError?> _checkStoredKey(
    ComplianceConfig cfg,
    ComplianceOperation operation,
    String? keyAlias,
    KeyUseRequirements requirements,
  ) async {
    final platform = BiometricSignaturePlatform.instance;
    BiometricError? failure;
    String? rule;
    try {
      final info = await platform.getKeyInfo(keyAlias, false, KeyFormat.base64);
      if (info.exists == false) {
        failure = BiometricError.keyNotFound;
      } else if (info.exists != true) {
        failure = BiometricError.notAvailable;
      } else if (requirements.authentication &&
          info.requiresAuthentication != true) {
        rule = 'requireAuthentication';
      } else if (requirements.hardware &&
          (info.securityLevel == null ||
              info.securityLevel == KeySecurityLevel.software)) {
        rule = 'requireHardwareBacked';
      } else if (requirements.unlocked && info.unlockedDeviceRequired != true) {
        rule = 'requireUnlockedDevice';
      } else if (requirements.enrollment &&
          (info.invalidatedByBiometricEnrollment != true ||
              info.allowsDeviceCredentials != false)) {
        rule = 'requireBiometricEnrollmentBinding';
      } else if (requirements.biometricOnly &&
          info.allowsDeviceCredentials != false) {
        rule = 'forbidDeviceCredentialsFallback';
      }
    } on PlatformException {
      failure = BiometricError.notAvailable;
    } on UnimplementedError {
      failure = BiometricError.notSupported;
    }
    if (rule != null) failure = BiometricError.notSupported;
    if (failure != null) {
      _emitAudit(
          cfg,
          operation,
          rule == null
              ? ComplianceAuditOutcome.failed
              : ComplianceAuditOutcome.policyBlocked,
          errorCode: failure,
          aliasScope: _aliasScope(keyAlias),
          policyRule: rule);
    }
    return failure;
  }

  static ({
    List<ComplianceViolation> violations,
    CreateKeysConfig resolvedConfig,
  }) _evaluateCreateKeysPolicy({
    required CompliancePolicy policy,
    String? keyAlias,
    CreateKeysConfig? config,
    String? promptMessage,
  }) {
    final violations = <ComplianceViolation>[];

    if (policy.forbidPiiInMetadata &&
        _metadataContainsPii(
          keyAlias: keyAlias,
          promptMessage: promptMessage,
          subtitle: config?.promptSubtitle,
          description: config?.promptDescription,
          cancelButtonText: config?.cancelButtonText,
          fallbackButtonText: config?.fallbackButtonText,
        )) {
      violations.add(
        ComplianceViolation(
          ruleId: 'forbidPiiInMetadata',
          framework: _frameworkForRule(policy, (o) => o.forbidPiiInMetadata),
          message: _piiViolationMessage,
        ),
      );
    }

    bool? requireAuthentication = config?.requireAuthentication;
    if (policy.requireAuthentication ||
        policy.requireBiometricEnrollmentBinding) {
      if (requireAuthentication == false) {
        violations.add(
          ComplianceViolation(
            ruleId: 'requireAuthentication',
            framework:
                _frameworkForRule(policy, (o) => o.requireAuthentication),
            message:
                'requireAuthentication cannot be false under active compliance policy',
          ),
        );
      } else {
        requireAuthentication ??= true;
      }
    }

    bool? requireHardwareBacked = config?.requireHardwareBacked;
    if (policy.requireHardwareBacked) {
      if (requireHardwareBacked == false) {
        violations.add(
          ComplianceViolation(
            ruleId: 'requireHardwareBacked',
            framework:
                _frameworkForRule(policy, (o) => o.requireHardwareBacked),
            message:
                'requireHardwareBacked cannot be false under active compliance policy',
          ),
        );
      } else {
        requireHardwareBacked ??= true;
      }
    }

    bool? unlockedDeviceRequired = config?.unlockedDeviceRequired;
    if (policy.requireUnlockedDevice) {
      if (unlockedDeviceRequired == false) {
        violations.add(
          ComplianceViolation(
            ruleId: 'requireUnlockedDevice',
            framework:
                _frameworkForRule(policy, (o) => o.requireUnlockedDevice),
            message:
                'unlockedDeviceRequired cannot be false under active compliance policy',
          ),
        );
      } else {
        unlockedDeviceRequired ??= true;
      }
    }

    bool? setInvalidated = config?.setInvalidatedByBiometricEnrollment;
    if (policy.requireBiometricEnrollmentBinding) {
      if (setInvalidated == false ||
          config?.useDeviceCredentials == true ||
          defaultTargetPlatform == TargetPlatform.windows) {
        violations.add(
          ComplianceViolation(
            ruleId: 'requireBiometricEnrollmentBinding',
            framework: _frameworkForRule(
              policy,
              (o) => o.requireBiometricEnrollmentBinding,
            ),
            message:
                'Enrollment binding requires a supported biometric-only key without device credentials',
          ),
        );
      } else {
        setInvalidated ??= true;
      }
    }

    bool? useDeviceCredentials = config?.useDeviceCredentials;
    if (policy.forbidDeviceCredentialsFallback) {
      if (useDeviceCredentials == true ||
          defaultTargetPlatform == TargetPlatform.windows) {
        violations.add(
          ComplianceViolation(
            ruleId: 'forbidDeviceCredentialsFallback',
            framework: _frameworkForRule(
              policy,
              (o) => o.forbidDeviceCredentialsFallback,
            ),
            message:
                'The active policy requires a platform and key without device credential fallback',
          ),
        );
      } else {
        useDeviceCredentials ??= false;
      }
    }

    final List<KeyType>? keyTypes;
    if (config?.keyTypes != null) {
      keyTypes = List<KeyType>.of(config!.keyTypes!);
    } else if (policy.preferHardwareKeyTypes) {
      keyTypes = List<KeyType>.of(CompliancePolicy.preferredKeyTypeOrder);
    } else {
      keyTypes = null;
    }

    final resolved = CreateKeysConfig(
      keyTypes: keyTypes,
      enforceBiometric: config?.enforceBiometric,
      setInvalidatedByBiometricEnrollment: setInvalidated,
      useDeviceCredentials: useDeviceCredentials,
      decryptionAlgorithms: config?.decryptionAlgorithms == null
          ? null
          : List<DecryptionAlgorithm>.of(config!.decryptionAlgorithms!),
      promptSubtitle: config?.promptSubtitle,
      promptDescription: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      failIfExists: config?.failIfExists,
      requireAuthentication: requireAuthentication,
      attestationChallenge: config?.attestationChallenge == null
          ? null
          : Uint8List.fromList(config!.attestationChallenge!),
      attestationMode: config?.attestationMode,
      fallbackButtonText: config?.fallbackButtonText,
      requireHardwareBacked: requireHardwareBacked,
      unlockedDeviceRequired: unlockedDeviceRequired,
    );

    return (violations: violations, resolvedConfig: resolved);
  }

  static ({String? ruleId, String? message, CreateSignatureConfig? config})
      _resolveCreateSignatureConfig(
    CompliancePolicy policy,
    CreateSignatureConfig? config,
  ) {
    bool? allowDeviceCredentials = config?.allowDeviceCredentials;
    if (policy.forbidDeviceCredentialsFallback) {
      if (allowDeviceCredentials == true) {
        return (
          ruleId: 'forbidDeviceCredentialsFallback',
          message:
              'allowDeviceCredentials cannot be true under active compliance policy',
          config: null,
        );
      }
      allowDeviceCredentials ??= false;
    }
    return (
      ruleId: null,
      message: null,
      config: CreateSignatureConfig(
        keyUseRequirements: _requirements(policy),
        promptSubtitle: config?.promptSubtitle,
        promptDescription: config?.promptDescription,
        cancelButtonText: config?.cancelButtonText,
        allowDeviceCredentials: allowDeviceCredentials,
        fallbackButtonText: config?.fallbackButtonText,
      ),
    );
  }

  static ({String? ruleId, String? message, DecryptConfig? config})
      _resolveDecryptConfig(
    CompliancePolicy policy,
    DecryptConfig? config,
  ) {
    bool? allowDeviceCredentials = config?.allowDeviceCredentials;
    if (policy.forbidDeviceCredentialsFallback) {
      if (allowDeviceCredentials == true) {
        return (
          ruleId: 'forbidDeviceCredentialsFallback',
          message:
              'allowDeviceCredentials cannot be true under active compliance policy',
          config: null,
        );
      }
      allowDeviceCredentials ??= false;
    }
    bool? allowLegacyRsaPkcs1 = config?.allowLegacyRsaPkcs1;
    if (policy.forbidLegacyRsaPkcs1) {
      if (allowLegacyRsaPkcs1 == true) {
        return (
          ruleId: 'forbidLegacyRsaPkcs1',
          message:
              'allowLegacyRsaPkcs1 cannot be true under active compliance policy',
          config: null,
        );
      }
      allowLegacyRsaPkcs1 ??= false;
    }
    return (
      ruleId: null,
      message: null,
      config: DecryptConfig(
        keyUseRequirements: _requirements(policy),
        promptSubtitle: config?.promptSubtitle,
        promptDescription: config?.promptDescription,
        cancelButtonText: config?.cancelButtonText,
        allowDeviceCredentials: allowDeviceCredentials,
        info: config?.info == null ? null : Uint8List.fromList(config!.info!),
        fallbackButtonText: config?.fallbackButtonText,
        allowLegacyRsaPkcs1: allowLegacyRsaPkcs1,
      ),
    );
  }

  static ({String? ruleId, String? message, SimplePromptConfig? config})
      _resolveSimplePromptConfig(
    CompliancePolicy policy,
    SimplePromptConfig? config,
  ) {
    bool? allowDeviceCredentials = config?.allowDeviceCredentials;
    if (policy.forbidDeviceCredentialsFallback) {
      if (allowDeviceCredentials == true ||
          defaultTargetPlatform == TargetPlatform.windows) {
        return (
          ruleId: 'forbidDeviceCredentialsFallback',
          message: 'The active policy requires a biometric-only prompt',
          config: null,
        );
      }
      allowDeviceCredentials ??= false;
    }
    return (
      ruleId: null,
      message: null,
      config: SimplePromptConfig(
        subtitle: config?.subtitle,
        description: config?.description,
        cancelButtonText: config?.cancelButtonText,
        allowDeviceCredentials: allowDeviceCredentials,
        biometricStrength: config?.biometricStrength,
        fallbackButtonText: config?.fallbackButtonText,
      ),
    );
  }

  static const int _maxKeyAliasUtf8Bytes = 128;
  static const int _maxPayloadBytes = 16 * 1024 * 1024;
  static const int _maxHpkeInfoBytes = 65535;
  static const int _maxPromptCodeUnits = 512;
  static const int _maxAttestationChallengeBytes = 128;

  static final RegExp _unsafeAliasChars = RegExp(
    r'[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]',
    unicode: true,
  );

  // Prompts may contain the direction marks U+061C, U+200E and U+200F, which
  // belong in Arabic, Hebrew and Persian text: package:intl puts them in
  // amounts. They only place the punctuation next to them, while overrides,
  // embeddings and isolates can make a prompt read differently from its text.
  static final RegExp _unsafePromptChars = RegExp(
    r'[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]',
    unicode: true,
  );

  /// Validates [keyAlias] for any call that takes one.
  ///
  /// Returns `null` when valid, or an error message describing the violation.
  static String? _validateKeyAlias(String? keyAlias) {
    if (keyAlias == null) {
      return null;
    }
    if (keyAlias.isEmpty) {
      return 'keyAlias must not be empty; pass null for the default alias';
    }
    if (keyAlias.codeUnits.contains(0)) {
      return 'keyAlias must not contain NUL characters';
    }
    if (_exceedsMaxUtf8Bytes(keyAlias, _maxKeyAliasUtf8Bytes)) {
      return 'keyAlias must be at most 128 UTF-8 bytes';
    }
    return null;
  }

  /// Validates [keyAlias] as the name of a new key, which has stricter rules
  /// than using, inspecting or deleting a key: releases before 14.3.0 could
  /// create keys under names that break them.
  ///
  /// Returns `null` when valid, or an error message describing the violation.
  static String? _validateNewKeyAlias(String? keyAlias) {
    final error = _validateKeyAlias(keyAlias);
    if (error != null || keyAlias == null) {
      return error;
    }
    if (keyAlias.trim().isEmpty) {
      return 'keyAlias must not be whitespace-only';
    }
    if (_unsafeAliasChars.hasMatch(keyAlias)) {
      return 'keyAlias must not contain control or bidirectional override characters';
    }
    if (keyAlias.contains('/') ||
        keyAlias.contains('\\') ||
        keyAlias.contains('.')) {
      return 'keyAlias must not contain path separators or dots';
    }
    return null;
  }

  /// Validates an optional user-facing prompt string.
  static String? _validatePrompt(String? value, String fieldName) {
    if (value == null) {
      return null;
    }
    if (value.length > _maxPromptCodeUnits) {
      return '$fieldName must be at most $_maxPromptCodeUnits UTF-16 code units';
    }
    if (_unsafePromptChars.hasMatch(value)) {
      return '$fieldName must not contain control characters, line breaks or bidirectional overrides';
    }
    return null;
  }

  static String? _validatePrompts({
    String? promptMessage,
    String? subtitle,
    String? description,
    String? cancelButtonText,
    String? fallbackButtonText,
  }) {
    return _validatePrompt(promptMessage, 'promptMessage') ??
        _validatePrompt(subtitle, 'promptSubtitle') ??
        _validatePrompt(description, 'promptDescription') ??
        _validatePrompt(cancelButtonText, 'cancelButtonText') ??
        _validatePrompt(fallbackButtonText, 'fallbackButtonText');
  }

  static bool _exceedsMaxUtf8Bytes(String value, int maxBytes) {
    if (value.length > maxBytes) {
      return true;
    }
    if (value.length <= maxBytes ~/ 3) {
      return false;
    }
    return utf8.encode(value).length > maxBytes;
  }

  static String? _validateStringPayload(
    String payload, {
    required bool rejectWhitespaceOnly,
  }) {
    if (rejectWhitespaceOnly ? payload.trim().isEmpty : payload.isEmpty) {
      return 'Payload must not be empty';
    }
    if (_exceedsMaxUtf8Bytes(payload, _maxPayloadBytes)) {
      return 'Payload must be at most $_maxPayloadBytes UTF-8 bytes';
    }
    return null;
  }

  static String? _validateBytePayload(Uint8List payload) {
    if (payload.isEmpty) {
      return 'Payload must not be empty';
    }
    if (payload.length > _maxPayloadBytes) {
      return 'Payload must be at most $_maxPayloadBytes bytes';
    }
    return null;
  }

  // Older versions allowed empty and long aliases. Only use such an alias if
  // the device confirms that it already names a key. A long alias can be known
  // to the app even if the device no longer has an inventory entry for it.
  static Future<KeyInfo?> _legacyKeyInfo(
    String alias, {
    bool checkValidity = false,
    KeyFormat keyFormat = KeyFormat.base64,
  }) async {
    if (alias.contains('\u0000')) return null;
    final platform = BiometricSignaturePlatform.instance;
    // Windows previously mapped an empty string to the default key. Require
    // a distinct named entry before allowing an empty alias on any platform.
    if (alias.isEmpty && !(await platform.listKeyAliases()).contains('')) {
      return null;
    }
    final info = await platform.getKeyInfo(alias, checkValidity, keyFormat);
    return info.exists == true ? info : null;
  }

  // Key creation, signing and decryption report store errors in their result
  // objects.
  static Future<({BiometricError code, String message})?> _legacyAliasError(
    String alias,
    String validationError,
  ) async {
    try {
      if (await _legacyKeyInfo(alias) != null) return null;
    } on PlatformException catch (error) {
      if (error.code != 'notAvailable') {
        throw PlatformException(
          code: error.code,
          message: 'Key metadata lookup failed',
        );
      }
      return (
        code: BiometricError.notAvailable,
        message: 'Key metadata unavailable'
      );
    }
    return (code: BiometricError.invalidInput, message: validationError);
  }

  Future<bool> _canRetireLegacyAlias(String alias) async {
    if (alias.contains('\u0000')) return false;
    if (alias.isNotEmpty && await _legacyKeyInfo(alias) != null) return true;
    // Interrupted deletion may leave a listed blob without a signer.
    // Its exact inventory entry is sufficient for a cleanup retry.
    return (await listKeyAliases()).contains(alias);
  }

  /// Validates a [createKeys] request against the effective compliance policy
  /// without prompting or invoking the platform.
  ComplianceValidationResult validateCreateKeys({
    String? keyAlias,
    CreateKeysConfig? config,
    String? promptMessage,
  }) {
    final cfg = _effectiveComplianceConfig;
    final policy = cfg.policy;
    final evaluation = _evaluateCreateKeysPolicy(
      policy: policy,
      keyAlias: keyAlias,
      config: config,
      promptMessage: promptMessage,
    );
    final violations = List<ComplianceViolation>.of(evaluation.violations);

    final aliasError = _validateNewKeyAlias(keyAlias);
    if (aliasError != null) {
      violations.add(
        ComplianceViolation(ruleId: 'keyAlias', message: aliasError),
      );
    }
    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      violations.add(
        ComplianceViolation(ruleId: 'prompt', message: promptError),
      );
    }
    if (config?.keyTypes?.isEmpty == true) {
      violations.add(
        const ComplianceViolation(
          ruleId: 'keyTypes',
          message: 'keyTypes must name at least one key type',
        ),
      );
    }
    final attestationMode =
        config?.attestationMode ?? AttestationMode.enforceOnChallenge;
    final challenge = config?.attestationChallenge;
    if (attestationMode != AttestationMode.disabled &&
        challenge != null &&
        (challenge.isEmpty ||
            challenge.length > _maxAttestationChallengeBytes)) {
      violations.add(
        const ComplianceViolation(
          ruleId: 'attestationChallenge',
          message:
              'attestationChallenge must be 1-$_maxAttestationChallengeBytes bytes',
        ),
      );
    }

    return ComplianceValidationResult(
      isCompliant: violations.isEmpty,
      violations: violations,
      resolvedConfig: evaluation.resolvedConfig,
    );
  }

  /// Creates a new biometric-protected key pair.
  ///
  /// [keyAlias] is an optional name for this key pair. Different aliases
  /// create independent key pairs, allowing apps to manage multiple keys
  /// (e.g., one for auth, one for payment signing). When null, the default
  /// alias is used. When non-null, it must be non-empty, not whitespace-only,
  /// contain no NUL/control/bidirectional override characters, contain no `/`,
  /// `\`, or `.`, and be at most 128 UTF-8 bytes; otherwise
  /// [BiometricError.invalidInput] is returned without prompting. A key from a
  /// release before 14.3.0 can have a name that breaks these rules. It keeps
  /// working, but can't be replaced under that name: rotate to a new one.
  /// [CreateKeysConfig.failIfExists] still reports such a key as
  /// [BiometricError.keyAlreadyExists].
  /// [config] contains platform-specific options. See [CreateKeysConfig] for
  /// available options and which platforms they apply to. When
  /// [CreateKeysConfig.attestationChallenge] is used (and
  /// [CreateKeysConfig.attestationMode] is not [AttestationMode.disabled]),
  /// it must be 1–128 bytes; at least 16 cryptographically random bytes are
  /// recommended.
  /// [keyFormat] specifies the output format for the public key.
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// Returns a [KeyCreationResult] containing the public key or error details.
  Future<KeyCreationResult> createKeys({
    String? keyAlias,
    CreateKeysConfig? config,
    KeyFormat keyFormat = KeyFormat.base64,
    String? promptMessage,
  }) async {
    final cfg = _effectiveComplianceConfig;
    final fastPath = _isFastPath(cfg);
    final aliasScope = _aliasScope(keyAlias);

    final aliasError = _validateNewKeyAlias(keyAlias);
    if (aliasError != null) {
      var failure = (code: BiometricError.invalidInput, message: aliasError);
      // An app that creates its key only if there is none must still find out
      // that there is one, whatever an earlier release allowed as its name.
      if (config?.failIfExists == true) {
        failure = await _legacyAliasError(keyAlias!, aliasError) ??
            (
              code: BiometricError.keyAlreadyExists,
              message: 'A key with this alias already exists',
            );
      }
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.createKeys,
          ComplianceAuditOutcome.failed,
          errorCode: failure.code,
          aliasScope: aliasScope,
        );
      }
      return KeyCreationResult(code: failure.code, error: failure.message);
    }
    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.createKeys,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return KeyCreationResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    if (config?.keyTypes?.isEmpty == true) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.createKeys,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return KeyCreationResult(
        code: BiometricError.invalidInput,
        error: 'keyTypes must name at least one key type',
      );
    }
    final attestationMode =
        config?.attestationMode ?? AttestationMode.enforceOnChallenge;
    final challenge = config?.attestationChallenge;
    if (attestationMode != AttestationMode.disabled &&
        challenge != null &&
        (challenge.isEmpty ||
            challenge.length > _maxAttestationChallengeBytes)) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.createKeys,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return KeyCreationResult(
        code: BiometricError.invalidInput,
        error:
            'attestationChallenge must be 1-$_maxAttestationChallengeBytes bytes',
      );
    }

    CreateKeysConfig? effectiveConfig = config;
    if (!fastPath) {
      final evaluation = _evaluateCreateKeysPolicy(
        policy: cfg.policy,
        keyAlias: keyAlias,
        config: config,
        promptMessage: promptMessage,
      );
      if (evaluation.violations.isNotEmpty) {
        final first = evaluation.violations.first;
        _emitAudit(
          cfg,
          ComplianceOperation.createKeys,
          ComplianceAuditOutcome.policyBlocked,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
          policyRule: first.ruleId,
        );
        return KeyCreationResult(
          code: BiometricError.invalidInput,
          error: first.message,
        );
      }
      final failure = _accessFailure(await _checkAccess(
        cfg,
        ComplianceOperation.createKeys,
        keyAlias: keyAlias,
      ));
      if (failure != null) {
        return KeyCreationResult(code: failure.code, error: failure.message);
      }
      if (cfg.policy != CompliancePolicy.unrestricted) {
        effectiveConfig = evaluation.resolvedConfig;
      }
    }

    if (fastPath) {
      return BiometricSignaturePlatform.instance.createKeys(
        keyAlias,
        effectiveConfig,
        keyFormat,
        promptMessage,
      );
    }
    try {
      final result = await BiometricSignaturePlatform.instance.createKeys(
        keyAlias,
        effectiveConfig,
        keyFormat,
        promptMessage,
      );
      _emitAudit(
        cfg,
        ComplianceOperation.createKeys,
        result.code == BiometricError.success
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
        errorCode: result.code,
        aliasScope: aliasScope,
        securityLevel: result.securityLevel,
      );
      return result;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.createKeys,
        ComplianceAuditOutcome.failed,
        aliasScope: aliasScope,
      );
      rethrow;
    }
  }

  /// Creates a digital signature using biometric authentication.
  ///
  /// [payload] is the data to sign, encoded as UTF-8. An empty payload returns
  /// [BiometricError.invalidInput] without showing a prompt; Android also
  /// rejects a whitespace-only one.
  /// [keyAlias] specifies which key to sign with. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// returns [BiometricError.invalidInput], unless it is the legacy alias of
  /// an existing key (see [listKeyAliases]).
  /// [config] contains platform-specific options. See [CreateSignatureConfig].
  /// [signatureFormat] specifies the output format for the signature.
  /// [keyFormat] specifies the output format for the public key.
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// Returns a [SignatureResult] containing the signature or error details.
  Future<SignatureResult> createSignature({
    required String payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat = SignatureFormat.base64,
    KeyFormat keyFormat = KeyFormat.base64,
    String? promptMessage,
  }) async {
    final cfg = _effectiveComplianceConfig;
    final fastPath = _isFastPath(cfg);
    final aliasScope = _aliasScope(keyAlias);

    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.createSignature,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    final payloadError =
        _validateStringPayload(payload, rejectWhitespaceOnly: false);
    if (payloadError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.createSignature,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: payloadError,
      );
    }
    final resolved = fastPath
        ? (ruleId: null, message: null, config: config)
        : _resolveCreateSignatureConfig(cfg.policy, config);
    config = resolved.config;
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final failure = await _legacyAliasError(keyAlias!, aliasError);
      if (failure != null) {
        if (!fastPath) {
          _emitAudit(
            cfg,
            ComplianceOperation.createSignature,
            ComplianceAuditOutcome.failed,
            errorCode: failure.code,
            aliasScope: aliasScope,
          );
        }
        return SignatureResult(code: failure.code, error: failure.message);
      }
    }

    if (fastPath) {
      return BiometricSignaturePlatform.instance.createSignature(
        payload,
        keyAlias,
        config,
        signatureFormat,
        keyFormat,
        promptMessage,
      );
    }

    if (cfg.policy.forbidPiiInMetadata &&
        _metadataContainsPii(
          keyAlias: keyAlias,
          promptMessage: promptMessage,
          subtitle: config?.promptSubtitle,
          description: config?.promptDescription,
          cancelButtonText: config?.cancelButtonText,
          fallbackButtonText: config?.fallbackButtonText,
        )) {
      _emitAudit(
        cfg,
        ComplianceOperation.createSignature,
        ComplianceAuditOutcome.policyBlocked,
        errorCode: BiometricError.invalidInput,
        aliasScope: aliasScope,
        policyRule: 'forbidPiiInMetadata',
      );
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: _piiViolationMessage,
      );
    }
    if (resolved.ruleId != null) {
      _emitAudit(
        cfg,
        ComplianceOperation.createSignature,
        ComplianceAuditOutcome.policyBlocked,
        errorCode: BiometricError.invalidInput,
        aliasScope: aliasScope,
        policyRule: resolved.ruleId,
      );
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: resolved.message,
      );
    }
    final failure = _accessFailure(await _checkAccess(
      cfg,
      ComplianceOperation.createSignature,
      keyAlias: keyAlias,
      requirements: resolved.config?.keyUseRequirements,
    ));
    if (failure != null) {
      return SignatureResult(code: failure.code, error: failure.message);
    }
    try {
      final result = await BiometricSignaturePlatform.instance.createSignature(
        payload,
        keyAlias,
        resolved.config,
        signatureFormat,
        keyFormat,
        promptMessage,
      );
      _emitAudit(
        cfg,
        ComplianceOperation.createSignature,
        result.code == BiometricError.success
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
        errorCode: result.code,
        aliasScope: aliasScope,
      );
      return result;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.createSignature,
        ComplianceAuditOutcome.failed,
        aliasScope: aliasScope,
      );
      rethrow;
    }
  }

  /// Creates a digital signature from raw bytes using biometric authentication.
  ///
  /// [payload] is the raw byte data to sign. An empty payload returns
  /// [BiometricError.invalidInput] without showing a prompt.
  /// [keyAlias] specifies which key to sign with. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// returns [BiometricError.invalidInput], unless it is the legacy alias of
  /// an existing key (see [listKeyAliases]).
  /// [config] contains platform-specific options. See [CreateSignatureConfig].
  /// [signatureFormat] specifies the output format for the signature.
  /// [keyFormat] specifies the output format for the public key.
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// Returns a [SignatureResult] containing the signature or error details.
  Future<SignatureResult> createSignatureFromBytes({
    required Uint8List payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat = SignatureFormat.base64,
    KeyFormat keyFormat = KeyFormat.base64,
    String? promptMessage,
  }) async {
    final cfg = _effectiveComplianceConfig;
    final fastPath = _isFastPath(cfg);
    final aliasScope = _aliasScope(keyAlias);

    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.createSignatureFromBytes,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    final payloadError = _validateBytePayload(payload);
    if (payloadError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.createSignatureFromBytes,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: payloadError,
      );
    }
    final resolved = fastPath
        ? (ruleId: null, message: null, config: config)
        : _resolveCreateSignatureConfig(cfg.policy, config);
    config = resolved.config;
    if (!fastPath) payload = Uint8List.fromList(payload);
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final failure = await _legacyAliasError(keyAlias!, aliasError);
      if (failure != null) {
        if (!fastPath) {
          _emitAudit(
            cfg,
            ComplianceOperation.createSignatureFromBytes,
            ComplianceAuditOutcome.failed,
            errorCode: failure.code,
            aliasScope: aliasScope,
          );
        }
        return SignatureResult(code: failure.code, error: failure.message);
      }
    }

    if (fastPath) {
      return BiometricSignaturePlatform.instance.createSignatureFromBytes(
        payload,
        keyAlias,
        config,
        signatureFormat,
        keyFormat,
        promptMessage,
      );
    }

    if (cfg.policy.forbidPiiInMetadata &&
        _metadataContainsPii(
          keyAlias: keyAlias,
          promptMessage: promptMessage,
          subtitle: config?.promptSubtitle,
          description: config?.promptDescription,
          cancelButtonText: config?.cancelButtonText,
          fallbackButtonText: config?.fallbackButtonText,
        )) {
      _emitAudit(
        cfg,
        ComplianceOperation.createSignatureFromBytes,
        ComplianceAuditOutcome.policyBlocked,
        errorCode: BiometricError.invalidInput,
        aliasScope: aliasScope,
        policyRule: 'forbidPiiInMetadata',
      );
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: _piiViolationMessage,
      );
    }
    if (resolved.ruleId != null) {
      _emitAudit(
        cfg,
        ComplianceOperation.createSignatureFromBytes,
        ComplianceAuditOutcome.policyBlocked,
        errorCode: BiometricError.invalidInput,
        aliasScope: aliasScope,
        policyRule: resolved.ruleId,
      );
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: resolved.message,
      );
    }
    final failure = _accessFailure(await _checkAccess(
      cfg,
      ComplianceOperation.createSignatureFromBytes,
      keyAlias: keyAlias,
      requirements: resolved.config?.keyUseRequirements,
    ));
    if (failure != null) {
      return SignatureResult(code: failure.code, error: failure.message);
    }
    try {
      final result =
          await BiometricSignaturePlatform.instance.createSignatureFromBytes(
        payload,
        keyAlias,
        resolved.config,
        signatureFormat,
        keyFormat,
        promptMessage,
      );
      _emitAudit(
        cfg,
        ComplianceOperation.createSignatureFromBytes,
        result.code == BiometricError.success
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
        errorCode: result.code,
        aliasScope: aliasScope,
      );
      return result;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.createSignatureFromBytes,
        ComplianceAuditOutcome.failed,
        aliasScope: aliasScope,
      );
      rethrow;
    }
  }

  /// Decrypts data using biometric authentication.
  ///
  /// For sensitive secrets (such as data encryption keys, tokens, or payment
  /// data), prefer [decryptBytes] or [withDecryptedBytes]: Dart `String`
  /// instances are immutable and cannot be zeroized from heap memory.
  ///
  /// Note: Not supported on Windows.
  ///
  /// [payload] is the encrypted data. A payload that is empty, whitespace-only
  /// or can't be decoded as [payloadFormat] returns
  /// [BiometricError.invalidInput] without showing a prompt. Base64 uses the
  /// standard alphabet: spaces, tabs and line breaks are ignored, and any other
  /// character outside it makes the payload invalid.
  /// [keyAlias] specifies which key to decrypt with. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// returns [BiometricError.invalidInput], unless it is the legacy alias of
  /// an existing key (see [listKeyAliases]).
  /// [payloadFormat] specifies the format of the encrypted data.
  /// [config] contains platform-specific options. See [DecryptConfig].
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// Returns a [DecryptResult] containing the decrypted data or error details.
  Future<DecryptResult> decrypt({
    required String payload,
    required PayloadFormat payloadFormat,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  }) async {
    final cfg = _effectiveComplianceConfig;
    final fastPath = _isFastPath(cfg);
    final aliasScope = _aliasScope(keyAlias);

    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.decrypt,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    final payloadError =
        _validateStringPayload(payload, rejectWhitespaceOnly: true);
    if (payloadError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.decrypt,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: payloadError,
      );
    }
    final info = config?.info;
    if (info != null && info.length > _maxHpkeInfoBytes) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.decrypt,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: 'info must be at most $_maxHpkeInfoBytes bytes',
      );
    }
    final resolved = fastPath
        ? (ruleId: null, message: null, config: config)
        : _resolveDecryptConfig(cfg.policy, config);
    config = resolved.config;
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final failure = await _legacyAliasError(keyAlias!, aliasError);
      if (failure != null) {
        if (!fastPath) {
          _emitAudit(
            cfg,
            ComplianceOperation.decrypt,
            ComplianceAuditOutcome.failed,
            errorCode: failure.code,
            aliasScope: aliasScope,
          );
        }
        return DecryptResult(code: failure.code, error: failure.message);
      }
    }

    if (fastPath) {
      return BiometricSignaturePlatform.instance.decrypt(
        payload,
        keyAlias,
        payloadFormat,
        config,
        promptMessage,
      );
    }

    if (cfg.policy.forbidImmutableStringDecrypt) {
      _emitAudit(
        cfg,
        ComplianceOperation.decrypt,
        ComplianceAuditOutcome.policyBlocked,
        errorCode: BiometricError.invalidInput,
        aliasScope: aliasScope,
        policyRule: 'forbidImmutableStringDecrypt',
      );
      return DecryptResult(
        code: BiometricError.invalidInput,
        error:
            'String decrypt is forbidden under active compliance policy; use decryptBytes or withDecryptedBytes',
      );
    }
    if (cfg.policy.forbidPiiInMetadata &&
        _metadataContainsPii(
          keyAlias: keyAlias,
          promptMessage: promptMessage,
          subtitle: config?.promptSubtitle,
          description: config?.promptDescription,
          cancelButtonText: config?.cancelButtonText,
          fallbackButtonText: config?.fallbackButtonText,
        )) {
      _emitAudit(
        cfg,
        ComplianceOperation.decrypt,
        ComplianceAuditOutcome.policyBlocked,
        errorCode: BiometricError.invalidInput,
        aliasScope: aliasScope,
        policyRule: 'forbidPiiInMetadata',
      );
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: _piiViolationMessage,
      );
    }
    if (resolved.ruleId != null) {
      _emitAudit(
        cfg,
        ComplianceOperation.decrypt,
        ComplianceAuditOutcome.policyBlocked,
        errorCode: BiometricError.invalidInput,
        aliasScope: aliasScope,
        policyRule: resolved.ruleId,
      );
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: resolved.message,
      );
    }
    final failure = _accessFailure(await _checkAccess(
      cfg,
      ComplianceOperation.decrypt,
      keyAlias: keyAlias,
      requirements: resolved.config?.keyUseRequirements,
    ));
    if (failure != null) {
      return DecryptResult(code: failure.code, error: failure.message);
    }
    try {
      final result = await BiometricSignaturePlatform.instance.decrypt(
        payload,
        keyAlias,
        payloadFormat,
        resolved.config,
        promptMessage,
      );
      _emitAudit(
        cfg,
        ComplianceOperation.decrypt,
        result.code == BiometricError.success
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
        errorCode: result.code,
        aliasScope: aliasScope,
      );
      return result;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.decrypt,
        ComplianceAuditOutcome.failed,
        aliasScope: aliasScope,
      );
      rethrow;
    }
  }

  /// Decrypts data using biometric authentication and returns the plaintext
  /// as bytes.
  ///
  /// The same operation as [decrypt], with the same keys and prompts, but
  /// binary on both sides: [payload] is the ciphertext itself, and the
  /// plaintext comes back in [DecryptResult.decryptedBytes] whatever it
  /// contains. Use it for anything that isn't text, such as a data key:
  /// [decrypt] can only return plaintext that is valid UTF-8.
  ///
  /// Note: Not supported on Windows.
  ///
  /// [payload] is the encrypted data. An empty payload returns
  /// [BiometricError.invalidInput] without showing a prompt.
  /// [keyAlias] specifies which key to decrypt with. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// returns [BiometricError.invalidInput], unless it is the legacy alias of
  /// an existing key (see [listKeyAliases]).
  /// [config] contains platform-specific options. See [DecryptConfig].
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// The returned bytes are a copy the caller owns. Overwriting them after use
  /// with [zeroizeBytes] removes that copy, but not the ones made on the way.
  /// The platform's own reply is read-only and stays in memory until the
  /// runtime frees it: treat this as hygiene, not a guarantee.
  Future<DecryptResult> decryptBytes({
    required Uint8List payload,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  }) async {
    final cfg = _effectiveComplianceConfig;
    final fastPath = _isFastPath(cfg);
    final aliasScope = _aliasScope(keyAlias);

    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.decryptBytes,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    final payloadError = _validateBytePayload(payload);
    if (payloadError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.decryptBytes,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: payloadError,
      );
    }
    final info = config?.info;
    if (info != null && info.length > _maxHpkeInfoBytes) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.decryptBytes,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
        );
      }
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: 'info must be at most $_maxHpkeInfoBytes bytes',
      );
    }
    final resolved = fastPath
        ? (ruleId: null, message: null, config: config)
        : _resolveDecryptConfig(cfg.policy, config);
    config = resolved.config;
    if (!fastPath) payload = Uint8List.fromList(payload);
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final failure = await _legacyAliasError(keyAlias!, aliasError);
      if (failure != null) {
        if (!fastPath) {
          _emitAudit(
            cfg,
            ComplianceOperation.decryptBytes,
            ComplianceAuditOutcome.failed,
            errorCode: failure.code,
            aliasScope: aliasScope,
          );
        }
        return DecryptResult(code: failure.code, error: failure.message);
      }
    }

    DecryptConfig? effectiveConfig = config;
    if (!fastPath) {
      if (cfg.policy.forbidPiiInMetadata &&
          _metadataContainsPii(
            keyAlias: keyAlias,
            promptMessage: promptMessage,
            subtitle: config?.promptSubtitle,
            description: config?.promptDescription,
            cancelButtonText: config?.cancelButtonText,
            fallbackButtonText: config?.fallbackButtonText,
          )) {
        _emitAudit(
          cfg,
          ComplianceOperation.decryptBytes,
          ComplianceAuditOutcome.policyBlocked,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
          policyRule: 'forbidPiiInMetadata',
        );
        return DecryptResult(
          code: BiometricError.invalidInput,
          error: _piiViolationMessage,
        );
      }
      if (resolved.ruleId != null) {
        _emitAudit(
          cfg,
          ComplianceOperation.decryptBytes,
          ComplianceAuditOutcome.policyBlocked,
          errorCode: BiometricError.invalidInput,
          aliasScope: aliasScope,
          policyRule: resolved.ruleId,
        );
        return DecryptResult(
          code: BiometricError.invalidInput,
          error: resolved.message,
        );
      }
      final failure = _accessFailure(await _checkAccess(
        cfg,
        ComplianceOperation.decryptBytes,
        keyAlias: keyAlias,
        requirements: resolved.config?.keyUseRequirements,
      ));
      if (failure != null) {
        return DecryptResult(code: failure.code, error: failure.message);
      }
      effectiveConfig = resolved.config;
    }

    if (fastPath) {
      final result = await BiometricSignaturePlatform.instance.decryptBytes(
        payload,
        keyAlias,
        effectiveConfig,
        promptMessage,
      );
      // The engine delivers replies as unmodifiable lists, which can't be
      // overwritten. Hand out a copy that can.
      final reply = result.decryptedBytes;
      if (reply != null) {
        result.decryptedBytes = Uint8List.fromList(reply);
      }
      return result;
    }

    try {
      final result = await BiometricSignaturePlatform.instance.decryptBytes(
        payload,
        keyAlias,
        effectiveConfig,
        promptMessage,
      );
      // The engine delivers replies as unmodifiable lists, which can't be
      // overwritten. Hand out a copy that can.
      final reply = result.decryptedBytes;
      if (reply != null) {
        result.decryptedBytes = Uint8List.fromList(reply);
      }
      _emitAudit(
        cfg,
        ComplianceOperation.decryptBytes,
        result.code == BiometricError.success
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
        errorCode: result.code,
        aliasScope: aliasScope,
      );
      return result;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.decryptBytes,
        ComplianceAuditOutcome.failed,
        aliasScope: aliasScope,
      );
      rethrow;
    }
  }

  /// Calls [decryptBytes], passes the result to [action], and overwrites
  /// [DecryptResult.decryptedBytes] with zeros once [action] finishes or
  /// throws.
  ///
  /// Do not retain references to [DecryptResult.decryptedBytes] after [action]
  /// completes; copy only what you need (and zeroize that copy too). This
  /// clears the copy [action] receives. It can't clear the platform's own
  /// reply or other runtime copies: treat it as hygiene, not a guarantee.
  Future<T> withDecryptedBytes<T>({
    required Uint8List payload,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
    required FutureOr<T> Function(DecryptResult result) action,
  }) async {
    final result = await decryptBytes(
      payload: payload,
      keyAlias: keyAlias,
      config: config,
      promptMessage: promptMessage,
    );
    // DecryptResult is mutable. Keep the original buffer even if the
    // callback clears or replaces the field before it completes.
    final bytes = result.decryptedBytes;
    try {
      return await action(result);
    } finally {
      if (bytes != null) {
        zeroizeBytes(bytes);
      }
    }
  }

  /// The decryption algorithms [createKeys] can create a key for on this
  /// device. Never prompts, and leaves nothing behind.
  ///
  /// [algorithmsToCheck] limits the answer to those algorithms; without it
  /// every one is checked. Like [supportedKeyTypes], this is about the
  /// algorithms only, not about biometric enrollment or the screen lock.
  ///
  /// [DecryptionAlgorithm.xWing] keys protect what is sent to the device
  /// against a future quantum computer, but not every device can create
  /// one. You can ask first, or list both and let [createKeys] pick:
  ///
  /// ```dart
  /// final result = await biometricSignature.createKeys(
  ///   config: CreateKeysConfig(
  ///     keyTypes: [KeyType.ecdsaP256],
  ///     decryptionAlgorithms: [
  ///       DecryptionAlgorithm.xWing,
  ///       DecryptionAlgorithm.classical,
  ///     ],
  ///   ),
  /// );
  /// ```
  ///
  /// Send [KeyCreationResult.decryptionAlgorithm] to your server with the
  /// public key, so it knows how to encrypt.
  ///
  /// - Android always supports [DecryptionAlgorithm.classical].
  ///   [DecryptionAlgorithm.xWing] needs the opt-in native library.
  /// - Apple requires a Secure Enclave. X-Wing also needs the Data Protection
  ///   Keychain and a working CryptoKit or portable provider.
  /// - **Windows**: none. Windows Hello keys can't decrypt.
  Future<Set<DecryptionAlgorithm>> supportedDecryptionAlgorithms([
    Set<DecryptionAlgorithm>? algorithmsToCheck,
  ]) async {
    return BiometricSignaturePlatform.instance
        .supportedDecryptionAlgorithms(algorithmsToCheck);
  }

  /// Deletes biometric key material for a specific alias.
  ///
  /// [keyAlias] specifies which key to delete. When null, deletes the
  /// default alias only. Other aliases are not affected. An empty name, one
  /// with a NUL character or one over 128 UTF-8 bytes throws [ArgumentError],
  /// unless it is the legacy alias of an existing key (see [listKeyAliases]).
  ///
  /// Returns `true` if keys were deleted or no keys existed for a valid alias.
  Future<bool> deleteKeys({String? keyAlias}) async {
    final cfg = _effectiveComplianceConfig;
    final fastPath = _isFastPath(cfg);
    final aliasScope = _aliasScope(keyAlias);

    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      try {
        if (!await _canRetireLegacyAlias(keyAlias!)) {
          if (!fastPath) {
            _emitAudit(
              cfg,
              ComplianceOperation.deleteKeys,
              ComplianceAuditOutcome.failed,
              errorCode: BiometricError.invalidInput,
              aliasScope: aliasScope,
            );
          }
          throw ArgumentError.value(keyAlias, 'keyAlias', aliasError);
        }
      } on PlatformException catch (error) {
        if (error.code != 'notAvailable') {
          if (!fastPath) {
            _emitAudit(
              cfg,
              ComplianceOperation.deleteKeys,
              ComplianceAuditOutcome.failed,
              aliasScope: aliasScope,
            );
          }
          rethrow;
        }
        if (!fastPath) {
          _emitAudit(
            cfg,
            ComplianceOperation.deleteKeys,
            ComplianceAuditOutcome.failed,
            errorCode: BiometricError.notAvailable,
            aliasScope: aliasScope,
          );
        }
        return false;
      }
    }
    if (fastPath) {
      return BiometricSignaturePlatform.instance.deleteKeys(keyAlias);
    }
    try {
      final deleted =
          await BiometricSignaturePlatform.instance.deleteKeys(keyAlias);
      _emitAudit(
        cfg,
        ComplianceOperation.deleteKeys,
        deleted
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
        aliasScope: aliasScope,
      );
      return deleted;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.deleteKeys,
        ComplianceAuditOutcome.failed,
        aliasScope: aliasScope,
      );
      rethrow;
    }
  }

  /// Deletes all biometric key material across all aliases.
  ///
  /// This is a destructive operation. Use [deleteKeys] with a specific
  /// alias for targeted deletion.
  ///
  /// Returns `true` if all keys were deleted. A failed attempt may delete
  /// some keys. Keep your records until you can confirm cleanup.
  Future<bool> deleteAllKeys() async {
    final cfg = _effectiveComplianceConfig;
    if (_isFastPath(cfg)) {
      return BiometricSignaturePlatform.instance.deleteAllKeys();
    }
    try {
      final deleted = await BiometricSignaturePlatform.instance.deleteAllKeys();
      _emitAudit(
        cfg,
        ComplianceOperation.deleteAllKeys,
        deleted
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
      );
      return deleted;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.deleteAllKeys,
        ComplianceAuditOutcome.failed,
      );
      rethrow;
    }
  }

  /// Exports a GDPR Art. 15-style non-secret inventory of keys managed by this
  /// plugin.
  ///
  /// No raw key aliases, public keys, private key material, attestation bytes,
  /// or biometric templates are included.
  Future<ComplianceKeyInventory> exportKeyInventory({
    bool checkValidity = false,
  }) async {
    final cfg = _effectiveComplianceConfig;
    try {
      final aliases = await listKeyAliases();
      final entries = <ComplianceKeyInventoryEntry>[];
      for (final alias in aliases) {
        final info = await getKeyInfo(
          keyAlias: alias,
          checkValidity: checkValidity,
        );
        entries.add(
          ComplianceKeyInventoryEntry(
            aliasScope: _aliasScope(alias),
            exists: info.exists ?? false,
            isValid: info.isValid,
            keyType: info.keyType,
            isHybridMode: info.isHybridMode,
            decryptionAlgorithm: info.decryptionAlgorithm,
            securityLevel: info.securityLevel,
            requiresAuthentication: info.requiresAuthentication,
            unlockedDeviceRequired: info.unlockedDeviceRequired,
            invalidatedByBiometricEnrollment:
                info.invalidatedByBiometricEnrollment,
            allowsDeviceCredentials: info.allowsDeviceCredentials,
            hasAttestationChain: info.attestationCertificateChain != null &&
                info.attestationCertificateChain!.isNotEmpty,
          ),
        );
      }
      final inventory = ComplianceKeyInventory(
        generatedAtUtc: DateTime.now().toUtc(),
        region: cfg.region,
        frameworks: cfg.policy.frameworks,
        maxKeyRetentionAdvisory: cfg.policy.maxKeyRetentionAdvisory,
        keys: entries,
      );
      _emitAudit(
        cfg,
        ComplianceOperation.exportInventory,
        ComplianceAuditOutcome.succeeded,
      );
      return inventory;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.exportInventory,
        ComplianceAuditOutcome.failed,
      );
      rethrow;
    }
  }

  /// Deletes a single key alias and verifies removal via key inventory
  /// (GDPR Art. 17 helper).
  Future<DataErasureReceipt> eraseKeyData({String? keyAlias}) async {
    final cfg = _effectiveComplianceConfig;
    final aliasScope = _aliasScope(keyAlias);
    try {
      final aliasError = _validateKeyAlias(keyAlias);
      var deleteAllowed = true;
      if (aliasError != null) {
        try {
          if (!await _canRetireLegacyAlias(keyAlias!)) {
            throw ArgumentError.value(keyAlias, 'keyAlias', aliasError);
          }
        } on PlatformException catch (error) {
          if (error.code != 'notAvailable') rethrow;
          deleteAllowed = false;
        }
      }
      final priorAliases = await listKeyAliases();
      final deleteSucceeded = deleteAllowed &&
          await BiometricSignaturePlatform.instance.deleteKeys(keyAlias);
      final remainingAliases = await listKeyAliases();
      final verifiedRemoved =
          deleteSucceeded && !remainingAliases.contains(keyAlias);
      final receipt = DataErasureReceipt(
        erasedAtUtc: DateTime.now().toUtc(),
        region: cfg.region,
        frameworks: cfg.policy.frameworks,
        scope: 'single',
        deleteSucceeded: deleteSucceeded,
        verifiedRemoved: verifiedRemoved,
        priorKeyCount: priorAliases.length,
        remainingKeyCount: remainingAliases.length,
        consentRevoked: false,
      );
      _emitAudit(
        cfg,
        ComplianceOperation.eraseKeyData,
        verifiedRemoved
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
        aliasScope: aliasScope,
      );
      return receipt;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.eraseKeyData,
        ComplianceAuditOutcome.failed,
        aliasScope: aliasScope,
      );
      rethrow;
    }
  }

  /// Deletes all biometric keys across all aliases, verifies removal via key
  /// inventory, and optionally revokes all in-memory consent records
  /// (GDPR Art. 17 helper).
  Future<DataErasureReceipt> eraseAllUserData({
    bool revokeConsent = true,
  }) async {
    final cfg = _effectiveComplianceConfig;
    // Withdrawal must succeed even when inventory or deletion fails.
    if (revokeConsent) BiometricSignature.revokeConsent(config: cfg);
    try {
      final priorAliases = await listKeyAliases();
      final deleteSucceeded =
          await BiometricSignaturePlatform.instance.deleteAllKeys();
      final remainingAliases = await listKeyAliases();
      final verifiedRemoved = deleteSucceeded && remainingAliases.isEmpty;
      final receipt = DataErasureReceipt(
        erasedAtUtc: DateTime.now().toUtc(),
        region: cfg.region,
        frameworks: cfg.policy.frameworks,
        scope: 'all',
        deleteSucceeded: deleteSucceeded,
        verifiedRemoved: verifiedRemoved,
        priorKeyCount: priorAliases.length,
        remainingKeyCount: remainingAliases.length,
        consentRevoked: revokeConsent,
      );
      _emitAudit(
        cfg,
        ComplianceOperation.eraseAllData,
        verifiedRemoved
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
      );
      return receipt;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.eraseAllData,
        ComplianceAuditOutcome.failed,
      );
      rethrow;
    }
  }

  /// Lists the aliases that currently have a key, without prompting.
  ///
  /// The default alias (a `null` [createKeys] `keyAlias`) is returned as
  /// `null`. Use this to find keys your app's own records have lost track
  /// of, e.g. on iOS/macOS, where keychain keys survive an uninstall that
  /// clears the app's preferences.
  ///
  /// Keys that older versions created under names [createKeys] now refuses
  /// can still be used, inspected and deleted. For an empty name or one over
  /// 128 UTF-8 bytes, the key store must confirm that the key exists. Empty
  /// aliases also require an explicit empty string in this list.
  /// Use `null` for the default key, including on Windows where an empty
  /// string used to select it. NUL characters are always rejected.
  ///
  /// On Android, an X-Wing alias can still be listed after losing its
  /// signer. Older digest-only remnants without an alias index cannot be
  /// enumerated. Use [deleteKeys] with the original alias if known.
  ///
  /// Temporary store errors can throw a `PlatformException` with code
  /// `notAvailable`. Retry before treating the inventory as empty.
  ///
  /// Windows Hello cannot enumerate keys. The plugin combines packaged app
  /// settings with registry markers for unpackaged apps and fallback writes.
  /// If those records are lost, only the default key is discovered.
  Future<List<String?>> listKeyAliases() async {
    return BiometricSignaturePlatform.instance.listKeyAliases();
  }

  /// Determines whether biometric authentication is available on the device.
  ///
  /// [biometricStrength] is the class of biometric to check for on Android;
  /// iOS, macOS and Windows ignore it. Keep the default,
  /// [BiometricStrength.strong], before creating or using keys. Pass
  /// [BiometricStrength.weak] only before a [simplePrompt] that accepts weak
  /// biometrics: a Class 2 biometric can never unlock a key (see
  /// [BiometricStrength.weak]).
  ///
  /// On Android, [BiometricAvailability.biometricHardware] also lists the
  /// hardware Android reports, including sensors limited to the lock screen.
  /// Check [BiometricAvailability.canAuthenticate] for prompt availability.
  Future<BiometricAvailability> biometricAuthAvailable({
    BiometricStrength biometricStrength = BiometricStrength.strong,
  }) async {
    return BiometricSignaturePlatform.instance
        .biometricAuthAvailableWithStrength(biometricStrength);
  }

  /// Gets detailed information about existing biometric keys.
  ///
  /// [keyAlias] specifies which key to query. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// throws [ArgumentError], unless it is the legacy alias of an existing key
  /// (see [listKeyAliases]).
  /// [checkValidity] whether to verify key hasn't been invalidated.
  /// [keyFormat] output format for the public key.
  ///
  /// Returns a [KeyInfo] with key metadata. On Android and Apple a damaged
  /// X-Wing pair still occupies its alias and withholds public keys.
  /// On Android, a build without X-Wing support still reports the stored
  /// algorithm but withholds the decryption public key. Restore the provider
  /// before using this pair.
  ///
  /// A temporary store error can throw a `PlatformException` with code
  /// `notAvailable`. Retry before deciding to rotate or delete a key.
  Future<KeyInfo> getKeyInfo({
    String? keyAlias,
    bool checkValidity = false,
    KeyFormat keyFormat = KeyFormat.base64,
  }) async {
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final info = await _legacyKeyInfo(
        keyAlias!,
        checkValidity: checkValidity,
        keyFormat: keyFormat,
      );
      if (info == null) {
        throw ArgumentError.value(keyAlias, 'keyAlias', aliasError);
      }
      return info;
    }
    return BiometricSignaturePlatform.instance.getKeyInfo(
      keyAlias,
      checkValidity,
      keyFormat,
    );
  }

  /// Checks whether a hardware-backed signing key currently exists.
  ///
  /// [keyAlias] specifies which key to check. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// throws [ArgumentError], unless it is the legacy alias of an existing key
  /// (see [listKeyAliases]).
  /// This is a convenience wrapper around [getKeyInfo]. A temporary store
  /// error can throw a `PlatformException` with code `notAvailable`. Retry
  /// before treating the key as missing.
  Future<bool> biometricKeyExists({
    String? keyAlias,
    bool checkValidity = false,
  }) async {
    final info = await getKeyInfo(
      keyAlias: keyAlias,
      checkValidity: checkValidity,
    );
    return (info.exists ?? false) && (info.isValid ?? true);
  }

  /// Performs simple biometric authentication without cryptographic operations.
  ///
  /// This is useful for:
  /// - Quick re-authentication flows (e.g., unlock app after timeout)
  /// - Confirming user presence before sensitive operations
  /// - Simple access control without key management overhead
  ///
  /// Unlike [createSignature] or [createKeys], this method does not require
  /// any key material and simply verifies the user's biometric identity.
  ///
  /// [promptMessage] is the main message shown to the user. On Android, this
  /// is used as the dialog title. On iOS/macOS, this is the localized reason.
  /// If it is blank, a default text is shown.
  ///
  /// [config] contains optional platform-specific configuration. See [SimplePromptConfig].
  ///
  /// Returns a [SimplePromptResult] indicating success or failure with error details.
  Future<SimplePromptResult> simplePrompt({
    required String promptMessage,
    SimplePromptConfig? config,
  }) async {
    final cfg = _effectiveComplianceConfig;
    final fastPath = _isFastPath(cfg);

    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.subtitle,
      description: config?.description,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      if (!fastPath) {
        _emitAudit(
          cfg,
          ComplianceOperation.simplePrompt,
          ComplianceAuditOutcome.failed,
          errorCode: BiometricError.invalidInput,
        );
      }
      return SimplePromptResult(
        success: false,
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }

    if (fastPath) {
      return BiometricSignaturePlatform.instance.simplePrompt(
        promptMessage,
        config,
      );
    }

    if (cfg.policy.forbidPiiInMetadata &&
        _metadataContainsPii(
          promptMessage: promptMessage,
          subtitle: config?.subtitle,
          description: config?.description,
          cancelButtonText: config?.cancelButtonText,
          fallbackButtonText: config?.fallbackButtonText,
        )) {
      _emitAudit(
        cfg,
        ComplianceOperation.simplePrompt,
        ComplianceAuditOutcome.policyBlocked,
        errorCode: BiometricError.invalidInput,
        policyRule: 'forbidPiiInMetadata',
      );
      return SimplePromptResult(
        success: false,
        code: BiometricError.invalidInput,
        error: _piiViolationMessage,
      );
    }
    final resolved = _resolveSimplePromptConfig(cfg.policy, config);
    if (resolved.ruleId != null) {
      _emitAudit(
        cfg,
        ComplianceOperation.simplePrompt,
        ComplianceAuditOutcome.policyBlocked,
        errorCode: BiometricError.invalidInput,
        policyRule: resolved.ruleId,
      );
      return SimplePromptResult(
        success: false,
        code: BiometricError.invalidInput,
        error: resolved.message,
      );
    }
    final failure = _accessFailure(await _checkAccess(
      cfg,
      ComplianceOperation.simplePrompt,
    ));
    if (failure != null) {
      return SimplePromptResult(
          success: false, code: failure.code, error: failure.message);
    }
    try {
      final result = await BiometricSignaturePlatform.instance.simplePrompt(
        promptMessage,
        resolved.config,
      );
      _emitAudit(
        cfg,
        ComplianceOperation.simplePrompt,
        result.code == BiometricError.success
            ? ComplianceAuditOutcome.succeeded
            : ComplianceAuditOutcome.failed,
        errorCode: result.code,
      );
      return result;
    } catch (_) {
      _emitAudit(
        cfg,
        ComplianceOperation.simplePrompt,
        ComplianceAuditOutcome.failed,
      );
      rethrow;
    }
  }

  /// Checks whether the device has a screen lock (PIN, pattern, password, or
  /// passcode) configured.
  ///
  /// This is a precondition for biometric enrollment on most platforms. If
  /// this returns `false`, the user typically needs to set up a device lock
  /// before biometrics can be used.
  ///
  /// Platform behavior — note the semantics differ:
  /// - **Android**: Authoritative. `KeyguardManager.isDeviceSecure()`.
  /// - **iOS/macOS**: Evaluates `LAPolicy.deviceOwnerAuthentication`.
  ///   Returns `false` only for the specific `kLAErrorPasscodeNotSet` error;
  ///   other failures to evaluate the policy fall through to `true` to avoid
  ///   false negatives, so `true` means "set **or** indeterminate". For a
  ///   stronger guarantee, rely on [BiometricError.passcodeNotSet] surfaced
  ///   by the next real operation.
  /// - **Windows**: Reports **Windows Hello availability** (via
  ///   `KeyCredentialManager.IsSupportedAsync()`), not generic screen-lock
  ///   state. A Windows Hello PIN is required for `true`; password-only
  ///   accounts get `false` even with a screen lock configured.
  Future<bool> isDeviceLockSet() async {
    return BiometricSignaturePlatform.instance.isDeviceLockSet();
  }

  /// The key types [createKeys] can create on this device. Never prompts,
  /// and creates nothing that persists.
  ///
  /// [typesToCheck] limits the answer to those types; without it every one
  /// is checked. Checking fewer can be cheaper: on iOS and macOS the first
  /// ML-DSA check of a process generates a throwaway Secure Enclave key.
  ///
  /// Support for the newer types depends on the OS version and the device's
  /// secure hardware. Use this to show what a device offers; to simply get
  /// the best key it has, list your preferences in
  /// [CreateKeysConfig.keyTypes] and [createKeys] picks the first one that
  /// works:
  ///
  /// ```dart
  /// final supported = await biometricSignature.supportedKeyTypes();
  /// final hasPostQuantum = supported.contains(KeyType.mlDsa65);
  ///
  /// final result = await biometricSignature.createKeys(
  ///   config: CreateKeysConfig(
  ///     keyTypes: [KeyType.mlDsa65, KeyType.ecdsaP256, KeyType.rsa2048],
  ///   ),
  /// );
  /// // result.keyType says which one was created.
  /// ```
  ///
  /// This is about the algorithms only. It says nothing about biometric
  /// enrollment or the screen lock: see [biometricAuthAvailable] and
  /// [isDeviceLockSet] for those.
  ///
  /// Platform behavior:
  /// - **Android**: [KeyType.mlDsa65] and [KeyType.mlDsa87] need Android 17+
  ///   and a TEE running KeyMint 5 or later. Every other type is supported;
  ///   [KeyType.rsa3072] and [KeyType.ecdsaP384] keys are created in the TEE
  ///   even on devices that have StrongBox.
  /// - **iOS/macOS**: every type needs a Secure Enclave, so none is supported
  ///   on a Mac without one (an Intel Mac with no T2 chip). The ML-DSA types
  ///   also need iOS 26+ / macOS 26+ and a Secure Enclave that can generate
  ///   them. [KeyType.ecdsaP384] is never supported, because the Secure
  ///   Enclave only holds P-256 keys.
  /// - **Windows**: only [KeyType.rsa2048].
  ///
  /// [createKeys] fails with [BiometricError.notSupported] when none of the
  /// requested types is in this set, and leaves any existing key for the
  /// alias in place.
  Future<Set<KeyType>> supportedKeyTypes([Set<KeyType>? typesToCheck]) async {
    return BiometricSignaturePlatform.instance.supportedKeyTypes(typesToCheck);
  }
}
