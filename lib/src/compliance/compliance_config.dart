import 'compliance_audit.dart';
import 'compliance_consent.dart';
import 'compliance_policy.dart';
import 'compliance_region.dart';

/// Complete compliance configuration combining region, composed policy,
/// optional consent verifier, and optional zero-PII audit sink.
class ComplianceConfig {
  /// Default unrestricted configuration preserving legacy plugin behavior.
  static const ComplianceConfig unrestricted = ComplianceConfig._(
    region: ComplianceRegion.unrestricted,
    policy: CompliancePolicy.unrestricted,
  );

  const ComplianceConfig._({
    required this.region,
    required this.policy,
    this.consentVerifier,
    this.auditSink,
  });

  /// Creates a configuration for [region], optionally composing
  /// [additionalFrameworks] and [policyOverrides] using strictest-wins merge.
  factory ComplianceConfig.forRegion(
    ComplianceRegion region, {
    Set<ComplianceFramework> additionalFrameworks =
        const <ComplianceFramework>{},
    CompliancePolicy? policyOverrides,
    ConsentVerifier? consentVerifier,
    ComplianceAuditSink? auditSink,
  }) {
    var policy = CompliancePolicy.forRegion(region);
    for (final framework in additionalFrameworks) {
      policy = policy.merge(CompliancePolicy.forFramework(framework));
    }
    if (policyOverrides != null) {
      policy = policy.merge(policyOverrides);
    }
    return ComplianceConfig._(
      region: region,
      policy: policy,
      consentVerifier: consentVerifier,
      auditSink: auditSink,
    );
  }

  /// Creates a configuration from an ISO-3166-1 alpha-2 or supported
  /// subdivision code (such as `US-CA`, `US-IL`, `CA-QC`, or any EU-27/EEA
  /// country code).
  ///
  /// Throws [FormatException] on unknown codes to fail closed.
  factory ComplianceConfig.forRegionCode(
    String regionCode, {
    Set<ComplianceFramework> additionalFrameworks =
        const <ComplianceFramework>{},
    CompliancePolicy? policyOverrides,
    ConsentVerifier? consentVerifier,
    ComplianceAuditSink? auditSink,
  }) {
    final region = ComplianceRegion.fromCode(regionCode);
    final normalized = regionCode.trim().toUpperCase();
    CompliancePolicy policy;
    if (normalized == 'US-CA') {
      policy = CompliancePolicy.forFramework(ComplianceFramework.ccpaCpra);
    } else if (normalized == 'US-IL') {
      policy = CompliancePolicy.forFramework(ComplianceFramework.bipa);
    } else if (normalized == 'AE-DIFC') {
      policy = CompliancePolicy.forFramework(ComplianceFramework.difcDpl);
    } else if (normalized == 'AE-ADGM') {
      policy = CompliancePolicy.forFramework(ComplianceFramework.adgmDpr);
    } else {
      policy = CompliancePolicy.forRegion(region);
    }
    for (final framework in additionalFrameworks) {
      policy = policy.merge(CompliancePolicy.forFramework(framework));
    }
    if (policyOverrides != null) {
      policy = policy.merge(policyOverrides);
    }
    return ComplianceConfig._(
      region: region,
      policy: policy,
      consentVerifier: consentVerifier,
      auditSink: auditSink,
    );
  }

  /// Creates a custom compliance configuration using [policy] directly.
  factory ComplianceConfig.custom({
    required ComplianceRegion region,
    required CompliancePolicy policy,
    ConsentVerifier? consentVerifier,
    ComplianceAuditSink? auditSink,
  }) {
    return ComplianceConfig._(
      region: region,
      policy: policy,
      consentVerifier: consentVerifier,
      auditSink: auditSink,
    );
  }

  /// Active compliance region.
  final ComplianceRegion region;

  /// Effective composed compliance policy.
  final CompliancePolicy policy;

  /// Optional callback invoked when [CompliancePolicy.requireExplicitConsent]
  /// is enabled.
  final ConsentVerifier? consentVerifier;

  /// Optional zero-PII audit sink.
  final ComplianceAuditSink? auditSink;
}
