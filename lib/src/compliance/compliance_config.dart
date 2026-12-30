import 'compliance_audit.dart';
import 'compliance_consent.dart';
import 'compliance_policy.dart';
import 'compliance_region.dart';

/// A regional policy, its overlays and the consent scope for this client.
class ComplianceConfig {
  /// Default configuration preserving the original plugin behavior.
  static final ComplianceConfig unrestricted =
      ComplianceConfig.forRegion(ComplianceRegion.unrestricted);

  ComplianceConfig._({
    required this.region,
    required this.basePolicy,
    required Set<ComplianceFramework> overlays,
    required this.consentScope,
    this.consentVerifier,
    this.auditSink,
  })  : additionalFrameworks = Set.unmodifiable(overlays),
        policy = overlays.fold<CompliancePolicy>(
            basePolicy,
            (current, framework) =>
                current.merge(CompliancePolicy.forFramework(framework)));

  /// Applies the region's defaults and merges overrides and overlays strictly.
  factory ComplianceConfig.forRegion(
    ComplianceRegion region, {
    Set<ComplianceFramework> additionalFrameworks = const {},
    CompliancePolicy? policyOverrides,
    ConsentScope consentScope = ConsentScope.authentication,
    ConsentVerifier? consentVerifier,
    ComplianceAuditSink? auditSink,
  }) =>
      ComplianceConfig.forRegionCode(
        region.code,
        additionalFrameworks: additionalFrameworks,
        policyOverrides: policyOverrides,
        consentScope: consentScope,
        consentVerifier: consentVerifier,
        auditSink: auditSink,
      );

  /// Applies a country or supported subdivision preset. Unknown codes throw
  /// [FormatException] instead of silently switching off enforcement.
  factory ComplianceConfig.forRegionCode(
    String regionCode, {
    Set<ComplianceFramework> additionalFrameworks = const {},
    CompliancePolicy? policyOverrides,
    ConsentScope consentScope = ConsentScope.authentication,
    ConsentVerifier? consentVerifier,
    ComplianceAuditSink? auditSink,
  }) {
    final region = ComplianceRegion.fromCode(regionCode);
    final base = switch (regionCode.trim().toUpperCase()) {
      'US-CA' => CompliancePolicy.forFramework(ComplianceFramework.ccpaCpra),
      'US-IL' => CompliancePolicy.forFramework(ComplianceFramework.bipa),
      'AE-DIFC' => CompliancePolicy.forFramework(ComplianceFramework.difcDpl),
      'AE-ADGM' => CompliancePolicy.forFramework(ComplianceFramework.adgmDpr),
      _ => CompliancePolicy.forRegion(region),
    };
    return ComplianceConfig._(
      region: region,
      basePolicy: policyOverrides == null ? base : base.merge(policyOverrides),
      overlays: additionalFrameworks,
      consentScope: consentScope,
      consentVerifier: consentVerifier,
      auditSink: auditSink,
    );
  }

  /// Uses the supplied policy as the base, without regional defaults.
  factory ComplianceConfig.custom({
    required ComplianceRegion region,
    required CompliancePolicy policy,
    ConsentScope consentScope = ConsentScope.authentication,
    ConsentVerifier? consentVerifier,
    ComplianceAuditSink? auditSink,
  }) =>
      ComplianceConfig._(
        region: region,
        basePolicy: policy,
        overlays: const {},
        consentScope: consentScope,
        consentVerifier: consentVerifier,
        auditSink: auditSink,
      );

  /// Rebuilds from the original subdivision and overrides, so removing a
  /// toggle cannot accidentally remove a requirement of the base policy.
  ComplianceConfig withOverlays(Set<ComplianceFramework> overlays) =>
      ComplianceConfig._(
        region: region,
        basePolicy: basePolicy,
        overlays: overlays,
        consentScope: consentScope,
        consentVerifier: consentVerifier,
        auditSink: auditSink,
      );

  /// Replaces the sink without changing enforcement or consent settings.
  ComplianceConfig withAuditSink(ComplianceAuditSink? sink) =>
      ComplianceConfig._(
        region: region,
        basePolicy: basePolicy,
        overlays: additionalFrameworks,
        consentScope: consentScope,
        consentVerifier: consentVerifier,
        auditSink: sink,
      );

  /// Active compliance region.
  final ComplianceRegion region;

  /// The original preset including any explicit policy overrides.
  final CompliancePolicy basePolicy;

  /// Frameworks composed on top of [basePolicy].
  final Set<ComplianceFramework> additionalFrameworks;

  /// Effective composed compliance policy.
  final CompliancePolicy policy;

  /// Purpose, notice and subject to match when explicit consent is required.
  final ConsentScope consentScope;

  /// When supplied, the only source consulted for a consent decision.
  final ConsentVerifier? consentVerifier;

  /// Optional zero-PII audit sink.
  final ComplianceAuditSink? auditSink;
}
