import 'package:biometric_signature/biometric_signature.dart';

import 'controller_base.dart';

/// Composable overlay frameworks toggled in the Explorer UI.
const List<ComplianceFramework> complianceOverlayOptions =
    <ComplianceFramework>[
  ComplianceFramework.pciDss,
  ComplianceFramework.psd2Sca,
  ComplianceFramework.nist80063Aal3,
];

/// Display labels for all [ComplianceRegion] values.
String complianceRegionLabel(ComplianceRegion region) => switch (region) {
      ComplianceRegion.unrestricted => 'Unrestricted',
      ComplianceRegion.eu => 'EU (GDPR)',
      ComplianceRegion.uk => 'UK (UK GDPR)',
      ComplianceRegion.switzerland => 'Switzerland (FADP)',
      ComplianceRegion.us => 'US (CCPA/BIPA)',
      ComplianceRegion.canada => 'Canada (PIPEDA)',
      ComplianceRegion.brazil => 'Brazil (LGPD)',
      ComplianceRegion.india => 'India (DPDP)',
      ComplianceRegion.singapore => 'Singapore (PDPA)',
      ComplianceRegion.japan => 'Japan (APPI)',
      ComplianceRegion.southKorea => 'South Korea (PIPA)',
      ComplianceRegion.australia => 'Australia (APPs)',
      ComplianceRegion.china => 'China (PIPL)',
      ComplianceRegion.uae => 'UAE (PDPL / DIFC / ADGM)',
      ComplianceRegion.saudiArabia => 'Saudi Arabia (PDPL)',
      ComplianceRegion.southAfrica => 'South Africa (POPIA)',
      ComplianceRegion.mexico => 'Mexico (LFPDPPP)',
      ComplianceRegion.newZealand =>
        'New Zealand (Privacy Act / Biometric Code)',
      ComplianceRegion.indonesia => 'Indonesia (PDP Law)',
      ComplianceRegion.malaysia => 'Malaysia (PDPA 2024)',
      ComplianceRegion.thailand => 'Thailand (PDPA)',
      ComplianceRegion.hongKong => 'Hong Kong (PDPO)',
      ComplianceRegion.turkey => 'Turkey (KVKK)',
      ComplianceRegion.israel => 'Israel (PPL)',
    };

/// Display labels for compliance framework overlays and badges.
String complianceFrameworkLabel(ComplianceFramework framework) =>
    switch (framework) {
      ComplianceFramework.pciDss => 'PCI DSS v4.0.1',
      ComplianceFramework.psd2Sca => 'PSD2 SCA',
      ComplianceFramework.nist80063Aal3 => 'NIST AAL3',
      ComplianceFramework.gdpr => 'GDPR',
      ComplianceFramework.ukGdpr => 'UK GDPR',
      ComplianceFramework.ccpaCpra => 'CCPA/CPRA',
      ComplianceFramework.bipa => 'BIPA',
      ComplianceFramework.hipaa => 'HIPAA',
      ComplianceFramework.fadp => 'FADP',
      ComplianceFramework.pipeda => 'PIPEDA',
      ComplianceFramework.lgpd => 'LGPD',
      ComplianceFramework.dpdp => 'DPDP',
      ComplianceFramework.pdpa => 'PDPA',
      ComplianceFramework.appi => 'APPI',
      ComplianceFramework.pipa => 'PIPA',
      ComplianceFramework.australiaPrivacyAct => 'Australia APPs',
      ComplianceFramework.pipl => 'PIPL',
      ComplianceFramework.uaePdpl => 'UAE PDPL',
      ComplianceFramework.difcDpl => 'DIFC DPL',
      ComplianceFramework.adgmDpr => 'ADGM DPR',
      ComplianceFramework.saudiPdpl => 'Saudi PDPL',
      ComplianceFramework.samaCsf => 'SAMA CSF',
      ComplianceFramework.popia => 'POPIA',
      ComplianceFramework.lfpdppp => 'LFPDPPP',
      ComplianceFramework.nzPrivacyAct => 'NZ Privacy Act / Biometric Code',
      ComplianceFramework.indonesiaPdp => 'Indonesia PDP',
      ComplianceFramework.malaysiaPdpa => 'Malaysia PDPA',
      ComplianceFramework.thailandPdpa => 'Thailand PDPA',
      ComplianceFramework.hkPdpo => 'Hong Kong PDPO',
      ComplianceFramework.kvkk => 'KVKK',
      ComplianceFramework.israelPpl => 'Israel PPL',
    };

/// Manages live [ComplianceConfig] state, zero-PII audit events, GDPR Art. 7
/// consent, Art. 15 key inventory export, and Art. 17 verified erasure.
class ComplianceController extends ExplorerController {
  /// Creates the controller, adopting the process-wide
  /// [BiometricSignature.complianceConfig] and wrapping its `auditSink` so
  /// events stream into the UI immediately.
  ComplianceController(super.state) {
    final initial = BiometricSignature.complianceConfig;
    _upstreamAuditSink = initial.auditSink;
    _config = initial;
    _selectedOverlays.addAll(
      initial.policy.frameworks.intersection(complianceOverlayOptions.toSet()),
    );
    _installConfig(
      region: initial.region,
      basePolicy: initial.policy,
      consentVerifier: initial.consentVerifier,
    );
  }

  /// Maximum number of audit events kept in memory (ring buffer).
  static const int maxAuditEvents = 200;

  /// Operation id for [exportKeyInventory].
  static const String inventoryOp = 'compliance.exportInventory';

  /// Operation id for [eraseAllUserData].
  static const String eraseAllOp = 'compliance.eraseAllUserData';

  /// Default notice version recorded by [grantConsent].
  static const String defaultConsentVersion = 'explorer-v1';

  /// Default purpose recorded by [grantConsent].
  static const String defaultConsentPurpose = 'biometric_key_operations';

  ComplianceAuditSink? _upstreamAuditSink;
  late ComplianceConfig _config;
  late ComplianceConfig _installedConfig;
  final Set<ComplianceFramework> _selectedOverlays = <ComplianceFramework>{};
  final List<ComplianceAuditEvent> _auditEvents = <ComplianceAuditEvent>[];

  /// Active compliance configuration.
  ComplianceConfig get config => _config;

  /// Active compliance region.
  ComplianceRegion get region => _config.region;

  /// Effective composed compliance policy.
  CompliancePolicy get policy => _config.policy;

  /// Selected composable overlay frameworks.
  Set<ComplianceFramework> get selectedOverlays =>
      Set<ComplianceFramework>.unmodifiable(_selectedOverlays);

  /// Bounded ring buffer of captured zero-PII audit events (oldest first).
  List<ComplianceAuditEvent> get auditEvents =>
      List<ComplianceAuditEvent>.unmodifiable(_auditEvents);

  /// Currently valid in-memory consent record, if any.
  BiometricConsentRecord? get activeConsent =>
      BiometricSignature.activeConsent();

  /// Last exported GDPR Art. 15 key inventory metadata.
  ComplianceKeyInventory? lastInventory;

  /// Last GDPR Art. 17 verified erasure receipt.
  DataErasureReceipt? lastErasureReceipt;

  bool _controllerDisposed = false;

  void _installConfig({
    required ComplianceRegion region,
    CompliancePolicy? basePolicy,
    ConsentVerifier? consentVerifier,
  }) {
    final next = basePolicy != null
        ? ComplianceConfig.custom(
            region: region,
            policy: basePolicy,
            consentVerifier: consentVerifier,
            auditSink: _handleAuditEvent,
          )
        : ComplianceConfig.forRegion(
            region,
            additionalFrameworks: _selectedOverlays,
            consentVerifier: consentVerifier,
            auditSink: _handleAuditEvent,
          );
    _config = next;
    _installedConfig = next;
    BiometricSignature.initialize(next);
  }

  void _handleAuditEvent(ComplianceAuditEvent event) {
    _upstreamAuditSink?.call(event);
    if (_controllerDisposed) return;
    _auditEvents.add(event);
    if (_auditEvents.length > maxAuditEvents) {
      _auditEvents.removeRange(0, _auditEvents.length - maxAuditEvents);
    }
    notifyListeners();
  }

  /// Switches the active compliance region while preserving overlay toggles,
  /// any consent verifier, and the live audit sink.
  void selectRegion(ComplianceRegion nextRegion) {
    if (nextRegion == _config.region) return;
    _installConfig(
      region: nextRegion,
      consentVerifier: _config.consentVerifier,
    );
    notifyListeners();
  }

  /// Enables or disables a composable [ComplianceFramework] overlay while
  /// preserving the active region and live audit sink.
  void toggleOverlay(ComplianceFramework framework, bool enabled) {
    final changed = enabled
        ? _selectedOverlays.add(framework)
        : _selectedOverlays.remove(framework);
    if (!changed) return;
    _installConfig(
      region: _config.region,
      consentVerifier: _config.consentVerifier,
    );
    notifyListeners();
  }

  /// Records explicit GDPR Art. 7 biometric consent in memory.
  void grantConsent({
    String consentVersion = defaultConsentVersion,
    String purpose = defaultConsentPurpose,
  }) {
    BiometricSignature.recordConsent(
      BiometricConsentRecord(
        consentVersion: consentVersion,
        purpose: purpose,
        region: _config.region,
      ),
    );
    notifyListeners();
  }

  /// Withdraws all in-memory biometric consent records.
  void revokeConsent() {
    BiometricSignature.revokeConsent();
    notifyListeners();
  }

  /// Exports non-secret GDPR Art. 15 key inventory metadata.
  Future<void> exportKeyInventory({bool checkValidity = false}) =>
      run(inventoryOp, () async {
        lastInventory =
            await api.exportKeyInventory(checkValidity: checkValidity);
      });

  /// Deletes all keys, verifies removal, revokes consent, and saves the
  /// resulting GDPR Art. 17 [DataErasureReceipt].
  Future<void> eraseAllUserData({bool revokeConsent = true}) =>
      run(eraseAllOp, () async {
        lastErasureReceipt =
            await api.eraseAllUserData(revokeConsent: revokeConsent);
        state.forgetAll();
      });

  /// Clears captured audit events from the UI ring buffer.
  void clearAuditEvents() {
    if (_auditEvents.isEmpty) return;
    _auditEvents.clear();
    notifyListeners();
  }

  @override
  void dispose() {
    _controllerDisposed = true;
    if (identical(BiometricSignature.complianceConfig, _installedConfig)) {
      BiometricSignature.initialize(
        ComplianceConfig.custom(
          region: _config.region,
          policy: _config.policy,
          consentVerifier: _config.consentVerifier,
          auditSink: _upstreamAuditSink,
        ),
      );
    }
    super.dispose();
  }
}
