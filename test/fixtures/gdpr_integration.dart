import 'package:biometric_signature/biometric_signature.dart';

void configureGdpr({
  required String subjectId,
  required ConsentVerifier durableConsentVerifier,
  required ComplianceAuditSink auditSink,
}) {
  BiometricSignature.initialize(
    ComplianceConfig.forRegionCode(
      'DE',
      consentScope: ConsentScope(
        purpose: 'device-key-authentication',
        consentVersion: '2026-01',
        pseudonymousSubjectId: subjectId,
      ),
      policyOverrides: CompliancePolicy(forbidImmutableStringDecrypt: true),
      consentVerifier: durableConsentVerifier,
      auditSink: auditSink,
    ),
  );
}

// Call only after the user agrees and your verifier can read the grant.
Future<void> enrollDevice(String newAlias) async {
  final client = BiometricSignature();
  final config = CreateKeysConfig(failIfExists: true);
  final check = client.validateCreateKeys(keyAlias: newAlias, config: config);
  if (!check.isCompliant) throw StateError(check.violations.first.ruleId);
  final created = await client.createKeys(
    keyAlias: newAlias,
    config: config,
    promptMessage: 'Confirm biometric key setup',
  );
  if (created.code != BiometricError.success) {
    throw StateError('Enrollment failed (${created.code?.name ?? "unknown"})');
  }
}

// This inventory covers the entire installation.
Future<ComplianceKeyInventory> inspectInstallation() =>
    BiometricSignature().exportKeyInventory(checkValidity: true);

// Resolve the alias from the authenticated account's own records.
Future<void> removeAccountKey(String alias, {required bool confirmed}) async {
  if (!confirmed) return;
  final receipt = await BiometricSignature().eraseKeyData(keyAlias: alias);
  if (!receipt.verifiedRemoved) throw StateError('Key removal incomplete');
}

// Reserve this action for an explicit reset of ALL accounts.
Future<void> resetInstallation({required bool confirmedForAllAccounts}) async {
  if (!confirmedForAllAccounts) return;
  final receipt = await BiometricSignature().eraseAllUserData();
  if (!receipt.verifiedRemoved) throw StateError('Device reset incomplete');
}
