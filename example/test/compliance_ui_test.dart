import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature/biometric_signature_platform_interface.dart';
import 'package:biometric_signature_example/app.dart';
import 'package:biometric_signature_example/state/explorer_state.dart';
import 'package:examples_shared/attestation.dart';
import 'package:examples_shared/testing.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

AttestationInspector _trustingSynthetic(String rootSpkiSha256) => ({
      required chain,
      required expectedChallenge,
      required expectedPublicKey,
    }) async =>
        AttestationVerifier(trustedRootSpkiSha256: {rootSpkiSha256}).verify(
          chain: chain,
          expectedChallenge: expectedChallenge,
          expectedPublicKey: expectedPublicKey,
        );

Future<SoftwareBiometricPlatform> _pumpExplorer(
  WidgetTester tester, {
  DevicePlatform platform = DevicePlatform.android,
  Size size = const Size(480, 1000),
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  debugDevicePlatformOverride = platform;
  final fake = SoftwareBiometricPlatform(simulatedPlatform: platform);
  BiometricSignaturePlatform.instance = fake;
  await tester.pumpWidget(ExplorerApp(
    attestationInspector: _trustingSynthetic(fake.syntheticRootSpkiSha256),
  ));
  await tester.pumpAndSettle();
  return fake;
}

Future<void> _reveal(WidgetTester tester, Finder finder) async {
  final scrollable = find.byType(Scrollable).first;
  await tester.scrollUntilVisible(
    finder,
    300,
    scrollable: scrollable,
  );
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
}

Future<void> _tap(WidgetTester tester, Finder finder) async {
  await _reveal(tester, finder);
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

Future<void> _tapKey(WidgetTester tester, String key) =>
    _tap(tester, find.byKey(ValueKey(key)));

Future<void> _selectRegion(WidgetTester tester, String label) async {
  await _tapKey(tester, 'compliance.region');
  final menuScrollable = find.byType(Scrollable).last;
  final item = find.descendant(
    of: menuScrollable,
    matching: find.text(label),
  );
  if (item.evaluate().isEmpty) {
    await tester.scrollUntilVisible(
      item,
      200,
      scrollable: menuScrollable,
    );
  }
  await tester.ensureVisible(item.last);
  await tester.pumpAndSettle();
  await tester.tap(item.last);
  await tester.pumpAndSettle();
}

void main() {
  late BiometricSignaturePlatform original;

  setUpAll(() => original = BiometricSignaturePlatform.instance);
  tearDownAll(() => BiometricSignaturePlatform.instance = original);
  tearDown(() {
    debugDevicePlatformOverride = null;
  });
  setUp(() {
    addTearDown(BiometricSignature.resetCompliance);
  });

  for (final code in ['US-CA', 'US-IL', 'AE-DIFC', 'AE-ADGM']) {
    test('toggling overlays preserves $code and custom requirements', () {
      final original = ComplianceConfig.forRegionCode(code,
          policyOverrides: CompliancePolicy(forbidImmutableStringDecrypt: true),
          additionalFrameworks: {ComplianceFramework.hipaa});
      BiometricSignature.initialize(original);
      final state = ExplorerState();
      addTearDown(state.dispose);
      final controller = state.compliance;
      controller.toggleOverlay(ComplianceFramework.pciDss, true);
      expect(controller.policy.frameworks,
          {...original.policy.frameworks, ComplianceFramework.pciDss});
      expect(controller.policy.maxKeyRetentionAdvisory,
          original.policy.maxKeyRetentionAdvisory);
      controller.toggleOverlay(ComplianceFramework.pciDss, false);
      expect(controller.policy, original.policy);
    });
  }

  test(
      'opt-in policy rejects a silent software key while unrestricted clients keep working',
      () async {
    final fake = SoftwareBiometricPlatform(
        androidSecurityLevel: KeySecurityLevel.software);
    BiometricSignaturePlatform.instance = fake;
    final api = BiometricSignature();
    final legacy =
        BiometricSignature(complianceConfig: ComplianceConfig.unrestricted);
    expect(
        (await api.createKeys(
                config: CreateKeysConfig(
                    keyTypes: [KeyType.ecdsaP256],
                    requireAuthentication: false)))
            .code,
        BiometricError.success);
    BiometricSignature.initialize(ComplianceConfig.forRegionCode('EU',
        additionalFrameworks: {ComplianceFramework.pciDss}));
    BiometricSignature.recordConsent(BiometricConsentRecord(
        purpose: 'auth', consentVersion: 'v1', region: ComplianceRegion.eu));
    expect((await api.createSignature(payload: 'test')).code,
        BiometricError.notSupported);
    expect(
        fake.calls.where((call) => call.method == 'createSignature'), isEmpty);
    expect((await legacy.createSignature(payload: 'test')).code,
        BiometricError.success);
    expect((await api.eraseKeyData()).verifiedRemoved, isTrue);
  });

  testWidgets('region switching and PCI DSS overlay update config and badge',
      (tester) async {
    await _pumpExplorer(tester);

    expect(BiometricSignature.complianceConfig.region,
        ComplianceRegion.unrestricted);
    expect(find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        findsNothing);

    await _selectRegion(tester, 'EU (GDPR)');
    expect(BiometricSignature.complianceConfig.region, ComplianceRegion.eu);
    expect(BiometricSignature.complianceConfig.policy.frameworks,
        contains(ComplianceFramework.gdpr));
    expect(BiometricSignature.complianceConfig.policy.requireExplicitConsent,
        isTrue);
    expect(BiometricSignature.complianceConfig.policy.requireHardwareBacked,
        isFalse);
    expect(find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('EU'),
      ),
      findsOneWidget,
    );

    await _tapKey(tester, 'compliance.overlay.pciDss');
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      containsAll(const [ComplianceFramework.gdpr, ComplianceFramework.pciDss]),
    );
    expect(BiometricSignature.complianceConfig.policy.requireHardwareBacked,
        isTrue);
    expect(BiometricSignature.complianceConfig.policy.requireUnlockedDevice,
        isTrue);
    expect(tester.takeException(), isNull);
  });

  testWidgets('China (PIPL) region option updates config and badge',
      (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'China (PIPL)');
    expect(BiometricSignature.complianceConfig.region, ComplianceRegion.china);
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.pipl},
    );
    expect(
      BiometricSignature.complianceConfig.policy.requireExplicitConsent,
      isTrue,
    );
    expect(
      BiometricSignature.complianceConfig.policy.requireHardwareBacked,
      isFalse,
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('CN'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('UAE region option updates config and badge', (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'UAE (PDPL / DIFC / ADGM)');
    expect(BiometricSignature.complianceConfig.region, ComplianceRegion.uae);
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.uaePdpl},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('AE'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('Saudi Arabia region option updates config and badge',
      (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'Saudi Arabia (PDPL)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.saudiArabia,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.saudiPdpl},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('SA'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('South Africa region option updates config and badge',
      (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'South Africa (POPIA)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.southAfrica,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.popia},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('ZA'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('Mexico region option updates config and badge', (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'Mexico (LFPDPPP)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.mexico,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.lfpdppp},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('MX'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('New Zealand region option updates config and badge',
      (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'New Zealand (Privacy Act / Biometric Code)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.newZealand,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.nzPrivacyAct},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('NZ'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('Indonesia region option updates config and badge',
      (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'Indonesia (PDP Law)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.indonesia,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.indonesiaPdp},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('ID'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('Malaysia region option updates config and badge',
      (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'Malaysia (PDPA 2024)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.malaysia,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.malaysiaPdpa},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('MY'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('Thailand region option updates config and badge',
      (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'Thailand (PDPA)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.thailand,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.thailandPdpa},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('TH'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('Hong Kong region option updates config and badge',
      (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'Hong Kong (PDPO)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.hongKong,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.hkPdpo},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('HK'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('Turkey region option updates config and badge', (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'Turkey (KVKK)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.turkey,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.kvkk},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('TR'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('Israel region option updates config and badge', (tester) async {
    await _pumpExplorer(tester);

    await _selectRegion(tester, 'Israel (PPL)');
    expect(
      BiometricSignature.complianceConfig.region,
      ComplianceRegion.israel,
    );
    expect(
      BiometricSignature.complianceConfig.policy.frameworks,
      {ComplianceFramework.israelPpl},
    );
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('appbar.complianceRegionBadge')),
        matching: find.text('IL'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('Art. 7 consent grant and withdraw gate regulated operations',
      (tester) async {
    await _pumpExplorer(tester);
    final api = BiometricSignature();

    await _selectRegion(tester, 'EU (GDPR)');
    expect(BiometricSignature.activeConsent(), isNull);
    expect(find.text('Consent required'), findsOneWidget);

    // Blocked without explicit consent.
    final blocked = await api.simplePrompt(promptMessage: 'Verify identity');
    expect(blocked.success, isFalse);
    expect(blocked.code, BiometricError.invalidInput);

    // Grant consent via UI.
    await _tapKey(tester, 'compliance.consent.grant');
    expect(BiometricSignature.activeConsent(), isNotNull);
    expect(find.text('Consent granted'), findsOneWidget);

    // Permitted while consent is active.
    final allowed = await api.simplePrompt(promptMessage: 'Verify identity');
    expect(allowed.success, isTrue);
    expect(allowed.code, BiometricError.success);

    // Withdraw consent via UI.
    await _tapKey(tester, 'compliance.consent.revoke');
    expect(BiometricSignature.activeConsent(), isNull);
    expect(find.text('Consent required'), findsOneWidget);

    final reblocked = await api.simplePrompt(promptMessage: 'Verify identity');
    expect(reblocked.success, isFalse);
    expect(reblocked.code, BiometricError.invalidInput);

    // Open the console sheet Compliance tab and verify zero-PII audit events.
    await tester.tap(find.byTooltip('Call log'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Compliance'));
    await tester.pumpAndSettle();
    expect(find.text('recordConsent'), findsOneWidget);
    expect(find.text('revokeConsent'), findsOneWidget);
    expect(find.text('simplePrompt'), findsWidgets);
    expect(tester.takeException(), isNull);
  });

  testWidgets('Art. 15 exportKeyInventory renders non-secret metadata JSON',
      (tester) async {
    await _pumpExplorer(tester);
    final api = BiometricSignature();
    await api.createKeys(keyAlias: 'secret_alias_123');

    await _selectRegion(tester, 'EU (GDPR)');
    await _tapKey(tester, 'compliance.inventory.export');

    final jsonBlock = find.byKey(const ValueKey('compliance.inventory.json'));
    await _reveal(tester, jsonBlock);
    expect(jsonBlock, findsOneWidget);

    final textWidget = tester.widget<SelectableText>(
      find.descendant(of: jsonBlock, matching: find.byType(SelectableText)),
    );
    final rawJson = textWidget.data!;
    expect(rawJson, isNot(contains('secret_alias_123')));

    final decoded = jsonDecode(rawJson) as Map<String, Object?>;
    expect(decoded['region'], 'EU');
    expect(decoded['biometricDataStoredByPlugin'], isFalse);
    final keys = decoded['keys']! as List<Object?>;
    expect(keys, hasLength(1));
    final first = keys.first! as Map<String, Object?>;
    expect(first['aliasScope'], 'named');
    expect(first['exists'], isTrue);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Art. 17 eraseAllUserData displays verified DataErasureReceipt and revokes consent',
      (tester) async {
    await _pumpExplorer(tester);
    final api = BiometricSignature();
    await api.createKeys(keyAlias: 'erasure_test_key');

    await _selectRegion(tester, 'EU (GDPR)');
    await _tapKey(tester, 'compliance.consent.grant');
    expect(BiometricSignature.activeConsent(), isNotNull);

    await _tapKey(tester, 'compliance.erasure.eraseAll');
    expect(find.text('Erase all user data?'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('compliance.erasure.confirm')));
    await tester.pumpAndSettle();

    expect(BiometricSignature.activeConsent(), isNull);
    expect(find.text('Verified removed'), findsOneWidget);

    final receiptBlock =
        find.byKey(const ValueKey('compliance.erasure.receipt'));
    await _reveal(tester, receiptBlock);
    final textWidget = tester.widget<SelectableText>(
      find.descendant(of: receiptBlock, matching: find.byType(SelectableText)),
    );
    final decoded = jsonDecode(textWidget.data!) as Map<String, Object?>;
    expect(decoded['scope'], 'all');
    expect(decoded['deleteSucceeded'], isTrue);
    expect(decoded['verifiedRemoved'], isTrue);
    expect(decoded['priorKeyCount'], 1);
    expect(decoded['remainingKeyCount'], 0);
    expect(decoded['consentRevoked'], isTrue);
    expect(decoded['region'], 'EU');
    expect(tester.takeException(), isNull);
  });

  for (final size in const <Size>[
    Size(360, 740),
    Size(480, 1000),
    Size(900, 400),
    Size(1200, 900),
  ]) {
    testWidgets(
        'zero overflow at ${size.width.toInt()}x${size.height.toInt()} with EU badge',
        (tester) async {
      await _pumpExplorer(tester, size: size);
      await _selectRegion(tester, 'EU (GDPR)');
      await _tapKey(tester, 'compliance.overlay.pciDss');
      await _tapKey(tester, 'compliance.consent.grant');
      await _tapKey(tester, 'compliance.inventory.export');
      expect(find.byKey(const ValueKey('appbar.complianceRegionBadge')),
          findsOneWidget);
      expect(tester.takeException(), isNull);

      for (final d in ExplorerDestination.values) {
        final bar = find.byType(NavigationBar).evaluate().isNotEmpty
            ? find.byType(NavigationBar)
            : find.byType(NavigationRail);
        final icon = find.descendant(of: bar, matching: find.byIcon(d.icon));
        final target = icon.evaluate().isNotEmpty
            ? icon.first
            : find
                .descendant(of: bar, matching: find.byIcon(d.selectedIcon))
                .first;
        await tester.ensureVisible(target);
        await tester.pumpAndSettle();
        await tester.tap(target);
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull,
            reason: 'Overflow on ${d.name} at $size');
      }
    });
  }
}
