import 'package:banking_app_example/app.dart';
import 'package:banking_app_example/server/models.dart';
import 'package:banking_app_example/server/request_signing.dart';
import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/testing.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/harness.dart';

void main() {
  tearDown(Harness.tearDown);

  Future<void> tapKey(WidgetTester tester, String key) async {
    final finder = find.byKey(ValueKey(key));
    await tester.ensureVisible(finder);
    await tester.pumpAndSettle();
    await tester.tap(finder);
    await tester.pumpAndSettle();
  }

  Future<void> useTallView(WidgetTester tester) async {
    tester.view.physicalSize = const Size(1000, 2600);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
  }

  Future<void> bindDevice(WidgetTester tester) async {
    await tapKey(tester, 'send-code');
    await tapKey(tester, 'use-sms-code');
    await tapKey(tester, 'bind-device');
  }

  Future<void> startTransfer(WidgetTester tester, String amount) async {
    await tapKey(tester, 'new-transfer');
    await tester.enterText(find.byKey(const ValueKey('amount-field')), amount);
    await tester.pumpAndSettle();
    await tapKey(tester, 'review-transfer');
  }

  testWidgets('Back and the toolbar arrow wait for approval and retry',
      (tester) async {
    await useTallView(tester);
    final h = Harness();
    await tester.pumpWidget(BankingApp(services: h.services));
    await tester.pumpAndSettle();
    await bindDevice(tester);
    await startTransfer(tester, '1250');
    final before = h.checkingBalance;
    h.services.transport.latency = const Duration(seconds: 2);
    h.services.transport.failNext(BankRoutes.confirm.path);

    Future<void> tryLeavingDuringRequest() async {
      final approve = find.byKey(const ValueKey('approve'));
      await tester.tap(approve);
      await tester.pump();
      expect(tester.widget<FilledButton>(approve).onPressed, isNull);
      await tester.binding.handlePopRoute();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(find.byType(BackButton));
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text('Review & approve'), findsOneWidget);
      await tester.pumpAndSettle();
    }

    await tryLeavingDuringRequest();
    expect(find.text('Retry confirmation'), findsOneWidget);
    await tryLeavingDuringRequest();
    expect(find.text('Transfer sent'), findsOneWidget);
    expect(h.checkingBalance, before - 125000);
    expect(h.services.session.pendingConfirmation, isNull);
  });

  testWidgets('pending confirmation refreshes accounts and resumes from Home',
      (tester) async {
    await useTallView(tester);
    final h = Harness();
    await tester.pumpWidget(BankingApp(services: h.services));
    await tester.pumpAndSettle();
    await bindDevice(tester);
    await startTransfer(tester, '1250');
    final previous = h.services.session.snapshot;
    h.services.transport.failNext(BankRoutes.confirm.path);
    await tapKey(tester, 'approve');
    expect(h.services.session.snapshot, isNot(same(previous)));
    final pending = h.services.session.pendingConfirmation!;
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    await tapKey(tester, 'new-transfer');
    expect(find.text('Retry confirmation'), findsOneWidget);
    await tapKey(tester, 'approve');
    expect(find.text('Transfer sent'), findsOneWidget);
    expect(h.services.session.pendingConfirmation, isNull);
    expect(
        h.services.session.snapshot!.recent.first.txnId, pending.payload.txnId);
  });

  testWidgets('agent preview and local expiry give actionable feedback',
      (tester) async {
    await useTallView(tester);
    final h = Harness();
    await tester.pumpWidget(BankingApp(services: h.services));
    await tester.pumpAndSettle();
    await bindDevice(tester);
    await tapKey(tester, 'new-transfer');
    final amount = find.byKey(const ValueKey('amount-field'));
    await tester.enterText(amount, '45');
    await tester.tap(find.text('Simulate an invoice agent proposal'));
    await tester.pumpAndSettle();
    expect(find.text('Not allowed for this transfer'), findsOneWidget);
    expect(find.text('Signed by'), findsNothing);
    await tester.enterText(amount, '1250');
    await tester.pumpAndSettle();
    await tapKey(tester, 'review-transfer');
    expect(find.text('invoice-agent'), findsOneWidget);
    h.clock.advance(const Duration(seconds: 121));
    await tapKey(tester, 'approve');
    expect(find.text('Approval stopped on this device'), findsOneWidget);
    expect(find.text('The bank could not be reached'), findsNothing);
    await tester.tap(find.text('Prepare again'));
    await tester.pumpAndSettle();
    expect(amount, findsOneWidget);
  });

  testWidgets(
      'onboarding → tier B transfer → receipt; enrollment change → re-verify',
      (tester) async {
    await useTallView(tester);
    final h = Harness();
    await tester.pumpWidget(BankingApp(services: h.services));
    await tester.pumpAndSettle();

    // Onboarding: preflight passed, bind the device.
    expect(find.text('Bind this device'), findsOneWidget);
    expect(find.text('Screen lock is set'), findsOneWidget);
    await bindDevice(tester);

    // Home.
    expect(find.text('Hi, Alex'), findsOneWidget);
    expect(find.text('Keys registered'), findsOneWidget);
    expect(find.text(r'$5,250.00'), findsOneWidget);

    // Tier B transfer with a live preview.
    await tapKey(tester, 'new-transfer');
    await tester.enterText(find.byKey(const ValueKey('amount-field')), '1250');
    await tester.pumpAndSettle();
    expect(find.text(r'Tier B · ≤ $2,000.00'), findsOneWidget);
    await tapKey(tester, 'review-transfer');

    // Approve: decoded from the issued bytes.
    expect(find.text('What you see is what you sign'), findsOneWidget);
    expect(
        tester.widget<Text>(find.byKey(const ValueKey('approve-amount'))).data,
        r'$1,250.00');
    await tapKey(tester, 'approve');

    // Receipt with the verification trace.
    expect(find.text('Transfer sent'), findsOneWidget);
    expect(find.text('Approval signature'), findsOneWidget);
    expect(find.text('Signed bytes are the bytes the bank issued'),
        findsOneWidget);
    final sign =
        h.fake.calls.lastWhere((c) => c.method == 'createSignatureFromBytes');
    expect(sign.keyAlias, KeyAliases.approval);
    expect((sign.arguments['config'] as CreateSignatureConfig).promptSubtitle,
        r'Pay $1,250.00 to Alice Chen');
    await tapKey(tester, 'receipt-done');
    expect(find.text(r'$4,000.00'), findsOneWidget);

    // A fingerprint is enrolled: the approval key is invalidated.
    h.fake.simulateBiometricEnrollmentChange();
    await startTransfer(tester, '1250');
    await tapKey(tester, 'approve');
    expect(find.text('Approvals locked'), findsOneWidget);
    await tapKey(tester, 'go-reverify');

    // Re-verify: silent device signature + OTP + new attested key.
    expect(find.text('Why re-verify?'), findsOneWidget);
    await tapKey(tester, 'reverify-send-code');
    expect(find.text('Same device'), findsOneWidget);
    await tapKey(tester, 'use-sms-code');
    await tapKey(tester, 'reverify-finish');
    expect(find.byKey(const ValueKey('reverify-success')), findsOneWidget);
    expect(find.text('Old approval key revoked'), findsOneWidget);
    await tapKey(tester, 'reverify-done');

    // Back on the transfer form: approvals are unlocked and the same
    // transfer goes through with the new key.
    expect(h.services.session.approvalsLocked, isFalse);
    expect(find.byKey(const ValueKey('review-transfer')), findsOneWidget);
    await tapKey(tester, 'review-transfer');
    expect(find.text('Approvals locked'), findsNothing);
    await tapKey(tester, 'approve');
    expect(find.text('Transfer sent'), findsOneWidget);
    expect(h.server.devices.single.approvalKeys, hasLength(2));
    await tapKey(tester, 'receipt-done');
    expect(find.byKey(const ValueKey('reverify-banner')), findsNothing);
    expect(find.text(r'$2,750.00'), findsOneWidget);
  });

  testWidgets('iOS: unattested banner and tier C capped in the preview',
      (tester) async {
    await useTallView(tester);
    final h = Harness(platform: DevicePlatform.ios);
    await tester.pumpWidget(BankingApp(services: h.services));
    await tester.pumpAndSettle();
    expect(find.text('Unattested — capped at tier B'), findsOneWidget);
    await bindDevice(tester);
    expect(find.text('Capped at tier B'), findsOneWidget);

    await tapKey(tester, 'new-transfer');
    await tester.enterText(find.byKey(const ValueKey('amount-field')), '2400');
    await tester.pumpAndSettle();
    expect(find.text('Not allowed for this transfer'), findsOneWidget);
    await tapKey(tester, 'review-transfer');
    expect(find.text('The bank declined this transfer'), findsOneWidget);
  });

  const withoutAttestation = 'Continue without attestation (tier B max)';
  // Android reports `enrolled: false` for an unavailable sensor, too.
  BiometricAvailability unavailable(String reason, {required bool enrolled}) =>
      BiometricAvailability(
          canAuthenticate: false,
          hasEnrolledBiometrics: enrolled,
          availableBiometrics: [],
          reason: reason);

  // What an iPhone reports after Face ID was denied, and what the app adds.
  const faceIdDenied = 'Biometry is not available.';
  const faceIdHint = 'Biometrics are unavailable: Biometry is not available. '
      'If Face ID is turned off for this app, turn it on in Settings.';

  /// Ends at the re-verification screen, with the code entered.
  Future<void> startReverification(WidgetTester tester, Harness h) async {
    h.fake.simulateBiometricEnrollmentChange();
    await startTransfer(tester, '1250');
    await tapKey(tester, 'approve');
    await tapKey(tester, 'go-reverify');
    await tapKey(tester, 'reverify-send-code');
    await tapKey(tester, 'use-sms-code');
  }

  testWidgets('iOS: denied Face ID offers no attestation choices',
      (tester) async {
    await useTallView(tester);
    final h = Harness(platform: DevicePlatform.ios);
    final available = h.fake.availability;
    await tester.pumpWidget(BankingApp(services: h.services));
    await tester.pumpAndSettle();
    await tapKey(tester, 'send-code');
    await tapKey(tester, 'use-sms-code');
    // The silent device key is created first, then the approval key's prompt
    // is denied.
    h.fake.availability = unavailable(faceIdDenied, enrolled: true);
    await tapKey(tester, 'bind-device');
    expect(find.text('Retry with a new challenge'), findsNothing);
    expect(find.text(withoutAttestation), findsNothing);

    // Checking again shows what blocks onboarding.
    await tester.ensureVisible(find.text('Check again').last);
    await tester.tap(find.text('Check again').last);
    await tester.pumpAndSettle();
    expect(find.text(faceIdHint), findsOneWidget);
    expect(find.textContaining('Enrolled: none'), findsNothing);

    // Allowed in Settings: onboarding continues.
    h.fake.availability = available;
    await tester.tap(find.text('Check again').last);
    await tester.pumpAndSettle();
    await tapKey(tester, 'bind-device');
    expect(find.text('Hi, Alex'), findsOneWidget);
  });

  testWidgets('re-verification with unavailable biometrics checks the device',
      (tester) async {
    await useTallView(tester);
    for (final (platform, reason, :enrolled, problem) in [
      (
        DevicePlatform.android,
        'BIOMETRIC_ERROR_HW_UNAVAILABLE',
        enrolled: false,
        'Biometrics are unavailable: BIOMETRIC_ERROR_HW_UNAVAILABLE.'
      ),
      (
        DevicePlatform.android,
        'BIOMETRIC_ERROR_NONE_ENROLLED',
        enrolled: false,
        'Enroll a fingerprint or face: the approval key is biometric-only.'
      ),
      (DevicePlatform.ios, faceIdDenied, enrolled: true, faceIdHint),
    ]) {
      final h = Harness(platform: platform);
      final available = h.fake.availability;
      await tester
          .pumpWidget(BankingApp(key: ValueKey(reason), services: h.services));
      await tester.pumpAndSettle();
      await bindDevice(tester);
      await startReverification(tester, h);

      // Attestation isn't the problem, although Android sent a challenge.
      h.fake.availability = unavailable(reason, enrolled: enrolled);
      await tapKey(tester, 'reverify-finish');
      expect(find.text(withoutAttestation), findsNothing);
      await tester.tap(find.text('Check again'));
      await tester.pumpAndSettle();
      expect(find.text(problem), findsOneWidget);

      // Once they work again, the same button goes on.
      h.fake.availability = available;
      await tester.tap(find.text('Check again'));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('reverify-success')), findsOneWidget);
      expect(h.fake.keyFor(KeyAliases.approval)!.attestationChain,
          platform == DevicePlatform.android ? isNotEmpty : isNull);
    }
  });

  testWidgets('re-verification while attestation is not ready can go without',
      (tester) async {
    await useTallView(tester);
    final h = Harness();
    await tester.pumpWidget(BankingApp(services: h.services));
    await tester.pumpAndSettle();
    await bindDevice(tester);
    await startReverification(tester, h);
    h.fake.attestationMode = FakeAttestationMode.transientFailure;
    await tapKey(tester, 'reverify-finish');
    expect(find.text('Check again'), findsNothing);
    await tester.tap(find.text(withoutAttestation));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('reverify-success')), findsOneWidget);
    expect(h.fake.keyFor(KeyAliases.approval)!.attestationChain, isNull);
  });

  testWidgets('Windows: no background refresh; the banner explains why',
      (tester) async {
    await useTallView(tester);
    final h = Harness(platform: DevicePlatform.windows);
    await tester.pumpWidget(BankingApp(services: h.services));
    await tester.pumpAndSettle();
    await bindDevice(tester);
    expect(
        find.text('Windows Hello prompts for every request'), findsOneWidget);
    // Nothing was fetched automatically after binding.
    expect(h.client.requestLog.entries.map((e) => e.route.path),
        isNot(contains('/accounts')));
    await tapKey(tester, 'load-accounts');
    expect(find.text(r'$5,250.00'), findsOneWidget);
    // Windows keys are RSA; the bank verified them anyway.
    expect(h.server.devices.single.deviceKey.description, 'RSA 2048');
  });
}
