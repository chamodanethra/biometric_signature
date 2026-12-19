import 'dart:convert';
import 'package:biometric_signature/biometric_signature_platform_interface.dart';
import 'package:examples_shared/testing.dart';
import 'package:ai_agent_approval/main.dart';
import 'package:ai_agent_approval/policy.dart';
import 'package:examples_shared/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('enroll, inspect and approve a deployment', (tester) async {
    final original = BiometricSignaturePlatform.instance;
    addTearDown(() => BiometricSignaturePlatform.instance = original);
    BiometricSignaturePlatform.instance = SoftwareBiometricPlatform();
    await tester.pumpWidget(const MaterialApp(home: ApprovalDemo()));
    for (final label in [
      'Enroll demo owner',
      'Request deployment',
      'Approve simulation'
    ]) {
      final button = find.text(label);
      await tester.ensureVisible(button);
      await tester.tap(button);
      await tester.pumpAndSettle();
    }
    expect(find.textContaining('Deployment simulated'), findsOneWidget);
  });

  testWidgets('public and prohibited actions need no signing key',
      (tester) async {
    await tester.pumpWidget(const MaterialApp(home: ApprovalDemo()));
    await tester.tap(find.text('Read public docs'));
    await tester.pump();
    expect(find.textContaining('read simulated'), findsOneWidget);
    await tester.tap(find.text('Export customer records'));
    await tester.pump();
    expect(find.textContaining('export blocked'), findsOneWidget);
  });

  test('deployment requires enrollment', () {
    expect((Policy()..propose(Proposal.deploy)).pending, isNull);
  });

  final key = SoftwareEcKeyPair.generate();
  late DateTime now;
  late Policy policy;
  late Request request;
  setUp(() {
    now = DateTime.utc(2026);
    policy = Policy(clock: () => now)
      ..enroll(base64Encode(key.spki))
      ..propose(Proposal.deploy);
    request = policy.pending!;
  });

  test('only one execution and no key substitution', () {
    expect(() => policy.enroll(base64Encode(key.spki)), throwsStateError);
    final signature = key.sign(request.bytes);
    expect(policy.submit(request.nonce, signature), isTrue);
    expect(policy.submit(request.nonce, signature), isFalse);
  });
  test('altered target fails', () {
    expect(
        policy.submit(
            request.nonce,
            key.sign(utf8.encode(
                request.details.replaceFirst('production', 'staging')))),
        isFalse);
  });
  test('wrong key fails', () {
    expect(
        policy.submit(
            request.nonce, SoftwareEcKeyPair.generate().sign(request.bytes)),
        isFalse);
  });
  test('exact expiry fails', () {
    now = request.expires;
    expect(policy.submit(request.nonce, key.sign(request.bytes)), isFalse);
  });
  test('denied request cannot replace a new one', () {
    policy
      ..reject()
      ..propose(Proposal.deploy);
    expect(policy.submit(request.nonce, key.sign(request.bytes)), isFalse);
    expect(policy.pending!.nonce, isNot(request.nonce));
  });
}
