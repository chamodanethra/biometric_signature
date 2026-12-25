import 'dart:convert';
import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature_finance/biometric_signature_finance.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeSigner extends BiometricSignature {
  KeyInfo info = KeyInfo(
      exists: true,
      requiresAuthentication: true,
      allowsDeviceCredentials: false);
  Uint8List? received;
  CreateSignatureConfig? usedConfig;
  void Function()? duringPrompt;

  @override
  Future<KeyInfo> getKeyInfo(
          {String? keyAlias,
          bool checkValidity = false,
          KeyFormat keyFormat = KeyFormat.base64}) async =>
      info;

  @override
  Future<SignatureResult> createSignatureFromBytes(
      {required Uint8List payload,
      String? keyAlias,
      CreateSignatureConfig? config,
      SignatureFormat signatureFormat = SignatureFormat.base64,
      KeyFormat keyFormat = KeyFormat.base64,
      String? promptMessage}) async {
    usedConfig = config;
    received = payload;
    duringPrompt?.call();
    return SignatureResult(code: BiometricError.success, signature: 'demo');
  }
}

Uint8List issue([Map<String, Object> changes = const {}]) {
  final fields = <String, Object>{
    'amountCents': 15000000,
    'currency': 'LKR',
    'deviceKey': 'ab' * 32,
    'exp': 1120,
    'fromAccount': 'DEBIT-4321',
    'iat': 1000,
    'initiator': 'invoice-agent',
    'nonce': 'AAECAwQFBgcICQoLDA0ODw==',
    'payee': 'Acme',
    'payeeAccount': '••9911',
    'payeeId': 'vendor-1',
    'tier': 'B',
    'txnId': 'TX-1',
    'v': 2,
    ...changes
  };
  return Uint8List.fromList(utf8.encode(jsonEncode(fields)));
}

void main() {
  late FakeSigner api;
  late PaymentRequest request;
  late DateTime now;
  setUp(() {
    api = FakeSigner();
    request = PaymentRequest.decode(issue());
    now = request.issuedAt;
  });
  Future<SignatureResult> sign() =>
      request.authorize(api: api, keyAlias: 'approval', clock: () => now);
  test('input mutation cannot change the reviewed amount or signature input',
      () async {
    final input = issue();
    request = PaymentRequest.decode(input);
    input.fillRange(0, input.length, 0);
    expect(request.amountText, 'LKR 150,000.00');
    expect(() => request.bytes[0] = 0, throwsUnsupportedError);
    await sign();
    expect(api.received, issue());
  });
  test('reject mismatched payment intent', () {
    for (final name in [
      'payeeId',
      'currency',
      'amountCents',
      'initiator',
      'fromAccount'
    ]) {
      expect(
          () => request.checkIntent(
              fromAccount:
                  name == 'fromAccount' ? 'other' : request.fromAccount,
              payeeId: name == 'payeeId' ? 'other' : request.payeeId,
              amountCents: name == 'amountCents' ? 1 : request.amountCents,
              currency: name == 'currency' ? 'USD' : request.currency,
              initiator: name == 'initiator' ? 'customer' : request.initiator),
          throwsFormatException);
    }
  });
  test('compare saved recipient details even when the ID matches', () {
    void compare(String name, String account) => request.checkIntent(
        fromAccount: request.fromAccount,
        payeeId: request.payeeId,
        payee: name,
        payeeAccount: account,
        amountCents: request.amountCents,
        currency: request.currency,
        initiator: request.initiator);
    compare(request.payee, request.payeeAccount);
    expect(() => compare('Other', request.payeeAccount), throwsFormatException);
    expect(() => compare(request.payee, '••1234'), throwsFormatException);
  });

  test('reject unsafe or unsupported requests', () {
    for (final change in <Map<String, Object>>[
      {'tier': 'A'},
      {'tier': 'D'},
      {'exp': 1000},
      {'currency': 'JPY'},
      {'payee': 'Alice\u202eBob'},
      {'nonce': 'AA=='},
      {'v': 1},
      {'amountCents': 1.2},
    ]) {
      expect(() => PaymentRequest.decode(issue(change)), throwsFormatException);
    }
  });
  test('displayable names support script joiners and emoji', () {
    for (final name in [
      'ශ්‍රී',
      'می\u200cروم',
      'Alice 😀',
      '\u09b0\u200d\u09cd\u09af',
      '\u0daf\u200d\u0dca\u0db0',
      '\u0cb0\u200d\u0ccd\u0caf',
      '\u0d32\u0d4d\u200d',
      'రామ్\u200c చరణ్',
      'ರಾಜಕುಮಾರ್\u200c',
      'തോമസ്\u200c',
      'শরত্\u200d',
      '۲۴\u200cساعته',
      'Studio 👩‍🎨',
      '👩🏽‍🎨'
    ]) {
      expect(PaymentRequest.decode(issue({'payee': name})).payee, name);
    }
    for (final name in [
      '\ud83d',
      '\udc00',
      '\u3164',
      '\u2800',
      '\u0300',
      'A\u061cB',
      'A\u200eB',
      'A\u200fB',
      '\u200dAlice',
      '12\u200c',
      'A\u200c'
    ]) {
      expect(() => PaymentRequest.decode(issue({'payee': name})),
          throwsFormatException);
    }
  });
  test('unknown and invalid keys require recovery before signing', () async {
    api.info.requiresAuthentication = null;
    await expectLater(sign(), throwsA(isA<ApprovalKeyPolicyUnknown>()));
    api.info.isValid = false;
    expect((await sign()).code, BiometricError.keyInvalidated);
    expect(api.received, isNull);
  });
  test('effective biometric-only policy overrides requested PIN setting',
      () async {
    request = PaymentRequest.decode(issue({'tier': 'C'}));
    final result = await request.authorize(
        api: api,
        keyAlias: 'approval',
        clock: () => now,
        allowDeviceCredentials: true);
    expect(result.code, BiometricError.success);
    expect(api.usedConfig!.allowDeviceCredentials, isFalse);
    api.info.allowsDeviceCredentials = true;
    await expectLater(sign(), throwsA(isA<ApprovalKeyPolicyMismatch>()));
  });
  test('reject silent key before prompting', () async {
    api.info.requiresAuthentication = false;
    await expectLater(sign(), throwsA(isA<ApprovalKeyPolicyMismatch>()));
    expect(api.received, isNull);
  });
  test('tier C requires known biometric-only policy', () async {
    request = PaymentRequest.decode(issue({'tier': 'C'}));
    api.info.allowsDeviceCredentials = null;
    await expectLater(sign(), throwsA(isA<ApprovalKeyPolicyUnknown>()));
    expect(api.received, isNull);
  });
  test('reject a future or expired request without prompting', () async {
    now = request.issuedAt.subtract(const Duration(seconds: 1));
    await expectLater(sign(), throwsFormatException);
    now = request.expiresAt;
    await expectLater(sign(), throwsFormatException);
    expect(api.received, isNull);
  });
  test('discard a signature returned after expiry', () async {
    api.duringPrompt = () => now = request.expiresAt;
    await expectLater(sign(), throwsFormatException);
    expect(api.received, isNotNull);
  });
}
