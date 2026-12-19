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
  test('reject silent key before prompting', () async {
    api.info.requiresAuthentication = false;
    await expectLater(sign(), throwsFormatException);
    expect(api.received, isNull);
  });
  test('tier C requires known biometric-only policy', () async {
    request = PaymentRequest.decode(issue({'tier': 'C'}));
    api.info.allowsDeviceCredentials = null;
    await expectLater(sign(), throwsFormatException);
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
