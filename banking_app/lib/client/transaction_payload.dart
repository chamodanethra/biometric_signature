/// The transfer payload the bank issues and the device signs.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:biometric_signature_finance/biometric_signature_finance.dart';
import 'package:examples_shared/crypto.dart';

import '../server/models.dart';

/// A decoded, validated transfer payload.
///
/// The app refuses to show — and so to sign — bytes it cannot display
/// faithfully: unknown fields, missing fields, wrong types and
/// non-canonical encodings (e.g. a duplicate `amountCents` key, where a
/// parser would keep one value and a display another) are all rejected.
class TransactionPayload {
  TransactionPayload._(this.payment);
  final PaymentRequest payment;
  factory TransactionPayload.decode(Uint8List bytes) =>
      TransactionPayload._(PaymentRequest.decode(bytes));
  factory TransactionPayload.decodeBase64(String value) =>
      TransactionPayload.decode(base64.decode(value));
  static const fieldNames = PaymentRequest.fieldNames;
  RiskTier get tier => RiskTier.fromLabel(payment.tier);
  String get canonicalText => utf8.decode(bytes);
  String get sha256 => sha256Hex(bytes);
  Uint8List get bytes => payment.bytes;
  int get amountCents => payment.amountCents;
  DateTime get issuedAt => payment.issuedAt;
  DateTime get expiresAt => payment.expiresAt;
  String get txnId => payment.txnId;
  String get currency => payment.currency;
  String get fromAccount => payment.fromAccount;
  String get payee => payment.payee;
  String get payeeAccount => payment.payeeAccount;
  String get payeeId => payment.payeeId;
  String get initiator => payment.initiator;
  String get nonce => payment.nonce;
  String get deviceKey => payment.deviceKey;
  String get amountText => payment.amountText;
  String get promptMessage => payment.promptMessage;
  String get promptDescription => payment.promptDescription;
  String get promptSubtitle => payment.promptSubtitle;

  /// Returns [bytes] with `amountCents` increased by [deltaCents],
  /// re-encoded canonically — what an attacker would substitute.
  static Uint8List withAmountChanged(Uint8List bytes, int deltaCents) {
    final json = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
    json['amountCents'] = (json['amountCents'] as int) + deltaCents;
    return canonicalJsonBytes(json);
  }

  /// A `MockTransport.tamper` mutation for a base64 payload field.
  static Object? Function(Object?) tamperAmount(int deltaCents) => (value) {
        if (value is! String) return value;
        try {
          return base64
              .encode(withAmountChanged(base64.decode(value), deltaCents));
        } on Object {
          return value;
        }
      };
}
