import 'dart:convert';
import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';

/// A snapshot of the payment displayed for review. Only flat, sorted v2
/// objects are accepted. The original bytes are retained for signing.
final class PaymentRequest {
  PaymentRequest._(this.bytes, this._fields);
  final Uint8List bytes;
  final Map<String, dynamic> _fields;

  static const fieldNames = {
    'amountCents',
    'currency',
    'deviceKey',
    'exp',
    'fromAccount',
    'iat',
    'initiator',
    'nonce',
    'payee',
    'payeeAccount',
    'payeeId',
    'tier',
    'txnId',
    'v'
  };

  factory PaymentRequest.decode(Uint8List input) {
    if (input.length > 4096) throw const FormatException('Oversized payment');
    final bytes = Uint8List.fromList(input).asUnmodifiableView();
    final raw = utf8.decode(bytes);
    final Object? data = jsonDecode(raw);
    if (data is! Map<String, dynamic>) {
      throw const FormatException('Expected payment object');
    }
    final unknown = data.keys.toSet().difference(fieldNames);
    if (unknown.isNotEmpty) {
      throw FormatException('Unexpected fields ${unknown.join(', ')}');
    }
    if (data.length != fieldNames.length) {
      throw const FormatException('Missing payment fields');
    }
    for (final name in fieldNames) {
      final value = data[name];
      if (const {'v', 'amountCents', 'iat', 'exp'}.contains(name)) {
        if (value is! int || value <= 0 || value > 9007199254740991) {
          throw FormatException('Invalid $name');
        }
      } else if (value is! String ||
          value.trim() != value ||
          value.isEmpty ||
          value.length > 128 ||
          RegExp(r'[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]')
              .hasMatch(value)) {
        throw FormatException('Invalid $name');
      }
    }
    final sorted = {
      for (final name in fieldNames.toList()..sort()) name: data[name]
    };
    if (bytes.first != 123 || jsonEncode(sorted) != raw) {
      throw const FormatException('Non-canonical payment');
    }
    final p = PaymentRequest._(bytes, data);
    if (data['v'] != 2 ||
        !const {'USD', 'LKR'}.contains(p.currency) ||
        !const {'A', 'B', 'C'}.contains(p.tier) ||
        !const {'customer', 'invoice-agent'}.contains(p.initiator) ||
        (p.tier == 'A' && p.initiator != 'customer') ||
        !RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(p.deviceKey) ||
        base64.decode(p.nonce).length < 16 ||
        (data['exp'] as int) > 253402300799 ||
        (data['iat'] as int) >= (data['exp'] as int)) {
      throw const FormatException(
          'Unsupported payment or invalid authorization policy');
    }
    return p;
  }

  String get txnId => _fields['txnId'] as String;
  int get amountCents => _fields['amountCents'] as int;
  String get currency => _fields['currency'] as String;
  String get fromAccount => _fields['fromAccount'] as String;
  String get payee => _fields['payee'] as String;
  String get payeeAccount => _fields['payeeAccount'] as String;
  String get payeeId => _fields['payeeId'] as String;
  String get initiator => _fields['initiator'] as String;
  String get nonce => _fields['nonce'] as String;
  String get deviceKey => _fields['deviceKey'] as String;
  String get tier => _fields['tier'] as String;
  DateTime get issuedAt =>
      DateTime.fromMillisecondsSinceEpoch((_fields['iat'] as int) * 1000,
          isUtc: true);
  DateTime get expiresAt =>
      DateTime.fromMillisecondsSinceEpoch((_fields['exp'] as int) * 1000,
          isUtc: true);

  void checkIntent(
      {required String fromAccount,
      required String payeeId,
      required int amountCents,
      required String currency,
      required String initiator}) {
    if (this.fromAccount != fromAccount ||
        this.payeeId != payeeId ||
        this.amountCents != amountCents ||
        this.currency != currency ||
        this.initiator != initiator) {
      throw const FormatException(
          'Payment differs from the requested transfer');
    }
  }

  String get amountText {
    final whole = (amountCents ~/ 100)
        .toString()
        .replaceAllMapped(RegExp(r'(\d)(?=(\d{3})+$)'), (m) => '${m[1]},');
    final prefix = currency == 'USD' ? r'$' : 'LKR ';
    return '$prefix$whole.${(amountCents % 100).toString().padLeft(2, '0')}';
  }

  String get promptMessage => 'Approve $amountText to $payee';
  String get promptSubtitle => 'Pay $amountText to $payee';
  String get promptDescription =>
      'Ref $txnId from ••${fromAccount.length > 4 ? fromAccount.substring(fromAccount.length - 4) : fromAccount}';

  /// Call only after the user has reviewed this request. The bank must
  /// independently enforce key policy, expiry, replay and account ownership.
  Future<SignatureResult> authorize(
      {required BiometricSignature api,
      required String keyAlias,
      bool allowDeviceCredentials = false,
      DateTime Function()? clock}) async {
    final now = clock ?? DateTime.now;
    void checkWindow() {
      final time = now();
      if (time.isBefore(issuedAt) || !time.isBefore(expiresAt)) {
        throw const FormatException(
            'Payment outside approval window. Prepare it again.');
      }
    }

    if (tier == 'A' ||
        keyAlias.trim().isEmpty ||
        (tier == 'C' && allowDeviceCredentials)) {
      throw const FormatException('Incompatible approval policy');
    }
    checkWindow();
    final info = await api.getKeyInfo(keyAlias: keyAlias);
    if (info.exists == false) {
      return SignatureResult(code: BiometricError.keyNotFound);
    }
    if (info.exists != true ||
        info.requiresAuthentication != true ||
        (tier == 'C' && info.allowsDeviceCredentials != false) ||
        (!allowDeviceCredentials && info.allowsDeviceCredentials == true)) {
      throw const FormatException(
          'Key policy does not meet approval requirements');
    }
    checkWindow();
    final result = await api.createSignatureFromBytes(
        payload: bytes,
        keyAlias: keyAlias,
        promptMessage: promptMessage,
        config: CreateSignatureConfig(
            promptSubtitle: promptSubtitle,
            promptDescription: promptDescription,
            cancelButtonText: "Don't approve",
            allowDeviceCredentials: allowDeviceCredentials));
    if (result.code == BiometricError.success) checkWindow();
    return result;
  }
}
