import 'dart:convert';
import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';

/// The registered key conflicts with the requested approval policy.
final class ApprovalKeyPolicyMismatch implements Exception {
  const ApprovalKeyPolicyMismatch();
}

/// Key metadata could not establish whether authentication is required.
final class ApprovalKeyPolicyUnknown implements Exception {
  const ApprovalKeyPolicyUnknown();
}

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

  static final _unsafe = RegExp(
      r'[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\ufeff\ud800-\udfff]',
      unicode: true);
  static final _visible =
      RegExp(r'[^\s\p{C}\p{M}\u115f\u1160\u2800\u3164\uffa0]', unicode: true);
  static final _joiner = RegExp(r'[\u200c\u200d]');
  static final _wordJoin = RegExp(
      r'\p{L}\p{M}*[\u200c\u200d](?=\p{M}*\p{L})'
      r'|\p{L}\p{M}*[\u094d\u09cd\u0a4d\u0acd\u0b4d\u0bcd\u0c4d\u0ccd\u0d4d\u0dca][\u200c\u200d](?=$|[\s\p{P}])'
      r'|\p{Nd}\u200c(?=\p{L})'
      r'|\p{Extended_Pictographic}[\ufe0f\p{Emoji_Modifier}]*\u200d(?=\p{Extended_Pictographic})',
      unicode: true);

  static bool _displayable(String value) {
    if (_unsafe.hasMatch(value) || !_visible.hasMatch(value)) return false;
    // Look ahead so adjacent joins can share a letter or emoji.
    return !_joiner.hasMatch(value.replaceAll(_wordJoin, ''));
  }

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
          !_displayable(value)) {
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
      String? payeeAccount,
      String? payee,
      required int amountCents,
      required String currency,
      required String initiator}) {
    if (this.fromAccount != fromAccount ||
        this.payeeId != payeeId ||
        (payeeAccount != null && this.payeeAccount != payeeAccount) ||
        (payee != null && this.payee != payee) ||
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

  /// Validates the half-open approval window for any signing tier.
  void checkWindow(DateTime time) {
    if (time.isBefore(issuedAt) || !time.isBefore(expiresAt)) {
      throw const FormatException(
          'Payment outside approval window. Prepare it again.');
    }
  }

  /// Call only after the user has reviewed this request. The bank must
  /// independently enforce key policy, expiry, replay and account ownership.
  Future<SignatureResult> authorize(
      {required BiometricSignature api,
      required String keyAlias,
      bool allowDeviceCredentials = false,
      DateTime Function()? clock}) async {
    final now = clock ?? DateTime.now;

    if (tier == 'A' || keyAlias.trim().isEmpty) {
      throw const FormatException('Incompatible approval policy');
    }
    checkWindow(now());
    final info = await api.getKeyInfo(keyAlias: keyAlias, checkValidity: true);
    if (info.exists == false) {
      return SignatureResult(code: BiometricError.keyNotFound);
    }
    if (info.exists != true) {
      return SignatureResult(code: BiometricError.notAvailable);
    }
    if (info.isValid == false) {
      return SignatureResult(code: BiometricError.keyInvalidated);
    }
    if (info.requiresAuthentication == null ||
        (tier == 'C' &&
            info.requiresAuthentication == true &&
            info.allowsDeviceCredentials == null)) {
      throw const ApprovalKeyPolicyUnknown();
    }
    if (info.requiresAuthentication != true ||
        (tier == 'C' && info.allowsDeviceCredentials != false) ||
        (!allowDeviceCredentials && info.allowsDeviceCredentials == true)) {
      throw const ApprovalKeyPolicyMismatch();
    }
    checkWindow(now());
    final result = await api.createSignatureFromBytes(
        payload: bytes,
        keyAlias: keyAlias,
        promptMessage: promptMessage,
        config: CreateSignatureConfig(
            promptSubtitle: promptSubtitle,
            promptDescription: promptDescription,
            cancelButtonText: "Don't approve",
            allowDeviceCredentials: tier == 'B' &&
                allowDeviceCredentials &&
                info.allowsDeviceCredentials != false));
    if (result.code == BiometricError.success) checkWindow(now());
    return result;
  }
}
