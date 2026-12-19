import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';

enum Proposal { readDocs, deploy, exportRecords }

class Request {
  Request._(this.expires, this.nonce);
  final DateTime expires;
  final String nonce;
  String get details => jsonEncode({
        'agent': 'release-bot',
        'approver': 'demo-owner',
        'action': 'simulate-deploy',
        'target': 'production',
        'artifact': 'demo-app-1.0.0',
        'policy': 'demo-v1',
        'expires': expires.toIso8601String(),
        'nonce': nonce,
      });
  Uint8List get bytes => Uint8List.fromList(utf8.encode(details));
}

/// In-memory server. One pending approval per session.
class Policy {
  Policy({DateTime Function()? clock}) : _clock = clock ?? DateTime.now;
  final DateTime Function() _clock;
  final audit = <String>[];
  String? _key;
  Request? _pending;
  Request? get pending => _pending;
  bool get enrolled => _key != null;

  void record(String event) {
    audit.insert(0, '${_clock().toUtc().toIso8601String()}\n$event');
  }

  void enroll(String key) {
    if (enrolled) throw StateError('Already enrolled');
    ParsedPublicKey.parse(key);
    _key = key;
    record('Demo owner enrolled');
  }

  void propose(Proposal action) {
    if (pending != null) throw StateError('Review the pending request first');
    switch (action) {
      case Proposal.readDocs:
        record('Low · Public documentation read simulated');
      case Proposal.exportRecords:
        record('Prohibited · Records export blocked');
      case Proposal.deploy:
        if (!enrolled) {
          record('Blocked · Enroll before requesting deployment');
          return;
        }
        final random = Random.secure();
        _pending = Request._(_clock().toUtc().add(const Duration(minutes: 2)),
            base64Url.encode(List.generate(24, (_) => random.nextInt(256))));
        record('High · Deployment requested · ${pending!.nonce}');
    }
  }

  void reject() {
    if (pending == null) return;
    record('Denied · ${pending!.nonce}');
    _pending = null;
  }

  bool submit(String nonce, Uint8List signature) {
    final request = pending;
    if (request == null || nonce != request.nonce) {
      record('Blocked · Unknown or consumed request');
      return false;
    }
    _pending = null;
    if (!_clock().isBefore(request.expires)) {
      record('Expired · $nonce');
      return false;
    }
    final valid = verifySignature(
            publicKey: _key!,
            message: request.bytes,
            signature: signature,
            algorithm: SignatureAlgorithm.ecdsaSha256)
        .isValid;
    record(valid
        ? 'Verified · Deployment simulated · $nonce'
        : 'Invalid signature · $nonce');
    return valid;
  }
}
