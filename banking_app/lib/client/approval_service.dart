/// Signing the exact bytes the bank issued, with the key the tier requires.
library;

import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature_finance/biometric_signature_finance.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/services.dart';

import '../server/models.dart';
import 'bank_client.dart';
import 'transaction_payload.dart';

/// The outcome of [ApprovalService.approve].
sealed class ApprovalOutcome {
  const ApprovalOutcome();
}

/// Signed and sent; the bank accepted or rejected it (see [result]).
final class ApprovalSubmitted extends ApprovalOutcome {
  /// Creates the outcome.
  const ApprovalSubmitted(this.result, this.signature, {this.fault});

  /// The bank's decision and trace.
  final ConfirmResult result;

  /// The plugin's signature result (for `authenticationType`).
  final SignatureResult signature;

  /// A compromised-app fault that changed the request, if any.
  final String? fault;
}

/// The approval key is invalidated or missing: re-verify.
final class ApprovalNeedsReverification extends ApprovalOutcome {
  /// Creates the outcome.
  const ApprovalNeedsReverification(this.code, this.reason);

  /// `keyInvalidated`, `keyNotFound` or the code that led to the probe.
  final BiometricError code;

  /// Explanation.
  final String reason;
}

/// The device-binding key is gone: bind the device again.
final class ApprovalBindingLost extends ApprovalOutcome {
  /// Creates the outcome.
  const ApprovalBindingLost(this.reason);

  /// Explanation.
  final String reason;
}

/// The user dismissed the prompt.
final class ApprovalCancelled extends ApprovalOutcome {
  /// Creates the outcome.
  const ApprovalCancelled(this.code);

  /// `userCanceled` or `systemCanceled`.
  final BiometricError code;
}

/// A local request or key policy check stopped approval.
final class ApprovalRefused extends ApprovalOutcome {
  const ApprovalRefused(this.message);
  final String message;
}

/// Anything else (lockout, network, …).
final class ApprovalFailed extends ApprovalOutcome {
  /// Creates the outcome.
  const ApprovalFailed(this.message, {this.code});

  /// Explanation.
  final String message;

  /// Plugin error code, if the plugin failed.
  final BiometricError? code;
}

/// Approves prepared transfers.
class ApprovalService {
  /// Creates the service.
  ApprovalService({required this.api, required this.client});

  /// The plugin.
  final BiometricSignature api;

  /// Bank client.
  final BankClient client;

  // Keep retries scoped to this transfer even if another payment intervenes.
  final _pending = Expando<Future<ApprovalOutcome> Function()>();
  final _unknownPolicy = Expando<bool>();

  bool awaitingConfirmation(PreparedTransfer prepared) =>
      _pending[prepared] != null;

  /// Signs [prepared]'s payload bytes and confirms with the bank.
  ///
  /// Tier A signs silently with `device_binding`; tiers B and C sign with
  /// `txn_approval`, which shows the biometric prompt with the amount and
  /// payee. [allowDeviceCredential] must match how the approval key was
  /// created (a biometric-only key cannot be unlocked with a PIN).
  Future<ApprovalOutcome> approve(
    PreparedTransfer prepared, {
    required bool allowDeviceCredential,
  }) async {
    final retry = _pending[prepared];
    if (retry != null) return retry();
    final p = prepared.payload;
    DateTime bankTime() => prepared.estimatedBankTime(client.clock.now());
    final alias = p.tier.requiredAlias;
    final SignatureResult sig;
    try {
      if (p.tier == RiskTier.a) {
        p.payment.checkWindow(bankTime());
        sig = await api.createSignatureFromBytes(
          payload: p.bytes,
          keyAlias: KeyAliases.deviceBinding,
          // Only Windows Hello shows a prompt for this key.
          promptMessage: p.promptMessage,
        );
        if (sig.code == BiometricError.success) {
          p.payment.checkWindow(bankTime());
        }
      } else {
        sig = await p.payment.authorize(
            api: api,
            keyAlias: KeyAliases.approval,
            clock: bankTime,
            allowDeviceCredentials: allowDeviceCredential);
      }
      _unknownPolicy[prepared] = null;
    } on PlatformException {
      return const ApprovalFailed(
          'Could not access the approval key. Try again.',
          code: BiometricError.notAvailable);
    } on ApprovalKeyPolicyMismatch {
      return const ApprovalNeedsReverification(BiometricError.notAvailable,
          'The approval key does not match your settings. Re-verify to replace it.');
    } on ApprovalKeyPolicyUnknown {
      if (_unknownPolicy[prepared] != true) {
        _unknownPolicy[prepared] = true;
        return const ApprovalFailed(
            'Could not read the approval key policy. Try again.',
            code: BiometricError.notAvailable);
      }
      return const ApprovalNeedsReverification(BiometricError.notAvailable,
          'The approval key policy is unavailable. Re-verify to replace the key.');
    } on FormatException catch (error) {
      return ApprovalRefused(error.message);
    }
    final signature = sig.signature;
    if (sig.code != BiometricError.success ||
        signature == null ||
        signature.isEmpty) {
      return _classifyFailure(alias, sig);
    }

    var bytes = p.bytes;
    var sent = signature;
    String? fault;
    if (client.faults.takeAlterAmount()) {
      // Compromised app: change the amount after the user approved. It can
      // re-sign with the silent key (tier A), but it cannot produce a new
      // biometric signature without the user.
      bytes = TransactionPayload.withAmountChanged(p.bytes, 900000);
      fault = 'Compromised app changed the amount after approval';
      if (p.tier == RiskTier.a) {
        final resigned = await api.createSignatureFromBytes(
            payload: bytes, keyAlias: KeyAliases.deviceBinding);
        if (resigned.signature != null) {
          sent = resigned.signature!;
          fault = '$fault and re-signed it with the silent key';
        }
      }
    }

    Future<ApprovalOutcome> submit() async {
      try {
        final result = await client.confirmTransfer(
          txnId: p.txnId,
          payload: bytes,
          signature: sent,
          signer: alias,
          authenticationType: sig.authenticationType,
          retry: awaitingConfirmation(prepared),
        );
        if (!result.requestOk) {
          _pending[prepared] = submit;
          return ApprovalFailed(
              result.reason ?? 'Request refused. Retry confirmation.');
        }
        _pending[prepared] = null;
        return ApprovalSubmitted(result, sig, fault: fault);
      } on BankError catch (e) {
        if (e.kind == BankErrorKind.network) {
          _pending[prepared] = submit;
          return const ApprovalFailed(
              'The payment may already have posted. Retry this confirmation or check your account before preparing another payment.');
        }
        if (e.kind == BankErrorKind.signing &&
            e.code == BiometricError.keyNotFound) {
          return const ApprovalBindingLost(
              'The device-binding key is missing, so the app cannot sign '
              'requests to the bank.');
        }
        return ApprovalFailed(e.message, code: e.code);
      }
    }

    return submit();
  }

  Future<ApprovalOutcome> _classifyFailure(
      String alias, SignatureResult sig) async {
    final code = sig.code ?? BiometricError.unknown;
    if (code == BiometricError.userCanceled ||
        code == BiometricError.systemCanceled) {
      return ApprovalCancelled(code);
    }
    if (alias == KeyAliases.approval &&
        (code == BiometricError.keyInvalidated ||
            code == BiometricError.keyNotFound)) {
      return ApprovalNeedsReverification(
        code,
        code == BiometricError.keyInvalidated
            ? 'Your approval key was invalidated: a fingerprint or face was '
                'added or removed on this device.'
            : 'Your approval key is missing on this device.',
      );
    }
    if (alias == KeyAliases.deviceBinding &&
        code == BiometricError.keyNotFound) {
      return const ApprovalBindingLost(
          'The device-binding key is missing on this device.');
    }
    // Defence in depth: an unexpected error may hide an unusable key.
    if (alias == KeyAliases.approval) {
      final health = await probeKey(api, alias: alias);
      if (health.status == KeyHealthStatus.unavailable) {
        return ApprovalFailed(health.summary,
            code: BiometricError.notAvailable);
      }
      if (!health.isHealthy) {
        return ApprovalNeedsReverification(code, health.summary);
      }
    }
    return ApprovalFailed(sig.error ?? guidanceFor(code).message, code: code);
  }
}
