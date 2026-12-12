import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/attestation.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/server.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/services.dart' show PlatformException;

import '../server/models.dart';
import 'accounts.dart';

/// Checks one account against the key on this device and the server's
/// record of it.
///
/// Local account records and keys can drift apart:
/// - Android Auto Backup restores SharedPreferences onto a new phone, but
///   never keystore keys → the key is **missing**.
/// - Enrolling a new fingerprint or face permanently invalidates keys
///   created with `setInvalidatedByBiometricEnrollment: true` → the key is
///   **invalidated** (`getKeyInfo(checkValidity: true)` reports
///   `isValid: false`).
/// - A recovery elsewhere supersedes this key, or it was unbound → the
///   server no longer accepts it.
/// - A key upgrade got no answer from the server → two keys exist and only
///   the server knows which one it accepts (see [settleRotation]).
/// - The reverse also happens: iOS keychain keys survive an uninstall while
///   preferences do not. "Sign in to an existing account" finds such keys
///   through the aliases the server lists for the username.
Future<AccountStatus> reconcileAccount({
  required BiometricSignature api,
  required MockTransport transport,
  required LocalAccount account,
}) async {
  final health = await probeKey(api, alias: account.alias);
  switch (health.status) {
    case KeyHealthStatus.unavailable:
      return AccountStatus(AccountState.unknown, health.summary,
          health: health);
    case KeyHealthStatus.missing:
      return AccountStatus(
        AccountState.keyMissing,
        'There is no key under ${account.alias} on this device: it was '
        'deleted, or the app data was restored from a backup that cannot '
        'include hardware keys. Re-bind with your recovery code.',
        health: health,
      );
    case KeyHealthStatus.invalidated:
      return AccountStatus(
        AccountState.keyInvalidated,
        'A fingerprint or face was added or removed, so this key was '
        'permanently invalidated. Re-bind with your recovery code.',
        health: health,
      );
    case KeyHealthStatus.healthy:
      break;
  }
  final publicKey = health.info.publicKey;
  if (publicKey != null) {
    try {
      if (ParsedPublicKey.parse(publicKey).fingerprint !=
          account.publicKeyFingerprint) {
        return AccountStatus(
          AccountState.keyReplaced,
          'The key under ${account.alias} is not the one registered for '
          'this account. Re-bind with your recovery code.',
          health: health,
        );
      }
    } on FormatException {
      // Unparseable key info: let the server check below decide.
    }
  }
  try {
    final response = await transport.call(ApiRoutes.deviceStatus, {
      'userId': account.userId,
      'deviceKeyId': account.deviceKeyId,
    });
    if (response['ok'] != true) {
      return AccountStatus(
        AccountState.serverInactive,
        'The server does not know this key: ${response['reason']}',
        health: health,
      );
    }
    final device =
        DeviceKeyRecord.fromJson(response['device'] as Map<String, dynamic>);
    if (!device.isActive) {
      return AccountStatus(
        AccountState.serverInactive,
        device.status == DeviceKeyStatus.superseded
            ? 'The server replaced this key with ${device.supersededBy}, '
                'bound with the recovery code or by a key upgrade.'
            : 'This key was unbound from the account.',
        health: health,
      );
    }
  } on TransportException catch (e) {
    return AccountStatus(
      AccountState.ready,
      'The key is healthy; the server could not be reached (${e.message}).',
      health: health,
    );
  }
  return AccountStatus(
    AccountState.ready,
    'Key present and valid, and the server accepts it.',
    health: health,
  );
}

/// Settles a key upgrade whose `/devices/rotate/finish` got no answer.
///
/// The server may or may not have switched keys, and the nonce is single
/// use, so the request is not sent again. The server's record of the old
/// key decides:
/// - superseded by the [pending] key → the upgrade went through: the new
///   key becomes the account's key and the old one is deleted;
/// - anything else → the upgrade did not happen: the unused new key is
///   deleted and the old one stays.
///
/// Returns the upgraded account and the new key's attestation report, or
/// `null` when the old key stays. Throws [TransportException] when the
/// server cannot be reached or [PlatformException] if the key store cannot
/// be read. Both keys and [pending] are kept in either case.
Future<(LocalAccount, AttestationReport)?> settleRotation({
  required BiometricSignature api,
  required MockTransport transport,
  required AccountRepository accounts,
  required PendingUpload pending,
}) async {
  final replacing = pending.replacing;
  final old = replacing == null ? null : accounts.byAlias(replacing);
  final publicKey = (await api.getKeyInfo(keyAlias: pending.alias)).publicKey;
  DeviceKeyRecord? accepted;
  if (old != null && publicKey != null) {
    Future<DeviceKeyRecord?> record(String deviceKeyId) async {
      final response = await transport.call(ApiRoutes.deviceStatus,
          {'userId': old.userId, 'deviceKeyId': deviceKeyId});
      return response['ok'] == true
          ? DeviceKeyRecord.fromJson(response['device'] as Map<String, dynamic>)
          : null;
    }

    final replacement = (await record(old.deviceKeyId))?.supersededBy;
    final device = replacement == null ? null : await record(replacement);
    if (device != null &&
        device.isActive &&
        device.fingerprint == ParsedPublicKey.parse(publicKey).fingerprint) {
      accepted = device;
    }
  }
  if (old == null || accepted == null) {
    await api.deleteKeys(keyAlias: pending.alias);
    await accounts.setPending(null);
    return null;
  }
  final account = LocalAccount(
    alias: pending.alias,
    userId: old.userId,
    username: old.username,
    deviceKeyId: accepted.deviceKeyId,
    trustTier: accepted.trustTier,
    publicKeyFingerprint: accepted.fingerprint,
    allowDeviceCredentials: pending.allowDeviceCredentials,
    invalidateOnEnrollment: pending.invalidateOnEnrollment,
    registeredAt: DateTime.now().toUtc(),
  );
  await api.deleteKeys(keyAlias: old.alias);
  await accounts.remove(old.alias);
  await accounts.upsert(account,
      status: const AccountStatus(
          AccountState.ready, 'The server accepted the upgraded key.'));
  await accounts.setPending(null);
  return (account, accepted.report);
}

/// Reconciles every account, and deletes the key of a registration whose
/// upload can no longer be retried (challenge expired, or a recovery whose
/// code was not kept across an app restart). A pending key upgrade is
/// settled with the server instead ([settleRotation]).
Future<void> reconcileAll({
  required BiometricSignature api,
  required MockTransport transport,
  required AccountRepository accounts,
  DateTime? now,
}) async {
  final pending = accounts.pending;
  if (pending != null && pending.kind == UploadKind.rotation) {
    try {
      await settleRotation(
          api: api, transport: transport, accounts: accounts, pending: pending);
    } on PlatformException {
      // An unavailable store says nothing about which key the server accepts.
    } on TransportException {
      // The server cannot be reached: keep both keys and ask again later.
    }
  } else if (pending != null) {
    final expired =
        !(now ?? DateTime.now().toUtc()).isBefore(pending.expiresAt);
    final unusable =
        pending.kind == UploadKind.recovery && pending.recoveryCode == null;
    if (expired || unusable) {
      await api.deleteKeys(keyAlias: pending.alias);
      await accounts.setPending(null);
    }
  }
  for (final account in accounts.accounts) {
    accounts.setStatus(
      account.alias,
      await reconcileAccount(api: api, transport: transport, account: account),
    );
  }
}
