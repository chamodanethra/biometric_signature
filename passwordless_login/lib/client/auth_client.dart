import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/attestation.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/server.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart' show PlatformException;

import '../server/models.dart';
import '../server/policy.dart' show keyStrengthRank;
import 'accounts.dart';
import 'aliases.dart';
import 'outcome.dart';
import 'preflight.dart';
import 'reconcile.dart';
import 'key_types.dart';

/// Reports what a long-running flow is doing (attestation can take seconds).
typedef ProgressCallback = void Function(String step);

/// How a new key is created.
@immutable
class KeyOptions {
  /// Creates options. The defaults are the strict ones.
  const KeyOptions({
    this.allowDeviceCredentials = false,
    this.invalidateOnEnrollment = true,
    this.keyTypes = const [KeyType.ecdsaP256, KeyType.rsa2048],
  });

  /// `useDeviceCredentials`: the PIN / passcode can also unlock the key.
  /// Off: biometric only (on Android the attestation then proves
  /// `userAuthType` = biometric).
  final bool allowDeviceCredentials;

  /// `setInvalidatedByBiometricEnrollment`: enrolling a new fingerprint or
  /// face permanently invalidates the key. On iOS/macOS a key that also
  /// allows the passcode is never invalidated.
  final bool invalidateOnEnrollment;

  /// `keyTypes`: the kinds of key, in order of preference; `createKeys`
  /// makes the first one the device supports. The default is ECDSA P-256,
  /// which Android, iOS and macOS create in secure hardware, then RSA-2048,
  /// the one type Windows Hello has. What a device can create is what
  /// `supportedKeyTypes` reports.
  final List<KeyType> keyTypes;
}

/// A completed registration, recovery or key upgrade.
class Registration {
  /// Creates a result.
  const Registration({
    required this.account,
    required this.report,
    required this.recoveryCode,
    this.isRecovery = false,
    this.isUpgrade = false,
    this.superseded = const [],
  });

  /// The new local account.
  final LocalAccount account;

  /// The server's attestation report.
  final AttestationReport report;

  /// The one-time recovery code (shown once, stored only as a hash).
  /// `null` after a key upgrade, which leaves the code unchanged.
  final String? recoveryCode;

  /// Whether this bound a replacement key to an existing account.
  final bool isRecovery;

  /// Whether this replaced the account's key with one the old key
  /// authorised ([AuthClient.upgradeKey]).
  final bool isUpgrade;

  /// Device keys the server retired.
  final List<String> superseded;
}

/// A completed sign-in.
class SignIn {
  /// Creates a result.
  const SignIn({
    required this.session,
    required this.account,
    this.restored = false,
  });

  /// The server session.
  final SessionRecord session;

  /// The account (updated).
  final LocalAccount account;

  /// Whether the account was restored from a key already on the device.
  final bool restored;
}

/// Everything a sign-in exchanged, for the signing-trace screen.
class LoginTrace extends ChangeNotifier {
  /// Creates an empty trace for [username].
  LoginTrace(this.username);

  /// Username being signed in.
  final String username;

  /// User id from `/login/begin`.
  String? userId;

  /// Challenge id.
  String? challengeId;

  /// Nonce, base64.
  String? nonce;

  /// Nonce expiry (server clock).
  DateTime? expiresAt;

  /// Relying-party string.
  String? rp;

  /// Key alias used.
  String? alias;

  /// Server device key id used.
  String? deviceKeyId;

  /// Whether the key was found from the server's list (restore).
  bool restored = false;

  /// The canonical JSON that was signed.
  String? payloadJson;

  /// Its bytes.
  Uint8List? payloadBytes;

  /// The signature, base64.
  String? signature;

  /// `SignatureResult.keyType`.
  KeyType? keyType;

  /// `SignatureResult.authenticationType` (client-reported).
  AuthenticationType? authenticationType;

  /// The server's verification steps.
  List<AttestationCheck> checks = const [];

  /// `true` accepted, `false` rejected, `null` not verified yet.
  bool? accepted;

  /// Signals a change.
  void changed() => notifyListeners();
}

/// The device side of the protocol: drives the plugin and talks to the
/// server over [transport].
///
/// Every method returns an [AuthOutcome] instead of throwing; plugin errors
/// arrive in `result.code`, never as exceptions.
class AuthClient {
  /// Creates a client.
  AuthClient({
    required this.api,
    required this.transport,
    required this.accounts,
    required this.platform,
  });

  /// The plugin.
  final BiometricSignature api;

  /// The wire to the server.
  final MockTransport transport;

  /// Local accounts.
  final AccountRepository accounts;

  /// The running platform.
  final DevicePlatform platform;

  /// What the platform can do.
  PlatformCapabilities get capabilities => PlatformCapabilities.of(platform);

  /// Screen lock and biometric enrollment.
  Future<PreflightResult> preflight() => runPreflight(api, platform);

  /// Reconciles local accounts with the device's keys and the server.
  Future<void> reconcile() =>
      reconcileAll(api: api, transport: transport, accounts: accounts);

  // ---------------------------------------------------------------------
  // Registration

  /// Registers [username] with a new attested key under [alias].
  ///
  /// With [replaceExistingKey], the key under [alias] is deleted first —
  /// only after the user confirmed it (the flow otherwise uses
  /// `failIfExists: true`, which never overwrites a key).
  Future<AuthOutcome<Registration>> register({
    required String username,
    required String alias,
    KeyOptions options = const KeyOptions(),
    bool replaceExistingKey = false,
    ProgressCallback? onProgress,
  }) async {
    final name = normalizeUsername(username);
    final problem = usernameProblem(name);
    if (problem != null) {
      return Rejected(problem, code: ServerErrors.badRequest);
    }
    // Starting over abandons an earlier key whose upload never completed.
    final unsettled = await _startOver<Registration>();
    if (unsettled != null) return unsettled;
    onProgress?.call('Requesting an attestation challenge…');
    final begin = await _call(
        ApiRoutes.registerBegin, {'username': name, 'platform': platform.name});
    if (begin is! Success<Map<String, dynamic>>) return begin.castFailure();
    final challenge = begin.value;

    final created = await _createKey(
      alias: alias,
      promptMessage: 'Create a sign-in key for $name',
      challenge: base64.decode(challenge['challenge'] as String),
      attestationRequired: challenge['attestation'] == 'required',
      options: options,
      replaceExistingKey: replaceExistingKey,
      onProgress: onProgress,
    );
    if (created is! Success<_NewKey>) return created.castFailure();

    final pending = PendingUpload(
      kind: UploadKind.register,
      alias: alias,
      username: name,
      challengeId: challenge['challengeId'] as String,
      expiresAt: DateTime.parse(challenge['expiresAt'] as String),
      allowDeviceCredentials: options.allowDeviceCredentials,
      invalidateOnEnrollment: options.invalidateOnEnrollment,
    );
    await accounts.setPending(pending);
    return _upload(pending, created.value, onProgress);
  }

  /// Binds a new key to an existing account with its one-time
  /// [recoveryCode]. The server verifies a fresh attestation, retires the
  /// old key(s) and rotates the recovery code.
  ///
  /// When [replacing] is given, the new key reuses its alias; if the old key
  /// is still stored there, the result is [Blocked] with
  /// `keyAlreadyExists` until the call is repeated with
  /// [replaceExistingKey].
  Future<AuthOutcome<Registration>> recover({
    required String username,
    required String recoveryCode,
    LocalAccount? replacing,
    KeyOptions options = const KeyOptions(),
    bool replaceExistingKey = false,
    ProgressCallback? onProgress,
  }) async {
    final name = normalizeUsername(username);
    final problem = usernameProblem(name);
    if (problem != null) {
      return Rejected(problem, code: ServerErrors.badRequest);
    }
    final unsettled = await _startOver<Registration>();
    if (unsettled != null) return unsettled;
    onProgress?.call('Checking the recovery code…');
    final begin = await _call(ApiRoutes.recoveryBegin, {
      'username': name,
      'recoveryCode': recoveryCode,
      'platform': platform.name,
    });
    if (begin is! Success<Map<String, dynamic>>) return begin.castFailure();
    final challenge = begin.value;

    var old = replacing;
    if (old == null) {
      for (final a in accounts.accounts) {
        if (a.username == name) old = a;
      }
    }
    final alias = old?.alias ?? newAccountAlias();
    final created = await _createKey(
      alias: alias,
      promptMessage: 'Create a new sign-in key for $name',
      challenge: base64.decode(challenge['challenge'] as String),
      attestationRequired: challenge['attestation'] == 'required',
      options: options,
      replaceExistingKey: replaceExistingKey,
      onProgress: onProgress,
    );
    if (created is! Success<_NewKey>) return created.castFailure();

    final pending = PendingUpload(
      kind: UploadKind.recovery,
      alias: alias,
      username: name,
      challengeId: challenge['challengeId'] as String,
      expiresAt: DateTime.parse(challenge['expiresAt'] as String),
      allowDeviceCredentials: options.allowDeviceCredentials,
      invalidateOnEnrollment: options.invalidateOnEnrollment,
      recoveryCode: recoveryCode,
      replacing: old?.alias,
    );
    await accounts.setPending(pending);
    return _upload(pending, created.value, onProgress);
  }

  /// Replaces [account]'s key with a new key of [keyType] ("upgrade
  /// key algorithm"), without the recovery code: the current key authorises
  /// the new one.
  ///
  /// The new key is created under a fresh alias, so the current key stays
  /// usable throughout. Both keys then sign the server's nonce together
  /// with the new key's fingerprint (three prompts in all), and only once
  /// the server has accepted the new key is the old one deleted. If the
  /// server refuses, the new key is deleted and the old one kept. If no
  /// answer comes back, both are kept and the result is [Retryable] with
  /// [RetryKind.checkUpgrade]: [retryUpload] then asks the server which key
  /// it accepts.
  ///
  /// The options of the current key (device credential, invalidation) carry
  /// over. A type this device cannot create is [Blocked] with
  /// `notSupported` before anything is sent.
  Future<AuthOutcome<Registration>> upgradeKey({
    required LocalAccount account,
    required KeyType keyType,
    ProgressCallback? onProgress,
  }) async {
    final unsettled = await _startOver<Registration>();
    if (unsettled != null) return unsettled;
    if (!(await api.supportedKeyTypes({keyType})).contains(keyType)) {
      return Blocked(guidanceFor(BiometricError.notSupported),
          rawMessage: 'This device cannot create ${keyType.label} keys '
              '(supportedKeyTypes).');
    }
    onProgress?.call('Requesting a rotation nonce…');
    final begin = await _call(ApiRoutes.rotateBegin, {
      'userId': account.userId,
      'deviceKeyId': account.deviceKeyId,
      'platform': platform.name,
    });
    if (begin is! Success<Map<String, dynamic>>) {
      if (begin is Rejected<Map<String, dynamic>> &&
          begin.code == ServerErrors.deviceInactive) {
        return _serverRetired(account, begin.reason);
      }
      return begin.castFailure();
    }
    final challenge = begin.value;

    final alias = newAccountAlias();
    final options = KeyOptions(
      allowDeviceCredentials: account.allowDeviceCredentials,
      invalidateOnEnrollment: account.invalidateOnEnrollment,
      // Exactly this type: an upgrade must not end up as something else.
      keyTypes: [keyType],
    );
    final created = await _createKey(
      alias: alias,
      promptMessage: 'Create a ${keyType.label} sign-in key for '
          '${account.username}',
      challenge: base64.decode(challenge['challenge'] as String),
      attestationRequired: challenge['attestation'] == 'required',
      options: options,
      replaceExistingKey: false,
      onProgress: onProgress,
    );
    if (created is! Success<_NewKey>) return created.castFailure();
    final newKey = created.value;

    final pending = PendingUpload(
      kind: UploadKind.rotation,
      alias: alias,
      username: account.username,
      challengeId: challenge['challengeId'] as String,
      expiresAt: DateTime.parse(challenge['expiresAt'] as String),
      allowDeviceCredentials: options.allowDeviceCredentials,
      invalidateOnEnrollment: options.invalidateOnEnrollment,
      replacing: account.alias,
    );
    await accounts.setPending(pending);

    // Both keys sign the same bytes. They name the new key, so the old
    // key's signature authorises exactly this key and nothing else.
    final payload = signedChallengePayload(
      purpose: Purposes.rotate,
      rp: challenge['rp'] as String,
      userId: account.userId,
      challengeId: pending.challengeId,
      nonceBase64: challenge['nonce'] as String,
      deviceKeyId: account.deviceKeyId,
      newKeyFingerprint: ParsedPublicKey.parse(newKey.publicKey).fingerprint,
    );
    Future<SignatureResult> sign(String keyAlias, String prompt) =>
        api.createSignatureFromBytes(
          payload: payload,
          keyAlias: keyAlias,
          promptMessage: prompt,
          config: CreateSignatureConfig(
            promptSubtitle: 'Passwordless Login',
            promptDescription: 'Signs a one-time request asking the server '
                'to replace this account’s key with the new one.',
            cancelButtonText: 'Cancel',
            allowDeviceCredentials: account.allowDeviceCredentials,
          ),
        );
    // Nothing was sent yet, so a failed signature only costs the new key.
    Future<void> dropNewKey() async {
      await api.deleteKeys(keyAlias: alias);
      await accounts.setPending(null);
    }

    onProgress?.call('Authorising the new key with the current key…');
    final authorised = await sign(
        account.alias, 'Authorise a new key for ${account.username}');
    final signature = authorised.signature;
    if (authorised.code != BiometricError.success || signature == null) {
      await dropNewKey();
      return _signingFailure(
          authorised.code, authorised.error, account.alias, account);
    }
    onProgress?.call('Proving possession of the new key…');
    final proof = await sign(alias, 'Confirm the new key');
    final newKeySignature = proof.signature;
    if (proof.code != BiometricError.success || newKeySignature == null) {
      await dropNewKey();
      return _pluginFailure(proof.code, proof.error);
    }
    return _upload(pending, newKey, onProgress, rotation: {
      'userId': account.userId,
      'deviceKeyId': account.deviceKeyId,
      'signature': signature,
      'newKeySignature': newKeySignature,
    });
  }

  /// The key types [account]'s key can be upgraded to: those this device
  /// can create (`supportedKeyTypes`), the server's algorithm
  /// policy accepts, and that are not weaker than the current key (an equal
  /// strength is a plain re-enrollment). In [KeyType] order.
  Future<AuthOutcome<List<KeyType>>> upgradeTargets(
      LocalAccount account) async {
    final response = await _call(ApiRoutes.deviceStatus, {
      'userId': account.userId,
      'deviceKeyId': account.deviceKeyId,
    });
    if (response is! Success<Map<String, dynamic>>) {
      return response.castFailure();
    }
    final status = response.value;
    final current = keyStrengthRank(ParsedPublicKey.parse(
        DeviceKeyRecord.fromJson(status['device'] as Map<String, dynamic>)
            .publicKey));
    final allowed = (status['allowedAlgorithms'] as List).toSet();
    final minimumRsaBits = status['minimumRsaBits'] as int;
    final supported = await api.supportedKeyTypes();
    return Success([
      for (final type in KeyType.values)
        if (allowed.contains(type.algorithm.name) &&
            (type.rsaBits ?? minimumRsaBits) >= minimumRsaBits &&
            type.strengthRank >= current &&
            supported.contains(type))
          type,
    ]);
  }

  /// Re-sends a registration whose upload failed. The public key and the
  /// attestation chain are read back from the device with `getKeyInfo`;
  /// the server kept the challenge, because it only consumes it once a
  /// registration succeeds.
  ///
  /// A key upgrade is not re-sent, because its nonce is single use: the
  /// server is asked which key it accepts instead ([settleRotation]).
  Future<AuthOutcome<Registration>> retryUpload(
      {ProgressCallback? onProgress}) async {
    final pending = accounts.pending;
    if (pending == null) {
      return const Rejected('There is no registration waiting to be sent.');
    }
    if (pending.kind == UploadKind.rotation) {
      onProgress?.call('Asking the server which key it accepts…');
      final replaced = accounts.byAlias(pending.replacing ?? '')?.deviceKeyId;
      final (LocalAccount, AttestationReport)? upgraded;
      try {
        upgraded = await settleRotation(
            api: api,
            transport: transport,
            accounts: accounts,
            pending: pending);
      } on PlatformException {
        return Retryable(_keyReadUnavailable, retry: RetryKind.checkUpgrade);
      } on TransportException catch (e) {
        return Retryable(null,
            rawMessage: e.message, retry: RetryKind.checkUpgrade);
      }
      if (upgraded == null) {
        return const Retryable(null,
            rawMessage: 'The server never applied the key upgrade, so the '
                'unused new key was deleted. The current key still works; '
                'start the upgrade again.');
      }
      return Success(Registration(
        account: upgraded.$1,
        report: upgraded.$2,
        recoveryCode: null,
        isUpgrade: true,
        superseded: [if (replaced != null) replaced],
      ));
    }
    if (pending.kind == UploadKind.recovery && pending.recoveryCode == null) {
      await discardPending();
      return const Rejected('The recovery code was not kept after the app '
          'restarted. Start the recovery again.');
    }
    onProgress?.call('Reading the public key and attestation chain back '
        'with getKeyInfo…');
    final KeyInfo info;
    try {
      info = await api.getKeyInfo(keyAlias: pending.alias);
    } on PlatformException {
      return Retryable(_keyReadUnavailable, retry: RetryKind.reupload);
    }
    final publicKey = info.publicKey;
    if (info.exists != true || publicKey == null) {
      await accounts.setPending(null);
      return Retryable(
        guidanceFor(BiometricError.keyNotFound),
        rawMessage: 'The key under ${pending.alias} is gone. Start again '
            'with a fresh challenge.',
        retry: RetryKind.freshChallenge,
      );
    }
    return _upload(
      pending,
      _NewKey(publicKey, info.attestationCertificateChain ?? const [], null),
      onProgress,
    );
  }

  /// Deletes the key of a pending upload and forgets it.
  ///
  /// The new key of a pending key upgrade may already be the one the
  /// server accepts, so that is settled with the server instead
  /// ([settleRotation]); if the server cannot be reached, it stays pending.
  Future<void> discardPending() async {
    final pending = accounts.pending;
    if (pending == null) return;
    if (pending.kind == UploadKind.rotation) {
      try {
        await settleRotation(
            api: api,
            transport: transport,
            accounts: accounts,
            pending: pending);
      } on PlatformException {
        // Retry the key lookup before deciding which key can be discarded.
      } on TransportException {
        // Still unknown: keep both keys.
      }
      return;
    }
    await api.deleteKeys(keyAlias: pending.alias);
    await accounts.setPending(null);
    _markMissing(pending.alias, 'The replacement key was discarded.');
  }

  /// [discardPending], for a flow that is about to create a key. Returns a
  /// failure when a key upgrade is still unsettled: the one pending slot
  /// must not lose track of a key the server may have accepted.
  Future<AuthOutcome<T>?> _startOver<T>() async {
    await discardPending();
    if (accounts.pending == null) return null;
    return Retryable<T>(null,
        rawMessage: 'An earlier key upgrade is still pending. Try again.',
        retry: RetryKind.checkUpgrade);
  }

  CreateKeysConfig _keysConfig(KeyOptions options, Uint8List? challenge) =>
      CreateKeysConfig(
        // In order of preference. With the default, Windows Hello creates
        // its RSA-2048 key because the list names it, not as a substitute.
        keyTypes: options.keyTypes,
        enforceBiometric: true,
        // Never silently overwrite a key another flow still relies on.
        failIfExists: true,
        useDeviceCredentials: options.allowDeviceCredentials,
        setInvalidatedByBiometricEnrollment: options.invalidateOnEnrollment,
        promptSubtitle: 'Passwordless Login',
        promptDescription: 'Confirm it is you to create this account’s '
            'sign-in key. The private key never leaves secure hardware.',
        cancelButtonText: 'Not now',
        // Android only; other platforms would return notSupported.
        attestationChallenge: challenge,
      );

  Future<AuthOutcome<_NewKey>> _createKey({
    required String alias,
    required String promptMessage,
    required Uint8List challenge,
    required bool attestationRequired,
    required KeyOptions options,
    required bool replaceExistingKey,
    ProgressCallback? onProgress,
  }) async {
    if (replaceExistingKey) await api.deleteKeys(keyAlias: alias);
    final attest = capabilities.supportsAttestation;
    onProgress?.call(attest
        ? 'Creating the key in secure hardware with attestation…'
        : 'Creating the key…');
    var result = await api.createKeys(
      keyAlias: alias,
      promptMessage: promptMessage,
      config: _keysConfig(options, attest ? challenge : null),
    );
    if (result.code == BiometricError.notSupported &&
        result.attestationErrorCode != null) {
      // This keystore cannot attest (Android 6, some emulators). Nothing was
      // lost: failIfExists is checked before anything is deleted.
      if (attestationRequired) {
        return Rejected(
          'This device’s keystore cannot attest keys (notSupported), and '
          'the server requires attestation. Turn off "Require attestation" '
          'in the server console to register it as unattested.',
          code: ServerErrors.attestationRequired,
        );
      }
      onProgress?.call('This keystore cannot attest; creating an '
          'unattested key…');
      result = await api.createKeys(
        keyAlias: alias,
        promptMessage: promptMessage,
        config: _keysConfig(options, null),
      );
    }
    final publicKey = result.publicKey;
    if (result.code != BiometricError.success) {
      if (result.attestationErrorCode == BiometricError.notAvailable) {
        // Attestation keys may not be provisioned yet.
        return Retryable(guidanceFor(result.code),
            rawMessage: result.error, retry: RetryKind.freshChallenge);
      }
      return _pluginFailure(result.code, result.error);
    }
    if (publicKey == null) {
      return Retryable(guidanceFor(BiometricError.unknown),
          rawMessage: 'createKeys returned no public key.');
    }
    return Success(_NewKey(
      publicKey,
      result.attestationCertificateChain ?? const [],
      result.authenticationType,
    ));
  }

  /// Sends the finish request of [pending] and applies the answer.
  /// [rotation] holds what only `/devices/rotate/finish` takes: the ids of
  /// the user and the old key, and both signatures.
  Future<AuthOutcome<Registration>> _upload(
    PendingUpload pending,
    _NewKey key,
    ProgressCallback? onProgress, {
    Map<String, dynamic> rotation = const {},
  }) async {
    onProgress?.call(key.chain.isEmpty
        ? 'Registering the public key…'
        : 'Uploading the key and its attestation; the server is verifying '
            'the chain…');
    final isRecovery = pending.kind == UploadKind.recovery;
    final isRotation = pending.kind == UploadKind.rotation;
    final response = await _call(
      switch (pending.kind) {
        UploadKind.register => ApiRoutes.registerFinish,
        UploadKind.recovery => ApiRoutes.recoveryFinish,
        UploadKind.rotation => ApiRoutes.rotateFinish,
      },
      {
        if (!isRotation) 'username': pending.username,
        if (isRecovery) 'recoveryCode': pending.recoveryCode,
        ...rotation,
        'challengeId': pending.challengeId,
        'alias': pending.alias,
        'platform': platform.name,
        'publicKey': key.publicKey,
        'attestationChain': key.chain.isEmpty
            ? null
            : [for (final c in key.chain) base64.encode(c)],
        'authenticationType': key.authenticationType?.name,
        'allowDeviceCredentials': pending.allowDeviceCredentials,
        'invalidateOnEnrollment': pending.invalidateOnEnrollment,
      },
    );
    switch (response) {
      case Retryable(:final rawMessage):
        // The key exists; only the upload failed. Keep both. A rotation's
        // nonce is single use, so it is not re-sent: the old key is kept
        // as well until the server says which one it accepts.
        return Retryable(null,
            rawMessage: rawMessage,
            retry: isRotation ? RetryKind.checkUpgrade : RetryKind.reupload);
      case Success(:final value):
        final account = LocalAccount(
          alias: pending.alias,
          userId: value['userId'] as String,
          username: value['username'] as String,
          deviceKeyId: value['deviceKeyId'] as String,
          trustTier: TrustTier.values.byName(value['trustTier'] as String),
          publicKeyFingerprint:
              ParsedPublicKey.parse(key.publicKey).fingerprint,
          allowDeviceCredentials: pending.allowDeviceCredentials,
          invalidateOnEnrollment: pending.invalidateOnEnrollment,
          registeredAt: DateTime.now().toUtc(),
        );
        final replaced = pending.replacing;
        if (replaced != null && replaced != pending.alias) {
          await api.deleteKeys(keyAlias: replaced);
          await accounts.remove(replaced);
        }
        await accounts.upsert(account,
            status: const AccountStatus(
                AccountState.ready, 'Bound to this device just now.'));
        await accounts.setPending(null);
        return Success(Registration(
          account: account,
          report: AttestationReport.fromJson(
              value['report'] as Map<String, dynamic>),
          recoveryCode: value['recoveryCode'] as String?,
          isRecovery: isRecovery,
          isUpgrade: isRotation,
          superseded: [
            for (final s in value['superseded'] as List? ?? const [])
              s as String,
          ],
        ));
      case NeedsRebind() || Blocked() || Rejected():
        // The server refused this key for good: it is useless, delete it.
        // (After a refused rotation the old key is still the account's.)
        await api.deleteKeys(keyAlias: pending.alias);
        await accounts.setPending(null);
        _markMissing(pending.alias,
            'The replacement key was rejected by the server and deleted.');
        return response.castFailure();
    }
  }

  void _markMissing(String alias, String message) {
    if (accounts.byAlias(alias) != null) {
      accounts.setStatus(
          alias, AccountStatus(AccountState.keyMissing, message));
    }
  }

  // ---------------------------------------------------------------------
  // Sign-in

  /// Signs in by signing a single-use server nonce.
  ///
  /// With [account], its key is used. Without, the server's list of the
  /// account's keys is searched for one already on this device (an iOS
  /// keychain key that survived a reinstall) and the account is restored.
  Future<AuthOutcome<SignIn>> login({
    required String username,
    LocalAccount? account,
    LoginTrace? trace,
  }) async {
    final t = trace ?? LoginTrace(username);
    final name = normalizeUsername(username);
    final begin = await _call(ApiRoutes.loginBegin, {'username': name});
    if (begin is! Success<Map<String, dynamic>>) {
      if (account != null &&
          begin is Rejected<Map<String, dynamic>> &&
          begin.code == ServerErrors.deviceInactive) {
        return _serverRetired(account, begin.reason);
      }
      return begin.castFailure();
    }
    final c = begin.value;
    t
      ..userId = c['userId'] as String
      ..challengeId = c['challengeId'] as String
      ..nonce = c['nonce'] as String
      ..rp = c['rp'] as String
      ..expiresAt = DateTime.parse(c['expiresAt'] as String)
      ..changed();

    final devices = [
      for (final d in c['devices'] as List) d as Map<String, dynamic>,
    ];
    var local = account;
    Map<String, dynamic>? device;
    if (local != null) {
      for (final d in devices) {
        if (d['deviceKeyId'] == local.deviceKeyId) device = d;
      }
      if (device == null) {
        return _serverRetired(
            local, 'The server no longer lists this key for "$name".');
      }
    } else {
      var unavailable = false;
      for (final d in devices) {
        final alias = d['alias'] as String;
        if (!isValidAlias(alias)) continue;
        final health = await probeKey(api, alias: alias);
        if (health.status == KeyHealthStatus.unavailable) unavailable = true;
        if (health.isHealthy) {
          device = d;
          break;
        }
      }
      if (device == null) {
        if (unavailable) return Retryable(_keyReadUnavailable);
        return NeedsRebind(
            'None of the keys registered for "$name" is on this device. Use '
            'the recovery code to bind this device.');
      }
      local = accounts.byAlias(device['alias'] as String);
      t.restored = local == null;
    }
    final alias = device['alias'] as String;
    final deviceKeyId = device['deviceKeyId'] as String;
    final allowCredential = local?.allowDeviceCredentials ??
        device['allowDeviceCredentials'] as bool? ??
        false;

    final fields = signedChallengeFields(
      purpose: Purposes.login,
      rp: t.rp!,
      userId: t.userId!,
      challengeId: t.challengeId!,
      nonceBase64: t.nonce!,
    );
    final payload = canonicalJsonBytes(fields);
    t
      ..alias = alias
      ..deviceKeyId = deviceKeyId
      ..payloadJson = canonicalJson(fields)
      ..payloadBytes = payload
      ..changed();

    final result = await api.createSignatureFromBytes(
      payload: payload,
      keyAlias: alias,
      promptMessage: 'Sign in as $name',
      config: CreateSignatureConfig(
        promptSubtitle: 'Passwordless Login',
        promptDescription: 'Signs a one-time challenge from the server. Only '
            'the signature leaves this device.',
        cancelButtonText: 'Cancel',
        allowDeviceCredentials: allowCredential,
      ),
    );
    final signature = result.signature;
    if (result.code != BiometricError.success || signature == null) {
      return _signingFailure(result.code, result.error, alias, local);
    }
    t
      ..signature = signature
      ..keyType = result.keyType
      ..authenticationType = result.authenticationType
      ..changed();

    final finish = await _call(ApiRoutes.loginFinish, {
      'userId': t.userId,
      'deviceKeyId': deviceKeyId,
      'challengeId': t.challengeId,
      'signature': signature,
      'authenticationType': result.authenticationType?.name,
    });
    switch (finish) {
      case Success(:final value):
        t
          ..checks = _checks(value['checks'])
          ..accepted = true
          ..changed();
        final session =
            SessionRecord.fromJson(value['session'] as Map<String, dynamic>);
        final now = DateTime.now().toUtc();
        final updated = local?.signedIn(now, result.authenticationType) ??
            LocalAccount(
              alias: alias,
              userId: session.userId,
              username: session.username,
              deviceKeyId: deviceKeyId,
              trustTier: session.trustTier,
              publicKeyFingerprint:
                  ParsedPublicKey.parse(result.publicKey!).fingerprint,
              allowDeviceCredentials: allowCredential,
              invalidateOnEnrollment:
                  device['invalidateOnEnrollment'] as bool? ?? true,
              registeredAt: now,
              lastLoginAt: now,
              lastAuthenticationType: result.authenticationType,
            );
        await accounts.upsert(updated,
            status:
                const AccountStatus(AccountState.ready, 'Signed in just now.'));
        return Success(SignIn(
            session: session, account: updated, restored: local == null));
      case Rejected(:final checks, :final code, :final reason):
        t
          ..checks = checks
          ..accepted = false
          ..changed();
        if (code == ServerErrors.deviceInactive && local != null) {
          return _serverRetired(local, reason);
        }
        return finish.castFailure();
      case Retryable() || Blocked() || NeedsRebind():
        return finish.castFailure();
    }
  }

  Future<AuthOutcome<T>> _serverRetired<T>(
      LocalAccount account, String reason) async {
    final status = AccountStatus(AccountState.serverInactive,
        '$reason It was replaced (recovery code or key upgrade) or unbound.');
    accounts.setStatus(account.alias, status);
    return NeedsRebind(status.message, account: account);
  }

  /// Maps a failed signature. `keyInvalidated`, `keyNotFound` and any
  /// unexpected error are double-checked with `getKeyInfo(checkValidity:
  /// true)` before telling the user to re-bind.
  Future<AuthOutcome<T>> _signingFailure<T>(BiometricError? code, String? raw,
      String alias, LocalAccount? account) async {
    final guidance = guidanceFor(code);
    final expected = guidance.isTransient ||
        code == BiometricError.lockedOutPermanent ||
        code == BiometricError.securityUpdateRequired;
    if (expected) return _pluginFailure(code, raw);
    final health = await probeKey(api, alias: alias);
    if (health.status == KeyHealthStatus.unavailable) {
      if (account != null) {
        accounts.setStatus(
            account.alias,
            AccountStatus(AccountState.unknown, health.summary,
                health: health));
      }
      return Retryable(_keyReadUnavailable);
    }
    final keyGone = code == BiometricError.keyInvalidated ||
        code == BiometricError.keyNotFound ||
        !health.isHealthy;
    if (!keyGone) return _pluginFailure(code, raw);
    final status = AccountStatus(
      health.status == KeyHealthStatus.missing
          ? AccountState.keyMissing
          : AccountState.keyInvalidated,
      '${guidance.title}: ${guidance.message}',
      health: health,
    );
    if (account != null) accounts.setStatus(account.alias, status);
    return NeedsRebind(status.message, account: account, health: health);
  }

  /// After `lockedOutPermanent` on Android: unlock biometrics with the
  /// device credential through `simplePrompt`, then sign again.
  Future<AuthOutcome<void>> unlockWithDeviceCredential() async {
    final result = await api.simplePrompt(
      promptMessage: 'Unlock biometrics',
      config: SimplePromptConfig(
        subtitle: 'Too many failed attempts',
        description: 'Enter your device PIN, pattern or password. Then sign '
            'in again.',
        cancelButtonText: 'Cancel',
        allowDeviceCredentials: true,
      ),
    );
    if (result.success == true) return const Success<void>(null);
    return _pluginFailure(result.code, result.error);
  }

  /// Ends a session on the server.
  Future<void> logout(SessionRecord session) async {
    await _call(ApiRoutes.logout, {'token': session.token});
  }

  // ---------------------------------------------------------------------
  // Devices

  /// The server's record of [account]'s key.
  Future<AuthOutcome<DeviceKeyRecord>> fetchDeviceRecord(
      LocalAccount account) async {
    final response = await _call(ApiRoutes.deviceStatus, {
      'userId': account.userId,
      'deviceKeyId': account.deviceKeyId,
    });
    if (response is! Success<Map<String, dynamic>>) {
      return response.castFailure();
    }
    return Success(DeviceKeyRecord.fromJson(
        response.value['device'] as Map<String, dynamic>));
  }

  /// Unbinds [account]'s key on the server with a signed request, then
  /// deletes the key and the local account.
  ///
  /// If the key cannot sign any more ([NeedsRebind]), use [forgetLocally].
  Future<AuthOutcome<void>> removeFromDevice(LocalAccount account) async {
    final begin = await _call(ApiRoutes.unbindBegin, {
      'userId': account.userId,
      'deviceKeyId': account.deviceKeyId,
    });
    if (begin is! Success<Map<String, dynamic>>) {
      if (begin is Rejected<Map<String, dynamic>> &&
          begin.code == ServerErrors.deviceInactive) {
        // The server already stopped accepting it: just clean up.
        await forgetLocally(account);
        return const Success<void>(null);
      }
      return begin.castFailure();
    }
    final c = begin.value;
    final challengeId = c['challengeId'] as String;
    final payload = signedChallengePayload(
      purpose: Purposes.unbind,
      rp: c['rp'] as String,
      userId: account.userId,
      challengeId: challengeId,
      nonceBase64: c['nonce'] as String,
    );
    final result = await api.createSignatureFromBytes(
      payload: payload,
      keyAlias: account.alias,
      promptMessage: 'Remove ${account.username} from this device',
      config: CreateSignatureConfig(
        promptSubtitle: 'Passwordless Login',
        promptDescription: 'Signs a one-time request asking the server to '
            'stop accepting this device.',
        cancelButtonText: 'Keep',
        allowDeviceCredentials: account.allowDeviceCredentials,
      ),
    );
    final signature = result.signature;
    if (result.code != BiometricError.success || signature == null) {
      return _signingFailure(result.code, result.error, account.alias, account);
    }
    final finish = await _call(ApiRoutes.unbindFinish, {
      'userId': account.userId,
      'deviceKeyId': account.deviceKeyId,
      'challengeId': challengeId,
      'signature': signature,
    });
    if (finish is! Success<Map<String, dynamic>>) return finish.castFailure();
    await forgetLocally(account);
    return const Success<void>(null);
  }

  /// Deletes [account]'s key and local record without telling the server
  /// (its record stays, orphaned).
  Future<void> forgetLocally(LocalAccount account) async {
    await api.deleteKeys(keyAlias: account.alias);
    await accounts.remove(account.alias);
  }

  /// Deletes every key of this app (`deleteAllKeys`) and all local
  /// accounts. The server's records remain and show up as orphaned.
  /// Returns false on incomplete deletion, retaining local records for retry.
  Future<bool> wipeDevice() async {
    try {
      if (!await api.deleteAllKeys()) return false;
    } on PlatformException {
      return false;
    }
    await accounts.clearAll();
    return true;
  }

  // ---------------------------------------------------------------------
  // Helpers

  Future<AuthOutcome<Map<String, dynamic>>> _call(
      String route, Map<String, dynamic> body) async {
    final Map<String, dynamic> response;
    try {
      response = await transport.call(route, body);
    } on TransportException catch (e) {
      return Retryable(null, rawMessage: e.message);
    }
    if (response['ok'] == true) return Success(response);
    final report = response['report'];
    return Rejected(
      response['reason'] as String? ?? 'Rejected by the server.',
      code: response['error'] as String?,
      report: report is Map<String, dynamic>
          ? AttestationReport.fromJson(report)
          : null,
      checks: _checks(response['checks']),
    );
  }

  static List<AttestationCheck> _checks(Object? json) => [
        if (json is List)
          for (final c in json)
            AttestationCheck.fromJson(c as Map<String, dynamic>),
      ];

  // A key lookup can fail before any network request. Retry the lookup
  // without discarding a pending registration or asking for a new key.
  static final _keyReadUnavailable = ErrorGuidance(
    code: BiometricError.notAvailable,
    title: 'Key information unavailable',
    message: 'The device could not read the key. Try again.',
    action: RecoveryAction.retryLater,
    isTransient: true,
    emittedOn: guidanceFor(BiometricError.notAvailable).emittedOn,
  );

  static AuthOutcome<T> _pluginFailure<T>(BiometricError? code, String? raw) {
    final guidance = guidanceFor(code);
    if (code == BiometricError.notAvailable) {
      // Trying again fails every time if, for example, Face ID was denied.
      // The device check says what is wrong.
      return Blocked(guidance, rawMessage: raw);
    }
    switch (guidance.action) {
      case RecoveryAction.retry || RecoveryAction.retryLater:
        return Retryable(guidance, rawMessage: raw);
      case RecoveryAction.recreateKey:
        return NeedsRebind(guidance.message);
      case RecoveryAction.none ||
            RecoveryAction.enrollBiometrics ||
            RecoveryAction.setDeviceLock ||
            RecoveryAction.useDeviceCredential ||
            RecoveryAction.updateOs ||
            RecoveryAction.chooseDifferentAlias ||
            RecoveryAction.fixInput ||
            RecoveryAction.unsupportedOnDevice:
        return Blocked(guidance, rawMessage: raw);
    }
  }
}

class _NewKey {
  const _NewKey(this.publicKey, this.chain, this.authenticationType);

  final String publicKey;
  final List<Uint8List> chain;
  final AuthenticationType? authenticationType;
}
