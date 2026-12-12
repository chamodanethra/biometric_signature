import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/server.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart' show PlatformException;

import '../models/key_binding.dart';
import '../models/sealed_item.dart';
import '../models/vault_key_record.dart';
import '../services.dart';
import 'provisioning_client.dart';
import 'reveal_service.dart';
import 'sharing.dart';
import 'vault_key_manager.dart';
import 'vault_repository.dart';

/// Which top-level screen to show.
enum VaultPhase {
  /// Starting up.
  loading,

  /// No registered vault key: show setup.
  setup,

  /// A vault key is registered: show the vault.
  ready,
}

/// The registered vault key's state on this device.
enum VaultKeyState {
  /// Present and valid.
  healthy,

  /// The platform reports an invalid key, for example after enrollment.
  invalidated,

  /// Gone (deleted, or not restored with a backup).
  missing,

  /// A different key than the registered one is under the alias.
  replaced,

  /// The current build or key metadata cannot confirm the registered key.
  unavailable,

  /// An older Apple RSA key needs an authenticated use to cache its SPKI.
  legacyRsa,
}

/// Whether an item can still be opened.
enum ItemAccess {
  /// Sealed to the current, healthy key.
  readable,

  /// The key cannot be verified right now. Keep the sealed item.
  unavailable,

  /// A server item that cannot be opened now; the server can seal a fresh
  /// copy after re-provisioning (and a sync).
  awaitingReseal,

  /// A device note or shared item sealed to a key that can never be used
  /// again. Nothing can decrypt it: it is crypto-shredded.
  lost,
}

/// Result of [VaultController.provision] and friends.
sealed class ProvisionOutcome {
  const ProvisionOutcome();
}

/// Key created (or reused), registered and synced.
final class Provisioned extends ProvisionOutcome {
  /// Creates the outcome.
  const Provisioned({
    required this.scheme,
    required this.generation,
    required this.itemsReceived,
    this.syncError,
  });

  /// The scheme the server seals with.
  final EncryptionScheme scheme;

  /// Registration count at the server.
  final int generation;

  /// Server items received.
  final int itemsReceived;

  /// Why the first sync failed, if it did (registration still succeeded).
  final String? syncError;
}

/// `createKeys` (or reading the existing key) failed.
final class KeyCreationFailed extends ProvisionOutcome {
  /// Creates the outcome.
  const KeyCreationFailed(this.code, this.message);

  /// Plugin error code; `keyAlreadyExists` means a key is already there.
  final BiometricError code;

  /// Plugin message.
  final String? message;
}

/// The key exists on the device, but its signing key did not sign the
/// statement binding the X-Wing key to it (the prompt was cancelled or
/// failed), so no registration was submitted.
final class KeyBindingFailed extends ProvisionOutcome {
  /// Creates the outcome.
  const KeyBindingFailed(this.code, this.message);

  /// Plugin error code of the signature.
  final BiometricError code;

  /// Plugin message.
  final String? message;
}

/// The key exists on the device but the server did not register it.
final class RegistrationFailed extends ProvisionOutcome {
  /// Creates the outcome.
  const RegistrationFailed(this.message, {required this.rejected});

  /// What went wrong.
  final String message;

  /// `true` if the server refused the key; `false` for a network failure
  /// (retrying is safe: the key is re-read with `getKeyInfo`).
  final bool rejected;
}

/// Result of [VaultController.syncServerItems].
class SyncOutcome {
  /// Creates the outcome.
  const SyncOutcome(this.received, [this.error]);

  /// Items received.
  final int received;

  /// Why it failed.
  final String? error;

  /// Whether it succeeded.
  bool get ok => error == null;
}

/// App state and use cases: setup, provisioning, sealing, revealing,
/// re-provisioning, sharing and reset.
class VaultController extends ChangeNotifier {
  /// Creates the controller. Call [start] once.
  VaultController(this.services)
      : keys = VaultKeyManager(api: services.api, platform: services.platform),
        reveals = RevealService(services.api) {
    services.repository.addListener(notifyListeners);
  }

  /// Wiring.
  final AppServices services;

  /// The vault key.
  final VaultKeyManager keys;

  /// The cryptographic gate.
  final RevealService reveals;

  VaultPhase _phase = VaultPhase.loading;
  VaultKeyState _keyState = VaultKeyState.healthy;
  bool _existingKeyOnDevice = false;
  bool _titlesUnlocked = false;
  String? _busy;
  bool _disposed = false;

  /// Device storage.
  VaultRepository get repo => services.repository;

  /// This platform.
  DevicePlatform get platform => services.platform;

  /// What the plugin can do here.
  PlatformCapabilities get capabilities => PlatformCapabilities.of(platform);

  /// Which screen to show.
  VaultPhase get phase => _phase;

  /// The vault key's state.
  VaultKeyState get keyState => _keyState;

  /// Whether a key already exists under the `vault` alias (e.g. the iOS
  /// keychain kept it across a reinstall).
  bool get existingKeyOnDevice => _existingKeyOnDevice;

  /// The registered key.
  VaultKeyRecord? get record => repo.keyRecord;

  /// A description of the running operation, or `null`.
  String? get busy => _busy;

  /// Whether item titles may be shown (the UI gate).
  bool get titlesVisible => !repo.hideTitles || _titlesUnlocked;

  /// A label identifying this vault to people you share with.
  String get senderLabel => '${platform.label} vault ${repo.deviceId}';

  /// Starts the server, loads storage and reconciles with the key.
  Future<void> start() async {
    await services.start();
    await reconcile();
  }

  /// Compares the stored registration with `getKeyInfo(checkValidity:
  /// true)`. Keys can outlive app data (the iOS keychain survives an
  /// uninstall) and app data can outlive keys (Android Auto Backup restores
  /// preferences but never keystore keys).
  Future<void> reconcile() async {
    if (!capabilities.supportsDecrypt) {
      _phase = VaultPhase.setup;
      _notify();
      return;
    }
    _phase = record == null ? VaultPhase.setup : VaultPhase.ready;
    await refreshKeyHealth();
  }

  /// Retry just the key check, keeping the current stores and registration.
  Future<void> retryKeyCheck() async {
    if (_busy != null) return;
    _setBusy('Checking the vault key…');
    try {
      await reconcile();
    } finally {
      _setBusy(null);
    }
  }

  /// Re-checks the key and updates [keyState].
  Future<KeyHealth> refreshKeyHealth() async {
    try {
      final health = await keys.probe();
      // A failed read cannot establish whether the alias is occupied.
      if (health.status != KeyHealthStatus.unavailable) {
        _existingKeyOnDevice = health.info.exists == true;
      }
      final record = repo.keyRecord;
      _keyState = record == null
          ? switch (health.status) {
              KeyHealthStatus.missing => VaultKeyState.missing,
              KeyHealthStatus.invalidated => VaultKeyState.invalidated,
              KeyHealthStatus.healthy => VaultKeyState.healthy,
              KeyHealthStatus.unavailable => VaultKeyState.unavailable,
            }
          : await _stateFor(health, record);
      return health;
    } on PlatformException {
      // The capability check can also be temporarily unavailable.
      _keyState = VaultKeyState.unavailable;
      return KeyHealth(
          status: KeyHealthStatus.unavailable,
          info: KeyInfo(),
          alias: VaultKeyManager.alias);
    } finally {
      _notify();
    }
  }

  // A valid signing key alone says nothing about the second key. Check
  // the algorithm and both halves even if the platform reports isValid.
  bool _complete(KeyInfo info, EncryptionScheme scheme) {
    final xWing = scheme is HpkeXWingScheme;
    final hybrid =
        xWing || (scheme is EciesScheme && platform == DevicePlatform.android);
    return scheme is! UnsupportedScheme &&
        info.exists == true &&
        info.requiresAuthentication == true &&
        info.publicKey != null &&
        info.isHybridMode == hybrid &&
        (info.decryptingPublicKey != null) == hybrid &&
        info.decryptionAlgorithm ==
            (xWing ? DecryptionAlgorithm.xWing : DecryptionAlgorithm.classical);
  }

  Future<VaultKeyState> _stateFor(
      KeyHealth health, VaultKeyRecord record) async {
    if (health.status == KeyHealthStatus.unavailable ||
        (record.scheme is HpkeXWingScheme && !await keys.isXWingSupported())) {
      // An inaccessible store or missing provider cannot establish key loss.
      return VaultKeyState.unavailable;
    }
    if (health.status == KeyHealthStatus.missing) return VaultKeyState.missing;
    final info = health.info;
    // A damaged X-Wing pair withholds its public keys. An explicit negative
    // validity result still permits recovery when this build supports X-Wing.
    if (record.scheme is HpkeXWingScheme &&
        info.exists == true &&
        info.isValid == false &&
        info.decryptionAlgorithm == DecryptionAlgorithm.xWing) {
      return VaultKeyState.invalidated;
    }
    if (platform.isApple &&
        record.scheme is RsaOaepScheme &&
        info.keyType == KeyType.rsa2048 &&
        info.publicKey == null &&
        info.isValid == true &&
        info.isHybridMode == false &&
        info.requiresAuthentication == true &&
        info.decryptionAlgorithm == DecryptionAlgorithm.classical) {
      return VaultKeyState.legacyRsa;
    }
    final scheme = keys.resolveScheme(VaultKeyManager.materialFromInfo(info));
    if (!_complete(info, scheme) ||
        info.isHybridMode != record.isHybridMode ||
        (scheme is HpkeXWingScheme) != (record.scheme is HpkeXWingScheme) ||
        info.isValid == null) {
      return VaultKeyState.unavailable;
    }
    if (info.isValid == false) return VaultKeyState.invalidated;
    if (schemeKeyFingerprint(scheme) != record.encryptionKeyFingerprint) {
      return VaultKeyState.replaced;
    }
    return info.publicKey == record.publicKey &&
            canonicalJson(scheme.toJson()) ==
                canonicalJson(record.scheme.toJson())
        ? VaultKeyState.healthy
        : VaultKeyState.unavailable;
  }

  /// `biometricAuthAvailable` + `isDeviceLockSet`.
  Future<Preflight> preflight() => keys.preflight();

  /// Creates the vault key, registers it and fetches the server's items.
  Future<ProvisionOutcome> provision({
    required VaultKeyChoice choice,
    required bool useDeviceCredentials,
  }) async {
    _setBusy('Creating the vault key…');
    try {
      final created = await keys.create(
        choice: choice,
        useDeviceCredentials: useDeviceCredentials,
      );
      if (created.code != BiometricError.success) {
        final code = created.code ?? BiometricError.unknown;
        if (code == BiometricError.keyAlreadyExists) {
          _existingKeyOnDevice = true;
        }
        return KeyCreationFailed(code, created.error);
      }
      _existingKeyOnDevice = true;
      return await _register(
        VaultKeyManager.materialFromCreation(created),
        choice: choice,
        useDeviceCredentials: useDeviceCredentials,
      );
    } on PlatformException catch (e) {
      return KeyCreationFailed(BiometricError.notAvailable, e.message);
    } finally {
      _setBusy(null);
    }
  }

  /// Registers the key already under the alias (after `keyAlreadyExists`,
  /// or to retry a failed registration). Reads it with `getKeyInfo`.
  ///
  /// Use [useDeviceCredentials] only if an older key lacks policy metadata.
  Future<ProvisionOutcome> registerExistingKey({
    required bool useDeviceCredentials,
  }) async {
    _setBusy('Reading the existing key…');
    try {
      final health = await refreshKeyHealth();
      switch (health.status) {
        case KeyHealthStatus.unavailable:
          return KeyCreationFailed(BiometricError.notAvailable, health.summary);
        case KeyHealthStatus.missing:
          return const KeyCreationFailed(BiometricError.keyNotFound,
              'There is no vault key on this device.');
        case KeyHealthStatus.invalidated:
          return const KeyCreationFailed(
              BiometricError.keyInvalidated,
              'The vault key is incomplete or invalid. Check key status '
              'before replacing it.');
        case KeyHealthStatus.healthy:
          break;
      }
      final material = VaultKeyManager.materialFromInfo(health.info);
      return await _register(
        material,
        health: health,
        choice: VaultKeyChoice.fromKey(
          keyType: material.keyType,
          decryptionAlgorithm: material.decryptionAlgorithm,
        ),
        useDeviceCredentials: useDeviceCredentials,
      );
    } on PlatformException catch (e) {
      return KeyCreationFailed(BiometricError.notAvailable, e.message);
    } finally {
      _setBusy(null);
    }
  }

  /// Deletes the key under the alias and provisions a new one.
  Future<ProvisionOutcome> replaceExistingKey({
    required VaultKeyChoice choice,
    required bool useDeviceCredentials,
  }) async {
    if (record?.scheme is HpkeXWingScheme && choice != VaultKeyChoice.xWing) {
      return const RegistrationFailed(
          'A post-quantum vault cannot switch back to a classical key.',
          rejected: true);
    }
    _setBusy('Checking key support…');
    try {
      if (choice == VaultKeyChoice.xWing && !await keys.isXWingSupported()) {
        return const KeyCreationFailed(BiometricError.notSupported,
            'This build cannot create an X-Wing key. The existing key was kept.');
      }
      _setBusy('Deleting the existing key…');
      if (!await keys.delete()) {
        return const KeyCreationFailed(
            BiometricError.unknown, 'Could not delete the existing key.');
      }
      _existingKeyOnDevice = false;
      if (record != null) _keyState = VaultKeyState.missing;
    } on PlatformException catch (e) {
      return KeyCreationFailed(BiometricError.notAvailable, e.message);
    } finally {
      _setBusy(null);
    }
    return provision(
        choice: choice, useDeviceCredentials: useDeviceCredentials);
  }

  /// After invalidation (or loss): deletes the old key, creates a new one
  /// with the same settings, registers it and lets the server re-seal its
  /// secrets. Device notes sealed to the old key stay lost.
  ///
  /// With another [choice] this is also how a vault moves to a different
  /// key type, for example from a classical key to X-Wing. There is no way
  /// to carry items over: nothing but the old key can open them, and
  /// opening each one to seal it again would put every secret through app
  /// memory. The server's copies are simply sealed again for the new key.
  Future<ProvisionOutcome> reprovision({VaultKeyChoice? choice}) async {
    final record = repo.keyRecord;
    final outcome = await replaceExistingKey(
      choice: choice ?? record?.choice ?? VaultKeyChoice.ec,
      useDeviceCredentials: record?.useDeviceCredentials ?? false,
    );
    // If creation or registration failed, report what is on the device
    // now: nothing (missing) or an unregistered new key (replaced).
    if (outcome is! Provisioned) await reconcile();
    return outcome;
  }

  Future<ProvisionOutcome> _register(
    KeyMaterial material, {
    KeyHealth? health,
    required VaultKeyChoice choice,
    required bool useDeviceCredentials,
  }) async {
    final scheme = keys.resolveScheme(material);
    final checked = health ?? await refreshKeyHealth();
    if (checked.status == KeyHealthStatus.unavailable) {
      return KeyCreationFailed(BiometricError.notAvailable, checked.summary);
    }
    final current = checked.info;
    if (!_complete(current, scheme) ||
        current.isValid != true ||
        current.publicKey != material.publicKey ||
        current.decryptingPublicKey != material.decryptingPublicKey ||
        current.isHybridMode != material.isHybridMode ||
        current.decryptionAlgorithm?.name != material.decryptionAlgorithm ||
        (choice == VaultKeyChoice.xWing) != (scheme is HpkeXWingScheme) ||
        (scheme is HpkeXWingScheme && !await keys.isXWingSupported())) {
      return const KeyCreationFailed(BiometricError.notSupported,
          'Cannot confirm an authenticated vault key with the selected decryption algorithm.');
    }
    final allowCredentials =
        current.allowsDeviceCredentials ?? useDeviceCredentials;
    // An X-Wing key is a second key the server has no other reason to
    // believe belongs to this device: the signing key vouches for it.
    String? keyBindingSignature;
    VaultKeyChallenge? challenge;
    if (scheme is HpkeXWingScheme) {
      _setBusy('Requesting a registration challenge…');
      try {
        challenge = await services.client.requestKeyChallenge(repo.deviceId);
      } on TransportException catch (e) {
        return RegistrationFailed(e.message, rejected: false);
      } on FormatException catch (e) {
        return RegistrationFailed(e.message, rejected: true);
      }
      if (challenge.generation <= (record?.generation ?? 0)) {
        return const RegistrationFailed(
            'The server proposed a stale registration generation.',
            rejected: true);
      }
      _setBusy('Binding the X-Wing key to the signing key…');
      final statement = vaultKeyBindingStatementFor(
        deviceId: repo.deviceId,
        challenge: challenge,
        publicKey: material.publicKey,
        decryptingPublicKey: material.decryptingPublicKey,
      );
      if (statement == null) {
        return const KeyBindingFailed(BiometricError.unknown,
            'getKeyInfo returned no usable public keys to bind.');
      }
      final signed = await keys.signKeyBinding(
        statement,
        allowDeviceCredentials: allowCredentials,
      );
      final signature = signed.signature;
      if (signed.code != BiometricError.success || signature == null) {
        return KeyBindingFailed(
            signed.code ?? BiometricError.unknown, signed.error);
      }
      keyBindingSignature = signature;
    }
    _setBusy('Registering with the provisioning server…');
    final RegisterResponse response;
    try {
      response = await services.client.register(
        deviceId: repo.deviceId,
        platform: platform,
        choice: choice,
        key: material,
        challengeId: challenge?.id,
        keyBindingSignature: keyBindingSignature,
      );
    } on TransportException catch (e) {
      return RegistrationFailed(e.message, rejected: false);
    }
    final Registered registered;
    switch (response) {
      case RegistrationRejected(:final reason):
        return RegistrationFailed(reason, rejected: true);
      case final Registered r:
        registered = r;
    }
    final mine = schemeKeyFingerprint(scheme);
    if (challenge != null && registered.generation != challenge.generation) {
      return const RegistrationFailed(
          'The server reported a different registration generation.',
          rejected: true);
    }
    if (registered.keyFingerprint != mine) {
      return RegistrationFailed(
        'The server registered key '
        '${shortFingerprint(registered.keyFingerprint)}, but this device '
        'holds ${shortFingerprint(mine ?? '')}. Registration must be '
        'authenticated end to end.',
        rejected: true,
      );
    }
    await repo.saveKeyRecord(VaultKeyRecord(
      deviceId: repo.deviceId,
      platform: platform,
      choice: choice,
      useDeviceCredentials: allowCredentials,
      keyType: material.keyType ?? '',
      isHybridMode: material.isHybridMode ?? false,
      publicKey: material.publicKey,
      decryptingPublicKey: material.decryptingPublicKey,
      scheme: scheme,
      generation: registered.generation,
      registeredAt: DateTime.now().toUtc(),
    ));
    _keyState = VaultKeyState.healthy;
    _existingKeyOnDevice = true;
    _titlesUnlocked = false;
    _phase = VaultPhase.ready;
    _notify();
    _setBusy('Receiving sealed secrets…');
    final sync = await syncServerItems();
    return Provisioned(
      scheme: scheme,
      generation: registered.generation,
      itemsReceived: sync.received,
      syncError: sync.error,
    );
  }

  /// Fetches the server's secrets, freshly sealed to the registered key,
  /// replacing older server copies only if the registration is still live.
  Future<SyncOutcome> syncServerItems() async {
    final record = repo.keyRecord;
    if (record == null) return const SyncOutcome(0, 'Set up the vault first.');
    bool current() =>
        identical(repo.keyRecord, record) &&
        repo.deviceId == record.deviceId &&
        _keyState == VaultKeyState.healthy;
    const unavailable = SyncOutcome(0,
        'Cannot confirm the registered vault key. Existing items were kept.');
    try {
      await refreshKeyHealth();
      if (!current()) return unavailable;
      final items = await services.client.sync(
        deviceId: record.deviceId,
        generation: record.generation,
        keyFingerprint: record.encryptionKeyFingerprint,
      );
      // Enrollment, key rotation or a reset can happen during the request.
      await refreshKeyHealth();
      if (!current()) return unavailable;
      await repo.replaceServerItems(items);
      return SyncOutcome(items.length);
    } on PlatformException {
      return unavailable;
    } on TransportException catch (e) {
      return SyncOutcome(0, e.message);
    } on SyncRejected catch (e) {
      return SyncOutcome(0, e.reason);
    } on FormatException catch (e) {
      return SyncOutcome(0, 'Malformed delivery: ${e.message}');
    }
  }

  /// Silently verify the registered key before sealing with its public half.
  Future<SealedItem> addNote({
    required String title,
    required String body,
  }) async {
    final record = repo.keyRecord;
    if (_busy != null) throw StateError('Please wait for setup to finish.');
    await refreshKeyHealth();
    if (record == null ||
        record != repo.keyRecord ||
        _busy != null ||
        _keyState != VaultKeyState.healthy) {
      throw StateError(
          'The vault key could not be confirmed. Check key status before saving.');
    }
    final trimmed = title.trim();
    final item = SealedItem.seal(
      id: 'note-${toHex(secureRandomBytes(6))}',
      title: trimmed.isEmpty ? 'Untitled note' : trimmed,
      origin: ItemOrigin.device,
      scheme: record.scheme,
      plaintext: body,
      createdAt: DateTime.now().toUtc(),
    );
    await repo.add(item);
    return item;
  }

  /// Decrypts [item] with the plugin (prompts). Updates [keyState] when the
  /// key turns out to be invalidated or missing.
  Future<RevealOutcome> reveal(
    SealedItem item, {
    PayloadFormat format = PayloadFormat.base64,
  }) async {
    final outcome = await reveals.reveal(
      item,
      format: format,
      allowDeviceCredentials: record?.useDeviceCredentials ?? false,
      promptTitle: titlesVisible ? item.title : null,
    );
    if (outcome is RevealFailed &&
        outcome.health?.status == KeyHealthStatus.unavailable) {
      _keyState = VaultKeyState.unavailable;
      _notify();
    } else if ((outcome is Revealed && _keyState == VaultKeyState.legacyRsa) ||
        (outcome is RevealFailed && outcome.keyUnusable)) {
      await reconcile();
    }
    return outcome;
  }

  /// Whether [item] can still be opened.
  ItemAccess accessFor(SealedItem item) {
    final record = repo.keyRecord;
    final sealedToCurrent =
        record != null && item.recipientKey == record.encryptionKeyFingerprint;
    if (sealedToCurrent &&
        (_keyState == VaultKeyState.healthy ||
            _keyState == VaultKeyState.legacyRsa)) {
      return ItemAccess.readable;
    }
    if (sealedToCurrent && _keyState == VaultKeyState.unavailable) {
      return ItemAccess.unavailable;
    }
    return item.origin == ItemOrigin.server
        ? ItemAccess.awaitingReseal
        : ItemAccess.lost;
  }

  /// Items that can never be opened again.
  List<SealedItem> get lostItems => [
        for (final i in repo.items)
          if (accessFor(i) == ItemAccess.lost) i,
      ];

  /// Deletes [lostItems]; returns how many.
  Future<int> deleteLostItems() =>
      repo.removeWhere((i) => accessFor(i) == ItemAccess.lost);

  /// Deletes one item.
  Future<void> deleteItem(String id) => repo.remove(id);

  /// Turns the "hide titles" UI gate on or off.
  Future<void> setHideTitles(bool value) async {
    if (value) _titlesUnlocked = false;
    await repo.setHideTitles(value);
  }

  /// Shows titles after a `simplePrompt`. A UI gate only: titles are stored
  /// unencrypted and nothing is decrypted here.
  Future<SimplePromptResult> unlockTitles() async {
    final result = await services.api.simplePrompt(
      promptMessage: 'Show vault item titles',
      config: SimplePromptConfig(
        subtitle: 'UI gate only: nothing is decrypted',
        description: 'Titles are stored unencrypted. This check only decides '
            'whether the app shows them.',
        cancelButtonText: 'Cancel',
        allowDeviceCredentials: record?.useDeviceCredentials ?? false,
        biometricStrength: BiometricStrength.strong,
      ),
    );
    if (result.success == true) {
      _titlesUnlocked = true;
      _notify();
    }
    return result;
  }

  /// Hides titles again (on app pause).
  void lockTitles() {
    if (!_titlesUnlocked) return;
    _titlesUnlocked = false;
    _notify();
  }

  /// This vault's shareable address (from `getKeyInfo` with
  /// `KeyFormat.pem`).
  Future<VaultAddress> myAddress() async {
    final record = repo.keyRecord;
    if (record == null) {
      throw const SharingException('Set up your vault first.');
    }
    await reconcile();
    if (_keyState != VaultKeyState.healthy || record != repo.keyRecord) {
      throw const SharingException(
          'Check the registered vault key before sharing its address.');
    }
    return buildVaultAddress(
      api: services.api,
      platform: platform,
      record: record,
      label: senderLabel,
    );
  }

  /// Stores a sealed item someone sent to this vault.
  Future<SealedItem> importShared(String text) async {
    final record = repo.keyRecord;
    if (record == null) {
      throw const SharingException('Set up your vault first.');
    }
    final item = parseSealedItem(text,
        myKeyFingerprint: record.encryptionKeyFingerprint);
    await repo.add(item);
    return item;
  }

  /// Clears demo data only once the plugin confirms all keys were deleted.
  /// A failed deletion may be partial. Keep both stores intact for retry.
  Future<bool> resetDemo() async {
    _titlesUnlocked = false;
    _keyState = VaultKeyState.unavailable;
    _setBusy('Resetting the demo…');
    try {
      try {
        if (!await services.api.deleteAllKeys()) return false;
      } on PlatformException {
        return false;
      }
      await services.resetStores();
      _keyState = VaultKeyState.healthy;
      _existingKeyOnDevice = false;
      _phase = VaultPhase.setup;
      return true;
    } finally {
      _setBusy(null);
    }
  }

  void _setBusy(String? label) {
    _busy = label;
    _notify();
  }

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    services.repository.removeListener(notifyListeners);
    super.dispose();
  }
}
