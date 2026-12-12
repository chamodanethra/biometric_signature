import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/server.dart';

import 'dart:convert';

import '../models/key_binding.dart';
import '../models/sealed_item.dart';
import 'in_transit_tamper.dart';

/// A device's vault key as the provisioning server recorded it.
class RegisteredDevice {
  /// Creates a record.
  const RegisteredDevice({
    required this.deviceId,
    required this.platform,
    required this.keyType,
    required this.isHybridMode,
    required this.publicKey,
    required this.decryptingPublicKey,
    required this.scheme,
    required this.generation,
    required this.registeredAt,
  });

  /// Restores a record from [toJson].
  factory RegisteredDevice.fromJson(Map<String, dynamic> json) =>
      RegisteredDevice(
        deviceId: json['deviceId'] as String,
        platform: DevicePlatform.fromName(json['platform'] as String?),
        keyType: json['keyType'] as String? ?? '',
        isHybridMode: json['isHybridMode'] as bool? ?? false,
        publicKey: json['publicKey'] as String?,
        decryptingPublicKey: json['decryptingPublicKey'] as String?,
        scheme: EncryptionScheme.fromJson(
            (json['scheme'] as Map).cast<String, dynamic>()),
        generation: json['generation'] as int? ?? 1,
        registeredAt: DateTime.parse(json['registeredAt'] as String),
      );

  /// Device id.
  final String deviceId;

  /// Platform the device reported.
  final DevicePlatform platform;

  /// The name of the signing key's `KeyType`, e.g. `ecdsaP256`.
  final String keyType;

  /// A separate decryption key (Android hybrid mode, or X-Wing).
  final bool isHybridMode;

  /// Signing public key (base64 SPKI).
  final String? publicKey;

  /// The separate decryption key, if there is one (base64 SPKI).
  final String? decryptingPublicKey;

  /// The scheme the server seals with, resolved at registration.
  final EncryptionScheme scheme;

  /// 1 for the first key, +1 for each re-provisioning.
  final int generation;

  /// Registration time.
  final DateTime registeredAt;

  /// Fingerprint of the key the server seals to.
  String get keyFingerprint => schemeKeyFingerprint(scheme) ?? '';

  /// JSON form.
  Map<String, dynamic> toJson() => {
        'deviceId': deviceId,
        'platform': platform.name,
        'keyType': keyType,
        'isHybridMode': isHybridMode,
        'publicKey': publicKey,
        'decryptingPublicKey': decryptingPublicKey,
        'scheme': scheme.toJson(),
        'generation': generation,
        'registeredAt': registeredAt.toUtc().toIso8601String(),
      };
}

/// A secret the server provisions to devices.
///
/// The demo server keeps the plaintext so it can seal it again for a new
/// key. A real one would keep it in a KMS / HSM and log every seal.
class ServerSecret {
  /// Creates a secret.
  const ServerSecret({
    required this.id,
    required this.title,
    required this.value,
    required this.createdAt,
  });

  /// Restores a secret from [toJson].
  factory ServerSecret.fromJson(Map<String, dynamic> json) => ServerSecret(
        id: json['id'] as String,
        title: json['title'] as String,
        value: json['value'] as String,
        createdAt: DateTime.parse(json['createdAt'] as String),
      );

  /// Identifier.
  final String id;

  /// Title.
  final String title;

  /// Plaintext (server side only).
  final String value;

  /// When it was added.
  final DateTime createdAt;

  /// JSON form.
  Map<String, dynamic> toJson() => {
        'id': id,
        'title': title,
        'value': value,
        'createdAt': createdAt.toUtc().toIso8601String(),
      };
}

/// The in-process "provisioning server".
///
/// - `/vault/register/challenge` issues a single-use nonce for the next
///   X-Wing registration of this device.
/// - `/vault/register` records a device's vault public key and resolves the
///   encryption scheme from the platform and key (never from a UI toggle).
///   An X-Wing decryption key must come with the signing key's signature
///   binding the two (see `vaultKeyBindingStatement`), and a device that
///   registered one is never moved back to a classical scheme.
/// - `/vault/sync` seals every server secret to that scheme and returns
///   ciphertext only.
///
/// Demo code: registration is not authenticated. A real server must bind
/// the key to an authenticated account (for example with the attested
/// device binding shown in the passwordless_login example), use TLS, and
/// store secrets in a KMS / HSM.
class ProvisioningServer with Observable {
  /// Creates the server and registers nothing yet; call [start].
  ProvisioningServer({
    required this.transport,
    required this.store,
    InTransitTamper? tamper,
    Clock? clock,
  })  : clock = clock ?? Clock(),
        tamper = tamper ?? InTransitTamper(),
        audit = AuditLog(store: store, clock: clock);

  /// Challenge route.
  static const String challengeRoute = '/vault/register/challenge';

  /// Registration route.
  static const String registerRoute = '/vault/register';

  /// Delivery route.
  static const String syncRoute = '/vault/sync';

  static const String _devicesKey = 'devices';
  static const String _secretsKey = 'secrets';

  /// The "network".
  final MockTransport transport;

  /// Persistence (`server.` prefix in the app).
  final KeyValueStore store;

  /// Simulated attacker between server and device.
  final InTransitTamper tamper;

  /// Time source.
  final Clock clock;

  /// Server audit log.
  final AuditLog audit;

  bool _started = false;
  bool _registering = false;
  late final ChallengeStore _challenges = ChallengeStore(clock: clock);

  /// Loads state, seeds the demo secrets and registers the routes.
  Future<void> start() async {
    if (_started) return;
    _started = true;
    await audit.load();
    await _seedIfEmpty();
    transport.register(challengeRoute, _challenge);
    transport.register(registerRoute, _register);
    transport.register(syncRoute, tamper.wrap(_sync));
  }

  /// Registered devices.
  Future<List<RegisteredDevice>> devices() async =>
      (await _loadDevices()).values.toList();

  /// Secrets the server provisions.
  Future<List<ServerSecret>> secrets() async {
    final list = await store.readList(_secretsKey) ?? const <dynamic>[];
    return [
      for (final e in list)
        ServerSecret.fromJson((e as Map).cast<String, dynamic>()),
    ];
  }

  /// Adds a secret; devices receive it on their next sync.
  Future<void> addSecret(String title, String value) async {
    final list = await secrets();
    list.add(ServerSecret(
      id: toHex(secureRandomBytes(6)),
      title: title,
      value: value,
      createdAt: clock.now(),
    ));
    await store.write(_secretsKey, [for (final s in list) s.toJson()]);
    await audit.record('operator', 'secret.added',
        detail: '"$title" (${value.length} chars). Devices get it on their '
            'next sync.');
    notifyListeners();
  }

  /// Forgets every device, the audit log and the secrets, then re-seeds.
  Future<void> reset() async {
    _challenges.clear();
    await store.clear();
    await audit.clear();
    await _seedIfEmpty();
    notifyListeners();
  }

  Future<void> _seedIfEmpty() async {
    if (await store.read(_secretsKey) != null) return;
    final now = clock.now();
    String group() => toHex(secureRandomBytes(2));
    final codes = [
      for (var i = 0; i < 16; i++) '${group()}-${group()}-${group()}',
    ];
    final seeded = [
      ServerSecret(
        id: 'wifi',
        title: 'Office Wi-Fi password',
        value: 'violet-harbor-42-lantern',
        createdAt: now,
      ),
      ServerSecret(
        id: 'api-token',
        title: 'Staging API token',
        value: 'demo_token_${toHex(secureRandomBytes(16))}',
        createdAt: now,
      ),
      ServerSecret(
        id: 'recovery-codes',
        title: 'Account recovery codes',
        value: codes.join('\n'),
        createdAt: now,
      ),
    ];
    await store.write(_secretsKey, [for (final s in seeded) s.toJson()]);
    await audit.record('server', 'secrets.seeded',
        detail: '${seeded.length} demo secrets. The server holds their '
            'plaintext; devices only ever receive ciphertext.');
  }

  Future<Map<String, RegisteredDevice>> _loadDevices() async {
    final map = await store.readMap(_devicesKey) ?? const <String, dynamic>{};
    return {
      for (final e in map.entries)
        e.key:
            RegisteredDevice.fromJson((e.value as Map).cast<String, dynamic>()),
    };
  }

  Future<void> _saveDevices(Map<String, RegisteredDevice> devices) =>
      store.write(_devicesKey, {
        for (final e in devices.entries) e.key: e.value.toJson(),
      });

  Map<String, dynamic> _reject(String error, String reason) =>
      {'ok': false, 'error': error, 'reason': reason};

  Future<Map<String, dynamic>> _challenge(Map<String, dynamic> body) async {
    final deviceId = body['deviceId'];
    if (deviceId is! String || deviceId.isEmpty) {
      return _reject('bad_request', 'deviceId is required.');
    }
    final previous = (await _loadDevices())[deviceId];
    final generation = (previous?.generation ?? 0) + 1;
    final challenge = _challenges.issue(
      purpose: registerRoute,
      boundTo: jsonEncode([deviceId, generation]),
    );
    return {'ok': true, ...challenge.toJson(), 'generation': generation};
  }

  Future<Map<String, dynamic>> _register(Map<String, dynamic> body) async {
    // This demo stores all devices together. Only one registration may
    // read, check the generation and write the map at a time. A real
    // service needs an atomic update in its datastore.
    if (_registering) {
      return _reject('busy', 'Another registration is in progress. Retry.');
    }
    _registering = true;
    try {
      return await _applyRegistration(body);
    } finally {
      _registering = false;
    }
  }

  Future<Map<String, dynamic>> _applyRegistration(
      Map<String, dynamic> body) async {
    final deviceId = body['deviceId'];
    if (deviceId is! String || deviceId.isEmpty) {
      return _reject('bad_request', 'deviceId is required.');
    }
    final platform = DevicePlatform.fromName(body['platform'] as String?);
    final scheme = EncryptionTarget.resolve(
      platform: platform,
      keyType: body['keyType'] as String?,
      publicKey: body['publicKey'] as String?,
      decryptingPublicKey: body['decryptingPublicKey'] as String?,
      decryptionAlgorithm: body['decryptionAlgorithm'] as String?,
      isHybridMode: body['isHybridMode'] as bool?,
      hpkeInfo: vaultHpkeInfo,
    );
    if (scheme is UnsupportedScheme) {
      await audit.record(deviceId, 'vault.register.rejected',
          detail: '${platform.label}: ${scheme.reason}',
          severity: AuditSeverity.warning);
      return _reject('unsupported_key', scheme.reason);
    }
    final xWing = scheme is HpkeXWingScheme;
    if (xWing != (body['decryptionAlgorithm'] == 'xWing') ||
        (xWing && body['isHybridMode'] != true) ||
        (!xWing &&
            (body['challengeId'] != null ||
                body['keyBindingSignature'] != null ||
                body['keyChoice'] == 'xWing'))) {
      return _reject(
          'unsupported_key', 'The registration fields disagree about X-Wing.');
    }
    final devices = await _loadDevices();
    final previous = devices[deviceId];
    final generation = (previous?.generation ?? 0) + 1;
    // No way back from post-quantum: whoever can alter a registration must
    // not be able to talk the server into a scheme a quantum computer
    // breaks, for secrets it has so far only sent protected against one.
    if (previous?.scheme is HpkeXWingScheme && scheme is! HpkeXWingScheme) {
      const reason = 'This device registered a post-quantum (X-Wing) vault '
          'key. The server does not go back to classical encryption for '
          'it; register an X-Wing key, or have an operator reset the device.';
      await audit.record(deviceId, 'vault.register.rejected',
          detail: 'Downgrade from ${previous!.scheme.label} to '
              '${scheme.label} refused.',
          severity: AuditSeverity.warning);
      return _reject('downgrade_refused', reason);
    }
    if (scheme is HpkeXWingScheme) {
      final problem = _checkKeyBinding(deviceId, generation, body);
      if (problem != null) {
        await audit.record(deviceId, 'vault.register.rejected',
            detail: 'X-Wing key binding: $problem',
            severity: AuditSeverity.warning);
        return _reject('unbound_key', problem);
      }
    }
    final device = RegisteredDevice(
      deviceId: deviceId,
      platform: platform,
      keyType: body['keyType'] as String? ?? '',
      isHybridMode: body['isHybridMode'] as bool? ?? false,
      publicKey: body['publicKey'] as String?,
      decryptingPublicKey: body['decryptingPublicKey'] as String?,
      scheme: scheme,
      generation: generation,
      registeredAt: clock.now(),
    );
    devices[deviceId] = device;
    await _saveDevices(devices);
    final fingerprint = shortFingerprint(device.keyFingerprint);
    await audit.record(
      deviceId,
      previous == null ? 'vault.registered' : 'vault.reprovisioned',
      detail: previous == null
          ? '${platform.label}, ${scheme.label}, key $fingerprint'
          : 'Generation ${device.generation}: ${scheme.label}, key '
              '$fingerprint replaces ${shortFingerprint(previous.keyFingerprint)}. '
              'Anything sealed to the old key stays unreadable.',
      severity: AuditSeverity.success,
    );
    notifyListeners();
    return {
      'ok': true,
      'generation': device.generation,
      'keyFingerprint': device.keyFingerprint,
      'scheme': scheme.toJson(),
      'schemeLabel': scheme.label,
      'schemeDescription': scheme.description,
    };
  }

  /// Why the X-Wing key in [body] isn't vouched for by the signing key in
  /// the same registration, or `null` if it is.
  String? _checkKeyBinding(
      String deviceId, int generation, Map<String, dynamic> body) {
    final id = body['challengeId'];
    if (id is! String) return 'An X-Wing registration requires a challenge.';
    final result = _challenges.consume(
      id,
      purpose: registerRoute,
      boundTo: jsonEncode([deviceId, generation]),
    );
    if (result is! ChallengeOk) return result.reason;
    final publicKey = body['publicKey'] as String?;
    final statement = vaultKeyBindingStatementFor(
      deviceId: deviceId,
      challenge: (
        id: id,
        nonce: result.challenge.base64Value,
        generation: generation
      ),
      publicKey: publicKey,
      decryptingPublicKey: body['decryptingPublicKey'] as String?,
    );
    final signature = body['keyBindingSignature'];
    if (statement == null || signature is! String) {
      return 'An X-Wing decryption key must be registered with '
          'keyBindingSignature: the signing key\'s signature over the '
          'key-binding statement.';
    }
    final VerifyOutcome outcome;
    try {
      outcome = verifySignatureWithKey(
        ParsedPublicKey.parse(publicKey!),
        message: utf8.encode(statement),
        signature: base64.decode(signature),
      );
    } on FormatException {
      return 'keyBindingSignature is not base64.';
    }
    return outcome.isValid
        ? null
        : 'The signing key did not sign for this decryption key '
            '(${outcome.message}).';
  }

  Future<Map<String, dynamic>> _sync(Map<String, dynamic> body) async {
    final deviceId = body['deviceId'];
    if (deviceId is! String) {
      return _reject('bad_request', 'deviceId is required.');
    }
    final device = (await _loadDevices())[deviceId];
    if (device == null) {
      await audit.record(deviceId, 'vault.sync.rejected',
          detail: 'Unknown device.', severity: AuditSeverity.warning);
      return _reject('not_registered', 'This device is not registered.');
    }
    if (body['generation'] != device.generation) {
      return _reject('stale_generation',
          'This device has a different registration generation.');
    }
    if (body['keyFingerprint'] != device.keyFingerprint) {
      await audit.record(deviceId, 'vault.sync.rejected',
          detail: 'Device presented a different key than the registered '
              '${shortFingerprint(device.keyFingerprint)}.',
          severity: AuditSeverity.warning);
      return _reject(
          'key_mismatch',
          'The server has a different vault key registered for this device. '
              'Register again.');
    }
    final items = [
      for (final secret in await secrets())
        SealedItem.seal(
          id: 'server-${secret.id}',
          title: secret.title,
          origin: ItemOrigin.server,
          scheme: device.scheme,
          plaintext: secret.value,
          createdAt: secret.createdAt,
        ),
    ];
    final formats = [
      for (final format in SealFormat.values)
        if (items.any((i) => i.format == format))
          '${items.where((i) => i.format == format).length} ${format.name}',
    ];
    await audit.record(deviceId, 'secrets.sealed',
        detail: '${items.length} items with ${device.scheme.label} '
            '(${formats.join(', ')}) to key '
            '${shortFingerprint(device.keyFingerprint)}.',
        severity: AuditSeverity.success);
    return {
      'ok': true,
      'generation': device.generation,
      'items': [for (final i in items) i.toJson()],
    };
  }
}
