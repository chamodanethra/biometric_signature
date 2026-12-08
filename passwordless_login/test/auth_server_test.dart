import 'dart:convert';
import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature/biometric_signature_platform_interface.dart';
import 'package:examples_shared/attestation.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/server.dart';
import 'package:examples_shared/testing.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passwordless_login_example/client/auth_client.dart'
    show KeyOptions;
import 'package:passwordless_login_example/server/auth_server.dart';
import 'package:passwordless_login_example/server/models.dart';
import 'package:passwordless_login_example/server/policy.dart';

void main() {
  final original = BiometricSignaturePlatform.instance;
  late SoftwareBiometricPlatform fake;
  late BiometricSignature api;
  late ManualClock clock;
  late MockTransport transport;
  late InMemoryKeyValueStore store;
  late AuthServer server;

  AuthServer newServer({Set<String>? roots}) => AuthServer(
        store: store,
        transport: transport,
        clock: clock,
        trustedRootSpkiSha256: roots ?? {fake.syntheticRootSpkiSha256},
        verifyInIsolate: false,
      );

  setUp(() {
    fake = SoftwareBiometricPlatform(attestedPackageName: attestedPackageName);
    BiometricSignaturePlatform.instance = fake;
    api = BiometricSignature();
    clock = ManualClock(DateTime.utc(2026, 9, 27, 12));
    transport = MockTransport(latency: Duration.zero, clock: clock);
    store = InMemoryKeyValueStore();
    server = newServer();
  });

  tearDown(() => BiometricSignaturePlatform.instance = original);

  Future<Map<String, dynamic>> registerBegin(String username,
          {DevicePlatform platform = DevicePlatform.android}) =>
      transport.call(ApiRoutes.registerBegin,
          {'username': username, 'platform': platform.name});

  /// Creates a key of exactly [type], or, without one, what the app asks
  /// for by default: P-256, or RSA-2048 where that is all there is.
  Future<KeyCreationResult> createKey(String alias, Uint8List? challenge,
          {KeyType? type}) =>
      api.createKeys(
        keyAlias: alias,
        config: CreateKeysConfig(
          keyTypes: type == null ? const KeyOptions().keyTypes : [type],
          enforceBiometric: true,
          failIfExists: true,
          attestationChallenge: challenge,
        ),
      );

  Map<String, dynamic> finishBody(
    String username,
    String alias,
    String challengeId,
    String publicKey,
    List<Uint8List>? chain, {
    DevicePlatform platform = DevicePlatform.android,
  }) =>
      {
        'username': username,
        'challengeId': challengeId,
        'alias': alias,
        'platform': platform.name,
        'publicKey': publicKey,
        'attestationChain':
            chain == null ? null : [for (final c in chain) base64.encode(c)],
        'authenticationType': 'biometric',
        'allowDeviceCredentials': false,
        'invalidateOnEnrollment': true,
      };

  /// Registers [username] under alias `acct_<username>`.
  Future<Map<String, dynamic>> register(String username,
      {DevicePlatform platform = DevicePlatform.android, KeyType? type}) async {
    fake.simulatedPlatform = platform;
    final begin = await registerBegin(username, platform: platform);
    expect(begin['ok'], isTrue, reason: '$begin');
    final alias = 'acct_$username';
    final key = await createKey(
      alias,
      platform == DevicePlatform.android
          ? base64.decode(begin['challenge'] as String)
          : null,
      type: type,
    );
    expect(key.code, BiometricError.success);
    return transport.call(
      ApiRoutes.registerFinish,
      finishBody(username, alias, begin['challengeId'] as String,
          key.publicKey!, key.attestationCertificateChain,
          platform: platform),
    );
  }

  /// Runs a login for [username]. The overrides simulate attacks.
  Future<Map<String, dynamic>> login(
    String username, {
    String? signWithAlias,
    String? presentUserId,
    String? presentDeviceKeyId,
    Duration waitBeforeFinish = Duration.zero,
  }) async {
    final begin =
        await transport.call(ApiRoutes.loginBegin, {'username': username});
    expect(begin['ok'], isTrue, reason: '$begin');
    final payload = signedChallengePayload(
      purpose: Purposes.login,
      rp: begin['rp'] as String,
      userId: begin['userId'] as String,
      challengeId: begin['challengeId'] as String,
      nonceBase64: begin['nonce'] as String,
    );
    final device = (begin['devices'] as List).first as Map<String, dynamic>;
    final signed = await api.createSignatureFromBytes(
      payload: payload,
      keyAlias: signWithAlias ?? device['alias'] as String,
    );
    expect(signed.code, BiometricError.success);
    clock.advance(waitBeforeFinish);
    return transport.call(ApiRoutes.loginFinish, {
      'userId': presentUserId ?? begin['userId'],
      'deviceKeyId': presentDeviceKeyId ?? device['deviceKeyId'],
      'challengeId': begin['challengeId'],
      'signature': signed.signature,
      'authenticationType': signed.authenticationType?.name,
    });
  }

  /// Replaces the key of the registration [reg] (under `acct_<username>`)
  /// with a new [type] key under `acct_<username>2`. The overrides simulate
  /// attacks.
  Future<Map<String, dynamic>> rotate(
    String username,
    Map<String, dynamic> reg, {
    required KeyType type,
    String? signWithAlias,
    String? proveWithAlias,
    String? presentPublicKey,
  }) async {
    final ids = {'userId': reg['userId'], 'deviceKeyId': reg['deviceKeyId']};
    final begin = await transport
        .call(ApiRoutes.rotateBegin, {...ids, 'platform': 'android'});
    expect(begin['ok'], isTrue, reason: '$begin');
    final alias = 'acct_${username}2';
    final key = await createKey(
        alias, base64.decode(begin['challenge'] as String),
        type: type);
    expect(key.code, BiometricError.success);
    final payload = signedChallengePayload(
      purpose: Purposes.rotate,
      rp: begin['rp'] as String,
      userId: reg['userId'] as String,
      challengeId: begin['challengeId'] as String,
      nonceBase64: begin['nonce'] as String,
      deviceKeyId: reg['deviceKeyId'] as String,
      newKeyFingerprint: ParsedPublicKey.parse(key.publicKey!).fingerprint,
    );
    final authorised = await api.createSignatureFromBytes(
        payload: payload, keyAlias: signWithAlias ?? 'acct_$username');
    final proof = await api.createSignatureFromBytes(
        payload: payload, keyAlias: proveWithAlias ?? alias);
    return transport.call(ApiRoutes.rotateFinish, {
      ...finishBody(username, alias, begin['challengeId'] as String,
          presentPublicKey ?? key.publicKey!, key.attestationCertificateChain),
      ...ids,
      'signature': authorised.signature,
      'newKeySignature': proof.signature,
    });
  }

  /// Signs in with the key a rotation replaced.
  Future<Map<String, dynamic>> loginWithOldKey(
          String username, Map<String, dynamic> reg) =>
      login(username,
          signWithAlias: 'acct_$username',
          presentDeviceKeyId: reg['deviceKeyId'] as String);

  group('registration', () {
    test('verifies the attestation and stores a TEE-tier key', () async {
      final r = await register('alice');
      expect(r['ok'], isTrue, reason: '$r');
      expect(r['trustTier'], TrustTier.tee.name);
      final report =
          AttestationReport.fromJson(r['report'] as Map<String, dynamic>);
      expect(report.passed, isTrue, reason: report.failures.join('\n'));
      expect(report.check(AttestationCheckIds.revocation)?.status,
          CheckStatus.warn);
      final code = r['recoveryCode'] as String;
      expect(code, matches(RegExp(r'^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$')));

      final device = server.deviceKey(r['deviceKeyId'] as String)!;
      expect(device.algorithm, SignatureAlgorithm.ecdsaSha256);
      expect(device.alias, 'acct_alice');
      expect(device.isActive, isTrue);
      // Only a salted hash of the recovery code is stored.
      final user = server.user(r['userId'] as String)!;
      expect(jsonEncode(user.toJson()), isNot(contains(code)));
      expect(user.recoveryCodeHash, hashRecoveryCode(user.recoverySalt, code));
    });

    test('rejects a chain made for a different challenge', () async {
      final begin = await registerBegin('alice');
      final key = await createKey('acct_alice', secureRandomBytes(32));
      final r = await transport.call(
        ApiRoutes.registerFinish,
        finishBody('alice', 'acct_alice', begin['challengeId'] as String,
            key.publicKey!, key.attestationCertificateChain),
      );
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.attestationFailed);
      final report =
          AttestationReport.fromJson(r['report'] as Map<String, dynamic>);
      expect(report.check(AttestationCheckIds.challenge)?.status,
          CheckStatus.fail);
      expect(server.users, isEmpty);
    });

    test('rejects a challenge bound to another username', () async {
      final begin = await registerBegin('alice');
      final key = await createKey(
          'acct_mallory', base64.decode(begin['challenge'] as String));
      final r = await transport.call(
        ApiRoutes.registerFinish,
        finishBody('mallory', 'acct_mallory', begin['challengeId'] as String,
            key.publicKey!, key.attestationCertificateChain),
      );
      expect(r['error'], ServerErrors.challenge);
      expect(r['reason'], contains('different subject'));
    });

    test('rejects a chain that does not end at a trusted root', () async {
      server = newServer(roots: const {}); // e.g. Google roots only
      final r = await register('alice');
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.attestationFailed);
      final report =
          AttestationReport.fromJson(r['report'] as Map<String, dynamic>);
      expect(report.check(AttestationCheckIds.chainRoot)?.status,
          CheckStatus.fail);
    });

    test('rejects a key attested for another app package', () async {
      fake.attestedPackageName = 'com.evil.clone';
      final r = await register('alice');
      expect(r['error'], ServerErrors.attestationFailed);
      final report =
          AttestationReport.fromJson(r['report'] as Map<String, dynamic>);
      expect(report.check(AttestationCheckIds.application)?.status,
          CheckStatus.fail);
    });

    test('rejects a public key that is already registered', () async {
      await register('alice');
      final begin = await registerBegin('bob');
      final alice = await api.getKeyInfo(keyAlias: 'acct_alice');
      final r = await transport.call(
        ApiRoutes.registerFinish,
        finishBody('bob', 'acct_alice', begin['challengeId'] as String,
            alice.publicKey!, null),
      );
      expect(r['ok'], isFalse);
      // Attestation is required and missing, or the key is reused: either
      // way it is refused.
      expect(r['error'],
          anyOf(ServerErrors.keyReused, ServerErrors.attestationRequired));
    });

    test('policy rejects non-Android devices while attestation is required',
        () async {
      final begin = await registerBegin('alice', platform: DevicePlatform.ios);
      expect(begin['ok'], isFalse);
      expect(begin['error'], ServerErrors.attestationRequired);
      expect(begin['reason'], contains('Require attestation'));

      // A client lying about its platform still has to send a chain.
      fake.simulatedPlatform = DevicePlatform.ios;
      final androidBegin = await registerBegin('alice');
      final key = await createKey('acct_alice', null);
      final r = await transport.call(
        ApiRoutes.registerFinish,
        finishBody('alice', 'acct_alice', androidBegin['challengeId'] as String,
            key.publicKey!, null),
      );
      expect(r['error'], ServerErrors.attestationRequired);
      expect(server.users, isEmpty);
    });

    test('allows unattested devices when attestation is optional', () async {
      await server
          .updatePolicy(server.policy.copyWith(requireAttestation: false));
      final r = await register('alice', platform: DevicePlatform.ios);
      expect(r['ok'], isTrue, reason: '$r');
      expect(r['trustTier'], TrustTier.none.name);
      expect((await login('alice'))['ok'], isTrue);
    });

    test('a failed chain is "untrusted" when attestation is optional',
        () async {
      server = newServer(roots: const {});
      await server
          .updatePolicy(server.policy.copyWith(requireAttestation: false));
      final r = await register('alice');
      expect(r['ok'], isTrue, reason: '$r');
      expect(r['trustTier'], TrustTier.untrusted.name);
    });

    test('Windows registers an RSA key and signs with PKCS#1 v1.5', () async {
      await server
          .updatePolicy(server.policy.copyWith(requireAttestation: false));
      // Windows Hello has no P-256: the app's preference list names
      // RSA-2048 second, and that is what is created. Asked for P-256
      // alone, the plugin creates nothing instead of substituting RSA.
      fake.simulatedPlatform = DevicePlatform.windows;
      expect(
          (await createKey('acct_p256_only', null, type: KeyType.ecdsaP256))
              .code,
          BiometricError.notSupported);
      final r = await register('alice', platform: DevicePlatform.windows);
      expect(r['ok'], isTrue, reason: '$r');
      final device = server.deviceKey(r['deviceKeyId'] as String)!;
      expect(device.algorithm, SignatureAlgorithm.rsaPkcs1Sha256);
      expect(fake.keyFor('acct_alice')!.keyType, KeyType.rsa2048);
      expect((await login('alice'))['ok'], isTrue);
    });

    test(
        'a failed upload can be retried with the same challenge until it '
        'succeeds; then the challenge is spent', () async {
      final begin = await registerBegin('carol');
      final challengeId = begin['challengeId'] as String;
      final key = await createKey(
          'acct_carol', base64.decode(begin['challenge'] as String));

      transport.failNext(ApiRoutes.registerFinish);
      await expectLater(
        transport.call(
          ApiRoutes.registerFinish,
          finishBody('carol', 'acct_carol', challengeId, key.publicKey!,
              key.attestationCertificateChain),
        ),
        throwsA(isA<TransportException>()),
      );
      expect(
          server.challenges
              .peek(challengeId, purpose: Purposes.register, boundTo: 'carol'),
          isA<ChallengeOk>());

      // The client reads the key and chain back from the device.
      final info = await api.getKeyInfo(keyAlias: 'acct_carol');
      clock.advance(const Duration(minutes: 3)); // still within the TTL
      final r = await transport.call(
        ApiRoutes.registerFinish,
        finishBody('carol', 'acct_carol', challengeId, info.publicKey!,
            info.attestationCertificateChain),
      );
      expect(r['ok'], isTrue, reason: '$r');
      expect(
          server.challenges
              .peek(challengeId, purpose: Purposes.register, boundTo: 'carol'),
          isA<ChallengeAlreadyUsed>());

      final replay = await transport.replayLast(ApiRoutes.registerFinish);
      expect(replay['ok'], isFalse);
      expect(replay['reason'], contains('already used'));
    });

    test('an upload after the challenge TTL is rejected', () async {
      final begin = await registerBegin('carol');
      final key = await createKey(
          'acct_carol', base64.decode(begin['challenge'] as String));
      clock.advance(server.policy.registrationChallengeTtl);
      final r = await transport.call(
        ApiRoutes.registerFinish,
        finishBody('carol', 'acct_carol', begin['challengeId'] as String,
            key.publicKey!, key.attestationCertificateChain),
      );
      expect(r['reason'], contains('expired'));
    });
  });

  group('login', () {
    test('accepts a signature over the server-rebuilt payload', () async {
      final reg = await register('alice');
      final r = await login('alice');
      expect(r['ok'], isTrue, reason: '$r');
      final session =
          SessionRecord.fromJson(r['session'] as Map<String, dynamic>);
      expect(session.userId, reg['userId']);
      expect(session.trustTier, TrustTier.tee);
      final checks = [
        for (final c in r['checks'] as List)
          AttestationCheck.fromJson(c as Map<String, dynamic>),
      ];
      expect(checks.where((c) => c.status == CheckStatus.fail), isEmpty);
      final device = server.deviceKey(reg['deviceKeyId'] as String)!;
      expect(device.loginCount, 1);
      expect(device.lastAuthenticationType, 'biometric');
      expect(
        server.audit.entries.last.detail,
        contains('client-reported'),
      );
    });

    test('a replayed login is rejected: the nonce was consumed', () async {
      await register('alice');
      expect((await login('alice'))['ok'], isTrue);
      final replay = await transport.replayLast(ApiRoutes.loginFinish);
      expect(replay['ok'], isFalse);
      expect(replay['error'], ServerErrors.challenge);
      expect(replay['reason'], contains('already used'));
    });

    test('an expired nonce is rejected', () async {
      await register('alice');
      final r = await login('alice',
          waitBeforeFinish:
              server.policy.loginNonceTtl + const Duration(seconds: 1));
      expect(r['ok'], isFalse);
      expect(r['reason'], contains('expired'));
    });

    test('the clock-jump fault expires the next nonce', () async {
      await register('alice');
      server.jumpClockBeforeNext(
          ApiRoutes.loginFinish, const Duration(minutes: 5));
      final r = await login('alice');
      expect(r['reason'], contains('expired'));
      expect(clock.skew, const Duration(minutes: 5));
      expect((await login('alice'))['ok'], isTrue);
    });

    test('a nonce issued to one user is rejected for another', () async {
      await register('alice');
      final bob = await register('bob');
      // Alice's nonce, presented as Bob with Bob's key.
      final r = await login('alice',
          signWithAlias: 'acct_bob',
          presentUserId: bob['userId'] as String,
          presentDeviceKeyId: bob['deviceKeyId'] as String);
      expect(r['ok'], isFalse);
      expect(r['reason'], contains('different subject'));
    });

    test('a signature by another key is rejected', () async {
      await register('alice');
      await register('bob');
      final r = await login('alice', signWithAlias: 'acct_bob');
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.badSignature);
    });

    test('a signature tampered with in transit is rejected', () async {
      await register('alice');
      transport.tamper(ApiRoutes.loginFinish, 'signature', (v) {
        final bytes = base64.decode(v! as String);
        bytes[bytes.length - 1] ^= 0x01;
        return base64.encode(bytes);
      });
      final r = await login('alice');
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.badSignature);
    });

    test('a login signature cannot be used to unbind the device', () async {
      final reg = await register('alice');
      final begin =
          await transport.call(ApiRoutes.loginBegin, {'username': 'alice'});
      final r = await transport.call(ApiRoutes.unbindFinish, {
        'userId': reg['userId'],
        'deviceKeyId': reg['deviceKeyId'],
        'challengeId': begin['challengeId'],
        'signature': 'AAAA',
      });
      expect(r['ok'], isFalse);
      expect(r['reason'], contains('not "unbind"'));
      expect(server.deviceKey(reg['deviceKeyId'] as String)!.isActive, isTrue);
    });
  });

  group('recovery and unbinding', () {
    test('the recovery code binds a new key and retires the old one', () async {
      final reg = await register('alice');
      final code = reg['recoveryCode'] as String;

      final wrong = await transport.call(ApiRoutes.recoveryBegin, {
        'username': 'alice',
        'recoveryCode': 'AAAA-BBBB-CCCC',
        'platform': 'android'
      });
      expect(wrong['error'], ServerErrors.badRecoveryCode);

      final begin = await transport.call(ApiRoutes.recoveryBegin, {
        'username': 'alice',
        'recoveryCode': code.toLowerCase(), // normalized by the server
        'platform': 'android',
      });
      expect(begin['ok'], isTrue, reason: '$begin');
      final key = await createKey(
          'acct_alice2', base64.decode(begin['challenge'] as String));
      final r = await transport.call(ApiRoutes.recoveryFinish, {
        ...finishBody('alice', 'acct_alice2', begin['challengeId'] as String,
            key.publicKey!, key.attestationCertificateChain),
        'recoveryCode': code,
      });
      expect(r['ok'], isTrue, reason: '$r');
      expect(r['userId'], reg['userId']);
      expect(r['superseded'], [reg['deviceKeyId']]);
      expect(r['recoveryCode'], isNot(code));
      final old = server.deviceKey(reg['deviceKeyId'] as String)!;
      expect(old.status, DeviceKeyStatus.superseded);
      expect(old.supersededBy, r['deviceKeyId']);

      // The old key can no longer sign in; the new one can.
      final stale = await login('alice',
          signWithAlias: 'acct_alice',
          presentDeviceKeyId: reg['deviceKeyId'] as String);
      expect(stale['error'], ServerErrors.deviceInactive);
      expect((await login('alice'))['ok'], isTrue);

      // The old code is spent.
      final again = await transport.call(ApiRoutes.recoveryBegin,
          {'username': 'alice', 'recoveryCode': code, 'platform': 'android'});
      expect(again['error'], ServerErrors.badRecoveryCode);
    });

    test('a signed unbind retires the key', () async {
      final reg = await register('alice');
      final begin = await transport.call(ApiRoutes.unbindBegin,
          {'userId': reg['userId'], 'deviceKeyId': reg['deviceKeyId']});
      final payload = signedChallengePayload(
        purpose: Purposes.unbind,
        rp: begin['rp'] as String,
        userId: reg['userId'] as String,
        challengeId: begin['challengeId'] as String,
        nonceBase64: begin['nonce'] as String,
      );
      final signed = await api.createSignatureFromBytes(
          payload: payload, keyAlias: 'acct_alice');
      final r = await transport.call(ApiRoutes.unbindFinish, {
        'userId': reg['userId'],
        'deviceKeyId': reg['deviceKeyId'],
        'challengeId': begin['challengeId'],
        'signature': signed.signature,
      });
      expect(r['ok'], isTrue, reason: '$r');
      expect(server.deviceKey(reg['deviceKeyId'] as String)!.status,
          DeviceKeyStatus.unbound);
      final next =
          await transport.call(ApiRoutes.loginBegin, {'username': 'alice'});
      expect(next['error'], ServerErrors.deviceInactive);
    });
  });

  group('algorithm policy', () {
    test('every key type the plugin signs with registers and signs in',
        () async {
      const algorithms = {
        KeyType.rsa2048: SignatureAlgorithm.rsaPkcs1Sha256,
        KeyType.ecdsaP256: SignatureAlgorithm.ecdsaSha256,
        KeyType.rsa3072: SignatureAlgorithm.rsaPkcs1Sha256,
        KeyType.ecdsaP384: SignatureAlgorithm.ecdsaSha384,
        KeyType.mlDsa65: SignatureAlgorithm.mlDsa65,
        KeyType.mlDsa87: SignatureAlgorithm.mlDsa87,
      };
      for (final type in KeyType.values) {
        final username = 'user-${type.name.toLowerCase()}';
        final r = await register(username, type: type);
        expect(r['ok'], isTrue, reason: '${type.name}: $r');
        expect(r['trustTier'], TrustTier.tee.name);
        expect(server.deviceKey(r['deviceKeyId'] as String)!.algorithm,
            algorithms[type]);
        expect((await login(username))['ok'], isTrue, reason: type.name);
      }
    });

    test('a key whose algorithm is not allowed cannot be registered', () async {
      await server.updatePolicy(server.policy.copyWith(allowedAlgorithms: {
        SignatureAlgorithm.ecdsaSha384,
        SignatureAlgorithm.mlDsa65,
      }));
      final r = await register('alice');
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.badKey);
      expect(r['reason'], contains('does not accept SHA256withECDSA'));
      expect(r['reason'], contains('SHA384withECDSA, ML-DSA-65'));
      expect(server.users, isEmpty);

      expect((await register('bob', type: KeyType.ecdsaP384))['ok'], isTrue);
    });

    test('minimumRsaBits is enforced', () async {
      await server.updatePolicy(server.policy.copyWith(minimumRsaBits: 3072));
      final small = await register('alice', type: KeyType.rsa2048);
      expect(small['ok'], isFalse);
      expect(small['error'], ServerErrors.badKey);
      expect(small['reason'], contains('at least 3072 bits, not RSA 2048'));
      expect(server.users, isEmpty);

      final large = await register('bob', type: KeyType.rsa3072);
      expect(large['ok'], isTrue, reason: '$large');
      expect((await login('bob'))['ok'], isTrue);
    });

    test(
        'sign-in with an algorithm that was switched off asks for a key '
        'upgrade, and the old key can still authorise one', () async {
      final reg = await register('alice');
      expect((await login('alice'))['ok'], isTrue);

      await server.updatePolicy(server.policy.copyWith(
          allowedAlgorithms: {...server.policy.allowedAlgorithms}
            ..remove(SignatureAlgorithm.ecdsaSha256)));
      final refused = await login('alice');
      expect(refused['ok'], isFalse);
      expect(refused['error'], ServerErrors.upgradeRequired);
      expect(refused['reason'], contains('does not accept SHA256withECDSA'));
      expect(refused['reason'], contains('Upgrade'));
      // The key is not retired: it is the one way to upgrade without the
      // recovery code.
      expect(server.deviceKey(reg['deviceKeyId'] as String)!.isActive, isTrue);

      final r = await rotate('alice', reg, type: KeyType.mlDsa65);
      expect(r['ok'], isTrue, reason: '$r');
      expect((await login('alice'))['ok'], isTrue);
    });

    test('raising minimumRsaBits asks RSA-2048 devices for a key upgrade',
        () async {
      await register('alice', type: KeyType.rsa2048);
      await server.updatePolicy(server.policy.copyWith(minimumRsaBits: 3072));
      final refused = await login('alice');
      expect(refused['error'], ServerErrors.upgradeRequired);
      expect(refused['reason'], contains('at least 3072 bits'));
    });

    test('the device status lists what the policy accepts', () async {
      final reg = await register('alice');
      await server.updatePolicy(server.policy.copyWith(
        allowedAlgorithms: {SignatureAlgorithm.mlDsa87},
        minimumRsaBits: 3072,
      ));
      final status = await transport.call(ApiRoutes.deviceStatus,
          {'userId': reg['userId'], 'deviceKeyId': reg['deviceKeyId']});
      expect(status['ok'], isTrue);
      expect(status['allowedAlgorithms'], ['mlDsa87']);
      expect(status['minimumRsaBits'], 3072);
    });

    test('the policy survives a JSON round trip', () {
      final policy = const ServerPolicy().copyWith(
        allowedAlgorithms: {
          SignatureAlgorithm.ecdsaSha384,
          SignatureAlgorithm.mlDsa87,
        },
        minimumRsaBits: 3072,
      );
      final json =
          jsonDecode(jsonEncode(policy.toJson())) as Map<String, dynamic>;
      expect(json['allowedAlgorithms'], ['ecdsaSha384', 'mlDsa87']);
      expect(json['minimumRsaBits'], 3072);
      final restored = ServerPolicy.fromJson(json);
      expect(restored.allowedAlgorithms, policy.allowedAlgorithms);
      expect(restored.minimumRsaBits, 3072);
      expect(restored.toJson(), policy.toJson());
      expect(restored.describe(),
          contains('algorithms=SHA384withECDSA+ML-DSA-87, minRsaBits=3072'));
    });

    test('a policy stored before the algorithm fields loads with the defaults',
        () async {
      await store.write('policy', {
        'requireAttestation': false,
        'allowedSecurityLevels': ['strongBox'],
        'expectedPackage': null,
        'requireLockedBootloader': true,
        'registrationChallengeTtlSeconds': 600,
        'loginNonceTtlSeconds': 30,
        'sessionTtlSeconds': 900,
      });
      final restarted = newServer();
      await restarted.load();
      final policy = restarted.policy;
      expect(policy.requireAttestation, isFalse);
      expect(policy.allowedSecurityLevels, {SecurityLevel.strongBox});
      expect(policy.loginNonceTtl, const Duration(seconds: 30));
      expect(policy.allowedAlgorithms, {
        SignatureAlgorithm.rsaPkcs1Sha256,
        SignatureAlgorithm.ecdsaSha256,
        SignatureAlgorithm.ecdsaSha384,
        SignatureAlgorithm.mlDsa65,
        SignatureAlgorithm.mlDsa87,
      });
      expect(policy.minimumRsaBits, 2048);
    });

    test('keyStrengthRank orders the key types', () async {
      const ranks = {
        KeyType.rsa2048: 1,
        KeyType.ecdsaP256: 2,
        KeyType.rsa3072: 2,
        KeyType.ecdsaP384: 3,
        KeyType.mlDsa65: 4,
        KeyType.mlDsa87: 5,
      };
      for (final type in KeyType.values) {
        final key = await createKey('rank_${type.name.toLowerCase()}', null,
            type: type);
        expect(
            keyStrengthRank(ParsedPublicKey.parse(key.publicKey!)), ranks[type],
            reason: type.name);
      }
      int rsaRank(int bits) => keyStrengthRank(RsaPublicKeyInfo.fromComponents(
          (BigInt.one << (bits - 1)) + BigInt.one, BigInt.from(65537)));
      expect(rsaRank(1024), 1);
      expect(rsaRank(3071), 1);
      expect(rsaRank(3072), 2);
      expect(rsaRank(4096), 2);
      final ed25519 = ParsedPublicKey.fromSpki(DerEncoder.sequence([
        DerEncoder.sequence([DerEncoder.oid('1.3.101.112')]),
        DerEncoder.bitString(List.filled(32, 7)),
      ]));
      expect(ed25519, isA<UnsupportedPublicKey>());
      expect(keyStrengthRank(ed25519), 0);
    });
  });

  group('key rotation', () {
    const upgrades = {
      'P-256 → P-384': (KeyType.ecdsaP256, KeyType.ecdsaP384),
      'P-256 → ML-DSA-65': (KeyType.ecdsaP256, KeyType.mlDsa65),
      'ML-DSA-65 → ML-DSA-87': (KeyType.mlDsa65, KeyType.mlDsa87),
      'RSA-2048 → RSA-3072': (KeyType.rsa2048, KeyType.rsa3072),
    };
    for (final MapEntry(key: name, value: (from, to)) in upgrades.entries) {
      test('$name: the old key authorises the new one and is retired',
          () async {
        final reg = await register('alice', type: from);
        expect(reg['ok'], isTrue, reason: '$reg');
        final session = await login('alice');
        expect(session['ok'], isTrue, reason: '$session');
        expect(server.sessions, hasLength(1));

        final r = await rotate('alice', reg, type: to);
        expect(r['ok'], isTrue, reason: '$r');
        expect(r['userId'], reg['userId']);
        expect(r['superseded'], [reg['deviceKeyId']]);
        expect(r['trustTier'], TrustTier.tee.name);
        // Rotation leaves the recovery code alone.
        expect(r.containsKey('recoveryCode'), isFalse);
        final checks = [
          for (final c in r['checks'] as List)
            AttestationCheck.fromJson(c as Map<String, dynamic>),
        ];
        expect(checks.where((c) => c.status == CheckStatus.fail), isEmpty);
        expect(
            checks.map((c) => c.id), containsAll(['strength', 'possession']));

        final old = server.deviceKey(reg['deviceKeyId'] as String)!;
        expect(old.status, DeviceKeyStatus.superseded);
        expect(old.supersededBy, r['deviceKeyId']);
        final device = server.deviceKey(r['deviceKeyId'] as String)!;
        expect(device.isActive, isTrue);
        expect(device.alias, 'acct_alice2');
        expect(device.userId, reg['userId']);
        expect(keyStrengthRank(ParsedPublicKey.parse(device.publicKey)),
            greaterThan(keyStrengthRank(ParsedPublicKey.parse(old.publicKey))));
        // The old key's sessions went with it.
        expect(server.sessions, isEmpty);

        // The old key can no longer sign in; the new one can.
        final stale = await loginWithOldKey('alice', reg);
        expect(stale['error'], ServerErrors.deviceInactive);
        expect((await login('alice'))['ok'], isTrue);
      });
    }

    test('a key of the same strength is a plain re-enrollment', () async {
      final reg = await register('alice');
      final r = await rotate('alice', reg, type: KeyType.rsa3072);
      expect(r['ok'], isTrue, reason: '$r');
      expect((await login('alice'))['ok'], isTrue);
    });

    test('a downgrade is rejected and the old key stays', () async {
      final reg = await register('alice', type: KeyType.ecdsaP384);
      final r = await rotate('alice', reg, type: KeyType.ecdsaP256);
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.downgrade);
      expect(r['reason'],
          contains('EC P-256 key (strength rank 2) cannot replace'));
      expect(server.deviceKeys, hasLength(1));
      expect(server.deviceKey(reg['deviceKeyId'] as String)!.isActive, isTrue);
      expect((await login('alice'))['ok'], isTrue);
    });

    test('a new key whose algorithm is not allowed is rejected', () async {
      final reg = await register('alice');
      await server.updatePolicy(server.policy.copyWith(
          allowedAlgorithms: {...server.policy.allowedAlgorithms}
            ..remove(SignatureAlgorithm.ecdsaSha384)));
      final r = await rotate('alice', reg, type: KeyType.ecdsaP384);
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.badKey);
      expect(r['reason'], contains('does not accept SHA384withECDSA'));
      expect(server.deviceKeys, hasLength(1));
      expect((await login('alice'))['ok'], isTrue);
    });

    test('a new RSA key below minimumRsaBits is rejected', () async {
      final reg = await register('alice', type: KeyType.rsa2048);
      await server.updatePolicy(server.policy.copyWith(minimumRsaBits: 3072));
      final r = await rotate('alice', reg, type: KeyType.rsa2048);
      expect(r['error'], ServerErrors.badKey);
      expect(r['reason'], contains('at least 3072 bits'));
      expect(server.deviceKey(reg['deviceKeyId'] as String)!.isActive, isTrue);
    });

    test('a request the old key did not sign is rejected', () async {
      final reg = await register('alice');
      await register('bob');
      final r = await rotate('alice', reg,
          type: KeyType.ecdsaP384, signWithAlias: 'acct_bob');
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.badSignature);
      expect(server.deviceKeys, hasLength(2));
      expect(server.deviceKey(reg['deviceKeyId'] as String)!.isActive, isTrue);
      expect((await login('alice'))['ok'], isTrue);
    });

    test('the old key authorises one new key, not whichever is uploaded',
        () async {
      final reg = await register('alice');
      // An attacker swaps in their own public key in transit.
      final mallory = await createKey('acct_mallory', null);
      final r = await rotate('alice', reg,
          type: KeyType.ecdsaP384, presentPublicKey: mallory.publicKey);
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.badSignature);
      expect(server.deviceKeys, hasLength(1));
      expect(server.deviceKey(reg['deviceKeyId'] as String)!.isActive, isTrue);
    });

    test(
        'without proof of possession of the new key the old key stays '
        'active, and the nonce is spent', () async {
      final reg = await register('alice');
      // The second signature is made by the old key instead of the new one.
      final r = await rotate('alice', reg,
          type: KeyType.ecdsaP384, proveWithAlias: 'acct_alice');
      expect(r['ok'], isFalse);
      expect(r['error'], ServerErrors.badSignature);
      final checks = [
        for (final c in r['checks'] as List)
          AttestationCheck.fromJson(c as Map<String, dynamic>),
      ];
      expect(checks.last.id, 'possession');
      expect(checks.last.status, CheckStatus.fail);
      // The old key's own signature had verified.
      expect(checks.firstWhere((c) => c.id == 'signature').status,
          CheckStatus.pass);
      expect(server.deviceKeys, hasLength(1));
      expect(server.deviceKey(reg['deviceKeyId'] as String)!.isActive, isTrue);

      // A failed attempt cannot be repeated with the same nonce.
      final replay = await transport.replayLast(ApiRoutes.rotateFinish);
      expect(replay['error'], ServerErrors.challenge);
      expect(replay['reason'], contains('already used'));
      expect((await login('alice'))['ok'], isTrue);
    });

    test('a replayed rotation is rejected: the nonce was consumed', () async {
      final reg = await register('alice');
      final r = await rotate('alice', reg, type: KeyType.ecdsaP384);
      expect(r['ok'], isTrue, reason: '$r');
      final replay = await transport.replayLast(ApiRoutes.rotateFinish);
      expect(replay['ok'], isFalse);
      expect(replay['error'], ServerErrors.challenge);
      expect(replay['reason'], contains('already used'));
      expect(server.deviceKeys, hasLength(2));
    });

    test('a rotation nonce is bound to the key it replaces', () async {
      final alice = await register('alice');
      final bob = await register('bob');
      final begin = await transport.call(ApiRoutes.rotateBegin, {
        'userId': alice['userId'],
        'deviceKeyId': alice['deviceKeyId'],
        'platform': 'android',
      });
      expect(begin['boundTo'], '${alice['userId']}/${alice['deviceKeyId']}');
      final r = await transport.call(ApiRoutes.rotateFinish, {
        'userId': bob['userId'],
        'deviceKeyId': bob['deviceKeyId'],
        'challengeId': begin['challengeId'],
        'signature': 'AAAA',
        'newKeySignature': 'AAAA',
      });
      expect(r['error'], ServerErrors.challenge);
      expect(r['reason'], contains('different subject'));

      // Nor does a login nonce start a rotation.
      final login =
          await transport.call(ApiRoutes.loginBegin, {'username': 'alice'});
      final wrongPurpose = await transport.call(ApiRoutes.rotateFinish, {
        'userId': alice['userId'],
        'deviceKeyId': alice['deviceKeyId'],
        'challengeId': login['challengeId'],
        'signature': 'AAAA',
        'newKeySignature': 'AAAA',
      });
      expect(wrongPurpose['reason'], contains('not "rotate"'));
      expect(server.deviceKeys.every((d) => d.isActive), isTrue);
    });

    test('a retired key cannot start a rotation', () async {
      final reg = await register('alice');
      expect(
          (await rotate('alice', reg, type: KeyType.ecdsaP384))['ok'], isTrue);
      final begin = await transport.call(ApiRoutes.rotateBegin, {
        'userId': reg['userId'],
        'deviceKeyId': reg['deviceKeyId'],
        'platform': 'android',
      });
      expect(begin['error'], ServerErrors.deviceInactive);
    });

    test('the signed payload of the existing flows is unchanged', () {
      Uint8List payload({String? deviceKeyId, String? newKeyFingerprint}) =>
          signedChallengePayload(
            purpose: Purposes.login,
            rp: 'rp',
            userId: 'u_1',
            challengeId: 'c_1',
            nonceBase64: 'bm9uY2U=',
            deviceKeyId: deviceKeyId,
            newKeyFingerprint: newKeyFingerprint,
          );
      expect(
          utf8.decode(payload()),
          '{"challengeId":"c_1","nonce":"bm9uY2U=","purpose":"login",'
          '"rp":"rp","userId":"u_1"}');
      expect(
          utf8.decode(payload(deviceKeyId: 'dk_1', newKeyFingerprint: 'ab')),
          '{"challengeId":"c_1","deviceKeyId":"dk_1","newKeyFingerprint":"ab",'
          '"nonce":"bm9uY2U=","purpose":"login","rp":"rp","userId":"u_1"}');
    });
  });

  test('records and policy persist across restarts', () async {
    await server.updatePolicy(server.policy
        .copyWith(requireAttestation: false, requireLockedBootloader: true));
    final reg = await register('alice');
    final restarted = newServer();
    await restarted.load();
    expect(restarted.users.single.username, 'alice');
    expect(restarted.deviceKey(reg['deviceKeyId'] as String)!.trustTier,
        TrustTier.tee);
    expect(restarted.policy.requireAttestation, isFalse);
    expect(restarted.policy.requireLockedBootloader, isTrue);
    expect(restarted.audit.entries, isNotEmpty);

    await restarted.reset();
    expect(restarted.users, isEmpty);
    expect(restarted.policy.requireAttestation, isTrue);
    expect(await store.keys(), ['audit_log']);
  });
}
