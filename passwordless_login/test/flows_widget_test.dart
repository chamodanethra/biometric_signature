import 'package:biometric_signature/biometric_signature_platform_interface.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/server.dart';
import 'package:examples_shared/testing.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passwordless_login_example/app.dart';
import 'package:passwordless_login_example/app_scope.dart';
import 'package:passwordless_login_example/client/accounts.dart';
import 'package:passwordless_login_example/client/auth_client.dart';
import 'package:passwordless_login_example/client/outcome.dart';
import 'package:passwordless_login_example/server/models.dart';
import 'package:passwordless_login_example/server/policy.dart';

void main() {
  final original = BiometricSignaturePlatform.instance;
  late SoftwareBiometricPlatform fake;

  tearDown(() {
    BiometricSignaturePlatform.instance = original;
    debugDevicePlatformOverride = null;
  });

  Future<AppServices> pumpApp(
    WidgetTester tester, {
    DevicePlatform platform = DevicePlatform.android,
  }) async {
    tester.view.physicalSize = const Size(1000, 2600);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    fake = SoftwareBiometricPlatform(
      simulatedPlatform: platform,
      attestedPackageName: attestedPackageName,
    );
    BiometricSignaturePlatform.instance = fake;
    debugDevicePlatformOverride = platform;
    final services = await AppServices.create(
      platform: platform,
      serverStore: InMemoryKeyValueStore(),
      clientStore: InMemoryKeyValueStore(),
      latency: Duration.zero,
      trustedRootSpkiSha256: {fake.syntheticRootSpkiSha256},
      verifyInIsolate: false,
    );
    await tester.pumpWidget(PasswordlessApp(services: services));
    await tester.pumpAndSettle();
    return services;
  }

  Future<void> tapKey(WidgetTester tester, String key) async {
    final finder = find.byKey(Key(key));
    await tester.ensureVisible(finder);
    await tester.tap(finder);
    await tester.pumpAndSettle();
  }

  Future<void> tapText(WidgetTester tester, String text) async {
    final finder = find.text(text);
    await tester.ensureVisible(finder);
    await tester.tap(finder);
    await tester.pumpAndSettle();
  }

  /// Registers [username] and returns the recovery code shown once.
  Future<String> register(WidgetTester tester, String username) async {
    await tapKey(tester, 'create-account');
    await tester.enterText(find.byKey(const Key('username')), username);
    await tapKey(tester, 'register-submit');
    expect(find.text('Account created'), findsOneWidget);
    final code = tester
        .widget<SelectableText>(find.byKey(const Key('recovery-code')))
        .data!;
    await tapKey(tester, 'report-done');
    return code;
  }

  Future<void> signIn(WidgetTester tester, String username) async {
    await tapKey(tester, 'sign-in-$username');
    await tapKey(tester, 'sign-in');
  }

  Future<void> leaveUploadPending(
      WidgetTester tester, AppServices services) async {
    services.transport.failNext(ApiRoutes.registerFinish);
    await tapKey(tester, 'create-account');
    await tester.enterText(find.byKey(const Key('username')), 'carol');
    await tapKey(tester, 'register-submit');
    expect(find.text('Upload failed — the key is safe'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(services.accounts.pending?.username, 'carol');
  }

  testWidgets('unavailable key checks on both account screens can be retried',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'alice');
    final account = services.accounts.accounts.single;

    void expectUnavailable() {
      final status = services.accounts.statusOf(account.alias);
      expect(status.state, AccountState.unknown);
      expect(status.health?.status, KeyHealthStatus.unavailable);
      expect(status.needsRebind, isFalse);
      expect(find.text('Key information is unavailable. Try again.'),
          findsOneWidget);
      expect(find.byType(LinearProgressIndicator), findsNothing);
    }

    fake.storeUnavailable = true;
    await tester.tap(find.byTooltip('Re-check keys'));
    await tester.pumpAndSettle();
    expectUnavailable();
    await tapKey(tester, 'account-alice');
    expectUnavailable();
    expect(find.text('exists / isValid'), findsNothing);

    fake.storeUnavailable = false;
    await tester.tap(find.byTooltip('Check again'));
    await tester.pumpAndSettle();
    expect(services.accounts.statusOf(account.alias).state, AccountState.ready);
    expect(find.text('exists / isValid'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(find.text('Ready'), findsOneWidget);
    expect(services.accounts.accounts.single, same(account));
    expect(fake.aliases, [account.alias]);
  });

  testWidgets('a failed signing probe offers retry before re-binding',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'alice');
    final account = services.accounts.accounts.single;
    fake.storeUnavailable = true;
    fake.enqueueResult(FakeOperation.sign, BiometricError.keyNotFound);
    await signIn(tester, 'alice');
    expect(find.textContaining('Key information unavailable'), findsOneWidget);
    expect(find.byKey(const Key('rebind')), findsNothing);
    expect(
        services.accounts.statusOf(account.alias).state, AccountState.unknown);
    fake.storeUnavailable = false;
    await tapText(tester, 'Try again');
    expect(find.text('ACCEPTED'), findsOneWidget);
  });

  testWidgets(
      'register → sign in → key invalidated → re-bind with the recovery code',
      (tester) async {
    final services = await pumpApp(tester);
    final code = await register(tester, 'alice');

    final account = services.accounts.accounts.single;
    expect(account.alias, startsWith('acct_'));
    expect(find.byKey(const ValueKey('account-alice')), findsOneWidget);
    expect(find.text('TEE'), findsWidgets);
    final created = fake.calls.firstWhere((c) => c.method == 'createKeys');
    final config = created.arguments['config']! as CreateKeysConfig;
    expect(config.attestationChallenge, hasLength(32));
    expect(config.failIfExists, isTrue);
    expect(config.enforceBiometric, isTrue);
    expect(config.setInvalidatedByBiometricEnrollment, isTrue);
    expect(config.useDeviceCredentials, isFalse);

    // Sign in: the trace shows the canonical payload and the verdict.
    await signIn(tester, 'alice');
    expect(find.text('ACCEPTED'), findsOneWidget);
    expect(find.textContaining('"purpose":"login"'), findsOneWidget);
    await tapKey(tester, 'continue');
    expect(find.text('Welcome, alice'), findsOneWidget);
    await tapKey(tester, 'sign-out');

    // A new fingerprint is enrolled: the key is permanently invalidated.
    fake.invalidate(alias: account.alias);
    await signIn(tester, 'alice');
    expect(find.text('This device needs a new key'), findsOneWidget);
    expect(services.accounts.statusOf(account.alias).state,
        AccountState.keyInvalidated);

    // Re-bind. The invalidated key still sits under the alias, so
    // failIfExists stops createKeys until the user confirms replacing it.
    await tapKey(tester, 'rebind');
    expect(find.text('Re-bind this device'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('recovery-code-input')), code);
    await tapKey(tester, 'recover-submit');
    expect(find.textContaining('keyAlreadyExists'), findsOneWidget);
    await tapText(tester, 'Delete the old key and continue');
    expect(find.text('Device re-bound'), findsOneWidget);
    final newCode = tester
        .widget<SelectableText>(find.byKey(const Key('recovery-code')))
        .data!;
    expect(newCode, isNot(code));
    await tapKey(tester, 'report-done');

    // Same alias, new key; the server retired the old one.
    final rebound = services.accounts.accounts.single;
    expect(rebound.alias, account.alias);
    expect(rebound.deviceKeyId, isNot(account.deviceKeyId));
    expect(services.server.deviceKey(account.deviceKeyId)!.status,
        DeviceKeyStatus.superseded);
    await signIn(tester, 'alice');
    expect(find.text('ACCEPTED'), findsOneWidget);
  });

  testWidgets('upgrade key algorithm: the old key authorises an ML-DSA key',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'alice');
    final before = services.accounts.accounts.single;
    expect(fake.keyFor(before.alias)!.algorithm, 'EC');

    await tapKey(tester, 'account-alice');
    await tapKey(tester, 'upgrade-key');
    // Offered: what the device creates, the server accepts and is not
    // weaker than the current P-256 key. RSA-2048 is weaker.
    expect(find.byKey(const Key('upgrade-to-rsa')), findsNothing);
    expect(find.byKey(const Key('upgrade-to-ecdsaP384')), findsOneWidget);
    expect(find.byKey(const Key('upgrade-to-mlDsa87')), findsOneWidget);
    await tapKey(tester, 'upgrade-to-mlDsa65');
    expect(find.text('Key upgraded'), findsOneWidget);
    // The recovery code is unchanged, so none is shown.
    expect(find.byKey(const Key('recovery-code')), findsNothing);
    await tapKey(tester, 'report-done');

    // A new alias holds the new key; the old key is gone on both sides.
    final after = services.accounts.accounts.single;
    expect(after.alias, isNot(before.alias));
    expect(after.userId, before.userId);
    expect(fake.keyFor(after.alias)!.algorithm, 'ML-DSA-65');
    expect(fake.keyFor(before.alias), isNull);
    expect(services.server.deviceKey(before.deviceKeyId)!.status,
        DeviceKeyStatus.superseded);
    expect(services.server.deviceKey(after.deviceKeyId)!.algorithm,
        SignatureAlgorithm.mlDsa65);
    expect(services.accounts.pending, isNull);

    await signIn(tester, 'alice');
    expect(find.text('ACCEPTED'), findsOneWidget);
  });

  testWidgets('a refused upgrade deletes the new key and keeps the old one',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'alice');
    final account = services.accounts.accounts.single;

    // The screen never offers a weaker key; the server refuses one anyway.
    final outcome = await tester.runAsync(() =>
        services.client.upgradeKey(account: account, keyType: KeyType.rsa2048));
    expect(outcome, isA<Rejected<Registration>>());
    expect((outcome! as Rejected<Registration>).code, ServerErrors.downgrade);

    expect(services.accounts.accounts.single.alias, account.alias);
    expect(fake.aliases, [account.alias]);
    expect(services.accounts.pending, isNull);
    expect(services.server.deviceKey(account.deviceKeyId)!.status,
        DeviceKeyStatus.active);
  });

  testWidgets('an unreadable pending upgrade keeps both keys until settled',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'alice');
    final account = services.accounts.accounts.single;
    services.transport.failNext(ApiRoutes.rotateFinish);
    final outcome = await tester.runAsync(() => services.client
        .upgradeKey(account: account, keyType: KeyType.ecdsaP384));
    expect(outcome, isA<Retryable<Registration>>());
    final pending = services.accounts.pending!;
    expect(pending.kind, UploadKind.rotation);

    fake.storeUnavailable = true;
    await services.client.reconcile();
    await services.client.discardPending();
    final retry = await services.client.retryUpload();
    expect((retry as Retryable<Registration>).retry, RetryKind.checkUpgrade);
    expect(services.accounts.pending, same(pending));
    expect(fake.aliases, unorderedEquals([account.alias, pending.alias]));
    expect(services.accounts.accounts.single, same(account));
    expect(fake.calls.where((c) => c.method == 'deleteKeys'), isEmpty);

    // This mock failure occurred before the server received the new key.
    fake.storeUnavailable = false;
    await services.client.reconcile();
    expect(services.accounts.pending, isNull);
    expect(fake.aliases, [account.alias]);
    expect(services.accounts.statusOf(account.alias).state, AccountState.ready);
  });

  testWidgets('a device without ML-DSA is not offered it, nor sends anything',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'alice');
    final account = services.accounts.accounts.single;
    fake.mlDsaSupported = false;

    final targets =
        await tester.runAsync(() => services.client.upgradeTargets(account));
    expect((targets! as Success<List<KeyType>>).value, [
      KeyType.ecdsaP256,
      KeyType.rsa3072,
      KeyType.ecdsaP384,
    ]);

    final keysBefore = fake.calls.where((c) => c.method == 'createKeys').length;
    final outcome = await tester.runAsync(() =>
        services.client.upgradeKey(account: account, keyType: KeyType.mlDsa65));
    expect(outcome, isA<Blocked<Registration>>());
    expect(fake.calls.where((c) => c.method == 'createKeys'),
        hasLength(keysBefore));
    expect(fake.aliases, [account.alias]);
  });

  testWidgets('several accounts on one device use separate keys',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'alice');
    await register(tester, 'bob');

    final accounts = services.accounts.accounts;
    expect(accounts.map((a) => a.username), ['alice', 'bob']);
    expect(accounts[0].alias, isNot(accounts[1].alias));
    expect(accounts[0].publicKeyFingerprint,
        isNot(accounts[1].publicKeyFingerprint));
    expect(find.text('On this device (2)'), findsOneWidget);

    await signIn(tester, 'bob');
    expect(find.text('ACCEPTED'), findsOneWidget);
    final signed =
        fake.calls.lastWhere((c) => c.method == 'createSignatureFromBytes');
    expect(signed.keyAlias, accounts[1].alias);
    expect(signed.arguments['promptMessage'], 'Sign in as bob');
    await tapKey(tester, 'continue');
    expect(find.text('Welcome, bob'), findsOneWidget);
  });

  testWidgets('a key that outlived the app data restores the account',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'erin');
    final alias = services.accounts.accounts.single.alias;

    // Like an iOS reinstall: preferences are gone, the keychain key is not.
    await services.accounts.clearAll();
    await tester.pumpAndSettle();
    expect(find.text('On this device (0)'), findsOneWidget);

    await tapKey(tester, 'restore-account');
    await tester.enterText(find.byKey(const Key('login-username')), 'erin');
    fake.storeUnavailable = true;
    await tapKey(tester, 'sign-in');
    expect(find.textContaining('Key information unavailable'), findsOneWidget);
    expect(find.text('This device needs a new key'), findsNothing);
    expect(services.accounts.accounts, isEmpty);
    fake.storeUnavailable = false;
    await tapText(tester, 'Try again');
    expect(find.text('Signed in — account restored on this device'),
        findsOneWidget);
    expect(services.accounts.accounts.single.alias, alias);
    expect(
        fake.calls
            .where((c) => c.method == 'getKeyInfo' && c.keyAlias == alias),
        isNotEmpty);
  });

  testWidgets('without the key, restoring points to the recovery code',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'erin');
    // The server knows the account, but this device has no key for it
    // (e.g. app data restored from a backup onto a new phone).
    await services.client.wipeDevice();
    await tester.pumpAndSettle();

    await tapKey(tester, 'restore-account');
    await tester.enterText(find.byKey(const Key('login-username')), 'erin');
    await tapKey(tester, 'sign-in');
    expect(find.text('This device needs a new key'), findsOneWidget);
    expect(fake.calls.where((c) => c.method == 'createSignatureFromBytes'),
        isEmpty);
  });

  testWidgets('a failed upload is retried with the chain from getKeyInfo',
      (tester) async {
    final services = await pumpApp(tester);
    services.transport.failNext(ApiRoutes.registerFinish);
    await tapKey(tester, 'create-account');
    await tester.enterText(find.byKey(const Key('username')), 'carol');
    await tapKey(tester, 'register-submit');
    expect(find.text('Upload failed — the key is safe'), findsOneWidget);
    expect(services.accounts.pending?.username, 'carol');

    await tapKey(tester, 'retry');
    expect(find.text('Account created'), findsOneWidget);
    expect(fake.calls.where((c) => c.method == 'getKeyInfo'), isNotEmpty);
    expect(services.accounts.pending, isNull);
    expect(services.server.users.single.username, 'carol');
  });

  testWidgets('an unreadable pending registration can retry the same key',
      (tester) async {
    final services = await pumpApp(tester);
    await leaveUploadPending(tester, services);
    final pending = services.accounts.pending!;
    final requests = services.transport.log.entries;
    fake.storeUnavailable = true;
    await tapKey(tester, 'retry-upload');
    expect(find.textContaining('Key information unavailable'), findsOneWidget);
    expect(services.accounts.pending, same(pending));
    expect(services.transport.log.entries, requests);
    expect(fake.aliases, [pending.alias]);

    fake.storeUnavailable = false;
    await tapKey(tester, 'retry-upload');
    expect(find.text('Account created'), findsOneWidget);
    expect(services.accounts.pending, isNull);
    expect(services.accounts.accounts.single.alias, pending.alias);
    expect(fake.calls.where((c) => c.method == 'createKeys'), hasLength(1));
  });

  for (final reset in [false, true]) {
    final action = reset ? 'Reset' : 'Wipe';
    testWidgets(
        '$action keeps records and pending uploads until deletion succeeds',
        (tester) async {
      final services = await pumpApp(tester);
      await register(tester, 'alice');
      final account = services.accounts.accounts.single;
      await leaveUploadPending(tester, services);
      final pending = services.accounts.pending!;
      final wire = services.transport.log.entries;
      final audit = services.server.audit.entries;
      final fault = services.transport.failNext(ApiRoutes.loginBegin);
      fake.storeUnavailable = true;
      await tapKey(tester, 'retry-upload');
      final retry = find.textContaining('Key information unavailable');
      expect(retry, findsOneWidget);

      Future<void> confirm() async {
        await tester.tap(find.byTooltip('Show menu'));
        await tester.pumpAndSettle();
        await tapText(tester, reset ? 'Reset demo' : 'Wipe device keys');
        await tapText(tester, action);
      }

      // Exercise both ways deleteAllKeys can fail.
      fake.deleteAllFails = !reset;
      fake.storeUnavailable = reset;
      await confirm();
      expect(find.text(AppServices.deletionFailed), findsOneWidget);
      expect(retry, findsOneWidget);
      expect(fake.aliases, unorderedEquals([account.alias, pending.alias]));
      expect(services.accounts.accounts.single, same(account));
      expect(services.accounts.pending, same(pending));
      await services.accounts.load();
      expect(
          services.accounts.accounts.single.deviceKeyId, account.deviceKeyId);
      expect(services.accounts.pending?.challengeId, pending.challengeId);
      expect(services.server.deviceKey(account.deviceKeyId)?.isActive, isTrue);
      expect(services.server.audit.entries, audit);
      expect(services.transport.log.entries, wire);
      expect(services.transport.pendingFaults, [fault]);

      fake.deleteAllFails = false;
      fake.storeUnavailable = false;
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      await confirm();
      expect(
          find.text(reset ? 'Demo reset' : 'All keys deleted'), findsOneWidget);
      expect(fake.aliases, isEmpty);
      expect(services.accounts.accounts, isEmpty);
      expect(services.accounts.pending, isNull);
      expect(retry, findsNothing);
      if (reset) {
        expect(services.server.users, isEmpty);
        expect(services.server.deviceKeys, isEmpty);
        expect(services.transport.log.entries, isEmpty);
        expect(services.transport.pendingFaults, isEmpty);
      } else {
        expect(
            services.server.deviceKey(account.deviceKeyId)?.isActive, isTrue);
        expect(services.transport.pendingFaults, [fault]);
      }
    });
  }

  testWidgets('console reset shows a retry message inside the open sheet',
      (tester) async {
    final services = await pumpApp(tester);
    await register(tester, 'alice');
    await tester.tap(find.byTooltip('Server console'));
    await tester.pumpAndSettle();
    await tapText(tester, 'Faults');

    Future<void> confirmReset() async {
      await tapText(tester, 'Reset demo');
      await tester.tap(find.widgetWithText(FilledButton, 'Reset'));
      await tester.pumpAndSettle();
    }

    fake.deleteAllFails = true;
    await confirmReset();
    expect(
        find.descendant(
            of: find.byType(BottomSheet),
            matching: find.text(AppServices.deletionFailed)),
        findsOneWidget);
    expect(services.accounts.accounts.single.username, 'alice');
    expect(services.server.users.single.username, 'alice');
    fake.deleteAllFails = false;
    await confirmReset();
    expect(find.byType(BottomSheet), findsNothing);
    expect(services.accounts.accounts, isEmpty);
    expect(services.server.users, isEmpty);
  });

  testWidgets('lockedOutPermanent → unlock with the device credential',
      (tester) async {
    await pumpApp(tester);
    await register(tester, 'alice');
    fake.enqueueResult(FakeOperation.sign, BiometricError.lockedOutPermanent);
    await signIn(tester, 'alice');
    expect(find.text('Biometrics locked (lockedOutPermanent)'), findsOneWidget);

    await tapText(tester, 'Unlock with PIN / passcode');
    final prompt = fake.calls.lastWhere((c) => c.method == 'simplePrompt');
    expect(
        (prompt.arguments['config']! as SimplePromptConfig)
            .allowDeviceCredentials,
        isTrue);
    expect(find.text('ACCEPTED'), findsOneWidget);
  });

  testWidgets(
      'iOS is rejected while attestation is required, then '
      'registers as unattested', (tester) async {
    final services = await pumpApp(tester, platform: DevicePlatform.ios);
    expect(find.text('Attestation is Android-only'), findsOneWidget);

    await tapKey(tester, 'create-account');
    await tester.enterText(find.byKey(const Key('username')), 'dana');
    await tapKey(tester, 'register-submit');
    expect(find.text('Rejected by the server'), findsOneWidget);
    expect(fake.calls.where((c) => c.method == 'createKeys'), isEmpty);

    await services.server.updatePolicy(
        services.server.policy.copyWith(requireAttestation: false));
    await tapKey(tester, 'register-submit');
    expect(find.text('Account created'), findsOneWidget);
    expect(find.text('Trust tier: Not attested'), findsOneWidget);
    final created = fake.calls.firstWhere((c) => c.method == 'createKeys');
    expect(
        (created.arguments['config']! as CreateKeysConfig).attestationChallenge,
        isNull);
  });

  // The result of each createKeys call: the code, and whether attestation is
  // what failed. Then the button the app offers.
  const deviceCheck = 'Open device check';
  for (final (name, platform, results, label) in [
    (
      'attestation keys that are not ready',
      DevicePlatform.android,
      [(BiometricError.notAvailable, attestation: true)],
      'Start again with a fresh challenge'
    ),
    (
      'an unavailable sensor, with a challenge',
      DevicePlatform.android,
      [(BiometricError.notAvailable, attestation: false)],
      deviceCheck
    ),
    (
      'an unavailable sensor in the automatic retry without a challenge',
      DevicePlatform.android,
      [
        (BiometricError.notSupported, attestation: true),
        (BiometricError.notAvailable, attestation: false),
      ],
      deviceCheck
    ),
    (
      'denied Face ID on iOS',
      DevicePlatform.ios,
      [(BiometricError.notAvailable, attestation: false)],
      deviceCheck
    ),
  ]) {
    testWidgets('createKeys failure: $name → "$label"', (tester) async {
      final services = await pumpApp(tester, platform: platform);
      await services.server.updatePolicy(
          services.server.policy.copyWith(requireAttestation: false));
      for (final (code, :attestation) in results) {
        fake.enqueueResult(FakeOperation.createKeys, code,
            attestation: attestation);
      }
      await tapKey(tester, 'create-account');
      await tester.enterText(find.byKey(const Key('username')), 'erin');
      await tapKey(tester, 'register-submit');
      expect(fake.calls.where((c) => c.method == 'createKeys'),
          hasLength(results.length));
      await tapText(tester, label);
      if (label == deviceCheck) {
        expect(find.text('biometricAuthAvailable()'), findsOneWidget);
        await tester.pageBack();
        await tester.pumpAndSettle();
        await tapKey(tester, 'register-submit');
      }
      expect(find.text('Account created'), findsOneWidget);
    });
  }

  testWidgets('the device check tells an unavailable sensor from no enrollment',
      (tester) async {
    await pumpApp(tester);
    expect(find.text('Biometrics enrolled'), findsOneWidget);
    for (final (reason, problem, code) in [
      (
        'BIOMETRIC_ERROR_HW_UNAVAILABLE',
        'Biometrics unavailable',
        BiometricError.notAvailable
      ),
      (
        'BIOMETRIC_ERROR_NONE_ENROLLED',
        'No biometrics enrolled',
        BiometricError.notEnrolled
      ),
    ]) {
      // On Android, only the reason differs.
      fake.availability = BiometricAvailability(
          canAuthenticate: false,
          hasEnrolledBiometrics: false,
          availableBiometrics: [],
          reason: reason);
      await tapText(tester, 'Details');
      expect(find.text('$problem (${code.name})'), findsOneWidget);
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(find.text(problem), findsOneWidget);
    }
  });

  testWidgets('unavailable biometrics → device check when signing, too',
      (tester) async {
    await pumpApp(tester);
    await register(tester, 'alice');
    Future<void> openDeviceCheckAndReturn() async {
      await tapText(tester, deviceCheck);
      expect(find.text('biometricAuthAvailable()'), findsOneWidget);
      await tester.pageBack();
      await tester.pumpAndSettle();
    }

    // Removing an account signs a request.
    await tapKey(tester, 'account-alice');
    fake.enqueueResult(FakeOperation.sign, BiometricError.notAvailable);
    await tapKey(tester, 'remove-account');
    await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
    await tester.pumpAndSettle();
    await openDeviceCheckAndReturn();
    await tester.pageBack();
    await tester.pumpAndSettle();

    fake.enqueueResult(FakeOperation.sign, BiometricError.notAvailable);
    await signIn(tester, 'alice');
    await openDeviceCheckAndReturn();
    await tapKey(tester, 'sign-in');
    expect(find.text('ACCEPTED'), findsOneWidget);
  });
}
