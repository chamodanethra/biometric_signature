import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature/biometric_signature_platform_interface.dart';
import 'package:flutter/foundation.dart'
    show TargetPlatform, debugDefaultTargetPlatformOverride;
import 'package:flutter/services.dart' show PlatformException;
import 'package:flutter_test/flutter_test.dart';
import 'package:plugin_platform_interface/plugin_platform_interface.dart';

import 'fixtures/gdpr_integration.dart' as guide;

class _RecordingMockPlatform
    with MockPlatformInterfaceMixin
    implements BiometricSignaturePlatform {
  final Set<String?> createdAliases = <String?>{};
  final Set<String?> attestedAliases = <String?>{};

  int createKeysCalls = 0;
  int createSignatureCalls = 0;
  int createSignatureFromBytesCalls = 0;
  int decryptCalls = 0;
  int decryptBytesCalls = 0;
  int simplePromptCalls = 0;
  int deleteKeysCalls = 0;
  int deleteAllKeysCalls = 0;

  CreateKeysConfig? lastCreateKeysConfig;
  CreateSignatureConfig? lastCreateSignatureConfig;
  DecryptConfig? lastDecryptConfig;
  DecryptConfig? lastDecryptBytesConfig;
  SimplePromptConfig? lastSimplePromptConfig;

  KeyInfo? overrideInfo;
  Uint8List? lastSignBytes;
  Uint8List? lastDecryptBytes;
  bool failInventoryAfterDelete = false;
  bool _throwNextInventory = false;
  bool failDeleteKeys = false;
  bool failDeleteAllKeys = false;
  bool leaveAliasAfterDelete = false;
  KeySecurityLevel? reportedSecurityLevel = KeySecurityLevel.strongBox;

  @override
  Future<BiometricAvailability> biometricAuthAvailable() async =>
      BiometricAvailability(
        canAuthenticate: true,
        hasEnrolledBiometrics: true,
        availableBiometrics: const [BiometricType.fingerprint],
      );

  @override
  Future<BiometricAvailability> biometricAuthAvailableWithStrength(
    BiometricStrength biometricStrength,
  ) =>
      biometricAuthAvailable();

  @override
  Future<KeyCreationResult> createKeys(
    String? keyAlias,
    CreateKeysConfig? config,
    KeyFormat keyFormat,
    String? promptMessage,
  ) async {
    createKeysCalls++;
    lastCreateKeysConfig = config;
    createdAliases.add(keyAlias);
    if (config?.attestationChallenge != null) {
      attestedAliases.add(keyAlias);
    }
    return KeyCreationResult(
      publicKey: 'SECRET_PUBLIC_KEY_MATERIAL_${keyAlias ?? 'default'}',
      code: BiometricError.success,
      keyType: KeyType.ecdsaP256,
      securityLevel: reportedSecurityLevel,
      attestationCertificateChain: config?.attestationChallenge != null
          ? [
              Uint8List.fromList([0x30, 0x82, 0x01, 0x02])
            ]
          : null,
    );
  }

  @override
  Future<SignatureResult> createSignature(
    String payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat,
    KeyFormat keyFormat,
    String? promptMessage,
  ) async {
    createSignatureCalls++;
    lastCreateSignatureConfig = config;
    return SignatureResult(
      signature: 'SECRET_SIG_$payload',
      publicKey: 'SECRET_PUB',
      code: BiometricError.success,
      keyType: KeyType.ecdsaP256,
    );
  }

  @override
  Future<SignatureResult> createSignatureFromBytes(
    Uint8List payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat,
    KeyFormat keyFormat,
    String? promptMessage,
  ) async {
    createSignatureFromBytesCalls++;
    lastSignBytes = payload;
    lastCreateSignatureConfig = config;
    return SignatureResult(
      signature: 'SECRET_BYTES_SIG',
      publicKey: 'SECRET_PUB',
      code: BiometricError.success,
      keyType: KeyType.ecdsaP256,
    );
  }

  @override
  Future<DecryptResult> decrypt(
    String payload,
    String? keyAlias,
    PayloadFormat payloadFormat,
    DecryptConfig? config,
    String? promptMessage,
  ) async {
    decryptCalls++;
    lastDecryptConfig = config;
    return DecryptResult(
      decryptedData: 'SECRET_PLAINTEXT_$payload',
      code: BiometricError.success,
    );
  }

  @override
  Future<DecryptResult> decryptBytes(
    Uint8List payload,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  ) async {
    decryptBytesCalls++;
    lastDecryptBytes = payload;
    lastDecryptBytesConfig = config;
    return DecryptResult(
      decryptedBytes:
          Uint8List.fromList(payload.reversed.toList()).asUnmodifiableView(),
      code: BiometricError.success,
    );
  }

  @override
  Future<bool> deleteKeys(String? keyAlias) async {
    deleteKeysCalls++;
    if (failDeleteKeys) {
      return false;
    }
    if (!leaveAliasAfterDelete) {
      createdAliases.remove(keyAlias);
      attestedAliases.remove(keyAlias);
    }
    return true;
  }

  @override
  Future<bool> deleteAllKeys() async {
    deleteAllKeysCalls++;
    _throwNextInventory = failInventoryAfterDelete;
    if (failDeleteAllKeys) {
      return false;
    }
    if (!leaveAliasAfterDelete) {
      createdAliases.clear();
      attestedAliases.clear();
    }
    return true;
  }

  @override
  Future<KeyInfo> getKeyInfo(
    String? keyAlias,
    bool checkValidity,
    KeyFormat keyFormat,
  ) async {
    if (overrideInfo != null) return overrideInfo!;
    if (!createdAliases.contains(keyAlias)) {
      return KeyInfo(exists: false);
    }
    return KeyInfo(
      exists: true,
      isValid: true,
      keyType: KeyType.ecdsaP256,
      isHybridMode: false,
      publicKey: 'SECRET_PUBLIC_KEY_MATERIAL_${keyAlias ?? 'default'}',
      decryptingPublicKey: 'SECRET_DECRYPT_KEY_MATERIAL',
      decryptionAlgorithm: DecryptionAlgorithm.classical,
      securityLevel: reportedSecurityLevel,
      requiresAuthentication: true,
      unlockedDeviceRequired: lastCreateKeysConfig?.unlockedDeviceRequired,
      invalidatedByBiometricEnrollment: true,
      allowsDeviceCredentials: false,
      attestationCertificateChain: attestedAliases.contains(keyAlias)
          ? [
              Uint8List.fromList([0x30, 0x82, 0x01, 0x02])
            ]
          : null,
    );
  }

  @override
  Future<bool> isDeviceLockSet() async => true;

  @override
  Future<List<String?>> listKeyAliases() async {
    if (_throwNextInventory) {
      _throwNextInventory = false;
      throw PlatformException(code: 'notAvailable');
    }
    final named = createdAliases.whereType<String>().toList()..sort();
    return <String?>[
      if (createdAliases.contains(null)) null,
      ...named,
    ];
  }

  @override
  Future<SimplePromptResult> simplePrompt(
    String promptMessage,
    SimplePromptConfig? config,
  ) async {
    simplePromptCalls++;
    lastSimplePromptConfig = config;
    return SimplePromptResult(
      success: true,
      code: BiometricError.success,
    );
  }

  @override
  Future<Set<DecryptionAlgorithm>> supportedDecryptionAlgorithms(
    Set<DecryptionAlgorithm>? algorithmsToCheck,
  ) async =>
      const <DecryptionAlgorithm>{DecryptionAlgorithm.classical};

  @override
  Future<Set<KeyType>> supportedKeyTypes(Set<KeyType>? typesToCheck) async =>
      KeyType.values.toSet();
}

void main() {
  late _RecordingMockPlatform fakePlatform;
  late BiometricSignaturePluginScope scope;

  setUp(() {
    BiometricSignature.resetCompliance();
    fakePlatform = _RecordingMockPlatform();
    scope = BiometricSignaturePluginScope();
    BiometricSignaturePlatform.instance = fakePlatform;
  });

  tearDown(() {
    BiometricSignature.resetCompliance();
    scope.dispose();
  });

  group('Regional lifecycle regressions', () {
    final eu = ComplianceRegion.eu;
    late BiometricSignature api;
    late List<ComplianceAuditEvent> events;

    BiometricConsentRecord grant({
      ComplianceRegion region = ComplianceRegion.eu,
      String purpose = 'auth',
      String? subject,
      String version = 'v1',
    }) =>
        BiometricConsentRecord(
          consentVersion: version,
          purpose: purpose,
          region: region,
          pseudonymousSubjectId: subject,
        );

    setUp(() {
      events = [];
      api = BiometricSignature();
      BiometricSignature.initialize(
          ComplianceConfig.forRegion(eu, auditSink: events.add));
    });

    test('published GDPR startup and account removal preserve unrelated keys',
        () async {
      final documented = File('doc/GDPR_COMPLIANCE.md')
          .readAsStringSync()
          .replaceAll('\r\n', '\n')
          .split('## 6. Hardened GDPR Integration Guide')
          .last
          .split('```dart\n')[1]
          .split('\n```')
          .first;
      expect(
          documented,
          File('test/fixtures/gdpr_integration.dart')
              .readAsStringSync()
              .replaceAll('\r\n', '\n')
              .trim());

      fakePlatform.createdAliases.addAll([null, 'unrelated']);
      guide.configureGdpr(
        subjectId: 'account1',
        durableConsentVerifier: (request) => grant(
            purpose: request.purpose!,
            version: request.consentVersion!,
            subject: request.pseudonymousSubjectId),
        auditSink: events.add,
      );
      expect(events, isEmpty);
      expect(fakePlatform.createdAliases, {null, 'unrelated'});
      expect(fakePlatform.createKeysCalls, 0);
      await guide.enrollDevice('new_key');
      expect(fakePlatform.lastCreateKeysConfig?.failIfExists, isTrue);
      await guide.inspectInstallation();
      await guide.removeAccountKey('new_key', confirmed: false);
      await guide.resetInstallation(confirmedForAllAccounts: false);
      expect(fakePlatform.deleteAllKeysCalls, 0);
      expect(fakePlatform.deleteKeysCalls, 0);
      expect(fakePlatform.createdAliases, contains('new_key'));
      await guide.removeAccountKey('new_key', confirmed: true);
      expect(fakePlatform.createdAliases, {null, 'unrelated'});
      await guide.resetInstallation(confirmedForAllAccounts: true);
      expect(fakePlatform.createdAliases, isEmpty);
    });

    test('purpose, region, account, version and withdrawal are independent',
        () async {
      final payments = BiometricSignature(
          complianceConfig: ComplianceConfig.forRegion(eu,
              consentScope: ConsentScope(
                  purpose: 'payments',
                  consentVersion: 'v2',
                  pseudonymousSubjectId: 'account1')));
      Future<bool> allowed() async =>
          (await payments.simplePrompt(promptMessage: 'Approve')).success ==
          true;

      BiometricSignature.recordConsent(grant());
      BiometricSignature.recordConsent(grant(
          purpose: 'payments',
          subject: 'account1',
          version: 'v2',
          region: ComplianceRegion.japan));
      BiometricSignature.recordConsent(
          grant(purpose: 'payments', subject: 'account2', version: 'v2'));
      BiometricSignature.recordConsent(
          grant(purpose: 'payments', subject: 'account1'));
      expect(await allowed(), isFalse);
      BiometricSignature.recordConsent(
          grant(purpose: 'payments', subject: 'account1', version: 'v2'));
      expect(await allowed(), isTrue);
      BiometricSignature.revokeConsent(
          region: eu, purpose: 'payments', pseudonymousSubjectId: 'account1');
      expect(await allowed(), isFalse);
      expect(
          BiometricSignature.activeConsent(
              purpose: 'payments', pseudonymousSubjectId: 'account2'),
          isNotNull);
      expect((await api.simplePrompt(promptMessage: 'Login')).success, isTrue);
      BiometricSignature.revokeConsent(purpose: 'auth');
      expect((await api.simplePrompt(promptMessage: 'Login')).success, isFalse);
      expect(jsonEncode(events.map((e) => e.toJson()).toList()),
          isNot(contains('account1')));
    });

    test('consent events reach the sink of the client they belong to',
        () async {
      final global = <ComplianceAuditEvent>[];
      final german = <ComplianceAuditEvent>[];
      final indian = <ComplianceAuditEvent>[];
      BiometricSignature.initialize(ComplianceConfig.forRegion(
          ComplianceRegion.brazil,
          auditSink: global.add));
      ComplianceConfig account(
              String code, String subject, ComplianceAuditSink sink) =>
          ComplianceConfig.forRegionCode(code,
              consentScope: ConsentScope(
                  purpose: 'payments', pseudonymousSubjectId: subject),
              auditSink: sink);
      final de = account('DE', 'account-1', german.add);
      final india = account('IN', 'account-2', indian.add);
      BiometricConsentRecord consent(String subject) => BiometricConsentRecord(
          consentVersion: 'v1',
          purpose: 'payments',
          pseudonymousSubjectId: subject);
      BiometricConsentRecord? active(ComplianceConfig config) =>
          BiometricSignature.activeConsent(
              purpose: 'payments',
              region: config.region,
              pseudonymousSubjectId: config.consentScope.pseudonymousSubjectId);

      BiometricSignature.recordConsent(consent('account-1'), config: de);
      BiometricSignature.recordConsent(consent('account-2'), config: india);
      expect(german.single.operation, ComplianceOperation.recordConsent);
      expect(german.single.region, ComplianceRegion.eu);
      expect(german.single.frameworks, {ComplianceFramework.gdpr});
      expect(indian.single.region, ComplianceRegion.india);
      // A record without a region binds to the client's region.
      expect(active(de), isNotNull);
      expect(active(india), isNotNull);

      BiometricSignature.revokeConsent(
          purpose: 'payments',
          region: de.region,
          pseudonymousSubjectId: 'account-1',
          config: de);
      expect(german.last.operation, ComplianceOperation.revokeConsent);
      expect(indian, hasLength(1));
      expect(global, isEmpty);
      expect(active(de), isNull);
      expect(active(india), isNotNull);

      await BiometricSignature(complianceConfig: india).eraseAllUserData();
      expect(indian.map((e) => e.operation), [
        ComplianceOperation.recordConsent,
        ComplianceOperation.revokeConsent,
        ComplianceOperation.eraseAllData,
      ]);
      // The German grant was already withdrawn, so its sink hears nothing new.
      expect(german, hasLength(2));

      // The config never narrows a withdrawal. Omitted filters match all grants.
      BiometricSignature.recordConsent(consent('account-2'), config: india);
      BiometricSignature.revokeConsent(config: de);
      expect(active(india), isNull);

      // Without a config, the isolate default is still used.
      global.clear();
      BiometricSignature.recordConsent(consent('account-3'));
      BiometricSignature.revokeConsent();
      expect(global.map((e) => (e.operation, e.region)), [
        (ComplianceOperation.recordConsent, ComplianceRegion.brazil),
        (ComplianceOperation.revokeConsent, ComplianceRegion.brazil),
      ]);
    });

    test('withdrawing everything reaches every sink that heard a grant',
        () async {
      final heard = <String>[];
      BiometricConsentRecord consent(String subject) => BiometricConsentRecord(
          consentVersion: 'v1',
          purpose: 'payments',
          pseudonymousSubjectId: subject);
      bool active(ComplianceRegion region, String subject) =>
          BiometricSignature.activeConsent(
              purpose: 'payments',
              region: region,
              pseudonymousSubjectId: subject) !=
          null;
      bool anyActive() =>
          active(ComplianceRegion.brazil, 'account-1') ||
          active(eu, 'account-2');
      ComplianceAuditSink sink(String name) => (event) {
            // Sinks only run once every grant is gone.
            final early =
                event.operation == ComplianceOperation.revokeConsent &&
                    anyActive();
            heard.add('$name ${event.operation.name} ${event.region.code}'
                '${early ? ' too early' : ''}');
            // One failing sink must not keep the event from the others.
            throw StateError('sink failure');
          };
      BiometricSignature.initialize(
          ComplianceConfig.forRegionCode('BR', auditSink: sink('default')));
      final german =
          ComplianceConfig.forRegionCode('DE', auditSink: sink('german'));
      // This client has no sink of its own.
      final silent = ComplianceConfig.forRegionCode('IN');
      void recordBoth() {
        BiometricSignature.recordConsent(consent('account-1'));
        BiometricSignature.recordConsent(consent('account-2'), config: german);
        expect(active(ComplianceRegion.brazil, 'account-1'), isTrue);
        expect(active(eu, 'account-2'), isTrue);
        heard.clear();
      }

      recordBoth();
      await BiometricSignature(complianceConfig: silent).eraseAllUserData();
      expect(anyActive(), isFalse);
      expect(heard, ['default revokeConsent BR', 'german revokeConsent EU']);

      recordBoth();
      BiometricSignature.revokeConsent(config: silent);
      expect(anyActive(), isFalse);
      expect(heard, ['default revokeConsent BR', 'german revokeConsent EU']);

      // The isolate default hears about it even if it recorded no grant.
      heard.clear();
      BiometricSignature.revokeConsent(config: silent);
      expect(heard, ['default revokeConsent BR']);
    });

    test('a narrower withdrawal only reaches the sinks it concerns', () {
      final heard = <String>[];
      ComplianceAuditSink sink(String name) => (event) =>
          heard.add('$name ${event.operation.name} ${event.region.code}');
      final shared = sink('shared');
      BiometricSignature.initialize(
          ComplianceConfig.forRegionCode('BR', auditSink: sink('default')));
      final german = ComplianceConfig.forRegionCode('DE', auditSink: shared);
      final french = ComplianceConfig.forRegionCode('FR', auditSink: shared);
      final indian = ComplianceConfig.forRegionCode('IN', auditSink: shared);
      final japanese =
          ComplianceConfig.forRegionCode('JP', auditSink: sink('japanese'));
      void record(ComplianceConfig config, String subject) =>
          BiometricSignature.recordConsent(
              BiometricConsentRecord(
                  consentVersion: 'v1',
                  purpose: 'payments',
                  pseudonymousSubjectId: subject),
              config: config);

      record(german, 'account-1');
      record(french, 'account-2');
      record(indian, 'account-3');
      record(japanese, 'account-4');
      heard.clear();

      // Another client withdraws one grant. Its owner hears about it too.
      BiometricSignature.revokeConsent(
          pseudonymousSubjectId: 'account-1', config: japanese);
      expect(heard, ['japanese revokeConsent JP', 'shared revokeConsent EU']);

      // A shared sink hears once per region, not once per grant.
      heard.clear();
      BiometricSignature.revokeConsent(purpose: 'payments', config: german);
      expect(heard, [
        'shared revokeConsent EU',
        'shared revokeConsent IN',
        'japanese revokeConsent JP',
      ]);
    });

    test('records without a region are bound when recorded', () async {
      BiometricSignature.recordConsent(
          BiometricConsentRecord(consentVersion: 'v1', purpose: 'auth'));
      BiometricSignature.initialize(ComplianceConfig.forRegionCode('JP'));
      expect(
          (await api.simplePrompt(promptMessage: 'Sign in')).success, isFalse);
      expect(fakePlatform.simplePromptCalls, 0);
    });

    test('verifier must match scope and cannot leak exceptions into the audit',
        () async {
      BiometricSignature.recordConsent(grant());
      BiometricConsentRecord? answer;
      late ConsentCheckRequest request;
      BiometricSignature.initialize(ComplianceConfig.forRegion(eu,
          consentScope: ConsentScope(
              purpose: 'sign',
              consentVersion: 'v1',
              pseudonymousSubjectId: 'user1'),
          auditSink: events.add, consentVerifier: (check) async {
        request = check;
        return answer ?? (throw StateError('private verifier detail'));
      }));
      for (final record in <BiometricConsentRecord?>[
        null,
        grant(purpose: 'sign', subject: 'user1', region: ComplianceRegion.uk),
        grant(purpose: 'sign', subject: 'user1', version: 'v0'),
        grant(purpose: 'sign', subject: 'user2'),
        grant(subject: 'user1'),
      ]) {
        answer = record;
        events.clear();
        final result = await api.simplePrompt(promptMessage: 'Confirm');
        expect(result.code, BiometricError.invalidInput);
        expect(result.error, isNot(contains('private verifier detail')));
        expect(events.single.outcome, ComplianceAuditOutcome.consentRequired);
        expect(jsonEncode(events.single.toJson()),
            isNot(contains('private verifier detail')));
      }
      expect(request.purpose, 'sign');
      expect(request.consentVersion, 'v1');
      expect(request.pseudonymousSubjectId, 'user1');
      expect(fakePlatform.simplePromptCalls, 0);
      answer = grant(purpose: 'sign', subject: 'user1');
      expect(
          (await api.simplePrompt(promptMessage: 'Confirm')).success, isTrue);
    });

    test('local withdrawal before dispatch blocks prompts and signatures',
        () async {
      BiometricSignature.recordConsent(grant());
      fakePlatform.createdAliases.add(null);
      final prompt = api.simplePrompt(promptMessage: 'Confirm');
      final signature = api.createSignature(payload: 'text');
      BiometricSignature.revokeConsent();
      expect((await prompt).code, BiometricError.invalidInput);
      expect((await signature).code, BiometricError.invalidInput);
      expect(fakePlatform.simplePromptCalls, 0);
      expect(fakePlatform.createSignatureCalls, 0);
      expect(
          events.where((event) =>
              event.outcome == ComplianceAuditOutcome.consentRequired),
          hasLength(2));
    });

    test('Windows cannot promise enrollment binding or biometric-only prompts',
        () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.windows;
      addTearDown(() => debugDefaultTargetPlatformOverride = null);
      BiometricSignature.recordConsent(grant());
      expect(api.validateCreateKeys().violations.single.ruleId,
          'requireBiometricEnrollmentBinding');
      expect((await api.createKeys()).code, BiometricError.invalidInput);
      BiometricSignature.initialize(ComplianceConfig.forRegion(eu,
          additionalFrameworks: {ComplianceFramework.psd2Sca}));
      expect((await api.simplePrompt(promptMessage: 'Confirm')).code,
          BiometricError.invalidInput);
      expect(fakePlatform.createKeysCalls, 0);
      expect(fakePlatform.simplePromptCalls, 0);
      BiometricSignature.resetCompliance();
      expect((await api.createKeys()).code, BiometricError.success);
      expect(
          (await api.simplePrompt(promptMessage: 'Confirm')).success, isTrue);
    });

    test('revocation cancels a verifier already in progress', () async {
      final pending = Completer<BiometricConsentRecord?>();
      BiometricSignature.initialize(ComplianceConfig.forRegion(eu,
          consentVerifier: (_) => pending.future));
      final operation = api.createKeys();
      BiometricSignature.revokeConsent();
      pending.complete(grant());
      expect((await operation).code, BiometricError.invalidInput);
      expect(fakePlatform.createKeysCalls, 0);
    });

    test(
        'snapshots configs, byte payloads, HPKE info and attestation challenges',
        () async {
      final pending = Completer<BiometricConsentRecord?>();
      BiometricSignature.initialize(ComplianceConfig.forRegion(eu,
          additionalFrameworks: {ComplianceFramework.psd2Sca},
          consentVerifier: (_) => pending.future));
      fakePlatform.createdAliases.add(null);
      final prompt = SimplePromptConfig(allowDeviceCredentials: false);
      final sign = CreateSignatureConfig(allowDeviceCredentials: false);
      final bytes = Uint8List.fromList([1, 2, 3]);
      final decrypt = DecryptConfig(
          allowDeviceCredentials: false,
          allowLegacyRsaPkcs1: false,
          info: bytes);
      final create = CreateKeysConfig(attestationChallenge: bytes);
      final operations = [
        api.simplePrompt(promptMessage: 'Confirm', config: prompt),
        api.createSignatureFromBytes(payload: bytes, config: sign),
        api.decryptBytes(payload: bytes, config: decrypt),
        api.createKeys(config: create, keyAlias: 'new'),
      ];
      prompt.allowDeviceCredentials = true;
      sign.allowDeviceCredentials = true;
      sign.promptSubtitle = 'private@example.org';
      decrypt.allowLegacyRsaPkcs1 = true;
      create.requireAuthentication = false;
      bytes.fillRange(0, bytes.length, 0);
      pending.complete(grant());
      await Future.wait(operations);
      expect(
          fakePlatform.lastSimplePromptConfig!.allowDeviceCredentials, isFalse);
      expect(fakePlatform.lastCreateSignatureConfig!.allowDeviceCredentials,
          isFalse);
      expect(fakePlatform.lastCreateSignatureConfig!.promptSubtitle, isNull);
      expect(fakePlatform.lastSignBytes, [1, 2, 3]);
      expect(fakePlatform.lastDecryptBytes, [1, 2, 3]);
      expect(fakePlatform.lastDecryptBytesConfig!.allowLegacyRsaPkcs1, isFalse);
      expect(fakePlatform.lastDecryptBytesConfig!.info, [1, 2, 3]);
      expect(
          fakePlatform.lastCreateKeysConfig!.attestationChallenge, [1, 2, 3]);
      expect(fakePlatform.lastCreateKeysConfig!.requireAuthentication, isTrue);
    });

    test('enrollment conflicts are rejected in validation and creation',
        () async {
      BiometricSignature.recordConsent(grant());
      final config = CreateKeysConfig(useDeviceCredentials: true);
      expect(api.validateCreateKeys(config: config).violations.single.ruleId,
          'requireBiometricEnrollmentBinding');
      expect((await api.createKeys(config: config)).code,
          BiometricError.invalidInput);
      expect(fakePlatform.createKeysCalls, 0);
    });

    test('strict key use rejects unknown or weaker metadata on all four paths',
        () async {
      BiometricSignature.initialize(ComplianceConfig.forRegion(eu,
          additionalFrameworks: {ComplianceFramework.pciDss},
          auditSink: events.add));
      BiometricSignature.recordConsent(grant());
      fakePlatform.createdAliases.add(null);
      final bytes = Uint8List.fromList([1]);
      for (final info in [
        KeyInfo(exists: true, requiresAuthentication: false),
        KeyInfo(
            exists: true,
            requiresAuthentication: true,
            securityLevel: KeySecurityLevel.software),
        KeyInfo(exists: true, requiresAuthentication: true),
        KeyInfo(
            exists: true,
            requiresAuthentication: true,
            securityLevel: KeySecurityLevel.strongBox),
        KeyInfo(
            exists: true,
            requiresAuthentication: true,
            securityLevel: KeySecurityLevel.strongBox,
            unlockedDeviceRequired: true,
            invalidatedByBiometricEnrollment: false),
      ]) {
        fakePlatform.overrideInfo = info;
        events.clear();
        expect((await api.createSignature(payload: 'text')).code,
            BiometricError.notSupported);
        expect((await api.createSignatureFromBytes(payload: bytes)).code,
            BiometricError.notSupported);
        expect(
            (await api.decrypt(
                    payload: 'YQ==', payloadFormat: PayloadFormat.base64))
                .code,
            BiometricError.notSupported);
        expect((await api.decryptBytes(payload: bytes)).code,
            BiometricError.notSupported);
        expect(events, hasLength(4));
        expect(
            events.every(
                (e) => e.outcome == ComplianceAuditOutcome.policyBlocked),
            isTrue);
      }
      expect(
          fakePlatform.createSignatureCalls +
              fakePlatform.createSignatureFromBytesCalls +
              fakePlatform.decryptCalls +
              fakePlatform.decryptBytesCalls,
          0);
      expect((await api.eraseKeyData()).verifiedRemoved, isTrue);
    });

    test(
        'failed verification after deletion still honors the revocation option',
        () async {
      for (final revoke in [false, true]) {
        BiometricSignature.recordConsent(grant());
        fakePlatform.createdAliases.add(null);
        fakePlatform.failInventoryAfterDelete = true;
        await expectLater(api.eraseAllUserData(revokeConsent: revoke),
            throwsA(isA<PlatformException>()));
        expect(fakePlatform.createdAliases, isEmpty);
        expect(BiometricSignature.activeConsent() == null, revoke);
        expect(events.last.outcome, ComplianceAuditOutcome.failed);
      }
    });

    test('policy labels are immutable even when the source set changes', () {
      final source = {ComplianceFramework.gdpr};
      final policy = CompliancePolicy(frameworks: source);
      final hash = policy.hashCode;
      source.clear();
      expect(policy.frameworks, {ComplianceFramework.gdpr});
      expect(policy.hashCode, hash);
      expect(policy.frameworks.clear, throwsUnsupportedError);
    });

    test('international email and separated test PAN with adjacent numbers',
        () {
      for (final value in [
        'δοκιμή@example.org',
        '用户@例子.公司',
        'Card 4111 1111 1111 1111 2 items',
        '2 4111-1111-1111-1111 items',
        '4111\u202f1111\u202f1111\u202f1111'
      ]) {
        expect(
            api.validateCreateKeys(promptMessage: value).isCompliant, isFalse,
            reason: value);
        expect(
            () => BiometricConsentRecord(
                consentVersion: 'v1',
                purpose: 'auth',
                pseudonymousSubjectId: value),
            throwsArgumentError);
      }
      expect(api.validateCreateKeys(promptMessage: 'TX-0A1B2C3D').isCompliant,
          isTrue);
    });

    test(
        'background isolates initialize independently and cannot inherit consent',
        () async {
      BiometricSignature.recordConsent(grant());
      final state = await Isolate.run(() {
        final initial = BiometricSignature.complianceConfig.region;
        BiometricSignature.initialize(ComplianceConfig.forRegionCode('JP'));
        return (
          initial,
          BiometricSignature.complianceConfig.region,
          BiometricSignature.activeConsent()
        );
      });
      expect(
          state, (ComplianceRegion.unrestricted, ComplianceRegion.japan, null));
      expect(BiometricSignature.complianceConfig.region, eu);
      expect(BiometricSignature.activeConsent(), isNotNull);
    });
  });

  group('ComplianceRegion', () {
    test('exposes all 24 regions with codes, names, and default frameworks',
        () {
      expect(ComplianceRegion.values, hasLength(24));
      for (final region in ComplianceRegion.values) {
        expect(region.code, isNotEmpty);
        expect(region.displayName, isNotEmpty);
        if (region == ComplianceRegion.unrestricted) {
          expect(region.defaultFrameworks, isEmpty);
        } else {
          expect(region.defaultFrameworks, isNotEmpty);
        }
      }
      expect(ComplianceRegion.eu.defaultFrameworks, {ComplianceFramework.gdpr});
      expect(
        ComplianceRegion.uk.defaultFrameworks,
        {ComplianceFramework.ukGdpr},
      );
      expect(
        ComplianceRegion.switzerland.defaultFrameworks,
        {ComplianceFramework.fadp},
      );
      expect(
        ComplianceRegion.us.defaultFrameworks,
        {ComplianceFramework.ccpaCpra, ComplianceFramework.bipa},
      );
      expect(
        ComplianceRegion.canada.defaultFrameworks,
        {ComplianceFramework.pipeda},
      );
      expect(
        ComplianceRegion.brazil.defaultFrameworks,
        {ComplianceFramework.lgpd},
      );
      expect(
        ComplianceRegion.india.defaultFrameworks,
        {ComplianceFramework.dpdp},
      );
      expect(
        ComplianceRegion.singapore.defaultFrameworks,
        {ComplianceFramework.pdpa},
      );
      expect(
        ComplianceRegion.japan.defaultFrameworks,
        {ComplianceFramework.appi},
      );
      expect(
        ComplianceRegion.southKorea.defaultFrameworks,
        {ComplianceFramework.pipa},
      );
      expect(
        ComplianceRegion.australia.defaultFrameworks,
        {ComplianceFramework.australiaPrivacyAct},
      );
      expect(ComplianceRegion.china.code, 'CN');
      expect(ComplianceRegion.china.displayName, 'China');
      expect(
        ComplianceRegion.china.defaultFrameworks,
        {ComplianceFramework.pipl},
      );
      expect(ComplianceRegion.uae.code, 'AE');
      expect(ComplianceRegion.uae.displayName, 'United Arab Emirates');
      expect(
        ComplianceRegion.uae.defaultFrameworks,
        {ComplianceFramework.uaePdpl},
      );
      expect(ComplianceRegion.saudiArabia.code, 'SA');
      expect(ComplianceRegion.saudiArabia.displayName, 'Saudi Arabia');
      expect(
        ComplianceRegion.saudiArabia.defaultFrameworks,
        {ComplianceFramework.saudiPdpl},
      );
      expect(ComplianceRegion.southAfrica.code, 'ZA');
      expect(ComplianceRegion.southAfrica.displayName, 'South Africa');
      expect(
        ComplianceRegion.southAfrica.defaultFrameworks,
        {ComplianceFramework.popia},
      );
      expect(ComplianceRegion.mexico.code, 'MX');
      expect(ComplianceRegion.mexico.displayName, 'Mexico');
      expect(
        ComplianceRegion.mexico.defaultFrameworks,
        {ComplianceFramework.lfpdppp},
      );
      expect(ComplianceRegion.newZealand.code, 'NZ');
      expect(ComplianceRegion.newZealand.displayName, 'New Zealand');
      expect(
        ComplianceRegion.newZealand.defaultFrameworks,
        {ComplianceFramework.nzPrivacyAct},
      );
      expect(ComplianceRegion.indonesia.code, 'ID');
      expect(ComplianceRegion.indonesia.displayName, 'Indonesia');
      expect(
        ComplianceRegion.indonesia.defaultFrameworks,
        {ComplianceFramework.indonesiaPdp},
      );
      expect(ComplianceRegion.malaysia.code, 'MY');
      expect(ComplianceRegion.malaysia.displayName, 'Malaysia');
      expect(
        ComplianceRegion.malaysia.defaultFrameworks,
        {ComplianceFramework.malaysiaPdpa},
      );
      expect(ComplianceRegion.thailand.code, 'TH');
      expect(ComplianceRegion.thailand.displayName, 'Thailand');
      expect(
        ComplianceRegion.thailand.defaultFrameworks,
        {ComplianceFramework.thailandPdpa},
      );
      expect(ComplianceRegion.hongKong.code, 'HK');
      expect(ComplianceRegion.hongKong.displayName, 'Hong Kong');
      expect(
        ComplianceRegion.hongKong.defaultFrameworks,
        {ComplianceFramework.hkPdpo},
      );
      expect(ComplianceRegion.turkey.code, 'TR');
      expect(ComplianceRegion.turkey.displayName, 'Turkey');
      expect(
        ComplianceRegion.turkey.defaultFrameworks,
        {ComplianceFramework.kvkk},
      );
      expect(ComplianceRegion.israel.code, 'IL');
      expect(ComplianceRegion.israel.displayName, 'Israel');
      expect(
        ComplianceRegion.israel.defaultFrameworks,
        {ComplianceFramework.israelPpl},
      );
    });

    test('maps all 27 EU + 3 EEA codes plus EU and EEA to eu', () {
      const euEeaCodes = <String>[
        'AT',
        'BE',
        'BG',
        'HR',
        'CY',
        'CZ',
        'DK',
        'EE',
        'FI',
        'FR',
        'DE',
        'GR',
        'HU',
        'IE',
        'IT',
        'LV',
        'LT',
        'LU',
        'MT',
        'NL',
        'PL',
        'PT',
        'RO',
        'SK',
        'SI',
        'ES',
        'SE',
        'IS',
        'LI',
        'NO',
        'EU',
        'EEA',
      ];
      for (final code in euEeaCodes) {
        expect(ComplianceRegion.fromCode(code), ComplianceRegion.eu,
            reason: code);
        expect(
          ComplianceRegion.fromCode('  ${code.toLowerCase()}  '),
          ComplianceRegion.eu,
          reason: 'trimmed lowercase $code',
        );
      }
    });

    test('maps all other regional and subdivision codes', () {
      final expected = <String, ComplianceRegion>{
        'GB': ComplianceRegion.uk,
        'uk': ComplianceRegion.uk,
        'CH': ComplianceRegion.switzerland,
        'US': ComplianceRegion.us,
        'US-CA': ComplianceRegion.us,
        'us-il': ComplianceRegion.us,
        'US-TX': ComplianceRegion.us,
        'US-WA': ComplianceRegion.us,
        'US-NY': ComplianceRegion.us,
        'CA': ComplianceRegion.canada,
        'CA-QC': ComplianceRegion.canada,
        'BR': ComplianceRegion.brazil,
        'IN': ComplianceRegion.india,
        'SG': ComplianceRegion.singapore,
        'JP': ComplianceRegion.japan,
        'KR': ComplianceRegion.southKorea,
        'AU': ComplianceRegion.australia,
        'CN': ComplianceRegion.china,
        ' cn ': ComplianceRegion.china,
        'AE': ComplianceRegion.uae,
        ' ae ': ComplianceRegion.uae,
        'AE-DIFC': ComplianceRegion.uae,
        ' ae-difc ': ComplianceRegion.uae,
        'AE-ADGM': ComplianceRegion.uae,
        ' ae-adgm ': ComplianceRegion.uae,
        'SA': ComplianceRegion.saudiArabia,
        ' sa ': ComplianceRegion.saudiArabia,
        'ZA': ComplianceRegion.southAfrica,
        ' za ': ComplianceRegion.southAfrica,
        'MX': ComplianceRegion.mexico,
        ' mx ': ComplianceRegion.mexico,
        'NZ': ComplianceRegion.newZealand,
        ' nz ': ComplianceRegion.newZealand,
        'ID': ComplianceRegion.indonesia,
        ' id ': ComplianceRegion.indonesia,
        'MY': ComplianceRegion.malaysia,
        ' my ': ComplianceRegion.malaysia,
        'TH': ComplianceRegion.thailand,
        ' th ': ComplianceRegion.thailand,
        'HK': ComplianceRegion.hongKong,
        ' hk ': ComplianceRegion.hongKong,
        'TR': ComplianceRegion.turkey,
        ' tr ': ComplianceRegion.turkey,
        'IL': ComplianceRegion.israel,
        ' il ': ComplianceRegion.israel,
        'UNRESTRICTED': ComplianceRegion.unrestricted,
        'global': ComplianceRegion.unrestricted,
        'NONE': ComplianceRegion.unrestricted,
      };
      expected.forEach((code, region) {
        expect(ComplianceRegion.tryFromCode(code), region, reason: code);
        expect(ComplianceRegion.fromCode(code), region, reason: code);
      });
    });

    test('fails closed on unknown region codes', () {
      const invalidCodes = <String>[
        '',
        '   ',
        'ZZ',
        'US-',
        'US-XX',
        'US-123',
        'EU-DE',
        'TW',
        'UNKNOWN',
      ];
      for (final code in invalidCodes) {
        expect(ComplianceRegion.tryFromCode(code), isNull, reason: code);
        expect(
          () => ComplianceRegion.fromCode(code),
          throwsA(isA<FormatException>()),
          reason: code,
        );
        expect(
          () => ComplianceConfig.forRegionCode(code),
          throwsA(isA<FormatException>()),
          reason: code,
        );
      }
    });
  });

  group('CompliancePolicy and ComplianceConfig', () {
    test('defines all 31 compliance frameworks', () {
      expect(ComplianceFramework.values, hasLength(31));
    });

    test(
        'regional presets apply privacy baseline without forcing hardware/unlock',
        () {
      for (final region in ComplianceRegion.values) {
        if (region == ComplianceRegion.unrestricted) {
          continue;
        }
        final policy = CompliancePolicy.forRegion(region);
        expect(policy.requireAuthentication, isTrue, reason: region.name);
        expect(policy.requireBiometricEnrollmentBinding, isTrue,
            reason: region.name);
        expect(policy.forbidLegacyRsaPkcs1, isTrue, reason: region.name);
        expect(policy.forbidPiiInMetadata, isTrue, reason: region.name);
        expect(policy.requireExplicitConsent, isTrue, reason: region.name);
        expect(policy.preferHardwareKeyTypes, isTrue, reason: region.name);
        expect(policy.requireHardwareBacked, isFalse, reason: region.name);
        expect(policy.requireUnlockedDevice, isFalse, reason: region.name);
        expect(policy.forbidDeviceCredentialsFallback, isFalse,
            reason: region.name);
        expect(policy.forbidImmutableStringDecrypt, isFalse,
            reason: region.name);
        if (region == ComplianceRegion.us) {
          expect(policy.maxKeyRetentionAdvisory, const Duration(days: 1095));
          expect(
            policy.frameworks,
            {ComplianceFramework.ccpaCpra, ComplianceFramework.bipa},
          );
        } else {
          expect(policy.maxKeyRetentionAdvisory, isNull, reason: region.name);
        }
      }
    });

    test('forRegionCode handles US-CA and US-IL specifically', () {
      final ca = ComplianceConfig.forRegionCode('US-CA');
      expect(ca.region, ComplianceRegion.us);
      expect(ca.policy.frameworks, {ComplianceFramework.ccpaCpra});
      expect(ca.policy.maxKeyRetentionAdvisory, isNull);

      final il = ComplianceConfig.forRegionCode('US-IL');
      expect(il.region, ComplianceRegion.us);
      expect(il.policy.frameworks, {ComplianceFramework.bipa});
      expect(il.policy.maxKeyRetentionAdvisory, const Duration(days: 1095));

      final ae = ComplianceConfig.forRegionCode(' ae ');
      expect(ae.region, ComplianceRegion.uae);
      expect(ae.policy.frameworks, {ComplianceFramework.uaePdpl});
      expect(ae.policy.maxKeyRetentionAdvisory, isNull);

      final difc = ComplianceConfig.forRegionCode(' ae-difc ');
      expect(difc.region, ComplianceRegion.uae);
      expect(difc.policy.frameworks, {ComplianceFramework.difcDpl});
      expect(difc.policy.maxKeyRetentionAdvisory, isNull);

      final adgm = ComplianceConfig.forRegionCode('AE-ADGM');
      expect(adgm.region, ComplianceRegion.uae);
      expect(adgm.policy.frameworks, {ComplianceFramework.adgmDpr});
      expect(adgm.policy.maxKeyRetentionAdvisory, isNull);
    });

    test('merges eu + pciDss + psd2Sca with strictest-wins semantics', () {
      final cfg = ComplianceConfig.forRegion(
        ComplianceRegion.eu,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
          ComplianceFramework.psd2Sca,
        },
        policyOverrides: CompliancePolicy(
          maxKeyRetentionAdvisory: Duration(days: 365),
        ),
      );
      final p = cfg.policy;
      expect(p.requireAuthentication, isTrue);
      expect(p.requireHardwareBacked, isTrue);
      expect(p.requireUnlockedDevice, isTrue);
      expect(p.requireBiometricEnrollmentBinding, isTrue);
      expect(p.forbidDeviceCredentialsFallback, isTrue);
      expect(p.forbidLegacyRsaPkcs1, isTrue);
      expect(p.forbidImmutableStringDecrypt, isFalse);
      expect(p.forbidPiiInMetadata, isTrue);
      expect(p.requireExplicitConsent, isTrue);
      expect(p.preferHardwareKeyTypes, isTrue);
      expect(p.maxKeyRetentionAdvisory, const Duration(days: 365));
      expect(p.frameworks, {
        ComplianceFramework.gdpr,
        ComplianceFramework.pciDss,
        ComplianceFramework.psd2Sca,
      });

      // Merging with a longer retention keeps the shorter duration.
      final mergedLonger = p.merge(
        CompliancePolicy(maxKeyRetentionAdvisory: Duration(days: 1095)),
      );
      expect(mergedLonger.maxKeyRetentionAdvisory, const Duration(days: 365));
      // Merging with unrestricted never weakens any flag.
      expect(p.merge(CompliancePolicy.unrestricted), p);
    });

    test('framework overlays match specification', () {
      final pci = CompliancePolicy.forFramework(ComplianceFramework.pciDss);
      expect(pci.requireHardwareBacked, isTrue);
      expect(pci.requireUnlockedDevice, isTrue);
      expect(pci.requireAuthentication, isTrue);
      expect(pci.requireBiometricEnrollmentBinding, isTrue);
      expect(pci.forbidLegacyRsaPkcs1, isTrue);
      expect(pci.forbidPiiInMetadata, isTrue);
      expect(pci.preferHardwareKeyTypes, isTrue);
      expect(pci.forbidDeviceCredentialsFallback, isFalse);

      final psd2 = CompliancePolicy.forFramework(ComplianceFramework.psd2Sca);
      expect(psd2.requireHardwareBacked, isTrue);
      expect(psd2.requireUnlockedDevice, isFalse);
      expect(psd2.requireAuthentication, isTrue);
      expect(psd2.requireBiometricEnrollmentBinding, isTrue);
      expect(psd2.forbidDeviceCredentialsFallback, isTrue);
      expect(psd2.forbidLegacyRsaPkcs1, isTrue);
      expect(psd2.preferHardwareKeyTypes, isTrue);

      final aal3 =
          CompliancePolicy.forFramework(ComplianceFramework.nist80063Aal3);
      expect(aal3.requireHardwareBacked, isTrue);
      expect(aal3.requireUnlockedDevice, isTrue);
      expect(aal3.requireAuthentication, isTrue);
      expect(aal3.requireBiometricEnrollmentBinding, isTrue);
      expect(aal3.forbidDeviceCredentialsFallback, isTrue);
      expect(aal3.forbidLegacyRsaPkcs1, isTrue);
      expect(aal3.preferHardwareKeyTypes, isTrue);

      final hipaa = CompliancePolicy.forFramework(ComplianceFramework.hipaa);
      expect(hipaa.requireAuthentication, isTrue);
      expect(hipaa.requireUnlockedDevice, isTrue);
      expect(hipaa.requireBiometricEnrollmentBinding, isTrue);
      expect(hipaa.forbidLegacyRsaPkcs1, isTrue);
      expect(hipaa.forbidPiiInMetadata, isTrue);
      expect(hipaa.preferHardwareKeyTypes, isTrue);
      expect(hipaa.requireHardwareBacked, isFalse);

      final pipl = CompliancePolicy.forFramework(ComplianceFramework.pipl);
      expect(pipl.requireAuthentication, isTrue);
      expect(pipl.requireBiometricEnrollmentBinding, isTrue);
      expect(pipl.forbidLegacyRsaPkcs1, isTrue);
      expect(pipl.forbidPiiInMetadata, isTrue);
      expect(pipl.requireExplicitConsent, isTrue);
      expect(pipl.preferHardwareKeyTypes, isTrue);
      expect(pipl.requireHardwareBacked, isFalse);
      expect(pipl.requireUnlockedDevice, isFalse);
      expect(pipl.forbidDeviceCredentialsFallback, isFalse);
      expect(pipl.forbidImmutableStringDecrypt, isFalse);
      expect(pipl.maxKeyRetentionAdvisory, isNull);
      expect(pipl.frameworks, {ComplianceFramework.pipl});

      final cnPci = ComplianceConfig.forRegion(
        ComplianceRegion.china,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(cnPci.region, ComplianceRegion.china);
      expect(cnPci.policy.frameworks, {
        ComplianceFramework.pipl,
        ComplianceFramework.pciDss,
      });
      expect(cnPci.policy.requireExplicitConsent, isTrue);
      expect(cnPci.policy.requireHardwareBacked, isTrue);
      expect(cnPci.policy.requireUnlockedDevice, isTrue);
      expect(cnPci.policy.requireAuthentication, isTrue);
      expect(cnPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(cnPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(cnPci.policy.forbidPiiInMetadata, isTrue);
      expect(cnPci.policy.forbidDeviceCredentialsFallback, isFalse);

      for (final fw in const <ComplianceFramework>[
        ComplianceFramework.uaePdpl,
        ComplianceFramework.difcDpl,
        ComplianceFramework.adgmDpr,
      ]) {
        final preset = CompliancePolicy.forFramework(fw);
        expect(preset.requireAuthentication, isTrue, reason: fw.name);
        expect(preset.requireBiometricEnrollmentBinding, isTrue,
            reason: fw.name);
        expect(preset.forbidLegacyRsaPkcs1, isTrue, reason: fw.name);
        expect(preset.forbidPiiInMetadata, isTrue, reason: fw.name);
        expect(preset.requireExplicitConsent, isTrue, reason: fw.name);
        expect(preset.preferHardwareKeyTypes, isTrue, reason: fw.name);
        expect(preset.requireHardwareBacked, isFalse, reason: fw.name);
        expect(preset.requireUnlockedDevice, isFalse, reason: fw.name);
        expect(preset.forbidDeviceCredentialsFallback, isFalse,
            reason: fw.name);
        expect(preset.forbidImmutableStringDecrypt, isFalse, reason: fw.name);
        expect(preset.maxKeyRetentionAdvisory, isNull, reason: fw.name);
        expect(preset.frameworks, {fw});
      }

      final aePci = ComplianceConfig.forRegion(
        ComplianceRegion.uae,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(aePci.region, ComplianceRegion.uae);
      expect(aePci.policy.frameworks, {
        ComplianceFramework.uaePdpl,
        ComplianceFramework.pciDss,
      });
      expect(aePci.policy.requireExplicitConsent, isTrue);
      expect(aePci.policy.requireHardwareBacked, isTrue);
      expect(aePci.policy.requireUnlockedDevice, isTrue);
      expect(aePci.policy.requireAuthentication, isTrue);
      expect(aePci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(aePci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(aePci.policy.forbidPiiInMetadata, isTrue);
      expect(aePci.policy.forbidDeviceCredentialsFallback, isFalse);

      final saudiPdpl =
          CompliancePolicy.forFramework(ComplianceFramework.saudiPdpl);
      expect(saudiPdpl.requireAuthentication, isTrue);
      expect(saudiPdpl.requireBiometricEnrollmentBinding, isTrue);
      expect(saudiPdpl.forbidLegacyRsaPkcs1, isTrue);
      expect(saudiPdpl.forbidPiiInMetadata, isTrue);
      expect(saudiPdpl.requireExplicitConsent, isTrue);
      expect(saudiPdpl.preferHardwareKeyTypes, isTrue);
      expect(saudiPdpl.requireHardwareBacked, isFalse);
      expect(saudiPdpl.requireUnlockedDevice, isFalse);
      expect(saudiPdpl.forbidDeviceCredentialsFallback, isFalse);
      expect(saudiPdpl.forbidImmutableStringDecrypt, isFalse);
      expect(saudiPdpl.maxKeyRetentionAdvisory, isNull);
      expect(saudiPdpl.frameworks, {ComplianceFramework.saudiPdpl});

      final sama = CompliancePolicy.forFramework(ComplianceFramework.samaCsf);
      expect(sama.requireHardwareBacked, isTrue);
      expect(sama.requireUnlockedDevice, isTrue);
      expect(sama.requireAuthentication, isTrue);
      expect(sama.requireBiometricEnrollmentBinding, isTrue);
      expect(sama.forbidDeviceCredentialsFallback, isTrue);
      expect(sama.forbidLegacyRsaPkcs1, isTrue);
      expect(sama.forbidPiiInMetadata, isTrue);
      expect(sama.preferHardwareKeyTypes, isTrue);
      expect(sama.forbidImmutableStringDecrypt, isFalse);
      expect(sama.requireExplicitConsent, isFalse);
      expect(sama.maxKeyRetentionAdvisory, isNull);
      expect(sama.frameworks, {ComplianceFramework.samaCsf});

      final saSama = ComplianceConfig.forRegionCode(
        'SA',
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.samaCsf,
        },
      );
      expect(saSama.region, ComplianceRegion.saudiArabia);
      expect(saSama.policy.frameworks, {
        ComplianceFramework.saudiPdpl,
        ComplianceFramework.samaCsf,
      });
      expect(saSama.policy.requireHardwareBacked, isTrue);
      expect(saSama.policy.requireUnlockedDevice, isTrue);
      expect(saSama.policy.requireAuthentication, isTrue);
      expect(saSama.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(saSama.policy.forbidDeviceCredentialsFallback, isTrue);
      expect(saSama.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(saSama.policy.forbidPiiInMetadata, isTrue);
      expect(saSama.policy.requireExplicitConsent, isTrue);
      expect(saSama.policy.preferHardwareKeyTypes, isTrue);
      expect(saSama.policy.forbidImmutableStringDecrypt, isFalse);
      expect(saSama.policy.maxKeyRetentionAdvisory, isNull);

      final popia = CompliancePolicy.forFramework(ComplianceFramework.popia);
      expect(popia.requireAuthentication, isTrue);
      expect(popia.requireBiometricEnrollmentBinding, isTrue);
      expect(popia.forbidLegacyRsaPkcs1, isTrue);
      expect(popia.forbidPiiInMetadata, isTrue);
      expect(popia.requireExplicitConsent, isTrue);
      expect(popia.preferHardwareKeyTypes, isTrue);
      expect(popia.requireHardwareBacked, isFalse);
      expect(popia.requireUnlockedDevice, isFalse);
      expect(popia.forbidDeviceCredentialsFallback, isFalse);
      expect(popia.forbidImmutableStringDecrypt, isFalse);
      expect(popia.maxKeyRetentionAdvisory, isNull);
      expect(popia.frameworks, {ComplianceFramework.popia});

      final zaPci = ComplianceConfig.forRegion(
        ComplianceRegion.southAfrica,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(zaPci.region, ComplianceRegion.southAfrica);
      expect(zaPci.policy.frameworks, {
        ComplianceFramework.popia,
        ComplianceFramework.pciDss,
      });
      expect(zaPci.policy.requireExplicitConsent, isTrue);
      expect(zaPci.policy.requireHardwareBacked, isTrue);
      expect(zaPci.policy.requireUnlockedDevice, isTrue);
      expect(zaPci.policy.requireAuthentication, isTrue);
      expect(zaPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(zaPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(zaPci.policy.forbidPiiInMetadata, isTrue);
      expect(zaPci.policy.forbidDeviceCredentialsFallback, isFalse);

      final lfpdppp =
          CompliancePolicy.forFramework(ComplianceFramework.lfpdppp);
      expect(lfpdppp.requireAuthentication, isTrue);
      expect(lfpdppp.requireBiometricEnrollmentBinding, isTrue);
      expect(lfpdppp.forbidLegacyRsaPkcs1, isTrue);
      expect(lfpdppp.forbidPiiInMetadata, isTrue);
      expect(lfpdppp.requireExplicitConsent, isTrue);
      expect(lfpdppp.preferHardwareKeyTypes, isTrue);
      expect(lfpdppp.requireHardwareBacked, isFalse);
      expect(lfpdppp.requireUnlockedDevice, isFalse);
      expect(lfpdppp.forbidDeviceCredentialsFallback, isFalse);
      expect(lfpdppp.forbidImmutableStringDecrypt, isFalse);
      expect(lfpdppp.maxKeyRetentionAdvisory, isNull);
      expect(lfpdppp.frameworks, {ComplianceFramework.lfpdppp});

      final mxPci = ComplianceConfig.forRegion(
        ComplianceRegion.mexico,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(mxPci.region, ComplianceRegion.mexico);
      expect(mxPci.policy.frameworks, {
        ComplianceFramework.lfpdppp,
        ComplianceFramework.pciDss,
      });
      expect(mxPci.policy.requireExplicitConsent, isTrue);
      expect(mxPci.policy.requireHardwareBacked, isTrue);
      expect(mxPci.policy.requireUnlockedDevice, isTrue);
      expect(mxPci.policy.requireAuthentication, isTrue);
      expect(mxPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(mxPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(mxPci.policy.forbidPiiInMetadata, isTrue);
      expect(mxPci.policy.forbidDeviceCredentialsFallback, isFalse);

      final nz =
          CompliancePolicy.forFramework(ComplianceFramework.nzPrivacyAct);
      expect(nz.requireAuthentication, isTrue);
      expect(nz.requireBiometricEnrollmentBinding, isTrue);
      expect(nz.forbidLegacyRsaPkcs1, isTrue);
      expect(nz.forbidPiiInMetadata, isTrue);
      expect(nz.requireExplicitConsent, isTrue);
      expect(nz.preferHardwareKeyTypes, isTrue);
      expect(nz.requireHardwareBacked, isFalse);
      expect(nz.requireUnlockedDevice, isFalse);
      expect(nz.forbidDeviceCredentialsFallback, isFalse);
      expect(nz.forbidImmutableStringDecrypt, isFalse);
      expect(nz.maxKeyRetentionAdvisory, isNull);
      expect(nz.frameworks, {ComplianceFramework.nzPrivacyAct});

      final nzPci = ComplianceConfig.forRegion(
        ComplianceRegion.newZealand,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(nzPci.region, ComplianceRegion.newZealand);
      expect(nzPci.policy.frameworks, {
        ComplianceFramework.nzPrivacyAct,
        ComplianceFramework.pciDss,
      });
      expect(nzPci.policy.requireExplicitConsent, isTrue);
      expect(nzPci.policy.requireHardwareBacked, isTrue);
      expect(nzPci.policy.requireUnlockedDevice, isTrue);
      expect(nzPci.policy.requireAuthentication, isTrue);
      expect(nzPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(nzPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(nzPci.policy.forbidPiiInMetadata, isTrue);
      expect(nzPci.policy.forbidDeviceCredentialsFallback, isFalse);

      final id =
          CompliancePolicy.forFramework(ComplianceFramework.indonesiaPdp);
      expect(id.requireAuthentication, isTrue);
      expect(id.requireBiometricEnrollmentBinding, isTrue);
      expect(id.forbidLegacyRsaPkcs1, isTrue);
      expect(id.forbidPiiInMetadata, isTrue);
      expect(id.requireExplicitConsent, isTrue);
      expect(id.preferHardwareKeyTypes, isTrue);
      expect(id.requireHardwareBacked, isFalse);
      expect(id.requireUnlockedDevice, isFalse);
      expect(id.forbidDeviceCredentialsFallback, isFalse);
      expect(id.forbidImmutableStringDecrypt, isFalse);
      expect(id.maxKeyRetentionAdvisory, isNull);
      expect(id.frameworks, {ComplianceFramework.indonesiaPdp});

      final idPci = ComplianceConfig.forRegion(
        ComplianceRegion.indonesia,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(idPci.region, ComplianceRegion.indonesia);
      expect(idPci.policy.frameworks, {
        ComplianceFramework.indonesiaPdp,
        ComplianceFramework.pciDss,
      });
      expect(idPci.policy.requireExplicitConsent, isTrue);
      expect(idPci.policy.requireHardwareBacked, isTrue);
      expect(idPci.policy.requireUnlockedDevice, isTrue);
      expect(idPci.policy.requireAuthentication, isTrue);
      expect(idPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(idPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(idPci.policy.forbidPiiInMetadata, isTrue);
      expect(idPci.policy.forbidDeviceCredentialsFallback, isFalse);

      final my =
          CompliancePolicy.forFramework(ComplianceFramework.malaysiaPdpa);
      expect(my.requireAuthentication, isTrue);
      expect(my.requireBiometricEnrollmentBinding, isTrue);
      expect(my.forbidLegacyRsaPkcs1, isTrue);
      expect(my.forbidPiiInMetadata, isTrue);
      expect(my.requireExplicitConsent, isTrue);
      expect(my.preferHardwareKeyTypes, isTrue);
      expect(my.requireHardwareBacked, isFalse);
      expect(my.requireUnlockedDevice, isFalse);
      expect(my.forbidDeviceCredentialsFallback, isFalse);
      expect(my.forbidImmutableStringDecrypt, isFalse);
      expect(my.maxKeyRetentionAdvisory, isNull);
      expect(my.frameworks, {ComplianceFramework.malaysiaPdpa});

      final myPci = ComplianceConfig.forRegion(
        ComplianceRegion.malaysia,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(myPci.region, ComplianceRegion.malaysia);
      expect(myPci.policy.frameworks, {
        ComplianceFramework.malaysiaPdpa,
        ComplianceFramework.pciDss,
      });
      expect(myPci.policy.requireExplicitConsent, isTrue);
      expect(myPci.policy.requireHardwareBacked, isTrue);
      expect(myPci.policy.requireUnlockedDevice, isTrue);
      expect(myPci.policy.requireAuthentication, isTrue);
      expect(myPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(myPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(myPci.policy.forbidPiiInMetadata, isTrue);
      expect(myPci.policy.forbidDeviceCredentialsFallback, isFalse);

      final th =
          CompliancePolicy.forFramework(ComplianceFramework.thailandPdpa);
      expect(th.requireAuthentication, isTrue);
      expect(th.requireBiometricEnrollmentBinding, isTrue);
      expect(th.forbidLegacyRsaPkcs1, isTrue);
      expect(th.forbidPiiInMetadata, isTrue);
      expect(th.requireExplicitConsent, isTrue);
      expect(th.preferHardwareKeyTypes, isTrue);
      expect(th.requireHardwareBacked, isFalse);
      expect(th.requireUnlockedDevice, isFalse);
      expect(th.forbidDeviceCredentialsFallback, isFalse);
      expect(th.forbidImmutableStringDecrypt, isFalse);
      expect(th.maxKeyRetentionAdvisory, isNull);
      expect(th.frameworks, {ComplianceFramework.thailandPdpa});

      final thPci = ComplianceConfig.forRegion(
        ComplianceRegion.thailand,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(thPci.region, ComplianceRegion.thailand);
      expect(thPci.policy.frameworks, {
        ComplianceFramework.thailandPdpa,
        ComplianceFramework.pciDss,
      });
      expect(thPci.policy.requireExplicitConsent, isTrue);
      expect(thPci.policy.requireHardwareBacked, isTrue);
      expect(thPci.policy.requireUnlockedDevice, isTrue);
      expect(thPci.policy.requireAuthentication, isTrue);
      expect(thPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(thPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(thPci.policy.forbidPiiInMetadata, isTrue);
      expect(thPci.policy.forbidDeviceCredentialsFallback, isFalse);

      final hk = CompliancePolicy.forFramework(ComplianceFramework.hkPdpo);
      expect(hk.requireAuthentication, isTrue);
      expect(hk.requireBiometricEnrollmentBinding, isTrue);
      expect(hk.forbidLegacyRsaPkcs1, isTrue);
      expect(hk.forbidPiiInMetadata, isTrue);
      expect(hk.requireExplicitConsent, isTrue);
      expect(hk.preferHardwareKeyTypes, isTrue);
      expect(hk.requireHardwareBacked, isFalse);
      expect(hk.requireUnlockedDevice, isFalse);
      expect(hk.forbidDeviceCredentialsFallback, isFalse);
      expect(hk.forbidImmutableStringDecrypt, isFalse);
      expect(hk.maxKeyRetentionAdvisory, isNull);
      expect(hk.frameworks, {ComplianceFramework.hkPdpo});

      final hkPci = ComplianceConfig.forRegion(
        ComplianceRegion.hongKong,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(hkPci.region, ComplianceRegion.hongKong);
      expect(hkPci.region, isNot(ComplianceRegion.china));
      expect(hkPci.policy.frameworks, {
        ComplianceFramework.hkPdpo,
        ComplianceFramework.pciDss,
      });
      expect(hkPci.policy.requireExplicitConsent, isTrue);
      expect(hkPci.policy.requireHardwareBacked, isTrue);
      expect(hkPci.policy.requireUnlockedDevice, isTrue);
      expect(hkPci.policy.requireAuthentication, isTrue);
      expect(hkPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(hkPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(hkPci.policy.forbidPiiInMetadata, isTrue);
      expect(hkPci.policy.forbidDeviceCredentialsFallback, isFalse);

      final tr = CompliancePolicy.forFramework(ComplianceFramework.kvkk);
      expect(tr.requireAuthentication, isTrue);
      expect(tr.requireBiometricEnrollmentBinding, isTrue);
      expect(tr.forbidLegacyRsaPkcs1, isTrue);
      expect(tr.forbidPiiInMetadata, isTrue);
      expect(tr.requireExplicitConsent, isTrue);
      expect(tr.preferHardwareKeyTypes, isTrue);
      expect(tr.requireHardwareBacked, isFalse);
      expect(tr.requireUnlockedDevice, isFalse);
      expect(tr.forbidDeviceCredentialsFallback, isFalse);
      expect(tr.forbidImmutableStringDecrypt, isFalse);
      expect(tr.maxKeyRetentionAdvisory, isNull);
      expect(tr.frameworks, {ComplianceFramework.kvkk});

      final trPci = ComplianceConfig.forRegion(
        ComplianceRegion.turkey,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(trPci.region, ComplianceRegion.turkey);
      expect(trPci.policy.frameworks, {
        ComplianceFramework.kvkk,
        ComplianceFramework.pciDss,
      });
      expect(trPci.policy.requireExplicitConsent, isTrue);
      expect(trPci.policy.requireHardwareBacked, isTrue);
      expect(trPci.policy.requireUnlockedDevice, isTrue);
      expect(trPci.policy.requireAuthentication, isTrue);
      expect(trPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(trPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(trPci.policy.forbidPiiInMetadata, isTrue);
      expect(trPci.policy.forbidDeviceCredentialsFallback, isFalse);

      final il = CompliancePolicy.forFramework(ComplianceFramework.israelPpl);
      expect(il.requireAuthentication, isTrue);
      expect(il.requireBiometricEnrollmentBinding, isTrue);
      expect(il.forbidLegacyRsaPkcs1, isTrue);
      expect(il.forbidPiiInMetadata, isTrue);
      expect(il.requireExplicitConsent, isTrue);
      expect(il.preferHardwareKeyTypes, isTrue);
      expect(il.requireHardwareBacked, isFalse);
      expect(il.requireUnlockedDevice, isFalse);
      expect(il.forbidDeviceCredentialsFallback, isFalse);
      expect(il.forbidImmutableStringDecrypt, isFalse);
      expect(il.maxKeyRetentionAdvisory, isNull);
      expect(il.frameworks, {ComplianceFramework.israelPpl});

      final ilPci = ComplianceConfig.forRegion(
        ComplianceRegion.israel,
        additionalFrameworks: const <ComplianceFramework>{
          ComplianceFramework.pciDss,
        },
      );
      expect(ilPci.region, ComplianceRegion.israel);
      expect(ilPci.policy.frameworks, {
        ComplianceFramework.israelPpl,
        ComplianceFramework.pciDss,
      });
      expect(ilPci.policy.requireExplicitConsent, isTrue);
      expect(ilPci.policy.requireHardwareBacked, isTrue);
      expect(ilPci.policy.requireUnlockedDevice, isTrue);
      expect(ilPci.policy.requireAuthentication, isTrue);
      expect(ilPci.policy.requireBiometricEnrollmentBinding, isTrue);
      expect(ilPci.policy.forbidLegacyRsaPkcs1, isTrue);
      expect(ilPci.policy.forbidPiiInMetadata, isTrue);
      expect(ilPci.policy.forbidDeviceCredentialsFallback, isFalse);
    });

    test('copyWith and clearMaxKeyRetentionAdvisory work immutably', () {
      final base = CompliancePolicy.forRegion(ComplianceRegion.us);
      final updated = base.copyWith(
        forbidImmutableStringDecrypt: true,
        clearMaxKeyRetentionAdvisory: true,
      );
      expect(updated.forbidImmutableStringDecrypt, isTrue);
      expect(updated.maxKeyRetentionAdvisory, isNull);
      expect(base.forbidImmutableStringDecrypt, isFalse);
      expect(base.maxKeyRetentionAdvisory, const Duration(days: 1095));
      expect(
        () => updated.frameworks.add(ComplianceFramework.hipaa),
        throwsUnsupportedError,
      );
    });
  });

  group('BiometricConsentRecord and consent lifecycle', () {
    test('validates fields and rejects PII in pseudonymousSubjectId', () {
      expect(
        () => BiometricConsentRecord(consentVersion: '   ', purpose: 'auth'),
        throwsArgumentError,
      );
      expect(
        () => BiometricConsentRecord(consentVersion: 'v1', purpose: ''),
        throwsArgumentError,
      );
      expect(
        () => BiometricConsentRecord(
          consentVersion: 'v1',
          purpose: 'auth',
          pseudonymousSubjectId: 'user@example.com',
        ),
        throwsArgumentError,
      );
      expect(
        () => BiometricConsentRecord(
          consentVersion: 'v1',
          purpose: 'auth',
          pseudonymousSubjectId: '4532-0151-1283-0366',
        ),
        throwsArgumentError,
      );

      final now = DateTime.utc(2026, 1, 1, 12);
      final record = BiometricConsentRecord(
        consentVersion: ' 2026-01 ',
        purpose: ' sign_payments ',
        grantedAt: now,
        expiresAt: now.add(const Duration(days: 30)),
        region: ComplianceRegion.eu,
        pseudonymousSubjectId: 'TX-0A1B2C3D',
      );
      expect(record.consentVersion, '2026-01');
      expect(record.purpose, 'sign_payments');
      expect(record.isValidAt(now), isTrue);
      expect(
          record.isValidAt(now.subtract(const Duration(seconds: 1))), isFalse);
      expect(record.isValidAt(now.add(const Duration(days: 30))), isFalse);
      expect(record.toJson()['region'], 'EU');
      expect(record.toJson()['pseudonymousSubjectId'], 'TX-0A1B2C3D');
    });

    test('manages record, active, expire, and revoke lifecycle', () {
      expect(BiometricSignature.activeConsent(), isNull);

      final auth = BiometricConsentRecord(
        consentVersion: 'v1',
        purpose: 'auth',
        grantedAt: DateTime.now().toUtc().subtract(const Duration(minutes: 1)),
        expiresAt: DateTime.now().toUtc().add(const Duration(hours: 1)),
      );
      final expired = BiometricConsentRecord(
        consentVersion: 'v1',
        purpose: 'expired',
        grantedAt: DateTime.now().toUtc().subtract(const Duration(hours: 2)),
        expiresAt: DateTime.now().toUtc().subtract(const Duration(hours: 1)),
      );
      BiometricSignature.recordConsent(auth);
      BiometricSignature.recordConsent(expired);

      expect(BiometricSignature.activeConsent(purpose: 'auth'), auth);
      expect(BiometricSignature.activeConsent(purpose: 'expired'), isNull);
      expect(BiometricSignature.activeConsent(), auth);

      BiometricSignature.revokeConsent(purpose: 'auth');
      expect(BiometricSignature.activeConsent(purpose: 'auth'), isNull);

      BiometricSignature.recordConsent(auth);
      BiometricSignature.revokeConsent();
      expect(BiometricSignature.activeConsent(), isNull);
    });
  });

  group('Enforcement in BiometricSignature', () {
    test('uninitialized fast path preserves 100% legacy behavior', () async {
      final api = BiometricSignature();
      final callerConfig = CreateKeysConfig(
        requireAuthentication: false,
        useDeviceCredentials: true,
        setInvalidatedByBiometricEnrollment: false,
      );
      final created = await api.createKeys(
        config: callerConfig,
        promptMessage: 'Verify alice@example.com 4532-0151-1283-0366',
      );
      expect(created.code, BiometricError.success);
      expect(fakePlatform.lastCreateKeysConfig, same(callerConfig));
      expect(fakePlatform.lastCreateKeysConfig!.keyTypes, isNull);

      final decrypted = await api.decrypt(
        payload: 'ciphertext',
        payloadFormat: PayloadFormat.base64,
        config: DecryptConfig(
          allowDeviceCredentials: true,
          allowLegacyRsaPkcs1: true,
        ),
      );
      expect(decrypted.code, BiometricError.success);
      expect(fakePlatform.lastDecryptConfig!.allowLegacyRsaPkcs1, isTrue);
    });

    test('applies policy defaults without mutating caller config', () async {
      final events = <ComplianceAuditEvent>[];
      BiometricSignature.initialize(
        ComplianceConfig.forRegion(
          ComplianceRegion.eu,
          additionalFrameworks: const <ComplianceFramework>{
            ComplianceFramework.pciDss,
            ComplianceFramework.psd2Sca,
          },
          auditSink: events.add,
        ),
      );
      BiometricSignature.recordConsent(
        BiometricConsentRecord(consentVersion: 'v1', purpose: 'auth'),
      );

      final callerKeysConfig = CreateKeysConfig(promptSubtitle: 'TX-0A1B2C3D');
      final api = BiometricSignature();
      final result = await api.createKeys(
        keyAlias: 'payment_key',
        config: callerKeysConfig,
        promptMessage: 'Authorize TX-0A1B2C3D',
      );
      expect(result.code, BiometricError.success);

      // Caller config was NOT mutated.
      expect(callerKeysConfig.keyTypes, isNull);
      expect(callerKeysConfig.requireAuthentication, isNull);
      expect(callerKeysConfig.requireHardwareBacked, isNull);
      expect(callerKeysConfig.unlockedDeviceRequired, isNull);
      expect(callerKeysConfig.setInvalidatedByBiometricEnrollment, isNull);
      expect(callerKeysConfig.useDeviceCredentials, isNull);

      // Platform received resolved defaults.
      final sent = fakePlatform.lastCreateKeysConfig!;
      expect(sent.keyTypes, const [
        KeyType.mlDsa65,
        KeyType.ecdsaP256,
        KeyType.rsa3072,
        KeyType.rsa2048,
      ]);
      expect(sent.requireAuthentication, isTrue);
      expect(sent.requireHardwareBacked, isTrue);
      expect(sent.unlockedDeviceRequired, isTrue);
      expect(sent.setInvalidatedByBiometricEnrollment, isTrue);
      expect(sent.useDeviceCredentials, isFalse);

      final decryptCfg = DecryptConfig();
      await api.decryptBytes(
        payload: Uint8List.fromList([1, 2, 3]),
        keyAlias: 'payment_key',
        config: decryptCfg,
      );
      expect(decryptCfg.allowDeviceCredentials, isNull);
      expect(decryptCfg.allowLegacyRsaPkcs1, isNull);
      expect(
          fakePlatform.lastDecryptBytesConfig!.allowDeviceCredentials, isFalse);
      expect(fakePlatform.lastDecryptBytesConfig!.allowLegacyRsaPkcs1, isFalse);

      final sigCfg = CreateSignatureConfig();
      await api.createSignature(
          payload: 'hello', keyAlias: 'payment_key', config: sigCfg);
      expect(sigCfg.allowDeviceCredentials, isNull);
      expect(fakePlatform.lastCreateSignatureConfig!.allowDeviceCredentials,
          isFalse);

      final promptCfg = SimplePromptConfig();
      await api.simplePrompt(promptMessage: 'Confirm', config: promptCfg);
      expect(promptCfg.allowDeviceCredentials, isNull);
      expect(
          fakePlatform.lastSimplePromptConfig!.allowDeviceCredentials, isFalse);

      final createEvent = events.firstWhere(
        (e) => e.operation == ComplianceOperation.createKeys,
      );
      expect(createEvent.outcome, ComplianceAuditOutcome.succeeded);
      expect(createEvent.aliasScope, 'named');
      expect(createEvent.securityLevel, KeySecurityLevel.strongBox);
    });

    test('blocks explicit downgrades and forbidImmutableStringDecrypt',
        () async {
      final events = <ComplianceAuditEvent>[];
      BiometricSignature.initialize(
        ComplianceConfig.forRegion(
          ComplianceRegion.eu,
          additionalFrameworks: const <ComplianceFramework>{
            ComplianceFramework.pciDss,
            ComplianceFramework.psd2Sca,
          },
          policyOverrides: CompliancePolicy(
            forbidImmutableStringDecrypt: true,
          ),
          auditSink: events.add,
        ),
      );
      BiometricSignature.recordConsent(
        BiometricConsentRecord(consentVersion: 'v1', purpose: 'auth'),
      );

      final api = BiometricSignature();

      final badConfigs = <CreateKeysConfig>[
        CreateKeysConfig(requireAuthentication: false),
        CreateKeysConfig(requireHardwareBacked: false),
        CreateKeysConfig(unlockedDeviceRequired: false),
        CreateKeysConfig(setInvalidatedByBiometricEnrollment: false),
        CreateKeysConfig(useDeviceCredentials: true),
      ];
      for (final cfg in badConfigs) {
        final res = await api.createKeys(config: cfg);
        expect(res.code, BiometricError.invalidInput);
      }
      expect(fakePlatform.createKeysCalls, 0);

      final badSig = await api.createSignature(
        payload: 'tx',
        config: CreateSignatureConfig(allowDeviceCredentials: true),
      );
      expect(badSig.code, BiometricError.invalidInput);
      expect(fakePlatform.createSignatureCalls, 0);

      final badSigBytes = await api.createSignatureFromBytes(
        payload: Uint8List.fromList([1]),
        config: CreateSignatureConfig(allowDeviceCredentials: true),
      );
      expect(badSigBytes.code, BiometricError.invalidInput);
      expect(fakePlatform.createSignatureFromBytesCalls, 0);

      final blockedStringDecrypt = await api.decrypt(
        payload: 'ciphertext',
        payloadFormat: PayloadFormat.base64,
      );
      expect(blockedStringDecrypt.code, BiometricError.invalidInput);
      expect(fakePlatform.decryptCalls, 0);

      final badDecryptBytesPkcs1 = await api.decryptBytes(
        payload: Uint8List.fromList([1]),
        config: DecryptConfig(allowLegacyRsaPkcs1: true),
      );
      expect(badDecryptBytesPkcs1.code, BiometricError.invalidInput);
      final badDecryptBytesCreds = await api.decryptBytes(
        payload: Uint8List.fromList([1]),
        config: DecryptConfig(allowDeviceCredentials: true),
      );
      expect(badDecryptBytesCreds.code, BiometricError.invalidInput);
      expect(fakePlatform.decryptBytesCalls, 0);

      // decryptBytes without downgrades is still allowed on a matching key.
      expect((await api.createKeys()).code, BiometricError.success);
      final okDecryptBytes = await api.decryptBytes(
        payload: Uint8List.fromList([1, 2]),
      );
      expect(okDecryptBytes.code, BiometricError.success);
      expect(fakePlatform.decryptBytesCalls, 1);

      final badPrompt = await api.simplePrompt(
        promptMessage: 'Verify',
        config: SimplePromptConfig(allowDeviceCredentials: true),
      );
      expect(badPrompt.code, BiometricError.invalidInput);
      expect(fakePlatform.simplePromptCalls, 0);

      expect(
        events.where((e) => e.outcome == ComplianceAuditOutcome.policyBlocked),
        isNotEmpty,
      );
    });

    test(
        'blocks emails and Luhn-valid PANs in metadata without false positives',
        () async {
      BiometricSignature.initialize(
        ComplianceConfig.forRegion(ComplianceRegion.eu),
      );
      BiometricSignature.recordConsent(
        BiometricConsentRecord(consentVersion: 'v1', purpose: 'auth'),
      );
      final api = BiometricSignature();

      // Safe alphanumeric IDs and non-Luhn numbers pass.
      expect(
        (await api.createKeys(
          keyAlias: 'TX-0A1B2C3D',
          promptMessage: 'Approve order TX-0A1B2C3D ref 1234567890123456',
        ))
            .code,
        BiometricError.success,
      );
      expect(
        (await api.simplePrompt(
          promptMessage: 'Batch ABC4532015112830366XYZ ref 9876543210',
        ))
            .code,
        BiometricError.success,
      );

      // Emails and Luhn-valid PANs are blocked without echoing the PII.
      const piiSamples = <String>[
        'alice@example.com',
        'Pay 4532015112830366',
        'Card 4532-0151-1283-0366',
        'Card 4532 0151 1283 0366',
      ];
      for (final sample in piiSamples) {
        final res = await api.simplePrompt(promptMessage: sample);
        expect(res.code, BiometricError.invalidInput, reason: sample);
        expect(res.error, isNot(contains(sample)));
      }

      // PII in keyAlias is blocked even for legacy-alias-compatible sign.
      final signRes = await api.createSignature(
        keyAlias: 'user@example.com',
        payload: 'payload',
      );
      expect(signRes.code, BiometricError.invalidInput);
      expect(signRes.error, isNot(contains('user@example.com')));
    });

    test('enforces consent and supports ConsentVerifier override', () async {
      final events = <ComplianceAuditEvent>[];
      var verifierAllow = false;
      BiometricSignature.initialize(
        ComplianceConfig.forRegion(
          ComplianceRegion.eu,
          auditSink: events.add,
        ),
      );
      final api = BiometricSignature();

      // No consent recorded -> blocked.
      final blocked = await api.createKeys();
      expect(blocked.code, BiometricError.invalidInput);
      expect(fakePlatform.createKeysCalls, 0);
      expect(
        events.last.outcome,
        ComplianceAuditOutcome.consentRequired,
      );

      await BiometricSignature(complianceConfig: ComplianceConfig.unrestricted)
          .createKeys();
      // Custom verifier returning expired record -> blocked.
      final verifierApi = BiometricSignature(
        complianceConfig: ComplianceConfig.forRegion(
          ComplianceRegion.uk,
          consentScope: ConsentScope(purpose: 'sign'),
          consentVerifier: (request) async {
            expect(request.region, ComplianceRegion.uk);
            expect(request.operation, 'createSignature');
            if (!verifierAllow) {
              return BiometricConsentRecord(
                consentVersion: 'v1',
                purpose: 'sign',
                region: ComplianceRegion.uk,
                grantedAt:
                    DateTime.now().toUtc().subtract(const Duration(days: 2)),
                expiresAt:
                    DateTime.now().toUtc().subtract(const Duration(days: 1)),
              );
            }
            return BiometricConsentRecord(
              consentVersion: 'v2',
              purpose: 'sign',
              region: ComplianceRegion.uk,
            );
          },
        ),
      );
      expect(
        (await verifierApi.createSignature(payload: 'tx')).code,
        BiometricError.invalidInput,
      );
      verifierAllow = true;
      expect(
        (await verifierApi.createSignature(payload: 'tx')).code,
        BiometricError.success,
      );
    });

    test('validateCreateKeys reports violations and resolved defaults', () {
      BiometricSignature.initialize(
        ComplianceConfig.forRegion(
          ComplianceRegion.us,
          additionalFrameworks: const <ComplianceFramework>{
            ComplianceFramework.pciDss,
          },
        ),
      );
      final api = BiometricSignature();

      final invalid = api.validateCreateKeys(
        keyAlias: '4532-0151-1283-0366',
        config: CreateKeysConfig(
          requireAuthentication: false,
          requireHardwareBacked: false,
          unlockedDeviceRequired: false,
        ),
        promptMessage: 'alice@example.com',
      );
      expect(invalid.isCompliant, isFalse);
      final ruleIds = invalid.violations.map((v) => v.ruleId).toSet();
      expect(ruleIds, contains('forbidPiiInMetadata'));
      expect(ruleIds, contains('requireAuthentication'));
      expect(ruleIds, contains('requireHardwareBacked'));
      expect(ruleIds, contains('requireUnlockedDevice'));

      final valid = api.validateCreateKeys(
        keyAlias: 'vault_key',
        config: CreateKeysConfig(failIfExists: true),
      );
      expect(valid.isCompliant, isTrue);
      expect(valid.violations, isEmpty);
      expect(valid.resolvedConfig!.requireHardwareBacked, isTrue);
      expect(valid.resolvedConfig!.unlockedDeviceRequired, isTrue);
      expect(valid.resolvedConfig!.requireAuthentication, isTrue);
      expect(valid.resolvedConfig!.failIfExists, isTrue);
    });

    test('exportKeyInventory emits non-secret metadata only', () async {
      BiometricSignature.initialize(
        ComplianceConfig.forRegion(ComplianceRegion.us),
      );
      BiometricSignature.recordConsent(
        BiometricConsentRecord(consentVersion: 'v1', purpose: 'auth'),
      );
      final api = BiometricSignature();
      await api.createKeys();
      await api.createKeys(
        keyAlias: 'my_super_secret_alias',
        config: CreateKeysConfig(
          attestationChallenge: Uint8List.fromList([1, 2, 3, 4]),
        ),
      );

      final inventory = await api.exportKeyInventory(checkValidity: true);
      expect(inventory.biometricDataStoredByPlugin, isFalse);
      expect(inventory.region, ComplianceRegion.us);
      expect(inventory.maxKeyRetentionAdvisory, const Duration(days: 1095));
      expect(inventory.keys, hasLength(2));

      final jsonString = jsonEncode(inventory.toJson());
      expect(jsonString, isNot(contains('my_super_secret_alias')));
      expect(jsonString, isNot(contains('SECRET_PUBLIC_KEY_MATERIAL')));
      expect(jsonString, isNot(contains('SECRET_DECRYPT_KEY_MATERIAL')));
      expect(
        inventory.keys.map((e) => e.aliasScope).toSet(),
        {'default', 'named'},
      );
      expect(
        inventory.keys.where((e) => e.hasAttestationChain),
        hasLength(1),
      );
    });

    test('eraseKeyData and eraseAllUserData return verified receipts',
        () async {
      final events = <ComplianceAuditEvent>[];
      BiometricSignature.initialize(
        ComplianceConfig.forRegion(
          ComplianceRegion.eu,
          auditSink: events.add,
        ),
      );
      BiometricSignature.recordConsent(
        BiometricConsentRecord(consentVersion: 'v1', purpose: 'auth'),
      );
      final api = BiometricSignature();
      await api.createKeys();
      await api.createKeys(keyAlias: 'secret_alias_1');

      final singleReceipt = await api.eraseKeyData(keyAlias: 'secret_alias_1');
      expect(singleReceipt.scope, 'single');
      expect(singleReceipt.deleteSucceeded, isTrue);
      expect(singleReceipt.verifiedRemoved, isTrue);
      expect(singleReceipt.priorKeyCount, 2);
      expect(singleReceipt.remainingKeyCount, 1);
      expect(singleReceipt.consentRevoked, isFalse);
      expect(BiometricSignature.activeConsent(), isNotNull);

      // Simulate incomplete erasure.
      fakePlatform.leaveAliasAfterDelete = true;
      final unverified = await api.eraseAllUserData(revokeConsent: false);
      expect(unverified.deleteSucceeded, isTrue);
      expect(unverified.verifiedRemoved, isFalse);
      expect(unverified.consentRevoked, isFalse);
      expect(BiometricSignature.activeConsent(), isNotNull);

      // Verified full erasure with consent revocation.
      fakePlatform.leaveAliasAfterDelete = false;
      final fullReceipt = await api.eraseAllUserData();
      expect(fullReceipt.scope, 'all');
      expect(fullReceipt.deleteSucceeded, isTrue);
      expect(fullReceipt.verifiedRemoved, isTrue);
      expect(fullReceipt.priorKeyCount, 1);
      expect(fullReceipt.remainingKeyCount, 0);
      expect(fullReceipt.consentRevoked, isTrue);
      expect(BiometricSignature.activeConsent(), isNull);
      expect(fullReceipt.toJson()['verifiedRemoved'], isTrue);

      // Ensure zero PII or secrets leaked into any audit event.
      final allEventsJson = jsonEncode(events.map((e) => e.toJson()).toList());
      expect(allEventsJson, isNot(contains('secret_alias_1')));
      expect(allEventsJson, isNot(contains('SECRET_')));
    });

    test('audit sink exceptions never break crypto or erasure operations',
        () async {
      BiometricSignature.initialize(
        ComplianceConfig.forRegion(
          ComplianceRegion.eu,
          auditSink: (_) => throw StateError('sink boom'),
        ),
      );
      BiometricSignature.recordConsent(
        BiometricConsentRecord(consentVersion: 'v1', purpose: 'auth'),
      );
      final api = BiometricSignature();

      expect(
        (await api.createKeys(keyAlias: 'resilient')).code,
        BiometricError.success,
      );
      expect(
        (await api.createSignature(payload: 'data', keyAlias: 'resilient'))
            .code,
        BiometricError.success,
      );
      final inventory = await api.exportKeyInventory();
      expect(inventory.keys, hasLength(1));
      final receipt = await api.eraseAllUserData();
      expect(receipt.verifiedRemoved, isTrue);
    });

    test(
        'per-instance config overrides global; null follows global dynamically',
        () async {
      final dynamicApi = BiometricSignature();
      final unrestrictedInstance = BiometricSignature(
        complianceConfig: ComplianceConfig.unrestricted,
      );

      BiometricSignature.initialize(
        ComplianceConfig.forRegion(ComplianceRegion.eu),
      );
      // dynamicApi sees global EU policy (consent required -> blocked).
      expect((await dynamicApi.createKeys()).code, BiometricError.invalidInput);
      // Explicit unrestricted instance is unaffected.
      expect(
        (await unrestrictedInstance.createKeys()).code,
        BiometricError.success,
      );

      BiometricSignature.resetCompliance();
      expect((await dynamicApi.createKeys()).code, BiometricError.success);
    });
  });
}

class BiometricSignaturePluginScope {
  final BiometricSignaturePlatform _previous =
      BiometricSignaturePlatform.instance;

  void dispose() {
    BiometricSignaturePlatform.instance = _previous;
  }
}
