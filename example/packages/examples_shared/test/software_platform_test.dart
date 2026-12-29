import 'dart:convert';
import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature/biometric_signature_platform_interface.dart'
    show BiometricSignaturePlatform;
import 'package:examples_shared/attestation.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/testing.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late SoftwareBiometricPlatform fake;
  final api = BiometricSignature();

  SoftwareBiometricPlatform install(DevicePlatform platform) {
    fake = SoftwareBiometricPlatform(simulatedPlatform: platform);
    BiometricSignaturePlatform.instance = fake;
    return fake;
  }

  /// What the public key of each type says it is.
  const described = <KeyType, String>{
    KeyType.rsa2048: 'RSA 2048',
    KeyType.ecdsaP256: 'EC P-256',
    KeyType.rsa3072: 'RSA 3072',
    KeyType.ecdsaP384: 'EC P-384',
    KeyType.mlDsa65: 'ML-DSA-65',
    KeyType.mlDsa87: 'ML-DSA-87',
  };

  /// The types each platform creates as asked, as the plugin does.
  bool creates(DevicePlatform platform, KeyType type) => switch (platform) {
        DevicePlatform.android => true,
        DevicePlatform.ios || DevicePlatform.macos => type != KeyType.ecdsaP384,
        _ => type == KeyType.rsa2048,
      };

  group('sign → verify', () {
    for (final platform in [
      DevicePlatform.android,
      DevicePlatform.ios,
      DevicePlatform.macos,
      DevicePlatform.windows,
    ]) {
      for (final type in KeyType.values) {
        test('${platform.label} ${type.name}', () async {
          install(platform);
          expect((await api.supportedKeyTypes()).contains(type),
              creates(platform, type));
          expect(await api.supportedKeyTypes({type}),
              creates(platform, type) ? {type} : isEmpty);

          final created = await api.createKeys(
            keyAlias: 'k',
            config: CreateKeysConfig(keyTypes: [type]),
            keyFormat: KeyFormat.pem,
          );
          // No type is ever replaced by another one, on Windows either.
          if (!creates(platform, type)) {
            expect(created.code, BiometricError.notSupported);
            expect(created.publicKey, isNull);
            expect(await api.listKeyAliases(), isEmpty);
            return;
          }
          expect(created.code, BiometricError.success);
          expect(created.keyType, type);
          expect(created.publicKey, startsWith('-----BEGIN PUBLIC KEY-----'));
          // The key is what its type says.
          expect(ParsedPublicKey.parse(created.publicKey!).description,
              described[type]);
          final info = await api.getKeyInfo(keyAlias: 'k');
          expect(info.keyType, type);

          final bytes = utf8.encode('canonical payload');
          final sig =
              await api.createSignatureFromBytes(payload: bytes, keyAlias: 'k');
          expect(sig.code, BiometricError.success);
          expect(sig.keyType, type);
          expect(
            verifySignature(
              publicKey: created.publicKey!,
              message: bytes,
              signature: base64.decode(sig.signature!),
            ).isValid,
            isTrue,
          );
          final text = await api.createSignature(
              payload: 'hello',
              keyAlias: 'k',
              signatureFormat: SignatureFormat.hex);
          expect(
            verifySignature(
              publicKey: text.publicKey!,
              message: utf8.encode('hello'),
              signature: fromHex(text.signature!),
            ).isValid,
            isTrue,
          );
          expect(text.signatureBytes, fromHex(text.signature!));
        });
      }
    }

    test('P-384 keys sign with SHA-384, RSA-3072 keys with SHA-256', () async {
      install(DevicePlatform.android);
      final message = utf8.encode('digest check');
      Future<VerifyOutcome> signed(
          KeyType type, SignatureAlgorithm algorithm) async {
        await api.createKeys(config: CreateKeysConfig(keyTypes: [type]));
        final sig = await api.createSignatureFromBytes(
            payload: Uint8List.fromList(message));
        return verifySignature(
          publicKey: sig.publicKey!,
          message: message,
          signature: sig.signatureBytes!,
          algorithm: algorithm,
        );
      }

      expect(
          (await signed(KeyType.ecdsaP384, SignatureAlgorithm.ecdsaSha384))
              .isValid,
          isTrue);
      expect(
          (await signed(KeyType.ecdsaP384, SignatureAlgorithm.ecdsaSha256))
              .isValid,
          isFalse);
      expect(
          (await signed(KeyType.rsa3072, SignatureAlgorithm.rsaPkcs1Sha256))
              .isValid,
          isTrue);
      expect(
          (await signed(KeyType.rsa3072, SignatureAlgorithm.rsaPkcs1Sha384))
              .isValid,
          isFalse);
    });

    test('ML-DSA signatures are randomized and have the standard sizes',
        () async {
      install(DevicePlatform.ios);
      final message = Uint8List.fromList(utf8.encode('same message'));
      for (final (type, length) in [
        (KeyType.mlDsa65, 3309),
        (KeyType.mlDsa87, 4627),
      ]) {
        await api.createKeys(config: CreateKeysConfig(keyTypes: [type]));
        final first = await api.createSignatureFromBytes(payload: message);
        final second = await api.createSignatureFromBytes(payload: message);
        expect(first.signatureBytes, hasLength(length));
        expect(first.signatureBytes, isNot(second.signatureBytes));
      }
    });
  });

  group('signature type support', () {
    test('a device without ML-DSA reports and rejects it', () async {
      for (final platform in [DevicePlatform.android, DevicePlatform.ios]) {
        install(platform).mlDsaSupported = false;
        for (final type in [KeyType.mlDsa65, KeyType.mlDsa87]) {
          expect(await api.supportedKeyTypes({type}), isEmpty);
          expect(
              (await api.createKeys(config: CreateKeysConfig(keyTypes: [type])))
                  .code,
              BiometricError.notSupported);
        }
        expect(await api.supportedKeyTypes(), {
          KeyType.rsa2048,
          KeyType.ecdsaP256,
          KeyType.rsa3072,
          if (platform == DevicePlatform.android) KeyType.ecdsaP384,
        });
      }
    });

    test('createKeys takes the first key type of the list the device has',
        () async {
      const preference = [
        KeyType.mlDsa87,
        KeyType.ecdsaP384,
        KeyType.ecdsaP256,
        KeyType.rsa2048,
      ];
      Future<KeyType?> created(DevicePlatform platform,
          {bool mlDsa = true}) async {
        install(platform).mlDsaSupported = mlDsa;
        final result = await api.createKeys(
            config: CreateKeysConfig(keyTypes: preference));
        expect(result.code, BiometricError.success, reason: result.error);
        expect((await api.getKeyInfo()).keyType, result.keyType);
        return result.keyType;
      }

      expect(await created(DevicePlatform.android), KeyType.mlDsa87);
      expect(await created(DevicePlatform.android, mlDsa: false),
          KeyType.ecdsaP384);
      // The Secure Enclave has no P-384.
      expect(
          await created(DevicePlatform.ios, mlDsa: false), KeyType.ecdsaP256);
      // Windows Hello only has RSA-2048, and gets it because it was listed.
      expect(await created(DevicePlatform.windows), KeyType.rsa2048);

      // An empty list asks for nothing.
      install(DevicePlatform.android);
      expect(
          (await api.createKeys(config: CreateKeysConfig(keyTypes: []))).code,
          BiometricError.invalidInput);
    });

    test('an unsupported type leaves the existing key alone', () async {
      install(DevicePlatform.ios);
      final existing = await api.createKeys(
          config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]));
      final rejected = await api.createKeys(
          config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP384]));
      expect(rejected.code, BiometricError.notSupported);
      expect((await api.getKeyInfo()).publicKey, existing.publicKey);

      install(DevicePlatform.windows);
      final hello = await api.createKeys();
      // P-256 included: Windows no longer creates an RSA key in its place.
      for (final type in [
        KeyType.ecdsaP256,
        KeyType.rsa3072,
        KeyType.ecdsaP384,
        KeyType.mlDsa65,
        KeyType.mlDsa87,
      ]) {
        expect(
            (await api.createKeys(config: CreateKeysConfig(keyTypes: [type])))
                .code,
            BiometricError.notSupported);
      }
      expect((await api.getKeyInfo()).publicKey, hello.publicKey);
    });

    test('classical decryption skips the types that only sign', () async {
      const classical = [DecryptionAlgorithm.classical];
      for (final platform in [DevicePlatform.android, DevicePlatform.macos]) {
        install(platform);
        final existing = await api.createKeys(
            config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]));
        // Nothing in the list can decrypt that way: nothing is created, and
        // no signing-only key takes its place.
        final rejected = await api.createKeys(
          config: CreateKeysConfig(
            keyTypes: [KeyType.ecdsaP384, KeyType.mlDsa65, KeyType.mlDsa87],
            decryptionAlgorithms: classical,
          ),
        );
        expect(rejected.code, BiometricError.notSupported,
            reason: platform.label);
        expect((await api.getKeyInfo()).publicKey, existing.publicKey);

        // With a type that can, the ones before it are skipped although
        // the device could have created them.
        final created = await api.createKeys(
          config: CreateKeysConfig(
            keyTypes: [KeyType.mlDsa87, KeyType.rsa3072, KeyType.ecdsaP256],
            decryptionAlgorithms: classical,
          ),
        );
        expect(created.code, BiometricError.success, reason: created.error);
        expect(created.keyType, KeyType.rsa3072);
        expect(created.decryptionAlgorithm, DecryptionAlgorithm.classical);
      }
    });

    test('the key type decides before the decryption algorithm', () async {
      const both = [DecryptionAlgorithm.classical, DecryptionAlgorithm.xWing];
      const types = [KeyType.mlDsa65, KeyType.ecdsaP256];
      Future<KeyCreationResult> create(bool xWing) {
        install(DevicePlatform.android).xWingSupported = xWing;
        return api.createKeys(
          config: CreateKeysConfig(keyTypes: types, decryptionAlgorithms: both),
        );
      }

      // ML-DSA-65 comes first and can decrypt with X-Wing, so that is what
      // is created, although classical decryption was preferred.
      final preferred = await create(true);
      expect(preferred.keyType, KeyType.mlDsa65);
      expect(preferred.decryptionAlgorithm, DecryptionAlgorithm.xWing);
      // Without X-Wing an ML-DSA key couldn't decrypt at all.
      final fallback = await create(false);
      expect(fallback.keyType, KeyType.ecdsaP256);
      expect(fallback.decryptionAlgorithm, DecryptionAlgorithm.classical);
      expect(fallback.isHybridMode, isTrue);
    });

    test('what a key decrypts with is reported per platform', () async {
      Future<DecryptionAlgorithm?> reportedFor(
          DevicePlatform platform, KeyType type,
          [List<DecryptionAlgorithm>? asked]) async {
        install(platform);
        final created = await api.createKeys(
          config:
              CreateKeysConfig(keyTypes: [type], decryptionAlgorithms: asked),
        );
        expect(created.code, BiometricError.success, reason: created.error);
        expect((await api.getKeyInfo()).decryptionAlgorithm,
            created.decryptionAlgorithm);
        return created.decryptionAlgorithm;
      }

      const classical = [DecryptionAlgorithm.classical];
      // Android keys decrypt only when created to.
      for (final type in [KeyType.rsa2048, KeyType.ecdsaP256]) {
        expect(await reportedFor(DevicePlatform.android, type), isNull);
        expect(await reportedFor(DevicePlatform.android, type, classical),
            DecryptionAlgorithm.classical);
      }
      // iOS and macOS RSA and P-256 keys always can.
      for (final type in [KeyType.rsa2048, KeyType.ecdsaP256]) {
        expect(await reportedFor(DevicePlatform.ios, type),
            DecryptionAlgorithm.classical);
      }
      expect(await reportedFor(DevicePlatform.ios, KeyType.mlDsa65), isNull);
      // Windows Hello keys never do.
      expect(
          await reportedFor(DevicePlatform.windows, KeyType.rsa2048), isNull);
    });

    test('an ML-DSA key cannot decrypt', () async {
      for (final platform in [DevicePlatform.android, DevicePlatform.ios]) {
        install(platform);
        await api.createKeys(
            config: CreateKeysConfig(keyTypes: [KeyType.mlDsa65]));
        final result = await api.decrypt(
          payload: base64.encode(List<int>.filled(128, 1)),
          payloadFormat: PayloadFormat.base64,
        );
        expect(result.code, BiometricError.notSupported);
      }
    });
  });

  group('encrypt with EncryptionTarget → fake decrypt', () {
    Future<void> roundTrip(DevicePlatform platform, CreateKeysConfig config,
        {required Type expectedScheme}) async {
      install(platform);
      final created = await api.createKeys(keyAlias: 'v', config: config);
      expect(created.code, BiometricError.success);
      final scheme = EncryptionTarget.resolve(
        platform: platform,
        keyType: created.keyType?.name,
        publicKey: created.publicKey,
        decryptingPublicKey: created.decryptingPublicKey,
        decryptionAlgorithm: created.decryptionAlgorithm?.name,
        isHybridMode: created.isHybridMode,
      );
      expect(scheme.runtimeType, expectedScheme, reason: scheme.description);
      for (final format in PayloadFormat.values) {
        final ct = scheme.encrypt('secret ✓ ${format.name}');
        final payload =
            format == PayloadFormat.hex ? toHex(ct) : base64.encode(ct);
        final result = await api.decrypt(
            payload: payload, payloadFormat: format, keyAlias: 'v');
        expect(result.code, BiometricError.success, reason: result.error);
        expect(result.decryptedData, 'secret ✓ ${format.name}');
      }
      // Line-wrapped base64 decrypts too: whitespace is ignored.
      final wrapped = base64
          .encode(scheme.encrypt('wrapped'))
          .replaceAllMapped(RegExp('.{1,16}'), (m) => '${m[0]}\r\n');
      final unwrapped = await api.decrypt(
          payload: wrapped, payloadFormat: PayloadFormat.base64, keyAlias: 'v');
      expect(unwrapped.decryptedData, 'wrapped', reason: unwrapped.error);
      // decryptBytes returns the plaintext itself, including bytes that are
      // not UTF-8, which decrypt() cannot return.
      final binary = Uint8List.fromList([0x00, 0xff, 0xfe, 0x80, 0x01]);
      final binaryCt = scheme.encryptBytes(binary);
      final asBytes = await api.decryptBytes(payload: binaryCt, keyAlias: 'v');
      expect(asBytes.code, BiometricError.success, reason: asBytes.error);
      expect(asBytes.decryptedBytes, binary);
      expect(asBytes.decryptedData, isNull);
      // The reply is read-only, like the engine's. The app gets a copy it can
      // clear.
      final reply = await fake.decryptBytes(binaryCt, 'v', null, null);
      expect(() => reply.decryptedBytes![0] = 1, throwsUnsupportedError);
      zeroizeBytes(asBytes.decryptedBytes!);
      expect(asBytes.decryptedBytes, everyElement(0));
      final asText = await api.decrypt(
          payload: base64.encode(binaryCt),
          payloadFormat: PayloadFormat.base64,
          keyAlias: 'v');
      expect(asText.code, BiometricError.unknown);
      expect(asText.decryptedData, isNull);
      final empty =
          await api.decryptBytes(payload: Uint8List(0), keyAlias: 'v');
      expect(empty.code, BiometricError.invalidInput);
      // getKeyInfo resolves to the same scheme.
      final info = await api.getKeyInfo(keyAlias: 'v');
      final again = EncryptionTarget.resolve(
        platform: platform,
        keyType: info.keyType?.name,
        publicKey: info.publicKey,
        decryptingPublicKey: info.decryptingPublicKey,
        decryptionAlgorithm: info.decryptionAlgorithm?.name,
        isHybridMode: info.isHybridMode,
      );
      expect(again.toJson(), scheme.toJson());
    }

    test('Android hybrid EC (ECIES, Android KDF)', () async {
      await roundTrip(
        DevicePlatform.android,
        CreateKeysConfig(
            keyTypes: [KeyType.ecdsaP256],
            decryptionAlgorithms: [DecryptionAlgorithm.classical]),
        expectedScheme: EciesScheme,
      );
      final info = await api.getKeyInfo(keyAlias: 'v');
      expect(info.isHybridMode, isTrue);
      expect(info.decryptingPublicKey, isNot(info.publicKey));
    });

    test('Android RSA created to decrypt (OAEP, MGF1-SHA-1)', () async {
      await roundTrip(
        DevicePlatform.android,
        CreateKeysConfig(
            keyTypes: [KeyType.rsa2048],
            decryptionAlgorithms: [DecryptionAlgorithm.classical]),
        expectedScheme: RsaOaepScheme,
      );
    });

    test('RSA-3072 keys decrypt OAEP like RSA-2048 ones', () async {
      await roundTrip(
        DevicePlatform.android,
        CreateKeysConfig(
            keyTypes: [KeyType.rsa3072],
            decryptionAlgorithms: [DecryptionAlgorithm.classical]),
        expectedScheme: RsaOaepScheme,
      );
      await roundTrip(
        DevicePlatform.ios,
        CreateKeysConfig(keyTypes: [KeyType.rsa3072]),
        expectedScheme: RsaOaepScheme,
      );
    });

    test('nothing can be encrypted to an ML-DSA key', () async {
      install(DevicePlatform.ios);
      final created = await api.createKeys(
          config: CreateKeysConfig(keyTypes: [KeyType.mlDsa65]));
      final scheme = EncryptionTarget.resolve(
        platform: DevicePlatform.ios,
        keyType: created.keyType?.name,
        publicKey: created.publicKey,
      );
      expect(scheme, isA<UnsupportedScheme>());
    });

    test('Apple EC (ECIES, Apple KDF)', () async {
      await roundTrip(
        DevicePlatform.ios,
        CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]),
        expectedScheme: EciesScheme,
      );
    });

    test('Apple RSA (OAEP, MGF1-SHA-256; publicKey, not hybrid)', () async {
      await roundTrip(
        DevicePlatform.macos,
        CreateKeysConfig(keyTypes: [KeyType.rsa2048]),
        expectedScheme: RsaOaepScheme,
      );
      final info = await api.getKeyInfo(keyAlias: 'v');
      expect(info.isHybridMode, isFalse);
      expect(info.decryptingPublicKey, isNull);
    });

    test('a payload for the wrong platform fails to decrypt', () async {
      install(DevicePlatform.ios);
      final created = await api.createKeys(
          config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]));
      final wrong = EciesScheme(
          EciesVariant.android, publicKeyToSpki(created.publicKey!));
      final result = await api.decrypt(
          payload: wrong.encryptToBase64('x'),
          payloadFormat: PayloadFormat.base64);
      expect(result.code, BiometricError.unknown);
    });

    test('Windows decrypt is notAvailable; Android signing-only EC fails',
        () async {
      install(DevicePlatform.windows);
      await api.createKeys();
      expect(
          (await api.decrypt(
                  payload: 'AA==', payloadFormat: PayloadFormat.base64))
              .code,
          BiometricError.notAvailable);
      install(DevicePlatform.android);
      final ec = await api.createKeys(
          config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]));
      expect(
          EncryptionTarget.resolve(
                  platform: DevicePlatform.android,
                  keyType: ec.keyType?.name,
                  publicKey: ec.publicKey,
                  isHybridMode: ec.isHybridMode)
              .isSupported,
          isFalse);
      expect(
          (await api.decrypt(
                  payload: 'AA==', payloadFormat: PayloadFormat.base64))
              .code,
          BiometricError.unknown);
    });

    test('nothing is sealed to an Android RSA key that only signs', () async {
      install(DevicePlatform.android);
      final rsa = await api.createKeys(
          config: CreateKeysConfig(keyTypes: [KeyType.rsa2048]));
      expect(rsa.decryptionAlgorithm, isNull);
      // Its public key is an ordinary RSA key: only the result's
      // decryptionAlgorithm says that it can't decrypt.
      final scheme = EncryptionTarget.resolve(
        platform: DevicePlatform.android,
        keyType: rsa.keyType?.name,
        publicKey: rsa.publicKey,
        decryptionAlgorithm: rsa.decryptionAlgorithm?.name,
        isHybridMode: rsa.isHybridMode,
      );
      expect(scheme, isA<UnsupportedScheme>());
      // What a sender who ignored that would have sealed can't be opened.
      final sealed =
          RsaOaepScheme(RsaOaepMgf1.sha1, publicKeyToSpki(rsa.publicKey!))
              .encryptToBase64('x');
      final opened = await api.decrypt(
          payload: sealed, payloadFormat: PayloadFormat.base64);
      expect(opened.code, BiometricError.unknown);
      expect(opened.decryptedData, isNull);
    });
  });

  group('X-Wing decryption keys', () {
    final info = Uint8List.fromList(utf8.encode('examples/test'));

    HpkeXWingScheme schemeOf(
      DevicePlatform platform, {
      required String? keyType,
      required String? publicKey,
      required String? decryptingPublicKey,
      required String? decryptionAlgorithm,
      required bool? isHybridMode,
    }) =>
        EncryptionTarget.resolve(
          platform: platform,
          keyType: keyType,
          publicKey: publicKey,
          decryptingPublicKey: decryptingPublicKey,
          decryptionAlgorithm: decryptionAlgorithm,
          isHybridMode: isHybridMode,
          hpkeInfo: info,
        ) as HpkeXWingScheme;

    HpkeXWingScheme schemeFor(DevicePlatform platform, KeyCreationResult key) =>
        schemeOf(
          platform,
          keyType: key.keyType?.name,
          publicKey: key.publicKey,
          decryptingPublicKey: key.decryptingPublicKey,
          decryptionAlgorithm: key.decryptionAlgorithm?.name,
          isHybridMode: key.isHybridMode,
        );

    for (final platform in [
      DevicePlatform.android,
      DevicePlatform.ios,
      DevicePlatform.macos,
    ]) {
      test('${platform.label}: a second key beside every signature type',
          () async {
        install(platform);
        expect(await api.supportedDecryptionAlgorithms(),
            {DecryptionAlgorithm.classical, DecryptionAlgorithm.xWing});
        for (final type in KeyType.values) {
          if (!creates(platform, type)) continue;
          final created = await api.createKeys(
            keyAlias: 'pq',
            config: CreateKeysConfig(
              keyTypes: [type],
              // X-Wing first, so it is what every type gets, including
              // the ones that could have decrypted classically.
              decryptionAlgorithms: [
                DecryptionAlgorithm.xWing,
                DecryptionAlgorithm.classical,
              ],
            ),
          );
          expect(created.code, BiometricError.success, reason: created.error);
          // The signing key is reported as it always is.
          expect(created.keyType, type);
          expect(created.isHybridMode, isTrue);
          expect(created.decryptionAlgorithm, DecryptionAlgorithm.xWing);
          expect(ParsedPublicKey.parse(created.decryptingPublicKey!),
              isA<XWingPublicKeyInfo>());

          final keyInfo = await api.getKeyInfo(keyAlias: 'pq');
          expect(keyInfo.isHybridMode, isTrue);
          expect(keyInfo.decryptionAlgorithm, DecryptionAlgorithm.xWing);
          expect(keyInfo.decryptingPublicKey, created.decryptingPublicKey);
          expect(
              schemeOf(
                platform,
                keyType: keyInfo.keyType?.name,
                publicKey: keyInfo.publicKey,
                decryptingPublicKey: keyInfo.decryptingPublicKey,
                decryptionAlgorithm: keyInfo.decryptionAlgorithm?.name,
                isHybridMode: keyInfo.isHybridMode,
              ).toJson(),
              schemeFor(platform, created).toJson());

          final scheme = schemeFor(platform, created);
          final config = DecryptConfig(info: info);
          final binary = Uint8List.fromList([0x00, 0xff, 0xfe, 0x80, 0x01]);
          final asBytes = await api.decryptBytes(
              payload: scheme.encryptBytes(binary),
              keyAlias: 'pq',
              config: config);
          expect(asBytes.code, BiometricError.success, reason: asBytes.error);
          expect(asBytes.decryptedBytes, binary);
          final asText = await api.decrypt(
              payload: scheme.encryptToBase64('secret ✓'),
              payloadFormat: PayloadFormat.base64,
              keyAlias: 'pq',
              config: config);
          expect(asText.decryptedData, 'secret ✓', reason: asText.error);
          // The signing key still signs.
          final signed =
              await api.createSignature(payload: 'p', keyAlias: 'pq');
          expect(signed.code, BiometricError.success, reason: signed.error);
        }
      });
    }

    test('what is not a payload for the key is invalid input', () async {
      install(DevicePlatform.android);
      final created = await api.createKeys(
        keyAlias: 'pq',
        config: CreateKeysConfig(
          keyTypes: [KeyType.rsa2048],
          decryptionAlgorithms: [DecryptionAlgorithm.xWing],
        ),
      );
      final scheme = schemeFor(DevicePlatform.android, created);
      final config = DecryptConfig(info: info);
      final payload = scheme.encryptBytes(Uint8List.fromList([1, 2, 3]));
      Future<BiometricError?> code(Uint8List payload,
              {DecryptConfig? config}) async =>
          (await api.decryptBytes(
                  payload: payload, keyAlias: 'pq', config: config))
              .code;

      expect(await code(payload, config: config), BiometricError.success);
      // Another info, or none.
      expect(await code(payload), BiometricError.invalidInput);
      expect(
          await code(payload,
              config: DecryptConfig(info: Uint8List.fromList([1]))),
          BiometricError.invalidInput);
      // Too short, and modified in each part.
      expect(
          await code(Uint8List.sublistView(payload, 0, 1135), config: config),
          BiometricError.invalidInput);
      for (final index in [0, 1100, 1120, payload.length - 1]) {
        final modified = Uint8List.fromList(payload)..[index] ^= 1;
        expect(
            await code(modified, config: config), BiometricError.invalidInput,
            reason: 'byte $index');
      }
      // Bytes that aren't text can't come back from decrypt().
      final binary = scheme.encryptBytes(Uint8List.fromList([0xff, 0xfe]));
      final asText = await api.decrypt(
          payload: base64.encode(binary),
          payloadFormat: PayloadFormat.base64,
          keyAlias: 'pq',
          config: config);
      expect(asText.code, BiometricError.invalidInput);
      expect(asText.error, contains('decryptBytes'));
      // The RSA key beside it doesn't decrypt what a sender encrypts to it:
      // the alias opens X-Wing payloads only. (EncryptionTarget would not
      // seal this way: the key reports xWing, not classical.)
      final oaep =
          RsaOaepScheme(RsaOaepMgf1.sha1, publicKeyToSpki(created.publicKey!))
              .encrypt('classical');
      expect(await code(oaep), BiometricError.invalidInput);
      // An invalidated key is reported as that.
      fake.invalidate(alias: 'pq');
      expect(
          await code(payload, config: config), BiometricError.keyInvalidated);
    });

    test('a classical key rejects an HPKE info', () async {
      install(DevicePlatform.ios);
      final created = await api.createKeys(
          keyAlias: 'c',
          config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]));
      final ct = EncryptionTarget.resolve(
        platform: DevicePlatform.ios,
        keyType: created.keyType?.name,
        publicKey: created.publicKey,
      ).encryptBytes(Uint8List.fromList([1]));
      final result = await api.decryptBytes(
          payload: ct, keyAlias: 'c', config: DecryptConfig(info: info));
      expect(result.code, BiometricError.invalidInput);
    });

    test('an unsupported device says so and keeps the existing key', () async {
      install(DevicePlatform.android).xWingSupported = false;
      expect(await api.supportedDecryptionAlgorithms(),
          {DecryptionAlgorithm.classical});
      expect(
          await api.supportedDecryptionAlgorithms({DecryptionAlgorithm.xWing}),
          isEmpty);
      final first = await api.createKeys(
          keyAlias: 'k',
          config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]));
      final refused = await api.createKeys(
        keyAlias: 'k',
        config: CreateKeysConfig(
          keyTypes: [KeyType.ecdsaP256],
          decryptionAlgorithms: [DecryptionAlgorithm.xWing],
        ),
      );
      expect(refused.code, BiometricError.notSupported);
      expect((await api.getKeyInfo(keyAlias: 'k')).publicKey, first.publicKey);

      // Windows Hello keys only sign.
      install(DevicePlatform.windows);
      expect(await api.supportedDecryptionAlgorithms(), isEmpty);
      final windows = await api.createKeys(
        config:
            CreateKeysConfig(decryptionAlgorithms: [DecryptionAlgorithm.xWing]),
      );
      expect(windows.code, BiometricError.notSupported);
    });

    test('replacing or deleting the key removes the X-Wing key', () async {
      install(DevicePlatform.ios);
      await api.createKeys(
        keyAlias: 'k',
        config: CreateKeysConfig(
          keyTypes: [KeyType.ecdsaP256],
          decryptionAlgorithms: [DecryptionAlgorithm.xWing],
        ),
      );
      expect(fake.keyFor('k')!.xWingKey, isNotNull);
      await api.createKeys(
          keyAlias: 'k',
          config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]));
      final replaced = await api.getKeyInfo(keyAlias: 'k');
      expect(replaced.isHybridMode, isFalse);
      // Back to what a Secure Enclave P-256 key does by itself.
      expect(replaced.decryptionAlgorithm, DecryptionAlgorithm.classical);
      expect(fake.keyFor('k')!.xWingKey, isNull);
    });
  });

  group('key lifecycle', () {
    test('failIfExists keeps the existing key', () async {
      install(DevicePlatform.android);
      final first = await api.createKeys(keyAlias: 'a');
      final second = await api.createKeys(
          keyAlias: 'a', config: CreateKeysConfig(failIfExists: true));
      expect(second.code, BiometricError.keyAlreadyExists);
      expect((await api.getKeyInfo(keyAlias: 'a')).publicKey, first.publicKey);
      final replaced = await api.createKeys(keyAlias: 'a');
      expect(replaced.publicKey, isNot(first.publicKey));
    });

    test('invalidate → keyInvalidated, isValid false', () async {
      install(DevicePlatform.android);
      await api.createKeys(keyAlias: 'bio');
      expect(fake.invalidate(alias: 'bio'), isTrue);
      final sig = await api.createSignature(payload: 'x', keyAlias: 'bio');
      expect(sig.code, BiometricError.keyInvalidated);
      expect(guidanceFor(sig.code).action, RecoveryAction.recreateKey);
      final health = await probeKey(api, alias: 'bio');
      expect(health.status, KeyHealthStatus.invalidated);
      expect((await api.getKeyInfo(keyAlias: 'bio')).isValid, isNull);
    });

    test('enrollment change spares silent and device-credential Apple keys',
        () async {
      install(DevicePlatform.ios);
      await api.createKeys(keyAlias: 'bio');
      await api.createKeys(
          keyAlias: 'silent',
          config: CreateKeysConfig(requireAuthentication: false));
      await api.createKeys(
          keyAlias: 'pin',
          config: CreateKeysConfig(useDeviceCredentials: true));
      await api.createKeys(
          keyAlias: 'any',
          config: CreateKeysConfig(setInvalidatedByBiometricEnrollment: false));
      fake.simulateBiometricEnrollmentChange();
      expect(fake.keyFor('bio')!.invalidated, isTrue);
      expect(fake.keyFor('silent')!.invalidated, isFalse);
      expect(fake.keyFor('pin')!.invalidated, isFalse);
      expect(fake.keyFor('any')!.invalidated, isFalse);
    });

    test('missing keys and deletion', () async {
      install(DevicePlatform.android);
      expect((await api.createSignature(payload: 'x', keyAlias: 'none')).code,
          BiometricError.keyNotFound);
      expect(
          (await api.decrypt(
                  payload: 'AA==',
                  payloadFormat: PayloadFormat.base64,
                  keyAlias: 'none'))
              .code,
          BiometricError.keyNotFound);
      await api.createKeys(keyAlias: 'a');
      await api.createKeys(keyAlias: 'b');
      await api.createKeys();
      expect(fake.aliases, containsAll(['a', 'b', null]));
      expect(await api.deleteKeys(keyAlias: 'a'), isTrue);
      expect(await api.biometricKeyExists(keyAlias: 'a'), isFalse);
      expect(await api.biometricKeyExists(keyAlias: 'b'), isTrue);
      expect(await api.deleteAllKeys(), isTrue);
      expect(fake.aliases, isEmpty);
      expect((await probeKey(api)).status, KeyHealthStatus.missing);
    });

    test('silent keys report unknown; prompted keys report the configured type',
        () async {
      install(DevicePlatform.android).authenticationTypeToReport =
          AuthenticationType.credential;
      await api.createKeys(
          keyAlias: 'silent',
          config: CreateKeysConfig(requireAuthentication: false));
      await api.createKeys(keyAlias: 'bio');
      expect(
          (await api.createSignature(payload: 'x', keyAlias: 'silent'))
              .authenticationType,
          AuthenticationType.unknown);
      expect(
          (await api.createSignature(payload: 'x', keyAlias: 'bio'))
              .authenticationType,
          AuthenticationType.credential);
    });

    test('scripted errors are returned in order, then normal results',
        () async {
      install(DevicePlatform.android);
      await api.createKeys();
      fake
        ..enqueueResult(FakeOperation.sign, BiometricError.lockedOut)
        ..enqueueResult(FakeOperation.sign, BiometricError.userCanceled);
      expect((await api.createSignature(payload: 'x')).code,
          BiometricError.lockedOut);
      expect(
          (await api.createSignatureFromBytes(payload: utf8.encode('x'))).code,
          BiometricError.userCanceled);
      expect((await api.createSignature(payload: 'x')).code,
          BiometricError.success);
      fake.enqueueResult(
          FakeOperation.simplePrompt, BiometricError.lockedOutPermanent);
      final prompt = await api.simplePrompt(promptMessage: 'Unlock');
      expect(prompt.success, isFalse);
      expect(prompt.code, BiometricError.lockedOutPermanent);
      expect((await api.simplePrompt(promptMessage: 'Unlock')).success, isTrue);
      fake
        ..enqueueResult(FakeOperation.createKeys, BiometricError.notAvailable)
        ..enqueueResult(FakeOperation.createKeys, BiometricError.notAvailable,
            attestation: true);
      expect((await api.createKeys()).attestationErrorCode, isNull);
      expect((await api.createKeys()).attestationErrorCode,
          BiometricError.notAvailable);
    });

    test('no screen lock → passcodeNotSet; invalid inputs', () async {
      install(DevicePlatform.ios).deviceLockSet = false;
      expect(await api.isDeviceLockSet(), isFalse);
      expect((await api.createKeys()).code, BiometricError.passcodeNotSet);
      fake.deviceLockSet = true;
      await api.createKeys();
      expect((await api.createSignature(payload: '')).code,
          BiometricError.invalidInput);
      expect(
          (await api.decrypt(payload: 'zz', payloadFormat: PayloadFormat.hex))
              .code,
          BiometricError.invalidInput);
    });

    test('malformed payloads are invalidInput before the key is used',
        () async {
      Future<BiometricError?> decrypt(String payload,
              {PayloadFormat format = PayloadFormat.base64,
              String? alias}) async =>
          (await api.decrypt(
                  payload: payload, payloadFormat: format, keyAlias: alias))
              .code;
      final notEcies = base64.encode(List<int>.filled(20, 7));

      for (final platform in [DevicePlatform.android, DevicePlatform.ios]) {
        install(platform);
        await api.createKeys(
            config: CreateKeysConfig(
                keyTypes: [KeyType.ecdsaP256],
                decryptionAlgorithms: [DecryptionAlgorithm.classical]));
        expect(await decrypt('not base64!'), BiometricError.invalidInput);
        expect(await decrypt('zz', format: PayloadFormat.hex),
            BiometricError.invalidInput);
        expect(await decrypt(notEcies), BiometricError.invalidInput);
        // Decoding comes before the key lookup.
        for (final malformed in ['abc', 'aa:bb', 'aa bb', '+1']) {
          expect(
              await decrypt(malformed,
                  format: PayloadFormat.hex, alias: 'missing'),
              BiometricError.invalidInput);
        }
        expect(await decrypt('not base64!', alias: 'missing'),
            BiometricError.invalidInput);
        // A character outside the base64 alphabet (other than whitespace)
        // makes the payload invalid, even next to valid data; so does
        // base64url's alphabet.
        expect(await decrypt('A!Q==', alias: 'missing'),
            BiometricError.invalidInput);
        expect(await decrypt('-_8=', alias: 'missing'),
            BiometricError.invalidInput);
        expect(await decrypt(notEcies, alias: 'missing'),
            BiometricError.keyNotFound);
      }
    });

    test('empty and blank payloads match each platform', () async {
      Future<BiometricError?> sign(String payload) async =>
          (await api.createSignature(payload: payload)).code;
      Future<BiometricError?> decrypt(String payload) async => (await api
              .decrypt(payload: payload, payloadFormat: PayloadFormat.base64))
          .code;

      install(DevicePlatform.android);
      await api.createKeys(
          config: CreateKeysConfig(
              keyTypes: [KeyType.ecdsaP256],
              decryptionAlgorithms: [DecryptionAlgorithm.classical]));
      expect(await sign(''), BiometricError.invalidInput);
      expect(await sign('  '), BiometricError.invalidInput);
      expect(await decrypt('  '), BiometricError.invalidInput);

      for (final platform in [DevicePlatform.ios, DevicePlatform.macos]) {
        install(platform);
        await api.createKeys(
            config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]));
        expect(await sign(''), BiometricError.invalidInput);
        expect(await sign('  '), BiometricError.success);
        expect(await decrypt('  '), BiometricError.invalidInput);
      }

      install(DevicePlatform.windows);
      await api.createKeys();
      expect(await sign(''), BiometricError.invalidInput);
      expect(await sign('  '), BiometricError.success);
      // Dart-side input validation rejects empty decrypt payloads on all platforms.
      expect(await decrypt(''), BiometricError.invalidInput);
      expect(await decrypt('AAAA'), BiometricError.notAvailable);
    });

    test('publicKeyBytes differ per platform; publicKey is always SPKI',
        () async {
      install(DevicePlatform.ios);
      final apple = await api.createKeys(
          config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]),
          keyFormat: KeyFormat.raw);
      expect(apple.publicKeyBytes, hasLength(65));
      expect(publicKeyToSpki(apple.publicKey!), hasLength(91));
      install(DevicePlatform.android);
      final android = await api.createKeys(
          config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]),
          keyFormat: KeyFormat.hex);
      expect(android.publicKeyBytes, hasLength(91));
      expect(fromHex(android.publicKey!), android.publicKeyBytes);
    });

    test('records calls with their arguments', () async {
      install(DevicePlatform.android);
      await api.createKeys(
          keyAlias: 'x', config: CreateKeysConfig(promptSubtitle: 'Sub'));
      final call = fake.calls.single;
      expect(call.method, 'createKeys');
      expect(call.keyAlias, 'x');
      expect((call.arguments['config'] as CreateKeysConfig?)?.promptSubtitle,
          'Sub');
    });
  });

  group('attestation', () {
    test('Android: synthetic chain verifies when its root is trusted',
        () async {
      install(DevicePlatform.android).attestedPackageName = 'com.example.demo';
      final challenge = secureRandomBytes(32);
      final created = await api.createKeys(
        keyAlias: 'att',
        config: CreateKeysConfig(
          keyTypes: [KeyType.ecdsaP256],
          attestationChallenge: challenge,
        ),
      );
      expect(created.code, BiometricError.success);
      final chain = created.attestationCertificateChain!;
      final report = AttestationVerifier(
        trustedRootSpkiSha256: {fake.syntheticRootSpkiSha256},
      ).verify(
        chain: chain,
        expectedChallenge: challenge,
        expectedPublicKey: created.publicKey!,
        policy:
            const AttestationPolicy(expectedPackageName: 'com.example.demo'),
      );
      expect(report.passed, isTrue, reason: report.failures.join('\n'));
      expect(report.attestsBiometricOnly, isTrue);
      // Not trusted by default, like an emulator.
      expect(
          AttestationVerifier()
              .verify(
                chain: chain,
                expectedChallenge: challenge,
                expectedPublicKey: created.publicKey!,
              )
              .passed,
          isFalse);
      // getKeyInfo returns the stored chain (upload retry).
      expect(
          (await api.getKeyInfo(keyAlias: 'att')).attestationCertificateChain,
          chain);
    });

    test('Android: P-384 and ML-DSA keys attest their own algorithm', () async {
      install(DevicePlatform.android);
      final challenge = secureRandomBytes(16);
      for (final (type, algorithm, curve, variant) in [
        (KeyType.ecdsaP384, 3, 2, null),
        (KeyType.mlDsa65, 4, null, 1),
        (KeyType.mlDsa87, 4, null, 2),
      ]) {
        final created = await api.createKeys(
          config: CreateKeysConfig(
              keyTypes: [type], attestationChallenge: challenge),
        );
        final report = AttestationVerifier(
          trustedRootSpkiSha256: {fake.syntheticRootSpkiSha256},
        ).verify(
          chain: created.attestationCertificateChain!,
          expectedChallenge: challenge,
          expectedPublicKey: created.publicKey!,
        );
        expect(report.passed, isTrue,
            reason: '${type.name}: ${report.failures.join('; ')}');
        final hardware = report.keyDescription!.hardwareEnforced;
        expect(hardware.algorithm, algorithm, reason: type.name);
        expect(hardware.ecCurve, curve, reason: type.name);
        expect(hardware.mlDsaVariant, variant, reason: type.name);
      }
    });

    test('Android: silent keys attest noAuthRequired', () async {
      install(DevicePlatform.android);
      final challenge = secureRandomBytes(16);
      final created = await api.createKeys(
        config: CreateKeysConfig(
          requireAuthentication: false,
          attestationChallenge: challenge,
        ),
      );
      final report = AttestationVerifier(
        trustedRootSpkiSha256: {fake.syntheticRootSpkiSha256},
      ).verify(
        chain: created.attestationCertificateChain!,
        expectedChallenge: challenge,
        expectedPublicKey: created.publicKey!,
      );
      expect(report.keyDescription!.hardwareEnforced.noAuthRequired, isTrue);
      expect(report.attestsBiometricOnly, isFalse);
    });

    test('challenge length and platform checks', () async {
      install(DevicePlatform.android);
      expect(
          (await api.createKeys(
                  config:
                      CreateKeysConfig(attestationChallenge: Uint8List(129))))
              .code,
          BiometricError.invalidInput);
      expect(
          (await api.createKeys(
                  config: CreateKeysConfig(attestationChallenge: Uint8List(0))))
              .code,
          BiometricError.invalidInput);
      fake.attestationMode = FakeAttestationMode.notSupported;
      expect(
          (await api.createKeys(
                  config: CreateKeysConfig(attestationChallenge: Uint8List(8))))
              .code,
          BiometricError.notSupported);
      for (final p in [DevicePlatform.ios, DevicePlatform.windows]) {
        install(p);
        await api.createKeys(keyAlias: 'keep');
        final r = await api.createKeys(
            keyAlias: 'keep',
            config: CreateKeysConfig(attestationChallenge: Uint8List(8)));
        expect(r.code, BiometricError.notSupported);
        expect(await api.biometricKeyExists(keyAlias: 'keep'), isTrue);
      }
    });

    group('attestationMode', () {
      Future<KeyCreationResult> create(AttestationMode mode,
              {Uint8List? challenge}) =>
          api.createKeys(
            keyAlias: 'mode',
            config: CreateKeysConfig(
              attestationChallenge: challenge ?? Uint8List(8),
              attestationMode: mode,
            ),
          );

      test('Android: unsupported keystore', () async {
        install(DevicePlatform.android).attestationMode =
            FakeAttestationMode.notSupported;
        final failed = await create(AttestationMode.enforceOnChallenge);
        expect(failed.code, BiometricError.notSupported);
        expect(failed.attestationErrorCode, BiometricError.notSupported);
        expect(failed.attestationError, failed.error);
        for (final mode in [
          AttestationMode.enforceOnChallengeIfSupported,
          AttestationMode.preferred,
        ]) {
          final r = await create(mode);
          expect(r.code, BiometricError.success, reason: mode.name);
          expect(r.attestationCertificateChain, isNull);
          expect(r.attestationErrorCode, BiometricError.notSupported);
          expect(r.attestationError, isNotEmpty);
        }
      });

      test('Android: transient failure', () async {
        install(DevicePlatform.android).attestationMode =
            FakeAttestationMode.transientFailure;
        for (final mode in [
          AttestationMode.enforceOnChallenge,
          AttestationMode.enforceOnChallengeIfSupported,
        ]) {
          final failed = await create(mode);
          expect(failed.code, BiometricError.notAvailable, reason: mode.name);
          expect(failed.attestationErrorCode, BiometricError.notAvailable,
              reason: mode.name);
        }
        final r = await create(AttestationMode.preferred);
        expect(r.code, BiometricError.success);
        expect(r.attestationErrorCode, BiometricError.notAvailable);
      });

      test('Android: a sensor failure is not about attestation', () async {
        install(DevicePlatform.android).availability = BiometricAvailability(
            canAuthenticate: false,
            hasEnrolledBiometrics: false,
            reason: 'BIOMETRIC_ERROR_HW_UNAVAILABLE');
        final r = await api.createKeys(
          config: CreateKeysConfig(
              enforceBiometric: true, attestationChallenge: Uint8List(8)),
        );
        expect(r.code, BiometricError.notAvailable);
        expect(r.attestationErrorCode, isNull);
        expect(r.attestationError, isNull);
      });

      test('Android: attested keys carry no fallback reason', () async {
        install(DevicePlatform.android);
        final r = await create(AttestationMode.preferred,
            challenge: secureRandomBytes(32));
        expect(r.attestationCertificateChain, isNotEmpty);
        expect(r.attestationErrorCode, isNull);
        expect(r.attestationError, isNull);
      });

      test('iOS/Windows: fallback modes create an unattested key', () async {
        for (final p in [DevicePlatform.ios, DevicePlatform.windows]) {
          install(p);
          final r = await create(AttestationMode.enforceOnChallengeIfSupported);
          expect(r.code, BiometricError.success, reason: p.label);
          expect(r.attestationErrorCode, BiometricError.notSupported);
        }
      });

      test('disabled ignores the challenge, even an invalid one', () async {
        for (final p in [DevicePlatform.android, DevicePlatform.ios]) {
          install(p);
          final r =
              await create(AttestationMode.disabled, challenge: Uint8List(0));
          expect(r.code, BiometricError.success, reason: p.label);
          expect(r.attestationCertificateChain, isNull);
          expect(r.attestationErrorCode, isNull);
        }
      });

      test('an invalid challenge fails in every mode but disabled', () async {
        for (final p in [
          DevicePlatform.android,
          DevicePlatform.ios,
          DevicePlatform.windows,
        ]) {
          install(p);
          for (final mode in [
            AttestationMode.enforceOnChallenge,
            AttestationMode.enforceOnChallengeIfSupported,
            AttestationMode.preferred,
          ]) {
            expect((await create(mode, challenge: Uint8List(129))).code,
                BiometricError.invalidInput,
                reason: '${p.label} ${mode.name}');
          }
        }
      });
    });

    test('a canned chain is returned as-is', () async {
      install(DevicePlatform.android).cannedAttestationChain = [
        Uint8List.fromList([1, 2, 3]),
      ];
      final created = await api.createKeys(
          config: CreateKeysConfig(attestationChallenge: Uint8List(4)));
      expect(created.attestationCertificateChain, [
        [1, 2, 3],
      ]);
    });
  });

  group('key description', () {
    test('security level per platform and key type', () async {
      final expected = {
        (DevicePlatform.android, KeyType.ecdsaP256):
            KeySecurityLevel.trustedEnvironment,
        (DevicePlatform.ios, KeyType.ecdsaP256): KeySecurityLevel.secureEnclave,
        (DevicePlatform.macos, KeyType.rsa2048): KeySecurityLevel.software,
        (DevicePlatform.windows, KeyType.rsa2048): null,
        (DevicePlatform.android, KeyType.mlDsa65):
            KeySecurityLevel.trustedEnvironment,
        (DevicePlatform.ios, KeyType.mlDsa87): KeySecurityLevel.secureEnclave,
        (DevicePlatform.macos, KeyType.rsa3072): KeySecurityLevel.software,
      };
      for (final MapEntry(key: (platform, type), value: level)
          in expected.entries) {
        install(platform);
        final created = await api.createKeys(
          config: CreateKeysConfig(keyTypes: [type]),
        );
        expect(created.securityLevel, level, reason: platform.label);
        expect((await api.getKeyInfo()).securityLevel, level,
            reason: platform.label);
      }
    });

    test('androidSecurityLevel is configurable', () async {
      fake = SoftwareBiometricPlatform(
        androidSecurityLevel: KeySecurityLevel.strongBox,
      );
      BiometricSignaturePlatform.instance = fake;
      await api.createKeys();
      expect(
          (await api.getKeyInfo()).securityLevel, KeySecurityLevel.strongBox);
    });

    test('only RSA-2048 and P-256 keys are ever in StrongBox', () async {
      fake = SoftwareBiometricPlatform(
        androidSecurityLevel: KeySecurityLevel.strongBox,
      );
      BiometricSignaturePlatform.instance = fake;
      final levels = <KeyType, KeySecurityLevel?>{};
      for (final type in KeyType.values) {
        levels[type] =
            (await api.createKeys(config: CreateKeysConfig(keyTypes: [type])))
                .securityLevel;
      }
      expect(levels, {
        KeyType.rsa2048: KeySecurityLevel.strongBox,
        KeyType.ecdsaP256: KeySecurityLevel.strongBox,
        KeyType.rsa3072: KeySecurityLevel.trustedEnvironment,
        KeyType.ecdsaP384: KeySecurityLevel.trustedEnvironment,
        KeyType.mlDsa65: KeySecurityLevel.trustedEnvironment,
        KeyType.mlDsa87: KeySecurityLevel.trustedEnvironment,
      });
    });

    for (final platform in [
      DevicePlatform.android,
      DevicePlatform.ios,
      DevicePlatform.macos,
    ]) {
      test('${platform.label} credential policy matches enrollment behavior',
          () async {
        install(platform);
        for (final credentials in [false, true]) {
          await api.createKeys(
            config: CreateKeysConfig(
              decryptionAlgorithms: [DecryptionAlgorithm.xWing],
              setInvalidatedByBiometricEnrollment: true,
              useDeviceCredentials: credentials,
            ),
          );
          fake.simulateBiometricEnrollmentChange();
          final info = await api.getKeyInfo(checkValidity: true);
          expect(info.requiresAuthentication, isTrue);
          expect(info.invalidatedByBiometricEnrollment, !credentials);
          expect(info.allowsDeviceCredentials, credentials);
          expect(info.isValid, credentials);
        }
      });
    }

    test('a silent key has no enrollment or credential policy', () async {
      install(DevicePlatform.android);
      await api.createKeys(
        config: CreateKeysConfig(requireAuthentication: false),
      );
      final info = await api.getKeyInfo();
      expect(info.requiresAuthentication, isFalse);
      expect(info.invalidatedByBiometricEnrollment, isNull);
      expect(info.allowsDeviceCredentials, isNull);
    });

    test('Windows only reports that the key requires authentication', () async {
      install(DevicePlatform.windows);
      await api.createKeys();
      final info = await api.getKeyInfo();
      expect(info.requiresAuthentication, isTrue);
      expect(info.invalidatedByBiometricEnrollment, isNull);
      expect(info.allowsDeviceCredentials, isNull);
    });
  });

  group('listKeyAliases', () {
    test('lists the default alias as null, then sorted names', () async {
      install(DevicePlatform.android);
      expect(await api.listKeyAliases(), isEmpty);
      await api.createKeys(keyAlias: 'b');
      await api.createKeys();
      await api.createKeys(keyAlias: 'a');
      expect(await api.listKeyAliases(), [null, 'a', 'b']);
      await api.deleteKeys();
      expect(await api.listKeyAliases(), ['a', 'b']);
    });
  });

  test('biometricAuthAvailable records the strength', () async {
    install(DevicePlatform.android);
    await api.biometricAuthAvailable(biometricStrength: BiometricStrength.weak);
    expect(fake.lastBiometricStrength, BiometricStrength.weak);
    expect(fake.calls.last.method, 'biometricAuthAvailable');
  });

  group('PCI DSS policy controls and alias validation', () {
    test('createKeys rejects unsafe aliases', () async {
      install(DevicePlatform.android);
      for (final alias in [
        '   ',
        'a/b',
        r'a\b',
        '.',
        '..',
        'a.b',
        'a\u202eb'
      ]) {
        final r = await api.createKeys(keyAlias: alias);
        expect(r.code, BiometricError.invalidInput, reason: alias);
      }
    });

    test('requireHardwareBacked enforces backing per platform', () async {
      install(DevicePlatform.windows);
      expect(
        (await api.createKeys(
          config: CreateKeysConfig(
            keyTypes: [KeyType.rsa2048],
            requireHardwareBacked: true,
          ),
        ))
            .code,
        BiometricError.notSupported,
      );

      install(DevicePlatform.android);
      fake.androidSecurityLevel = KeySecurityLevel.software;
      expect(
        (await api.createKeys(
          config: CreateKeysConfig(
            keyTypes: [KeyType.ecdsaP256],
            requireHardwareBacked: true,
          ),
        ))
            .code,
        BiometricError.notSupported,
      );

      install(DevicePlatform.ios);
      expect(
        (await api.createKeys(
          config: CreateKeysConfig(
            keyTypes: [KeyType.rsa2048],
            requireHardwareBacked: true,
          ),
        ))
            .code,
        BiometricError.notSupported,
      );
      final ec = await api.createKeys(
        config: CreateKeysConfig(
          keyTypes: [KeyType.rsa2048, KeyType.ecdsaP256],
          requireHardwareBacked: true,
        ),
      );
      expect(ec.code, BiometricError.success);
      expect(ec.keyType, KeyType.ecdsaP256);
    });

    test('hardware policy rejects unknown backing and default Apple RSA',
        () async {
      final policy = CreateKeysConfig(requireHardwareBacked: true);
      install(DevicePlatform.android).androidSecurityLevel = null;
      expect((await api.createKeys(config: policy)).code,
          BiometricError.notSupported);
      install(DevicePlatform.ios);
      expect((await api.createKeys()).keyType, KeyType.rsa2048);
      expect((await api.createKeys(config: policy)).code,
          BiometricError.notSupported);
    });

    test('unlockedDeviceRequired is recorded and enforced on old Android',
        () async {
      install(DevicePlatform.android);
      fake.androidSupportsUnlockedDeviceRequired = false;
      expect(
        (await api.createKeys(
          config: CreateKeysConfig(unlockedDeviceRequired: true),
        ))
            .code,
        BiometricError.notSupported,
      );
      fake.androidSupportsUnlockedDeviceRequired = true;
      final created = await api.createKeys(
        keyAlias: 'unlocked',
        config: CreateKeysConfig(unlockedDeviceRequired: true),
      );
      expect(created.code, BiometricError.success);
      expect(fake.keyFor('unlocked')?.unlockedDeviceRequired, isTrue);
    });

    test('unlockedDeviceRequired needs a screen lock on Android 12 to 14',
        () async {
      install(DevicePlatform.android).deviceLockSet = false;
      final config = CreateKeysConfig(
        requireAuthentication: false,
        unlockedDeviceRequired: true,
      );
      final old = await api.createKeys(config: config);
      expect(old.code, BiometricError.success);

      fake.androidUnlockedDeviceRequiredNeedsLock = true;
      expect((await api.createKeys(config: config)).code,
          BiometricError.passcodeNotSet);
      expect((await api.getKeyInfo()).publicKey, old.publicKey);
      expect(
        (await api.createKeys(
          config: CreateKeysConfig(
            requireAuthentication: false,
            unlockedDeviceRequired: true,
            failIfExists: true,
          ),
        ))
            .code,
        BiometricError.keyAlreadyExists,
      );
      fake.deviceLockSet = true;
      expect(
          (await api.createKeys(config: config)).code, BiometricError.success);
    });

    test('Android refuses a key nobody could unlock and keeps the old one',
        () async {
      install(DevicePlatform.android);
      final silent = CreateKeysConfig(requireAuthentication: false);
      var old = await api.createKeys(config: silent);
      final biometricOnly = [
        null,
        CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]),
        CreateKeysConfig(setInvalidatedByBiometricEnrollment: false),
        CreateKeysConfig(enforceBiometric: true),
        for (final algorithm in DecryptionAlgorithm.values)
          CreateKeysConfig(
            keyTypes: [KeyType.ecdsaP256],
            decryptionAlgorithms: [algorithm],
          ),
      ];
      final withPin = CreateKeysConfig(useDeviceCredentials: true);
      Future<void> refuses(
          CreateKeysConfig? config, BiometricError code) async {
        expect((await api.createKeys(config: config)).code, code);
        expect((await api.getKeyInfo()).publicKey, old.publicKey);
        expect((await api.createSignature(payload: 'p')).code,
            BiometricError.success);
      }

      BiometricAvailability unavailable(String reason) => BiometricAvailability(
            canAuthenticate: false,
            hasEnrolledBiometrics: false,
            availableBiometrics: [],
            reason: reason,
          );

      // No screen lock, so nothing is enrolled either.
      fake.deviceLockSet = false;
      fake.availability = unavailable('BIOMETRIC_ERROR_NONE_ENROLLED');
      for (final config in [...biometricOnly, withPin]) {
        await refuses(config, BiometricError.passcodeNotSet);
      }
      expect(
          (await api.createKeys(config: silent)).code, BiometricError.success);

      // A PIN, but no fingerprint or face, or no sensor at all.
      fake.deviceLockSet = true;
      for (final (reason, code) in [
        ('BIOMETRIC_ERROR_NONE_ENROLLED', BiometricError.notEnrolled),
        ('BIOMETRIC_ERROR_NO_HARDWARE', BiometricError.notAvailable),
      ]) {
        fake.availability = unavailable(reason);
        old = await api.createKeys(config: withPin);
        expect(old.code, BiometricError.success, reason: reason);
        for (final config in biometricOnly) {
          await refuses(config, code);
        }
      }

      // The Keystore doesn't ask whether the sensor works right now.
      fake.availability = unavailable('BIOMETRIC_ERROR_HW_UNAVAILABLE');
      expect((await api.createKeys()).code, BiometricError.success);
    });

    test('an Apple key bound to the enrollment needs biometrics to be created',
        () async {
      for (final platform in [DevicePlatform.ios, DevicePlatform.macos]) {
        install(platform);
        final old = await api.createKeys(
            config: CreateKeysConfig(requireAuthentication: false));
        for (final (enrolled, code) in [
          (false, BiometricError.notEnrolled),
          // Enrolled, but denied for the app.
          (true, BiometricError.notAvailable),
        ]) {
          fake.availability = BiometricAvailability(
            canAuthenticate: false,
            hasEnrolledBiometrics: enrolled,
            availableBiometrics: [],
          );
          expect((await api.createKeys()).code, code, reason: platform.label);
          expect((await api.getKeyInfo()).publicKey, old.publicKey);
        }
        // Neither of these depends on the enrolled biometrics.
        for (final config in [
          CreateKeysConfig(useDeviceCredentials: true),
          CreateKeysConfig(setInvalidatedByBiometricEnrollment: false),
        ]) {
          expect((await api.createKeys(config: config)).code,
              BiometricError.success);
        }
      }
    });

    test('allowLegacyRsaPkcs1: false rejects simulated legacy PKCS1 key',
        () async {
      install(DevicePlatform.android);
      await api.createKeys(
        keyAlias: 'legacy_rsa',
        config: CreateKeysConfig(
          keyTypes: [KeyType.rsa2048],
          decryptionAlgorithms: [DecryptionAlgorithm.classical],
        ),
      );
      fake.keyFor('legacy_rsa')!.legacyRsaPkcs1Only = true;
      final denied = await api.decryptBytes(
        payload: Uint8List.fromList([1, 2, 3]),
        keyAlias: 'legacy_rsa',
        config: DecryptConfig(allowLegacyRsaPkcs1: false),
      );
      expect(denied.code, BiometricError.notSupported);
    });
  });
}
