import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/ui.dart' show guidanceFor;

import 'call_log.dart';
import 'result_fields.dart';

/// Thrown by [TracedApi] when a plugin call throws. The original error is
/// already in the call log.
class PluginCallException implements Exception {
  /// Wraps [error] thrown by [method].
  const PluginCallException(this.method, this.error);

  /// Plugin method that threw.
  final String method;

  /// The original error.
  final Object error;

  @override
  String toString() => '$method threw: $error';
}

/// Told that the key under `alias` (every key when `all`) may have changed.
typedef KeysChangedCallback = void Function(String? alias, {bool all});

/// [BiometricSignature] with every call recorded in a [CallLog].
///
/// The method signatures mirror [BiometricSignature] exactly, so screens
/// read like ordinary plugin code.
class TracedApi {
  /// Wraps [api], recording into [log]. [onKeysChanged] is called after
  /// every `createKeys` or `deleteKeys` call, whatever its outcome, with its
  /// alias, and with `all: true` after `deleteAllKeys`: a failed call may
  /// already have replaced or removed keys.
  TracedApi(this._api, this.log, {KeysChangedCallback? onKeysChanged})
      : _onKeysChanged = onKeysChanged;

  final BiometricSignature _api;

  final KeysChangedCallback? _onKeysChanged;

  /// Where calls are recorded.
  final CallLog log;

  /// Runs [call], then reports that the keys under [alias] (every alias when
  /// [all]) may have changed.
  Future<T> _changingKeys<T>(Future<T> Function() call,
      {String? alias, bool all = false}) async {
    try {
      return await call();
    } finally {
      _onKeysChanged?.call(alias, all: all);
    }
  }

  Future<T> _trace<T>({
    required String method,
    required String resultType,
    required List<(String, ArgValue)> args,
    required Future<T> Function() run,
    Set<String> positional = const {},
  }) async {
    final startedAt = DateTime.now();
    final stopwatch = Stopwatch()..start();
    final snippet = renderDartSnippet(
      method: method,
      resultType: resultType,
      args: args,
      positional: positional,
    );
    try {
      final result = await run();
      stopwatch.stop();
      final code = resultCode(result);
      log.add(CallLogEntry(
        id: log.nextId(),
        method: method,
        startedAt: startedAt,
        duration: stopwatch.elapsed,
        arguments: flattenArgs(args),
        fields: resultFields(result),
        snippet: snippet,
        code: code,
        error: resultError(result),
        transient: code != null && guidanceFor(code).isTransient,
      ));
      return result;
    } catch (e) {
      stopwatch.stop();
      log.add(CallLogEntry(
        id: log.nextId(),
        method: method,
        startedAt: startedAt,
        duration: stopwatch.elapsed,
        arguments: flattenArgs(args),
        fields: const [],
        snippet: snippet,
        exception: '$e',
      ));
      throw PluginCallException(method, e);
    }
  }

  static List<(String, ArgValue)> _args(Map<String, ArgValue?> map) => [
        for (final e in map.entries)
          if (e.value != null) (e.key, e.value!),
      ];

  static ArgValue? _str(String? v) => v == null ? null : StringArg(v);

  static ArgValue? _bool(bool? v) => v == null ? null : BoolArg(v);

  static ArgValue? _enum(String type, Enum? v) =>
      v == null ? null : EnumArg(type, v);

  static ArgValue? _bytes(Uint8List? v) => v == null ? null : BytesArg(v);

  static ArgValue? _enums(String type, Iterable<Enum>? v) =>
      v == null ? null : EnumListArg(type, v.toList(), isSet: v is Set<Enum>);

  /// [CreateKeysConfig] as an [ArgValue].
  static ArgValue? createKeysConfigArg(CreateKeysConfig? c) => c == null
      ? null
      : ObjectArg('CreateKeysConfig', {
          'keyTypes': _enums('KeyType', c.keyTypes),
          'enforceBiometric': _bool(c.enforceBiometric),
          'setInvalidatedByBiometricEnrollment':
              _bool(c.setInvalidatedByBiometricEnrollment),
          'useDeviceCredentials': _bool(c.useDeviceCredentials),
          'decryptionAlgorithms':
              _enums('DecryptionAlgorithm', c.decryptionAlgorithms),
          'promptSubtitle': _str(c.promptSubtitle),
          'promptDescription': _str(c.promptDescription),
          'cancelButtonText': _str(c.cancelButtonText),
          'fallbackButtonText': _str(c.fallbackButtonText),
          'failIfExists': _bool(c.failIfExists),
          'requireAuthentication': _bool(c.requireAuthentication),
          'attestationChallenge': _bytes(c.attestationChallenge),
          'requireHardwareBacked': _bool(c.requireHardwareBacked),
          'unlockedDeviceRequired': _bool(c.unlockedDeviceRequired),
        });

  static ArgValue? _signatureConfigArg(CreateSignatureConfig? c) => c == null
      ? null
      : ObjectArg('CreateSignatureConfig', {
          'promptSubtitle': _str(c.promptSubtitle),
          'promptDescription': _str(c.promptDescription),
          'cancelButtonText': _str(c.cancelButtonText),
          'fallbackButtonText': _str(c.fallbackButtonText),
          'allowDeviceCredentials': _bool(c.allowDeviceCredentials),
        });

  static ArgValue? _decryptConfigArg(DecryptConfig? c) => c == null
      ? null
      : ObjectArg('DecryptConfig', {
          'promptSubtitle': _str(c.promptSubtitle),
          'promptDescription': _str(c.promptDescription),
          'cancelButtonText': _str(c.cancelButtonText),
          'fallbackButtonText': _str(c.fallbackButtonText),
          'allowDeviceCredentials': _bool(c.allowDeviceCredentials),
          'info': _bytes(c.info),
          'allowLegacyRsaPkcs1': _bool(c.allowLegacyRsaPkcs1),
        });

  static ArgValue? _promptConfigArg(SimplePromptConfig? c) => c == null
      ? null
      : ObjectArg('SimplePromptConfig', {
          'subtitle': _str(c.subtitle),
          'description': _str(c.description),
          'cancelButtonText': _str(c.cancelButtonText),
          'fallbackButtonText': _str(c.fallbackButtonText),
          'allowDeviceCredentials': _bool(c.allowDeviceCredentials),
          'biometricStrength': _enum('BiometricStrength', c.biometricStrength),
        });

  /// See [BiometricSignature.biometricAuthAvailable].
  Future<BiometricAvailability> biometricAuthAvailable({
    BiometricStrength biometricStrength = BiometricStrength.strong,
  }) =>
      _trace(
        method: 'biometricAuthAvailable',
        resultType: 'BiometricAvailability',
        args: _args({
          'biometricStrength': EnumArg('BiometricStrength', biometricStrength),
        }),
        run: () =>
            _api.biometricAuthAvailable(biometricStrength: biometricStrength),
      );

  /// See [BiometricSignature.isDeviceLockSet].
  Future<bool> isDeviceLockSet() => _trace(
        method: 'isDeviceLockSet',
        resultType: 'bool',
        args: const [],
        run: _api.isDeviceLockSet,
      );

  /// See [BiometricSignature.supportedKeyTypes].
  Future<Set<KeyType>> supportedKeyTypes([Set<KeyType>? typesToCheck]) =>
      _trace(
        method: 'supportedKeyTypes',
        resultType: 'Set<KeyType>',
        args: _args({'typesToCheck': _enums('KeyType', typesToCheck)}),
        positional: const {'typesToCheck'},
        run: () => _api.supportedKeyTypes(typesToCheck),
      );

  /// See [BiometricSignature.supportedDecryptionAlgorithms].
  Future<Set<DecryptionAlgorithm>> supportedDecryptionAlgorithms([
    Set<DecryptionAlgorithm>? algorithmsToCheck,
  ]) =>
      _trace(
        method: 'supportedDecryptionAlgorithms',
        resultType: 'Set<DecryptionAlgorithm>',
        args: _args({
          'algorithmsToCheck': _enums('DecryptionAlgorithm', algorithmsToCheck),
        }),
        positional: const {'algorithmsToCheck'},
        run: () => _api.supportedDecryptionAlgorithms(algorithmsToCheck),
      );

  /// See [BiometricSignature.createKeys].
  Future<KeyCreationResult> createKeys({
    String? keyAlias,
    CreateKeysConfig? config,
    KeyFormat keyFormat = KeyFormat.base64,
    String? promptMessage,
  }) =>
      _changingKeys(
          alias: keyAlias,
          () => _trace(
                method: 'createKeys',
                resultType: 'KeyCreationResult',
                args: _args({
                  'keyAlias': _str(keyAlias),
                  'config': createKeysConfigArg(config),
                  'keyFormat': EnumArg('KeyFormat', keyFormat),
                  'promptMessage': _str(promptMessage),
                }),
                run: () => _api.createKeys(
                  keyAlias: keyAlias,
                  config: config,
                  keyFormat: keyFormat,
                  promptMessage: promptMessage,
                ),
              ));

  /// See [BiometricSignature.createSignature].
  Future<SignatureResult> createSignature({
    required String payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat = SignatureFormat.base64,
    KeyFormat keyFormat = KeyFormat.base64,
    String? promptMessage,
  }) =>
      _trace(
        method: 'createSignature',
        resultType: 'SignatureResult',
        args: _args({
          'payload': StringArg(payload),
          'keyAlias': _str(keyAlias),
          'config': _signatureConfigArg(config),
          'signatureFormat': EnumArg('SignatureFormat', signatureFormat),
          'keyFormat': EnumArg('KeyFormat', keyFormat),
          'promptMessage': _str(promptMessage),
        }),
        run: () => _api.createSignature(
          payload: payload,
          keyAlias: keyAlias,
          config: config,
          signatureFormat: signatureFormat,
          keyFormat: keyFormat,
          promptMessage: promptMessage,
        ),
      );

  /// See [BiometricSignature.createSignatureFromBytes].
  Future<SignatureResult> createSignatureFromBytes({
    required Uint8List payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat = SignatureFormat.base64,
    KeyFormat keyFormat = KeyFormat.base64,
    String? promptMessage,
  }) =>
      _trace(
        method: 'createSignatureFromBytes',
        resultType: 'SignatureResult',
        args: _args({
          'payload': BytesArg(payload),
          'keyAlias': _str(keyAlias),
          'config': _signatureConfigArg(config),
          'signatureFormat': EnumArg('SignatureFormat', signatureFormat),
          'keyFormat': EnumArg('KeyFormat', keyFormat),
          'promptMessage': _str(promptMessage),
        }),
        run: () => _api.createSignatureFromBytes(
          payload: payload,
          keyAlias: keyAlias,
          config: config,
          signatureFormat: signatureFormat,
          keyFormat: keyFormat,
          promptMessage: promptMessage,
        ),
      );

  /// See [BiometricSignature.decrypt].
  Future<DecryptResult> decrypt({
    required String payload,
    required PayloadFormat payloadFormat,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  }) =>
      _trace(
        method: 'decrypt',
        resultType: 'DecryptResult',
        args: _args({
          'payload': StringArg(payload),
          'payloadFormat': EnumArg('PayloadFormat', payloadFormat),
          'keyAlias': _str(keyAlias),
          'config': _decryptConfigArg(config),
          'promptMessage': _str(promptMessage),
        }),
        run: () => _api.decrypt(
          payload: payload,
          payloadFormat: payloadFormat,
          keyAlias: keyAlias,
          config: config,
          promptMessage: promptMessage,
        ),
      );

  /// See [BiometricSignature.decryptBytes].
  Future<DecryptResult> decryptBytes({
    required Uint8List payload,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  }) =>
      _trace(
        method: 'decryptBytes',
        resultType: 'DecryptResult',
        args: _args({
          'payload': BytesArg(payload),
          'keyAlias': _str(keyAlias),
          'config': _decryptConfigArg(config),
          'promptMessage': _str(promptMessage),
        }),
        run: () => _api.decryptBytes(
          payload: payload,
          keyAlias: keyAlias,
          config: config,
          promptMessage: promptMessage,
        ),
      );

  /// See [BiometricSignature.deleteKeys].
  Future<bool> deleteKeys({String? keyAlias}) => _changingKeys(
      alias: keyAlias,
      () => _trace(
            method: 'deleteKeys',
            resultType: 'bool',
            args: _args({'keyAlias': _str(keyAlias)}),
            run: () => _api.deleteKeys(keyAlias: keyAlias),
          ));

  /// See [BiometricSignature.deleteAllKeys].
  Future<bool> deleteAllKeys() => _changingKeys(
      all: true,
      () => _trace(
            method: 'deleteAllKeys',
            resultType: 'bool',
            args: const [],
            run: _api.deleteAllKeys,
          ));

  /// See [BiometricSignature.listKeyAliases].
  Future<List<String?>> listKeyAliases() => _trace(
        method: 'listKeyAliases',
        resultType: 'List<String?>',
        args: const [],
        run: _api.listKeyAliases,
      );

  /// See [BiometricSignature.getKeyInfo].
  Future<KeyInfo> getKeyInfo({
    String? keyAlias,
    bool checkValidity = false,
    KeyFormat keyFormat = KeyFormat.base64,
  }) =>
      _trace(
        method: 'getKeyInfo',
        resultType: 'KeyInfo',
        args: _args({
          'keyAlias': _str(keyAlias),
          'checkValidity': BoolArg(checkValidity),
          'keyFormat': EnumArg('KeyFormat', keyFormat),
        }),
        run: () => _api.getKeyInfo(
          keyAlias: keyAlias,
          checkValidity: checkValidity,
          keyFormat: keyFormat,
        ),
      );

  /// See [BiometricSignature.biometricKeyExists].
  Future<bool> biometricKeyExists({
    String? keyAlias,
    bool checkValidity = false,
  }) =>
      _trace(
        method: 'biometricKeyExists',
        resultType: 'bool',
        args: _args({
          'keyAlias': _str(keyAlias),
          'checkValidity': BoolArg(checkValidity),
        }),
        run: () => _api.biometricKeyExists(
          keyAlias: keyAlias,
          checkValidity: checkValidity,
        ),
      );

  /// See [BiometricSignature.simplePrompt].
  Future<SimplePromptResult> simplePrompt({
    required String promptMessage,
    SimplePromptConfig? config,
  }) =>
      _trace(
        method: 'simplePrompt',
        resultType: 'SimplePromptResult',
        args: _args({
          'promptMessage': StringArg(promptMessage),
          'config': _promptConfigArg(config),
        }),
        run: () => _api.simplePrompt(
          promptMessage: promptMessage,
          config: config,
        ),
      );

  /// See [BiometricSignature.exportKeyInventory].
  Future<ComplianceKeyInventory> exportKeyInventory({
    bool checkValidity = false,
  }) =>
      _trace(
        method: 'exportKeyInventory',
        resultType: 'ComplianceKeyInventory',
        args: _args({'checkValidity': BoolArg(checkValidity)}),
        run: () => _api.exportKeyInventory(checkValidity: checkValidity),
      );

  /// See [BiometricSignature.eraseAllUserData].
  Future<DataErasureReceipt> eraseAllUserData({
    bool revokeConsent = true,
  }) =>
      _changingKeys(
        all: true,
        () => _trace(
          method: 'eraseAllUserData',
          resultType: 'DataErasureReceipt',
          args: _args({'revokeConsent': BoolArg(revokeConsent)}),
          run: () => _api.eraseAllUserData(revokeConsent: revokeConsent),
        ),
      );
}
