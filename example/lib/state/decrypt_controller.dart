import 'dart:convert';
import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:flutter/widgets.dart';

import 'controller_base.dart';
import 'key_alias.dart';

/// Where the Decrypt screen's ciphertext comes from.
enum DecryptSource {
  /// Encrypted here with the scheme resolved from the key.
  encryptHere,

  /// Pasted by the user (e.g. produced by a server).
  paste,
}

/// Which plugin method the Decrypt screen calls.
enum DecryptMethod {
  /// `decrypt`: the payload as text, the plaintext as UTF-8 text.
  decrypt,

  /// `decryptBytes`: the payload and the plaintext as bytes.
  decryptBytes,
}

/// Largest plaintext for RSA-2048 with OAEP-SHA-256.
const int rsaOaepMaxPlaintextBytes = 190;

/// Decrypt screen: resolves the encryption scheme from the real key,
/// encrypts locally and calls `decrypt` or `decryptBytes`.
class DecryptController extends ExplorerController {
  /// Creates the controller.
  DecryptController(super.state);

  /// Operation id for [resolveScheme].
  static const String resolveOp = 'resolveScheme';

  /// Operation id for [encrypt].
  static const String encryptOp = 'encrypt';

  /// Operation id for [decrypt].
  static const String decryptOp = 'decrypt';

  /// Ciphertext source.
  DecryptSource source = DecryptSource.encryptHere;

  /// Text to encrypt.
  final TextEditingController plaintext =
      TextEditingController(text: 'Vault code: 4-8-15-16-23-42');

  /// Pasted ciphertext (sent verbatim with [payloadFormat]).
  final TextEditingController pasted = TextEditingController();

  /// `payloadFormat`.
  PayloadFormat payloadFormat = PayloadFormat.base64;

  /// The method to call.
  DecryptMethod method = DecryptMethod.decrypt;

  /// `DecryptConfig.info` as UTF-8 text: the HPKE info an X-Wing key's
  /// payload was sealed with. Also what "Encrypt locally" seals with.
  final TextEditingController hpkeInfo = TextEditingController();

  /// `DecryptConfig.allowDeviceCredentials`.
  bool allowDeviceCredentials = false;

  /// `DecryptConfig.allowLegacyRsaPkcs1`. Older keys allow fallback by default.
  bool allowLegacyRsaPkcs1 = true;

  /// `promptMessage`.
  final TextEditingController promptMessage =
      TextEditingController(text: 'Decrypt with your Explorer key');

  /// `DecryptConfig.promptSubtitle`.
  final TextEditingController promptSubtitle = TextEditingController();

  /// `DecryptConfig.promptDescription`.
  final TextEditingController promptDescription = TextEditingController();

  /// `DecryptConfig.cancelButtonText`.
  final TextEditingController cancelButtonText = TextEditingController();

  /// `DecryptConfig.fallbackButtonText`.
  final TextEditingController fallbackButtonText = TextEditingController();

  /// Alias the [scheme] was resolved for.
  KeyAlias? schemeAlias;

  /// [ExplorerState.keyEpoch] of [schemeAlias] when [scheme] was resolved.
  int? schemeEpoch;

  /// The scheme for [schemeAlias].
  EncryptionScheme? scheme;

  /// The `getKeyInfo` result used to resolve [scheme].
  KeyInfo? keyInfo;

  /// Notes about how [scheme] was resolved (fallbacks, caveats).
  List<String> schemeNotes = const [];

  /// Local ciphertext (for [DecryptSource.encryptHere]).
  Uint8List? ciphertext;

  /// The plaintext [ciphertext] encrypts.
  String? encryptedPlaintext;

  /// Why the last [encrypt] produced nothing (e.g. over the RSA limit).
  String? encryptError;

  /// Alias [ciphertext] was made for.
  KeyAlias? ciphertextAlias;

  /// [ExplorerState.keyEpoch] of [ciphertextAlias] when [ciphertext] was
  /// sealed.
  int? ciphertextEpoch;

  /// Last `decrypt` or `decryptBytes` result.
  DecryptResult? result;

  /// The payload string sent with [result] (for `decryptBytes`, the text
  /// its bytes were decoded from).
  String? sentPayload;

  /// The format sent with [result], or [sentPayload] was decoded from.
  PayloadFormat? sentFormat;

  /// The method that returned [result].
  DecryptMethod? sentMethod;

  /// Why the last `decryptBytes` call wasn't made: the pasted text isn't in
  /// the selected format.
  String? payloadError;

  /// The plaintext expected back for [result] (encrypt-here mode only).
  String? expectedPlaintext;

  /// Whether [scheme] belongs to the key now under the selected alias. A
  /// `createKeys` or `deleteKeys` since then may have replaced that key.
  bool get schemeIsCurrent =>
      scheme != null &&
      schemeAlias == state.selectedAlias &&
      schemeEpoch == state.keyEpoch(state.selectedAlias);

  /// UTF-8 length of [plaintext].
  int get plaintextBytes => utf8.encode(plaintext.text).length;

  /// Whether [plaintext] exceeds the RSA-OAEP limit for the current scheme.
  bool get overRsaLimit =>
      schemeIsCurrent &&
      scheme is RsaOaepScheme &&
      plaintextBytes > rsaOaepMaxPlaintextBytes;

  /// The bytes of [hpkeInfo], or `null` when it is empty.
  Uint8List? get hpkeInfoBytes => hpkeInfo.text.isEmpty
      ? null
      : Uint8List.fromList(utf8.encode(hpkeInfo.text));

  /// Whether the current scheme is HPKE to an X-Wing key.
  bool get schemeIsHpke => schemeIsCurrent && scheme is HpkeXWingScheme;

  /// Whether [result] holds exactly the plaintext that was encrypted here.
  bool? get roundTripOk {
    final r = result;
    final expected = expectedPlaintext;
    if (r == null || expected == null) return null;
    final bytes = r.decryptedBytes;
    return bytes == null
        ? r.decryptedData == expected
        : constantTimeEquals(bytes, utf8.encode(expected));
  }

  /// Whether [ciphertext] was sealed to the key now under the selected alias.
  bool get ciphertextIsCurrent =>
      ciphertext != null &&
      ciphertextAlias == state.selectedAlias &&
      ciphertextEpoch == state.keyEpoch(state.selectedAlias);

  /// Reads the key with `getKeyInfo` (falling back to the createKeys result
  /// recorded in this session) and resolves the encryption scheme.
  Future<void> resolveScheme() => run(resolveOp, _resolve);

  Future<void> _resolve() async {
    final alias = state.selectedAlias;
    final epoch = state.keyEpoch(alias);
    final info = await api.getKeyInfo(keyAlias: alias.value);
    final record = state.recordFor(alias)?.result;
    final notes = <String>[];
    EncryptionScheme resolved;
    if (info.exists != true) {
      resolved = UnsupportedScheme(
          'No key under ${alias.label}. Create one on the Keys screen first.');
    } else {
      var publicKey = info.publicKey;
      if (publicKey == null && record?.publicKey != null) {
        publicKey = record!.publicKey;
        notes.add('getKeyInfo returned no publicKey (an iOS RSA key made by '
            'an older plugin version that has not been used since the '
            'upgrade); using the key createKeys returned in this session.');
      }
      var decryptingPublicKey = info.decryptingPublicKey;
      if (decryptingPublicKey == null &&
          info.isHybridMode == true &&
          record?.decryptingPublicKey != null) {
        decryptingPublicKey = record!.decryptingPublicKey;
        notes.add('Using decryptingPublicKey from the createKeys result.');
      }
      resolved = EncryptionTarget.resolve(
        platform: state.platform,
        keyType: (info.keyType ?? record?.keyType)?.name,
        publicKey: publicKey,
        decryptingPublicKey: decryptingPublicKey,
        decryptionAlgorithm:
            (info.decryptionAlgorithm ?? record?.decryptionAlgorithm)?.name,
        isHybridMode: info.isHybridMode,
      );
    }
    schemeAlias = alias;
    schemeEpoch = epoch;
    keyInfo = info;
    scheme = resolved;
    schemeNotes = notes;
  }

  /// Encrypts [plaintext] locally for the selected key.
  Future<void> encrypt() => run(encryptOp, () async {
        if (!schemeIsCurrent) await _resolve();
        final s = scheme!;
        ciphertext = null;
        encryptError = null;
        if (!s.isSupported) return;
        final text = plaintext.text;
        if (s is RsaOaepScheme && plaintextBytes > rsaOaepMaxPlaintextBytes) {
          encryptError = 'RSA-2048 with OAEP-SHA-256 fits at most '
              '$rsaOaepMaxPlaintextBytes bytes; this text is $plaintextBytes '
              'bytes. Shorten it, or use envelope encryption (encrypt a '
              'random AES key with RSA and the data with AES-GCM).';
          return;
        }
        // An X-Wing key's payload is bound to the info it is sealed with.
        final sealer = s is HpkeXWingScheme
            ? HpkeXWingScheme(s.publicKeySpki, info: hpkeInfoBytes)
            : s;
        ciphertext = sealer.encrypt(text);
        encryptedPlaintext = text;
        ciphertextAlias = schemeAlias;
        ciphertextEpoch = schemeEpoch;
      });

  /// The payload string for [format]. `raw` is base64-decoded by every
  /// platform, so it is sent as base64 text too.
  String? payloadFor(PayloadFormat format) {
    final ct = ciphertext;
    if (ct == null) return null;
    return format == PayloadFormat.hex ? toHex(ct) : base64.encode(ct);
  }

  /// Whether [decrypt] has something to send.
  bool get canDecrypt => source == DecryptSource.paste
      ? pasted.text.trim().isNotEmpty
      : ciphertextIsCurrent;

  /// Calls `decrypt` or `decryptBytes` ([method]) with the local or pasted
  /// ciphertext.
  Future<void> decrypt() => run(decryptOp, () async {
        final alias = state.selectedAlias;
        final String payload;
        String? expected;
        if (source == DecryptSource.paste) {
          payload = pasted.text.trim();
        } else {
          payload = payloadFor(payloadFormat) ?? '';
          expected = encryptedPlaintext;
        }
        await _decrypt(alias, payload, payloadFormat, expected);
      });

  /// Calls `decrypt` with a dummy payload (Windows: shows notAvailable).
  Future<void> decryptAnyway() => run(decryptOp, () async {
        await _decrypt(state.selectedAlias, 'AAAA', PayloadFormat.base64, null);
      });

  Future<void> _decrypt(KeyAlias alias, String payload, PayloadFormat format,
      String? expected) async {
    result = null;
    payloadError = null;
    notifyListeners();
    final config = DecryptConfig(
      promptSubtitle: ExplorerController.optionalText(promptSubtitle),
      promptDescription: ExplorerController.optionalText(promptDescription),
      cancelButtonText: ExplorerController.optionalText(cancelButtonText),
      fallbackButtonText: ExplorerController.optionalText(fallbackButtonText),
      allowDeviceCredentials: allowDeviceCredentials,
      info: hpkeInfoBytes,
      allowLegacyRsaPkcs1: allowLegacyRsaPkcs1,
    );
    final message = ExplorerController.optionalText(promptMessage);
    final DecryptResult r;
    if (method == DecryptMethod.decryptBytes) {
      // decryptBytes takes the ciphertext itself, so the text is decoded
      // here. (`raw` is base64 everywhere, as for decrypt.)
      final Uint8List bytes;
      try {
        bytes = format == PayloadFormat.hex
            ? fromHex(payload)
            : base64.decode(payload.replaceAll(RegExp(r'\s'), ''));
      } on FormatException {
        payloadError = 'The payload is not valid ${format.name}, so there '
            'are no bytes to pass to decryptBytes.';
        return;
      }
      r = await api.decryptBytes(
        payload: bytes,
        keyAlias: alias.value,
        config: config,
        promptMessage: message,
      );
    } else {
      r = await api.decrypt(
        payload: payload,
        payloadFormat: format,
        keyAlias: alias.value,
        config: config,
        promptMessage: message,
      );
    }
    result = r;
    sentPayload = payload;
    sentFormat = format;
    sentMethod = method;
    expectedPlaintext = expected;
  }

  @override
  void dispose() {
    plaintext.dispose();
    pasted.dispose();
    hpkeInfo.dispose();
    promptMessage.dispose();
    promptSubtitle.dispose();
    promptDescription.dispose();
    cancelButtonText.dispose();
    fallbackButtonText.dispose();
    super.dispose();
  }
}
