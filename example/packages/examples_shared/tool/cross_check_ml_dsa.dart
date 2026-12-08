// Cross-checks the pure-Dart ML-DSA (lib/src/crypto/ml_dsa.dart) against
// OpenSSL and CryptoKit on fresh random inputs, mainly in the direction the
// recorded test vectors cannot cover: keys and signatures made by the Dart
// code must be accepted by the other implementations.
//
//   dart run tool/cross_check_ml_dsa.dart [--rounds N] [--openssl PATH] [--no-cryptokit]
//
// Needs OpenSSL 3.5+ and, for the CryptoKit half, macOS 26+ with the Swift
// toolchain (it compiles tool/gen_apple_vectors.swift once). Run it from the
// package directory.
//
// For each parameter set and round it draws a random seed, message and
// context, and checks:
//
//   - keyGen: the Dart public key (as SubjectPublicKeyInfo) equals OpenSSL's
//     for the same seed, and the raw key equals CryptoKit's
//   - Dart deterministic and hedged signatures, with and without a context
//     string, verify with `openssl pkeyutl -verify` and with CryptoKit
//     `isValidSignature`
//   - a Dart signature with one flipped bit, or checked with the wrong
//     context, is rejected by both (the verify commands are not vacuous)
//   - the Dart deterministic signature and the one with explicit randomness
//     are byte-identical to OpenSSL's (`deterministic:1`, `test-entropy`)
//   - fresh hedged signatures from OpenSSL and CryptoKit verify in Dart
//
// It also replays test/fixtures/ml_dsa/edge_cases.json: the recorded
// signatures whose only defect is the norm of z must be rejected by OpenSSL
// and CryptoKit as well, while the honest signature of the same message is
// accepted.
//
// Prints one line per check and exits with status 1 if any failed.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';

late final String _openssl;
late final Directory _tmp;
String? _cryptoKit;
int _passed = 0;
final List<String> _failures = [];

void _check(String what, bool ok) {
  stdout.writeln('${ok ? 'ok  ' : 'FAIL'} $what');
  ok ? _passed++ : _failures.add(what);
}

String _path(String name) => '${_tmp.path}/$name';

String _write(String name, List<int> bytes) {
  File(_path(name)).writeAsBytesSync(bytes);
  return _path(name);
}

ProcessResult _run(String executable, List<String> arguments) =>
    Process.runSync(executable, arguments, stdoutEncoding: null);

/// Runs OpenSSL and returns its stdout; throws when it fails.
Uint8List _opensslOutput(List<String> arguments) {
  final result = _run(_openssl, arguments);
  if (result.exitCode != 0) {
    throw StateError('openssl ${arguments.join(' ')}: ${result.stderr}');
  }
  return Uint8List.fromList(result.stdout as List<int>);
}

List<String> _contextOption(Uint8List context) => context.isEmpty
    ? const []
    : ['-pkeyopt', 'hexcontext-string:${toHex(context)}'];

/// `openssl pkeyutl -verify` with the public key in [spkiFile].
bool _opensslVerify(String spkiFile, Uint8List message, Uint8List signature,
    Uint8List context) {
  final result = _run(_openssl, [
    'pkeyutl', '-verify', '-pubin', '-inkey', spkiFile, '-keyform', 'DER', //
    '-in', _write('message.bin', message),
    '-sigfile', _write('signature.bin', signature),
    ..._contextOption(context),
  ]);
  final output = utf8.decode(result.stdout as List<int>, allowMalformed: true);
  return result.exitCode == 0 &&
      output.contains('Signature Verified Successfully');
}

/// `openssl pkeyutl -sign`; [mode] is the `-pkeyopt` choosing the randomness.
Uint8List _opensslSign(String keyFile, Uint8List message, Uint8List context,
        [String? mode]) =>
    _opensslOutput([
      'pkeyutl', '-sign', '-inkey', keyFile, //
      '-in', _write('message.bin', message),
      if (mode != null) ...['-pkeyopt', mode],
      ..._contextOption(context),
    ]);

/// Runs one of the `ml-dsa-*` modes of the compiled Swift tool.
ProcessResult _swift(String mode, MlDsaParameterSet set, List<List<int>> args,
        {Uint8List? context}) =>
    Process.runSync(_cryptoKit!, [
      mode,
      set.label,
      for (final arg in args) base64.encode(arg),
      // No argument at all exercises the API without a context parameter.
      if (context != null && context.isNotEmpty) base64.encode(context),
    ]);

bool _cryptoKitVerify(MlDsaParameterSet set, Uint8List publicKey,
    Uint8List message, Uint8List signature, Uint8List context) {
  final result = _swift('ml-dsa-verify', set, [publicKey, message, signature],
      context: context);
  final output = (result.stdout as String).trim();
  if (output != 'valid' && output != 'invalid') {
    throw StateError('ml-dsa-verify: ${result.stderr}');
  }
  return result.exitCode == 0 && output == 'valid';
}

Uint8List _flipBit(Uint8List bytes, int index) =>
    Uint8List.fromList(bytes)..[index] ^= 0x10;

/// SubjectPublicKeyInfo DER for a raw ML-DSA public key (RFC 9881).
Uint8List _spki(MlDsaParameterSet set, Uint8List publicKey) =>
    DerEncoder.sequence([
      DerEncoder.sequence([DerEncoder.oid(set.oid)]),
      DerEncoder.bitString(publicKey),
    ]);

/// The recorded signatures that are valid except for ‖z‖∞ ≥ γ1 − β.
void _checkEdgeCases() {
  final fixture = jsonDecode(
          File('test/fixtures/ml_dsa/edge_cases.json').readAsStringSync())
      as Map<String, dynamic>;
  final sets = fixture['parameterSets'] as Map<String, dynamic>;
  final noContext = Uint8List(0);
  for (final set in MlDsaParameterSet.values) {
    final vector = (sets[set.label] as Map<String, dynamic>)['zNormViolation']
        as Map<String, dynamic>;
    final tag = '${set.label} z-norm vector:';
    final pair = MlDsa.keyGen(set, base64.decode(vector['seed'] as String));
    final message = base64.decode(vector['message'] as String);
    final invalid = base64.decode(vector['signature'] as String);
    final honest = MlDsa.sign(set, pair.secretKey, message);
    final spkiFile = _write('edge-public.der', _spki(set, pair.publicKey));
    _check(
        '$tag Dart rejects it and accepts the honest signature',
        !MlDsa.verify(set, pair.publicKey, message, invalid) &&
            MlDsa.verify(set, pair.publicKey, message, honest));
    _check(
        '$tag OpenSSL rejects it and accepts the honest signature',
        !_opensslVerify(spkiFile, message, invalid, noContext) &&
            _opensslVerify(spkiFile, message, honest, noContext));
    if (_cryptoKit == null) continue;
    _check(
        '$tag CryptoKit rejects it and accepts the honest signature',
        !_cryptoKitVerify(set, pair.publicKey, message, invalid, noContext) &&
            _cryptoKitVerify(set, pair.publicKey, message, honest, noContext));
  }
}

void _crossCheck(MlDsaParameterSet set, int round) {
  final tag = '${set.label} #$round:';
  final seed = secureRandomBytes(32);
  final randomness = secureRandomBytes(32);
  final message = secureRandomBytes(1 + secureRandomBytes(1)[0] * 4);
  final context = secureRandomBytes(1 + secureRandomBytes(1)[0] % 255);
  final noContext = Uint8List(0);
  stdout.writeln('$tag seed ${toHex(seed)}, ${message.length}-byte message, '
      '${context.length}-byte context');

  final pair = MlDsa.keyGen(set, seed);
  final spki = _spki(set, pair.publicKey);
  final spkiFile = _write('dart-public.der', spki);

  // Signatures made by the Dart code: (name, signature, context).
  final dartSignatures = [
    ('deterministic', MlDsa.sign(set, pair.secretKey, message), noContext),
    (
      'deterministic with context',
      MlDsa.sign(set, pair.secretKey, message, context: context),
      context,
    ),
    (
      'hedged',
      MlDsa.sign(set, pair.secretKey, message, randomness: randomness),
      noContext,
    ),
    (
      'hedged with context',
      MlDsa.sign(set, pair.secretKey, message,
          context: context, randomness: randomness),
      context,
    ),
  ];
  final tampered = _flipBit(dartSignatures[0].$2, set.cTildeLength + 100);

  // --- OpenSSL -----------------------------------------------------------
  final keyFile = _path('openssl-private.pem');
  _opensslOutput([
    'genpkey', '-algorithm', set.label, //
    '-pkeyopt', 'hexseed:${toHex(seed)}', '-out', keyFile,
  ]);
  final opensslSpki =
      _opensslOutput(['pkey', '-in', keyFile, '-pubout', '-outform', 'DER']);
  _check('$tag keyGen: Dart SPKI == OpenSSL SPKI',
      constantTimeEquals(spki, opensslSpki));
  for (final (name, signature, signedContext) in dartSignatures) {
    _check('$tag OpenSSL verifies the Dart $name signature',
        _opensslVerify(spkiFile, message, signature, signedContext));
  }
  _check('$tag OpenSSL rejects a Dart signature with a flipped bit',
      !_opensslVerify(spkiFile, message, tampered, noContext));
  _check(
      '$tag OpenSSL rejects a Dart signature under the wrong context',
      !_opensslVerify(spkiFile, message, dartSignatures[1].$2, noContext) &&
          !_opensslVerify(spkiFile, message, dartSignatures[0].$2, context));
  _check(
      '$tag Dart deterministic signature == OpenSSL deterministic:1',
      constantTimeEquals(dartSignatures[1].$2,
          _opensslSign(keyFile, message, context, 'deterministic:1')));
  _check(
      '$tag Dart signature with explicit randomness == OpenSSL test-entropy',
      constantTimeEquals(
          dartSignatures[3].$2,
          _opensslSign(keyFile, message, context,
              'hextest-entropy:${toHex(randomness)}')));
  _check(
      '$tag Dart verifies a fresh hedged OpenSSL signature',
      MlDsa.verify(
          set, pair.publicKey, message, _opensslSign(keyFile, message, context),
          context: context));

  // --- CryptoKit ---------------------------------------------------------
  if (_cryptoKit == null) return;
  final appleKey = _swift('ml-dsa-public-key', set, [seed]);
  _check(
      '$tag keyGen: Dart public key == CryptoKit public key',
      appleKey.exitCode == 0 &&
          (appleKey.stdout as String).trim() == base64.encode(pair.publicKey));
  for (final (name, signature, signedContext) in dartSignatures) {
    _check(
        '$tag CryptoKit verifies the Dart $name signature',
        _cryptoKitVerify(
            set, pair.publicKey, message, signature, signedContext));
  }
  _check('$tag CryptoKit rejects a Dart signature with a flipped bit',
      !_cryptoKitVerify(set, pair.publicKey, message, tampered, noContext));
  _check(
      '$tag CryptoKit rejects a Dart signature under the wrong context',
      !_cryptoKitVerify(
              set, pair.publicKey, message, dartSignatures[1].$2, noContext) &&
          !_cryptoKitVerify(
              set, pair.publicKey, message, dartSignatures[0].$2, context));
  for (final signedContext in [noContext, context]) {
    final signed =
        _swift('ml-dsa-sign', set, [seed, message], context: signedContext);
    _check(
        '$tag Dart verifies a fresh hedged CryptoKit signature '
        '(${signedContext.isEmpty ? 'no' : 'with'} context)',
        signed.exitCode == 0 &&
            MlDsa.verify(set, pair.publicKey, message,
                base64.decode((signed.stdout as String).trim()),
                context: signedContext));
  }
}

void main(List<String> arguments) {
  var rounds = 3;
  var openssl = 'openssl';
  var cryptoKit = Platform.isMacOS;
  for (var i = 0; i < arguments.length; i++) {
    switch (arguments[i]) {
      case '--rounds' when i + 1 < arguments.length:
        rounds = int.parse(arguments[++i]);
      case '--openssl' when i + 1 < arguments.length:
        openssl = arguments[++i];
      case '--no-cryptokit':
        cryptoKit = false;
      default:
        stderr.writeln('usage: dart run tool/cross_check_ml_dsa.dart '
            '[--rounds N] [--openssl PATH] [--no-cryptokit]');
        exit(64);
    }
  }
  _openssl = openssl;
  _tmp = Directory.systemTemp.createTempSync('ml_dsa_cross_check');
  try {
    stdout
        .writeln('OpenSSL: ${utf8.decode(_opensslOutput(['version'])).trim()}');
    if (cryptoKit) {
      final binary = _path('gen_apple_vectors');
      final compiled = Process.runSync(
          'swiftc', ['-O', 'tool/gen_apple_vectors.swift', '-o', binary]);
      if (compiled.exitCode != 0) {
        throw StateError('swiftc failed (pass --no-cryptokit to skip): '
            '${compiled.stderr}');
      }
      _cryptoKit = binary;
      stdout.writeln('CryptoKit: ${Platform.operatingSystemVersion}');
    } else {
      stdout.writeln('CryptoKit: skipped');
    }
    for (final set in MlDsaParameterSet.values) {
      for (var round = 1; round <= rounds; round++) {
        _crossCheck(set, round);
      }
    }
    _checkEdgeCases();
  } finally {
    _tmp.deleteSync(recursive: true);
  }
  stdout.writeln('$_passed checks passed, ${_failures.length} failed');
  for (final failure in _failures) {
    stdout.writeln('FAILED: $failure');
  }
  exit(_failures.isEmpty ? 0 : 1);
}
