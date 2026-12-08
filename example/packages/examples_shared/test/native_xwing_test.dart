// The plugin's C X-Wing core (ios/.../biometric_signature_xwing), which X-Wing
// decryption keys decapsulate with on Android and on iOS and macOS before
// version 26, checked on this machine.
//
// The core is one C file on top of the vendored mlkem-native and TweetNaCl's
// X25519. This test compiles it with the host's C compiler, loads it through
// dart:ffi, and holds it against implementations it shares no code with:
//
// - the HPKE post-quantum test vectors, and payloads sealed by Go, CryptoKit
//   and Bouncy Castle, through the same vector files the pure-Dart X-Wing is
//   tested with;
// - the pure-Dart X-Wing and X25519 themselves, in both directions;
// - the RFC 7748 test vectors.
//
// That covers the vendoring (the right sources, built for ML-KEM-768) and
// the core's own code (seed expansion, the combiner, the X25519 it was given).
// It can't cover how the plugin stores the seed or the HPKE layer above: those
// need a device.
//
// Skipped where there is no `cc` (Windows).
import 'dart:ffi';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fixtures.dart';

/// The C target, from this package's directory (where `flutter test` runs).
const _target =
    '../../../ios/biometric_signature/Sources/biometric_signature_xwing';

// Return values of bsig_xwing.h.
const _ok = 0;
const _errInternal = -1;
const _errKeyMismatch = -2;

typedef _PublicKeyNative = Int32 Function(Pointer<Uint8>, Pointer<Uint8>);
typedef _PublicKeyDart = int Function(Pointer<Uint8>, Pointer<Uint8>);
typedef _DecapsulateNative = Int32 Function(
    Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>);
typedef _DecapsulateDart = int Function(
    Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>);
typedef _SelfTestNative = Int32 Function();
typedef _SelfTestDart = int Function();
typedef _EncapsulateNative = Int32 Function(
    Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>);
typedef _EncapsulateDart = int Function(
    Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>);
typedef _X25519Native = Void Function(
    Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>);
typedef _X25519Dart = void Function(
    Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>);

/// Native memory for one call: everything allocated is freed by [release].
final class _Scratch {
  static final _process = DynamicLibrary.process();
  static final _malloc = _process.lookupFunction<Pointer<Void> Function(Size),
      Pointer<Void> Function(int)>('malloc');
  static final _free = _process.lookupFunction<Void Function(Pointer<Void>),
      void Function(Pointer<Void>)>('free');

  final _allocations = <Pointer<Void>>[];

  /// [length] bytes, filled with 0xff so that "written" and "zeroed on
  /// failure" are things the call did.
  Pointer<Uint8> allocate(int length) {
    final pointer = _malloc(max(length, 1));
    _allocations.add(pointer);
    final bytes = pointer.cast<Uint8>();
    bytes.asTypedList(max(length, 1)).fillRange(0, max(length, 1), 0xff);
    return bytes;
  }

  /// A native copy of [bytes].
  Pointer<Uint8> copy(List<int> bytes) {
    final pointer = allocate(bytes.length);
    pointer.asTypedList(max(bytes.length, 1)).setAll(0, bytes);
    return pointer;
  }

  void release() {
    _allocations.forEach(_free);
    _allocations.clear();
  }
}

/// The core's functions, as Dart calls.
final class _Core {
  _Core(DynamicLibrary library)
      : _publicKey = library.lookupFunction<_PublicKeyNative, _PublicKeyDart>(
            'bsig_xwing_public_key'),
        _decapsulate =
            library.lookupFunction<_DecapsulateNative, _DecapsulateDart>(
                'bsig_xwing_decapsulate'),
        selfTest = library.lookupFunction<_SelfTestNative, _SelfTestDart>(
            'bsig_xwing_self_test'),
        _encapsulate =
            library.lookupFunction<_EncapsulateNative, _EncapsulateDart>(
                'bsig_xwing_encapsulate_derand'),
        _x25519 = library
            .lookupFunction<_X25519Native, _X25519Dart>('bsig_xwing_x25519');

  final _PublicKeyDart _publicKey;
  final _DecapsulateDart _decapsulate;
  final _SelfTestDart selfTest;
  final _EncapsulateDart _encapsulate;
  final _X25519Dart _x25519;

  /// The status and the public key buffer as the call left it.
  (int, Uint8List) publicKey(List<int> seed) {
    final scratch = _Scratch();
    try {
      final out = scratch.allocate(XWing.publicKeyLength);
      final status = _publicKey(scratch.copy(seed), out);
      return (
        status,
        Uint8List.fromList(out.asTypedList(XWing.publicKeyLength))
      );
    } finally {
      scratch.release();
    }
  }

  /// The status and the shared secret buffer as the call left it.
  (int, Uint8List) decapsulate(List<int> seed, List<int> ciphertext,
      {List<int>? expectedPublicKey}) {
    final scratch = _Scratch();
    try {
      final out = scratch.allocate(XWing.sharedSecretLength);
      final status = _decapsulate(
        scratch.copy(seed),
        expectedPublicKey == null ? nullptr : scratch.copy(expectedPublicKey),
        scratch.copy(ciphertext),
        out,
      );
      return (
        status,
        Uint8List.fromList(out.asTypedList(XWing.sharedSecretLength))
      );
    } finally {
      scratch.release();
    }
  }

  /// The status, the ciphertext and the shared secret.
  (int, Uint8List, Uint8List) encapsulate(
      List<int> publicKey, List<int> eseed) {
    final scratch = _Scratch();
    try {
      final ciphertext = scratch.allocate(XWing.ciphertextLength);
      final secret = scratch.allocate(XWing.sharedSecretLength);
      final status = _encapsulate(
          scratch.copy(publicKey), scratch.copy(eseed), ciphertext, secret);
      return (
        status,
        Uint8List.fromList(ciphertext.asTypedList(XWing.ciphertextLength)),
        Uint8List.fromList(secret.asTypedList(XWing.sharedSecretLength)),
      );
    } finally {
      scratch.release();
    }
  }

  Uint8List x25519(List<int> scalar, List<int> point) {
    final scratch = _Scratch();
    try {
      final out = scratch.allocate(32);
      _x25519(out, scratch.copy(scalar), scratch.copy(point));
      return Uint8List.fromList(out.asTypedList(32));
    } finally {
      scratch.release();
    }
  }
}

/// Builds the core as a shared library in [directory]. Returns why it
/// couldn't, or null.
String? _build(Directory directory, String libraryPath) {
  if (Platform.isWindows) return 'no cc on Windows';
  if (!File('$_target/bsig_xwing.c').existsSync()) {
    return 'the C target is not part of this checkout';
  }
  final ProcessResult result;
  try {
    result = Process.runSync('cc', [
      '-std=c99',
      '-O2',
      '-shared',
      '-fPIC',
      // The encapsulation and X25519 entry points, which only tests use.
      '-DBSIG_XWING_TESTING',
      // What both Apple build manifests, and Android's, add as a header
      // search path.
      '-I',
      '$_target/mlkem_native',
      '-o',
      libraryPath,
      '$_target/bsig_xwing.c',
    ]);
  } on ProcessException catch (e) {
    return 'no C compiler: ${e.message}';
  }
  if (result.exitCode != 0) {
    // A compiler that is there and fails is a failure, not a skip.
    throw StateError('cc failed:\n${result.stdout}\n${result.stderr}');
  }
  return null;
}

Uint8List _hex(Object? value) => fromHex(value! as String);

List<Map<String, dynamic>> _maps(Object? list) =>
    (list! as List<dynamic>).cast<Map<String, dynamic>>();

void main() {
  final directory = Directory.systemTemp.createTempSync('bsig_xwing_test');
  final libraryPath =
      '${directory.path}/libbsig_xwing.${Platform.isMacOS ? 'dylib' : 'so'}';
  final skip = _build(directory, libraryPath);
  final core = skip == null ? _Core(DynamicLibrary.open(libraryPath)) : null;

  tearDownAll(() => directory.deleteSync(recursive: true));

  if (core == null) {
    test('bsig_xwing', () {}, skip: skip);
    return;
  }
  final c = core;

  final official = _maps(fixtureJson('xwing/hpke_pq_vectors.json')['vectors']);
  final sealed = [
    for (final generator in ['go', 'apple', 'bouncy_castle'])
      ..._maps(fixtureJson('xwing/${generator}_vectors.json')['cases']),
  ];
  final random = Random.secure();
  Uint8List randomBytes(int length) =>
      Uint8List.fromList(List.generate(length, (_) => random.nextInt(256)));

  group('bsig_xwing', () {
    test('passes its own known-answer test', () {
      expect(c.selfTest(), _ok);
    });

    test('derives the public keys of the vectors', () {
      for (final vector in official) {
        final (status, publicKey) = c.publicKey(_hex(vector['skRm']));
        expect(status, _ok);
        expect(toHex(publicKey), vector['pkRm']);
      }
      for (final vector in sealed) {
        final (status, publicKey) = c.publicKey(_hex(vector['seed']));
        expect(status, _ok);
        expect(toHex(publicKey), vector['publicKey']);
      }
    });

    test('decapsulates the vectors', () {
      for (final vector in official) {
        final (status, secret) = c.decapsulate(
            _hex(vector['skRm']), _hex(vector['enc']),
            expectedPublicKey: _hex(vector['pkRm']));
        expect(status, _ok);
        expect(toHex(secret), vector['shared_secret']);
      }
      for (final vector in sealed) {
        final encapsulated = _hex(vector['payload']).sublist(0, 1120);
        final (status, secret) =
            c.decapsulate(_hex(vector['seed']), encapsulated);
        expect(status, _ok);
        expect(toHex(secret), vector['sharedSecret']);
      }
    });

    test('encapsulates as the official vectors do', () {
      for (final vector in official) {
        final (status, ciphertext, secret) =
            c.encapsulate(_hex(vector['pkRm']), _hex(vector['ikmE']));
        expect(status, _ok);
        expect(toHex(ciphertext), vector['enc']);
        expect(toHex(secret), vector['shared_secret']);
      }
    });

    test('agrees with the Dart X-Wing on random keys, both ways', () {
      for (var round = 0; round < 5; round++) {
        final seed = randomBytes(32);
        final (status, publicKey) = c.publicKey(seed);
        expect(status, _ok);
        expect(publicKey, XWing.publicKey(seed));

        // Dart encapsulates, C decapsulates.
        final fromDart = XWing.encapsulate(publicKey);
        final (decapsulated, secret) = c.decapsulate(seed, fromDart.ciphertext,
            expectedPublicKey: publicKey);
        expect(decapsulated, _ok);
        expect(secret, fromDart.sharedSecret);

        // C encapsulates, Dart decapsulates. Same randomness, same result.
        final eseed = randomBytes(64);
        final (encapsulated, ciphertext, sent) =
            c.encapsulate(publicKey, eseed);
        expect(encapsulated, _ok);
        final dart = XWing.encapsulateDerand(publicKey, eseed);
        expect(ciphertext, dart.ciphertext);
        expect(sent, dart.sharedSecret);
        expect(XWing.decapsulate(seed, ciphertext), sent);
      }
    });

    test('rejects a changed ciphertext implicitly, as the Dart code does', () {
      final vector = official.first;
      final seed = _hex(vector['skRm']);
      final ciphertext = _hex(vector['enc']);
      // The ML-KEM part, then the X25519 part.
      for (final index in [0, 600, 1087, 1088, 1119]) {
        final tampered = Uint8List.fromList(ciphertext)..[index] ^= 0x40;
        final (status, secret) = c.decapsulate(seed, tampered);
        expect(status, _ok, reason: 'byte $index');
        expect(toHex(secret), isNot(vector['shared_secret']));
        expect(secret, XWing.decapsulate(seed, tampered),
            reason: 'byte $index');
      }
    });

    test('reports a seed that does not belong to the expected public key', () {
      final vector = official.first;
      final wrongKey = _hex(official.last['pkRm']);
      final (status, secret) = c.decapsulate(
          _hex(vector['skRm']), _hex(vector['enc']),
          expectedPublicKey: wrongKey);
      expect(status, _errKeyMismatch);
      // Nothing is left in the output buffer.
      expect(secret, Uint8List(32));

      // One wrong bit in either half is enough.
      for (final index in [0, 1215]) {
        final almost = _hex(vector['pkRm'])..[index] ^= 1;
        expect(
            c
                .decapsulate(_hex(vector['skRm']), _hex(vector['enc']),
                    expectedPublicKey: almost)
                .$1,
            _errKeyMismatch);
      }
    });

    test('refuses to encapsulate to an invalid ML-KEM key', () {
      // 0xfff, the largest 12-bit value, is not below q = 3329.
      final publicKey = XWing.publicKey(Uint8List(32))
        ..[0] = 0xff
        ..[1] |= 0x0f;
      expect(c.encapsulate(publicKey, Uint8List(64)).$1, _errInternal);
    });
  });

  group('bsig_xwing X25519', () {
    test('RFC 7748 section 5.2 test vectors', () {
      expect(
        toHex(c.x25519(
          fromHex(
              'a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'),
          fromHex(
              'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'),
        )),
        'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552',
      );
      expect(
        toHex(c.x25519(
          fromHex(
              '4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d'),
          fromHex(
              'e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493'),
        )),
        '95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957',
      );
    });

    test('RFC 7748 section 5.2 iterated: 1 and 1,000 rounds', () {
      var k = Uint8List.fromList(X25519.basePoint);
      var u = Uint8List.fromList(X25519.basePoint);
      for (var round = 1; round <= 1000; round++) {
        final next = c.x25519(k, u);
        u = k;
        k = next;
        if (round == 1) {
          expect(toHex(k),
              '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079');
        }
      }
      expect(toHex(k),
          '684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51');
    });

    test('agrees with the Dart X25519 on random inputs', () {
      for (var round = 0; round < 50; round++) {
        final scalar = randomBytes(32);
        final point = randomBytes(32);
        expect(c.x25519(scalar, point), X25519.call(scalar, point));
      }
    });

    test('gives all zeros for points of small order', () {
      final scalar = randomBytes(32);
      expect(c.x25519(scalar, Uint8List(32)), Uint8List(32));
      expect(c.x25519(scalar, Uint8List(32)..[0] = 1), Uint8List(32));
    });
  });
}
