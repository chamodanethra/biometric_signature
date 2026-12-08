// Proves that the X-Wing HPKE implementations agree in every direction:
//
// - payloads the Dart code seals open in Go, CryptoKit and Bouncy Castle;
// - the payloads each of those three sealed (the recorded fixtures) open in
//   the other two. (That they open in Dart is a unit test.)
//
// Run from this package's directory, on a Mac with Go 1.26+ and a JDK, naming
// one or more Bouncy Castle jars (1.86 or newer):
//
//   dart run tool/cross_check_xwing.dart ~/.gradle/caches/.../bcprov-jdk18on-1.87.jar
//
// Prints one line per check and exits non-zero if any fails.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';

String arg(Uint8List bytes) => bytes.isEmpty ? '-' : toHex(bytes);

List<Map<String, dynamic>> casesOf(String generator) =>
    ((jsonDecode(File('test/fixtures/xwing/${generator}_vectors.json')
                .readAsStringSync()) as Map<String, dynamic>)['cases']
            as List<dynamic>)
        .cast<Map<String, dynamic>>();

void main(List<String> jars) {
  if (jars.isEmpty) {
    stderr
        .writeln('usage: dart run tool/cross_check_xwing.dart <bcprov jar>...');
    exit(64);
  }
  // Each opener: a name and the command that opens (seed, info, payload).
  final openers = <String, List<String>>{
    'go': ['go', 'run', 'tool/gen_xwing_vectors.go', 'open'],
    'apple': ['swift', 'tool/gen_apple_xwing_vectors.swift', 'open'],
    for (final jar in jars)
      'bouncy_castle (${jar.split('/').last})': [
        'java',
        '-cp',
        jar,
        'tool/XWingVectors.java',
        'open',
      ],
  };

  var failures = 0;
  void check(String opener, String what, Uint8List seed, Uint8List info,
      Uint8List payload, Uint8List expected) {
    final command = openers[opener]!;
    final result = Process.runSync(command.first,
        [...command.skip(1), toHex(seed), arg(info), toHex(payload)]);
    final ok = result.exitCode == 0 &&
        (result.stdout as String).trim() == arg(expected);
    if (!ok) failures++;
    stdout.writeln('${ok ? 'ok  ' : 'FAIL'}  $opener opens $what'
        '${ok ? '' : ': ${(result.stderr as String).trim()}'}');
  }

  // Dart seals, everyone else opens.
  final seed = Uint8List.fromList(List.generate(32, (i) => 100 + i));
  final publicKey = XWing.publicKey(seed);
  final messages = <(Uint8List, Uint8List)>[
    (Uint8List(0), Uint8List.fromList(utf8.encode('sealed in Dart'))),
    (
      Uint8List.fromList(utf8.encode('cross-check/info')),
      Uint8List.fromList([0x00, 0xff, 0x80, 0x7f]),
    ),
    (Uint8List(0), Uint8List(0)),
  ];
  for (final opener in openers.keys) {
    for (final (info, plaintext) in messages) {
      check(
          opener,
          'a Dart payload (${plaintext.length} bytes, '
          '${info.isEmpty ? 'no info' : 'with info'})',
          seed,
          info,
          HpkeXWing.seal(publicKey, plaintext, info: info),
          plaintext);
    }
  }

  // Every recorded fixture, opened by the implementations that didn't seal it.
  for (final generator in ['go', 'apple', 'bouncy_castle']) {
    final cases = casesOf(generator);
    for (final opener in openers.keys) {
      if (opener.startsWith(generator)) continue;
      for (var i = 0; i < cases.length; i++) {
        final c = cases[i];
        check(
            opener,
            'the $generator fixture, case $i',
            fromHex(c['seed'] as String),
            fromHex(c['info'] as String),
            fromHex(c['payload'] as String),
            fromHex(c['plaintext'] as String));
      }
    }
  }

  stdout.writeln(failures == 0 ? 'All checks passed.' : '$failures FAILED');
  exit(failures == 0 ? 0 : 1);
}
