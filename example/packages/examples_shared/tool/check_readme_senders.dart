// Run from examples_shared with the bcprov-jdk18on jar(s) to test.
// Compile the actual README snippets. The fixture generators work from
// seeds, so they cannot check the public key import code shown to users.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:examples_shared/crypto.dart';

void main(List<String> jars) {
  if (jars.isEmpty) throw ArgumentError('Supply a Bouncy Castle jar');
  final readme = File('../../../README.md')
      .readAsStringSync()
      .split('#### Sealing a payload (HPKE)')
      .last;
  String snippet(String language) =>
      readme.split('```$language\n')[1].split('```').first;

  final seed = Uint8List.fromList(List.generate(32, (i) => i));
  final pair = SoftwareXWingKeyPair.fromSeed(seed);
  final wrongOid = Uint8List.fromList(pair.spki)..[18] ^= 1;
  final tmp = Directory.systemTemp.createTempSync('readme-senders-');
  void check(String file, String source, List<String> command) {
    final program = File('${tmp.path}/$file')..writeAsStringSync(source);
    final result = Process.runSync(command.first, [
      ...command.skip(1),
      program.path,
      base64.encode(pair.spki),
      base64.encode(wrongOid),
    ]);
    if (result.exitCode != 0) {
      throw StateError('$file failed: ${result.stderr}');
    }
    final payload = base64.decode((result.stdout as String).trim());
    final plain = HpkeXWing.open(seed, payload, info: Uint8List.fromList([7]));
    if (toHex(plain) != '00ff') throw StateError('Incorrect plaintext');
    stdout.writeln('$file passed (${command.last.split('/').last})');
  }

  try {
    for (final jar in jars) {
      check('Sender.java', '''
import java.util.Base64;
import org.bouncycastle.crypto.hpke.*;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.util.Arrays;
class Sender {
${snippet('java')}
public static void main(String[] args) throws Exception {
    byte[] info = {7}, text = {0, -1};
    try {
        sealForDevice(args[1], info, text);
        throw new AssertionError("wrong OID accepted");
    } catch (IllegalArgumentException expected) {}
    System.out.println(Base64.getEncoder().encodeToString(sealForDevice(args[0], info, text)));
}
}
''', ['java', '-cp', jar]);
    }
    check('sender.go', '''
package main
import ("bytes"; "crypto/hpke"; "encoding/base64"; "errors"; "fmt"; "os")
${snippet('go')}
func main() {
    info, text := []byte{7}, []byte{0, 255}
    if _, err := sealForDevice(os.Args[2], info, text); err == nil { panic("wrong OID accepted") }
    payload, err := sealForDevice(os.Args[1], info, text)
    if err != nil { panic(err) }
    fmt.Println(base64.StdEncoding.EncodeToString(payload))
}
''', ['go', 'run']);
    if (Platform.isMacOS) {
      check('sender.swift', '''
import CryptoKit
import Foundation
${snippet('swift')}
func seal(_ index: Int) throws -> Data {
    try sealForDevice(decryptingPublicKey: CommandLine.arguments[index],
                      info: Data([7]), plaintext: Data([0, 255]))
}
guard (try? seal(2)) == nil else { fatalError("wrong OID accepted") }
print(try seal(1).base64EncodedString())
''', ['swift']);
    }
  } finally {
    tmp.deleteSync(recursive: true);
  }
}
