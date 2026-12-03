import 'dart:typed_data';

import 'package:pointycastle/digests/shake.dart';

/// A SHAKE extendable-output function (XOF) from FIPS 202.
///
/// Absorb any number of byte strings with [absorb], then squeeze as much
/// output as needed with [squeeze] / [squeezeInto]. Squeezing is incremental:
/// two calls for 3 and 5 bytes return the same 8 bytes as one call for 8.
/// Once squeezing has started no more input can be absorbed.
///
/// This class is the single seam between the ML-DSA code and the Keccak
/// implementation behind it, currently pointycastle's `SHAKEDigest`. To
/// swap in another Keccak-f[1600], change only this file.
final class Shake {
  /// SHAKE128 (rate 168 bytes). FIPS 204 calls it `G`.
  Shake.shake128() : this._(128);

  /// SHAKE256 (rate 136 bytes). FIPS 204 calls it `H`.
  Shake.shake256() : this._(256);

  Shake._(int securityBits)
      : _digest = SHAKEDigest(securityBits),
        rate = (1600 - 2 * securityBits) ~/ 8;

  final SHAKEDigest _digest;

  /// The sponge rate in bytes: how much output one Keccak permutation
  /// yields (168 for SHAKE128, 136 for SHAKE256).
  final int rate;

  bool _squeezing = false;

  /// Absorbs [data]. Throws [StateError] once squeezing has started.
  void absorb(List<int> data) {
    if (_squeezing) {
      throw StateError('Shake: cannot absorb after squeezing has started');
    }
    final bytes = data is Uint8List ? data : Uint8List.fromList(data);
    _digest.update(bytes, 0, bytes.length);
  }

  /// Fills `out[start..end)` with the next output bytes.
  void squeezeInto(Uint8List out, [int start = 0, int? end]) {
    final stop = RangeError.checkValidRange(start, end, out.length);
    _squeezing = true;
    _digest.doOutput(out, start, stop - start);
  }

  /// Returns the next [length] output bytes.
  Uint8List squeeze(int length) {
    final out = Uint8List(length);
    squeezeInto(out);
    return out;
  }
}

/// SHAKE128 of [data] with [length] bytes of output.
Uint8List shake128(List<int> data, int length) =>
    (Shake.shake128()..absorb(data)).squeeze(length);

/// SHAKE256 of [data] with [length] bytes of output.
Uint8List shake256(List<int> data, int length) =>
    (Shake.shake256()..absorb(data)).squeeze(length);
