import 'dart:typed_data';

/// X25519 (RFC 7748), the classical half of X-Wing.
///
/// Reference code for the examples and their tests, written with [BigInt]: it
/// is **not constant-time**.
abstract final class X25519 {
  /// Length of a scalar, a u-coordinate and a shared secret.
  static const int length = 32;

  /// The u-coordinate of the base point, 9.
  static final Uint8List basePoint = Uint8List(length)..[0] = 9;

  static final BigInt _p = (BigInt.one << 255) - BigInt.from(19);
  static final BigInt _a24 = BigInt.from(121665);

  /// The public key of [scalar]: `X25519(scalar, 9)`.
  static Uint8List publicKey(Uint8List scalar) => call(scalar, basePoint);

  /// `X25519(scalar, u)` (RFC 7748, section 5): the u-coordinate of
  /// `scalar · u`, as 32 little-endian bytes.
  ///
  /// As the RFC says, the scalar is clamped and the top bit of [u] is
  /// ignored. The result is all zeros when [u] is a point of small order;
  /// whether that matters is for the caller's protocol to decide.
  static Uint8List call(Uint8List scalar, Uint8List u) {
    if (scalar.length != length || u.length != length) {
      throw ArgumentError(
          'X25519 needs a $length-byte scalar and u-coordinate');
    }
    final clamped = Uint8List.fromList(scalar);
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    final k = _decode(clamped);
    final masked = Uint8List.fromList(u)..[31] &= 127;
    final x1 = _decode(masked) % _p;

    // The Montgomery ladder.
    var x2 = BigInt.one, z2 = BigInt.zero;
    var x3 = x1, z3 = BigInt.one;
    var swap = false;
    for (var t = 254; t >= 0; t--) {
      final bit = (k >> t).isOdd;
      if (swap != bit) {
        (x2, x3) = (x3, x2);
        (z2, z3) = (z3, z2);
      }
      swap = bit;

      final a = (x2 + z2) % _p;
      final aa = (a * a) % _p;
      final b = (x2 - z2) % _p;
      final bb = (b * b) % _p;
      final e = (aa - bb) % _p;
      final c = (x3 + z3) % _p;
      final d = (x3 - z3) % _p;
      final da = (d * a) % _p;
      final cb = (c * b) % _p;
      final sum = (da + cb) % _p;
      final difference = (da - cb) % _p;
      x3 = (sum * sum) % _p;
      z3 = (x1 * ((difference * difference) % _p)) % _p;
      x2 = (aa * bb) % _p;
      z2 = (e * ((aa + _a24 * e) % _p)) % _p;
    }
    if (swap) {
      (x2, x3) = (x3, x2);
      (z2, z3) = (z3, z2);
    }
    // x2 / z2, with 0 for z2 = 0 as the RFC specifies (z2^(p-2) is 0 then).
    final result = (x2 * z2.modPow(_p - BigInt.two, _p)) % _p;
    return _encode(result);
  }

  static BigInt _decode(Uint8List littleEndian) {
    var value = BigInt.zero;
    for (var i = littleEndian.length - 1; i >= 0; i--) {
      value = (value << 8) | BigInt.from(littleEndian[i]);
    }
    return value;
  }

  static Uint8List _encode(BigInt value) {
    final out = Uint8List(length);
    var rest = value;
    final mask = BigInt.from(0xff);
    for (var i = 0; i < length; i++) {
      out[i] = (rest & mask).toInt();
      rest >>= 8;
    }
    return out;
  }
}
