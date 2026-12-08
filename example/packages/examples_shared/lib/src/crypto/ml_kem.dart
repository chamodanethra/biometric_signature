import 'dart:typed_data';

import 'package:pointycastle/digests/sha3.dart';

import 'shake.dart';

/// ML-KEM-768 (FIPS 203), the post-quantum half of X-Wing.
///
/// The three internal algorithms of the standard, which take their randomness
/// as arguments: [keyGen] (`ML-KEM.KeyGen_internal`), [encaps]
/// (`ML-KEM.Encaps_internal`) and [decaps] (`ML-KEM.Decaps_internal`). Section
/// and algorithm numbers in the comments are FIPS 203's.
///
/// Reference code for the examples and their tests: it is **not
/// constant-time**. The plugin itself decapsulates with CryptoKit or the
/// vendored mlkem-native.
abstract final class MlKem768 {
  /// Length of the seeds `d` and `z`, of the message `m` and of the shared
  /// secret.
  static const int seedLength = 32;

  /// Length of an encapsulation (public) key: 384·k + 32.
  static const int encapsulationKeyLength = 384 * _k + 32;

  /// Length of a decapsulation (private) key: 768·k + 96.
  static const int decapsulationKeyLength = 768 * _k + 96;

  /// Length of a ciphertext: 32·(du·k + dv).
  static const int ciphertextLength = 32 * (_du * _k + _dv);

  /// Length of the shared secret.
  static const int sharedSecretLength = 32;

  // Parameter set ML-KEM-768 (Table 2).
  static const int _k = 3;
  static const int _eta1 = 2;
  static const int _eta2 = 2;
  static const int _du = 10;
  static const int _dv = 4;

  static const int _n = 256;
  static const int _q = 3329;

  /// `ML-KEM.KeyGen_internal(d, z)` (Algorithm 16): the key pair the two
  /// 32-byte seeds expand to.
  static MlKemKeyPair keyGen(Uint8List d, Uint8List z) {
    _requireLength(d, seedLength, 'd');
    _requireLength(z, seedLength, 'z');

    // K-PKE.KeyGen (Algorithm 13).
    final g = _g([...d, _k]);
    final rho = Uint8List.sublistView(g, 0, 32);
    final sigma = Uint8List.sublistView(g, 32, 64);
    final a = _matrix(rho);
    var counter = 0;
    final s = [
      for (var i = 0; i < _k; i++) _ntt(_cbd(_prf(sigma, counter++, _eta1))),
    ];
    final e = [
      for (var i = 0; i < _k; i++) _ntt(_cbd(_prf(sigma, counter++, _eta1))),
    ];
    final ek = Uint8List(encapsulationKeyLength);
    for (var i = 0; i < _k; i++) {
      // t̂[i] = Σ_j Â[i][j] ∘ ŝ[j] + ê[i]
      final t = Int32List(_n);
      for (var j = 0; j < _k; j++) {
        _addInto(t, _multiplyNtts(a[i][j], s[j]));
      }
      _addInto(t, e[i]);
      _byteEncode(t, 12, ek, 384 * i);
    }
    ek.setRange(384 * _k, encapsulationKeyLength, rho);

    // dk = dk_PKE ‖ ek ‖ H(ek) ‖ z
    final dk = Uint8List(decapsulationKeyLength);
    for (var i = 0; i < _k; i++) {
      _byteEncode(s[i], 12, dk, 384 * i);
    }
    dk.setRange(384 * _k, 384 * _k + ek.length, ek);
    dk.setRange(768 * _k + 32, 768 * _k + 64, _h(ek));
    dk.setRange(768 * _k + 64, 768 * _k + 96, z);
    return MlKemKeyPair(encapsulationKey: ek, decapsulationKey: dk);
  }

  /// Whether [ek] passes the encapsulation key check of section 7.2: the
  /// right length, and every coefficient already reduced modulo q.
  static bool isValidEncapsulationKey(Uint8List ek) {
    if (ek.length != encapsulationKeyLength) return false;
    for (var i = 0; i < _k; i++) {
      final coefficients = _byteDecode(ek, 384 * i, 12, reduce: false);
      for (final c in coefficients) {
        if (c >= _q) return false;
      }
    }
    return true;
  }

  /// `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17): the shared secret and the
  /// ciphertext for the 32 random bytes [m].
  ///
  /// Throws [ArgumentError] if [ek] fails [isValidEncapsulationKey].
  static MlKemEncapsulation encaps(Uint8List ek, Uint8List m) {
    if (!isValidEncapsulationKey(ek)) {
      throw ArgumentError('Not a valid ML-KEM-768 encapsulation key');
    }
    _requireLength(m, seedLength, 'm');
    final g = _g([...m, ..._h(ek)]);
    final ciphertext = _encrypt(ek, m, Uint8List.sublistView(g, 32, 64));
    return MlKemEncapsulation(
      sharedSecret: Uint8List.fromList(Uint8List.sublistView(g, 0, 32)),
      ciphertext: ciphertext,
    );
  }

  /// `ML-KEM.Decaps_internal(dk, c)` (Algorithm 18): the shared secret.
  ///
  /// A ciphertext that wasn't produced for this key doesn't fail: it yields
  /// a secret derived from the key's `z` instead (implicit rejection), so the
  /// caller can't tell, and neither can whoever sent it.
  static Uint8List decaps(Uint8List dk, Uint8List c) {
    _requireLength(dk, decapsulationKeyLength, 'dk');
    _requireLength(c, ciphertextLength, 'c');
    final ek = Uint8List.sublistView(dk, 384 * _k, 768 * _k + 32);
    final h = Uint8List.sublistView(dk, 768 * _k + 32, 768 * _k + 64);
    final z = Uint8List.sublistView(dk, 768 * _k + 64, 768 * _k + 96);

    // K-PKE.Decrypt (Algorithm 15).
    final w = _byteDecode(c, 32 * _du * _k, _dv);
    _decompress(w, _dv);
    for (var i = 0; i < _k; i++) {
      final u = _byteDecode(c, 32 * _du * i, _du);
      _decompress(u, _du);
      final s = _byteDecode(dk, 384 * i, 12);
      final product = _inverseNtt(_multiplyNtts(s, _ntt(u)));
      for (var j = 0; j < _n; j++) {
        w[j] = (w[j] - product[j]) % _q;
      }
    }
    _compress(w, 1);
    final m = Uint8List(32);
    _byteEncode(w, 1, m, 0);

    final g = _g([...m, ...h]);
    final reencrypted = _encrypt(ek, m, Uint8List.sublistView(g, 32, 64));
    var difference = 0;
    for (var i = 0; i < c.length; i++) {
      difference |= c[i] ^ reencrypted[i];
    }
    if (difference != 0) return shake256([...z, ...c], 32); // J(z ‖ c)
    return Uint8List.fromList(Uint8List.sublistView(g, 0, 32));
  }

  // ---- K-PKE.Encrypt (Algorithm 14) ----------------------------------------

  static Uint8List _encrypt(Uint8List ek, Uint8List m, Uint8List r) {
    final t = [
      for (var i = 0; i < _k; i++) _byteDecode(ek, 384 * i, 12),
    ];
    final a = _matrix(Uint8List.sublistView(ek, 384 * _k));
    var counter = 0;
    final y = [
      for (var i = 0; i < _k; i++) _ntt(_cbd(_prf(r, counter++, _eta1))),
    ];
    final e1 = [
      for (var i = 0; i < _k; i++) _cbd(_prf(r, counter++, _eta2)),
    ];
    final e2 = _cbd(_prf(r, counter, _eta2));

    final c = Uint8List(ciphertextLength);
    for (var i = 0; i < _k; i++) {
      // u[i] = NTT⁻¹(Σ_j Â[j][i] ∘ ŷ[j]) + e1[i]: the transpose of Â.
      final sum = Int32List(_n);
      for (var j = 0; j < _k; j++) {
        _addInto(sum, _multiplyNtts(a[j][i], y[j]));
      }
      final u = _inverseNtt(sum);
      _addInto(u, e1[i]);
      _compress(u, _du);
      _byteEncode(u, _du, c, 32 * _du * i);
    }
    // v = NTT⁻¹(t̂ᵀ ∘ ŷ) + e2 + Decompress₁(m)
    final sum = Int32List(_n);
    for (var j = 0; j < _k; j++) {
      _addInto(sum, _multiplyNtts(t[j], y[j]));
    }
    final v = _inverseNtt(sum);
    _addInto(v, e2);
    final mu = _byteDecode(m, 0, 1);
    _decompress(mu, 1);
    _addInto(v, mu);
    _compress(v, _dv);
    _byteEncode(v, _dv, c, 32 * _du * _k);
    return c;
  }

  // ---- Hashing (section 4.1) -------------------------------------------------

  /// H: SHA3-256.
  static Uint8List _h(List<int> input) =>
      SHA3Digest(256).process(Uint8List.fromList(input));

  /// G: SHA3-512, whose output is split into two 32-byte halves.
  static Uint8List _g(List<int> input) =>
      SHA3Digest(512).process(Uint8List.fromList(input));

  /// PRF_η(s, b): SHAKE256(s ‖ b) with 64·η bytes of output.
  static Uint8List _prf(Uint8List seed, int counter, int eta) =>
      shake256([...seed, counter], 64 * eta);

  // ---- Sampling (section 4.2.2) ---------------------------------------------

  /// The matrix Â: `Â[i][j] = SampleNTT(ρ ‖ j ‖ i)`.
  static List<List<Int32List>> _matrix(Uint8List rho) => [
        for (var i = 0; i < _k; i++)
          [
            for (var j = 0; j < _k; j++) _sampleNtt([...rho, j, i]),
          ],
      ];

  /// SampleNTT (Algorithm 7): rejection sampling from SHAKE128.
  static Int32List _sampleNtt(List<int> seed) {
    final xof = Shake.shake128()..absorb(seed);
    final a = Int32List(_n);
    final block = Uint8List(3 * 56);
    var filled = 0;
    while (filled < _n) {
      xof.squeezeInto(block);
      for (var i = 0; i < block.length && filled < _n; i += 3) {
        final d1 = block[i] | ((block[i + 1] & 0x0f) << 8);
        final d2 = (block[i + 1] >> 4) | (block[i + 2] << 4);
        if (d1 < _q) a[filled++] = d1;
        if (d2 < _q && filled < _n) a[filled++] = d2;
      }
    }
    return a;
  }

  /// SamplePolyCBD_η (Algorithm 8), for η = 2: each coefficient is the
  /// difference of two sums of two bits.
  static Int32List _cbd(Uint8List bytes) {
    assert(_eta1 == 2 && _eta2 == 2 && bytes.length == 128);
    final f = Int32List(_n);
    for (var i = 0; i < _n; i++) {
      // Four bits per coefficient: two for x, two for y.
      final nibble = (bytes[i >> 1] >> ((i & 1) * 4)) & 0x0f;
      final x = (nibble & 1) + ((nibble >> 1) & 1);
      final y = ((nibble >> 2) & 1) + ((nibble >> 3) & 1);
      f[i] = (x - y) % _q;
    }
    return f;
  }

  // ---- The number-theoretic transform (section 4.3) ----------------------------

  /// ζ^BitRev₇(i) mod q for i = 0..127, with ζ = 17.
  static final Int32List _zetas = _powersOfZeta((i) => _bitReverse7(i));

  /// ζ^(2·BitRev₇(i) + 1) mod q, the moduli of the base-case products.
  static final Int32List _gammas =
      _powersOfZeta((i) => 2 * _bitReverse7(i) + 1);

  static Int32List _powersOfZeta(int Function(int) exponent) {
    final out = Int32List(128);
    for (var i = 0; i < 128; i++) {
      var value = 1;
      for (var e = exponent(i); e > 0; e--) {
        value = (value * 17) % _q;
      }
      out[i] = value;
    }
    return out;
  }

  static int _bitReverse7(int value) {
    var reversed = 0;
    for (var bit = 0; bit < 7; bit++) {
      reversed |= ((value >> bit) & 1) << (6 - bit);
    }
    return reversed;
  }

  /// NTT (Algorithm 9). Returns a new polynomial.
  static Int32List _ntt(Int32List f) {
    final out = Int32List.fromList(f);
    var i = 1;
    for (var len = 128; len >= 2; len >>= 1) {
      for (var start = 0; start < _n; start += 2 * len) {
        final zeta = _zetas[i++];
        for (var j = start; j < start + len; j++) {
          final t = (zeta * out[j + len]) % _q;
          out[j + len] = (out[j] - t) % _q;
          out[j] = (out[j] + t) % _q;
        }
      }
    }
    return out;
  }

  /// NTT⁻¹ (Algorithm 10). Returns a new polynomial.
  static Int32List _inverseNtt(Int32List f) {
    final out = Int32List.fromList(f);
    var i = 127;
    for (var len = 2; len <= 128; len <<= 1) {
      for (var start = 0; start < _n; start += 2 * len) {
        final zeta = _zetas[i--];
        for (var j = start; j < start + len; j++) {
          final t = out[j];
          out[j] = (t + out[j + len]) % _q;
          out[j + len] = (zeta * (out[j + len] - t)) % _q;
        }
      }
    }
    for (var j = 0; j < _n; j++) {
      out[j] = (out[j] * 3303) % _q; // 3303 = 128⁻¹ mod q
    }
    return out;
  }

  /// MultiplyNTTs (Algorithm 11): the product of two NTT representations.
  static Int32List _multiplyNtts(Int32List f, Int32List g) {
    final h = Int32List(_n);
    for (var i = 0; i < 128; i++) {
      final a0 = f[2 * i], a1 = f[2 * i + 1];
      final b0 = g[2 * i], b1 = g[2 * i + 1];
      h[2 * i] = (a0 * b0 + ((a1 * b1) % _q) * _gammas[i]) % _q;
      h[2 * i + 1] = (a0 * b1 + a1 * b0) % _q;
    }
    return h;
  }

  static void _addInto(Int32List target, Int32List addend) {
    for (var i = 0; i < _n; i++) {
      target[i] = (target[i] + addend[i]) % _q;
    }
  }

  // ---- Encoding and compression (section 4.2.1) --------------------------------

  /// Compress_d, in place: ⌈(2^d / q)·x⌋ mod 2^d.
  static void _compress(Int32List f, int d) {
    final mask = (1 << d) - 1;
    for (var i = 0; i < _n; i++) {
      f[i] = (((f[i] << d) * 2 + _q) ~/ (2 * _q)) & mask;
    }
  }

  /// Decompress_d, in place: ⌈(q / 2^d)·y⌋.
  static void _decompress(Int32List f, int d) {
    final half = 1 << (d - 1);
    for (var i = 0; i < _n; i++) {
      f[i] = (f[i] * _q + half) >> d;
    }
  }

  /// ByteEncode_d (Algorithm 5): 256 d-bit values, little-endian bit order,
  /// written to [out] at [offset].
  static void _byteEncode(Int32List f, int d, Uint8List out, int offset) {
    var buffer = 0;
    var bits = 0;
    var position = offset;
    for (var i = 0; i < _n; i++) {
      buffer |= f[i] << bits;
      bits += d;
      while (bits >= 8) {
        out[position++] = buffer & 0xff;
        buffer >>= 8;
        bits -= 8;
      }
    }
  }

  /// ByteDecode_d (Algorithm 6): 256 d-bit values read from [bytes] at
  /// [offset]. For d = 12 the values are reduced modulo q, unless [reduce] is
  /// false (the encapsulation key check needs to see them as they are).
  static Int32List _byteDecode(Uint8List bytes, int offset, int d,
      {bool reduce = true}) {
    final f = Int32List(_n);
    final mask = (1 << d) - 1;
    var buffer = 0;
    var bits = 0;
    var position = offset;
    for (var i = 0; i < _n; i++) {
      while (bits < d) {
        buffer |= bytes[position++] << bits;
        bits += 8;
      }
      final value = buffer & mask;
      buffer >>= d;
      bits -= d;
      f[i] = d == 12 && reduce ? value % _q : value;
    }
    return f;
  }

  static void _requireLength(Uint8List value, int length, String name) {
    if (value.length != length) {
      throw ArgumentError.value(
          value.length, name, 'ML-KEM-768 needs $length bytes, got');
    }
  }
}

/// An ML-KEM-768 key pair, as [MlKem768.keyGen] returns it.
class MlKemKeyPair {
  /// Creates a key pair from its two encodings.
  const MlKemKeyPair({
    required this.encapsulationKey,
    required this.decapsulationKey,
  });

  /// The public key (1184 bytes).
  final Uint8List encapsulationKey;

  /// The private key in FIPS 203's expanded form (2400 bytes).
  final Uint8List decapsulationKey;
}

/// A shared secret and the ciphertext that carries it, as [MlKem768.encaps]
/// returns them.
class MlKemEncapsulation {
  /// Creates the pair.
  const MlKemEncapsulation({
    required this.sharedSecret,
    required this.ciphertext,
  });

  /// The 32-byte shared secret.
  final Uint8List sharedSecret;

  /// The ciphertext (1088 bytes).
  final Uint8List ciphertext;
}
