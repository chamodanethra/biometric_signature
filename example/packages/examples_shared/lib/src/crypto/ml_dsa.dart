import 'dart:typed_data';

import 'shake.dart';

/// ML-DSA parameter sets (FIPS 204, Table 1) implemented by [MlDsa].
///
/// ML-DSA-44 is deliberately absent: the examples only need the two sets
/// CryptoKit provides.
enum MlDsaParameterSet {
  /// ML-DSA-65: NIST security category 3 (CryptoKit `MLDSA65`).
  mlDsa65(
    label: 'ML-DSA-65',
    oid: '2.16.840.1.101.3.4.3.18',
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    lambda: 192,
    omega: 55,
    publicKeyLength: 1952,
    secretKeyLength: 4032,
    signatureLength: 3309,
  ),

  /// ML-DSA-87: NIST security category 5 (CryptoKit `MLDSA87`).
  mlDsa87(
    label: 'ML-DSA-87',
    oid: '2.16.840.1.101.3.4.3.19',
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    lambda: 256,
    omega: 75,
    publicKeyLength: 2592,
    secretKeyLength: 4896,
    signatureLength: 4627,
  );

  const MlDsaParameterSet({
    required this.label,
    required this.oid,
    required this.k,
    required this.l,
    required this.eta,
    required this.tau,
    required this.lambda,
    required this.omega,
    required this.publicKeyLength,
    required this.secretKeyLength,
    required this.signatureLength,
  });

  /// Display name, e.g. `ML-DSA-65`.
  final String label;

  /// The algorithm's object identifier. It identifies both the public key
  /// (SubjectPublicKeyInfo) and the signature algorithm (RFC 9881).
  final String oid;

  /// Rows of the matrix A (length of the vectors t, s2 and the hint).
  final int k;

  /// Columns of the matrix A (length of the vectors s1, y and z).
  final int l;

  /// Bound η on the private key coefficients: s1, s2 ∈ [−η, η].
  final int eta;

  /// Number τ of ±1 coefficients in the challenge polynomial c.
  final int tau;

  /// Collision strength λ of the commitment hash c̃, in bits.
  final int lambda;

  /// Maximum number ω of 1s in the hint.
  final int omega;

  /// Length of an encoded public key: `32 + 320·k` bytes.
  final int publicKeyLength;

  /// Length of an encoded (expanded) private key in bytes.
  final int secretKeyLength;

  /// Length of an encoded signature: `λ/4 + 640·l + ω + k` bytes.
  final int signatureLength;

  /// β = τ·η, the largest possible coefficient of c·s1 and c·s2.
  int get beta => tau * eta;

  /// γ1, the coefficient range of the mask y: 2^19 for both sets.
  int get gamma1 => _gamma1;

  /// γ2, the low-order rounding range: (q − 1)/32 for both sets.
  int get gamma2 => _gamma2;

  /// Length of the commitment hash c̃ at the start of a signature: λ/4
  /// bytes.
  int get cTildeLength => lambda ~/ 4;

  /// The parameter set whose raw public keys are [length] bytes long, or
  /// `null`.
  static MlDsaParameterSet? fromPublicKeyLength(int length) {
    for (final set in values) {
      if (set.publicKeyLength == length) return set;
    }
    return null;
  }

  /// Looks a parameter set up by OID; `null` when unsupported.
  static MlDsaParameterSet? fromOid(String oid) {
    for (final set in values) {
      if (set.oid == oid) return set;
    }
    return null;
  }
}

/// An ML-DSA key pair in the FIPS 204 byte encodings.
final class MlDsaKeyPair {
  /// Wraps already encoded keys; nothing is validated.
  const MlDsaKeyPair({
    required this.parameterSet,
    required this.publicKey,
    required this.secretKey,
  });

  /// The parameter set both keys belong to.
  final MlDsaParameterSet parameterSet;

  /// `pkEncode(ρ, t1)`: the raw public key, as carried in the BIT STRING of
  /// a SubjectPublicKeyInfo.
  final Uint8List publicKey;

  /// `skEncode(ρ, K, tr, s1, s2, t0)`: the expanded private key.
  final Uint8List secretKey;
}

/// An ML-DSA public key with the expensive, signature-independent part of
/// verification done once: the matrix Â = ExpandA(ρ), tr = H(pk) and
/// NTT(t1·2^d).
///
/// Expanding Â costs more than the rest of a verification, so keep one of
/// these when many signatures are checked under the same key.
/// [MlDsa.verify] does that itself for the most recently used keys.
final class MlDsaPublicKey {
  MlDsaPublicKey._(
    this.parameterSet,
    this._bytes,
    this._matrix,
    this._tr,
    this._t1Hat,
  );

  /// Decodes a raw public key (`pkEncode` output).
  ///
  /// Returns `null` when [publicKey] does not have exactly
  /// [MlDsaParameterSet.publicKeyLength] bytes; every byte string of the
  /// right length is a well-formed key. The bytes are copied.
  static MlDsaPublicKey? tryParse(MlDsaParameterSet set, Uint8List publicKey) {
    if (publicKey.length != set.publicKeyLength) return null;
    final bytes = Uint8List.fromList(publicKey);
    final t1Hat = List<Int32List>.generate(set.k, (i) {
      final t = Int32List(_n);
      _unpackSimple(bytes, 32 + _t1PolyBytes * i, _t1Bits, t);
      for (var j = 0; j < _n; j++) {
        t[j] <<= _d;
      }
      _ntt(t);
      return t;
    });
    return MlDsaPublicKey._(
      set,
      bytes,
      _expandA(set, Uint8List.sublistView(bytes, 0, 32)),
      _h([bytes], 64),
      t1Hat,
    );
  }

  /// The key's parameter set.
  final MlDsaParameterSet parameterSet;

  final Uint8List _bytes;
  final List<List<Int32List>> _matrix;
  final Uint8List _tr;
  final List<Int32List> _t1Hat;

  /// A copy of the raw public key bytes.
  Uint8List get bytes => Uint8List.fromList(_bytes);

  /// Pure ML-DSA.Verify (FIPS 204, Algorithms 3 and 8) under this key.
  ///
  /// Same contract as [MlDsa.verify]: never throws, and returns `false` for
  /// anything that is not a valid signature of [message] with [context].
  bool verify(
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) {
    final set = parameterSet;
    final ctx = context ?? _noBytes;
    if (ctx.length > 255) return false;
    if (signature.length != set.signatureLength) return false;

    // sigDecode: c̃ || BitPack(z) || HintBitPack(h).
    final cTilde = Uint8List.sublistView(signature, 0, set.cTildeLength);
    final zBound = _gamma1 - set.beta;
    final zHat = <Int32List>[];
    for (var j = 0; j < set.l; j++) {
      final z = Int32List(_n);
      _unpackSigned(
        signature,
        set.cTildeLength + _zPolyBytes * j,
        _gamma1,
        _zBits,
        (1 << _zBits) - 1,
        z,
      );
      if (_infinityNorm(z) >= zBound) return false;
      _ntt(z);
      zHat.add(z);
    }
    final hint = _hintBitUnpack(
      set,
      signature,
      set.cTildeLength + _zPolyBytes * set.l,
    );
    if (hint == null) return false;

    final mu = _h([
      _tr,
      [0, ctx.length],
      ctx,
      message,
    ], 64);
    final cHat = _sampleInBall(set.tau, cTilde);
    _ntt(cHat);

    // w'_approx = NTT^-1(Â ∘ NTT(z) − NTT(c) ∘ NTT(t1·2^d)), then
    // w1' = UseHint(h, w'_approx), encoded straight into the hash input.
    final w1Encoded = Uint8List(_w1PolyBytes * set.k);
    final w1 = Int32List(_n);
    for (var i = 0; i < set.k; i++) {
      final w = _rowTimesVector(_matrix[i], zHat);
      final t1Hat = _t1Hat[i];
      for (var j = 0; j < _n; j++) {
        w[j] = (w[j] - cHat[j] * t1Hat[j]) % _q;
      }
      _inverseNtt(w);
      final h = hint[i];
      for (var j = 0; j < _n; j++) {
        w1[j] = _useHint(h[j], w[j]);
      }
      _packSimple(w1, _w1Bits, w1Encoded, _w1PolyBytes * i);
    }
    final expected = _h([mu, w1Encoded], set.cTildeLength);
    return _bytesEqual(cTilde, expected);
  }
}

/// ML-DSA (FIPS 204, August 2024), the module-lattice signature scheme
/// standardised from CRYSTALS-Dilithium, in pure Dart.
///
/// Implements the "pure" external interface with a context string
/// (Algorithms 1–3 on top of the internal Algorithms 6–8) for the sets in
/// [MlDsaParameterSet]. HashML-DSA (pre-hash) is not implemented.
///
/// Demo code for the example apps' mock servers and the software fake of
/// the plugin: it is validated against CryptoKit, OpenSSL and NIST ACVP
/// vectors, but it is not constant-time and does not wipe secrets.
abstract final class MlDsa {
  /// ML-DSA.KeyGen_internal (Algorithm 6): derives a key pair from the
  /// 32-byte seed ξ.
  ///
  /// The same seed always gives the same keys; it is the `seed` form of an
  /// ML-DSA private key (RFC 9881), CryptoKit's `seedRepresentation` and
  /// OpenSSL's `hexseed`. Throws [ArgumentError] unless [seed] is 32 bytes.
  static MlDsaKeyPair keyGen(MlDsaParameterSet set, Uint8List seed) {
    if (seed.length != 32) {
      throw ArgumentError.value(seed.length, 'seed', 'must be 32 bytes');
    }
    // (ρ, ρ′, K) = H(ξ || k || l, 128).
    final expanded = _h([
      seed,
      [set.k, set.l],
    ], 128);
    final rho = Uint8List.sublistView(expanded, 0, 32);
    final rhoPrime = Uint8List.sublistView(expanded, 32, 96);
    final key = Uint8List.sublistView(expanded, 96, 128);

    final matrix = _expandA(set, rho);
    // ExpandS: s1 uses counters 0..l−1, s2 uses l..l+k−1.
    final s1 = List<Int32List>.generate(
        set.l, (r) => _rejBoundedPoly(set.eta, rhoPrime, r));
    final s2 = List<Int32List>.generate(
        set.k, (r) => _rejBoundedPoly(set.eta, rhoPrime, set.l + r));
    final s1Hat = [for (final s in s1) _ntt(Int32List.fromList(s))];

    final etaBits = _etaBits(set.eta);
    final etaPolyBytes = 32 * etaBits;
    final publicKey = Uint8List(set.publicKeyLength)..setRange(0, 32, rho);
    final secretKey = Uint8List(set.secretKeyLength)
      ..setRange(0, 32, rho)
      ..setRange(32, 64, key);
    var offset = 128;
    for (final s in s1) {
      _packSigned(s, set.eta, etaBits, secretKey, offset);
      offset += etaPolyBytes;
    }
    for (final s in s2) {
      _packSigned(s, set.eta, etaBits, secretKey, offset);
      offset += etaPolyBytes;
    }

    // t = NTT^-1(Â ∘ NTT(s1)) + s2, split by Power2Round into (t1, t0).
    final t1 = Int32List(_n);
    final t0 = Int32List(_n);
    for (var i = 0; i < set.k; i++) {
      final t = _inverseNtt(_rowTimesVector(matrix[i], s1Hat));
      final s = s2[i];
      for (var j = 0; j < _n; j++) {
        final r = (t[j] + s[j]) % _q;
        var r0 = r & ((1 << _d) - 1);
        if (r0 > (1 << (_d - 1))) r0 -= 1 << _d;
        t1[j] = (r - r0) >> _d;
        t0[j] = r0 < 0 ? r0 + _q : r0;
      }
      _packSimple(t1, _t1Bits, publicKey, 32 + _t1PolyBytes * i);
      _packSigned(t0, 1 << (_d - 1), _d, secretKey, offset + _t0PolyBytes * i);
    }
    // tr = H(pk, 64).
    secretKey.setRange(64, 128, _h([publicKey], 64));
    return MlDsaKeyPair(
      parameterSet: set,
      publicKey: publicKey,
      secretKey: secretKey,
    );
  }

  /// Pure ML-DSA.Sign (Algorithm 2 on top of Algorithm 7): signs
  /// `M′ = 0x00 || len(context) || context || message` with the expanded
  /// private key [secretKey] (`skEncode` output, as in
  /// [MlDsaKeyPair.secretKey]).
  ///
  /// [randomness] is the 32-byte per-signature value `rnd`. Pass fresh
  /// random bytes for the default "hedged" variant of FIPS 204; `null`
  /// selects the deterministic variant (`rnd` = 32 zero bytes), where the
  /// same key, message and context always give the same signature.
  ///
  /// Throws [ArgumentError] when [context] is longer than 255 bytes,
  /// [randomness] is not 32 bytes, or [secretKey] has the wrong length or
  /// holds out-of-range s1 / s2 coefficients.
  static Uint8List sign(
    MlDsaParameterSet set,
    Uint8List secretKey,
    Uint8List message, {
    Uint8List? context,
    Uint8List? randomness,
  }) {
    final ctx = context ?? _noBytes;
    if (ctx.length > 255) {
      throw ArgumentError.value(
          ctx.length, 'context', 'must be at most 255 bytes');
    }
    final rnd = randomness ?? Uint8List(32);
    if (rnd.length != 32) {
      throw ArgumentError.value(rnd.length, 'randomness', 'must be 32 bytes');
    }
    if (secretKey.length != set.secretKeyLength) {
      throw ArgumentError.value(secretKey.length, 'secretKey',
          'must be ${set.secretKeyLength} bytes for ${set.label}');
    }

    // skDecode: ρ || K || tr || s1 || s2 || t0, kept in the NTT domain.
    final rho = Uint8List.sublistView(secretKey, 0, 32);
    final key = Uint8List.sublistView(secretKey, 32, 64);
    final tr = Uint8List.sublistView(secretKey, 64, 128);
    final etaBits = _etaBits(set.eta);
    var offset = 128;
    List<Int32List> decodeVector(int count, int b, int bits, int maxValue) {
      final polys = <Int32List>[];
      for (var i = 0; i < count; i++) {
        final poly = Int32List(_n);
        if (!_unpackSigned(secretKey, offset, b, bits, maxValue, poly)) {
          throw ArgumentError.value('<${secretKey.length} bytes>', 'secretKey',
              'holds a coefficient outside [-${set.eta}, ${set.eta}]');
        }
        offset += 32 * bits;
        _ntt(poly);
        polys.add(poly);
      }
      return polys;
    }

    final s1Hat = decodeVector(set.l, set.eta, etaBits, 2 * set.eta);
    final s2Hat = decodeVector(set.k, set.eta, etaBits, 2 * set.eta);
    final t0Hat = decodeVector(set.k, 1 << (_d - 1), _d, (1 << _d) - 1);
    final matrix = _expandA(set, rho);

    // μ = H(tr || M′, 64) and the private mask seed ρ″ = H(K || rnd || μ, 64).
    final mu = _h([
      tr,
      [0, ctx.length],
      ctx,
      message,
    ], 64);
    final rhoPrimePrime = _h([key, rnd, mu], 64);

    final zBound = _gamma1 - set.beta;
    final r0Bound = _gamma2 - set.beta;
    final w1 = Int32List(_n);
    final w1Encoded = Uint8List(_w1PolyBytes * set.k);
    final signature = Uint8List(set.signatureLength);
    final hintOffset = set.cTildeLength + _zPolyBytes * set.l;

    // Fiat–Shamir with aborts: retry with fresh masks until z and the hint
    // leak nothing about the private key. Expected 5.1 (ML-DSA-65) or 3.85
    // (ML-DSA-87) attempts.
    attempt:
    for (var kappa = 0;; kappa += set.l) {
      if (kappa + set.l > 0x10000) {
        // Unreachable in practice (probability far below 2^-256).
        throw StateError('ML-DSA signing did not terminate');
      }
      final y = List<Int32List>.generate(
          set.l, (r) => _expandMask(rhoPrimePrime, kappa + r));
      final yHat = [for (final p in y) _ntt(Int32List.fromList(p))];
      // w = NTT^-1(Â ∘ NTT(y)); the commitment is w1 = HighBits(w).
      final w = List<Int32List>.generate(
          set.k, (i) => _inverseNtt(_rowTimesVector(matrix[i], yHat)));
      for (var i = 0; i < set.k; i++) {
        final wi = w[i];
        for (var j = 0; j < _n; j++) {
          w1[j] = _highBits(wi[j]);
        }
        _packSimple(w1, _w1Bits, w1Encoded, _w1PolyBytes * i);
      }
      final cTilde = _h([mu, w1Encoded], set.cTildeLength);
      final cHat = _sampleInBall(set.tau, cTilde);
      _ntt(cHat);

      // z = y + c·s1 must satisfy ‖z‖∞ < γ1 − β.
      for (var j = 0; j < set.l; j++) {
        final z = _inverseNtt(_multiply(cHat, s1Hat[j]));
        final yj = y[j];
        for (var n = 0; n < _n; n++) {
          z[n] = (z[n] + yj[n]) % _q;
        }
        if (_infinityNorm(z) >= zBound) continue attempt;
        _packSigned(
            z, _gamma1, _zBits, signature, set.cTildeLength + _zPolyBytes * j);
      }

      // r = w − c·s2 must satisfy ‖LowBits(r)‖∞ < γ2 − β.
      for (var i = 0; i < set.k; i++) {
        final cs2 = _inverseNtt(_multiply(cHat, s2Hat[i]));
        final wi = w[i];
        for (var n = 0; n < _n; n++) {
          final r = (wi[n] - cs2[n]) % _q;
          if (_lowBits(r).abs() >= r0Bound) continue attempt;
          wi[n] = r;
        }
      }

      // h = MakeHint(−c·t0, w − c·s2 + c·t0), with ‖c·t0‖∞ < γ2 and at
      // most ω ones; HintBitPack writes the positions as it goes.
      signature.fillRange(hintOffset, signature.length, 0);
      var ones = 0;
      for (var i = 0; i < set.k; i++) {
        final ct0 = _inverseNtt(_multiply(cHat, t0Hat[i]));
        if (_infinityNorm(ct0) >= _gamma2) continue attempt;
        final ri = w[i];
        for (var n = 0; n < _n; n++) {
          final r = ri[n];
          if (_highBits(r) != _highBits((r + ct0[n]) % _q)) {
            if (ones == set.omega) continue attempt;
            signature[hintOffset + ones++] = n;
          }
        }
        signature[hintOffset + set.omega + i] = ones;
      }

      signature.setRange(0, set.cTildeLength, cTilde);
      return signature;
    }
  }

  /// Pure ML-DSA.Verify (Algorithm 3 on top of Algorithm 8): checks
  /// [signature] over `0x00 || len(context) || context || message` with the
  /// raw public key [publicKey] (`pkEncode` output).
  ///
  /// Never throws. Returns `false` when the public key or signature has the
  /// wrong length for [set], [context] is longer than 255 bytes, the hint
  /// is not canonically encoded (HintBitUnpack), ‖z‖∞ ≥ γ1 − β, or the
  /// recomputed commitment hash differs from c̃.
  ///
  /// The expanded form of the last few public keys is cached, so repeated
  /// verifications under one key skip ExpandA. See [MlDsaPublicKey].
  static bool verify(
    MlDsaParameterSet set,
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) {
    if (signature.length != set.signatureLength) return false;
    final key = _preparedKey(set, publicKey);
    if (key == null) return false;
    return key.verify(message, signature, context: context);
  }

  static const int _preparedKeyCacheSize = 4;

  /// Most recently used first.
  static final List<MlDsaPublicKey> _preparedKeys = [];

  static MlDsaPublicKey? _preparedKey(
      MlDsaParameterSet set, Uint8List publicKey) {
    if (publicKey.length != set.publicKeyLength) return null;
    for (var i = 0; i < _preparedKeys.length; i++) {
      final key = _preparedKeys[i];
      if (key.parameterSet == set && _bytesEqual(key._bytes, publicKey)) {
        if (i != 0) {
          _preparedKeys
            ..removeAt(i)
            ..insert(0, key);
        }
        return key;
      }
    }
    final key = MlDsaPublicKey.tryParse(set, publicKey);
    if (key == null) return null;
    _preparedKeys.insert(0, key);
    if (_preparedKeys.length > _preparedKeyCacheSize) {
      _preparedKeys.removeLast();
    }
    return key;
  }
}

// ---------------------------------------------------------------------------
// Constants shared by ML-DSA-65 and ML-DSA-87.
// ---------------------------------------------------------------------------

/// Polynomial degree: the ring is Z_q[X]/(X^256 + 1).
const int _n = 256;

/// The prime modulus q = 2^23 − 2^13 + 1.
const int _q = 8380417;

/// (q − 1)/2: residues above it stand for negative coefficients.
const int _halfQ = (_q - 1) ~/ 2;

/// Number of bits dropped from t by Power2Round.
const int _d = 13;

/// γ1 = 2^19 (both sets).
const int _gamma1 = 1 << 19;

/// γ2 = (q − 1)/32 (both sets), so HighBits has 16 values.
const int _gamma2 = (_q - 1) ~/ 32;

/// Bits per coefficient of t1 (bitlen(q − 1) − d), z (1 + bitlen(γ1 − 1))
/// and w1 (bitlen((q − 1)/(2γ2) − 1)), and the matching bytes per
/// polynomial.
const int _t1Bits = 10;
const int _zBits = 20;
const int _w1Bits = 4;
const int _t1PolyBytes = 32 * _t1Bits;
const int _zPolyBytes = 32 * _zBits;
const int _w1PolyBytes = 32 * _w1Bits;
const int _t0PolyBytes = 32 * _d;

final Uint8List _noBytes = Uint8List(0);

/// bitlen(2η): 3 bits for η = 2, 4 bits for η = 4.
int _etaBits(int eta) => eta == 2 ? 3 : 4;

/// `zetas[m] = ζ^BitRev8(m) mod q` for the 512th root of unity ζ = 1753
/// (FIPS 204, Appendix B).
final Int32List _zetas = () {
  final powers = Int32List(_n);
  var power = 1;
  for (var i = 0; i < _n; i++) {
    powers[i] = power;
    power = (power * 1753) % _q;
  }
  final zetas = Int32List(_n);
  for (var m = 0; m < _n; m++) {
    var reversed = 0;
    for (var bit = 0; bit < 8; bit++) {
      reversed |= ((m >> bit) & 1) << (7 - bit);
    }
    zetas[m] = powers[reversed];
  }
  return zetas;
}();

// ---------------------------------------------------------------------------
// Polynomial arithmetic. Coefficients are kept in [0, q), so every product
// of two of them is below 2^46 and every shift or mask stays within 28 bits:
// exact with 64-bit ints and with JavaScript numbers alike.
// ---------------------------------------------------------------------------

/// NTT (Algorithm 41), in place; returns [w].
Int32List _ntt(Int32List w) {
  final zetas = _zetas;
  var m = 0;
  for (var len = 128; len >= 1; len >>= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final zeta = zetas[++m];
      for (var j = start; j < start + len; j++) {
        final t = (zeta * w[j + len]) % _q;
        final a = w[j];
        final sum = a + t;
        final difference = a - t;
        w[j] = sum >= _q ? sum - _q : sum;
        w[j + len] = difference < 0 ? difference + _q : difference;
      }
    }
  }
  return w;
}

/// 256^-1 mod q.
const int _inverseN = 8347681;

/// NTT^-1 (Algorithm 42), in place; returns [w].
Int32List _inverseNtt(Int32List w) {
  final zetas = _zetas;
  var m = _n;
  for (var len = 1; len < _n; len <<= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final minusZeta = _q - zetas[--m];
      for (var j = start; j < start + len; j++) {
        final a = w[j];
        final b = w[j + len];
        final sum = a + b;
        w[j] = sum >= _q ? sum - _q : sum;
        w[j + len] = (minusZeta * (a - b + _q)) % _q;
      }
    }
  }
  for (var j = 0; j < _n; j++) {
    w[j] = (w[j] * _inverseN) % _q;
  }
  return w;
}

/// Coefficient-wise product of two polynomials in the NTT domain.
Int32List _multiply(Int32List a, Int32List b) {
  final out = Int32List(_n);
  for (var j = 0; j < _n; j++) {
    out[j] = (a[j] * b[j]) % _q;
  }
  return out;
}

/// One row of a matrix-vector product in the NTT domain: Σ row[s] ∘ v[s].
Int32List _rowTimesVector(List<Int32List> row, List<Int32List> vector) {
  final out = Int32List(_n);
  for (var s = 0; s < row.length; s++) {
    final a = row[s];
    final b = vector[s];
    for (var j = 0; j < _n; j++) {
      out[j] = (out[j] + a[j] * b[j]) % _q;
    }
  }
  return out;
}

/// ‖w‖∞ with coefficients read as centred residues in [−(q−1)/2, (q−1)/2].
int _infinityNorm(Int32List w) {
  var norm = 0;
  for (var j = 0; j < _n; j++) {
    final x = w[j];
    final magnitude = x > _halfQ ? _q - x : x;
    if (magnitude > norm) norm = magnitude;
  }
  return norm;
}

/// HighBits (Algorithms 36–37): r1 of Decompose(r), in [0, 15].
int _highBits(int r) {
  var r0 = r % (2 * _gamma2);
  if (r0 > _gamma2) r0 -= 2 * _gamma2;
  if (r - r0 == _q - 1) return 0;
  return (r - r0) ~/ (2 * _gamma2);
}

/// LowBits (Algorithms 36 and 38): r0 of Decompose(r), in (−γ2, γ2].
int _lowBits(int r) {
  var r0 = r % (2 * _gamma2);
  if (r0 > _gamma2) r0 -= 2 * _gamma2;
  if (r - r0 == _q - 1) r0 -= 1;
  return r0;
}

/// UseHint (Algorithm 40): the high bits of r, corrected by the hint bit.
int _useHint(int hint, int r) {
  final r1 = _highBits(r);
  if (hint == 0) return r1;
  return _lowBits(r) > 0 ? (r1 + 1) & 15 : (r1 - 1) & 15;
}

// ---------------------------------------------------------------------------
// Sampling (FIPS 204, section 7.3).
// ---------------------------------------------------------------------------

/// ExpandA (Algorithm 32): the k×l matrix Â, already in the NTT domain.
List<List<Int32List>> _expandA(MlDsaParameterSet set, Uint8List rho) => [
      for (var r = 0; r < set.k; r++)
        [for (var s = 0; s < set.l; s++) _rejNttPoly(rho, s, r)],
    ];

/// RejNTTPoly (Algorithm 30): a uniform polynomial from
/// SHAKE128(ρ || s || r), 23 bits at a time with rejection of values ≥ q.
Int32List _rejNttPoly(Uint8List rho, int s, int r) {
  final xof = Shake.shake128()
    ..absorb(rho)
    ..absorb([s, r]);
  final out = Int32List(_n);
  // 3 bytes per candidate; one block is 168 bytes = 56 candidates.
  final block = Uint8List(xof.rate);
  var j = 0;
  while (j < _n) {
    xof.squeezeInto(block);
    for (var i = 0; i + 3 <= block.length && j < _n; i += 3) {
      final z = block[i] | (block[i + 1] << 8) | ((block[i + 2] & 0x7f) << 16);
      if (z < _q) out[j++] = z;
    }
  }
  return out;
}

/// RejBoundedPoly (Algorithm 31): a polynomial with coefficients in
/// [−η, η] from SHAKE256(ρ′ || counter), one half-byte at a time.
Int32List _rejBoundedPoly(int eta, Uint8List rhoPrime, int counter) {
  final xof = Shake.shake256()
    ..absorb(rhoPrime)
    ..absorb([counter & 0xff, counter >> 8]);
  final out = Int32List(_n);
  final block = Uint8List(xof.rate);
  var j = 0;
  while (j < _n) {
    xof.squeezeInto(block);
    for (var i = 0; i < block.length && j < _n; i++) {
      final low = _coeffFromHalfByte(eta, block[i] & 0x0f);
      final high = _coeffFromHalfByte(eta, block[i] >> 4);
      if (low != null) out[j++] = low < 0 ? low + _q : low;
      if (high != null && j < _n) out[j++] = high < 0 ? high + _q : high;
    }
  }
  return out;
}

/// CoeffFromHalfByte (Algorithm 15); `null` is the rejection ⊥.
int? _coeffFromHalfByte(int eta, int b) {
  if (eta == 2) return b < 15 ? 2 - (b % 5) : null;
  return b < 9 ? 4 - b : null;
}

/// One polynomial of ExpandMask (Algorithm 34): coefficients in
/// (−γ1, γ1] unpacked from SHAKE256(ρ″ || counter).
Int32List _expandMask(Uint8List rhoPrimePrime, int counter) {
  final v = _h([
    rhoPrimePrime,
    [counter & 0xff, counter >> 8],
  ], _zPolyBytes);
  final out = Int32List(_n);
  _unpackSigned(v, 0, _gamma1, _zBits, (1 << _zBits) - 1, out);
  return out;
}

/// SampleInBall (Algorithm 29): the challenge polynomial c with exactly τ
/// coefficients ±1, derived from the whole of c̃.
Int32List _sampleInBall(int tau, Uint8List cTilde) {
  final xof = Shake.shake256()..absorb(cTilde);
  // The first 8 output bytes are the 64 sign bits (τ ≤ 64 are used).
  final signs = xof.squeeze(8);
  final block = Uint8List(xof.rate);
  var position = block.length;
  final c = Int32List(_n);
  for (var i = _n - tau; i < _n; i++) {
    int j;
    do {
      if (position == block.length) {
        xof.squeezeInto(block);
        position = 0;
      }
      j = block[position++];
    } while (j > i);
    c[i] = c[j];
    final signIndex = i + tau - _n;
    final negative = (signs[signIndex >> 3] >> (signIndex & 7)) & 1 == 1;
    c[j] = negative ? _q - 1 : 1;
  }
  return c;
}

// ---------------------------------------------------------------------------
// Bit packing (FIPS 204, section 7.1). Bits are little-endian within each
// coefficient and across bytes; 256 coefficients always fill whole bytes.
// ---------------------------------------------------------------------------

/// SimpleBitPack: writes 256 values in [0, 2^bits) at [offset].
void _packSimple(Int32List values, int bits, Uint8List out, int offset) {
  var accumulator = 0;
  var pending = 0;
  var position = offset;
  for (var j = 0; j < _n; j++) {
    accumulator |= values[j] << pending;
    pending += bits;
    while (pending >= 8) {
      out[position++] = accumulator & 0xff;
      accumulator >>= 8;
      pending -= 8;
    }
  }
}

/// BitPack(w, a, b): writes `b − w_j` for the centred coefficients w_j.
void _packSigned(Int32List poly, int b, int bits, Uint8List out, int offset) {
  var accumulator = 0;
  var pending = 0;
  var position = offset;
  for (var j = 0; j < _n; j++) {
    final x = poly[j];
    accumulator |= (b - (x > _halfQ ? x - _q : x)) << pending;
    pending += bits;
    while (pending >= 8) {
      out[position++] = accumulator & 0xff;
      accumulator >>= 8;
      pending -= 8;
    }
  }
}

/// SimpleBitUnpack: reads 256 values of [bits] bits each from [offset].
void _unpackSimple(Uint8List input, int offset, int bits, Int32List out) {
  final mask = (1 << bits) - 1;
  var accumulator = 0;
  var available = 0;
  var position = offset;
  for (var j = 0; j < _n; j++) {
    while (available < bits) {
      accumulator |= input[position++] << available;
      available += 8;
    }
    out[j] = accumulator & mask;
    accumulator >>= bits;
    available -= bits;
  }
}

/// BitUnpack(v, a, b): reads 256 coefficients `b − value` (stored mod q).
///
/// Returns `false` when a packed value exceeds [maxValue] = a + b, which
/// can only happen when 2^bits − 1 is larger than a + b (the η encodings).
bool _unpackSigned(
  Uint8List input,
  int offset,
  int b,
  int bits,
  int maxValue,
  Int32List out,
) {
  final mask = (1 << bits) - 1;
  var accumulator = 0;
  var available = 0;
  var position = offset;
  var valid = true;
  for (var j = 0; j < _n; j++) {
    while (available < bits) {
      accumulator |= input[position++] << available;
      available += 8;
    }
    final value = accumulator & mask;
    accumulator >>= bits;
    available -= bits;
    if (value > maxValue) valid = false;
    final coefficient = b - value;
    out[j] = coefficient < 0 ? coefficient + _q : coefficient;
  }
  return valid;
}

/// HintBitUnpack (Algorithm 21): decodes the ω + k hint bytes at [offset]
/// into one 0/1 list per polynomial, or `null` (⊥) when the encoding is
/// not canonical: a per-polynomial end index that decreases or exceeds ω,
/// positions that are not strictly increasing within a polynomial, or
/// non-zero padding after the last position.
List<Uint8List>? _hintBitUnpack(
    MlDsaParameterSet set, Uint8List signature, int offset) {
  final omega = set.omega;
  final hint = List<Uint8List>.generate(set.k, (_) => Uint8List(_n));
  var index = 0;
  for (var i = 0; i < set.k; i++) {
    final end = signature[offset + omega + i];
    if (end < index || end > omega) return null;
    final first = index;
    while (index < end) {
      if (index > first &&
          signature[offset + index - 1] >= signature[offset + index]) {
        return null;
      }
      hint[i][signature[offset + index]] = 1;
      index++;
    }
  }
  for (var i = index; i < omega; i++) {
    if (signature[offset + i] != 0) return null;
  }
  return hint;
}

/// FIPS 204's `H(parts[0] || parts[1] || …, length)`: SHAKE256 with
/// [length] bytes of output.
Uint8List _h(List<List<int>> parts, int length) {
  final xof = Shake.shake256();
  for (final part in parts) {
    xof.absorb(part);
  }
  return xof.squeeze(length);
}

/// Whether two byte strings are equal (lengths included).
bool _bytesEqual(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var difference = 0;
  for (var i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }
  return difference == 0;
}
