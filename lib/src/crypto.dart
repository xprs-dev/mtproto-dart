// The cryptography MTProto needs: SHA, AES-256-IGE, RSA with Telegram's
// RSA_PAD, factoring pq and big-number helpers. Written from the spec
// (core.telegram.org/mtproto/auth_key, /mtproto/description).
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as c;
import 'package:pointycastle/export.dart' show AESEngine, KeyParameter;

final Random _rnd = Random.secure();

Uint8List randomBytes(int n) {
  final b = Uint8List(n);
  for (var i = 0; i < n; i++) {
    b[i] = _rnd.nextInt(256);
  }
  return b;
}

Uint8List sha1(List<int> data) =>
    Uint8List.fromList(c.sha1.convert(data).bytes);
Uint8List sha256(List<int> data) =>
    Uint8List.fromList(c.sha256.convert(data).bytes);

Uint8List concat(List<List<int>> parts) {
  final b = BytesBuilder(copy: false);
  for (final p in parts) {
    b.add(p);
  }
  return b.toBytes();
}

/// Big-endian unsigned bytes to a BigInt.
BigInt bigOf(List<int> bytes) {
  var r = BigInt.zero;
  for (final x in bytes) {
    r = (r << 8) | BigInt.from(x);
  }
  return r;
}

/// A BigInt as big-endian bytes, left-padded to [len] when given.
Uint8List bytesOf(BigInt v, [int? len]) {
  final out = <int>[];
  var x = v;
  final ff = BigInt.from(0xff);
  while (x > BigInt.zero) {
    out.add((x & ff).toInt());
    x = x >> 8;
  }
  while (len != null && out.length < len) {
    out.add(0);
  }
  return Uint8List.fromList(out.reversed.toList());
}

/// AES-256 in Telegram's IGE mode. [data] must be a multiple of 16 bytes;
/// [iv] is 32 bytes.
Uint8List aesIge(Uint8List data, Uint8List key, Uint8List iv,
    {required bool encrypt}) {
  if (data.length % 16 != 0) {
    throw ArgumentError('IGE data must be a multiple of 16 bytes');
  }
  final aes = AESEngine()..init(encrypt, KeyParameter(key));
  final out = Uint8List(data.length);
  // Encrypt: c_i = E(p_i ^ c_{i-1}) ^ p_{i-1}, with iv = c_{-1} | p_{-1}.
  // Decrypt: p_i = D(c_i ^ p_{i-1}) ^ c_{i-1}: the two halves swap roles.
  var x = Uint8List.fromList(iv.sublist(encrypt ? 0 : 16, encrypt ? 16 : 32));
  var y = Uint8List.fromList(iv.sublist(encrypt ? 16 : 0, encrypt ? 32 : 16));
  final blk = Uint8List(16);
  final res = Uint8List(16);
  for (var o = 0; o < data.length; o += 16) {
    for (var i = 0; i < 16; i++) {
      blk[i] = data[o + i] ^ x[i];
    }
    aes.processBlock(blk, 0, res, 0);
    for (var i = 0; i < 16; i++) {
      out[o + i] = res[i] ^ y[i];
    }
    x = Uint8List.sublistView(out, o, o + 16);
    y = Uint8List.sublistView(data, o, o + 16);
  }
  return out;
}

/// Splits pq (a product of two primes, below 2^64) into (p, q), p < q.
/// Pollard's rho, Brent's variant.
(BigInt, BigInt) factorPq(BigInt pq) {
  final one = BigInt.one;
  if (pq.isEven) return (BigInt.two, pq ~/ BigInt.two);
  for (var seed = 1;; seed++) {
    final cst = BigInt.from(seed);
    var y = BigInt.from(_rnd.nextInt(1 << 30)) % pq;
    const m = 128;
    var g = one, q = one;
    var r = 1;
    var x = y, ys = y;
    while (g == one) {
      x = y;
      for (var i = 0; i < r; i++) {
        y = (y * y + cst) % pq;
      }
      var k = 0;
      while (k < r && g == one) {
        ys = y;
        for (var i = 0; i < min(m, r - k); i++) {
          y = (y * y + cst) % pq;
          q = (q * (x - y).abs()) % pq;
        }
        g = q.gcd(pq);
        k += m;
      }
      r *= 2;
    }
    if (g == pq) {
      do {
        ys = (ys * ys + cst) % pq;
        g = (x - ys).abs().gcd(pq);
      } while (g == one);
    }
    if (g != pq) {
      final other = pq ~/ g;
      return g < other ? (g, other) : (other, g);
    }
  }
}

/// RSA_PAD (auth key creation, step 4.1): encrypts up to 144 bytes of
/// [data] for the server's key (n, e). Returns 256 bytes.
Uint8List rsaPad(Uint8List data, BigInt n, BigInt e) {
  if (data.length > 144) throw ArgumentError('RSA_PAD data over 144 bytes');
  final withPadding = concat([data, randomBytes(192 - data.length)]);
  final reversed = Uint8List.fromList(withPadding.reversed.toList());
  while (true) {
    final tempKey = randomBytes(32);
    final withHash =
        concat([reversed, sha256(concat([tempKey, withPadding]))]);
    final aesEncrypted =
        aesIge(withHash, tempKey, Uint8List(32), encrypt: true);
    final h = sha256(aesEncrypted);
    final xored = Uint8List(32);
    for (var i = 0; i < 32; i++) {
      xored[i] = tempKey[i] ^ h[i];
    }
    final v = bigOf(concat([xored, aesEncrypted]));
    if (v >= n) continue;
    return bytesOf(v.modPow(e, n), 256);
  }
}
