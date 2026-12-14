// Creating a session key with a data centre: the Diffie-Hellman exchange of
// core.telegram.org/mtproto/auth_key, with every check the spec asks for.
import 'dart:async';
import 'dart:typed_data';

import 'package:t/t.dart' as t;

import 'crypto.dart';
import 'rsa_keys.dart';
import 'transport.dart';
import 'wire.dart';

/// A session key with one data centre. [key] is secret and stays on the
/// device.
class AuthKey {
  AuthKey(this.key, this.salt, this.timeOffset);
  final Uint8List key; // 256 bytes
  int salt; // the first server salt
  int timeOffset; // server time minus ours, in seconds

  /// The low 64 bits of SHA1(key): names the key in every packet.
  late final int id = rd64(sha1(key), 12);
}

class AuthKeyError implements Exception {
  AuthKeyError(this.why);
  final String why;
  @override
  String toString() => 'AuthKeyError: $why';
}

// The 2048-bit safe prime Telegram uses (spec, "DH key exchange complete").
final BigInt _knownPrime = BigInt.parse(
    'c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f'
    '48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c37'
    '20fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f64'
    '2477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4'
    'a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754'
    'fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4'
    'e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f'
    '0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b',
    radix: 16);

/// Runs the exchange over [tr]. [dc] is the data centre's number, as
/// p_q_inner_data_dc names it (10000 + n on the test servers).
Future<AuthKey> createAuthKey(MtTransport tr, int dc,
    {Duration timeout = const Duration(seconds: 20)}) async {
  final inbox = StreamIterator(tr.packets.timeout(timeout));
  var lastId = 0;
  int msgId() {
    final now = DateTime.now().microsecondsSinceEpoch;
    var id = ((now ~/ 1000000) << 32) | (((now % 1000000) << 32) ~/ 1000000);
    id &= ~3;
    if (id <= lastId) id = lastId + 4;
    return lastId = id;
  }

  Future<t.TlObject> ask(t.TlObject req) async {
    final body = tlBytes(req);
    tr.send(concat([le64(0), le64(msgId()), le32(body.length), body]));
    if (!await inbox.moveNext()) throw AuthKeyError('connection closed');
    final p = inbox.current;
    if (rd64(p, 0) != 0) throw AuthKeyError('encrypted packet during exchange');
    final len = rd32(p, 16);
    return tlRead(Uint8List.sublistView(p, 20, 20 + len));
  }

  try {
    // 1. req_pq_multi -> resPQ
    final nonce = t.Int128.random();
    final res = await ask(t.ReqPqMulti(nonce: nonce));
    if (res is! t.ResPQ || !_eq(res.nonce.data, nonce.data)) {
      throw AuthKeyError('bad resPQ');
    }
    final rsa = rsaKeyFor(res.serverPublicKeyFingerprints) ??
        (throw AuthKeyError('no known RSA key in '
            '${res.serverPublicKeyFingerprints}'));

    // 2. pq into p, q; our half under the server's RSA key
    final (p, q) = factorPq(bigOf(res.pq));
    final newNonce = t.Int256.random();
    final inner = tlBytes(t.PQInnerDataDc(
        pq: res.pq,
        p: bytesOf(p),
        q: bytesOf(q),
        nonce: nonce,
        serverNonce: res.serverNonce,
        newNonce: newNonce,
        dc: dc));
    final dhRes = await ask(t.ReqDHParams(
        nonce: nonce,
        serverNonce: res.serverNonce,
        p: bytesOf(p),
        q: bytesOf(q),
        publicKeyFingerprint: rsa.fingerprint,
        encryptedData: rsaPad(inner, rsa.n, rsa.e)));
    if (dhRes is! t.ServerDHParamsOk ||
        !_eq(dhRes.nonce.data, nonce.data) ||
        !_eq(dhRes.serverNonce.data, res.serverNonce.data)) {
      throw AuthKeyError('server_DH_params failed');
    }

    // 3. the server's half, under a key both sides derive from the nonces
    final nn = newNonce.data, sn = res.serverNonce.data;
    final h1 = sha1(concat([nn, sn])), h2 = sha1(concat([sn, nn]));
    final h3 = sha1(concat([nn, nn]));
    final tmpKey = concat([h1, h2.sublist(0, 12)]);
    final tmpIv = concat([h2.sublist(12, 20), h3, nn.sublist(0, 4)]);
    final answer =
        aesIge(dhRes.encryptedAnswer, tmpKey, tmpIv, encrypt: false);
    final dhInner =
        t.BinaryReader(Uint8List.sublistView(answer, 20)).readObject();
    if (dhInner is! t.ServerDHInnerData) throw AuthKeyError('bad DH inner');
    final innerLen = tlBytes(dhInner).length;
    if (!_eq(sha1(answer.sublist(20, 20 + innerLen)), answer.sublist(0, 20))) {
      throw AuthKeyError('DH answer hash mismatch');
    }

    final prime = bigOf(dhInner.dhPrime);
    final g = BigInt.from(dhInner.g);
    final gA = bigOf(dhInner.gA);
    if (prime != _knownPrime) throw AuthKeyError('unknown DH prime');
    if (dhInner.g < 2 || dhInner.g > 7) throw AuthKeyError('bad g');
    _checkRange(gA, prime, 'g_a');
    final timeOffset = dhInner.serverTime.millisecondsSinceEpoch ~/ 1000 -
        DateTime.now().millisecondsSinceEpoch ~/ 1000;

    // 4. our half: g_b; the key is g_a^b
    for (var retry = 0; retry < 5; retry++) {
      final b = bigOf(randomBytes(256));
      final gB = g.modPow(b, prime);
      _checkRange(gB, prime, 'g_b');
      final client = tlBytes(t.ClientDHInnerData(
          nonce: nonce,
          serverNonce: res.serverNonce,
          retryId: retry,
          gB: bytesOf(gB)));
      var withHash = concat([sha1(client), client]);
      final pad = (16 - withHash.length % 16) % 16;
      withHash = concat([withHash, randomBytes(pad)]);
      final gen = await ask(t.SetClientDHParams(
          nonce: nonce,
          serverNonce: res.serverNonce,
          encryptedData: aesIge(withHash, tmpKey, tmpIv, encrypt: true)));

      final key = bytesOf(gA.modPow(b, prime), 256);
      final aux = sha1(key).sublist(0, 8);
      Uint8List nonceHash(int n) =>
          sha1(concat([nn, [n], aux])).sublist(4, 20);
      if (gen is t.DhGenOk) {
        if (!_eq(gen.newNonceHash1.data, nonceHash(1))) {
          throw AuthKeyError('new_nonce_hash1 mismatch');
        }
        final saltBytes = Uint8List(8);
        for (var i = 0; i < 8; i++) {
          saltBytes[i] = nn[i] ^ sn[i];
        }
        return AuthKey(key, rd64(saltBytes, 0), timeOffset);
      }
      if (gen is t.DhGenRetry) continue;
      throw AuthKeyError('dh_gen_fail');
    }
    throw AuthKeyError('too many dh_gen_retry');
  } finally {
    await inbox.cancel();
  }
}

void _checkRange(BigInt v, BigInt prime, String what) {
  final lo = BigInt.one << (2048 - 64);
  if (v <= BigInt.one || v >= prime - BigInt.one || v < lo || v > prime - lo) {
    throw AuthKeyError('$what out of range');
  }
}

bool _eq(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
