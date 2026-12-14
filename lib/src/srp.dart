// The two-step password, checked without sending it: Telegram's SRP-2048
// (core.telegram.org/api/srp). The PBKDF2 inside costs about a second of CPU
// on a phone: the caller runs [srpAnswer] off the UI isolate.
import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart'
    show HMac, KeyDerivator, PBKDF2KeyDerivator, Pbkdf2Parameters, SHA512Digest;

import 'crypto.dart';

/// The server's half (account.password and its algo).
class SrpInput {
  SrpInput({
    required this.salt1,
    required this.salt2,
    required this.g,
    required this.p,
    required this.srpB,
    required this.srpId,
  });
  final Uint8List salt1, salt2, p, srpB;
  final int g;
  final int srpId;
}

/// inputCheckPasswordSRP's A and M1.
class SrpAnswer {
  SrpAnswer(this.srpId, this.a, this.m1);
  final int srpId;
  final Uint8List a, m1;
}

Uint8List _sh(List<int> data, List<int> salt) =>
    sha256(concat([salt, data, salt]));

Uint8List _pbkdf2(Uint8List password, Uint8List salt) {
  final KeyDerivator d = PBKDF2KeyDerivator(HMac(SHA512Digest(), 128))
    ..init(Pbkdf2Parameters(salt, 100000, 64));
  return d.process(password);
}

/// [random] is the secret a (256 bytes); fixed only in tests.
SrpAnswer srpAnswer(String password, SrpInput i, {Uint8List? random}) {
  final p = bigOf(i.p);
  final g = BigInt.from(i.g);
  final gBytes = bytesOf(g, 256);
  final pBytes = bytesOf(p, 256);
  final gB = bigOf(i.srpB);
  if (gB <= BigInt.zero || gB >= p) throw ArgumentError('srp_B out of range');
  final gBBytes = bytesOf(gB, 256);

  final ph1 = _sh(_sh(utf8.encode(password), i.salt1), i.salt2);
  final x = bigOf(_sh(_pbkdf2(ph1, i.salt1), i.salt2));
  final k = bigOf(sha256(concat([pBytes, gBytes])));

  final a = bigOf(random ?? randomBytes(256));
  final gA = g.modPow(a, p);
  final gABytes = bytesOf(gA, 256);
  final u = bigOf(sha256(concat([gABytes, gBBytes])));
  if (u == BigInt.zero) throw ArgumentError('u is zero');

  final v = g.modPow(x, p);
  final kv = (k * v) % p;
  var t = (gB - kv) % p;
  if (t < BigInt.zero) t += p;
  final sA = t.modPow(a + u * x, p);
  final kA = sha256(bytesOf(sA, 256));

  final hp = sha256(pBytes), hg = sha256(gBytes);
  final xorPg = Uint8List(32);
  for (var j = 0; j < 32; j++) {
    xorPg[j] = hp[j] ^ hg[j];
  }
  final m1 = sha256(concat([
    xorPg, sha256(i.salt1), sha256(i.salt2), gABytes, gBBytes, kA,
  ]));
  return SrpAnswer(i.srpId, gABytes, m1);
}
