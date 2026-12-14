import 'dart:typed_data';

import 'package:mtproto/src/crypto.dart';
import 'package:mtproto/src/rsa_keys.dart';
import 'package:mtproto/src/transport.dart';
import 'package:test/test.dart';

void main() {
  test('pq from the spec\'s worked example', () {
    final (p, q) = factorPq(BigInt.parse('17ED48941A08F981', radix: 16));
    expect(p, BigInt.parse('494C553B', radix: 16));
    expect(q, BigInt.parse('53911073', radix: 16));
  });

  test('RSA key fingerprints are the ones Telegram names', () {
    // 0xD09D1D85DE64FD85 and 0xB25898DF208D2603 as signed 64-bit numbers
    expect(telegramRsaKeys[0].fingerprint, -3414540481677951611);
    expect(telegramRsaKeys[1].fingerprint, -5595554452916591101);
  });

  test('AES-256-IGE goes both ways and chains blocks', () {
    final key = randomBytes(32), iv = randomBytes(32);
    final plain = Uint8List(64); // equal blocks must not encrypt equally
    final enc = aesIge(plain, key, iv, encrypt: true);
    expect(enc.sublist(0, 16), isNot(enc.sublist(16, 32)));
    expect(aesIge(enc, key, iv, encrypt: false), plain);
  });

  test('big numbers round-trip with padding', () {
    final v = BigInt.parse('0102030405', radix: 16);
    expect(bytesOf(v, 8), [0, 0, 0, 1, 2, 3, 4, 5]);
    expect(bigOf(bytesOf(v, 8)), v);
  });

  test('intermediate framing splits and joins packets', () {
    final f = IntermediateFramer();
    final a = IntermediateFramer.frame(Uint8List.fromList([1, 2, 3, 4, 5, 6, 7, 8]));
    final b = IntermediateFramer.frame(Uint8List.fromList([9, 9, 9, 9]));
    final all = [...a, ...b];
    expect(f.feed(all.sublist(0, 5)), isEmpty);
    final got = f.feed(all.sublist(5));
    expect(got.length, 2);
    expect(got[0], [1, 2, 3, 4, 5, 6, 7, 8]);
    expect(got[1], [9, 9, 9, 9]);
  });
}
