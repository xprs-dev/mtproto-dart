import 'dart:typed_data';

import 'package:mtproto/mtproto.dart';
import 'package:mtproto/src/crypto.dart';
import 'package:test/test.dart';

void main() {
  test('a body opens when its msg_key checks, and is refused when not', () {
    final key = Uint8List.fromList(List.generate(32, (i) => i * 7));
    final iv = Uint8List.fromList(List.generate(32, (i) => 255 - i));
    final checkKey = Uint8List.fromList(List.generate(32, (i) => i + 100));
    final plain = Uint8List.fromList(List.generate(4096, (i) => i * 13));
    final cipher = aesIge(plain, key, iv, encrypt: true);
    final msgKey = Uint8List.fromList(
        sha256(concat([checkKey, plain])).sublist(8, 24));
    expect(MtSession.openBody(cipher, key, iv, checkKey, msgKey), plain);
    final wrong = Uint8List.fromList(msgKey)..[0] ^= 1;
    expect(MtSession.openBody(cipher, key, iv, checkKey, wrong), isNull);
  });
}
