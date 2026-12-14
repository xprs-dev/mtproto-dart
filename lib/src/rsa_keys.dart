// Telegram's RSA public keys, used once per session key to encrypt the
// client's half of the key exchange (core.telegram.org/mtproto/auth_key).
// Public values: the production key and the test servers' key.
import 'crypto.dart';
import 'wire.dart';

class RsaKey {
  RsaKey(String nHex)
      : n = BigInt.parse(nHex, radix: 16),
        e = BigInt.from(65537);
  final BigInt n;
  final BigInt e;

  /// The lower 64 bits of SHA1(rsa_public_key n:bytes e:bytes), as the
  /// server names the key in resPQ.
  late final int fingerprint = () {
    final h = sha1(concat([tlBytesField(bytesOf(n)), tlBytesField(bytesOf(e))]));
    return rd64(h, 12);
  }();
}

final List<RsaKey> telegramRsaKeys = [
  // production
  RsaKey('e8bb3305c0b52c6cf2afdf7637313489e63e05268e5badb601af417786472e5f'
      '93b85438968e20e6729a301c0afc121bf7151f834436f7fda680847a66bf64ac'
      'cec78ee21c0b316f0edafe2f41908da7bd1f4a5107638eeb67040ace472a14f9'
      '0d9f7c2b7def99688ba3073adb5750bb02964902a359fe745d8170e36876d4fd'
      '8a5d41b2a76cbff9a13267eb9580b2d06d10357448d20d9da2191cb5d8c93982'
      '961cdfdeda629e37f1fb09a0722027696032fe61ed663db7a37f6f263d370f69'
      'db53a0dc0a1748bdaaff6209d5645485e6e001d1953255757e4b8e42813347b1'
      '1da6ab500fd0ace7e6dfa3736199ccaf9397ed0745a427dcfa6cd67bcb1acff3'),
  // test servers
  RsaKey('c8c11d635691fac091dd9489aedced2932aa8a0bcefef05fa800892d9b52ed03'
      '200865c9e97211cb2ee6c7ae96d3fb0e15aeffd66019b44a08a240cfdd2868a8'
      '5e1f54d6fa5deaa041f6941ddf302690d61dc476385c2fa655142353cb4e4b59'
      'f6e5b6584db76fe8b1370263246c010c93d011014113ebdf987d093f9d37c2be'
      '48352d69a1683f8f6e6c2167983c761e3ab169fde5daaa12123fa1beab621e4d'
      'a5935e9c198f82f35eae583a99386d8110ea6bd1abb0f568759f62694419ea5f'
      '69847c43462abef858b4cb5edc84e7b9226cd7bd7e183aa974a712c079dde85b'
      '9dc063b8a5c08e8f859c0ee5dcd824c7807f20153361a7f63cfd2a433a1be7f5'),
];

RsaKey? rsaKeyFor(List<int> fingerprints) {
  for (final k in telegramRsaKeys) {
    if (fingerprints.contains(k.fingerprint)) return k;
  }
  return null;
}
