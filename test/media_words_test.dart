// What a message's media is called, and the media that is not a file said
// in words (TgAccount.mediaKind, mediaWords).
import 'package:mtproto/mtproto.dart';
import 'package:t/t.dart' as t;
import 'package:test/test.dart';

void main() {
  test('a link preview is a webpage, with nothing to add', () {
    const m = t.MessageMediaWebPage(
        forceLargeMedia: false,
        forceSmallMedia: false,
        manual: false,
        safe: false,
        webpage: t.WebPageEmpty(id: 1));
    expect(TgAccount.mediaKind(m), 'webpage');
    expect(TgAccount.mediaWords(m), '');
  });

  test('a place, a contact and a die are said in words', () {
    const geo = t.MessageMediaGeo(
        geo: t.GeoPoint(long: -9.1393, lat: 38.7223, accessHash: 0));
    expect(TgAccount.mediaKind(geo), 'geo');
    expect(TgAccount.mediaWords(geo), '38.72230,-9.13930');
    const who = t.MessageMediaContact(
        phoneNumber: '+351 210 000 000',
        firstName: 'Ana',
        lastName: 'Silva',
        vcard: '',
        userId: 0);
    expect(TgAccount.mediaKind(who), 'contact');
    expect(TgAccount.mediaWords(who), 'Ana Silva, +351 210 000 000');
    const die = t.MessageMediaDice(value: 4, emoticon: '🎲');
    expect(TgAccount.mediaKind(die), 'dice');
    expect(TgAccount.mediaWords(die), '🎲 4');
  });

  test('no media is no kind', () {
    expect(TgAccount.mediaKind(null), isNull);
    expect(TgAccount.mediaKind(const t.MessageMediaEmpty()), isNull);
  });

  test('a link preview says its title and summary, a site name for no title',
      () {
    t.MessageMediaWebPage of(t.WebPageBase w) => t.MessageMediaWebPage(
        forceLargeMedia: false,
        forceSmallMedia: false,
        manual: false,
        safe: false,
        webpage: w);
    final post = of(const t.WebPage(
        hasLargeMedia: false,
        videoCoverPhoto: false,
        id: 1,
        url: 'https://x.com/someone/status/1',
        displayUrl: 'x.com/someone/status/1',
        hash: 0,
        siteName: 'X (formerly Twitter)',
        title: ' Someone (@someone) on X ',
        description: 'The words of the post.'));
    expect(TgAccount.pageWords(post),
        (title: 'Someone (@someone) on X', summary: 'The words of the post.'));
    final bare = of(const t.WebPage(
        hasLargeMedia: false,
        videoCoverPhoto: false,
        id: 2,
        url: 'https://example.org/',
        displayUrl: 'example.org',
        hash: 0,
        siteName: 'Example'));
    expect(TgAccount.pageWords(bare), (title: 'Example', summary: ''));
    // Not ready yet, and not a preview at all: nothing.
    expect(TgAccount.pageWords(of(const t.WebPageEmpty(id: 3))),
        (title: '', summary: ''));
    expect(TgAccount.pageWords(null), (title: '', summary: ''));
  });
}
