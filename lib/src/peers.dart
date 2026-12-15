// Who is who: users, groups and channels as Telegram described them, with
// the access hashes needed to address them again. Learned from every answer
// and update; persisted by the owner (toJson / loadJson).
import 'package:t/t.dart' as t;

enum PeerKind { user, chat, channel }

class TgPeer {
  TgPeer(this.kind, this.id, this.accessHash, this.title,
      {this.username,
      this.phone,
      this.isGroup = false,
      this.isSelf = false,
      this.isContact = false,
      this.isBot = false,
      this.isForum = false,
      this.photoId,
      this.photoDc});
  final PeerKind kind;
  final int id;
  int accessHash;
  String title;
  String? username, phone;

  /// A basic chat or a megagroup (people talk); false for a broadcast
  /// channel and for a user.
  bool isGroup;
  bool isSelf, isContact, isBot;

  /// A group whose talk is split into topics (a forum supergroup).
  bool isForum;

  /// The small profile photo, when there is one: its id and data centre.
  int? photoId, photoDc;

  /// One key for any peer: `u<id>`, `c<id>`, `ch<id>`.
  String get key => '${switch (kind) {
        PeerKind.user => 'u',
        PeerKind.chat => 'c',
        PeerKind.channel => 'ch'
      }}$id';

  t.InputPeerBase get input => switch (kind) {
        PeerKind.user => isSelf
            ? t.InputPeerSelf()
            : t.InputPeerUser(userId: id, accessHash: accessHash),
        PeerKind.chat => t.InputPeerChat(chatId: id),
        PeerKind.channel =>
          t.InputPeerChannel(channelId: id, accessHash: accessHash),
      };

  Map<String, Object?> toJson() => {
        'k': kind.index,
        'id': id,
        'h': accessHash,
        't': title,
        if (username != null) 'u': username,
        if (phone != null) 'p': phone,
        if (isGroup) 'g': true,
        if (isSelf) 's': true,
        if (isContact) 'c': true,
        if (isBot) 'b': true,
        if (isForum) 'f': true,
        if (photoId != null) 'ph': photoId,
        if (photoDc != null) 'pd': photoDc,
      };

  static TgPeer fromJson(Map m) => TgPeer(PeerKind.values[m['k'] as int],
      m['id'] as int, m['h'] as int, m['t'] as String,
      username: m['u'] as String?,
      phone: m['p'] as String?,
      isGroup: m['g'] == true,
      isSelf: m['s'] == true,
      isContact: m['c'] == true,
      isBot: m['b'] == true,
      isForum: m['f'] == true,
      photoId: m['ph'] as int?,
      photoDc: m['pd'] as int?);
}

class PeerCache {
  final Map<String, TgPeer> _byKey = {};

  /// Bumped whenever something new or changed was learned.
  int revision = 0;

  TgPeer? operator [](String key) => _byKey[key];
  Iterable<TgPeer> get all => _byKey.values;

  /// The key of a message's peer (PeerUser / PeerChat / PeerChannel).
  static String keyOf(t.PeerBase? p) => switch (p) {
        t.PeerUser(:final userId) => 'u$userId',
        t.PeerChat(:final chatId) => 'c$chatId',
        t.PeerChannel(:final channelId) => 'ch$channelId',
        _ => '',
      };

  /// Learns from the users and chats lists any answer carries. A "min"
  /// object (no usable access hash) never overwrites a full one.
  void learn(List<Object?> users, List<Object?> chats) {
    var changed = false;
    for (final u in users) {
      if (u is! t.User) continue;
      final old = _byKey['u${u.id}'];
      if (u.min && old != null) continue;
      final name =
          [u.firstName, u.lastName].whereType<String>().join(' ').trim();
      final photo = u.photo;
      final p = TgPeer(PeerKind.user, u.id, u.accessHash ?? old?.accessHash ?? 0,
          name.isEmpty ? (u.username ?? '${u.id}') : name,
          username: u.username,
          phone: u.phone,
          isSelf: u.self,
          isContact: u.contact,
          isBot: u.bot,
          photoId: photo is t.UserProfilePhoto ? photo.photoId : null,
          photoDc: photo is t.UserProfilePhoto ? photo.dcId : null);
      if (old == null || _differs(old, p)) changed = true;
      _byKey[p.key] = p;
    }
    for (final c in chats) {
      TgPeer? p;
      if (c is t.Chat) {
        final photo = c.photo;
        p = TgPeer(PeerKind.chat, c.id, 0, c.title,
            isGroup: true,
            photoId: photo is t.ChatPhoto ? photo.photoId : null,
            photoDc: photo is t.ChatPhoto ? photo.dcId : null);
      } else if (c is t.Channel) {
        final old = _byKey['ch${c.id}'];
        if (c.min && old != null) continue;
        final photo = c.photo;
        p = TgPeer(PeerKind.channel, c.id, c.accessHash ?? old?.accessHash ?? 0,
            c.title,
            username: c.username,
            isGroup: c.megagroup,
            isForum: c.forum,
            photoId: photo is t.ChatPhoto ? photo.photoId : null,
            photoDc: photo is t.ChatPhoto ? photo.dcId : null);
      }
      if (p == null) continue;
      final old = _byKey[p.key];
      if (old == null || _differs(old, p)) changed = true;
      _byKey[p.key] = p;
    }
    if (changed) revision++;
  }

  static bool _differs(TgPeer a, TgPeer b) =>
      a.title != b.title ||
      a.accessHash != b.accessHash ||
      a.photoId != b.photoId ||
      a.isContact != b.isContact ||
      a.isForum != b.isForum ||
      a.username != b.username;

  List<Map<String, Object?>> toJson() => [for (final p in all) p.toJson()];

  void loadJson(List<Object?> list) {
    for (final m in list) {
      final p = TgPeer.fromJson(m as Map);
      _byKey[p.key] = p;
    }
    revision++;
  }
}
