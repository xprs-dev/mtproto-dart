// A logged-in Telegram account: who is who, the contact and chat lists,
// sending, profile photos, and every new message as one plain event. The
// owner persists [state] (session keys, update position, peers) where it
// keeps secrets; nothing here touches a disk.
import 'dart:async';
import 'dart:typed_data';

import 'package:t/t.dart' as t;

import 'auth_key.dart';
import 'client.dart';
import 'crypto.dart';
import 'peers.dart';
import 'session.dart';
import 'updates.dart';
import 'wire.dart';

/// One message, as XPRS needs it.
/// One topic of a group split into topics.
class TgTopic {
  const TgTopic(this.id, this.title, this.color, this.emojiId);

  /// The id of the message that opened it; 1 is the General topic.
  final int id;
  final String title;

  /// Its colour as 0xRRGGBB, drawn when it has no [emojiId].
  final int color;

  /// The custom emoji it wears as its icon, if one was chosen.
  final int? emojiId;
}

class TgMessage {
  TgMessage({
    required this.chat,
    required this.from,
    required this.id,
    required this.date,
    required this.text,
    required this.out,
    this.replyTo,
    this.topic,
    this.media,
  });

  /// The conversation: `u<id>` (a direct chat, Saved Messages when it is us),
  /// `c<id>` or `ch<id>` (a group or channel).
  final String chat;

  /// Who wrote: `u<id>`, or the chat itself for a channel post.
  final String from;
  final int id;
  final DateTime date;
  final String text;
  final bool out;
  final int? replyTo;

  /// In a group split into topics: the topic's id (the id of the message
  /// that opened it); null in the General topic and everywhere else.
  final int? topic;

  /// 'photo', 'document', ... when the message carries media.
  final String? media;
}

class TgAccount {
  TgAccount(this.c, {Map<String, Object?>? state}) {
    final s = state ?? const {};
    final home = s['home'];
    if (home is Map && s['dc'] is int) {
      c.dc = s['dc'] as int;
      c.keys[c.dc] = AuthKey(_unhex(home['key'] as String), home['salt'] as int, 0);
    }
    final ps = s['peers'];
    if (ps is List) peers.loadJson(ps);
    final dcKeys = s['dcKeys'];
    if (dcKeys is Map) {
      for (final e in dcKeys.entries) {
        final v = e.value as Map;
        _dcKeys[int.parse('${e.key}')] =
            AuthKey(_unhex(v['key'] as String), v['salt'] as int, 0);
      }
    }
    _keeper = UpdateKeeper(c.call,
        state: UpdatesStateValue.fromJson(s['upd'] as Map?),
        onState: (_) => _changed());
    _keeper.peers.listen((p) => peers.learn(p.$1, p.$2));
    _keeper.updates.listen(_onUpdate);
    c.updates.listen(_keeper.feed);
    c.onReconnected = _keeper.catchUp;
  }

  final TgClient c;
  final PeerCache peers = PeerCache();
  late final UpdateKeeper _keeper;
  final _messages = StreamController<TgMessage>.broadcast();
  final Map<int, AuthKey> _dcKeys = {};
  final Map<int, TgClient> _media = {};
  final Set<String> _sentHere = {};
  int? selfId;

  /// Called when [state] changed and should be saved.
  void Function()? onStateChanged;

  /// Every new message, in order, from the push and from catching up.
  Stream<TgMessage> get messages => _messages.stream;

  /// What to save: session keys (secret), update position, peers.
  Map<String, Object?> get state => {
        'dc': c.dc,
        if (c.keys[c.dc] case final k?)
          'home': {'key': _hex(k.key), 'salt': k.salt},
        'upd': _keeper.state?.toJson(),
        'peers': peers.toJson(),
        'dcKeys': {
          for (final e in _dcKeys.entries)
            '${e.key}': {'key': _hex(e.value.key), 'salt': e.value.salt}
        },
      };

  void _changed() => onStateChanged?.call();

  /// Who we are; also learns our own peer.
  Future<t.User> me() async {
    final r = await c.call(t.UsersGetUsers(id: [t.InputUserSelf()]));
    final u = (r as t.Vector).items.first as t.User;
    peers.learn([u], const []);
    selfId = u.id;
    return u;
  }

  /// Starts live updates: catch up from the saved position, then the push.
  Future<void> start() async {
    await me();
    await c.listen();
    await _keeper.start();
    _changed();
  }

  /// The contact list (learned into [peers]).
  Future<List<TgPeer>> contacts() async {
    final r = await c.call(t.ContactsGetContacts(hash: 0));
    if (r is t.ContactsContacts) {
      peers.learn(r.users, const []);
      _changed();
    }
    return [for (final p in peers.all) if (p.isContact && !p.isSelf) p];
  }

  /// The most recent chats, newest first, with their last message.
  Future<List<(TgPeer, TgMessage?)>> dialogs({int limit = 100}) async {
    final r = await c.call(t.MessagesGetDialogs(
        excludePinned: false,
        offsetDate: DateTime.fromMillisecondsSinceEpoch(0),
        offsetId: 0,
        offsetPeer: t.InputPeerEmpty(),
        limit: limit,
        hash: 0));
    final d = r as dynamic;
    peers.learn(List<Object?>.from(d.users as List), List<Object?>.from(d.chats as List));
    final last = <String, TgMessage>{};
    for (final m in d.messages as List) {
      final tm = _toMessage(m as t.TlObject);
      if (tm != null) last[tm.chat] = tm;
    }
    _changed();
    final out = <(TgPeer, TgMessage?)>[];
    for (final dl in d.dialogs as List) {
      if (dl is! t.Dialog) continue;
      final p = peers[PeerCache.keyOf(dl.peer)];
      if (p != null) out.add((p, last[p.key]));
    }
    return out;
  }

  /// The last [limit] messages of a chat, oldest first; with [topic], of
  /// that topic of a group split into topics (1 is General: its own words,
  /// which the group's latest, all topics mixed, may not reach).
  Future<List<TgMessage>> history(String chat,
      {int limit = 30, int? topic}) async {
    final p = peers[chat] ?? (throw StateError('unknown chat $chat'));
    final from = DateTime.fromMillisecondsSinceEpoch(0);
    final r = await c.call(topic != null
        ? t.MessagesGetReplies(
            peer: p.input,
            msgId: topic,
            offsetId: 0,
            offsetDate: from,
            addOffset: 0,
            limit: limit,
            maxId: 0,
            minId: 0,
            hash: 0)
        : t.MessagesGetHistory(
            peer: p.input,
            offsetId: 0,
            offsetDate: from,
            addOffset: 0,
            limit: limit,
            maxId: 0,
            minId: 0,
            hash: 0));
    final d = r as dynamic;
    peers.learn(List<Object?>.from(d.users as List), List<Object?>.from(d.chats as List));
    return [
      for (final m in (d.messages as List).reversed)
        if (_toMessage(m as t.TlObject) case final tm?) tm
    ];
  }

  /// Sends text to a chat; returns the new message's id when Telegram says.
  /// [topic]: in a group split into topics, the one it is said in.
  Future<int?> send(String chat, String text, {int? replyTo, int? topic}) async {
    final p = peers[chat] ?? (throw StateError('unknown chat $chat'));
    final r = await c.call(t.MessagesSendMessage(
        noWebpage: false,
        silent: false,
        background: false,
        clearDraft: true,
        noforwards: false,
        updateStickersetsOrder: false,
        invertMedia: false,
        allowPaidFloodskip: false,
        peer: p.input,
        replyTo: replyTo != null
            ? t.InputReplyToMessage(replyToMsgId: replyTo, topMsgId: topic)
            : topic != null
                ? t.InputReplyToMessage(replyToMsgId: topic)
                : null,
        message: text,
        randomId: rd64(randomBytes(8), 0)));
    int? id;
    if (r is t.UpdateShortSentMessage) id = r.id;
    if (r is t.Updates || r is t.UpdatesCombined) {
      final d = r as dynamic;
      peers.learn(List<Object?>.from(d.users as List), List<Object?>.from(d.chats as List));
      for (final u in d.updates as List) {
        if (u is t.UpdateMessageID) id = u.id;
      }
    }
    // Our own message is not news to us: remember it, then let the update
    // position move past it, so a later catch-up does not hand it back.
    if (id != null) {
      _sentHere.add('$chat/$id');
      if (_sentHere.length > 512) _sentHere.remove(_sentHere.first);
    }
    if (r is t.TlObject) _keeper.feed(r);
    return id;
  }

  /// Marks a chat read up to [maxId].
  Future<void> markRead(String chat, int maxId) async {
    final p = peers[chat];
    if (p == null) return;
    if (p.kind == PeerKind.channel) {
      await c.call(t.ChannelsReadHistory(
          channel: t.InputChannel(channelId: p.id, accessHash: p.accessHash),
          maxId: maxId));
    } else {
      await c.call(t.MessagesReadHistory(peer: p.input, maxId: maxId));
    }
  }

  /// The small profile photo of a peer (JPEG), or null when it has none.
  Future<Uint8List?> photo(String key) async {
    final p = peers[key];
    final id = p?.photoId, dc = p?.photoDc;
    if (p == null || id == null || dc == null) return null;
    final loc = t.InputPeerPhotoFileLocation(big: false, peer: p.input, photoId: id);
    final out = BytesBuilder(copy: false);
    for (var offset = 0;; offset += 512 * 1024) {
      final r = await _callOn(dc, t.UploadGetFile(
          precise: false, cdnSupported: false, location: loc,
          offset: offset, limit: 512 * 1024));
      if (r is! t.UploadFile) return null;
      out.add(r.bytes);
      if (r.bytes.length < 512 * 1024) break;
    }
    return out.toBytes();
  }

  /// A call on another data centre (files live where they were stored):
  /// a connection there, authorized once with an exported authorization.
  Future<Object> _callOn(int dc, t.TlMethod m) async {
    if (dc == c.dc) return c.call(m);
    var other = _media[dc];
    if (other == null) {
      other = TgClient(c.app, c.connector, dcs: c.dcs, homeDc: dc);
      final known = _dcKeys[dc];
      if (known != null) {
        other.keys[dc] = known;
      } else {
        final ex = await c.call(t.AuthExportAuthorization(dcId: dc))
            as t.AuthExportedAuthorization;
        await other.call(t.AuthImportAuthorization(id: ex.id, bytes: ex.bytes));
        _dcKeys[dc] = other.keys[dc]!;
        _changed();
      }
      _media[dc] = other;
    }
    try {
      return await other.call(m);
    } on RpcError catch (e) {
      if (e.message != 'AUTH_KEY_UNREGISTERED') rethrow;
      _dcKeys.remove(dc);
      _media.remove(dc);
      await other.close();
      return _callOn(dc, m);
    }
  }

  void _onUpdate(t.TlObject u) {
    TgMessage? m;
    if (u is t.UpdateNewMessage) {
      m = _toMessage(u.message);
    } else if (u is t.UpdateNewChannelMessage) {
      m = _toMessage(u.message);
    } else if (u is t.UpdateShortMessage) {
      m = TgMessage(
          chat: 'u${u.userId}',
          from: u.out ? 'u${selfId ?? 0}' : 'u${u.userId}',
          id: u.id,
          date: u.date,
          text: u.message,
          out: u.out,
          replyTo: _replyId(u.replyTo));
    } else if (u is t.UpdateShortChatMessage) {
      m = TgMessage(
          chat: 'c${u.chatId}',
          from: 'u${u.fromId}',
          id: u.id,
          date: u.date,
          text: u.message,
          out: u.out,
          replyTo: _replyId(u.replyTo));
    }
    if (m != null && !_sentHere.contains('${m.chat}/${m.id}')) _messages.add(m);
  }

  TgMessage? _toMessage(t.TlObject o) {
    if (o is! t.Message) return null;
    final chat = PeerCache.keyOf(o.peerId);
    final from = o.fromId != null
        ? PeerCache.keyOf(o.fromId)
        : (o.out ? 'u${selfId ?? 0}' : chat);
    final media = o.media;
    return TgMessage(
        chat: chat,
        from: from,
        id: o.id,
        date: o.date,
        text: o.message,
        out: o.out,
        replyTo: _replyId(o.replyTo),
        topic: _topicOf(o.replyTo),
        media: media == null || media is t.MessageMediaEmpty
            ? null
            : media is t.MessageMediaPhoto
                ? 'photo'
                : media is t.MessageMediaDocument
                    ? 'document'
                    : 'other');
  }

  /// What a message answers. In a topic every message points at the topic's
  /// first message; that is where it was said, not an answer to it.
  static int? _replyId(Object? r) {
    if (r is! t.MessageReplyHeader) return null;
    if (r.forumTopic && r.replyToTopId == null) return null;
    return r.replyToMsgId;
  }

  static int? _topicOf(Object? r) {
    if (r is! t.MessageReplyHeader || !r.forumTopic) return null;
    return r.replyToTopId ?? r.replyToMsgId;
  }

  /// The topics of a group split into them: id to title.
  Future<Map<int, String>> topics(String chat) async =>
      {for (final x in await forumTopics(chat)) x.id: x.title};

  /// The topics of a group split into them, as Telegram lists them (most
  /// recently active first), with how each is drawn.
  Future<List<TgTopic>> forumTopics(String chat) async {
    final p = peers[chat] ?? (throw StateError('unknown chat $chat'));
    final r = await c.call(t.MessagesGetForumTopics(
        peer: p.input,
        offsetDate: DateTime.fromMillisecondsSinceEpoch(0),
        offsetId: 0,
        offsetTopic: 0,
        limit: 100));
    final out = <TgTopic>[];
    if (r is t.MessagesForumTopics) {
      for (final x in r.topics) {
        if (x is t.ForumTopic) {
          out.add(TgTopic(x.id, x.title, x.iconColor, x.iconEmojiId));
        }
      }
    }
    return out;
  }

  /// A still picture of the custom emoji [emojiId] (a topic's icon): its
  /// thumbnail when the emoji is animated, the file itself when it is a still
  /// image; with the file extension it is. Null when there is none.
  Future<(Uint8List, String)?> emojiPicture(int emojiId) async {
    final r = await c.call(
        t.MessagesGetCustomEmojiDocuments(documentId: [emojiId]));
    final items = r is t.Vector ? r.items : const <Object?>[];
    final d = items.whereType<t.Document>().firstOrNull;
    if (d == null) return null;
    // A thumbnail already in the answer costs nothing more.
    for (final s in d.thumbs ?? const <t.PhotoSizeBase>[]) {
      if (s is t.PhotoCachedSize && s.bytes.isNotEmpty) {
        return (Uint8List.fromList(s.bytes), 'webp');
      }
    }
    String thumb = '';
    for (final s in d.thumbs ?? const <t.PhotoSizeBase>[]) {
      if (s is t.PhotoSize) thumb = s.type;
    }
    final still = d.mimeType == 'image/webp' || d.mimeType == 'image/png';
    if (thumb.isEmpty && !still) return null;
    final loc = t.InputDocumentFileLocation(
        id: d.id,
        accessHash: d.accessHash,
        fileReference: d.fileReference,
        thumbSize: thumb.isNotEmpty ? thumb : '');
    final out = BytesBuilder(copy: false);
    for (var offset = 0; offset < 4 * 1024 * 1024; offset += 512 * 1024) {
      final f = await _callOn(d.dcId, t.UploadGetFile(
          precise: false, cdnSupported: false, location: loc,
          offset: offset, limit: 512 * 1024));
      if (f is! t.UploadFile) return null;
      out.add(f.bytes);
      if (f.bytes.length < 512 * 1024) break;
    }
    final bytes = out.toBytes();
    if (bytes.isEmpty) return null;
    return (bytes, thumb.isNotEmpty || d.mimeType == 'image/webp' ? 'webp' : 'png');
  }

  Future<void> close() async {
    for (final m in _media.values) {
      await m.close();
    }
    _keeper.dispose();
    await c.close();
    await _messages.close();
  }
}

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
Uint8List _unhex(String s) => Uint8List.fromList(
    [for (var i = 0; i < s.length; i += 2) int.parse(s.substring(i, i + 2), radix: 16)]);
