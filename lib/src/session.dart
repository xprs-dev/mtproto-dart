// An encrypted MTProto 2.0 session over one transport with one session key:
// message ids, sequence numbers, salts, acknowledgements, containers, packed
// answers and the server's corrections (core.telegram.org/mtproto/description,
// /mtproto/service_messages).
import 'dart:async';
import 'dart:typed_data';

import 'package:archive/archive.dart' show GZipDecoder;
import 'package:t/t.dart' as t;

import 'auth_key.dart';
import 'crypto.dart';
import 'transport.dart';
import 'wire.dart';

/// Telegram refused a call: `FLOOD_WAIT_30`, `PHONE_MIGRATE_4`, ...
class RpcError implements Exception {
  RpcError(this.code, this.message);
  final int code;
  final String message;

  /// The number at the end of `X_MIGRATE_n` / `FLOOD_WAIT_n`, if any.
  int? get value => int.tryParse(message.split('_').last);
  @override
  String toString() => 'RpcError($code, $message)';
}

/// An answer package:t could not read as one boxed object (a bare vector).
class RawResult {
  RawResult(this.bytes);
  final Uint8List bytes;
}

class _Pending {
  _Pending(this.body, this.completer);
  final Uint8List body;
  final Completer<Object> completer;

  /// Times the server asked for it again (salt, clock, sequence).
  int resent = 0;
}

/// Opens a packet's body off the calling isolate (the host's long-lived
/// worker): [MtSession.openBody] run elsewhere, with the same arguments.
/// Null result: forged or damaged. Throws when it could not run; the
/// session then opens the packet itself.
typedef MtOpenOffThread = Future<Uint8List?> Function(Uint8List cipher,
    Uint8List key, Uint8List iv, Uint8List checkKey, Uint8List msgKey);

class MtSession {
  /// Where big packets are opened (a file's parts, 512 KiB each): AES-IGE
  /// and SHA-256 over one took a quarter second on a phone (TANK2), which
  /// on the isolate that draws is a frozen screen. Unset: opened here.
  /// Either way packets are handled in the order they came.
  static MtOpenOffThread? openOffThread;

  /// Packets this long and longer go to [openOffThread].
  static int offThreadFrom = 32 * 1024;

  /// A packet's body opened: AES-IGE with [key]/[iv], then MTProto 2.0's
  /// check, SHA-256 of [checkKey] (auth key bytes 96..128) and the plain
  /// text, whose middle 16 bytes must be [msgKey]. Pure, so a worker can
  /// run it. Null when the check fails.
  static Uint8List? openBody(Uint8List cipher, Uint8List key, Uint8List iv,
      Uint8List checkKey, Uint8List msgKey) {
    final plain = aesIge(cipher, key, iv, encrypt: false);
    final check = sha256(concat([checkKey, plain])).sublist(8, 24);
    for (var i = 0; i < 16; i++) {
      if (check[i] != msgKey[i]) return null; // forged or damaged
    }
    return plain;
  }

  MtSession(this._tr, this.authKey) {
    _sub = _tr.packets.listen(_onPacket,
        onError: (Object e) => _failAll(e), onDone: () => _failAll(StateError('closed')));
  }

  final MtTransport _tr;
  final AuthKey authKey;
  final int sessionId = rd64(randomBytes(8), 0);
  late final StreamSubscription<Uint8List> _sub;
  final _pending = <int, _Pending>{};
  final _toAck = <int>[];
  final _updates = StreamController<t.TlObject>.broadcast();
  Timer? _ackSoon;
  int _seq = 0;
  int _lastId = 0;

  /// Everything the server pushes that answers no call: updates.
  Stream<t.TlObject> get updates => _updates.stream;

  /// Sends [method] and completes with its answer: a TlObject, a [RawResult],
  /// or an [RpcError] thrown.
  Future<Object> invoke(t.TlObject method,
      {Duration timeout = const Duration(seconds: 30)}) {
    final body = tlBytes(method);
    final c = Completer<Object>();
    final id = _send(body, content: true);
    _pending[id] = _Pending(body, c);
    return c.future.timeout(timeout, onTimeout: () {
      _pending.remove(id);
      throw TimeoutException('no answer to ${method.runtimeType}');
    });
  }

  Future<void> close() async {
    _ackSoon?.cancel();
    await _sub.cancel();
    await _tr.close();
    _failAll(StateError('closed'));
  }

  int _msgId() {
    final now = DateTime.now().microsecondsSinceEpoch +
        authKey.timeOffset * 1000000;
    var id = ((now ~/ 1000000) << 32) | (((now % 1000000) << 32) ~/ 1000000);
    id &= ~3;
    if (id <= _lastId) id = _lastId + 4;
    return _lastId = id;
  }

  int _send(Uint8List body, {required bool content}) {
    // Acks waiting go out with this message, in one container.
    if (_toAck.isNotEmpty && content) {
      final ack = tlBytes(t.MsgsAck(msgIds: List.of(_toAck)));
      _toAck.clear();
      _ackSoon?.cancel();
      final ackId = _msgId(), ackSeq = _nextSeq(false);
      final id = _msgId(), seq = _nextSeq(true);
      final container = concat([
        le32(0x73f1f8dc), le32(2),
        le64(ackId), le32(ackSeq), le32(ack.length), ack,
        le64(id), le32(seq), le32(body.length), body,
      ]);
      _sendRaw(_msgId(), _nextSeq(false), container);
      return id;
    }
    final id = _msgId();
    _sendRaw(id, _nextSeq(content), body);
    return id;
  }

  int _nextSeq(bool content) {
    if (!content) return _seq * 2;
    return _seq++ * 2 + 1;
  }

  static final bool _trace = const bool.fromEnvironment('mt.trace');

  void _sendRaw(int id, int seq, Uint8List body) {
    if (_trace) {
      print('>> ${(rd32(body, 0) & 0xffffffff).toRadixString(16)} '
          'id=$id seq=$seq len=${body.length}');
    }
    final plain0 = concat([
      le64(authKey.salt), le64(sessionId), le64(id), le32(seq),
      le32(body.length), body,
    ]);
    var pad = 16 - plain0.length % 16;
    if (pad < 12) pad += 16;
    final plain = concat([plain0, randomBytes(pad)]);
    final k = authKey.key;
    final msgKey = sha256(concat([k.sublist(88, 120), plain])).sublist(8, 24);
    final (aesKey, aesIv) = _kdf(msgKey, 0);
    _tr.send(concat([
      le64(authKey.id), msgKey, aesIge(plain, aesKey, aesIv, encrypt: true),
    ]));
  }

  (Uint8List, Uint8List) _kdf(Uint8List msgKey, int x) {
    final k = authKey.key;
    final a = sha256(concat([msgKey, k.sublist(x, x + 36)]));
    final b = sha256(concat([k.sublist(40 + x, 76 + x), msgKey]));
    return (
      concat([a.sublist(0, 8), b.sublist(8, 24), a.sublist(24, 32)]),
      concat([b.sublist(0, 8), a.sublist(8, 24), b.sublist(24, 32)]),
    );
  }

  /// Packets waiting for the ones before them to be opened elsewhere.
  Future<void> _inOrder = Future<void>.value();
  int _waiting = 0;

  void _onPacket(Uint8List p) {
    if (p.length < 24 || rd64(p, 0) != authKey.id) return;
    final msgKey = Uint8List.fromList(Uint8List.sublistView(p, 8, 24));
    final (aesKey, aesIv) = _kdf(msgKey, 8);
    final cipher = Uint8List.sublistView(p, 24);
    final checkKey = authKey.key.sublist(96, 128);
    final off = openOffThread;
    final far = off != null && p.length >= offThreadFrom;
    if (!far && _waiting == 0) {
      // Small, and nothing ahead of it: at once, here.
      _opened(openBody(cipher, aesKey, aesIv, checkKey, msgKey));
      return;
    }
    _waiting++;
    _inOrder = _inOrder.then((_) async {
      Uint8List? plain;
      if (far) {
        try {
          plain = await off(cipher, aesKey, aesIv, checkKey, msgKey);
        } catch (_) {
          plain = openBody(cipher, aesKey, aesIv, checkKey, msgKey);
        }
      } else {
        plain = openBody(cipher, aesKey, aesIv, checkKey, msgKey);
      }
      _opened(plain);
    }).whenComplete(() => _waiting--);
  }

  void _opened(Uint8List? plain) {
    if (plain == null || plain.length < 32) return;
    if (rd64(plain, 8) != sessionId) return;
    final msgId = rd64(plain, 16);
    final seq = rd32(plain, 24);
    final len = rd32(plain, 28);
    if (len < 0 || 32 + len > plain.length) return;
    _onMessage(msgId, seq, Uint8List.sublistView(plain, 32, 32 + len));
  }

  void _onMessage(int msgId, int seq, Uint8List body) {
    if (_trace) {
      print('<< ${(rd32(body, 0) & 0xffffffff).toRadixString(16)} '
          'seq=$seq len=${body.length}');
    }
    if (seq.isOdd) _ack(msgId);
    final ctor = rd32(body, 0) & 0xffffffff;
    switch (ctor) {
      case 0x73f1f8dc: // msg_container
        var o = 8;
        final n = rd32(body, 4);
        for (var i = 0; i < n && o + 16 <= body.length; i++) {
          final id = rd64(body, o), s = rd32(body, o + 8), l = rd32(body, o + 12);
          _onMessage(id, s, Uint8List.sublistView(body, o + 16, o + 16 + l));
          o += 16 + l;
        }
        return;
      case 0xf35c6d01: // rpc_result
        final req = rd64(body, 4);
        final pend = _pending.remove(req);
        if (pend == null) return;
        _resolve(pend.completer, Uint8List.sublistView(body, 12));
        return;
      case 0x3072cfa1: // gzip_packed outside an answer
        _onMessage(msgId, 0, _gunzip(body));
        return;
      case 0x62d6b459: // msgs_ack
        return;
      case 0x347773c5: // pong
        final pend = _pending.remove(rd64(body, 4));
        pend?.completer.complete(tlRead(body));
        return;
      case 0xedab447b: // bad_server_salt: resend under the new salt
        // bad_msg_id:long bad_msg_seqno:int error_code:int new_server_salt:long
        authKey.salt = rd64(body, 20);
        _resend(rd64(body, 4));
        return;
      case 0xa7eff811: // bad_msg_notification
        final bad = rd64(body, 4), code = rd32(body, 16);
        if (code == 16 || code == 17) {
          // our clock: take the server's from its message id
          authKey.timeOffset = (msgId >> 32) -
              DateTime.now().millisecondsSinceEpoch ~/ 1000;
          _resend(bad);
        } else if (code == 32 || code == 33) {
          _seq += code == 32 ? 16 : -16;
          if (_seq < 0) _seq = 0;
          _resend(bad);
        } else {
          _pending.remove(bad)?.completer
              .completeError(StateError('bad_msg_notification $code'));
        }
        return;
      case 0x9ec20908: // new_session_created
        authKey.salt = rd64(body, 20);
        return;
      default:
        try {
          _updates.add(tlRead(body));
        } catch (_) {/* a constructor package:t does not know */}
    }
  }

  void _resolve(Completer<Object> c, Uint8List result) {
    final ctor = rd32(result, 0) & 0xffffffff;
    if (ctor == 0x3072cfa1) {
      _resolve(c, _gunzip(result));
      return;
    }
    if (ctor == 0x2144ca19) {
      final e = tlRead(result) as t.RpcError;
      c.completeError(RpcError(e.errorCode, e.errorMessage));
      return;
    }
    try {
      c.complete(tlRead(result));
    } catch (_) {
      c.complete(RawResult(Uint8List.fromList(result)));
    }
  }

  void _resend(int oldId) {
    final pend = _pending.remove(oldId);
    if (pend == null) return;
    // A server that keeps refusing the same call is not answered by sending
    // it a sixth time.
    if (++pend.resent > 5) {
      pend.completer.completeError(StateError('refused by the server again'));
      return;
    }
    final id = _send(pend.body, content: true);
    _pending[id] = pend;
  }

  void _ack(int msgId) {
    _toAck.add(msgId);
    // Acks ride the next call; with none soon, they go alone (one-shot,
    // armed only while an ack waits).
    _ackSoon ??= Timer(const Duration(milliseconds: 500), () {
      _ackSoon = null;
      if (_toAck.isEmpty) return;
      final ack = tlBytes(t.MsgsAck(msgIds: List.of(_toAck)));
      _toAck.clear();
      _sendRaw(_msgId(), _nextSeq(false), ack);
    });
  }

  Uint8List _gunzip(Uint8List gz) {
    final packed = t.BinaryReader(Uint8List.sublistView(gz, 4)).readBytes();
    return Uint8List.fromList(GZipDecoder().decodeBytes(packed));
  }

  void _failAll(Object e) {
    for (final p in _pending.values) {
      if (!p.completer.isCompleted) p.completer.completeError(e);
    }
    _pending.clear();
    if (!_updates.isClosed) _updates.close();
  }
}
