// How MTProto packets travel: one packet in, one packet out, framed by the
// transport. The socket half is transport_io.dart (dart:io stays there).
import 'dart:async';
import 'dart:typed_data';

import 'wire.dart';

abstract class MtTransport {
  /// Each whole packet the server sent, in order.
  Stream<Uint8List> get packets;

  /// Sends one packet.
  void send(Uint8List packet);

  Future<void> close();
}

/// The server answered with a transport error instead of a packet
/// (-404: unknown auth key, -429: too many connections, ...).
class TransportError implements Exception {
  TransportError(this.code);
  final int code;
  @override
  String toString() => 'TransportError($code)';
}

/// The "intermediate" framing: 0xeeeeeeee once, then a 4-byte length
/// before every packet (core.telegram.org/mtproto/mtproto-transports).
class IntermediateFramer {
  static final Uint8List hello = Uint8List.fromList([0xee, 0xee, 0xee, 0xee]);

  final _buf = BytesBuilder(copy: false);
  Uint8List _pending = Uint8List(0);

  static Uint8List frame(Uint8List packet) =>
      Uint8List.fromList([...le32(packet.length), ...packet]);

  /// Feeds received bytes; returns the whole packets they completed.
  List<Uint8List> feed(List<int> bytes) {
    _buf.add(_pending);
    _buf.add(bytes);
    var data = _buf.takeBytes();
    final out = <Uint8List>[];
    var o = 0;
    while (data.length - o >= 4) {
      final len = rd32(data, o) & 0x7fffffff;
      if (data.length - o - 4 < len) break;
      out.add(Uint8List.sublistView(data, o + 4, o + 4 + len));
      o += 4 + len;
    }
    _pending = Uint8List.fromList(data.sublist(o));
    return out;
  }
}
