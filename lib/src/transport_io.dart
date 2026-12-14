// TCP to a Telegram data centre with the intermediate framing.
import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'transport.dart';
import 'wire.dart';

class TcpTransport implements MtTransport {
  TcpTransport._(this._socket) {
    _socket.listen((bytes) {
      for (final p in _framer.feed(bytes)) {
        if (p.length == 4) {
          _out.addError(TransportError(rd32(p, 0)));
        } else {
          _out.add(p);
        }
      }
    }, onError: _out.addError, onDone: () => _out.close());
  }

  static Future<TcpTransport> connect(String host, int port,
      {Duration timeout = const Duration(seconds: 15)}) async {
    final s = await Socket.connect(host, port, timeout: timeout);
    s.setOption(SocketOption.tcpNoDelay, true);
    s.add(IntermediateFramer.hello);
    return TcpTransport._(s);
  }

  final Socket _socket;
  final _framer = IntermediateFramer();
  final _out = StreamController<Uint8List>.broadcast();

  @override
  Stream<Uint8List> get packets => _out.stream;

  @override
  void send(Uint8List packet) => _socket.add(IntermediateFramer.frame(packet));

  @override
  Future<void> close() async {
    await _socket.close();
    _socket.destroy();
  }
}
