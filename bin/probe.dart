// Connects to a Telegram data centre, makes a session key, sends a ping.
// Needs no API ID. Usage: dart run bin/probe.dart [test|prod]
import 'dart:io';

import 'package:mtproto/mtproto.dart';
import 'package:mtproto/src/transport_io.dart';
import 'package:t/t.dart' as t;

Future<void> main(List<String> args) async {
  final test = args.isEmpty || args.first == 'test';
  final host = test ? '149.154.167.40' : '149.154.167.50';
  final dc = test ? 10002 : 2;
  final sw = Stopwatch()..start();
  final tr = await TcpTransport.connect(host, 443);
  stdout.writeln('connected to $host (${test ? 'test' : 'production'} DC 2) '
      'in ${sw.elapsedMilliseconds} ms');
  final key = await createAuthKey(tr, dc);
  stdout.writeln('session key made in ${sw.elapsedMilliseconds} ms: '
      'id ${key.id.toUnsigned(64).toRadixString(16)}, '
      'clock offset ${key.timeOffset} s');
  final s = MtSession(tr, key);
  final pong = await s.invoke(t.Ping(pingId: 4242));
  stdout.writeln('ping answered in ${sw.elapsedMilliseconds} ms: $pong');
  await s.close();
}
