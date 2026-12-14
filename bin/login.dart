// Logs a real account in, in two steps, keeping the session on this machine:
//   dart run bin/login.dart send <phone>   asks Telegram for the code
//   dart run bin/login.dart code <code>    signs in with it
//   dart run bin/login.dart me             who we are logged in as
// The session (data centre, session key, salt) is kept in
// ~/.config/xprs-telegram/session.json, mode 600. It is a secret.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:mtproto/src/auth_key.dart';
import 'package:mtproto/src/client.dart';
import 'package:mtproto/src/session.dart';
import 'package:mtproto/src/transport_io.dart';
import 'package:mtproto/src/updates.dart';
import 'package:t/t.dart' as t;

final _dir = '${Platform.environment['HOME']}/.config/xprs-telegram';

Future<void> main(List<String> args) async {
  final env = {
    for (final l in File('$_dir/api.env').readAsLinesSync())
      if (l.contains('=')) l.split('=')[0].trim(): l.split('=')[1].trim()
  };
  final app = AppInfo(
      apiId: int.parse(env['TG_API_ID']!),
      apiHash: env['TG_API_HASH']!,
      deviceModel: 'XPRS bridge (test)',
      systemVersion: 'Linux');
  final saved = _load();
  final c = TgClient(app, (dc) => TcpTransport.connect(dc.host, dc.port),
      dcs: productionDcs, homeDc: saved['dc'] as int? ?? 2);
  if (saved['key'] != null) {
    c.keys[c.dc] = AuthKey(Uint8List.fromList(hex.decode(saved['key'] as String)),
        saved['salt'] as int, 0);
  }
  try {
    switch (args.first) {
      case 'send':
        final phone = args[1].replaceAll(RegExp(r'[^0-9]'), '');
        final sent = await c.call(t.AuthSendCode(
            phoneNumber: phone,
            apiId: app.apiId,
            apiHash: app.apiHash,
            settings: t.CodeSettings(
                allowFlashcall: false,
                currentNumber: false,
                allowAppHash: false,
                allowMissedCall: false,
                allowFirebase: false,
                unknownNumber: false))) as t.AuthSentCode;
        saved['phone'] = phone;
        saved['hash'] = sent.phoneCodeHash;
        stdout.writeln('code sent (${sent.type.runtimeType}), home DC ${c.dc}');
      case 'code':
        final r = await c.call(t.AuthSignIn(
            phoneNumber: saved['phone'] as String,
            phoneCodeHash: saved['hash'] as String,
            phoneCode: args[1].trim()));
        if (r is t.AuthAuthorization) {
          final u = r.user as t.User;
          stdout.writeln('logged in as ${u.firstName} ${u.lastName ?? ''} '
              '(id ${u.id}${u.username != null ? ', @${u.username}' : ''})');
          saved.remove('hash');
        } else {
          stdout.writeln('unexpected answer: ${r.runtimeType}');
        }
      case 'save':
        final sw = Stopwatch()..start();
        await c.call(t.MessagesSendMessage(
            noWebpage: true, silent: false, background: false,
            clearDraft: false, noforwards: false,
            updateStickersetsOrder: false, invertMedia: false,
            allowPaidFloodskip: false,
            peer: t.InputPeerSelf(),
            message: args.sublist(1).join(' '),
            randomId: DateTime.now().microsecondsSinceEpoch));
        stdout.writeln('sent to Saved Messages in ${sw.elapsedMilliseconds} ms');
      case 'listen':
        // Prints what arrives in Saved Messages (also what came while we
        // were away, from the saved position); other chats only counted.
        final me = ((await c.call(t.UsersGetUsers(id: [t.InputUserSelf()])))
                as t.Vector).items.first as t.User;
        var others = 0;
        final keeper = UpdateKeeper(c.call,
            state: UpdatesStateValue.fromJson(saved['upd'] as Map?),
            onState: (s) => saved['upd'] = s.toJson());
        keeper.updates.listen((x) {
          final m = x is t.UpdateNewMessage ? x.message : null;
          if (m is t.Message) {
            final peer = m.peerId;
            if (peer is t.PeerUser && peer.userId == me.id) {
              stdout.writeln('${DateTime.now().toIso8601String().substring(11, 19)} '
                  'Saved Messages #${m.id}: ${m.message}');
              return;
            }
          }
          if (x is t.UpdateNewMessage || x is t.UpdateShortMessage) others++;
        });
        c.updates.listen(keeper.feed);
        c.onReconnected = keeper.catchUp;
        await c.listen();
        await keeper.start();
        stdout.writeln('listening for ${args[1]} s from pts ${keeper.state!.pts}');
        await Future<void>.delayed(Duration(seconds: int.parse(args[1])));
        stdout.writeln('done at pts ${keeper.state!.pts}; '
            '$others message(s) in other chats (not shown)');
      case 'me':
        final r = await c.call(t.UsersGetUsers(id: [t.InputUserSelf()]));
        final u = (r as t.Vector).items.first as t.User;
        stdout.writeln('logged in as ${u.firstName} ${u.lastName ?? ''} (id ${u.id})');
    }
  } on RpcError catch (e) {
    stdout.writeln('Telegram said: $e');
  } finally {
    final k = c.keys[c.dc];
    if (k != null) {
      saved['dc'] = c.dc;
      saved['key'] = hex.encode(k.key);
      saved['salt'] = k.salt;
    }
    _save(saved);
    await c.close();
  }
}

Map<String, Object?> _load() {
  final f = File('$_dir/session.json');
  return f.existsSync()
      ? (jsonDecode(f.readAsStringSync()) as Map).cast<String, Object?>()
      : <String, Object?>{};
}

void _save(Map<String, Object?> m) {
  final f = File('$_dir/session.json');
  f.writeAsStringSync(jsonEncode(m));
  Process.runSync('chmod', ['600', f.path]);
}

const hex = _Hex();

class _Hex {
  const _Hex();
  String encode(List<int> b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
  List<int> decode(String s) => [
        for (var i = 0; i < s.length; i += 2)
          int.parse(s.substring(i, i + 2), radix: 16)
      ];
}
