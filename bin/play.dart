// Two throwaway accounts on Telegram's TEST servers talk to each other.
// Test numbers are 99966XYYYY (X = data centre) and their code is X five
// times; nothing here touches a real account. Reads the API ID from
// ~/.config/xprs-telegram/api.env.
import 'dart:async';
import 'dart:io';
import 'dart:math';

import 'package:mtproto/src/client.dart';
import 'package:mtproto/src/session.dart';
import 'package:mtproto/src/transport_io.dart';
import 'package:t/t.dart' as t;

Future<void> main(List<String> args) async {
  final dcN = args.isEmpty ? 2 : int.parse(args.first);
  final env = {
    for (final l in File('${Platform.environment['HOME']}/.config/xprs-telegram/api.env')
        .readAsLinesSync())
      if (l.contains('=')) l.split('=')[0].trim(): l.split('=')[1].trim()
  };
  final app = AppInfo(
      apiId: int.parse(env['TG_API_ID']!), apiHash: env['TG_API_HASH']!);
  Future<TgClient> account(String name) async {
    final rnd = Random();
    for (var tries = 0; tries < 2; tries++) {
      final phone = '99966$dcN${(1000 + rnd.nextInt(9000))}';
      final c = TgClient(app, (dc) => TcpTransport.connect(dc.host, dc.port),
          dcs: testDcs, homeDc: dcN);
      try {
        final user = await login(c, phone, name);
        stdout.writeln('$name: logged in as ${user.firstName} '
            '(id ${user.id}, +$phone, DC ${c.dc})');
        return c;
      } on RpcError catch (e) {
        stdout.writeln('$name: +$phone refused ($e), trying another number');
        await c.close();
      }
    }
    throw StateError('no test number worked');
  }

  final a = await account('Alice XPRS');
  final b = await account('Bob XPRS');

  // Bob listens; asking for the update state starts the push.
  final got = Completer<String>();
  b.updates.listen((u) {
    if (u is t.UpdateShortMessage && !u.out) {
      if (!got.isCompleted) got.complete('${u.message} (from ${u.userId})');
    }
  });
  await b.call(t.UpdatesGetState());

  // Alice adds Bob by phone and writes to him.
  final bobSelf = (await b.call(t.UsersGetUsers(id: [t.InputUserSelf()])));
  final bobPhone = ((bobSelf as t.Vector).items.first as t.User).phone!;
  final imported = await a.call(t.ContactsImportContacts(contacts: [
    t.InputPhoneContact(clientId: 1, phone: bobPhone, firstName: 'Bob', lastName: '')
  ])) as t.ContactsImportedContacts;
  final bob = imported.users.first as t.User;
  stdout.writeln('Alice found Bob: id ${bob.id}');
  final sw = Stopwatch()..start();
  await a.call(t.MessagesSendMessage(
      noWebpage: true,
      silent: false,
      background: false,
      clearDraft: false,
      noforwards: false,
      updateStickersetsOrder: false,
      invertMedia: false,
      allowPaidFloodskip: false,
      peer: t.InputPeerUser(userId: bob.id, accessHash: bob.accessHash!),
      message: 'Hello Bob, this is mtproto-dart from XPRS',
      randomId: Random.secure().nextInt(1 << 32) << 20));
  stdout.writeln('Alice sent it in ${sw.elapsedMilliseconds} ms');
  final text = await got.future.timeout(const Duration(seconds: 30));
  stdout.writeln('Bob received after ${sw.elapsedMilliseconds} ms: $text');

  await a.close();
  await b.close();
}

Future<t.User> login(TgClient c, String phone, String name) async {
  final sent = await c.call(t.AuthSendCode(
      phoneNumber: phone,
      apiId: c.app.apiId,
      apiHash: c.app.apiHash,
      settings: t.CodeSettings(
          allowFlashcall: false,
          currentNumber: false,
          allowAppHash: false,
          allowMissedCall: false,
          allowFirebase: false,
          unknownNumber: false))) as t.AuthSentCode;
  // The code is the DC number repeated; Telegram has used 5 and 6 digits.
  Object? auth;
  for (final n in [5, 6]) {
    try {
      auth = await c.call(t.AuthSignIn(
          phoneNumber: phone,
          phoneCodeHash: sent.phoneCodeHash,
          phoneCode: '${c.dc}' * n));
      break;
    } on RpcError catch (e) {
      if (e.message != 'PHONE_CODE_INVALID' || n == 6) rethrow;
    }
  }
  if (auth is t.AuthAuthorizationSignUpRequired) {
    final parts = name.split(' ');
    auth = await c.call(t.AuthSignUp(
        noJoinedNotifications: true,
        phoneNumber: phone,
        phoneCodeHash: sent.phoneCodeHash,
        firstName: parts.first,
        lastName: parts.length > 1 ? parts.last : ''));
  }
  return (auth as t.AuthAuthorization).user as t.User;
}
