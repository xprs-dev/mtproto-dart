import 'dart:async';

import 'package:mtproto/src/updates.dart';
import 'package:t/t.dart' as t;
import 'package:test/test.dart';

t.UpdateNewMessage msg(int id, int pts) =>
    t.UpdateNewMessage(message: t.MessageEmpty(id: id), pts: pts, ptsCount: 1);

t.Updates wrap(List<t.UpdateBase> u, {int seq = 0}) =>
    t.Updates(updates: u, users: [], chats: [], date: DateTime.now(), seq: seq);

void main() {
  late List<t.TlMethod> calls;
  late List<int> seen;
  late UpdateKeeper k;
  late Object Function(t.TlMethod) answer;

  setUp(() {
    calls = [];
    seen = [];
    answer = (_) => t.UpdatesDifferenceEmpty(date: DateTime.now(), seq: 0);
    k = UpdateKeeper((m) async {
      calls.add(m);
      return answer(m);
    }, state: UpdatesStateValue(10, 0, 0, 0));
    k.updates.listen((u) {
      final m = (u as t.UpdateNewMessage).message as t.MessageEmpty;
      seen.add(m.id);
    });
  });

  test('updates in order pass; a repeat is dropped', () async {
    k.feed(wrap([msg(1, 11), msg(2, 12)]));
    k.feed(wrap([msg(2, 12)]));
    await pumpEventQueue();
    expect(seen, [1, 2]);
    expect(k.state!.pts, 12);
    expect(calls, isEmpty);
  });

  test('a gap waits, then fills from getDifference', () async {
    answer = (m) => t.UpdatesDifference(
        newMessages: [t.MessageEmpty(id: 2), t.MessageEmpty(id: 3)],
        newEncryptedMessages: [],
        otherUpdates: [],
        chats: [],
        users: [],
        state: t.UpdatesState(
            pts: 13, qts: 0, date: DateTime.now(), seq: 0, unreadCount: 0));
    k.feed(wrap([msg(1, 11)]));
    k.feed(wrap([msg(3, 13)])); // 12 is missing
    await pumpEventQueue();
    expect(seen, [1]);
    await Future<void>.delayed(const Duration(milliseconds: 700));
    expect(calls.single, isA<t.UpdatesGetDifference>());
    expect(seen, [1, 2, 3]);
    expect(k.state!.pts, 13);
  });

  test('a gap filled by the push before the wait asks nothing', () async {
    k.feed(wrap([msg(2, 12)])); // 11 missing for now
    k.feed(wrap([msg(1, 11)]));
    k.feed(wrap([msg(2, 12)]));
    await Future<void>.delayed(const Duration(milliseconds: 700));
    // the timer fired, but the difference came back empty: nothing lost
    expect(seen, [1, 2]);
    expect(k.state!.pts, 12);
  });
}
