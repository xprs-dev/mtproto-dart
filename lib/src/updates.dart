// Keeping up with an account: Telegram pushes updates numbered by pts (and
// seq for whole Updates); a gap, a "too long" or a reconnect is filled with
// updates.getDifference (core.telegram.org/api/updates). Nothing here polls:
// the push carries freshness, the difference fills holes.
import 'dart:async';

import 'package:t/t.dart' as t;

/// Where the account's update numbering stands; the caller persists it.
class UpdatesStateValue {
  UpdatesStateValue(this.pts, this.qts, this.date, this.seq);
  int pts, qts, date, seq;
  Map<String, int> toJson() => {'pts': pts, 'qts': qts, 'date': date, 'seq': seq};
  static UpdatesStateValue? fromJson(Map? m) => m == null
      ? null
      : UpdatesStateValue(m['pts'] as int, m['qts'] as int, m['date'] as int,
          m['seq'] as int);
}

typedef Caller = Future<Object> Function(t.TlMethod m);

class UpdateKeeper {
  UpdateKeeper(this._call, {this.state, this.onState});

  final Caller _call;
  UpdatesStateValue? state;

  /// Called after the state moved, so the owner can save it.
  void Function(UpdatesStateValue s)? onState;

  final _out = StreamController<t.TlObject>.broadcast();
  final _peers = StreamController<(List<t.TlObject>, List<t.TlObject>)>.broadcast();
  Timer? _gapWait;
  Future<void>? _fetching;

  /// Every update, one at a time, in order, deduplicated.
  Stream<t.TlObject> get updates => _out.stream;

  /// Users and chats that came with updates (access hashes, names).
  Stream<(List<t.TlObject>, List<t.TlObject>)> get peers => _peers.stream;

  /// Starts from the saved state (catching up), or takes the server's.
  Future<void> start() async {
    if (state == null) {
      final s = await _call(t.UpdatesGetState()) as t.UpdatesState;
      _set(UpdatesStateValue(s.pts, s.qts, _secs(s.date), s.seq));
    } else {
      await catchUp();
    }
  }

  /// Fetches everything since the state (after a reconnect or a gap).
  Future<void> catchUp() => _fetching ??= _difference().whenComplete(() {
        _fetching = null;
      });

  /// Feeds one pushed object (from the session's update stream).
  void feed(t.TlObject u) {
    final s = state;
    if (s == null) return;
    if (u is t.UpdatesTooLong) {
      catchUp();
    } else if (u is t.UpdateShort) {
      _apply(u.update);
    } else if (u is t.UpdateShortMessage || u is t.UpdateShortChatMessage ||
        u is t.UpdateShortSentMessage) {
      // pts-numbered short forms: a gap check, then the full message is
      // fetched by the difference when it is a gap; otherwise passed on.
      final d = u as dynamic;
      if (_ptsOk(d.pts as int, d.ptsCount as int)) _out.add(u);
    } else if (u is t.Updates || u is t.UpdatesCombined) {
      final d = u as dynamic;
      final seqStart = u is t.UpdatesCombined ? u.seqStart : d.seq as int;
      final seq = d.seq as int;
      if (seq != 0 && seqStart > s.seq + 1) {
        _gap();
        return;
      }
      if (seq != 0 && seq <= s.seq) return; // already had it
      _peers.add((List<t.TlObject>.from(d.users as List), List<t.TlObject>.from(d.chats as List)));
      for (final x in d.updates as List) {
        _apply(x as t.TlObject);
      }
      if (seq != 0) {
        s.seq = seq;
        s.date = _secs(d.date);
        _set(s);
      }
    }
  }

  void _apply(t.TlObject x) {
    final pc = _ptsOf(x);
    if (pc == null || _ptsOk(pc.$1, pc.$2)) _out.add(x);
  }

  /// Applies a pts-numbered update if it is the next one; a hole waits half
  /// a second for the missing push, then asks for the difference.
  bool _ptsOk(int pts, int count) {
    final s = state!;
    if (s.pts + count == pts) {
      s.pts = pts;
      _set(s);
      return true;
    }
    if (s.pts + count > pts) return false; // a repeat
    _gap();
    return false;
  }

  void _gap() {
    _gapWait ??= Timer(const Duration(milliseconds: 500), () {
      _gapWait = null;
      catchUp();
    });
  }

  Future<void> _difference() async {
    _gapWait?.cancel();
    _gapWait = null;
    while (true) {
      final s = state!;
      final d = await _call(t.UpdatesGetDifference(
          pts: s.pts, date: DateTime.fromMillisecondsSinceEpoch(s.date * 1000),
          qts: s.qts));
      if (d is t.UpdatesDifferenceEmpty) {
        s.date = _secs(d.date);
        s.seq = d.seq;
        _set(s);
        return;
      }
      if (d is t.UpdatesDifferenceTooLong) {
        // Too much missed: jump; the owner reloads its chats.
        s.pts = d.pts;
        _set(s);
        continue;
      }
      final dd = d as dynamic;
      _peers.add((List<t.TlObject>.from(dd.users as List), List<t.TlObject>.from(dd.chats as List)));
      for (final m in dd.newMessages as List) {
        _out.add(t.UpdateNewMessage(message: m as t.MessageBase, pts: 0, ptsCount: 0));
      }
      for (final x in dd.otherUpdates as List) {
        _out.add(x as t.TlObject);
      }
      final ns = (d is t.UpdatesDifference ? d.state : (d as t.UpdatesDifferenceSlice).intermediateState) as t.UpdatesState;
      _set(UpdatesStateValue(ns.pts, ns.qts, _secs(ns.date), ns.seq));
      if (d is t.UpdatesDifference) return;
    }
  }

  void _set(UpdatesStateValue s) {
    state = s;
    onState?.call(s);
  }

  void dispose() {
    _gapWait?.cancel();
    _out.close();
    _peers.close();
  }
}

int _secs(Object? d) =>
    d is DateTime ? d.millisecondsSinceEpoch ~/ 1000 : (d as int? ?? 0);

/// (pts, pts_count) of an update numbered in the account's common sequence;
/// null for one that is not (channel updates have their own, later).
(int, int)? _ptsOf(t.TlObject x) {
  if (x is t.UpdateNewChannelMessage || x is t.UpdateEditChannelMessage ||
      x is t.UpdateDeleteChannelMessages) {
    return null;
  }
  try {
    final d = x as dynamic;
    return (d.pts as int, d.ptsCount as int);
  } catch (_) {
    return null;
  }
}
