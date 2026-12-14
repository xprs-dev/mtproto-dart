// A Telegram client over one data centre: the session key, the first call
// wrapped in invokeWithLayer(initConnection), and moving to the account's
// home data centre when Telegram says so (X_MIGRATE_n).
import 'dart:async';

import 'package:t/t.dart' as t;

import 'auth_key.dart';
import 'session.dart';
import 'transport.dart';

/// Where to reach a data centre, and the number its key exchange names.
class DcAddress {
  const DcAddress(this.id, this.host, this.port, {this.test = false});
  final int id;
  final String host;
  final int port;
  final bool test;
  int get keyDc => test ? 10000 + id : id;
}

const testDcs = {
  1: DcAddress(1, '149.154.175.10', 443, test: true),
  2: DcAddress(2, '149.154.167.40', 443, test: true),
  3: DcAddress(3, '149.154.175.117', 443, test: true),
};
const productionDcs = {
  1: DcAddress(1, '149.154.175.53', 443),
  2: DcAddress(2, '149.154.167.51', 443),
  3: DcAddress(3, '149.154.175.100', 443),
  4: DcAddress(4, '149.154.167.91', 443),
  5: DcAddress(5, '91.108.56.130', 443),
};

/// What identifies this client to Telegram (initConnection).
class AppInfo {
  const AppInfo({
    required this.apiId,
    required this.apiHash,
    this.deviceModel = 'XPRS',
    this.systemVersion = 'Dart',
    this.appVersion = '0.1',
    this.langCode = 'en',
  });
  final int apiId;
  final String apiHash;
  final String deviceModel, systemVersion, appVersion, langCode;
}

typedef Connector = Future<MtTransport> Function(DcAddress dc);

class TgClient {
  TgClient(this.app, this._connect, {required this.dcs, int homeDc = 2})
      : dc = homeDc;

  final AppInfo app;
  final Connector _connect;
  Connector get connector => _connect;
  final Map<int, DcAddress> dcs;

  /// The data centre this client talks to (the account's home once known).
  int dc;

  /// Session keys by data centre; secret, kept by whoever persists them.
  final Map<int, AuthKey> keys = {};

  MtSession? _session;
  bool _initDone = false;
  final _updates = StreamController<t.TlObject>.broadcast();
  StreamSubscription<t.TlObject>? _updSub;

  Stream<t.TlObject> get updates => _updates.stream;

  bool _listening = false;
  bool _closing = false;
  Timer? _keepAlive, _redial;
  int _redialFails = 0;

  /// Called after the connection came back, so updates can catch up.
  void Function()? onReconnected;

  /// Keeps a connection open for pushed updates: a ping once a minute with
  /// a disconnect delay (the server closes it if we vanish), and a redial
  /// with backoff when it drops. Off again with [stopListening].
  Future<void> listen() async {
    _listening = true;
    await _open();
    _armKeepAlive();
  }

  void stopListening() {
    _listening = false;
    _keepAlive?.cancel();
    _redial?.cancel();
  }

  void _armKeepAlive() {
    _keepAlive?.cancel();
    if (!_listening) return;
    // A minute pass, only while listening (architecture.md 3, 8.31).
    _keepAlive = Timer(const Duration(minutes: 1), () async {
      try {
        await _session?.invoke(t.PingDelayDisconnect(
            pingId: DateTime.now().millisecondsSinceEpoch, disconnectDelay: 75));
      } catch (_) {}
      _armKeepAlive();
    });
  }

  void _onDropped() {
    _session = null;
    _keepAlive?.cancel();
    if (!_listening || _closing) return;
    final wait = Duration(seconds: [1, 2, 5, 15, 30, 60][_redialFails.clamp(0, 5)]);
    _redial?.cancel();
    _redial = Timer(wait, () async {
      try {
        await _open();
        _redialFails = 0;
        _armKeepAlive();
        onReconnected?.call();
      } catch (_) {
        _redialFails++;
        _onDropped();
      }
    });
  }

  Future<MtSession> _open() async {
    final s = _session;
    if (s != null) return s;
    final addr = dcs[dc] ?? (throw StateError('unknown DC $dc'));
    final tr = await _connect(addr);
    final key = keys[dc] ??= await createAuthKey(tr, addr.keyDc);
    final session = MtSession(tr, key);
    _updSub = session.updates.listen(_updates.add, onDone: () {
      if (identical(_session, session)) _onDropped();
    });
    _initDone = false;
    return _session = session;
  }

  /// Calls [method]; follows X_MIGRATE_n to the right data centre once.
  Future<Object> call(t.TlMethod method) async {
    for (var hop = 0;; hop++) {
      final s = await _open();
      final t.TlObject wrapped = _initDone
          ? method
          : t.InvokeWithLayer(
              layer: t.layer,
              query: t.InitConnection(
                apiId: app.apiId,
                deviceModel: app.deviceModel,
                systemVersion: app.systemVersion,
                appVersion: app.appVersion,
                systemLangCode: app.langCode,
                langPack: '',
                langCode: app.langCode,
                query: method));
      try {
        final r = await s.invoke(wrapped);
        _initDone = true;
        return r;
      } on RpcError catch (e) {
        final to = e.value;
        if (hop == 0 && e.code == 303 && to != null) {
          await _switchTo(to);
          continue;
        }
        rethrow;
      }
    }
  }

  /// Talk to another data centre from now on (a login that moved).
  Future<void> moveTo(int newDc) => _switchTo(newDc);

  Future<void> _switchTo(int newDc) async {
    final old = _session;
    _session = null;
    await _updSub?.cancel();
    await old?.close();
    dc = newDc;
  }

  Future<void> close() async {
    _closing = true;
    stopListening();
    await _updSub?.cancel();
    await _session?.close();
    _session = null;
    await _updates.close();
  }
}
