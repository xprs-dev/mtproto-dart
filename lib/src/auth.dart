// Logging a user account in: phone, code (it arrives in the person's
// Telegram app or by SMS), then the two-step password when the account has
// one (core.telegram.org/api/auth).
import 'dart:convert';
import 'dart:typed_data';

import 'package:t/t.dart' as t;

import 'client.dart';
import 'session.dart';
import 'srp.dart';

/// Where a login stands between the person's answers.
sealed class LoginStep {}

class NeedCode extends LoginStep {
  NeedCode(this.phone, this.codeHash, this.length, this.via);
  final String phone, codeHash;
  final int? length;
  final String via; // app, sms, call, ...
}

class NeedPassword extends LoginStep {
  NeedPassword(this.hint);
  final String? hint;
}

class NeedSignUp extends LoginStep {}

class LoggedIn extends LoginStep {
  LoggedIn(this.user);
  final t.User user;
}

/// A QR login in progress: show [url] as a QR code; the person scans it in
/// the Telegram app (Settings, Devices, Link Desktop Device). It expires at
/// [expires]; ask [TgAuth.qrLogin] again for a fresh one.
class NeedQrScan extends LoginStep {
  NeedQrScan(this.token, this.expires);
  final List<int> token;
  final DateTime expires;
  String get url => 'tg://login?token=${base64Url.encode(token).replaceAll('=', '')}';
}

/// Telegram's word that a QR code was scanned: ask [TgAuth.qrLogin] again.
bool isLoginTokenUpdate(Object u) => u is t.UpdateLoginToken;

class TgAuth {
  TgAuth(this.c);
  final TgClient c;

  Future<NeedCode> sendCode(String phone) async {
    final digits = phone.replaceAll(RegExp(r'[^0-9]'), '');
    final s = await c.call(t.AuthSendCode(
        phoneNumber: digits,
        apiId: c.app.apiId,
        apiHash: c.app.apiHash,
        settings: t.CodeSettings(
            allowFlashcall: false,
            currentNumber: false,
            allowAppHash: false,
            allowMissedCall: false,
            allowFirebase: false,
            unknownNumber: false))) as t.AuthSentCode;
    final type = s.type;
    final len = switch (type) {
      t.AuthSentCodeTypeApp(:final length) => length,
      t.AuthSentCodeTypeSms(:final length) => length,
      t.AuthSentCodeTypeCall(:final length) => length,
      _ => null,
    };
    final via = switch (type) {
      t.AuthSentCodeTypeApp() => 'app',
      t.AuthSentCodeTypeSms() => 'sms',
      t.AuthSentCodeTypeCall() => 'call',
      _ => 'other',
    };
    return NeedCode(digits, s.phoneCodeHash, len, via);
  }

  /// The code from [NeedCode]: logged in, or a password or sign-up needed.
  Future<LoginStep> signIn(NeedCode step, String code) async {
    try {
      final r = await c.call(t.AuthSignIn(
          phoneNumber: step.phone,
          phoneCodeHash: step.codeHash,
          phoneCode: code.trim()));
      if (r is t.AuthAuthorizationSignUpRequired) return NeedSignUp();
      return LoggedIn((r as t.AuthAuthorization).user as t.User);
    } on RpcError catch (e) {
      if (e.message != 'SESSION_PASSWORD_NEEDED') rethrow;
      final pw = await c.call(t.AccountGetPassword()) as t.AccountPassword;
      return NeedPassword(pw.hint);
    }
  }

  /// The two-step password. [offThread] runs the SRP answer (PBKDF2, about a
  /// second of CPU) where the host wants it; the default runs it inline.
  Future<LoggedIn> checkPassword(String password,
      {Future<SrpAnswer> Function(SrpAnswer Function() work)? offThread}) async {
    final pw = await c.call(t.AccountGetPassword()) as t.AccountPassword;
    final algo = pw.currentAlgo;
    if (algo is! t.PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow ||
        pw.srpB == null ||
        pw.srpId == null) {
      throw StateError('unsupported password algorithm');
    }
    final input = SrpInput(
        salt1: algo.salt1,
        salt2: algo.salt2,
        g: algo.g,
        p: algo.p,
        srpB: pw.srpB!,
        srpId: pw.srpId!);
    SrpAnswer work() => srpAnswer(password, input);
    final ans = offThread != null ? await offThread(work) : work();
    final r = await c.call(t.AuthCheckPassword(
        password: t.InputCheckPasswordSRP(srpId: ans.srpId, a: ans.a, m1: ans.m1)));
    return LoggedIn((r as t.AuthAuthorization).user as t.User);
  }

  /// A QR login: a token to show, or logged in already when the person
  /// scanned the last one (Telegram says so with an updateLoginToken, after
  /// which this is asked again). A two-step password still applies.
  Future<LoginStep> qrLogin({List<int> exceptIds = const []}) async {
    try {
      var r = await c.call(t.AuthExportLoginToken(
          apiId: c.app.apiId, apiHash: c.app.apiHash, exceptIds: exceptIds));
      if (r is t.AuthLoginTokenMigrateTo) {
        await c.moveTo(r.dcId);
        r = await c.call(t.AuthImportLoginToken(token: r.token));
      }
      if (r is t.AuthLoginToken) return NeedQrScan(r.token, r.expires);
      if (r is t.AuthLoginTokenSuccess) {
        final a = r.authorization;
        if (a is t.AuthAuthorization) return LoggedIn(a.user as t.User);
        return NeedSignUp();
      }
      throw StateError('unexpected answer ${r.runtimeType}');
    } on RpcError catch (e) {
      if (e.message != 'SESSION_PASSWORD_NEEDED') rethrow;
      final pw = await c.call(t.AccountGetPassword()) as t.AccountPassword;
      return NeedPassword(pw.hint);
    }
  }

  /// Logged in elsewhere: approve another device's QR [token] (what the
  /// Telegram app does when it scans one).
  Future<void> acceptQr(List<int> token) =>
      c.call(t.AuthAcceptLoginToken(token: Uint8List.fromList(token)));

  /// Ends this device's session on the account.
  Future<void> logOut() => c.call(t.AuthLogOut());
}
