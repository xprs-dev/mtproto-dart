// Logging a user account in: phone, code (it arrives in the person's
// Telegram app or by SMS), then the two-step password when the account has
// one (core.telegram.org/api/auth).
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
}
