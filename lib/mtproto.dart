/// A small MTProto 2.0 client for Telegram user accounts.
library;

export 'src/account.dart' show TgAccount, TgFile, TgMessage, TgTopic;
export 'src/auth.dart'
    show TgAuth, LoginStep, NeedCode, NeedPassword, NeedSignUp, NeedQrScan, LoggedIn, isLoginTokenUpdate;
export 'src/auth_key.dart' show AuthKey, AuthKeyError, createAuthKey;
export 'src/client.dart'
    show AppInfo, DcAddress, TgClient, Connector, productionDcs, testDcs;
export 'src/peers.dart' show PeerCache, PeerKind, TgPeer;
export 'src/session.dart' show MtOpenOffThread, MtSession, RpcError, RawResult;
export 'src/transport.dart' show MtTransport, TransportError;
