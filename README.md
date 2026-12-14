# mtproto-dart

Our own small MTProto 2.0 client for Telegram user accounts, in Dart. The
message format (TL) comes from package:t, generated from Telegram's public
schema; everything else is written here from the spec at core.telegram.org.

Done and checked against Telegram's servers (test and production):

- TCP transport, intermediate framing (`transport.dart`, `transport_io.dart`)
- session key by Diffie-Hellman with every check of the spec (`auth_key.dart`)
- MTProto 2.0 encryption, message ids, salts, acks, containers, gzip,
  bad_server_salt / bad_msg_notification corrections (`session.dart`)
- initConnection + invokeWithLayer, following X_MIGRATE_n (`client.dart`)

`dart run bin/probe.dart [test|prod]` makes a key and pings (no API ID).
`bin/play.dart` logs two accounts in and sends a message; it needs
`~/.config/xprs-telegram/api.env`. Telegram stopped making accounts for the
documented 99966XYYYY test numbers in 2026 (PHONE_CODE_INVALID on every test
DC, with every library), so login needs a real account.

Rules (app/docs/architecture.md): no polling (Telegram pushes; catch-up runs on
reconnect or a gap), dart:io only in `*_io.dart`, session keys never leave the
device.
