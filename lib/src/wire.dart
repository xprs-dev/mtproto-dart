// Little helpers for the bytes MTProto puts around TL objects. The objects
// themselves are package:t's (generated from Telegram's public schema).
import 'dart:typed_data';

import 'package:t/t.dart' as t;

/// Serializes one TL object to bytes.
Uint8List tlBytes(t.TlObject o) {
  final b = <int>[];
  o.serialize(b);
  return Uint8List.fromList(b);
}

/// Reads one boxed TL object from [bytes].
t.TlObject tlRead(Uint8List bytes) => t.BinaryReader(bytes).readObject();

/// TL `bytes` encoding: length prefix and padding to 4.
Uint8List tlBytesField(List<int> v) {
  final out = BytesBuilder();
  if (v.length < 254) {
    out.addByte(v.length);
  } else {
    out.add([254, v.length & 0xff, (v.length >> 8) & 0xff, (v.length >> 16) & 0xff]);
  }
  out.add(v);
  while (out.length % 4 != 0) {
    out.addByte(0);
  }
  return out.toBytes();
}

Uint8List le32(int v) =>
    (ByteData(4)..setInt32(0, v, Endian.little)).buffer.asUint8List();
Uint8List le64(int v) =>
    (ByteData(8)..setInt64(0, v, Endian.little)).buffer.asUint8List();
int rd32(List<int> b, int o) =>
    ByteData.sublistView(Uint8List.fromList(b.sublist(o, o + 4)))
        .getInt32(0, Endian.little);
int rd64(List<int> b, int o) =>
    ByteData.sublistView(Uint8List.fromList(b.sublist(o, o + 8)))
        .getInt64(0, Endian.little);
