import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

typedef _SdFreeStringNative = Void Function(Pointer<Utf8>);
typedef _SdFreeStringDart = void Function(Pointer<Utf8>);

typedef _SdSendFileNative = Int32 Function(
  Pointer<Utf8> host,
  Uint16 port,
  Pointer<Utf8> pin,
  Pointer<Utf8> filePath,
  Int32 useTcp,
  Pointer<Void> progressCb,
  Pointer<Void> userData,
  Pointer<Utf8> errBuf,
  Uint32 errBufLen,
);
typedef _SdSendFileDart = int Function(
  Pointer<Utf8> host,
  int port,
  Pointer<Utf8> pin,
  Pointer<Utf8> filePath,
  int useTcp,
  Pointer<Void> progressCb,
  Pointer<Void> userData,
  Pointer<Utf8> errBuf,
  int errBufLen,
);

typedef _SdReceiveFileNative = Int32 Function(
  Uint16 port,
  Pointer<Utf8> pin,
  Pointer<Utf8> outputDir,
  Int32 useTcp,
  Pointer<Void> progressCb,
  Pointer<Void> userData,
  Pointer<Utf8> errBuf,
  Uint32 errBufLen,
);
typedef _SdReceiveFileDart = int Function(
  int port,
  Pointer<Utf8> pin,
  Pointer<Utf8> outputDir,
  int useTcp,
  Pointer<Void> progressCb,
  Pointer<Void> userData,
  Pointer<Utf8> errBuf,
  int errBufLen,
);

typedef _SdDiscoverLanNative = Pointer<Utf8> Function(
  Uint32 timeoutMs,
  Pointer<Utf8> errBuf,
  Uint32 errBufLen,
);
typedef _SdDiscoverLanDart = Pointer<Utf8> Function(
  int timeoutMs,
  Pointer<Utf8> errBuf,
  int errBufLen,
);

typedef _SdStunProbeNative = Pointer<Utf8> Function(
  Pointer<Utf8> serverHost,
  Uint16 stunUdpPort,
  Pointer<Utf8> errBuf,
  Uint32 errBufLen,
);
typedef _SdStunProbeDart = Pointer<Utf8> Function(
  Pointer<Utf8> serverHost,
  int stunUdpPort,
  Pointer<Utf8> errBuf,
  int errBufLen,
);

typedef _SdDropUploadNative = Int32 Function(
  Pointer<Utf8> serverHost,
  Uint16 serverPort,
  Pointer<Utf8> username,
  Pointer<Utf8> password,
  Pointer<Utf8> dropId,
  Pointer<Utf8> pin,
  Pointer<Utf8> filePath,
  Uint32 ttlSeconds,
  Int32 burnAfterDownload,
  Pointer<Utf8> errBuf,
  Uint32 errBufLen,
);
typedef _SdDropUploadDart = int Function(
  Pointer<Utf8> serverHost,
  int serverPort,
  Pointer<Utf8> username,
  Pointer<Utf8> password,
  Pointer<Utf8> dropId,
  Pointer<Utf8> pin,
  Pointer<Utf8> filePath,
  int ttlSeconds,
  int burnAfterDownload,
  Pointer<Utf8> errBuf,
  int errBufLen,
);

typedef _SdDropFetchNative = Int32 Function(
  Pointer<Utf8> serverHost,
  Uint16 serverPort,
  Pointer<Utf8> dropId,
  Pointer<Utf8> pin,
  Pointer<Utf8> outputPath,
  Pointer<Utf8> errBuf,
  Uint32 errBufLen,
);
typedef _SdDropFetchDart = int Function(
  Pointer<Utf8> serverHost,
  int serverPort,
  Pointer<Utf8> dropId,
  Pointer<Utf8> pin,
  Pointer<Utf8> outputPath,
  Pointer<Utf8> errBuf,
  int errBufLen,
);

class LanPeer {
  LanPeer({
    required this.deviceId,
    required this.deviceName,
    required this.address,
    required this.port,
  });

  factory LanPeer.fromJson(Map<String, dynamic> json) => LanPeer(
        deviceId: json['device_id'] as String,
        deviceName: json['device_name'] as String,
        address: json['address'] as String,
        port: (json['port'] as num).toInt(),
      );

  final String deviceId;
  final String deviceName;
  final String address;
  final int port;
}

class _Bindings {
  _Bindings() : lib = _openLibrary() {
    freeString = lib.lookupFunction<_SdFreeStringNative, _SdFreeStringDart>('sd_free_string');
    sendFile = lib.lookupFunction<_SdSendFileNative, _SdSendFileDart>('sd_send_file');
    receiveFile = lib.lookupFunction<_SdReceiveFileNative, _SdReceiveFileDart>('sd_receive_file');
    discoverLan = lib.lookupFunction<_SdDiscoverLanNative, _SdDiscoverLanDart>('sd_discover_lan');
    stunProbe = lib.lookupFunction<_SdStunProbeNative, _SdStunProbeDart>('sd_stun_probe');
    dropUpload = lib.lookupFunction<_SdDropUploadNative, _SdDropUploadDart>('sd_drop_upload');
    dropFetch = lib.lookupFunction<_SdDropFetchNative, _SdDropFetchDart>('sd_drop_fetch');
  }

  final DynamicLibrary lib;
  late final _SdFreeStringDart freeString;
  late final _SdSendFileDart sendFile;
  late final _SdReceiveFileDart receiveFile;
  late final _SdDiscoverLanDart discoverLan;
  late final _SdStunProbeDart stunProbe;
  late final _SdDropUploadDart dropUpload;
  late final _SdDropFetchDart dropFetch;

  static DynamicLibrary _openLibrary() {
    if (Platform.isWindows) {
      return DynamicLibrary.open('securedrop_core.dll');
    }
    if (Platform.isMacOS) {
      return DynamicLibrary.open('libsecuredrop_core.dylib');
    }
    if (Platform.isLinux) {
      const localBuildPath = '../build/src/core/libsecuredrop_core.so';
      if (File(localBuildPath).existsSync()) {
        return DynamicLibrary.open(localBuildPath);
      }
      return DynamicLibrary.open('libsecuredrop_core.so');
    }
    return DynamicLibrary.open('libsecuredrop_core.so');
  }
}

/// High-level async Dart wrapper around C++ `securedrop_core` using `Isolate.run`.
class SecureDropCore {
  static Future<List<LanPeer>> discoverLan({int timeoutMs = 3000}) {
    return Isolate.run(() {
      final b = _Bindings();
      final errBuf = calloc<Uint8>(512).cast<Utf8>();
      try {
        final ptr = b.discoverLan(timeoutMs, errBuf, 512);
        if (ptr == nullptr) {
          throw Exception(errBuf.toDartString());
        }
        try {
          final raw = jsonDecode(ptr.toDartString()) as List<dynamic>;
          return raw.map((e) => LanPeer.fromJson(e as Map<String, dynamic>)).toList();
        } finally {
          b.freeString(ptr);
        }
      } finally {
        calloc.free(errBuf);
      }
    });
  }

  static Future<void> sendFile({
    required String host,
    required int port,
    required String pin,
    required String filePath,
    bool useTcp = false,
  }) {
    return Isolate.run(() {
      final b = _Bindings();
      final cHost = host.toNativeUtf8();
      final cPin = pin.toNativeUtf8();
      final cPath = filePath.toNativeUtf8();
      final errBuf = calloc<Uint8>(512).cast<Utf8>();
      try {
        final rc = b.sendFile(
          cHost,
          port,
          cPin,
          cPath,
          useTcp ? 1 : 0,
          nullptr,
          nullptr,
          errBuf,
          512,
        );
        if (rc != 0) {
          throw Exception(errBuf.toDartString());
        }
      } finally {
        calloc.free(cHost);
        calloc.free(cPin);
        calloc.free(cPath);
        calloc.free(errBuf);
      }
    });
  }

  static Future<void> receiveFile({
    required int port,
    required String pin,
    required String outputDir,
    bool useTcp = false,
  }) {
    return Isolate.run(() {
      final b = _Bindings();
      final cPin = pin.toNativeUtf8();
      final cOut = outputDir.toNativeUtf8();
      final errBuf = calloc<Uint8>(512).cast<Utf8>();
      try {
        final rc = b.receiveFile(
          port,
          cPin,
          cOut,
          useTcp ? 1 : 0,
          nullptr,
          nullptr,
          errBuf,
          512,
        );
        if (rc != 0) {
          throw Exception(errBuf.toDartString());
        }
      } finally {
        calloc.free(cPin);
        calloc.free(cOut);
        calloc.free(errBuf);
      }
    });
  }

  static Future<String> stunProbe({
    required String serverHost,
    required int stunUdpPort,
  }) {
    return Isolate.run(() {
      final b = _Bindings();
      final cHost = serverHost.toNativeUtf8();
      final errBuf = calloc<Uint8>(512).cast<Utf8>();
      try {
        final ptr = b.stunProbe(cHost, stunUdpPort, errBuf, 512);
        if (ptr == nullptr) {
          throw Exception(errBuf.toDartString());
        }
        try {
          return ptr.toDartString();
        } finally {
          b.freeString(ptr);
        }
      } finally {
        calloc.free(cHost);
        calloc.free(errBuf);
      }
    });
  }

  static Future<void> uploadDrop({
    required String serverHost,
    required int serverPort,
    required String username,
    required String password,
    required String dropId,
    required String pin,
    required String filePath,
    int ttlSeconds = 3600,
    bool burnAfterDownload = true,
  }) {
    return Isolate.run(() {
      final b = _Bindings();
      final cHost = serverHost.toNativeUtf8();
      final cUser = username.toNativeUtf8();
      final cPass = password.toNativeUtf8();
      final cId = dropId.toNativeUtf8();
      final cPin = pin.toNativeUtf8();
      final cPath = filePath.toNativeUtf8();
      final errBuf = calloc<Uint8>(512).cast<Utf8>();
      try {
        final rc = b.dropUpload(
          cHost,
          serverPort,
          cUser,
          cPass,
          cId,
          cPin,
          cPath,
          ttlSeconds,
          burnAfterDownload ? 1 : 0,
          errBuf,
          512,
        );
        if (rc != 0) {
          throw Exception(errBuf.toDartString());
        }
      } finally {
        calloc.free(cHost);
        calloc.free(cUser);
        calloc.free(cPass);
        calloc.free(cId);
        calloc.free(cPin);
        calloc.free(cPath);
        calloc.free(errBuf);
      }
    });
  }

  static Future<void> fetchDrop({
    required String serverHost,
    required int serverPort,
    required String dropId,
    required String pin,
    required String outputPath,
  }) {
    return Isolate.run(() {
      final b = _Bindings();
      final cHost = serverHost.toNativeUtf8();
      final cId = dropId.toNativeUtf8();
      final cPin = pin.toNativeUtf8();
      final cOut = outputPath.toNativeUtf8();
      final errBuf = calloc<Uint8>(512).cast<Utf8>();
      try {
        final rc = b.dropFetch(
          cHost,
          serverPort,
          cId,
          cPin,
          cOut,
          errBuf,
          512,
        );
        if (rc != 0) {
          throw Exception(errBuf.toDartString());
        }
      } finally {
        calloc.free(cHost);
        calloc.free(cId);
        calloc.free(cPin);
        calloc.free(cOut);
        calloc.free(errBuf);
      }
    });
  }
}
