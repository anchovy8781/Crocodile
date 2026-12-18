import 'package:flutter/services.dart';

import 'vpn_gateway.dart';

/// Channel names shared with the Kotlin side (android platform/VpnBridge.kt).
const String nativeMethodChannel = 'app.crocodile.crocodile_https/vpn';
const String nativeEventChannel = 'app.crocodile.crocodile_https/vpn/events';

const String _noEngineMessage = '이 기기에서는 네이티브 VPN 엔진을 사용할 수 없습니다.';
const String _fallbackMessage = '요청을 처리하지 못했습니다.';

/// Calls the native side and turns channel failures into [VpnGatewayException]
/// with a user-facing Korean message. The native messages never contain DNS
/// names or other user data.
Future<Object?> invokeNative(
  MethodChannel channel,
  String method, [
  Object? arguments,
]) async {
  try {
    return await channel.invokeMethod<Object?>(method, arguments);
  } on PlatformException catch (e) {
    throw VpnGatewayException(e.message ?? _fallbackMessage);
  } on MissingPluginException {
    throw const VpnGatewayException(_noEngineMessage);
  }
}
