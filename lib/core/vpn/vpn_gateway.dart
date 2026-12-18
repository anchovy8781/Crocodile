import 'vpn_snapshot.dart';

/// A request to the native engine was rejected or could not be delivered.
/// [message] is user-facing Korean text and must not contain sensitive data.
class VpnGatewayException implements Exception {
  const VpnGatewayException(this.message);

  final String message;

  @override
  String toString() => 'VpnGatewayException: $message';
}

/// Boundary between the Flutter UI and the native VPN engine.
///
/// Step 3 provides the MethodChannel/EventChannel implementation. Until then
/// the app uses [UnavailableVpnGateway], which is honest about the engine
/// being absent.
abstract interface class VpnGateway {
  /// Push updates from the engine.
  Stream<VpnSnapshot> get snapshots;

  /// Pull the engine's current state (app start, resume, reconciliation).
  Future<VpnSnapshot> currentSnapshot();

  /// Ask the engine to connect. Progress is reported through [snapshots].
  /// Throws [VpnGatewayException] if the request cannot be fulfilled.
  Future<void> connect();

  /// Ask the engine to disconnect or cancel a connection attempt.
  Future<void> disconnect();
}

/// Used while no native engine exists. It never reports a connected state and
/// answers every connect request with an error.
final class UnavailableVpnGateway implements VpnGateway {
  const UnavailableVpnGateway();

  static const String reason =
      '네이티브 VPN 엔진이 아직 연결되지 않았습니다. (개발 1단계: UI만 구현됨)';

  @override
  Stream<VpnSnapshot> get snapshots => Stream<VpnSnapshot>.empty();

  @override
  Future<VpnSnapshot> currentSnapshot() async =>
      const VpnSnapshot.disconnected();

  @override
  Future<void> connect() =>
      Future<void>.error(const VpnGatewayException(reason));

  @override
  Future<void> disconnect() async {}
}
