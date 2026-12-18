import 'dart:async';

import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:crocodile_https/core/vpn/vpn_snapshot.dart';

/// Scriptable stand-in for the native engine. Lives in test/ only; the app
/// never ships a fake engine.
class FakeVpnGateway implements VpnGateway {
  FakeVpnGateway({VpnSnapshot initial = const VpnSnapshot.disconnected()})
      : current = initial;

  /// What a `currentSnapshot()` pull returns.
  VpnSnapshot current;

  Future<void> Function()? onConnect;
  Future<void> Function()? onDisconnect;
  Future<VpnSnapshot> Function()? onCurrentSnapshot;

  int connectCalls = 0;
  int disconnectCalls = 0;
  int currentSnapshotCalls = 0;

  final StreamController<VpnSnapshot> _events =
      StreamController<VpnSnapshot>.broadcast(sync: true);

  /// Push an engine state change (also becomes the pull answer).
  void emit(VpnSnapshot snapshot) {
    current = snapshot;
    _events.add(snapshot);
  }

  void emitError(Object error) => _events.addError(error);

  @override
  Stream<VpnSnapshot> get snapshots => _events.stream;

  @override
  Future<VpnSnapshot> currentSnapshot() async {
    currentSnapshotCalls++;
    final handler = onCurrentSnapshot;
    if (handler != null) return handler();
    return current;
  }

  @override
  Future<void> connect() async {
    connectCalls++;
    await onConnect?.call();
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    await onDisconnect?.call();
  }

  Future<void> dispose() => _events.close();
}
