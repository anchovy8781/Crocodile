import 'dart:async';

import 'package:flutter/services.dart';

import 'native_channels.dart';
import 'vpn_gateway.dart';
import 'vpn_snapshot.dart';
import 'vpn_snapshot_codec.dart';

/// [VpnGateway] backed by the Kotlin VpnService (MethodChannel + EventChannel).
///
/// It only forwards. The connection state shown in the UI is whatever the
/// native state machine reports; nothing here promotes or invents a state.
final class MethodChannelVpnGateway implements VpnGateway {
  MethodChannelVpnGateway({MethodChannel? method, EventChannel? events})
      : _method = method ?? const MethodChannel(nativeMethodChannel),
        _events = events ?? const EventChannel(nativeEventChannel);

  final MethodChannel _method;
  final EventChannel _events;

  @override
  Stream<VpnSnapshot> get snapshots =>
      _events.receiveBroadcastStream().map(vpnSnapshotFromMap);

  @override
  Future<VpnSnapshot> currentSnapshot() async =>
      vpnSnapshotFromMap(await invokeNative(_method, 'getSnapshot'));

  @override
  Future<void> connect() async {
    await invokeNative(_method, 'connect');
  }

  @override
  Future<void> disconnect() async {
    await invokeNative(_method, 'disconnect');
  }
}
