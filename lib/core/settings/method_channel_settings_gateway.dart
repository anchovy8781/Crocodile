import 'package:flutter/services.dart';

import '../vpn/native_channels.dart';
import 'settings_gateway.dart';
import 'settings_models.dart';

/// [SettingsGateway] backed by the Kotlin bridge (same MethodChannel as the
/// VPN gateway). Validation of every value happens natively; this class only
/// forwards and parses.
final class MethodChannelSettingsGateway implements SettingsGateway {
  MethodChannelSettingsGateway({MethodChannel? channel})
      : _channel = channel ?? const MethodChannel(nativeMethodChannel);

  final MethodChannel _channel;

  @override
  Future<SettingsBundle> load() async =>
      SettingsBundle.fromMap(await invokeNative(_channel, 'getSettings'));

  @override
  Future<SaveResult> save(Map<String, Object?> patch) async =>
      SaveResult.fromMap(await invokeNative(_channel, 'saveSettings', patch));

  @override
  Future<SaveResult> addCustomServer(CustomServerForm form) async =>
      SaveResult.fromMap(
        await invokeNative(_channel, 'addCustomServer', form.toMap()),
      );

  @override
  Future<SaveResult> removeCustomServer(String id) async => SaveResult.fromMap(
        await invokeNative(_channel, 'removeCustomServer', {'id': id}),
      );

  @override
  Future<StatsBundle> stats() async =>
      StatsBundle.fromMap(await invokeNative(_channel, 'getStats'));

  @override
  Future<void> resetStats() async {
    await invokeNative(_channel, 'resetStats');
  }

  @override
  Future<BenchmarkOutcome> benchmark(String serverId) async =>
      BenchmarkOutcome.fromMap(
        await invokeNative(_channel, 'benchmark', {'serverId': serverId}),
      );

  @override
  Future<ListImportResult> importList(ListKind kind, String url) async =>
      ListImportResult.fromMap(
        await invokeNative(
          _channel,
          'importList',
          {'kind': kind.wire, 'url': url},
        ),
      );

  @override
  Future<ListImportResult> clearList(ListKind kind) async =>
      ListImportResult.fromMap(
        await invokeNative(_channel, 'clearList', {'kind': kind.wire}),
      );
}
