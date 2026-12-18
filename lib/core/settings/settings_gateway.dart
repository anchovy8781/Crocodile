import '../vpn/vpn_gateway.dart' show VpnGatewayException;
import 'settings_models.dart';

/// Boundary between the settings screens and the native engine's storage and
/// measurement features. Failures are reported as [VpnGatewayException] with a
/// user-facing Korean message.
abstract interface class SettingsGateway {
  /// Settings, the built-in server catalog and imported list info.
  Future<SettingsBundle> load();

  /// Applies the fields present in [patch] (see the Kotlin `applyPatch`).
  Future<SaveResult> save(Map<String, Object?> patch);

  Future<SaveResult> addCustomServer(CustomServerForm form);

  Future<SaveResult> removeCustomServer(String id);

  /// Counters and per-server health of the running tunnel (all zero when off).
  Future<StatsBundle> stats();

  Future<void> resetStats();

  /// Measures one server with a few real queries. Started by the user only.
  Future<BenchmarkOutcome> benchmark(String serverId);

  /// Downloads a block list from an https address and starts using it.
  Future<ListImportResult> importList(ListKind kind, String url);

  Future<ListImportResult> clearList(ListKind kind);
}

/// Used when there is no native engine: every call fails honestly.
final class UnavailableSettingsGateway implements SettingsGateway {
  const UnavailableSettingsGateway();

  static const String reason = '네이티브 엔진이 연결되지 않아 설정을 사용할 수 없습니다.';

  Future<T> _fail<T>() => Future<T>.error(const VpnGatewayException(reason));

  @override
  Future<SettingsBundle> load() => _fail();

  @override
  Future<SaveResult> save(Map<String, Object?> patch) => _fail();

  @override
  Future<SaveResult> addCustomServer(CustomServerForm form) => _fail();

  @override
  Future<SaveResult> removeCustomServer(String id) => _fail();

  @override
  Future<StatsBundle> stats() => _fail();

  @override
  Future<void> resetStats() => _fail();

  @override
  Future<BenchmarkOutcome> benchmark(String serverId) => _fail();

  @override
  Future<ListImportResult> importList(ListKind kind, String url) => _fail();

  @override
  Future<ListImportResult> clearList(ListKind kind) => _fail();
}
