import 'dart:developer' as developer;

import 'package:flutter/foundation.dart';

import '../vpn/vpn_gateway.dart' show VpnGatewayException;
import 'settings_gateway.dart';
import 'settings_models.dart';

/// UI-side copy of the settings. The native side validates and stores; this
/// object only shows what the engine last confirmed and never edits settings
/// on its own.
class SettingsController extends ChangeNotifier {
  SettingsController(this.gateway);

  final SettingsGateway gateway;

  static const String _loadFailedMessage = '설정을 불러오지 못했습니다.';
  static const String _requestFailedMessage = '요청을 처리하지 못했습니다.';
  static const String restartNotice = '일부 변경은 보호를 껐다가 다시 켜야 적용됩니다.';

  SettingsBundle? _bundle;
  String? _loadError;
  bool _loading = false;
  bool _busy = false;
  bool _restartPending = false;
  bool _disposed = false;

  SettingsBundle? get bundle => _bundle;

  /// Why the last [load] failed, or null.
  String? get loadError => _loadError;

  bool get loading => _loading;

  /// True while a change is being applied.
  bool get busy => _busy;

  /// Set when a change needs a reconnect to take full effect.
  bool get restartPending => _restartPending;

  void dismissRestartNotice() {
    _restartPending = false;
    _notify();
  }

  Future<void> load() async {
    if (_loading) return;
    _loading = true;
    _loadError = null;
    _notify();
    try {
      _bundle = await gateway.load();
    } on VpnGatewayException catch (e) {
      _loadError = e.message;
    } on Object catch (e, st) {
      _log('load failed', e, st);
      _loadError = _loadFailedMessage;
    } finally {
      _loading = false;
      _notify();
    }
  }

  /// Applies [changes]. Returns an error message for the user, or null.
  Future<String?> patch(Map<String, Object?> changes) =>
      _change(() => gateway.save(changes));

  Future<String?> addCustomServer(CustomServerForm form) =>
      _change(() => gateway.addCustomServer(form));

  Future<String?> removeCustomServer(String id) =>
      _change(() => gateway.removeCustomServer(id));

  /// Returns an error message for the user, or null.
  Future<String?> importList(ListKind kind, String url) async {
    try {
      final r = await gateway.importList(kind, url);
      _adoptLists(r.adsList, r.trackersList);
      return null;
    } on VpnGatewayException catch (e) {
      return e.message;
    } on Object catch (e, st) {
      _log('import failed', e, st);
      return _requestFailedMessage;
    }
  }

  Future<String?> clearList(ListKind kind) async {
    try {
      final r = await gateway.clearList(kind);
      _adoptLists(r.adsList, r.trackersList);
      return null;
    } on VpnGatewayException catch (e) {
      return e.message;
    } on Object catch (e, st) {
      _log('clear list failed', e, st);
      return _requestFailedMessage;
    }
  }

  void _adoptLists(ListInfo? ads, ListInfo? trackers) {
    final current = _bundle;
    if (current != null) _bundle = current.withLists(ads, trackers);
    _notify();
  }

  Future<String?> _change(Future<SaveResult> Function() call) async {
    if (_busy) return '이전 변경을 처리하는 중입니다. 잠시 후 다시 시도해 주세요.';
    _busy = true;
    _notify();
    try {
      final result = await call();
      final current = _bundle;
      if (current != null) _bundle = current.withSettings(result.settings);
      if (result.restartRequired) _restartPending = true;
      return null;
    } on VpnGatewayException catch (e) {
      return e.message;
    } on Object catch (e, st) {
      _log('change failed', e, st);
      return _requestFailedMessage;
    } finally {
      _busy = false;
      _notify();
    }
  }

  void _log(String what, Object error, StackTrace stackTrace) {
    developer.log(
      what,
      name: 'crocodile.settings',
      error: error,
      stackTrace: stackTrace,
      level: 1000,
    );
  }

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}
