import 'dart:async';
import 'dart:developer' as developer;

import 'package:flutter/foundation.dart';

import 'vpn_gateway.dart';
import 'vpn_snapshot.dart';
import 'vpn_status.dart';

/// Holds the UI-side copy of the engine state.
///
/// Rules that keep the UI consistent with the real VPN state:
///  * The state only changes when the engine reports it (push or pull), or
///    when a request to the engine demonstrably failed (-> error).
///  * While a request is in flight further taps are ignored.
///  * While the engine is in a transitional state the controller periodically
///    pulls the engine state, so a missed push cannot leave the UI stuck.
///  * A pull that was started before a newer push arrived is discarded.
class VpnController extends ChangeNotifier {
  VpnController(
    this._gateway, {
    this.reconcileInterval = const Duration(seconds: 3),
  });

  static const String _statusUnknownMessage = 'VPN 엔진 상태를 확인하지 못했습니다.';
  static const String _streamFailedMessage = 'VPN 엔진 상태를 수신하지 못했습니다.';
  static const String _requestFailedMessage = '알 수 없는 오류로 요청을 처리하지 못했습니다.';

  final VpnGateway _gateway;
  final Duration reconcileInterval;

  VpnSnapshot _snapshot = const VpnSnapshot.disconnected();
  bool _requestPending = false;
  bool _disposed = false;
  int _eventSeq = 0;
  StreamSubscription<VpnSnapshot>? _subscription;
  Timer? _reconcileTimer;

  VpnSnapshot get snapshot => _snapshot;
  VpnStatus get status => _snapshot.status;

  /// True while a connect/disconnect request is being handled.
  bool get requestPending => _requestPending;

  /// Subscribe to engine updates and read the engine's current state.
  Future<void> start() async {
    _subscription ??= _gateway.snapshots.listen(
      _onSnapshot,
      onError: _onStreamError,
    );
    await reconcile();
  }

  /// Adopt the engine's current state.
  Future<void> reconcile() async {
    if (_disposed) return;
    final seqAtStart = _eventSeq;
    try {
      final truth = await _gateway.currentSnapshot();
      if (_disposed || seqAtStart != _eventSeq) return;
      _apply(truth);
    } on Object catch (e, st) {
      _logFailure('currentSnapshot failed', e, st);
      if (_disposed || seqAtStart != _eventSeq) return;
      _apply(const VpnSnapshot.failed(_statusUnknownMessage));
    }
  }

  /// Main button: connect, or disconnect / cancel when already running.
  Future<void> toggle() async {
    if (_requestPending || _disposed) return;
    _requestPending = true;
    notifyListeners();
    try {
      if (_snapshot.status.tapDisconnects) {
        await _gateway.disconnect();
      } else {
        await _gateway.connect();
      }
      // Show what the engine actually did with the request.
      await reconcile();
    } on VpnGatewayException catch (e) {
      _apply(VpnSnapshot.failed(e.message));
    } on Object catch (e, st) {
      _logFailure('request failed', e, st);
      _apply(const VpnSnapshot.failed(_requestFailedMessage));
    } finally {
      _requestPending = false;
      if (!_disposed) notifyListeners();
    }
  }

  void _onSnapshot(VpnSnapshot next) {
    _eventSeq++;
    _apply(next);
  }

  void _onStreamError(Object error, StackTrace stackTrace) {
    _logFailure('snapshot stream error', error, stackTrace);
    _eventSeq++;
    _apply(const VpnSnapshot.failed(_streamFailedMessage));
  }

  void _apply(VpnSnapshot next) {
    if (_disposed) return;
    final changed = next != _snapshot;
    _snapshot = next;
    _syncReconcileTimer();
    if (changed) notifyListeners();
  }

  void _syncReconcileTimer() {
    if (_snapshot.status.isTransitional) {
      _reconcileTimer ??= Timer.periodic(
        reconcileInterval,
        (_) => unawaited(reconcile()),
      );
    } else {
      _reconcileTimer?.cancel();
      _reconcileTimer = null;
    }
  }

  /// Logs the failure class and stack only. Messages here never contain DNS
  /// names or user data.
  void _logFailure(String what, Object error, StackTrace stackTrace) {
    developer.log(
      what,
      name: 'crocodile.vpn',
      error: error,
      stackTrace: stackTrace,
      level: 1000,
    );
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _reconcileTimer?.cancel();
    _reconcileTimer = null;
    unawaited(_subscription?.cancel());
    _subscription = null;
    super.dispose();
  }
}
