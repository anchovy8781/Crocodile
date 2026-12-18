import 'dart:async';

import 'package:crocodile_https/core/vpn/vpn_controller.dart';
import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:crocodile_https/core/vpn/vpn_snapshot.dart';
import 'package:crocodile_https/core/vpn/vpn_status.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_vpn_gateway.dart';

const _activeSnapshot = VpnSnapshot(
  status: VpnStatus.active,
  dnsServer: DnsServerInfo(
    name: 'Test DNS',
    protocol: DnsProtocol.doh,
    endpoint: 'dns.example.test',
  ),
  averageLatency: Duration(milliseconds: 42),
  dnsRequests: 100,
  blockedRequests: 7,
);

void main() {
  group('VpnController', () {
    late FakeVpnGateway gateway;
    late VpnController controller;

    setUp(() {
      gateway = FakeVpnGateway();
      controller = VpnController(
        gateway,
        reconcileInterval: const Duration(milliseconds: 20),
      );
    });

    tearDown(() async {
      controller.dispose();
      await gateway.dispose();
    });

    test('start() adopts the engine state instead of assuming one', () async {
      gateway.current = _activeSnapshot;

      await controller.start();

      expect(controller.status, VpnStatus.active);
      expect(controller.snapshot, _activeSnapshot);
    });

    test('toggle() connects once and ignores taps while a request is pending',
        () async {
      final gate = Completer<void>();
      gateway.onConnect = () => gate.future;
      await controller.start();

      final first = controller.toggle();
      final second = controller.toggle();
      expect(controller.requestPending, isTrue);

      gate.complete();
      await first;
      await second;

      expect(gateway.connectCalls, 1);
      expect(controller.requestPending, isFalse);
    });

    test('mirrors the engine status sequence and nothing else', () async {
      final seen = <VpnStatus>[];
      controller.addListener(() => seen.add(controller.status));
      await controller.start();

      gateway.emit(const VpnSnapshot(status: VpnStatus.preparing));
      gateway.emit(const VpnSnapshot(status: VpnStatus.connecting));
      gateway.emit(_activeSnapshot);

      expect(seen, [
        VpnStatus.preparing,
        VpnStatus.connecting,
        VpnStatus.active,
      ]);
    });

    test('a rejected connect request becomes an error, never active',
        () async {
      gateway.onConnect =
          () async => throw const VpnGatewayException('VPN 권한이 거부되었습니다.');
      await controller.start();

      await controller.toggle();

      expect(controller.status, VpnStatus.error);
      expect(controller.snapshot.errorMessage, 'VPN 권한이 거부되었습니다.');
      expect(controller.requestPending, isFalse);
    });

    test('an unexpected failure becomes a generic error, never active',
        () async {
      gateway.onConnect = () async => throw StateError('boom');
      await controller.start();

      await controller.toggle();

      expect(controller.status, VpnStatus.error);
      expect(controller.snapshot.errorMessage, isNotEmpty);
      expect(controller.status.isActive, isFalse);
    });

    test('toggle() while active disconnects', () async {
      gateway.current = _activeSnapshot;
      await controller.start();

      await controller.toggle();

      expect(gateway.disconnectCalls, 1);
      expect(gateway.connectCalls, 0);
    });

    test('toggle() while connecting cancels instead of connecting again',
        () async {
      await controller.start();
      gateway.emit(const VpnSnapshot(status: VpnStatus.connecting));

      await controller.toggle();

      expect(gateway.disconnectCalls, 1);
      expect(gateway.connectCalls, 0);
    });

    test('toggle() after an error retries the connection', () async {
      var attempt = 0;
      gateway.onConnect = () async {
        attempt++;
        if (attempt == 1) throw const VpnGatewayException('first attempt');
      };
      await controller.start();

      await controller.toggle();
      expect(controller.status, VpnStatus.error);

      await controller.toggle();

      expect(gateway.connectCalls, 2);
      // The engine reported nothing new, so the UI follows the engine
      // (disconnected) and no longer shows the stale error.
      expect(controller.status, VpnStatus.disconnected);
    });

    test('an old pull result cannot overwrite a newer push event', () async {
      await controller.start();
      final pull = Completer<VpnSnapshot>();
      gateway.onCurrentSnapshot = () => pull.future;

      final reconciling = controller.reconcile();
      gateway.emit(_activeSnapshot);
      pull.complete(const VpnSnapshot.disconnected());
      await reconciling;

      expect(controller.status, VpnStatus.active);
    });

    test('a transitional state is reconciled when a push event was missed',
        () async {
      await controller.start();
      gateway.emit(const VpnSnapshot(status: VpnStatus.connecting));
      // The engine failed, but its push event never arrived.
      gateway.current = const VpnSnapshot.failed('엔진이 종료되었습니다.');

      await Future<void>.delayed(const Duration(milliseconds: 120));

      expect(controller.status, VpnStatus.error);
      expect(controller.snapshot.errorMessage, '엔진이 종료되었습니다.');
    });

    test('a failing state pull is reported as an error, not as protected',
        () async {
      gateway.current = _activeSnapshot;
      await controller.start();
      gateway.onCurrentSnapshot = () async => throw StateError('channel down');

      await controller.reconcile();

      expect(controller.status, VpnStatus.error);
    });

    test('a stream error is reported as an error', () async {
      await controller.start();

      gateway.emitError(StateError('stream broke'));

      expect(controller.status, VpnStatus.error);
    });

    test('events after dispose are ignored and do not throw', () async {
      await controller.start();
      controller.dispose();

      gateway.emit(_activeSnapshot);
      await controller.reconcile();

      expect(controller.status, VpnStatus.disconnected);
    });
  });

  group('UnavailableVpnGateway', () {
    test('never reaches active and explains why connecting fails', () async {
      final controller = VpnController(const UnavailableVpnGateway());
      addTearDown(controller.dispose);

      await controller.start();
      expect(controller.status, VpnStatus.disconnected);

      await controller.toggle();

      expect(controller.status, VpnStatus.error);
      expect(controller.snapshot.errorMessage, UnavailableVpnGateway.reason);
      expect(controller.status.isActive, isFalse);
    });
  });
}
