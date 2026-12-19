import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:crocodile_https/core/vpn/vpn_snapshot.dart';
import 'package:crocodile_https/core/vpn/vpn_status.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_vpn_gateway.dart';
import 'support/pump_app.dart';

const _activeSnapshot = VpnSnapshot(
  status: VpnStatus.active,
  dnsServer: DnsServerInfo(
    name: 'Test DNS',
    protocol: DnsProtocol.doh,
    endpoint: 'dns.example.test',
  ),
  averageLatency: Duration(milliseconds: 42),
  dnsRequests: 1234,
  blockedRequests: 56,
);

void main() {
  testWidgets('first screen shows the disconnected state without fake data',
      (tester) async {
    await pumpApp(tester, const UnavailableVpnGateway());

    expect(find.text('Crocodile HTTPS'), findsOneWidget);
    expect(find.text('연결 안 됨'), findsOneWidget);
    expect(find.text('보호 상태: 비활성'), findsOneWidget);
    expect(find.text('보호 활성화'), findsNothing);
    // DNS server and average latency have no measurement yet.
    expect(find.text('—'), findsNWidgets(2));
    expect(find.byTooltip('설정'), findsOneWidget);
    expect(find.byKey(const Key('connect-button')), findsOneWidget);
  });

  testWidgets('connecting without an engine shows an error, never protection',
      (tester) async {
    await pumpApp(tester, const UnavailableVpnGateway());

    await tester.tap(find.byKey(const Key('connect-button')));
    await tester.pump();
    await tester.pump();

    expect(find.text('연결 오류'), findsOneWidget);
    expect(find.text(UnavailableVpnGateway.reason), findsOneWidget);
    expect(find.text('보호 상태: 보호되지 않음'), findsOneWidget);
    expect(find.text('보호 활성화'), findsNothing);
  });

  testWidgets('renders exactly what the engine reports', (tester) async {
    final gateway = FakeVpnGateway();
    addTearDown(gateway.dispose);
    await pumpApp(tester, gateway);

    gateway.emit(_activeSnapshot);
    await tester.pump();

    expect(find.text('보호 활성화'), findsOneWidget);
    expect(find.text('보호 상태: 활성'), findsOneWidget);
    expect(find.text('Test DNS'), findsOneWidget);
    expect(find.text('DoH · dns.example.test'), findsOneWidget);
    expect(find.text('42 ms'), findsOneWidget);
    expect(find.text('56'), findsOneWidget);
    expect(find.textContaining('1,234'), findsOneWidget);
  });

  testWidgets('shows progress while the engine is connecting', (tester) async {
    final gateway = FakeVpnGateway();
    addTearDown(gateway.dispose);
    await pumpApp(tester, gateway);

    gateway.emit(const VpnSnapshot(status: VpnStatus.preparing));
    await tester.pump();
    expect(find.text('연결 준비 중'), findsOneWidget);
    expect(find.byType(CircularProgressIndicator), findsOneWidget);

    gateway.emit(const VpnSnapshot(status: VpnStatus.connecting));
    await tester.pump();
    expect(find.text('연결 중'), findsOneWidget);
    expect(find.text('보호 상태: 확인 중'), findsOneWidget);
    expect(find.text('보호 활성화'), findsNothing);

    // Leave the transitional state so no ticker keeps running.
    gateway.emit(const VpnSnapshot.disconnected());
    await tester.pump();
    expect(find.byType(CircularProgressIndicator), findsNothing);
  });

  testWidgets('about page shows the app name and version', (tester) async {
    await pumpApp(
      tester,
      const UnavailableVpnGateway(),
      size: const Size(412, 1600),
    );

    await openSettings(tester);
    await tapText(tester, '앱 정보');

    expect(find.text('버전 0.1.0'), findsOneWidget);
    expect(find.text('기본 상태에서는 HTTPS 트래픽을 복호화하지 않습니다.'), findsOneWidget);
    expect(find.textContaining('HTTPS 검사(베타)에서만'), findsOneWidget);
  });
}
