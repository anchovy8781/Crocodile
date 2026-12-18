import 'package:crocodile_https/core/format/formatters.dart';
import 'package:crocodile_https/core/vpn/vpn_snapshot.dart';
import 'package:crocodile_https/core/vpn/vpn_status.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('VpnStatus', () {
    test('has exactly the five states of the spec with Korean labels', () {
      expect(VpnStatus.values.map((s) => s.label), [
        '연결 안 됨',
        '연결 준비 중',
        '연결 중',
        '보호 활성화',
        '연결 오류',
      ]);
    });

    test('only preparing and connecting are transitional', () {
      expect(
        VpnStatus.values.where((s) => s.isTransitional),
        [VpnStatus.preparing, VpnStatus.connecting],
      );
    });

    test('only active counts as protected', () {
      expect(VpnStatus.values.where((s) => s.isActive), [VpnStatus.active]);
    });

    test('a tap disconnects when running or in progress, otherwise connects',
        () {
      expect(VpnStatus.disconnected.tapDisconnects, isFalse);
      expect(VpnStatus.error.tapDisconnects, isFalse);
      expect(VpnStatus.preparing.tapDisconnects, isTrue);
      expect(VpnStatus.connecting.tapDisconnects, isTrue);
      expect(VpnStatus.active.tapDisconnects, isTrue);
    });
  });

  group('VpnSnapshot', () {
    test('disconnected snapshot carries no measurements', () {
      const snapshot = VpnSnapshot.disconnected();

      expect(snapshot.status, VpnStatus.disconnected);
      expect(snapshot.dnsServer, isNull);
      expect(snapshot.averageLatency, isNull);
      expect(snapshot.dnsRequests, 0);
      expect(snapshot.blockedRequests, 0);
    });

    test('failed snapshot is an error with its message', () {
      const snapshot = VpnSnapshot.failed('원인');

      expect(snapshot.status, VpnStatus.error);
      expect(snapshot.errorMessage, '원인');
    });

    test('equality is by value', () {
      const a = VpnSnapshot(
        status: VpnStatus.active,
        dnsServer: DnsServerInfo(
          name: 'X',
          protocol: DnsProtocol.dot,
          endpoint: 'x.example.test',
        ),
        averageLatency: Duration(milliseconds: 10),
        dnsRequests: 5,
        blockedRequests: 1,
      );
      const b = VpnSnapshot(
        status: VpnStatus.active,
        dnsServer: DnsServerInfo(
          name: 'X',
          protocol: DnsProtocol.dot,
          endpoint: 'x.example.test',
        ),
        averageLatency: Duration(milliseconds: 10),
        dnsRequests: 5,
        blockedRequests: 1,
      );

      expect(a, b);
      expect(a.hashCode, b.hashCode);
      expect(a == const VpnSnapshot.disconnected(), isFalse);
    });

    test('DNS protocol labels', () {
      expect(DnsProtocol.doh.label, 'DoH');
      expect(DnsProtocol.dot.label, 'DoT');
    });
  });

  group('formatCount', () {
    test('groups thousands', () {
      expect(formatCount(0), '0');
      expect(formatCount(999), '999');
      expect(formatCount(1000), '1,000');
      expect(formatCount(1234567), '1,234,567');
      expect(formatCount(-12345), '-12,345');
    });
  });

  group('formatLatency', () {
    test('shows a dash when there is no measurement', () {
      expect(formatLatency(null), noValue);
    });

    test('formats milliseconds and seconds', () {
      expect(formatLatency(const Duration(microseconds: 3200)), '3.2 ms');
      expect(formatLatency(const Duration(milliseconds: 42)), '42 ms');
      expect(formatLatency(const Duration(milliseconds: 1500)), '1.5 s');
      expect(
        formatLatency(const Duration(microseconds: 999600)),
        '1.0 s',
      );
    });
  });
}
