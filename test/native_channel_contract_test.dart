import 'package:crocodile_https/core/settings/method_channel_settings_gateway.dart';
import 'package:crocodile_https/core/settings/settings_models.dart';
import 'package:crocodile_https/core/vpn/method_channel_vpn_gateway.dart';
import 'package:crocodile_https/core/vpn/native_channels.dart';
import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:crocodile_https/core/vpn/vpn_snapshot.dart';
import 'package:crocodile_https/core/vpn/vpn_status.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_settings_gateway.dart';

/// These tests pin the Dart half of the contract with
/// android/.../platform/VpnBridge.kt: method names and argument names.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const channel = MethodChannel('test/crocodile/vpn');
  final calls = <MethodCall>[];
  Future<Object?> Function(MethodCall call) handler =
      (call) async => null;

  setUp(() {
    calls.clear();
    handler = (call) async => null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) {
      calls.add(call);
      return handler(call);
    });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  test('channel names match the Kotlin constants', () {
    expect(nativeMethodChannel, 'app.crocodile.crocodile_https/vpn');
    expect(nativeEventChannel, 'app.crocodile.crocodile_https/vpn/events');
  });

  group('MethodChannelSettingsGateway', () {
    test('load asks for getSettings and parses the answer', () async {
      handler = (call) async => sampleBundleMap();

      final bundle = await MethodChannelSettingsGateway(channel: channel).load();

      expect(calls.single.method, 'getSettings');
      expect(bundle.settings.providerId, 'cloudflare');
    });

    test('save sends the patch itself as the arguments', () async {
      handler = (call) async => {
            'settings': sampleBundleMap()['settings'],
            'restartRequired': true,
          };

      final result = await MethodChannelSettingsGateway(channel: channel)
          .save({'blockAds': false, 'selectedCustomId': null});

      expect(calls.single.method, 'saveSettings');
      expect(calls.single.arguments, {'blockAds': false, 'selectedCustomId': null});
      expect(result.restartRequired, isTrue);
    });

    test('add and remove custom server use the agreed argument names',
        () async {
      handler = (call) async => {
            'settings': sampleBundleMap()['settings'],
            'restartRequired': false,
            'id': 'custom-ab12cd34',
          };
      final gateway = MethodChannelSettingsGateway(channel: channel);

      final added = await gateway.addCustomServer(
        const CustomServerForm(
          name: 'Mine',
          protocol: DnsProtocol.doh,
          host: 'dns.example.net',
          bootstrapIps: '192.0.2.53',
        ),
      );
      await gateway.removeCustomServer('custom-ab12cd34');

      expect(added.addedServerId, 'custom-ab12cd34');
      expect(calls[0].method, 'addCustomServer');
      expect(calls[0].arguments, {
        'name': 'Mine',
        'protocol': 'doh',
        'host': 'dns.example.net',
        'bootstrapIps': '192.0.2.53',
      });
      expect(calls[1].method, 'removeCustomServer');
      expect(calls[1].arguments, {'id': 'custom-ab12cd34'});
    });

    test('stats, reset and benchmark', () async {
      handler = (call) async {
        switch (call.method) {
          case 'getStats':
            return sampleStatsMap();
          case 'benchmark':
            return {
              'server': sampleServerMap('s', 'S', 'doh', 'h.example', 443),
              'coldMs': 50.0,
              'warmMs': 10.0,
              'successes': 3,
              'attempts': 3,
              'failure': null,
            };
        }
        return null;
      };
      final gateway = MethodChannelSettingsGateway(channel: channel);

      final stats = await gateway.stats();
      await gateway.resetStats();
      final outcome = await gateway.benchmark('quad9-doh');

      expect(stats.stats.total, 1234);
      expect(outcome.successes, 3);
      expect(calls.map((c) => c.method), ['getStats', 'resetStats', 'benchmark']);
      expect(calls.last.arguments, {'serverId': 'quad9-doh'});
    });

    test('list import and clear use kind keys the native side parses',
        () async {
      handler = (call) async => {
            'entries': 7,
            'truncated': false,
            'lists': {
              'ads': {'entries': 7, 'importedAtMillis': 1000},
              'trackers': null,
            },
          };
      final gateway = MethodChannelSettingsGateway(channel: channel);

      final imported =
          await gateway.importList(ListKind.ads, 'https://x.example.test/a');
      await gateway.clearList(ListKind.trackers);

      expect(imported.entries, 7);
      expect(imported.adsList!.entries, 7);
      expect(calls[0].method, 'importList');
      expect(calls[0].arguments,
          {'kind': 'ads', 'url': 'https://x.example.test/a'});
      expect(calls[1].method, 'clearList');
      expect(calls[1].arguments, {'kind': 'trackers'});
    });

    test('apps and log calls use the Kotlin method names', () async {
      final gateway = MethodChannelSettingsGateway(channel: channel);

      handler = (call) async => {
            'apps': [
              {'package': 'com.example.a', 'label': 'A', 'system': false},
            ],
          };
      final apps = await gateway.listApps();
      expect(apps.single.package, 'com.example.a');
      expect(calls.last.method, 'listApps');

      handler = (call) async => {
            'enabled': true,
            'sizeBytes': 10,
            'entries': [
              {'atMillis': 1, 'level': 'info', 'category': 'c', 'message': 'm'},
            ],
          };
      final log = await gateway.loadLog();
      expect(log.lines.single.message, 'm');
      expect(calls.last.method, 'getLog');

      handler = (call) async =>
          {'enabled': true, 'sizeBytes': 0, 'entries': <Object?>[]};
      final cleared = await gateway.clearLog();
      expect(cleared.lines, isEmpty);
      expect(calls.last.method, 'clearLog');

      handler = (call) async => {'saved': true, 'bytes': 12};
      expect(await gateway.exportLog(), isTrue);
      expect(calls.last.method, 'exportLog');

      handler = (call) async => {'saved': false, 'bytes': 0};
      expect(await gateway.exportLog(), isFalse);
    });

    test('a native error becomes a user-facing exception with its message',
        () async {
      handler = (call) async => throw PlatformException(
            code: 'invalid',
            message: '올바르지 않은 도메인입니다: x',
          );

      expect(
        MethodChannelSettingsGateway(channel: channel).save({'userBlock': ['x']}),
        throwsA(
          isA<VpnGatewayException>()
              .having((e) => e.message, 'message', '올바르지 않은 도메인입니다: x'),
        ),
      );
    });

    test('with no native side at all the failure is explicit', () async {
      const lonely = MethodChannel('test/crocodile/nobody-home');

      expect(
        MethodChannelSettingsGateway(channel: lonely).load(),
        throwsA(isA<VpnGatewayException>()),
      );
    });
  });

  group('MethodChannelVpnGateway', () {
    test('currentSnapshot parses the native snapshot', () async {
      handler = (call) async => {
            'status': 'active',
            'dnsName': 'Cloudflare',
            'dnsProtocol': 'doh',
            'dnsEndpoint': 'cloudflare-dns.com',
            'averageLatencyMs': 20.0,
            'requests': 5,
            'blocked': 1,
          };

      final snapshot =
          await MethodChannelVpnGateway(method: channel).currentSnapshot();

      expect(calls.single.method, 'getSnapshot');
      expect(snapshot.status, VpnStatus.active);
      expect(snapshot.dnsRequests, 5);
    });

    test('connect and disconnect call the matching native methods', () async {
      final gateway = MethodChannelVpnGateway(method: channel);

      await gateway.connect();
      await gateway.disconnect();

      expect(calls.map((c) => c.method), ['connect', 'disconnect']);
    });

    test('a refusal from the native side is surfaced, not swallowed', () async {
      handler = (call) async => throw PlatformException(
            code: 'denied',
            message: 'VPN 연결 권한이 허용되지 않았습니다.',
          );

      expect(
        MethodChannelVpnGateway(method: channel).connect(),
        throwsA(
          isA<VpnGatewayException>().having(
            (e) => e.message,
            'message',
            'VPN 연결 권한이 허용되지 않았습니다.',
          ),
        ),
      );
    });

    test('a nonsense snapshot is a format error', () async {
      handler = (call) async => {'status': 'protected'};

      expect(
        MethodChannelVpnGateway(method: channel).currentSnapshot(),
        throwsFormatException,
      );
    });
  });
}
