import 'package:crocodile_https/core/settings/settings_models.dart';
import 'package:crocodile_https/core/vpn/vpn_snapshot.dart';
import 'package:crocodile_https/core/vpn/vpn_snapshot_codec.dart';
import 'package:crocodile_https/core/vpn/vpn_status.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_settings_gateway.dart';

Map<String, Object?> _settings([Map<String, Object?> overrides = const {}]) {
  final base = Map<String, Object?>.from(
    sampleBundleMap()['settings']! as Map,
  );
  return {...base, ...overrides};
}

void main() {
  group('SettingsBundle', () {
    test('parses what the Kotlin bridge sends', () {
      final bundle = SettingsBundle.fromMap(
        sampleBundleMap(blockIpv6: true, protectionActive: true),
      );

      expect(bundle.settings.providerId, 'cloudflare');
      expect(bundle.settings.blockAds, isTrue);
      expect(bundle.settings.blockIpv6, isTrue);
      expect(bundle.settings.blockResponse, BlockResponse.nullIp);
      expect(bundle.settings.userBlock, ['ads.example.com']);
      expect(bundle.settings.userAllow, isEmpty);
      expect(bundle.settings.selectedCustom, isNull);
      expect(bundle.protectionActive, isTrue);
      expect(bundle.adsList, isNull);
      expect(bundle.selectedProvider!.name, 'Cloudflare');

      final dot = bundle.providers.first.servers.last;
      expect(dot.protocol, DnsProtocol.dot);
      expect(dot.endpointLabel, 'one.one.one.one:853');
      expect(bundle.providers.first.servers.first.endpointLabel,
          'cloudflare-dns.com:443/dns-query');
      expect(bundle.providers.last.filtering, isTrue);
    });

    test('a selected custom server is found by id', () {
      final bundle = SettingsBundle.fromMap(
        sampleBundleMap(
          selectedCustomId: 'custom-1',
          customServers: [
            sampleServerMap('custom-1', 'Mine', 'dot', 'dns.example.net', 853),
          ],
        ),
      );

      expect(bundle.settings.selectedCustom!.name, 'Mine');
    });

    test('a selection that points at nothing is not a server', () {
      final bundle = SettingsBundle.fromMap(
        sampleBundleMap(selectedCustomId: 'custom-gone'),
      );

      expect(bundle.settings.selectedCustom, isNull);
    });

    test('list info carries entries and import time', () {
      final map = sampleBundleMap();
      map['lists'] = {
        'ads': {'entries': 120, 'importedAtMillis': 1766066820000},
        'trackers': null,
      };

      final bundle = SettingsBundle.fromMap(map);

      expect(bundle.adsList!.entries, 120);
      expect(bundle.adsList!.importedAt.millisecondsSinceEpoch, 1766066820000);
      expect(bundle.listInfo(ListKind.ads), same(bundle.adsList));
      expect(bundle.listInfo(ListKind.trackers), isNull);
    });

    test('an unknown block mode falls back to the safe default', () {
      final settings = DnsSettings.fromMap(_settings({'blockMode': 'weird'}));

      expect(settings.blockResponse, BlockResponse.nullIp);
      expect(BlockResponse.fromWire('nxdomain'), BlockResponse.nxdomain);
    });

    test('wrong shapes are rejected, never guessed', () {
      expect(() => DnsSettings.fromMap('x'), throwsFormatException);
      expect(() => DnsSettings.fromMap(_settings({'blockAds': 'yes'})),
          throwsFormatException);
      expect(() => DnsSettings.fromMap(_settings({'userBlock': 'a.com'})),
          throwsFormatException);
      expect(
        () => DnsSettings.fromMap(_settings({
          'customServers': [
            sampleServerMap('c', 'n', 'ftp', 'h.example', 1),
          ],
        })),
        throwsFormatException,
      );
      expect(() => SettingsBundle.fromMap({'settings': _settings()}),
          throwsFormatException);
    });
  });

  group('CustomServerForm', () {
    test('omits an empty port and path so the native defaults apply', () {
      const form = CustomServerForm(
        name: 'Mine',
        protocol: DnsProtocol.dot,
        host: 'dns.example.net',
        path: '',
        bootstrapIps: '192.0.2.53',
      );

      expect(form.toMap(), {
        'name': 'Mine',
        'protocol': 'dot',
        'host': 'dns.example.net',
        'bootstrapIps': '192.0.2.53',
      });
    });

    test('sends port and path when given', () {
      const form = CustomServerForm(
        name: 'Mine',
        protocol: DnsProtocol.doh,
        host: 'dns.example.net',
        port: 8443,
        path: '/q',
      );

      expect(form.toMap(), {
        'name': 'Mine',
        'protocol': 'doh',
        'host': 'dns.example.net',
        'port': 8443,
        'path': '/q',
        'bootstrapIps': '',
      });
    });
  });

  group('statistics', () {
    test('parses the stats answer', () {
      final stats = StatsBundle.fromMap(sampleStatsMap());

      expect(stats.running, isTrue);
      expect(stats.stats.total, 1234);
      expect(stats.stats.blocked, 56);
      expect(stats.stats.averageLatency, const Duration(milliseconds: 42));
      expect(stats.servers.single.failureRate, closeTo(0.0909, 1e-9));
      expect(stats.servers.single.averageLatency,
          const Duration(microseconds: 30500));
      expect(stats.servers.single.lastFailure, 'timeout');
      expect(stats.recentEnabled, isFalse);
      expect(stats.recent, isEmpty);
    });

    test('the relay counters are read when present and are zero when absent (bypass off)', () {
      final off = StatsBundle.fromMap(sampleStatsMap()).stats;
      expect(off.relayUsed, isFalse);
      expect(off.relayConnections, 0);

      final on = StatsBundle.fromMap(sampleStatsMap(relay: true)).stats;
      expect(on.relayUsed, isTrue);
      expect(on.relayConnections, 321);
      expect(on.relayFailures, 4);
      expect(on.relaySplits, 300);
      expect(on.relayFallbacks, 5);
      expect(on.relayActive, 17);
    });

    test('the connection bypass setting is parsed', () {
      expect(SettingsBundle.fromMap(sampleBundleMap()).settings.connectionBypass,
          isFalse);
      expect(
        SettingsBundle.fromMap(sampleBundleMap(connectionBypass: true))
            .settings
            .connectionBypass,
        isTrue,
      );
    });

    test('the per-app, auto-connect, auto-update and log settings are parsed', () {
      final defaults = SettingsBundle.fromMap(sampleBundleMap()).settings;
      expect(defaults.appFilterMode, AppFilterMode.all);
      expect(defaults.appFilterPackages, isEmpty);
      expect(defaults.autoConnect, isFalse);
      expect(defaults.listAutoUpdate, isFalse);
      expect(defaults.connectionLogEnabled, isFalse);

      final on = SettingsBundle.fromMap(sampleBundleMap(
        autoConnect: true,
        listAutoUpdate: true,
        connectionLogEnabled: true,
        appFilterMode: 'only',
        appFilterPackages: ['com.example.a'],
      )).settings;
      expect(on.appFilterMode, AppFilterMode.only);
      expect(on.appFilterPackages, ['com.example.a']);
      expect(on.autoConnect, isTrue);
      expect(on.listAutoUpdate, isTrue);
      expect(on.connectionLogEnabled, isTrue);
    });

    test('an unknown app filter mode falls back to every app', () {
      expect(AppFilterMode.fromWire('nonsense'), AppFilterMode.all);
      expect(AppFilterMode.fromWire(null), AppFilterMode.all);
    });

    test('list info says whether its address is known', () {
      expect(
        ListInfo.fromMapOrNull({'entries': 5, 'importedAtMillis': 1})!.hasSource,
        isFalse,
      );
      expect(
        ListInfo.fromMapOrNull(
          {'entries': 5, 'importedAtMillis': 1, 'hasSource': true},
        )!
            .hasSource,
        isTrue,
      );
    });

    test('log lines and apps are parsed in the shape the engine sends', () {
      final log = LogBundle.fromMap({
        'enabled': true,
        'sizeBytes': 128,
        'entries': [
          {'atMillis': 1000, 'level': 'warn', 'category': '엔진', 'message': 'm'},
          {'atMillis': 2000, 'level': 'strange', 'category': 'c', 'message': 'n'},
        ],
      });
      expect(log.enabled, isTrue);
      expect(log.sizeBytes, 128);
      expect(log.lines[0].level, LogLevelView.warn);
      expect(log.lines[1].level, LogLevelView.info);

      final app = InstalledApp.fromMap(
        {'package': 'com.example.a', 'label': 'A', 'system': true},
      );
      expect(app.system, isTrue);
    });

    test('no measurement stays null instead of becoming zero', () {
      final stats = StatsBundle.fromMap(
        sampleStatsMap(running: false, measured: false),
      );

      expect(stats.running, isFalse);
      expect(stats.stats.averageLatency, isNull);
      expect(stats.servers.single.failureRate, isNull);
      expect(stats.servers.single.averageLatency, isNull);
      expect(stats.servers.single.lastFailure, isNull);
    });

    test('recent blocked entries keep their category', () {
      final map = sampleStatsMap(
        recentEnabled: true,
        recent: [
          {'domain': 'ads.example.com', 'category': 'ads', 'atMillis': 1000},
          {'domain': 't.example.com', 'category': 'trackers', 'atMillis': 2000},
          {'domain': 'u.example.com', 'category': 'user', 'atMillis': 3000},
        ],
      );

      final recent = StatsBundle.fromMap(map).recent;

      expect(recent.map((r) => r.categoryLabel), ['광고', '추적', '직접 차단']);
      expect(recent.first.at.millisecondsSinceEpoch, 1000);
    });

    test('every failure kind the engine can report has its own words', () {
      // Kotlin sends UpstreamFailure.Kind.name.lowercase().
      final words = {
        for (final kind in ['network', 'tls', 'timeout', 'protocol'])
          describeFailure(kind),
      };

      expect(words, hasLength(4));
      expect(words, isNot(contains(describeFailure(null))));
    });

    test('a benchmark with no success is reported as failed', () {
      final failed = BenchmarkOutcome.fromMap({
        'server': sampleServerMap('s', 'S', 'doh', 'h.example', 443),
        'coldMs': null,
        'warmMs': null,
        'successes': 0,
        'attempts': 3,
        'failure': 'tls',
      });

      expect(failed.allFailed, isTrue);
      expect(failed.cold, isNull);
      expect(failed.failure, 'tls');
    });
  });

  group('vpnSnapshotFromMap', () {
    test('parses an active snapshot', () {
      final snapshot = vpnSnapshotFromMap({
        'status': 'active',
        'errorMessage': null,
        'dnsName': 'Cloudflare',
        'dnsProtocol': 'dot',
        'dnsEndpoint': 'one.one.one.one',
        'averageLatencyMs': 12.5,
        'requests': 10,
        'blocked': 2,
      });

      expect(snapshot.status, VpnStatus.active);
      expect(
        snapshot.dnsServer,
        const DnsServerInfo(
          name: 'Cloudflare',
          protocol: DnsProtocol.dot,
          endpoint: 'one.one.one.one',
        ),
      );
      expect(snapshot.averageLatency, const Duration(microseconds: 12500));
      expect(snapshot.dnsRequests, 10);
      expect(snapshot.blockedRequests, 2);
    });

    test('an error message is only kept in the error state', () {
      final error = vpnSnapshotFromMap({
        'status': 'error',
        'errorMessage': '보호가 중단되었습니다.',
      });
      final stray = vpnSnapshotFromMap({
        'status': 'connecting',
        'errorMessage': 'old',
      });

      expect(error.errorMessage, '보호가 중단되었습니다.');
      expect(stray.errorMessage, isNull);
    });

    test('missing measurements stay missing', () {
      final snapshot = vpnSnapshotFromMap({'status': 'disconnected'});

      expect(snapshot.dnsServer, isNull);
      expect(snapshot.averageLatency, isNull);
      expect(snapshot.dnsRequests, 0);
    });

    test('an unknown status or a non-map is an error, not a guess', () {
      expect(() => vpnSnapshotFromMap({'status': 'protected'}),
          throwsFormatException);
      expect(() => vpnSnapshotFromMap('active'), throwsFormatException);
      expect(() => vpnSnapshotFromMap(null), throwsFormatException);
    });

    test('a server with an unknown protocol is dropped, not shown', () {
      final snapshot = vpnSnapshotFromMap({
        'status': 'active',
        'dnsName': 'X',
        'dnsProtocol': 'plain',
        'dnsEndpoint': 'x.example',
      });

      expect(snapshot.dnsServer, isNull);
    });
  });
}
