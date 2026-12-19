import 'dart:async';

import 'package:crocodile_https/core/settings/inspection_models.dart';
import 'package:crocodile_https/core/settings/settings_gateway.dart';
import 'package:crocodile_https/core/settings/settings_models.dart';

/// One built-in server in the exact shape the Kotlin bridge sends.
Map<String, Object?> sampleServerMap(
  String id,
  String name,
  String protocol,
  String host,
  int port, {
  bool filtering = false,
}) =>
    {
      'id': id,
      'name': name,
      'protocol': protocol,
      'host': host,
      'port': port,
      'path': '/dns-query',
      'bootstrapIps': ['1.1.1.1'],
      'filtering': filtering,
    };

/// Map in the exact shape the Kotlin bridge sends for `getSettings`.
Map<String, Object?> sampleBundleMap({
  bool blockAds = true,
  bool blockIpv6 = false,
  bool connectionBypass = false,
  bool autoConnect = false,
  bool listAutoUpdate = false,
  bool connectionLogEnabled = false,
  bool httpsInspection = false,
  String? inspectionProblem,
  String appFilterMode = 'all',
  List<String> appFilterPackages = const [],
  bool protectionActive = false,
  String providerId = 'cloudflare',
  List<Map<String, Object?>> customServers = const [],
  String? selectedCustomId,
}) {
  return <String, Object?>{
    'settings': <String, Object?>{
      'providerId': providerId,
      'preferDot': false,
      'providerFailover': false,
      'selectedCustomId': selectedCustomId,
      'customServers': customServers,
      'blockAds': blockAds,
      'blockTrackers': true,
      'blockMode': 'nullIp',
      'blockIpv6': blockIpv6,
      'connectionBypass': connectionBypass,
      'autoConnect': autoConnect,
      'listAutoUpdate': listAutoUpdate,
      'connectionLogEnabled': connectionLogEnabled,
      'httpsInspection': httpsInspection,
      'inspectionProblem': inspectionProblem,
      'appFilterMode': appFilterMode,
      'appFilterPackages': appFilterPackages,
      'recentBlockedEnabled': false,
      'userBlock': ['ads.example.com'],
      'userAllow': <String>[],
    },
    'catalog': <String, Object?>{
      'providers': <Object?>[
        <String, Object?>{
          'id': 'cloudflare',
          'name': 'Cloudflare',
          'description': '필터링 없는 공용 리졸버',
          'filtering': false,
          'servers': <Object?>[
            sampleServerMap(
                'cloudflare-doh', 'Cloudflare', 'doh', 'cloudflare-dns.com', 443),
            sampleServerMap(
                'cloudflare-dot', 'Cloudflare', 'dot', 'one.one.one.one', 853),
          ],
        },
        <String, Object?>{
          'id': 'quad9',
          'name': 'Quad9',
          'description': '악성 도메인 차단',
          'filtering': true,
          'servers': <Object?>[
            sampleServerMap('quad9-doh', 'Quad9', 'doh', 'dns.quad9.net', 443,
                filtering: true),
          ],
        },
      ],
    },
    'lists': <String, Object?>{'ads': null, 'trackers': null},
    'protectionActive': protectionActive,
  };
}

/// Map in the exact shape of the Kotlin `getStats` answer. With
/// [measured] false the numbers the engine cannot know are null, as it sends
/// them when nothing has been measured yet.
Map<String, Object?> sampleStatsMap({
  bool running = true,
  bool measured = true,
  bool recentEnabled = false,
  List<Map<String, Object?>> recent = const [],
  bool relay = false,
}) =>
    <String, Object?>{
      'running': running,
      'stats': <String, Object?>{
        'total': 1234,
        'blocked': 56,
        'forwarded': 1100,
        'cacheHits': 77,
        'failed': 3,
        'malformed': 1,
        'dropped': 2,
        'truncated': 0,
        'overloaded': 0,
        'averageLatencyMs': measured ? 42.0 : null,
        if (relay) ...<String, Object?>{
          'relayConnections': 321,
          'relayFailures': 4,
          'relaySplits': 300,
          'relayFallbacks': 5,
          'relayActive': 17,
        },
      },
      'servers': <Object?>[
        <String, Object?>{
          'server': sampleServerMap(
              'cloudflare-doh', 'Cloudflare', 'doh', 'cloudflare-dns.com', 443),
          'successes': 10,
          'failures': 1,
          'failureRate': measured ? 0.0909 : null,
          'averageLatencyMs': measured ? 30.5 : null,
          'coolingDown': false,
          'lastFailure': measured ? 'timeout' : null,
        },
      ],
      'recentEnabled': recentEnabled,
      'recent': recent,
    };

/// Scriptable stand-in for the native settings engine (tests only).
class FakeSettingsGateway implements SettingsGateway {
  FakeSettingsGateway({Map<String, Object?>? bundle})
      : bundleMap = bundle ?? sampleBundleMap();

  Map<String, Object?> bundleMap;
  Map<String, Object?> statsMapValue = sampleStatsMap();

  /// Every patch that reached [save], in order.
  final List<Map<String, Object?>> saved = [];
  final List<CustomServerForm> added = [];
  final List<({ListKind kind, String url})> imports = [];
  final List<ListKind> cleared = [];
  final List<String> benchmarked = [];

  /// What [listApps] answers.
  List<InstalledApp> apps = const [
    InstalledApp(package: 'com.example.browser', label: '브라우저', system: false),
    InstalledApp(package: 'com.example.chat', label: '메신저', system: false),
    InstalledApp(package: 'com.android.settings', label: '설정', system: true),
  ];

  /// What [loadLog] answers; [clearLog] empties it.
  List<LogLine> logLines = [
    LogLine(
      at: DateTime(2026, 12, 18, 22, 7),
      level: LogLevelView.info,
      category: '상태',
      message: '보호가 시작되었습니다',
    ),
    LogLine(
      at: DateTime(2026, 12, 18, 22, 9),
      level: LogLevelView.error,
      category: '엔진',
      message: '서버 응답 시간 초과',
    ),
  ];
  bool exportSaved = true;
  int exportCalls = 0;

  // ---- HTTPS inspection
  bool caExists = false;
  bool caInstalled = false;
  bool caExpired = false;
  bool protectionRunning = true;
  String inspectionStateWire = 'off';
  String? inspectionReason;
  List<Map<String, Object?>> captured = [];
  List<Map<String, Object?>> skippedSites = [];
  int createCaCalls = 0;
  int deleteCaCalls = 0;
  int clearInspectionCalls = 0;
  int exportCaCalls = 0;
  int openCertificateSettingsCalls = 0;
  bool exportCaSaved = true;
  Object? inspectionError;
  int clearLogCalls = 0;

  /// Thrown by the matching call when set.
  Object? saveError;
  Object? addError;
  Object? importError;
  Object? appsError;

  bool restartRequired = false;
  int loadCalls = 0;
  int resetCalls = 0;

  /// When set, [save] waits for it (to test overlapping changes).
  Future<void>? saveGate;

  @override
  Future<SettingsBundle> load() async {
    loadCalls++;
    return SettingsBundle.fromMap(bundleMap);
  }

  @override
  Future<SaveResult> save(Map<String, Object?> patch) async {
    final gate = saveGate;
    if (gate != null) await gate;
    final error = saveError;
    if (error != null) throw error;
    saved.add(patch);
    final settings = Map<String, Object?>.from(bundleMap['settings']! as Map)
      ..addAll(patch);
    bundleMap = {...bundleMap, 'settings': settings};
    return SaveResult(
      settings: DnsSettings.fromMap(settings),
      restartRequired: restartRequired,
    );
  }

  @override
  Future<SaveResult> addCustomServer(CustomServerForm form) async {
    added.add(form);
    final error = addError;
    if (error != null) throw error;
    return SaveResult(
      settings: DnsSettings.fromMap(bundleMap['settings']),
      restartRequired: false,
      addedServerId: 'custom-test',
    );
  }

  @override
  Future<SaveResult> removeCustomServer(String id) async => SaveResult(
        settings: DnsSettings.fromMap(bundleMap['settings']),
        restartRequired: false,
      );

  @override
  Future<StatsBundle> stats() async => StatsBundle.fromMap(statsMapValue);

  @override
  Future<void> resetStats() async {
    resetCalls++;
  }

  @override
  Future<BenchmarkOutcome> benchmark(String serverId) async {
    benchmarked.add(serverId);
    return BenchmarkOutcome.fromMap(<String, Object?>{
      'server': sampleServerMap(
          'cloudflare-doh', 'Cloudflare', 'doh', 'cloudflare-dns.com', 443),
      'coldMs': 80.0,
      'warmMs': 20.0,
      'successes': 3,
      'attempts': 3,
      'failureRate': 0.0,
      'failure': null,
    });
  }

  @override
  Future<ListImportResult> importList(ListKind kind, String url) async {
    imports.add((kind: kind, url: url));
    final error = importError;
    if (error != null) throw error;
    return ListImportResult(
      entries: 3,
      truncated: false,
      adsList: kind == ListKind.ads
          ? ListInfo(entries: 3, importedAt: DateTime(2026, 12, 18, 22, 7))
          : null,
      trackersList: null,
    );
  }

  @override
  Future<List<InstalledApp>> listApps() async {
    final error = appsError;
    if (error != null) throw error;
    return apps;
  }

  LogBundle _log() {
    final settings = bundleMap['settings']! as Map;
    return LogBundle(
      enabled: settings['connectionLogEnabled'] == true,
      sizeBytes: logLines.length * 64,
      lines: List.of(logLines),
    );
  }

  @override
  Future<LogBundle> loadLog() async => _log();

  @override
  Future<LogBundle> clearLog() async {
    clearLogCalls++;
    logLines = [];
    return _log();
  }

  @override
  Future<bool> exportLog() async {
    exportCalls++;
    return exportSaved;
  }

  InspectionBundle _inspection() {
    final settings = bundleMap['settings']! as Map;
    return InspectionBundle.fromMap({
      'enabled': settings['httpsInspection'] == true,
      'problem': settings['inspectionProblem'],
      'ca': {
        'exists': caExists,
        'installed': caInstalled,
        'expired': caExpired,
        'fingerprint': caExists ? 'AB:CD:EF:01' : null,
        'notAfterMillis': caExists ? DateTime(2027, 12, 18).millisecondsSinceEpoch : null,
      },
      'running': protectionRunning,
      'state': inspectionStateWire,
      'reason': inspectionReason,
      'inspectedConnections': captured.length,
      'entries': captured,
      'skipped': skippedSites,
    });
  }

  @override
  Future<InspectionBundle> loadInspection() async {
    final error = inspectionError;
    if (error != null) throw error;
    return _inspection();
  }

  @override
  Future<InspectionBundle> createInspectionCa() async {
    createCaCalls++;
    caExists = true;
    caInstalled = false;
    caExpired = false;
    return _inspection();
  }

  @override
  Future<InspectionBundle> deleteInspectionCa() async {
    deleteCaCalls++;
    caExists = false;
    caInstalled = false;
    final settings = Map<String, Object?>.from(bundleMap['settings']! as Map)
      ..['httpsInspection'] = false;
    bundleMap = {...bundleMap, 'settings': settings};
    return _inspection();
  }

  @override
  Future<InspectionBundle> clearInspection() async {
    clearInspectionCalls++;
    captured = [];
    skippedSites = [];
    return _inspection();
  }

  @override
  Future<bool> exportInspectionCa() async {
    exportCaCalls++;
    return exportCaSaved;
  }

  @override
  Future<void> openCertificateSettings() async {
    openCertificateSettingsCalls++;
  }

  @override
  Future<ListImportResult> clearList(ListKind kind) async {
    cleared.add(kind);
    return const ListImportResult(
      entries: 0,
      truncated: false,
      adsList: null,
      trackersList: null,
    );
  }
}
