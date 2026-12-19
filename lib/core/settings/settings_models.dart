import 'package:flutter/foundation.dart' show immutable;

import '../vpn/vpn_snapshot.dart' show DnsProtocol;
import 'map_reader.dart';

DnsProtocol _protocolOf(Object? value) => switch (value) {
      'doh' => DnsProtocol.doh,
      'dot' => DnsProtocol.dot,
      _ => throw const FormatException('unknown protocol'),
    };

/// What a blocked name is answered with.
enum BlockResponse {
  nullIp('nullIp', '0.0.0.0 / :: 로 응답', '앱이 즉시 실패하여 재시도 지연이 짧습니다.'),
  nxdomain('nxdomain', 'NXDOMAIN(없는 도메인)으로 응답', '도메인이 존재하지 않는 것으로 처리됩니다.');

  const BlockResponse(this.wire, this.label, this.caption);

  final String wire;
  final String label;
  final String caption;

  static BlockResponse fromWire(Object? value) => BlockResponse.values
      .firstWhere((e) => e.wire == value, orElse: () => BlockResponse.nullIp);
}

/// Which apps the VPN covers.
enum AppFilterMode {
  all('all', '모든 앱', '이 기기의 모든 앱을 보호합니다.'),
  exclude('exclude', '선택한 앱만 제외', '고른 앱은 보호하지 않고 그대로 인터넷에 연결합니다.'),
  only('only', '선택한 앱만 보호', '고른 앱만 보호합니다. 나머지 앱은 보호되지 않습니다.');

  const AppFilterMode(this.wire, this.label, this.caption);

  final String wire;
  final String label;
  final String caption;

  static AppFilterMode fromWire(Object? value) => AppFilterMode.values
      .firstWhere((e) => e.wire == value, orElse: () => AppFilterMode.all);
}

/// Which imported block list a request refers to.
enum ListKind {
  ads('ads', '광고 차단 목록'),
  trackers('trackers', '추적 차단 목록');

  const ListKind(this.wire, this.label);

  final String wire;
  final String label;
}

/// One encrypted DNS endpoint (built-in or user-defined).
@immutable
class DnsServerConfig {
  const DnsServerConfig({
    required this.id,
    required this.name,
    required this.protocol,
    required this.host,
    required this.port,
    required this.path,
    required this.bootstrapIps,
    required this.filtering,
  });

  factory DnsServerConfig.fromMap(Object? raw) {
    final m = asMap(raw, 'server');
    return DnsServerConfig(
      id: asString(m['id'], 'server.id'),
      name: asString(m['name'], 'server.name'),
      protocol: _protocolOf(m['protocol']),
      host: asString(m['host'], 'server.host'),
      port: asInt(m['port'], 'server.port'),
      path: asStringOrNull(m['path']) ?? '/dns-query',
      bootstrapIps: [
        for (final ip in asList(m['bootstrapIps'] ?? const <Object?>[], 'ips'))
          asString(ip, 'server.bootstrapIp'),
      ],
      filtering: m['filtering'] == true,
    );
  }

  final String id;
  final String name;
  final DnsProtocol protocol;
  final String host;
  final int port;
  final String path;
  final List<String> bootstrapIps;
  final bool filtering;

  /// "host:port/path" for DoH, "host:port" for DoT.
  String get endpointLabel => protocol == DnsProtocol.doh
      ? '$host:$port$path'
      : '$host:$port';
}

@immutable
class DnsProvider {
  const DnsProvider({
    required this.id,
    required this.name,
    required this.description,
    required this.filtering,
    required this.servers,
  });

  factory DnsProvider.fromMap(Object? raw) {
    final m = asMap(raw, 'provider');
    return DnsProvider(
      id: asString(m['id'], 'provider.id'),
      name: asString(m['name'], 'provider.name'),
      description: asString(m['description'], 'provider.description'),
      filtering: m['filtering'] == true,
      servers: [
        for (final s in asList(m['servers'], 'provider.servers'))
          DnsServerConfig.fromMap(s),
      ],
    );
  }

  final String id;
  final String name;
  final String description;
  final bool filtering;
  final List<DnsServerConfig> servers;
}

@immutable
class ListInfo {
  const ListInfo({
    required this.entries,
    required this.importedAt,
    this.hasSource = false,
  });

  static ListInfo? fromMapOrNull(Object? raw) {
    if (raw == null) return null;
    final m = asMap(raw, 'list');
    return ListInfo(
      entries: asInt(m['entries'], 'list.entries'),
      importedAt: DateTime.fromMillisecondsSinceEpoch(
        asInt(m['importedAtMillis'], 'list.importedAt'),
      ),
      hasSource: m['hasSource'] == true,
    );
  }

  final int entries;
  final DateTime importedAt;

  /// True when the address the list came from is known, so it can be updated automatically.
  final bool hasSource;
}

@immutable
class DnsSettings {
  const DnsSettings({
    required this.providerId,
    required this.preferDot,
    required this.providerFailover,
    required this.selectedCustomId,
    required this.customServers,
    required this.blockAds,
    required this.blockTrackers,
    required this.blockResponse,
    required this.blockIpv6,
    required this.connectionBypass,
    required this.recentBlockedEnabled,
    required this.userBlock,
    required this.userAllow,
    this.appFilterMode = AppFilterMode.all,
    this.appFilterPackages = const [],
    this.autoConnect = false,
    this.listAutoUpdate = false,
    this.connectionLogEnabled = false,
    this.httpsInspection = false,
    this.inspectionProblem,
  });

  factory DnsSettings.fromMap(Object? raw) {
    final m = asMap(raw, 'settings');
    List<String> strings(String key) => [
          for (final v in asList(m[key], key)) asString(v, key),
        ];
    return DnsSettings(
      providerId: asString(m['providerId'], 'providerId'),
      preferDot: asBool(m['preferDot'], 'preferDot'),
      providerFailover: asBool(m['providerFailover'], 'providerFailover'),
      selectedCustomId: asStringOrNull(m['selectedCustomId']),
      customServers: [
        for (final s in asList(m['customServers'], 'customServers'))
          DnsServerConfig.fromMap(s),
      ],
      blockAds: asBool(m['blockAds'], 'blockAds'),
      blockTrackers: asBool(m['blockTrackers'], 'blockTrackers'),
      blockResponse: BlockResponse.fromWire(m['blockMode']),
      blockIpv6: asBool(m['blockIpv6'], 'blockIpv6'),
      connectionBypass: asBool(m['connectionBypass'], 'connectionBypass'),
      recentBlockedEnabled:
          asBool(m['recentBlockedEnabled'], 'recentBlockedEnabled'),
      userBlock: strings('userBlock'),
      userAllow: strings('userAllow'),
      appFilterMode: AppFilterMode.fromWire(m['appFilterMode']),
      appFilterPackages: m['appFilterPackages'] is List
          ? strings('appFilterPackages')
          : const [],
      autoConnect: m['autoConnect'] == true,
      listAutoUpdate: m['listAutoUpdate'] == true,
      connectionLogEnabled: m['connectionLogEnabled'] == true,
      httpsInspection: m['httpsInspection'] == true,
      inspectionProblem: asStringOrNull(m['inspectionProblem']),
    );
  }

  final String providerId;
  final bool preferDot;
  final bool providerFailover;
  final String? selectedCustomId;
  final List<DnsServerConfig> customServers;
  final bool blockAds;
  final bool blockTrackers;
  final BlockResponse blockResponse;
  final bool blockIpv6;

  /// Experimental: every connection is relayed by the app and the first TLS record is sent in several segments.
  final bool connectionBypass;
  final bool recentBlockedEnabled;
  final List<String> userBlock;
  final List<String> userAllow;

  /// Which apps the tunnel covers, and the apps that mode refers to.
  final AppFilterMode appFilterMode;
  final List<String> appFilterPackages;

  /// Reconnect by itself after a reboot or an app update.
  final bool autoConnect;

  /// Download the imported block lists again about once a day.
  final bool listAutoUpdate;

  /// Keep a local, name-free log of connection events.
  final bool connectionLogEnabled;

  /// HTTPS inspection (beta) is switched on.
  final bool httpsInspection;

  /// Why inspection cannot be used with the current settings, or null.
  final String? inspectionProblem;

  DnsServerConfig? get selectedCustom {
    final id = selectedCustomId;
    if (id == null) return null;
    for (final s in customServers) {
      if (s.id == id) return s;
    }
    return null;
  }
}

/// Everything the settings screens need, loaded in one call.
@immutable
class SettingsBundle {
  const SettingsBundle({
    required this.settings,
    required this.providers,
    required this.adsList,
    required this.trackersList,
    required this.protectionActive,
  });

  factory SettingsBundle.fromMap(Object? raw) {
    final m = asMap(raw, 'bundle');
    final lists = asMap(m['lists'], 'lists');
    return SettingsBundle(
      settings: DnsSettings.fromMap(m['settings']),
      providers: [
        for (final p in asList(
          asMap(m['catalog'], 'catalog')['providers'],
          'providers',
        ))
          DnsProvider.fromMap(p),
      ],
      adsList: ListInfo.fromMapOrNull(lists['ads']),
      trackersList: ListInfo.fromMapOrNull(lists['trackers']),
      protectionActive: m['protectionActive'] == true,
    );
  }

  final DnsSettings settings;
  final List<DnsProvider> providers;
  final ListInfo? adsList;
  final ListInfo? trackersList;
  final bool protectionActive;

  DnsProvider? get selectedProvider {
    for (final p in providers) {
      if (p.id == settings.providerId) return p;
    }
    return null;
  }

  SettingsBundle withSettings(DnsSettings next) => SettingsBundle(
        settings: next,
        providers: providers,
        adsList: adsList,
        trackersList: trackersList,
        protectionActive: protectionActive,
      );

  SettingsBundle withLists(ListInfo? ads, ListInfo? trackers) => SettingsBundle(
        settings: settings,
        providers: providers,
        adsList: ads,
        trackersList: trackers,
        protectionActive: protectionActive,
      );

  ListInfo? listInfo(ListKind kind) =>
      kind == ListKind.ads ? adsList : trackersList;
}

/// Answer to a settings change.
@immutable
class SaveResult {
  const SaveResult({
    required this.settings,
    required this.restartRequired,
    this.addedServerId,
  });

  factory SaveResult.fromMap(Object? raw) {
    final m = asMap(raw, 'save result');
    return SaveResult(
      settings: DnsSettings.fromMap(m['settings']),
      restartRequired: m['restartRequired'] == true,
      addedServerId: asStringOrNull(m['id']),
    );
  }

  final DnsSettings settings;

  /// Some change only takes effect after reconnecting (the IPv6 route).
  final bool restartRequired;
  final String? addedServerId;
}

/// Add-server form as sent to the native validator.
@immutable
class CustomServerForm {
  const CustomServerForm({
    required this.name,
    required this.protocol,
    required this.host,
    this.port,
    this.path,
    this.bootstrapIps = '',
  });

  final String name;
  final DnsProtocol protocol;
  final String host;
  final int? port;
  final String? path;

  /// Comma or space separated IP literals (required when [host] is a name).
  final String bootstrapIps;

  Map<String, Object?> toMap() => <String, Object?>{
        'name': name,
        'protocol': protocol == DnsProtocol.doh ? 'doh' : 'dot',
        'host': host,
        if (port != null) 'port': port,
        if (path != null && path!.isNotEmpty) 'path': path,
        'bootstrapIps': bootstrapIps,
      };
}

@immutable
class ConnectionStats {
  const ConnectionStats({
    required this.total,
    required this.blocked,
    required this.forwarded,
    required this.failed,
    required this.malformed,
    required this.dropped,
    required this.averageLatency,
    this.relayConnections = 0,
    this.relayFailures = 0,
    this.relaySplits = 0,
    this.relayFallbacks = 0,
    this.relayActive = 0,
    this.cacheHits = 0,
  });

  factory ConnectionStats.fromMap(Object? raw) {
    final m = asMap(raw, 'stats');
    return ConnectionStats(
      total: asInt(m['total'], 'total'),
      blocked: asInt(m['blocked'], 'blocked'),
      forwarded: asInt(m['forwarded'], 'forwarded'),
      failed: asInt(m['failed'], 'failed'),
      malformed: asInt(m['malformed'], 'malformed'),
      dropped: asInt(m['dropped'], 'dropped'),
      averageLatency: millisToDuration(m['averageLatencyMs']),
      relayConnections: _countOrZero(m['relayConnections']),
      relayFailures: _countOrZero(m['relayFailures']),
      relaySplits: _countOrZero(m['relaySplits']),
      relayFallbacks: _countOrZero(m['relayFallbacks']),
      relayActive: _countOrZero(m['relayActive']),
      cacheHits: _countOrZero(m['cacheHits']),
    );
  }

  final int total;
  final int blocked;
  final int forwarded;
  final int failed;
  final int malformed;
  final int dropped;
  final Duration? averageLatency;

  /// Connections opened through the connection bypass (all zero while it is off).
  final int relayConnections;
  final int relayFailures;
  final int relaySplits;

  /// Connections whose first packet got no answer and was sent again another way.
  final int relayFallbacks;
  final int relayActive;

  /// Requests answered from the engine's in-memory cache (not counted in [forwarded]).
  final int cacheHits;

  bool get relayUsed => relayConnections > 0 || relayFailures > 0 || relayActive > 0;

  static int _countOrZero(Object? v) => v is num ? v.toInt() : 0;
}

/// Why an upstream exchange failed, in words for the UI.
String describeFailure(String? kind) => switch (kind) {
      'tls' => '인증서·TLS 오류',
      'timeout' => '응답 시간 초과',
      'protocol' => '잘못된 응답',
      'network' => '연결 실패',
      _ => '알 수 없는 오류',
    };

@immutable
class ServerHealth {
  const ServerHealth({
    required this.server,
    required this.successes,
    required this.failures,
    required this.failureRate,
    required this.averageLatency,
    required this.coolingDown,
    required this.lastFailure,
  });

  factory ServerHealth.fromMap(Object? raw) {
    final m = asMap(raw, 'health');
    return ServerHealth(
      server: DnsServerConfig.fromMap(m['server']),
      successes: asInt(m['successes'], 'successes'),
      failures: asInt(m['failures'], 'failures'),
      failureRate: asDoubleOrNull(m['failureRate']),
      averageLatency: millisToDuration(m['averageLatencyMs']),
      coolingDown: m['coolingDown'] == true,
      lastFailure: asStringOrNull(m['lastFailure']),
    );
  }

  final DnsServerConfig server;
  final int successes;
  final int failures;
  final double? failureRate;
  final Duration? averageLatency;
  final bool coolingDown;
  final String? lastFailure;
}

@immutable
class RecentBlock {
  const RecentBlock({
    required this.domain,
    required this.category,
    required this.at,
  });

  factory RecentBlock.fromMap(Object? raw) {
    final m = asMap(raw, 'recent');
    return RecentBlock(
      domain: asString(m['domain'], 'domain'),
      category: asString(m['category'], 'category'),
      at: DateTime.fromMillisecondsSinceEpoch(asInt(m['atMillis'], 'atMillis')),
    );
  }

  final String domain;

  /// `ads`, `trackers` or `user`.
  final String category;
  final DateTime at;

  String get categoryLabel => switch (category) {
        'ads' => '광고',
        'trackers' => '추적',
        _ => '직접 차단',
      };
}

@immutable
class StatsBundle {
  const StatsBundle({
    required this.running,
    required this.stats,
    required this.servers,
    required this.recentEnabled,
    required this.recent,
  });

  factory StatsBundle.fromMap(Object? raw) {
    final m = asMap(raw, 'stats bundle');
    return StatsBundle(
      running: asBool(m['running'], 'running'),
      stats: ConnectionStats.fromMap(m['stats']),
      servers: [
        for (final s in asList(m['servers'], 'servers')) ServerHealth.fromMap(s),
      ],
      recentEnabled: asBool(m['recentEnabled'], 'recentEnabled'),
      recent: [
        for (final r in asList(m['recent'], 'recent')) RecentBlock.fromMap(r),
      ],
    );
  }

  final bool running;
  final ConnectionStats stats;
  final List<ServerHealth> servers;
  final bool recentEnabled;
  final List<RecentBlock> recent;
}

/// Result of one explicit, user-started measurement of a server.
@immutable
class BenchmarkOutcome {
  const BenchmarkOutcome({
    required this.server,
    required this.cold,
    required this.warm,
    required this.successes,
    required this.attempts,
    required this.failure,
  });

  factory BenchmarkOutcome.fromMap(Object? raw) {
    final m = asMap(raw, 'benchmark');
    return BenchmarkOutcome(
      server: DnsServerConfig.fromMap(m['server']),
      cold: millisToDuration(m['coldMs']),
      warm: millisToDuration(m['warmMs']),
      successes: asInt(m['successes'], 'successes'),
      attempts: asInt(m['attempts'], 'attempts'),
      failure: asStringOrNull(m['failure']),
    );
  }

  final DnsServerConfig server;

  /// First exchange on a new connection (TCP + TLS + query).
  final Duration? cold;

  /// Median of the follow-up exchanges on the kept-alive connection.
  final Duration? warm;
  final int successes;
  final int attempts;
  final String? failure;

  bool get allFailed => successes == 0;
}

@immutable
class ListImportResult {
  const ListImportResult({
    required this.entries,
    required this.truncated,
    required this.adsList,
    required this.trackersList,
  });

  factory ListImportResult.fromMap(Object? raw) {
    final m = asMap(raw, 'list result');
    final lists = asMap(m['lists'], 'lists');
    return ListImportResult(
      entries: asIntOrNull(m['entries']) ?? 0,
      truncated: m['truncated'] == true,
      adsList: ListInfo.fromMapOrNull(lists['ads']),
      trackersList: ListInfo.fromMapOrNull(lists['trackers']),
    );
  }

  final int entries;
  final bool truncated;
  final ListInfo? adsList;
  final ListInfo? trackersList;
}

/// An installed app the user can choose in the per-app setting.
@immutable
class InstalledApp {
  const InstalledApp({
    required this.package,
    required this.label,
    required this.system,
  });

  factory InstalledApp.fromMap(Object? raw) {
    final m = asMap(raw, 'app');
    return InstalledApp(
      package: asString(m['package'], 'app.package'),
      label: asString(m['label'], 'app.label'),
      system: m['system'] == true,
    );
  }

  final String package;
  final String label;
  final bool system;
}

enum LogLevelView { info, warn, error }

/// One line of the connection log. It never contains visited site names.
@immutable
class LogLine {
  const LogLine({
    required this.at,
    required this.level,
    required this.category,
    required this.message,
  });

  factory LogLine.fromMap(Object? raw) {
    final m = asMap(raw, 'log line');
    return LogLine(
      at: DateTime.fromMillisecondsSinceEpoch(asInt(m['atMillis'], 'log.at')),
      level: LogLevelView.values.firstWhere(
        (e) => e.name == m['level'],
        orElse: () => LogLevelView.info,
      ),
      category: asString(m['category'], 'log.category'),
      message: asString(m['message'], 'log.message'),
    );
  }

  final DateTime at;
  final LogLevelView level;
  final String category;
  final String message;
}

@immutable
class LogBundle {
  const LogBundle({
    required this.enabled,
    required this.sizeBytes,
    required this.lines,
  });

  factory LogBundle.fromMap(Object? raw) {
    final m = asMap(raw, 'log');
    return LogBundle(
      enabled: m['enabled'] == true,
      sizeBytes: asIntOrNull(m['sizeBytes']) ?? 0,
      lines: [
        for (final e in asList(m['entries'], 'log.entries')) LogLine.fromMap(e),
      ],
    );
  }

  final bool enabled;
  final int sizeBytes;
  final List<LogLine> lines;
}
