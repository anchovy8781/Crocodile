import 'package:flutter/foundation.dart';

import 'map_reader.dart';

/// The certificate authority made on this device for HTTPS inspection (beta).
@immutable
class InspectionCa {
  const InspectionCa({
    required this.exists,
    required this.installed,
    required this.expired,
    required this.fingerprint,
    required this.notAfter,
  });

  factory InspectionCa.fromMap(Object? raw) {
    final m = asMap(raw, 'inspection.ca');
    final until = asIntOrNull(m['notAfterMillis']);
    return InspectionCa(
      exists: m['exists'] == true,
      installed: m['installed'] == true,
      expired: m['expired'] == true,
      fingerprint: asStringOrNull(m['fingerprint']),
      notAfter:
          until == null ? null : DateTime.fromMillisecondsSinceEpoch(until),
    );
  }

  final bool exists;

  /// The user installed it in Android's settings.
  final bool installed;
  final bool expired;

  /// SHA-256 of the certificate, so the user can compare it with what Android shows.
  final String? fingerprint;
  final DateTime? notAfter;

  bool get usable => exists && installed && !expired;
}

/// Where HTTPS inspection stands in the running protection.
enum InspectionState {
  off,
  active,
  notReady;

  static InspectionState fromWire(Object? value) => switch (value) {
        'active' => InspectionState.active,
        'notReady' => InspectionState.notReady,
        _ => InspectionState.off,
      };
}

/// One request and its answer as the user may read them. Secret header values are already hidden by the engine.
@immutable
class CapturedExchange {
  const CapturedExchange({
    required this.id,
    required this.at,
    required this.host,
    required this.method,
    required this.path,
    required this.status,
    required this.reason,
    required this.requestHeaders,
    required this.responseHeaders,
    required this.requestBody,
    required this.responseBody,
    required this.requestBytes,
    required this.responseBytes,
    required this.completed,
    required this.note,
  });

  factory CapturedExchange.fromMap(Object? raw) {
    final m = asMap(raw, 'capture');
    List<(String, String)> headers(String key) => [
          for (final h in asList(m[key], key))
            (
              asString(asList(h, key)[0], key),
              asString(asList(h, key)[1], key),
            ),
        ];
    return CapturedExchange(
      id: asInt(m['id'], 'capture.id'),
      at: DateTime.fromMillisecondsSinceEpoch(asInt(m['atMillis'], 'capture.at')),
      host: asString(m['host'], 'capture.host'),
      method: asString(m['method'], 'capture.method'),
      path: asString(m['path'], 'capture.path'),
      status: asIntOrNull(m['status']),
      reason: asStringOrNull(m['reason']) ?? '',
      requestHeaders: headers('requestHeaders'),
      responseHeaders: headers('responseHeaders'),
      requestBody: asStringOrNull(m['requestBody']),
      responseBody: asStringOrNull(m['responseBody']),
      requestBytes: asIntOrNull(m['requestBytes']) ?? 0,
      responseBytes: asIntOrNull(m['responseBytes']) ?? 0,
      completed: m['completed'] == true,
      note: asStringOrNull(m['note']),
    );
  }

  final int id;
  final DateTime at;
  final String host;
  final String method;
  final String path;
  final int? status;
  final String reason;
  final List<(String, String)> requestHeaders;
  final List<(String, String)> responseHeaders;
  final String? requestBody;
  final String? responseBody;
  final int requestBytes;
  final int responseBytes;
  final bool completed;
  final String? note;
}

enum SkipReason {
  appRejected,
  serverRejected,
  error;

  static SkipReason fromWire(Object? value) => switch (value) {
        'appRejected' => SkipReason.appRejected,
        'serverRejected' => SkipReason.serverRejected,
        _ => SkipReason.error,
      };
}

/// A site that could not be inspected, and why. A name and a count only.
@immutable
class SkippedSite {
  const SkippedSite({
    required this.host,
    required this.reason,
    required this.count,
  });

  factory SkippedSite.fromMap(Object? raw) {
    final m = asMap(raw, 'skipped');
    return SkippedSite(
      host: asString(m['host'], 'skipped.host'),
      reason: SkipReason.fromWire(m['reason']),
      count: asIntOrNull(m['count']) ?? 1,
    );
  }

  final String host;
  final SkipReason reason;
  final int count;
}

/// Everything the HTTPS inspection screens need, in one call.
@immutable
class InspectionBundle {
  const InspectionBundle({
    required this.enabled,
    required this.problem,
    required this.ca,
    required this.running,
    required this.state,
    required this.reason,
    required this.inspectedConnections,
    required this.entries,
    required this.skipped,
  });

  factory InspectionBundle.fromMap(Object? raw) {
    final m = asMap(raw, 'inspection');
    return InspectionBundle(
      enabled: m['enabled'] == true,
      problem: asStringOrNull(m['problem']),
      ca: InspectionCa.fromMap(m['ca']),
      running: m['running'] == true,
      state: InspectionState.fromWire(m['state']),
      reason: asStringOrNull(m['reason']),
      inspectedConnections: asIntOrNull(m['inspectedConnections']) ?? 0,
      entries: [
        for (final e in asList(m['entries'], 'inspection.entries'))
          CapturedExchange.fromMap(e),
      ],
      skipped: [
        for (final e in asList(m['skipped'], 'inspection.skipped'))
          SkippedSite.fromMap(e),
      ],
    );
  }

  /// The switch in the settings.
  final bool enabled;

  /// Why it cannot be switched on with the current settings, or null.
  final String? problem;
  final InspectionCa ca;

  /// Whether the protection is running at the moment.
  final bool running;
  final InspectionState state;

  /// Why inspection is not running although it is switched on, or null.
  final String? reason;
  final int inspectedConnections;

  /// Newest first.
  final List<CapturedExchange> entries;
  final List<SkippedSite> skipped;
}
