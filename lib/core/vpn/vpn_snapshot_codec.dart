import 'vpn_snapshot.dart';
import 'vpn_status.dart';

/// Parses the map sent by the native engine (`Snapshots.current()` in Kotlin).
///
/// Anything that does not look like a valid snapshot throws a
/// [FormatException]; the controller then shows an error instead of guessing.
VpnSnapshot vpnSnapshotFromMap(Object? raw) {
  if (raw is! Map) {
    throw const FormatException('snapshot is not a map');
  }

  final VpnStatus status = switch (raw['status']) {
    'disconnected' => VpnStatus.disconnected,
    'preparing' => VpnStatus.preparing,
    'connecting' => VpnStatus.connecting,
    'active' => VpnStatus.active,
    'error' => VpnStatus.error,
    _ => throw const FormatException('unknown status'),
  };

  final name = raw['dnsName'];
  final protocol = raw['dnsProtocol'];
  final endpoint = raw['dnsEndpoint'];
  DnsServerInfo? server;
  if (name is String &&
      endpoint is String &&
      (protocol == 'doh' || protocol == 'dot')) {
    server = DnsServerInfo(
      name: name,
      protocol: protocol == 'doh' ? DnsProtocol.doh : DnsProtocol.dot,
      endpoint: endpoint,
    );
  }

  final latency = raw['averageLatencyMs'];
  final message = raw['errorMessage'];

  return VpnSnapshot(
    status: status,
    errorMessage:
        status == VpnStatus.error && message is String ? message : null,
    dnsServer: server,
    averageLatency: latency is num
        ? Duration(microseconds: (latency * 1000).round())
        : null,
    dnsRequests: _count(raw['requests']),
    blockedRequests: _count(raw['blocked']),
  );
}

int _count(Object? value) => value is num ? value.toInt() : 0;
