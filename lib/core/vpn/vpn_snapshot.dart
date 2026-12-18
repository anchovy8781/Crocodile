import 'package:flutter/foundation.dart' show immutable;

import 'vpn_status.dart';

enum DnsProtocol {
  doh('DoH'),
  dot('DoT');

  const DnsProtocol(this.label);
  final String label;
}

/// The DNS upstream the engine is currently using.
@immutable
class DnsServerInfo {
  const DnsServerInfo({
    required this.name,
    required this.protocol,
    required this.endpoint,
  });

  final String name;
  final DnsProtocol protocol;

  /// Host name only (never a full URL with query data).
  final String endpoint;

  @override
  bool operator ==(Object other) =>
      other is DnsServerInfo &&
      other.name == name &&
      other.protocol == protocol &&
      other.endpoint == endpoint;

  @override
  int get hashCode => Object.hash(name, protocol, endpoint);
}

/// One immutable view of the engine state, as reported by the native side.
///
/// `null` means "no measurement" and is shown as a dash - never as a made-up
/// number.
@immutable
class VpnSnapshot {
  const VpnSnapshot({
    required this.status,
    this.errorMessage,
    this.dnsServer,
    this.averageLatency,
    this.dnsRequests = 0,
    this.blockedRequests = 0,
  });

  const VpnSnapshot.disconnected() : this(status: VpnStatus.disconnected);

  const VpnSnapshot.failed(String message)
      : this(status: VpnStatus.error, errorMessage: message);

  final VpnStatus status;
  final String? errorMessage;
  final DnsServerInfo? dnsServer;
  final Duration? averageLatency;
  final int dnsRequests;
  final int blockedRequests;

  @override
  bool operator ==(Object other) =>
      other is VpnSnapshot &&
      other.status == status &&
      other.errorMessage == errorMessage &&
      other.dnsServer == dnsServer &&
      other.averageLatency == averageLatency &&
      other.dnsRequests == dnsRequests &&
      other.blockedRequests == blockedRequests;

  @override
  int get hashCode => Object.hash(
        status,
        errorMessage,
        dnsServer,
        averageLatency,
        dnsRequests,
        blockedRequests,
      );
}
