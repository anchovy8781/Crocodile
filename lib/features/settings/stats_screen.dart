import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/format/formatters.dart';
import '../../core/settings/settings_gateway.dart';
import '../../core/settings/settings_models.dart';
import '../../core/theme/app_colors.dart';
import '../../core/vpn/vpn_gateway.dart' show VpnGatewayException;
import 'widgets/settings_widgets.dart';

/// Counters of the running tunnel, per-server health, and the explicit
/// "measure" action. Numbers are exactly what the engine reports; nothing is
/// estimated here.
class StatsScreen extends StatefulWidget {
  const StatsScreen({super.key, required this.gateway});

  final SettingsGateway gateway;

  @override
  State<StatsScreen> createState() => _StatsScreenState();
}

class _StatsScreenState extends State<StatsScreen> {
  static const Duration _refreshEvery = Duration(seconds: 2);

  StatsBundle? _stats;
  String? _error;
  bool _refreshing = false;
  Timer? _timer;

  final Set<String> _measuring = <String>{};
  final Map<String, String> _results = <String, String>{};

  @override
  void initState() {
    super.initState();
    unawaited(_refresh());
    _timer = Timer.periodic(_refreshEvery, (_) => unawaited(_refresh()));
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _refresh() async {
    if (_refreshing) return;
    _refreshing = true;
    try {
      final next = await widget.gateway.stats();
      if (!mounted) return;
      setState(() {
        _stats = next;
        _error = null;
      });
    } on VpnGatewayException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } on Object {
      if (mounted) setState(() => _error = '통계를 불러오지 못했습니다.');
    } finally {
      _refreshing = false;
    }
  }

  Future<void> _reset() async {
    try {
      await widget.gateway.resetStats();
      await _refresh();
    } on VpnGatewayException catch (e) {
      if (mounted) showMessage(context, e.message);
    }
  }

  Future<void> _measure(DnsServerConfig server) async {
    setState(() {
      _measuring.add(server.id);
      _results.remove(server.id);
    });
    String result;
    try {
      final r = await widget.gateway.benchmark(server.id);
      result = _describe(r);
    } on VpnGatewayException catch (e) {
      result = e.message;
    } on Object {
      result = '측정하지 못했습니다.';
    }
    if (!mounted) return;
    setState(() {
      _measuring.remove(server.id);
      _results[server.id] = result;
    });
  }

  String _describe(BenchmarkOutcome r) {
    if (r.allFailed) {
      return '실패 ${r.attempts}/${r.attempts} · ${describeFailure(r.failure)}';
    }
    final parts = <String>[
      '새 연결 ${formatLatency(r.cold)}',
      '이후 요청 ${formatLatency(r.warm)}',
      '성공 ${r.successes}/${r.attempts}',
    ];
    if (r.successes < r.attempts) parts.add(describeFailure(r.failure));
    return parts.join(' · ');
  }

  String _healthLine(ServerHealth h) {
    final attempts = h.successes + h.failures;
    if (attempts == 0) return '아직 사용한 기록이 없습니다.';
    final rate = h.failureRate;
    final parts = <String>[
      '성공 ${formatCount(h.successes)}',
      '실패 ${formatCount(h.failures)}'
          '${rate == null ? '' : ' (${(rate * 100).toStringAsFixed(1)}%)'}',
      '평균 ${formatLatency(h.averageLatency)}',
    ];
    if (h.coolingDown) {
      parts.add('최근 실패로 후순위');
    }
    return parts.join(' · ');
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final stats = _stats;

    return Scaffold(
      appBar: AppBar(
        title: const Text('연결 통계·서버 상태'),
        scrolledUnderElevation: 0,
        actions: [
          TextButton(
            onPressed: stats != null && stats.running
                ? () => unawaited(_reset())
                : null,
            child: const Text('초기화'),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.only(bottom: 24),
        children: [
          if (_error != null)
            NoticeBanner(message: _error!, color: AppColors.error),
          if (stats == null && _error == null)
            const Padding(
              padding: EdgeInsets.all(32),
              child: Center(child: CircularProgressIndicator()),
            ),
          if (stats != null) ...[
            if (!stats.running)
              const NoticeBanner(
                message: '보호가 꺼져 있어 요청 통계가 없습니다. 서버 측정은 지금도 할 수 있습니다.',
              ),
            const SectionHeader('이번 연결'),
            _StatTile('전체 DNS 요청', formatCount(stats.stats.total)),
            _StatTile('차단한 요청', formatCount(stats.stats.blocked)),
            _StatTile('암호화 서버로 전달', formatCount(stats.stats.forwarded)),
            _StatTile('캐시에서 바로 응답', formatCount(stats.stats.cacheHits)),
            _StatTile('실패한 요청', formatCount(stats.stats.failed)),
            _StatTile('평균 응답속도', formatLatency(stats.stats.averageLatency)),
            _StatTile('잘못된 형식의 질의', formatCount(stats.stats.malformed)),
            _StatTile('무시한 비-DNS 패킷', formatCount(stats.stats.dropped)),
            if (stats.stats.relayUsed) ...[
              const SectionHeader('접속 우회'),
              _StatTile('중계한 연결', formatCount(stats.stats.relayConnections)),
              _StatTile('첫 패킷을 나눠 보낸 연결', formatCount(stats.stats.relaySplits)),
              _StatTile('다른 방식으로 다시 보낸 연결', formatCount(stats.stats.relayFallbacks)),
              _StatTile('연결하지 못한 횟수', formatCount(stats.stats.relayFailures)),
              _StatTile('지금 열린 연결', formatCount(stats.stats.relayActive)),
            ],
            const SectionHeader('DNS 서버'),
            for (final h in stats.servers)
              ListTile(
                title: Text('${h.server.name} · ${h.server.protocol.label}'),
                subtitle: Text(
                  [
                    h.server.endpointLabel,
                    _healthLine(h),
                    if (_results[h.server.id] != null)
                      '측정: ${_results[h.server.id]}',
                  ].join('\n'),
                ),
                isThreeLine: true,
                trailing: _measuring.contains(h.server.id)
                    ? const SizedBox(
                        width: 20,
                        height: 20,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : TextButton(
                        onPressed: () => unawaited(_measure(h.server)),
                        child: const Text('측정'),
                      ),
              ),
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 4, 20, 0),
              child: Text(
                '"측정"은 이 서버에 예제 도메인 질의를 몇 번 보내 실제 응답속도와 '
                '실패 여부를 재는 기능이며, 누르는 때에만 실행됩니다.',
                style: textTheme.bodySmall?.copyWith(
                  color: AppColors.textTertiary,
                ),
              ),
            ),
            if (stats.recentEnabled) ...[
              const SectionHeader('최근 차단한 도메인'),
              if (stats.recent.isEmpty)
                Padding(
                  padding: const EdgeInsets.fromLTRB(20, 4, 20, 0),
                  child: Text(
                    '아직 없습니다.',
                    style: textTheme.bodyMedium?.copyWith(
                      color: AppColors.textSecondary,
                    ),
                  ),
                ),
              for (final r in stats.recent)
                ListTile(
                  dense: true,
                  title: Text(r.domain),
                  subtitle: Text('${r.categoryLabel} · ${formatDateTime(r.at)}'),
                ),
            ],
          ],
        ],
      ),
    );
  }
}

class _StatTile extends StatelessWidget {
  const _StatTile(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return ListTile(
      dense: true,
      title: Text(label),
      trailing: Text(
        value,
        style: Theme.of(context).textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w700,
            ),
      ),
    );
  }
}
