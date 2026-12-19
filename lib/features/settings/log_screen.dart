import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/format/formatters.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/settings/settings_models.dart';
import '../../core/theme/app_colors.dart';
import '../../core/vpn/vpn_gateway.dart' show VpnGatewayException;
import 'widgets/settings_widgets.dart';

/// The connection log: switch it on, read it, save it as a text file, delete it.
/// It holds state changes, error reasons and counters. It never holds the
/// names of the sites that were visited.
class LogScreen extends StatefulWidget {
  const LogScreen({super.key, required this.controller});

  final SettingsController controller;

  @override
  State<LogScreen> createState() => _LogScreenState();
}

class _LogScreenState extends State<LogScreen> {
  LogBundle? _log;
  String? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  Future<void> _load() async {
    try {
      final log = await widget.controller.gateway.loadLog();
      if (mounted) {
        setState(() {
          _log = log;
          _error = null;
        });
      }
    } on VpnGatewayException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } on Object {
      if (mounted) setState(() => _error = '로그를 불러오지 못했습니다.');
    }
  }

  Future<void> _toggle(bool on) async {
    setState(() => _busy = true);
    final error = await widget.controller.patch({'connectionLogEnabled': on});
    if (!mounted) return;
    setState(() => _busy = false);
    if (error != null) {
      showMessage(context, error);
      return;
    }
    await _load();
  }

  Future<void> _save() async {
    setState(() => _busy = true);
    try {
      final saved = await widget.controller.gateway.exportLog();
      if (mounted) showMessage(context, saved ? '파일로 저장했습니다.' : '저장을 취소했습니다.');
    } on VpnGatewayException catch (e) {
      if (mounted) showMessage(context, e.message);
    } on Object {
      if (mounted) showMessage(context, '파일로 저장하지 못했습니다.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _delete() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('로그를 삭제할까요?'),
        content: const Text('기기에 저장된 로그가 모두 지워지며 되돌릴 수 없습니다.'),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('취소'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('삭제'),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    setState(() => _busy = true);
    try {
      final log = await widget.controller.gateway.clearLog();
      if (mounted) {
        setState(() => _log = log);
        showMessage(context, '로그를 삭제했습니다.');
      }
    } on VpnGatewayException catch (e) {
      if (mounted) showMessage(context, e.message);
    } on Object {
      if (mounted) showMessage(context, '로그를 삭제하지 못했습니다.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  String _size(int bytes) {
    if (bytes < 1024) return '$bytes B';
    return '${(bytes / 1024).toStringAsFixed(1)} KB';
  }

  Color _levelColor(LogLevelView level) => switch (level) {
        LogLevelView.info => AppColors.textSecondary,
        LogLevelView.warn => AppColors.warning,
        LogLevelView.error => AppColors.error,
      };

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final log = _log;
    final enabled = widget.controller.bundle?.settings.connectionLogEnabled ?? log?.enabled ?? false;
    final lines = log?.lines ?? const <LogLine>[];

    return Scaffold(
      appBar: AppBar(
        title: const Text('네트워크 로그'),
        scrolledUnderElevation: 0,
        actions: [
          IconButton(
            tooltip: '새로고침',
            icon: const Icon(Icons.refresh_rounded),
            onPressed: _busy ? null : () => unawaited(_load()),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.only(bottom: 24),
        children: [
          if (_error != null)
            NoticeBanner(
              message: _error!,
              color: AppColors.error,
              actionLabel: '다시 시도',
              onAction: () => unawaited(_load()),
            ),
          SwitchListTile(
            title: const Text('로그 기록'),
            subtitle: const Text(
              '켜면 연결 상태 변화, 오류 이유, 1분마다의 요약 수치를 이 기기에만 저장합니다. '
              '방문한 사이트 주소와 DNS 질의 내용은 기록하지 않으며, 어디에도 전송하지 않습니다. '
              '끄면 기록을 멈추고, 이미 저장된 내용은 삭제할 때까지 남습니다.',
            ),
            value: enabled,
            onChanged: _busy || widget.controller.bundle == null
                ? null
                : (v) => unawaited(_toggle(v)),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
            child: Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                FilledButton.icon(
                  onPressed: _busy ? null : () => unawaited(_save()),
                  icon: const Icon(Icons.save_alt_rounded),
                  label: const Text('파일로 저장'),
                ),
                OutlinedButton.icon(
                  onPressed: _busy ? null : () => unawaited(_delete()),
                  icon: const Icon(Icons.delete_outline_rounded),
                  label: const Text('로그 삭제'),
                ),
              ],
            ),
          ),
          if (log != null)
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 12, 20, 0),
              child: Text(
                '저장된 항목 ${formatCount(lines.length)}개 · ${_size(log.sizeBytes)}'
                '${lines.length >= 300 ? ' (화면에는 최근 300개만 표시)' : ''}',
                style: textTheme.bodySmall?.copyWith(color: AppColors.textTertiary),
              ),
            ),
          const SectionHeader('기록'),
          if (log == null && _error == null)
            const Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: CircularProgressIndicator()),
            )
          else if (lines.isEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 4, 20, 0),
              child: Text(
                '기록된 내용이 없습니다.',
                style: textTheme.bodyMedium?.copyWith(color: AppColors.textTertiary),
              ),
            )
          else
            for (final line in lines.reversed)
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 6, 20, 6),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '${formatDateTime(line.at)}  ·  ${line.category}',
                      style: textTheme.labelSmall?.copyWith(color: AppColors.textTertiary),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      line.message,
                      style: textTheme.bodySmall?.copyWith(color: _levelColor(line.level)),
                    ),
                  ],
                ),
              ),
        ],
      ),
    );
  }
}
