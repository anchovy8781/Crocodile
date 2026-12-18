import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/settings/settings_controller.dart';
import '../../core/settings/settings_models.dart';
import '../../core/theme/app_colors.dart';
import '../../core/vpn/vpn_snapshot.dart' show DnsProtocol;
import 'widgets/settings_widgets.dart';

/// Server choice (spec step 7): built-in providers, DoH/DoT preference,
/// optional failover to other providers, and user-defined servers.
class DnsServersScreen extends StatelessWidget {
  const DnsServersScreen({super.key, required this.controller});

  final SettingsController controller;

  Future<void> _patch(BuildContext context, Map<String, Object?> changes) async {
    final error = await controller.patch(changes);
    if (!context.mounted || error == null) return;
    showMessage(context, error);
  }

  Future<void> _remove(BuildContext context, DnsServerConfig server) async {
    final error = await controller.removeCustomServer(server.id);
    if (!context.mounted || error == null) return;
    showMessage(context, error);
  }

  Future<void> _add(BuildContext context) async {
    await showDialog<void>(
      context: context,
      builder: (_) => _AddServerDialog(submit: controller.addCustomServer),
    );
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;

    return Scaffold(
      appBar: AppBar(title: const Text('DNS 서버 선택'), scrolledUnderElevation: 0),
      body: ListenableBuilder(
        listenable: controller,
        builder: (context, _) {
          final bundle = controller.bundle;
          if (bundle == null) {
            return const Center(child: Text('설정을 불러오지 못했습니다.'));
          }
          final settings = bundle.settings;
          final canEdit = !controller.busy;
          final usingCustom = settings.selectedCustom != null;

          return ListView(
            padding: const EdgeInsets.only(bottom: 24),
            children: [
              if (controller.restartPending)
                NoticeBanner(
                  message: SettingsController.restartNotice,
                  actionLabel: '확인',
                  onAction: controller.dismissRestartNotice,
                ),
              const SectionHeader('제공자'),
              for (final provider in bundle.providers)
                ListTile(
                  title: Row(
                    children: [
                      Flexible(child: Text(provider.name)),
                      if (provider.filtering) ...[
                        const SizedBox(width: 8),
                        const TagLabel('필터링'),
                      ],
                    ],
                  ),
                  subtitle: Text(
                    '${provider.description}\n'
                    '${provider.servers.map((s) => '${s.protocol.label} ${s.host}').join(' · ')}',
                  ),
                  isThreeLine: true,
                  trailing: SelectionMark(
                    selected:
                        !usingCustom && provider.id == settings.providerId,
                  ),
                  enabled: canEdit,
                  onTap: () => unawaited(
                    _patch(context, {
                      'providerId': provider.id,
                      'selectedCustomId': null,
                    }),
                  ),
                ),
              const SectionHeader('프로토콜'),
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 20),
                child: SegmentedButton<bool>(
                  segments: const [
                    ButtonSegment<bool>(value: false, label: Text('DoH 우선')),
                    ButtonSegment<bool>(value: true, label: Text('DoT 우선')),
                  ],
                  selected: {settings.preferDot},
                  onSelectionChanged: canEdit && !usingCustom
                      ? (selection) => unawaited(
                            _patch(context, {'preferDot': selection.first}),
                          )
                      : null,
                ),
              ),
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 8, 20, 0),
                child: Text(
                  usingCustom
                      ? '사용자 지정 서버는 등록한 프로토콜만 사용합니다.'
                      : '먼저 쓰는 프로토콜이 실패하면 같은 제공자의 다른 프로토콜로 '
                          '전환합니다. 평문 DNS로는 절대 전환하지 않습니다.',
                  style: textTheme.bodySmall?.copyWith(
                    color: AppColors.textTertiary,
                  ),
                ),
              ),
              SwitchListTile(
                title: const Text('다른 제공자로도 장애 조치'),
                subtitle: const Text(
                  '선택한 제공자가 모두 실패하면 다른 제공자의 서버로도 질의를 '
                  '보냅니다. 질의를 보게 되는 운영자가 늘어납니다.',
                ),
                value: settings.providerFailover,
                onChanged: canEdit && !usingCustom
                    ? (v) => unawaited(_patch(context, {'providerFailover': v}))
                    : null,
              ),
              const SectionHeader('사용자 지정 서버'),
              if (settings.customServers.isEmpty)
                Padding(
                  padding: const EdgeInsets.fromLTRB(20, 4, 20, 8),
                  child: Text(
                    '등록한 서버가 없습니다.',
                    style: textTheme.bodyMedium?.copyWith(
                      color: AppColors.textSecondary,
                    ),
                  ),
                ),
              for (final server in settings.customServers)
                ListTile(
                  title: Text(server.name),
                  subtitle: Text(
                    '${server.protocol.label} · ${server.endpointLabel}',
                  ),
                  leading: SelectionMark(
                    selected: server.id == settings.selectedCustomId,
                  ),
                  trailing: IconButton(
                    tooltip: '삭제',
                    icon: const Icon(Icons.delete_outline_rounded),
                    onPressed:
                        canEdit ? () => unawaited(_remove(context, server)) : null,
                  ),
                  enabled: canEdit,
                  onTap: () => unawaited(
                    _patch(context, {'selectedCustomId': server.id}),
                  ),
                ),
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 8, 20, 0),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: OutlinedButton.icon(
                    onPressed: canEdit ? () => unawaited(_add(context)) : null,
                    icon: const Icon(Icons.add_rounded),
                    label: const Text('서버 추가'),
                  ),
                ),
              ),
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 12, 20, 0),
                child: Text(
                  '호스트 이름으로 등록하려면 부트스트랩 IP를 함께 입력해야 합니다. '
                  '서버 주소를 평문 DNS로 조회하지 않기 위해서입니다.',
                  style: textTheme.bodySmall?.copyWith(
                    color: AppColors.textTertiary,
                  ),
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}

class _AddServerDialog extends StatefulWidget {
  const _AddServerDialog({required this.submit});

  /// Returns an error message to show in the dialog, or null when accepted.
  final Future<String?> Function(CustomServerForm form) submit;

  @override
  State<_AddServerDialog> createState() => _AddServerDialogState();
}

class _AddServerDialogState extends State<_AddServerDialog> {
  final _name = TextEditingController();
  final _host = TextEditingController();
  final _port = TextEditingController();
  final _path = TextEditingController();
  final _bootstrap = TextEditingController();
  DnsProtocol _protocol = DnsProtocol.doh;
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _name.dispose();
    _host.dispose();
    _port.dispose();
    _path.dispose();
    _bootstrap.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final portText = _port.text.trim();
    final port = portText.isEmpty ? null : int.tryParse(portText);
    if (portText.isNotEmpty && port == null) {
      setState(() => _error = '포트는 숫자여야 합니다.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    final error = await widget.submit(
      CustomServerForm(
        name: _name.text.trim(),
        protocol: _protocol,
        host: _host.text.trim(),
        port: port,
        path: _protocol == DnsProtocol.doh ? _path.text.trim() : null,
        bootstrapIps: _bootstrap.text.trim(),
      ),
    );
    if (!mounted) return;
    if (error == null) {
      Navigator.of(context).pop();
    } else {
      setState(() {
        _busy = false;
        _error = error;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final isDoh = _protocol == DnsProtocol.doh;

    return AlertDialog(
      title: const Text('DNS 서버 추가'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SegmentedButton<DnsProtocol>(
              segments: const [
                ButtonSegment<DnsProtocol>(
                  value: DnsProtocol.doh,
                  label: Text('DoH'),
                ),
                ButtonSegment<DnsProtocol>(
                  value: DnsProtocol.dot,
                  label: Text('DoT'),
                ),
              ],
              selected: {_protocol},
              onSelectionChanged: _busy
                  ? null
                  : (s) => setState(() => _protocol = s.first),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _name,
              enabled: !_busy,
              decoration: const InputDecoration(labelText: '이름'),
            ),
            TextField(
              controller: _host,
              enabled: !_busy,
              autocorrect: false,
              keyboardType: TextInputType.url,
              decoration: const InputDecoration(
                labelText: '호스트 (예: dns.example.net)',
              ),
            ),
            TextField(
              controller: _port,
              enabled: !_busy,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                labelText: '포트 (비우면 ${isDoh ? 443 : 853})',
              ),
            ),
            if (isDoh)
              TextField(
                controller: _path,
                enabled: !_busy,
                autocorrect: false,
                decoration: const InputDecoration(
                  labelText: '경로 (비우면 /dns-query)',
                ),
              ),
            TextField(
              controller: _bootstrap,
              enabled: !_busy,
              autocorrect: false,
              decoration: const InputDecoration(
                labelText: '부트스트랩 IP (쉼표로 구분)',
              ),
            ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(
                _error!,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: AppColors.error,
                    ),
              ),
            ],
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _busy ? null : () => Navigator.of(context).pop(),
          child: const Text('취소'),
        ),
        FilledButton(
          onPressed: _busy ? null : () => unawaited(_submit()),
          child: _busy
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('추가'),
        ),
      ],
    );
  }
}
