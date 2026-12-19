import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/format/formatters.dart';
import '../../core/settings/list_presets.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/settings/settings_models.dart';
import '../../core/theme/app_colors.dart';
import 'domain_editor_screen.dart';
import 'widgets/settings_widgets.dart';

/// Block list management: what a blocked name is answered with, imported
/// lists, the user's own block and allow lists, and the opt-in recent list.
class BlockingScreen extends StatelessWidget {
  const BlockingScreen({super.key, required this.controller});

  final SettingsController controller;

  Future<void> _patch(BuildContext context, Map<String, Object?> changes) async {
    final error = await controller.patch(changes);
    if (!context.mounted || error == null) return;
    showMessage(context, error);
  }

  Future<void> _import(BuildContext context, ListKind kind) async {
    await showDialog<void>(
      context: context,
      builder: (_) => _ImportDialog(
        kind: kind,
        presets: kind == ListKind.ads ? adListPresets : trackerListPresets,
        submit: (url) => controller.importList(kind, url),
      ),
    );
  }

  Future<void> _clear(BuildContext context, ListKind kind) async {
    final error = await controller.clearList(kind);
    if (!context.mounted) return;
    showMessage(context, error ?? '${kind.label}을 삭제했습니다.');
  }

  void _editDomains(
    BuildContext context, {
    required String title,
    required String help,
    required List<String> initial,
    required String key,
  }) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => DomainEditorScreen(
          title: title,
          help: help,
          initial: initial,
          onSave: (domains) => controller.patch({key: domains}),
        ),
      ),
    );
  }

  String _listSubtitle(ListInfo? info) => info == null
      ? '내장 기본 목록(소규모 샘플)만 사용 중'
      : '${formatCount(info.entries)}개 도메인 · ${formatDateTime(info.importedAt)}';

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;

    return Scaffold(
      appBar: AppBar(title: const Text('차단 목록·응답 방식'), scrolledUnderElevation: 0),
      body: ListenableBuilder(
        listenable: controller,
        builder: (context, _) {
          final bundle = controller.bundle;
          if (bundle == null) {
            return const Center(child: Text('설정을 불러오지 못했습니다.'));
          }
          final settings = bundle.settings;
          final canEdit = !controller.busy;

          return ListView(
            padding: const EdgeInsets.only(bottom: 24),
            children: [
              if (bundle.listInfo(ListKind.ads) == null)
                const NoticeBanner(
                  message: '지금은 광고 도메인이 수십 개뿐인 샘플 목록만 쓰고 있어 대부분의 '
                      '광고는 막히지 않습니다. 아래 "광고 차단 목록"의 가져오기 버튼에서 '
                      '추천 목록을 고르면 수만 개 도메인을 차단합니다.',
                ),
              const SectionHeader('차단된 도메인의 응답'),
              for (final response in BlockResponse.values)
                ListTile(
                  title: Text(response.label),
                  subtitle: Text(response.caption),
                  trailing: SelectionMark(
                    selected: settings.blockResponse == response,
                  ),
                  enabled: canEdit,
                  onTap: () => unawaited(
                    _patch(context, {'blockMode': response.wire}),
                  ),
                ),
              const SectionHeader('가져온 차단 목록'),
              for (final kind in ListKind.values)
                ListTile(
                  leading: Icon(
                    kind == ListKind.ads
                        ? Icons.shield_outlined
                        : Icons.visibility_off_outlined,
                  ),
                  title: Text(kind.label),
                  subtitle: Text(_listSubtitle(bundle.listInfo(kind))),
                  trailing: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      IconButton(
                        tooltip: '가져오기',
                        icon: const Icon(Icons.download_rounded),
                        onPressed: () => unawaited(_import(context, kind)),
                      ),
                      if (bundle.listInfo(kind) != null)
                        IconButton(
                          tooltip: '삭제',
                          icon: const Icon(Icons.delete_outline_rounded),
                          onPressed: () => unawaited(_clear(context, kind)),
                        ),
                    ],
                  ),
                ),
              SwitchListTile(
                title: const Text('목록 자동 갱신'),
                subtitle: const Text(
                  '켜면 보호가 켜져 있는 동안 가져온 목록을 하루에 한 번 같은 주소에서 다시 내려받습니다. '
                  '가져올 때 입력한 주소가 이 기기에 저장됩니다. 끄면 직접 가져올 때만 내려받습니다.',
                ),
                value: settings.listAutoUpdate,
                onChanged: canEdit
                    ? (v) => unawaited(_patch(context, {'listAutoUpdate': v}))
                    : null,
              ),
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 4, 20, 0),
                child: Text(
                  'https 주소의 hosts·도메인 목록을 가져올 수 있습니다. 보호가 켜진 '
                  '상태에서만 가져올 수 있으며, 목록 서버 주소도 암호화 DNS로 '
                  '조회됩니다. 가져온 목록은 이 기기에만 저장되고, 직접 가져오기를 '
                  '누를 때만 내려받습니다.',
                  style: textTheme.bodySmall?.copyWith(
                    color: AppColors.textTertiary,
                  ),
                ),
              ),
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 8, 20, 0),
                child: Text(
                  'DNS 차단은 광고 서버의 주소만 막습니다. 유튜브 영상 광고처럼 '
                  '콘텐츠와 같은 서버에서 오는 광고나 일부 앱 안의 광고는 막지 '
                  '못합니다.',
                  style: textTheme.bodySmall?.copyWith(
                    color: AppColors.textTertiary,
                  ),
                ),
              ),
              const SectionHeader('직접 관리'),
              ListTile(
                leading: const Icon(Icons.block_rounded),
                title: const Text('직접 차단할 도메인'),
                subtitle: Text('${formatCount(settings.userBlock.length)}개'),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => _editDomains(
                  context,
                  title: '직접 차단할 도메인',
                  help: '한 줄에 하나씩 입력합니다. 하위 도메인도 함께 차단됩니다.',
                  initial: settings.userBlock,
                  key: 'userBlock',
                ),
              ),
              ListTile(
                leading: const Icon(Icons.check_circle_outline_rounded),
                title: const Text('항상 허용할 도메인'),
                subtitle: Text('${formatCount(settings.userAllow.length)}개'),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => _editDomains(
                  context,
                  title: '항상 허용할 도메인',
                  help: '한 줄에 하나씩 입력합니다. 어떤 차단 목록에 있어도 허용됩니다.',
                  initial: settings.userAllow,
                  key: 'userAllow',
                ),
              ),
              const SectionHeader('개인정보'),
              SwitchListTile(
                title: const Text('최근 차단한 도메인 보기'),
                subtitle: const Text(
                  '켜면 최근 차단한 도메인 50개를 메모리에만 보관해 통계 화면에 '
                  '보여 줍니다. 저장하거나 전송하지 않으며, 끄거나 연결을 끊으면 '
                  '사라집니다.',
                ),
                value: settings.recentBlockedEnabled,
                onChanged: canEdit
                    ? (v) => unawaited(_patch(context, {'recentBlockedEnabled': v}))
                    : null,
              ),
            ],
          );
        },
      ),
    );
  }
}

class _ImportDialog extends StatefulWidget {
  const _ImportDialog({
    required this.kind,
    required this.presets,
    required this.submit,
  });

  final ListKind kind;

  /// Suggested lists. Picking one fills in the address and nothing more.
  final List<ListPreset> presets;

  /// Returns an error message to show in the dialog, or null when imported.
  final Future<String?> Function(String url) submit;

  @override
  State<_ImportDialog> createState() => _ImportDialogState();
}

class _ImportDialogState extends State<_ImportDialog> {
  final _url = TextEditingController();
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _url.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    final error = await widget.submit(_url.text.trim());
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
    final textTheme = Theme.of(context).textTheme;

    return AlertDialog(
      title: Text('${widget.kind.label} 가져오기'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (widget.presets.isNotEmpty) ...[
              Text(
                '추천 목록 (누르면 주소가 입력됩니다)',
                style: textTheme.labelMedium?.copyWith(
                  color: AppColors.textTertiary,
                ),
              ),
              for (final preset in widget.presets)
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  enabled: !_busy,
                  title: Text(preset.name),
                  subtitle: Text(preset.description),
                  onTap: () => setState(() {
                    _url.text = preset.url;
                    _error = null;
                  }),
                ),
              const SizedBox(height: 8),
            ],
            TextField(
              controller: _url,
              enabled: !_busy,
              autocorrect: false,
              keyboardType: TextInputType.url,
              decoration: const InputDecoration(
                labelText: '목록 주소 (https://...)',
              ),
            ),
            if (_busy) ...[
              const SizedBox(height: 16),
              const LinearProgressIndicator(),
            ],
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(
                _error!,
                style: textTheme.bodySmall?.copyWith(color: AppColors.error),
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
          child: const Text('가져오기'),
        ),
      ],
    );
  }
}
