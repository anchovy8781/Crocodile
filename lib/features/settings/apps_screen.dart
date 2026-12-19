import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/format/formatters.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/settings/settings_models.dart';
import '../../core/theme/app_colors.dart';
import '../../core/vpn/vpn_gateway.dart' show VpnGatewayException;
import 'widgets/settings_widgets.dart';

/// Chooses which apps the tunnel covers. Nothing is applied until "저장" is
/// pressed, and a saved change takes effect after the protection is
/// reconnected.
class AppsScreen extends StatefulWidget {
  const AppsScreen({super.key, required this.controller});

  final SettingsController controller;

  @override
  State<AppsScreen> createState() => _AppsScreenState();
}

class _AppsScreenState extends State<AppsScreen> {
  late AppFilterMode _mode;
  late Set<String> _selected;
  late AppFilterMode _savedMode;
  late Set<String> _savedSelected;

  List<InstalledApp>? _apps;
  String? _loadError;
  String _query = '';
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    final s = widget.controller.bundle?.settings;
    _savedMode = s?.appFilterMode ?? AppFilterMode.all;
    _savedSelected = {...?s?.appFilterPackages};
    _mode = _savedMode;
    _selected = {..._savedSelected};
    unawaited(_loadApps());
  }

  bool get _dirty =>
      _mode != _savedMode ||
      _selected.length != _savedSelected.length ||
      !_selected.containsAll(_savedSelected);

  Future<void> _loadApps() async {
    try {
      final apps = await widget.controller.gateway.listApps();
      if (mounted) setState(() => _apps = apps);
    } on VpnGatewayException catch (e) {
      if (mounted) setState(() => _loadError = e.message);
    } on Object {
      if (mounted) setState(() => _loadError = '앱 목록을 불러오지 못했습니다.');
    }
  }

  Future<void> _save() async {
    setState(() => _saving = true);
    final error = await widget.controller.patch({
      'appFilterMode': _mode.wire,
      'appFilterPackages': _selected.toList()..sort(),
    });
    if (!mounted) return;
    setState(() => _saving = false);
    if (error != null) {
      showMessage(context, error);
      return;
    }
    setState(() {
      _savedMode = _mode;
      _savedSelected = {..._selected};
    });
    showMessage(context, '저장했습니다. 보호를 껐다가 다시 켜면 적용됩니다.');
  }

  String? get _modeProblem {
    if (_mode == AppFilterMode.only && _selected.isEmpty) {
      return '보호할 앱을 하나 이상 고르세요. 고르지 않으면 연결할 수 없습니다.';
    }
    return null;
  }

  List<InstalledApp> _visibleApps() {
    final apps = _apps ?? const <InstalledApp>[];
    final q = _query.trim().toLowerCase();
    if (q.isEmpty) return apps;
    return [
      for (final a in apps)
        if (a.label.toLowerCase().contains(q) || a.package.toLowerCase().contains(q)) a,
    ];
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final showApps = _mode != AppFilterMode.all;
    final visible = showApps ? _visibleApps() : const <InstalledApp>[];
    final problem = _modeProblem;

    final header = <Widget>[
      const SectionHeader('보호할 앱'),
      for (final mode in AppFilterMode.values)
        ListTile(
          title: Text(mode.label),
          subtitle: Text(mode.caption),
          trailing: SelectionMark(selected: _mode == mode),
          onTap: _saving ? null : () => setState(() => _mode = mode),
        ),
      if (problem != null) NoticeBanner(message: problem),
      if (showApps) ...[
        SectionHeader(
          _mode == AppFilterMode.exclude
              ? '제외할 앱 (${formatCount(_selected.length)}개 선택)'
              : '보호할 앱 (${formatCount(_selected.length)}개 선택)',
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
          child: TextField(
            enabled: !_saving,
            autocorrect: false,
            decoration: const InputDecoration(
              labelText: '앱 이름 검색',
              prefixIcon: Icon(Icons.search_rounded),
            ),
            onChanged: (v) => setState(() => _query = v),
          ),
        ),
        if (_loadError != null)
          NoticeBanner(
            message: _loadError!,
            color: AppColors.error,
            actionLabel: '다시 시도',
            onAction: () {
              setState(() => _loadError = null);
              unawaited(_loadApps());
            },
          )
        else if (_apps == null)
          const Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: CircularProgressIndicator()),
          )
        else if (visible.isEmpty)
          Padding(
            padding: const EdgeInsets.all(24),
            child: Text(
              '검색 결과가 없습니다.',
              style: textTheme.bodyMedium?.copyWith(color: AppColors.textTertiary),
            ),
          ),
      ],
    ];

    return Scaffold(
      appBar: AppBar(
        title: const Text('앱별 설정'),
        scrolledUnderElevation: 0,
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: 8),
            child: TextButton(
              onPressed:
                  (_dirty && !_saving && problem == null) ? () => unawaited(_save()) : null,
              child: const Text('저장'),
            ),
          ),
        ],
      ),
      body: ListView.builder(
        padding: const EdgeInsets.only(bottom: 24),
        itemCount: header.length + visible.length + 1,
        itemBuilder: (context, i) {
          if (i < header.length) return header[i];
          if (i == header.length + visible.length) {
            return Padding(
              padding: const EdgeInsets.fromLTRB(20, 12, 20, 0),
              child: Text(
                '선택한 앱을 바꾼 뒤에는 보호를 껐다가 다시 켜야 적용됩니다. '
                '"선택한 앱만 보호"에서는 고르지 않은 앱의 DNS가 보호되지 않습니다.',
                style: textTheme.bodySmall?.copyWith(color: AppColors.textTertiary),
              ),
            );
          }
          final app = visible[i - header.length];
          final checked = _selected.contains(app.package);
          return CheckboxListTile(
            value: checked,
            controlAffinity: ListTileControlAffinity.trailing,
            title: Text(app.label, maxLines: 1, overflow: TextOverflow.ellipsis),
            subtitle: Text(
              app.system ? '${app.package} · 시스템 앱' : app.package,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
            onChanged: _saving
                ? null
                : (v) => setState(() {
                      if (v == true) {
                        _selected.add(app.package);
                      } else {
                        _selected.remove(app.package);
                      }
                    }),
          );
        },
      ),
    );
  }
}
