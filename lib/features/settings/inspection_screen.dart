import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/format/formatters.dart';
import '../../core/settings/inspection_models.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/theme/app_colors.dart';
import '../../core/vpn/vpn_gateway.dart' show VpnGatewayException;
import 'widgets/settings_widgets.dart';

/// HTTPS inspection (beta): the app shows the user what the apps they chose send and receive over HTTPS.
///
/// Everything here is opt-in and says what it costs: a certificate made on this device that the user installs by hand,
/// only for the selected apps, kept in memory only, and with limits (many apps do not trust user certificates).
class InspectionScreen extends StatefulWidget {
  const InspectionScreen({super.key, required this.controller});

  final SettingsController controller;

  static const String limits =
      'Android 7 이상에서는 대부분의 앱이 사용자가 설치한 인증서를 믿지 않습니다. '
      '그런 앱은 연결에 실패하고(해당 사이트는 다음 연결부터 검사 없이 통과), 브라우저 등 일부 앱에서만 내용을 볼 수 있습니다. '
      '인증서 고정(pinning)을 쓰는 앱도 마찬가지입니다. HTTP/2는 지원하지 않아 HTTP/1.1로 연결됩니다.';

  static const String consentTitle = 'HTTPS 검사를 켤까요? (베타)';

  static const List<String> consentPoints = [
    '선택한 앱의 HTTPS 통신을 이 앱이 풀어서 주소·헤더·본문 일부를 보여 줍니다.',
    '이 기기에서 만든 인증서를 직접 설치해야 동작합니다. 선택하지 않은 앱은 검사하지 않습니다.',
    '읽은 내용은 메모리에만 있고 파일로 저장하거나 어디로도 보내지 않습니다. 보호를 끄면 지워집니다.',
    '쿠키·인증 헤더 값, 주소 뒤의 값, 로그인 양식 값은 숨깁니다.',
    '실제 서버의 인증서와 이름은 그대로 검증하며, 문제가 있으면 연결을 끊습니다.',
    '게임·은행·보안 앱은 검사하면 오류가 나거나 부정 프로그램으로 판단되어 제재를 받을 수 있습니다. 그런 앱은 선택하지 마세요.',
  ];

  @override
  State<InspectionScreen> createState() => _InspectionScreenState();
}

class _InspectionScreenState extends State<InspectionScreen> {
  InspectionBundle? _data;
  String? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  Future<void> _load() => _run(() => widget.controller.gateway.loadInspection(),
      failure: '상태를 불러오지 못했습니다.', quiet: true);

  /// Runs one gateway call and shows its result. [quiet] keeps a failure out of the snack bar (it goes to the banner).
  Future<void> _run(
    Future<InspectionBundle> Function() call, {
    required String failure,
    String? done,
    bool quiet = false,
  }) async {
    setState(() => _busy = true);
    try {
      final data = await call();
      if (!mounted) return;
      setState(() {
        _data = data;
        _error = null;
      });
      if (done != null) showMessage(context, done);
    } on VpnGatewayException catch (e) {
      if (!mounted) return;
      if (quiet) {
        setState(() => _error = e.message);
      } else {
        showMessage(context, e.message);
      }
    } on Object {
      if (!mounted) return;
      if (quiet) {
        setState(() => _error = failure);
      } else {
        showMessage(context, failure);
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<bool> _confirm(String title, String body, String yes) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(title),
        content: SingleChildScrollView(child: Text(body)),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('취소'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: Text(yes),
          ),
        ],
      ),
    );
    return ok == true;
  }

  Future<void> _create() async {
    final data = _data;
    if (data != null && data.ca.exists) {
      final ok = await _confirm(
        '인증서를 새로 만들까요?',
        '지금 있는 인증서는 쓸 수 없게 됩니다. 새 인증서를 다시 저장해 설치해야 하고, '
            '예전 인증서는 설정에서 직접 지워 주세요.',
        '새로 만들기',
      );
      if (!ok || !mounted) return;
    }
    await _run(
      () => widget.controller.gateway.createInspectionCa(),
      failure: '인증서를 만들지 못했습니다.',
      done: '인증서를 만들었습니다. 파일로 저장해 설치해 주세요.',
    );
  }

  Future<void> _export() async {
    setState(() => _busy = true);
    try {
      final saved = await widget.controller.gateway.exportInspectionCa();
      if (mounted) {
        showMessage(
          context,
          saved ? '인증서를 저장했습니다. 이제 설치 화면에서 설치해 주세요.' : '저장을 취소했습니다.',
        );
      }
    } on VpnGatewayException catch (e) {
      if (mounted) showMessage(context, e.message);
    } on Object {
      if (mounted) showMessage(context, '인증서를 저장하지 못했습니다.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _openSettings() async {
    try {
      await widget.controller.gateway.openCertificateSettings();
    } on VpnGatewayException catch (e) {
      if (mounted) showMessage(context, e.message);
    } on Object {
      if (mounted) showMessage(context, '설정 화면을 열지 못했습니다.');
    }
  }

  Future<void> _delete() async {
    final ok = await _confirm(
      '인증서를 삭제할까요?',
      'HTTPS 검사가 꺼지고, 읽은 내용도 지워집니다. 설치해 둔 인증서는 이 앱이 지울 수 없으니 '
          '설정의 "사용자 인증서"에서 직접 삭제해 주세요.',
      '삭제',
    );
    if (!ok || !mounted) return;
    await _run(
      () async {
        final data = await widget.controller.gateway.deleteInspectionCa();
        await widget.controller.load();
        return data;
      },
      failure: '인증서를 삭제하지 못했습니다.',
      done: '인증서를 삭제했습니다.',
    );
  }

  Future<void> _toggle(bool on) async {
    if (on) {
      final ok = await _confirm(
        InspectionScreen.consentTitle,
        [for (final p in InspectionScreen.consentPoints) '• $p'].join('\n\n') +
            '\n\n${InspectionScreen.limits}',
        '동의하고 켜기',
      );
      if (!ok || !mounted) return;
    }
    setState(() => _busy = true);
    final error = await widget.controller.patch({'httpsInspection': on});
    if (!mounted) return;
    setState(() => _busy = false);
    if (error != null) {
      showMessage(context, error);
      return;
    }
    await _load();
  }

  String _caText(InspectionCa ca) {
    if (!ca.exists) return '아직 만들지 않았습니다.';
    if (ca.expired) return '유효기간이 지났습니다. 새로 만들어 다시 설치해야 합니다.';
    final until = ca.notAfter == null ? '' : ' (${formatDateTime(ca.notAfter!)}까지)';
    return ca.installed ? '설치됨$until' : '만들어졌지만 아직 설치되지 않았습니다$until';
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final data = _data;
    final settings = widget.controller.bundle?.settings;
    final enabled = settings?.httpsInspection ?? data?.enabled ?? false;
    final problem = data?.problem ?? settings?.inspectionProblem;
    final canSwitch = data != null && !_busy && (enabled || (problem == null && data.ca.exists));

    return Scaffold(
      appBar: AppBar(
        title: const Text('HTTPS 검사 (베타)'),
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
          const NoticeBanner(
            message: '베타 기능입니다. 선택한 앱의 HTTPS 통신 내용을 이 앱이 풀어서 보여 줍니다. '
                '켜기 전에 아래 한계를 읽어 주세요.',
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 12, 20, 0),
            child: Text(
              InspectionScreen.limits,
              style: textTheme.bodySmall?.copyWith(color: AppColors.textSecondary),
            ),
          ),
          if (data != null && enabled && data.state == InspectionState.notReady)
            NoticeBanner(message: data.reason ?? '검사를 시작하지 못했습니다.'),
          if (data != null && data.state == InspectionState.active)
            NoticeBanner(
              message: '검사 중입니다. 지금까지 ${formatCount(data.inspectedConnections)}개 연결을 읽었습니다.',
              color: AppColors.accent,
            ),
          if (data != null && enabled && !data.running)
            const NoticeBanner(
              message: '보호가 꺼져 있습니다. 검사는 보호가 켜진 동안에만 동작하고, 다시 연결할 때 적용됩니다.',
            ),
          const SectionHeader('1. 조건'),
          ListTile(
            leading: Icon(
              problem == null ? Icons.check_circle_outline_rounded : Icons.info_outline_rounded,
              color: problem == null ? AppColors.accent : AppColors.warning,
            ),
            title: Text(problem ?? '접속 우회가 켜져 있고, 선택한 앱만 보호합니다.'),
            subtitle: const Text('검사는 접속 우회 위에서, 사용자가 고른 앱에만 동작합니다.'),
          ),
          const SectionHeader('2. 인증서'),
          if (data != null)
            ListTile(
              leading: Icon(
                data.ca.usable ? Icons.verified_user_outlined : Icons.gpp_maybe_outlined,
                color: data.ca.usable ? AppColors.accent : AppColors.warning,
              ),
              title: Text(_caText(data.ca)),
              subtitle: data.ca.fingerprint == null
                  ? null
                  : Text('지문(SHA-256)\n${data.ca.fingerprint}'),
            )
          else if (_error == null)
            const Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: CircularProgressIndicator()),
            ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 4, 16, 0),
            child: Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                FilledButton.icon(
                  onPressed: _busy || data == null ? null : () => unawaited(_create()),
                  icon: const Icon(Icons.add_moderator_outlined),
                  label: Text(data?.ca.exists == true ? '새로 만들기' : '인증서 만들기'),
                ),
                OutlinedButton.icon(
                  onPressed:
                      _busy || data == null || !data.ca.exists ? null : () => unawaited(_export()),
                  icon: const Icon(Icons.save_alt_rounded),
                  label: const Text('파일로 저장'),
                ),
                OutlinedButton.icon(
                  onPressed: _busy ? null : () => unawaited(_openSettings()),
                  icon: const Icon(Icons.settings_outlined),
                  label: const Text('설치 화면 열기'),
                ),
                OutlinedButton.icon(
                  onPressed:
                      _busy || data == null || !data.ca.exists ? null : () => unawaited(_delete()),
                  icon: const Icon(Icons.delete_outline_rounded),
                  label: const Text('삭제'),
                ),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 12, 20, 0),
            child: Text(
              '설치 방법: ① "파일로 저장"으로 인증서 파일(.crt)을 저장합니다. '
              '② "설치 화면 열기"로 설정의 보안 메뉴를 엽니다. '
              '③ 기타 보안 설정 → 암호화 및 사용자 인증 정보 → 인증서 설치 → CA 인증서를 고르고 저장한 파일을 선택합니다. '
              '(메뉴 이름은 기기마다 조금 다릅니다.) '
              '이 인증서의 개인키는 이 기기 안에서 암호화되어 보관되며 밖으로 나가지 않습니다. '
              '쓰지 않게 되면 삭제하고 설정에서도 지워 주세요.',
              style: textTheme.bodySmall?.copyWith(color: AppColors.textSecondary),
            ),
          ),
          const SectionHeader('3. 켜기'),
          SwitchListTile(
            secondary: const Icon(Icons.manage_search_rounded),
            title: const Text('HTTPS 검사 (베타)'),
            subtitle: Text(
              enabled
                  ? '켜짐. 다시 연결할 때부터 선택한 앱에 적용됩니다.'
                  : (problem ?? (data?.ca.exists == false ? '먼저 인증서를 만들어 설치해 주세요.' : '꺼짐 (기본)')),
            ),
            value: enabled,
            onChanged: canSwitch ? (v) => unawaited(_toggle(v)) : null,
          ),
          const SectionHeader('결과'),
          ListTile(
            leading: const Icon(Icons.list_alt_rounded),
            title: Text('읽은 요청 보기 (${formatCount(data?.entries.length ?? 0)})'),
            subtitle: const Text('메모리에만 있고, 보호를 끄면 지워집니다.'),
            trailing: const Icon(Icons.chevron_right_rounded),
            enabled: data != null,
            onTap: () => Navigator.of(context)
                .push(
                  MaterialPageRoute<void>(
                    builder: (_) => InspectionCaptureScreen(controller: widget.controller),
                  ),
                )
                .then((_) => unawaited(_load())),
          ),
        ],
      ),
    );
  }
}

/// The list of what inspection has read, newest first, and the details of one entry.
class InspectionCaptureScreen extends StatefulWidget {
  const InspectionCaptureScreen({super.key, required this.controller});

  final SettingsController controller;

  @override
  State<InspectionCaptureScreen> createState() => _InspectionCaptureScreenState();
}

class _InspectionCaptureScreenState extends State<InspectionCaptureScreen> {
  InspectionBundle? _data;
  String? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  Future<void> _load({bool clear = false}) async {
    setState(() => _busy = true);
    try {
      final gateway = widget.controller.gateway;
      final data = await (clear ? gateway.clearInspection() : gateway.loadInspection());
      if (mounted) {
        setState(() {
          _data = data;
          _error = null;
        });
      }
    } on VpnGatewayException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } on Object {
      if (mounted) setState(() => _error = '내용을 불러오지 못했습니다.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _clear() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('읽은 내용을 지울까요?'),
        content: const Text('메모리에 있는 목록이 모두 지워지며 되돌릴 수 없습니다.'),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('취소'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('지우기'),
          ),
        ],
      ),
    );
    if (ok == true && mounted) await _load(clear: true);
  }

  static String _bytes(int n) {
    if (n < 1024) return '$n B';
    if (n < 1024 * 1024) return '${(n / 1024).toStringAsFixed(1)} KB';
    return '${(n / (1024 * 1024)).toStringAsFixed(1)} MB';
  }

  static String _skipText(SkipReason r) => switch (r) {
        SkipReason.appRejected => '앱이 이 기기의 인증서를 믿지 않아 검사하지 못했습니다(다음부터 그대로 통과).',
        SkipReason.serverRejected => '실제 서버의 인증서 검증에 실패해 연결을 끊었습니다.',
        SkipReason.error => '연결 중 오류가 나서 검사하지 못했습니다.',
      };

  Color _statusColor(int? status) {
    if (status == null) return AppColors.textTertiary;
    if (status >= 500) return AppColors.error;
    if (status >= 400) return AppColors.warning;
    return AppColors.accent;
  }

  void _open(CapturedExchange e) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: AppColors.surface,
      builder: (context) => DraggableScrollableSheet(
        expand: false,
        initialChildSize: 0.85,
        maxChildSize: 0.95,
        builder: (context, scroll) => _Detail(entry: e, controller: scroll),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final data = _data;
    final entries = data?.entries ?? const <CapturedExchange>[];
    final skipped = data?.skipped ?? const <SkippedSite>[];

    return Scaffold(
      appBar: AppBar(
        title: const Text('읽은 요청'),
        scrolledUnderElevation: 0,
        actions: [
          IconButton(
            tooltip: '새로고침',
            icon: const Icon(Icons.refresh_rounded),
            onPressed: _busy ? null : () => unawaited(_load()),
          ),
          IconButton(
            tooltip: '모두 지우기',
            icon: const Icon(Icons.delete_outline_rounded),
            onPressed: _busy || entries.isEmpty && skipped.isEmpty ? null : () => unawaited(_clear()),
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
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 12, 20, 0),
            child: Text(
              '최근 ${formatCount(entries.length)}개(최대 200개). 쿠키·인증 값은 숨겨져 있고, 이 목록은 메모리에만 있습니다.',
              style: textTheme.bodySmall?.copyWith(color: AppColors.textTertiary),
            ),
          ),
          if (data == null && _error == null)
            const Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: CircularProgressIndicator()),
            )
          else if (entries.isEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 16, 20, 0),
              child: Text(
                data?.running == false
                    ? '보호가 꺼져 있어 읽은 내용이 없습니다.'
                    : '아직 읽은 요청이 없습니다. 선택한 앱에서 HTTPS 사이트를 열어 보세요.',
                style: textTheme.bodyMedium?.copyWith(color: AppColors.textTertiary),
              ),
            )
          else
            for (final e in entries)
              ListTile(
                dense: true,
                title: Text(
                  '${e.method.isEmpty ? '?' : e.method} ${e.host}${e.path}',
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
                subtitle: Text(
                  '${formatDateTime(e.at)} · ↑${_bytes(e.requestBytes)} ↓${_bytes(e.responseBytes)}'
                  '${e.completed ? '' : ' · 진행 중'}${e.note == null ? '' : ' · ${e.note}'}',
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
                trailing: Text(
                  e.status?.toString() ?? '–',
                  style: textTheme.titleSmall?.copyWith(color: _statusColor(e.status)),
                ),
                onTap: () => _open(e),
              ),
          if (skipped.isNotEmpty) ...[
            const SectionHeader('검사하지 못한 사이트'),
            for (final s in skipped)
              ListTile(
                dense: true,
                leading: const Icon(Icons.block_rounded),
                title: Text(s.host, maxLines: 1, overflow: TextOverflow.ellipsis),
                subtitle: Text('${_skipText(s.reason)} · ${formatCount(s.count)}회'),
              ),
          ],
        ],
      ),
    );
  }
}

class _Detail extends StatelessWidget {
  const _Detail({required this.entry, required this.controller});

  final CapturedExchange entry;
  final ScrollController controller;

  Widget _headers(BuildContext context, String title, List<(String, String)> items) {
    final textTheme = Theme.of(context).textTheme;
    if (items.isEmpty) return const SizedBox.shrink();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const SizedBox(height: 16),
        Text(title, style: textTheme.titleSmall?.copyWith(color: AppColors.accent)),
        const SizedBox(height: 6),
        for (final (name, value) in items)
          Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: SelectableText.rich(
              TextSpan(
                children: [
                  TextSpan(
                    text: '$name: ',
                    style: textTheme.bodySmall?.copyWith(fontWeight: FontWeight.w700),
                  ),
                  TextSpan(text: value, style: textTheme.bodySmall),
                ],
              ),
            ),
          ),
      ],
    );
  }

  Widget _body(BuildContext context, String title, String? text, int size) {
    final textTheme = Theme.of(context).textTheme;
    if (text == null && size == 0) return const SizedBox.shrink();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const SizedBox(height: 16),
        Text(
          '$title (${_InspectionCaptureScreenState._bytes(size)})',
          style: textTheme.titleSmall?.copyWith(color: AppColors.accent),
        ),
        const SizedBox(height: 6),
        SelectableText(
          text ?? '(텍스트가 아니거나 압축되어 있어 미리보기를 표시하지 않습니다)',
          style: textTheme.bodySmall?.copyWith(
            fontFamily: 'monospace',
            color: text == null ? AppColors.textTertiary : AppColors.textPrimary,
          ),
        ),
        if (text != null && size > text.length)
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(
              '앞부분만 표시합니다.',
              style: textTheme.labelSmall?.copyWith(color: AppColors.textTertiary),
            ),
          ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return ListView(
      controller: controller,
      padding: const EdgeInsets.fromLTRB(20, 16, 20, 32),
      children: [
        SelectableText(
          '${entry.method} ${entry.host}${entry.path}',
          style: textTheme.titleSmall,
        ),
        const SizedBox(height: 4),
        Text(
          '${formatDateTime(entry.at)} · ${entry.status == null ? '응답 없음' : '${entry.status} ${entry.reason}'}',
          style: textTheme.bodySmall?.copyWith(color: AppColors.textSecondary),
        ),
        if (entry.note != null)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(entry.note!, style: textTheme.bodySmall?.copyWith(color: AppColors.warning)),
          ),
        _headers(context, '요청 헤더', entry.requestHeaders),
        _body(context, '요청 본문', entry.requestBody, entry.requestBytes),
        _headers(context, '응답 헤더', entry.responseHeaders),
        _body(context, '응답 본문', entry.responseBody, entry.responseBytes),
      ],
    );
  }
}
