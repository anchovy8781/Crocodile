import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/settings/settings_controller.dart';
import '../../core/settings/settings_models.dart';
import '../../core/theme/app_colors.dart';
import '../../core/vpn/vpn_snapshot.dart' show DnsProtocol;
import 'about_screen.dart';
import 'blocking_screen.dart';
import 'dns_servers_screen.dart';
import 'privacy_policy_screen.dart';
import 'stats_screen.dart';
import 'widgets/settings_widgets.dart';

/// Settings list (spec section 5). Every entry except "VPN 자동 연결" is backed
/// by the native engine; the one that is not is disabled and marked "준비 중"
/// instead of showing a control that does nothing.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({super.key, required this.controller});

  final SettingsController controller;

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  SettingsController get _controller => widget.controller;

  @override
  void initState() {
    super.initState();
    unawaited(_controller.load());
  }

  void _open(Widget screen) {
    Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => screen));
  }

  Future<void> _patch(Map<String, Object?> changes) async {
    final error = await _controller.patch(changes);
    if (!mounted || error == null) return;
    showMessage(context, error);
  }

  String _serverSummary(SettingsBundle? bundle) {
    if (bundle == null) return 'DoH / DoT 서버 선택, 사용자 지정 서버';
    final settings = bundle.settings;
    final custom = settings.selectedCustom;
    if (custom != null) {
      return '${custom.name} · ${custom.protocol.label} (사용자 지정)';
    }
    final provider = bundle.selectedProvider;
    final protocol = settings.preferDot ? DnsProtocol.dot : DnsProtocol.doh;
    return '${provider?.name ?? settings.providerId} · ${protocol.label} 우선';
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('설정'), scrolledUnderElevation: 0),
      body: ListenableBuilder(
        listenable: _controller,
        builder: (context, _) {
          final bundle = _controller.bundle;
          final settings = bundle?.settings;
          final canEdit = bundle != null && !_controller.busy;
          final loadError = _controller.loadError;

          return ListView(
            padding: const EdgeInsets.only(bottom: 24),
            children: [
              if (loadError != null)
                NoticeBanner(
                  message: loadError,
                  color: AppColors.error,
                  actionLabel: '다시 시도',
                  onAction: () => unawaited(_controller.load()),
                ),
              if (_controller.restartPending)
                NoticeBanner(
                  message: SettingsController.restartNotice,
                  actionLabel: '확인',
                  onAction: _controller.dismissRestartNotice,
                ),
              const SectionHeader('보호'),
              ListTile(
                leading: const Icon(Icons.dns_outlined),
                title: const Text('DNS 서버 선택'),
                subtitle: Text(_serverSummary(bundle)),
                trailing: const Icon(Icons.chevron_right_rounded),
                enabled: bundle != null,
                onTap: () => _open(DnsServersScreen(controller: _controller)),
              ),
              SwitchListTile(
                secondary: const Icon(Icons.language_rounded),
                title: const Text('IPv6 누출 방지'),
                subtitle: const Text(
                  '모든 IPv6 통신을 막아 앱이 IPv4로 연결하게 합니다. '
                  '켜면 모든 앱에서 IPv6를 쓸 수 없습니다. 다시 연결하면 적용됩니다.',
                ),
                value: settings?.blockIpv6 ?? false,
                onChanged: canEdit ? (v) => unawaited(_patch({'blockIpv6': v})) : null,
              ),
              SwitchListTile(
                secondary: const Icon(Icons.alt_route_rounded),
                title: const Text('접속 우회 (실험)'),
                subtitle: const Text(
                  '통신사가 서버 이름(SNI)을 보고 사이트를 막는 경우를 피합니다. '
                  '모든 앱의 연결을 이 앱이 대신 이어 주고, 접속 첫 패킷을 나눠 보냅니다. '
                  '통신을 복호화하지는 않지만 모든 통신이 앱을 거치므로 느려지거나 일부 앱이 '
                  '안 될 수 있고, 통신사에 따라 효과가 없을 수 있습니다. '
                  'QUIC(UDP 443)은 막아 브라우저가 일반 HTTPS로 연결하게 합니다. '
                  '다시 연결하면 적용됩니다.',
                ),
                value: settings?.connectionBypass ?? false,
                onChanged:
                    canEdit ? (v) => unawaited(_patch({'connectionBypass': v})) : null,
              ),
              const _PendingTile(
                icon: Icons.autorenew_rounded,
                title: 'VPN 자동 연결',
                subtitle: '앱을 열면 자동으로 보호를 시작합니다',
              ),
              const SectionHeader('차단'),
              SwitchListTile(
                secondary: const Icon(Icons.shield_outlined),
                title: const Text('광고 차단'),
                subtitle: const Text('DNS 기반 광고 도메인 차단'),
                value: settings?.blockAds ?? false,
                onChanged:
                    canEdit ? (v) => unawaited(_patch({'blockAds': v})) : null,
              ),
              SwitchListTile(
                secondary: const Icon(Icons.visibility_off_outlined),
                title: const Text('추적 도메인 차단'),
                subtitle: const Text('추적·분석 도메인 차단'),
                value: settings?.blockTrackers ?? false,
                onChanged: canEdit
                    ? (v) => unawaited(_patch({'blockTrackers': v}))
                    : null,
              ),
              ListTile(
                leading: const Icon(Icons.rule_rounded),
                title: const Text('차단 목록·응답 방식'),
                subtitle: const Text('목록 가져오기, 직접 차단·허용 도메인'),
                trailing: const Icon(Icons.chevron_right_rounded),
                enabled: bundle != null,
                onTap: () => _open(BlockingScreen(controller: _controller)),
              ),
              const SectionHeader('통계'),
              ListTile(
                leading: const Icon(Icons.bar_chart_rounded),
                title: const Text('연결 통계·서버 상태'),
                subtitle: const Text('DNS 요청, 차단 수, 응답시간, 서버 측정'),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () =>
                    _open(StatsScreen(gateway: _controller.gateway)),
              ),
              const SectionHeader('정보'),
              ListTile(
                leading: const Icon(Icons.info_outline_rounded),
                title: const Text('앱 정보'),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => _open(const AboutScreen()),
              ),
              ListTile(
                leading: const Icon(Icons.privacy_tip_outlined),
                title: const Text('개인정보 처리방침'),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => _open(const PrivacyPolicyScreen()),
              ),
            ],
          );
        },
      ),
    );
  }
}

class _PendingTile extends StatelessWidget {
  const _PendingTile({
    required this.icon,
    required this.title,
    required this.subtitle,
  });

  final IconData icon;
  final String title;
  final String subtitle;

  @override
  Widget build(BuildContext context) {
    return ListTile(
      enabled: false,
      leading: Icon(icon),
      title: Text(title),
      subtitle: Text(subtitle),
      trailing: DecoratedBox(
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: AppColors.borderStrong),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
          child: Text(
            '준비 중',
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
                  color: AppColors.textTertiary,
                ),
          ),
        ),
      ),
    );
  }
}
