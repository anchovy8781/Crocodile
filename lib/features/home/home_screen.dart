import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/app_info.dart';
import '../../core/format/formatters.dart';
import '../../core/settings/settings_controller.dart';
import '../../core/theme/app_colors.dart';
import '../../core/vpn/vpn_controller.dart';
import '../settings/settings_screen.dart';
import 'widgets/connect_button.dart';
import 'widgets/croco_mark.dart';
import 'widgets/info_card.dart';
import 'widgets/protection_chip.dart';
import 'widgets/status_header.dart';

/// Main screen, top to bottom: logo, connection state, connect button,
/// protection state, DNS server, response time, blocked requests. The
/// settings button sits in the top bar.
class HomeScreen extends StatelessWidget {
  const HomeScreen({
    super.key,
    required this.controller,
    required this.settingsController,
  });

  final VpnController controller;
  final SettingsController settingsController;

  void _openSettings(BuildContext context) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => SettingsScreen(controller: settingsController),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Column(
          children: [
            _TopBar(onOpenSettings: () => _openSettings(context)),
            Expanded(
              child: ListenableBuilder(
                listenable: controller,
                builder: (context, _) => _HomeBody(controller: controller),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _TopBar extends StatelessWidget {
  const _TopBar({required this.onOpenSettings});

  final VoidCallback onOpenSettings;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;

    return Padding(
      padding: const EdgeInsets.fromLTRB(20, 8, 8, 0),
      child: Row(
        children: [
          const CrocoMark(size: 28),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              appName,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
                letterSpacing: 0.3,
              ),
            ),
          ),
          IconButton(
            tooltip: '설정',
            onPressed: onOpenSettings,
            color: AppColors.textSecondary,
            icon: const Icon(Icons.settings_outlined),
          ),
        ],
      ),
    );
  }
}

class _HomeBody extends StatelessWidget {
  const _HomeBody({required this.controller});

  final VpnController controller;

  @override
  Widget build(BuildContext context) {
    final snapshot = controller.snapshot;
    final status = snapshot.status;
    final server = snapshot.dnsServer;

    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(20, 16, 20, 24),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 480),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                StatusHeader(
                  status: status,
                  errorMessage: snapshot.errorMessage,
                ),
                const SizedBox(height: 28),
                Center(
                  child: ConnectButton(
                    key: const Key('connect-button'),
                    status: status,
                    requestPending: controller.requestPending,
                    onPressed: () => unawaited(controller.toggle()),
                  ),
                ),
                const SizedBox(height: 24),
                Center(child: ProtectionChip(status: status)),
                const SizedBox(height: 28),
                InfoCard(
                  icon: Icons.dns_outlined,
                  label: 'DNS 서버',
                  value: server?.name ?? noValue,
                  caption: server == null
                      ? '연결되면 표시됩니다'
                      : '${server.protocol.label} · ${server.endpoint}',
                ),
                const SizedBox(height: 12),
                IntrinsicHeight(
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Expanded(
                        child: InfoCard(
                          icon: Icons.speed_rounded,
                          label: '평균 응답속도',
                          value: formatLatency(snapshot.averageLatency),
                          caption: snapshot.averageLatency == null
                              ? '측정값 없음'
                              : 'DNS 요청 평균',
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: InfoCard(
                          icon: Icons.block_rounded,
                          label: '차단 요청',
                          value: formatCount(snapshot.blockedRequests),
                          caption:
                              '전체 ${formatCount(snapshot.dnsRequests)}건 중',
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
