import 'package:flutter/material.dart';

import '../../../core/theme/app_colors.dart';
import '../../../core/vpn/vpn_status.dart';

/// Connection state headline plus a one-line explanation.
class StatusHeader extends StatelessWidget {
  const StatusHeader({
    super.key,
    required this.status,
    this.errorMessage,
  });

  final VpnStatus status;
  final String? errorMessage;

  Color get _color => switch (status) {
        VpnStatus.disconnected => AppColors.textPrimary,
        VpnStatus.preparing || VpnStatus.connecting => AppColors.warning,
        VpnStatus.active => AppColors.accent,
        VpnStatus.error => AppColors.error,
      };

  String get _hint => switch (status) {
        VpnStatus.disconnected => '버튼을 눌러 DNS 보호를 시작하세요',
        VpnStatus.preparing => 'VPN 권한과 DNS 서버를 확인하는 중입니다',
        VpnStatus.connecting => '암호화된 DNS 연결을 준비하는 중입니다',
        VpnStatus.active => 'DNS 요청이 암호화되어 전달되고 있습니다',
        VpnStatus.error => errorMessage ?? '연결에 실패했습니다. 다시 시도해 주세요',
      };

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;

    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        Semantics(
          liveRegion: true,
          child: Text(
            status.label,
            textAlign: TextAlign.center,
            style: textTheme.headlineSmall?.copyWith(
              color: _color,
              fontWeight: FontWeight.w700,
            ),
          ),
        ),
        const SizedBox(height: 8),
        Text(
          _hint,
          textAlign: TextAlign.center,
          style: textTheme.bodyMedium?.copyWith(color: AppColors.textSecondary),
        ),
      ],
    );
  }
}
