import 'package:flutter/material.dart';

import '../../../core/theme/app_colors.dart';
import '../../../core/vpn/vpn_status.dart';

/// Large circular connect / disconnect button.
///
/// The only animation is the progress ring while the engine is preparing or
/// connecting.
class ConnectButton extends StatelessWidget {
  const ConnectButton({
    super.key,
    required this.status,
    required this.requestPending,
    required this.onPressed,
  });

  static const double size = 196;

  final VpnStatus status;
  final bool requestPending;
  final VoidCallback onPressed;

  Color get _ringColor => switch (status) {
        VpnStatus.disconnected => AppColors.borderStrong,
        VpnStatus.preparing ||
        VpnStatus.connecting =>
          AppColors.warning.withValues(alpha: 0.25),
        VpnStatus.active => AppColors.accent,
        VpnStatus.error => AppColors.error,
      };

  Color get _fillColor => switch (status) {
        VpnStatus.disconnected => AppColors.surface,
        VpnStatus.preparing || VpnStatus.connecting => AppColors.surface,
        VpnStatus.active => AppColors.primaryDeep,
        VpnStatus.error => AppColors.errorSurface,
      };

  Color get _iconColor => switch (status) {
        VpnStatus.disconnected => AppColors.textSecondary,
        VpnStatus.preparing || VpnStatus.connecting => AppColors.warning,
        VpnStatus.active => AppColors.accent,
        VpnStatus.error => AppColors.error,
      };

  String get _semanticLabel => switch (status) {
        VpnStatus.disconnected => '보호 시작',
        VpnStatus.preparing || VpnStatus.connecting => '연결 취소',
        VpnStatus.active => '보호 해제',
        VpnStatus.error => '다시 연결',
      };

  @override
  Widget build(BuildContext context) {
    final VoidCallback? onTap = requestPending ? null : onPressed;

    return Semantics(
      button: true,
      enabled: onTap != null,
      label: _semanticLabel,
      onTap: onTap,
      excludeSemantics: true,
      child: SizedBox(
        width: size,
        height: size,
        child: Stack(
          children: [
            Positioned.fill(
              child: Material(
                color: _fillColor,
                shape: CircleBorder(
                  side: BorderSide(color: _ringColor, width: 3),
                ),
                child: InkWell(
                  customBorder: const CircleBorder(),
                  onTap: onTap,
                  child: Center(
                    child: Icon(
                      Icons.power_settings_new_rounded,
                      size: 72,
                      color: _iconColor,
                    ),
                  ),
                ),
              ),
            ),
            if (status.isTransitional)
              const Positioned.fill(
                child: IgnorePointer(
                  child: ExcludeSemantics(
                    child: CircularProgressIndicator(
                      strokeWidth: 3,
                      color: AppColors.warning,
                      backgroundColor: Colors.transparent,
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
