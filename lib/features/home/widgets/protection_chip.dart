import 'package:flutter/material.dart';

import '../../../core/theme/app_colors.dart';
import '../../../core/vpn/vpn_status.dart';

/// "보호 상태" indicator. Only `VpnStatus.active` is shown as protected.
class ProtectionChip extends StatelessWidget {
  const ProtectionChip({super.key, required this.status});

  final VpnStatus status;

  String get _text => switch (status) {
        VpnStatus.active => '보호 상태: 활성',
        VpnStatus.disconnected => '보호 상태: 비활성',
        VpnStatus.preparing || VpnStatus.connecting => '보호 상태: 확인 중',
        VpnStatus.error => '보호 상태: 보호되지 않음',
      };

  Color get _color => switch (status) {
        VpnStatus.active => AppColors.accent,
        VpnStatus.disconnected => AppColors.textTertiary,
        VpnStatus.preparing || VpnStatus.connecting => AppColors.warning,
        VpnStatus.error => AppColors.error,
      };

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: _color.withValues(alpha: 0.5)),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            DecoratedBox(
              decoration: BoxDecoration(color: _color, shape: BoxShape.circle),
              child: const SizedBox(width: 8, height: 8),
            ),
            const SizedBox(width: 8),
            // Flexible: with a large system font the text wraps instead of
            // running out of the chip.
            Flexible(
              child: Text(
                _text,
                textAlign: TextAlign.center,
                style: Theme.of(context).textTheme.labelLarge?.copyWith(
                      color: AppColors.textPrimary,
                    ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
