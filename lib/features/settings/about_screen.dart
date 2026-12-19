import 'package:flutter/material.dart';

import '../../core/app_info.dart';
import '../../core/theme/app_colors.dart';
import '../home/widgets/croco_mark.dart';

class AboutScreen extends StatelessWidget {
  const AboutScreen({super.key});

  static const List<String> _principles = [
    '기본 상태에서는 HTTPS 트래픽을 복호화하지 않습니다.',
    '직접 켠 HTTPS 검사(베타)에서만, 사용자가 고른 앱의 HTTPS 내용을 이 기기 안에서 확인합니다.',
    '기본 상태에서는 DNS 질의만 처리하며 다른 앱의 통신 내용을 가로채지 않습니다.',
    'DNS 서버 인증서 검증을 끄지 않습니다.',
    '방문 도메인 기록을 저장하거나 전송하지 않습니다.',
  ];

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;

    return Scaffold(
      appBar: AppBar(title: const Text('앱 정보'), scrolledUnderElevation: 0),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(20, 24, 20, 24),
        children: [
          const Center(child: CrocoMark(size: 72)),
          const SizedBox(height: 16),
          Text(
            appName,
            textAlign: TextAlign.center,
            style: textTheme.headlineSmall?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            '버전 $appVersion',
            textAlign: TextAlign.center,
            style: textTheme.bodyMedium?.copyWith(
              color: AppColors.textSecondary,
            ),
          ),
          const SizedBox(height: 24),
          Text(
            'Android용 DNS 보호 앱입니다. 암호화된 DNS(DoH, DoT)로 DNS 질의를 '
            '전달하고, DNS 기반으로 광고·추적 도메인을 차단합니다.',
            style: textTheme.bodyMedium?.copyWith(
              color: AppColors.textSecondary,
              height: 1.5,
            ),
          ),
          const SizedBox(height: 24),
          Text(
            '동작 원칙',
            style: textTheme.titleSmall?.copyWith(
              color: AppColors.accent,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 8),
          for (final principle in _principles)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Padding(
                    padding: EdgeInsets.only(top: 2, right: 10),
                    child: Icon(
                      Icons.check_rounded,
                      size: 18,
                      color: AppColors.accent,
                    ),
                  ),
                  Expanded(
                    child: Text(
                      principle,
                      style: textTheme.bodyMedium?.copyWith(height: 1.4),
                    ),
                  ),
                ],
              ),
            ),
          const SizedBox(height: 16),
          const Divider(),
          ListTile(
            contentPadding: EdgeInsets.zero,
            leading: const Icon(Icons.description_outlined),
            title: const Text('오픈소스 라이선스'),
            trailing: const Icon(Icons.chevron_right_rounded),
            onTap: () => showLicensePage(
              context: context,
              applicationName: appName,
              applicationVersion: appVersion,
              applicationIcon: const Padding(
                padding: EdgeInsets.all(12),
                child: CrocoMark(size: 48),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
