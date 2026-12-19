import 'package:flutter/material.dart';

import '../../core/theme/app_colors.dart';

/// In-app privacy policy.
///
/// The text describes the design commitments of the app. It is a DRAFT until
/// step 11, when it is compared against what the finished app really does.
class PrivacyPolicyScreen extends StatelessWidget {
  const PrivacyPolicyScreen({super.key});

  static const String draftNotice =
      '개발 중인 버전의 초안입니다. 출시 전에 실제 동작과 대조하여 확정합니다.';

  static const List<({String title, String body})> _sections = [
    (
      title: '수집하지 않는 정보',
      body: 'Crocodile HTTPS에는 계정 가입이 없습니다. 개인정보와 방문 도메인 '
          '기록(DNS 조회 기록)을 수집·저장·판매하지 않으며, 광고·분석 SDK를 '
          '포함하지 않습니다.',
    ),
    (
      title: 'DNS 질의 처리',
      body: 'VPN이 켜져 있는 동안 기본적으로 기기의 DNS 질의만 처리합니다. 질의는 사용자가 '
          '선택한 DoH 또는 DoT 서버로 암호화되어 전달되며, 해당 서버 운영자의 '
          '개인정보 처리방침이 적용됩니다. 기본 상태에서는 HTTPS 트래픽을 복호화하거나 '
          '다른 앱의 통신 내용을 가로채지 않습니다. (예외: 아래 "HTTPS 검사 (베타)"를 '
          '사용자가 직접 켠 경우, 사용자가 고른 앱만)',
    ),
    (
      title: '기기에 저장되는 정보',
      body: '설정(앱별 설정에서 고른 앱의 패키지 이름 포함), 사용자 지정 DNS 서버, '
          '직접 입력한 차단·허용 도메인, 가져온 차단 목록(도메인 목록과 가져온 시각)이 '
          '기기 안에 저장됩니다. 목록을 내려받은 주소는 "목록 자동 갱신"을 켠 경우에만 '
          '같은 목록을 다시 내려받기 위해 저장하며, 목록을 삭제하면 함께 지워집니다. '
          '요청 수·차단 수·응답시간 같은 통계는 '
          '보호가 켜져 있는 동안 메모리에만 있으며 저장하지 않고, 연결을 끊으면 '
          '사라집니다. 앱을 삭제하면 저장된 정보가 모두 삭제됩니다.',
    ),
    (
      title: '최근 차단한 도메인',
      body: '기본은 꺼져 있습니다. 직접 켠 경우에만 최근 차단한 도메인 50개를 '
          '메모리에 보관해 통계 화면에 보여 줍니다. 파일로 저장하거나 외부로 '
          '보내지 않으며, 끄거나 연결을 끊으면 지워집니다. 로그에는 도메인 '
          '이름을 남기지 않습니다.',
    ),
    (
      title: '접속 우회 (실험)',
      body: '기본은 꺼져 있습니다. 켜면 이 기기의 모든 앱의 TCP·UDP 연결을 이 앱이 '
          '대신 이어 주며 접속 첫 패킷을 나눠 보냅니다. (HTTPS 검사를 켜지 않는 한) 통신 내용을 복호화하거나 '
          '저장하지 않고, 방문한 주소를 기록하지 않습니다. 연결을 이어 주는 동안 '
          '목적지 주소는 연결을 만드는 데에만 쓰이고 메모리에만 있습니다.',
    ),
    (
      title: 'HTTPS 검사 (베타)',
      body: '기본은 꺼져 있고, 접속 우회와 "선택한 앱만 보호"가 함께 켜져 있고 인증서를 '
          '사용자가 직접 설치한 경우에만 동작합니다. 이 기기에서 만든 인증서 발급기관(CA)으로 '
          '선택한 앱의 HTTPS 연결을 이 앱이 풀어서 보여 줍니다. 선택하지 않은 앱은 검사하지 '
          '않습니다. 읽은 요청의 주소·헤더·본문 앞부분은 메모리에만 있고 파일로 저장하거나 '
          '어디로도 전송하지 않으며, 보호를 끄거나 "지우기"를 누르거나 이 기능을 끄면 지워집니다. '
          '쿠키·인증 헤더 값, 주소 뒤의 값, 로그인 양식 값은 처음부터 숨깁니다. '
          '인증서의 개인키는 이 기기 안에서 Android 키 저장소의 키로 암호화되어 보관되며 '
          '밖으로 나가지 않습니다. 인증서 공개 파일은 사용자가 고른 위치에만 저장됩니다. '
          '실제 서버의 인증서와 이름은 그대로 검증하며 인증서 검증을 끄지 않습니다. '
          '인증서를 삭제하면 검사가 꺼집니다. 설치한 인증서는 설정에서 직접 지워 주세요.',
    ),
    (
      title: '네트워크 로그',
      body: '기본은 꺼져 있습니다. 켠 경우에만 연결 상태 변화, 오류 이유, 1분마다의 '
          '요약 수치(요청 수·차단 수 등)를 이 기기의 파일에 기록합니다. 방문한 사이트 '
          '주소, DNS 질의 내용, 다른 앱의 통신 내용은 기록하지 않습니다. 파일 크기는 '
          '제한되어 오래된 내용부터 지워지며, "로그 삭제"로 언제든 지울 수 있습니다. '
          '"파일로 저장"은 사용자가 고른 위치에 한 번 복사할 뿐 어디로도 전송하지 '
          '않습니다.',
    ),
    (
      title: '네트워크 전송',
      body: '사용자 동의 없이 데이터를 전송하지 않습니다. 다음 두 경우에만 직접 '
          '요청한 통신을 합니다. (1) 차단 목록 "가져오기"를 누르면 입력한 https '
          '주소에서 목록 파일을 내려받습니다. 이 주소의 조회도 암호화 DNS로 '
          '처리되며, "목록 자동 갱신"을 켜지 않으면 자동으로 다시 내려받지 않습니다. '
          '켜면 보호가 켜져 있는 동안 하루에 한 번 같은 주소에서 내려받습니다. '
          '(2) DNS 서버 "측정"을 누르면 해당 서버에 example.com 질의를 몇 번 보냅니다. '
          '두 경우 모두 사용자를 식별하는 정보는 보내지 않습니다.',
    ),
    (
      title: '사용하는 권한',
      body: 'VPN 연결(Android VpnService), 인터넷, 네트워크 상태 확인, 보호 중임을 '
          '알리는 상시 알림(포그라운드 서비스)과 알림 표시 권한, 부팅 완료 알림 수신(VPN 자동 '
          '연결을 켠 경우 재시작 뒤 보호를 다시 시작하는 데에만 사용). 알림 권한을 '
          '허용하지 않아도 보호 기능은 동작합니다. DNS 보호 목적 외에는 '
          '사용하지 않습니다.',
    ),
  ];

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;

    return Scaffold(
      appBar: AppBar(
        title: const Text('개인정보 처리방침'),
        scrolledUnderElevation: 0,
      ),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(20, 16, 20, 24),
        children: [
          DecoratedBox(
            decoration: BoxDecoration(
              color: AppColors.surface,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: AppColors.warning.withValues(alpha: 0.5)),
            ),
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Text(
                draftNotice,
                style: textTheme.bodySmall?.copyWith(color: AppColors.warning),
              ),
            ),
          ),
          for (final section in _sections) ...[
            const SizedBox(height: 24),
            Text(
              section.title,
              style: textTheme.titleSmall?.copyWith(
                color: AppColors.accent,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 8),
            Text(
              section.body,
              style: textTheme.bodyMedium?.copyWith(
                color: AppColors.textSecondary,
                height: 1.55,
              ),
            ),
          ],
        ],
      ),
    );
  }
}
