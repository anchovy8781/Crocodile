# Crocodile HTTPS 아키텍처

> 문서 버전 0.2 · 2026-12-18 · 코드의 실제 구조를 기준으로 쓴다.
> **"검증됨"** 으로 표시한 항목만 실제로 실행해 확인한 것이다. "미검증"은 실행하지 못했다는 뜻이다.

## 1. 한눈에

- **UI**: Flutter(Dart). 홈 화면, 설정(DNS 서버, 차단, 통계, 정보).
- **엔진**: Kotlin. 기본은 `VpnService`로 **DNS 질의만** TUN으로 받아 DoH/DoT로 전달한다. 사용자가 켜면(기본 꺼짐) **접속 우회**(§3a)로 모든 TCP/UDP 연결을 중계한다. 어느 쪽이든 HTTPS를 복호화하지 않는다.
- **연결**: MethodChannel(요청) + EventChannel(상태 푸시). 상태의 유일한 진실 공급원은 Kotlin의 상태기계다.

```
┌────────────── Flutter (lib/) ───────────────────────────────────┐
│ features/home · features/settings(+ dns / blocking / stats)     │
│ core/vpn: VpnController ── VpnGateway ── MethodChannelVpnGateway│
│ core/settings: SettingsController ── SettingsGateway ── (채널)  │
└──────────────┬──────────────────────────────────────────────────┘
     MethodChannel app.crocodile.crocodile_https/vpn
     EventChannel  app.crocodile.crocodile_https/vpn/events
┌──────────────┴──────────────────────────────────────────────────┐
│ Kotlin platform/ (Android API 의존)                              │
│   VpnBridge · CrocodileVpnService · ProtectionHub(상태기계 보유) │
│   DnsPathMonitor(터널 검증) · Notifications · Storage · Snapshots│
│ Kotlin engine/ (순수 JVM, 단위 테스트 대상)                      │
│   net/       IPv4·IPv6·UDP 코덱, DNS 전용 최소 TCP                │
│   relay/     접속 우회: TCP 종단·중계, UDP 중계, 첫 TLS 레코드 분할 │
│   dns/       메시지 파서·빌더, 응답 생성                          │
│   upstream/  DoH · DoT · 서버 풀(헬스·후순위) · 검증기·카탈로그   │
│   block/     차단 규칙, 목록 파서·내려받기                        │
│   core/      터널 처리, 리졸버, 상태기계, 통계, 벤치마크          │
│   settings/  설정 모델·직렬화    bridge/ 채널 직렬화              │
└─────────────────────────────────────────────────────────────────┘
```

소스 위치: Kotlin·매니페스트·리소스는 `native/android/app/src/main/` 아래에 있고, `flutter create`가 만든 `android/`에 `tool/build_android.sh`가 복사한다(템플릿의 MainActivity·런처 PNG·`values-night`는 제거). Gradle 설정은 건드리지 않고 `minSdk 26`과 (선택) 릴리스 서명 블록만 추가한다. Flutter 버전마다 Gradle 설정이 다르기 때문에 설치된 SDK가 만든 것을 그대로 쓰기 위해서다.

## 2. DNS 전용 터널

`VpnService.Builder`에는 아래 **가상 주소로 가는 호스트 라우트만** 추가한다. 그 밖의 트래픽은 VPN을 거치지 않는다.

| 용도 | IPv4 | IPv6 |
|---|---|---|
| TUN 주소 | 192.0.2.2/32 | 2001:db8::2/128 |
| 가상 DNS (`addDnsServer` + `addRoute`) | 192.0.2.1/32 | 2001:db8::1/128 |

"IPv6 누출 방지"를 켜면 `::/0` 라우트를 추가해 모든 IPv6 패킷을 TUN으로 받아 폐기한다(앱은 IPv4로 폴백). IPv6 전용망에서는 통신이 끊기므로 기본값은 꺼짐이고 설정에 경고를 적었다. 이 옵션은 연결을 다시 만들어야 적용된다(UI가 안내한다).

> 미검증: 라우트 없이 `addDnsServer`만으로 VPN DNS가 앱들에 적용되는 동작은 DNS66 등 기존 앱에서 알려진 방식이지만, **이 앱을 실기기에서 돌려 확인하지 못했다.** 자체 점검(§4)이 이 경로를 실제로 시험하므로, 적용되지 않는 기기에서는 "보호 활성화" 대신 오류가 표시된다.

## 3. 패킷 경로

```
TUN 읽기 → IP 파싱(v4/v6) → UDP/TCP 53, 목적지=가상 DNS?
  ├ 아니오(TCP 다른 포트) → RST로 즉시 거절 (비공개 DNS의 853 검증이 빨리 실패하도록)
  ├ 아니오(그 외)         → 폐기, 카운트만
  └ 예 → DNS 파싱 → 정책(허용 → 직접 차단 → 광고 → 추적 → 전달)
         ├ 차단: 로컬 응답(0.0.0.0/:: 또는 NXDOMAIN)
         └ 전달: DoH/DoT (protect된 소켓) → 응답 검증 → 응답 패킷 조립 → TUN 쓰기
```

- UDP 응답 한도는 `min(max(512, EDNS 크기), 1232)`. 더 크면 빈 TC 응답을 보내고, 클라이언트가 **DNS 전용 최소 TCP**(가상 DNS의 53번만)로 재시도한다.
- 동시 처리에 상한이 있고(`BoundedExecutor`), 초과분은 SERVFAIL로 답한다.
- 워커 스레드는 잡히지 않은 예외를 로그(이름 없음)로 남긴다. Android는 잡히지 않은 예외로 앱을 종료하기 때문이다.

## 3a. 접속 우회 (실험, 기본 꺼짐)

**왜 필요한가.** 일부 통신사는 TLS 첫 패킷(ClientHello)에서 서버 이름(SNI)을 읽어 접속을 끊는다(`ERR_CONNECTION_RESET`). DNS를 바꿔도 소용없다. 이 필터는 **한 패킷 안에서** 이름을 찾으므로, 같은 바이트를 여러 TCP 세그먼트로 나눠 보내면 통과하는 경우가 있다. 일반 앱(루트 없음)이 이를 하려면 연결 자체를 대신 이어 줘야 한다.

**구조.** 설정을 켜면 라우트 `0.0.0.0/0`·`::/0`이 추가되어 모든 앱의 패킷이 TUN으로 들어온다. 가상 DNS로 가는 것은 기존 DNS 경로가 처리하고, 나머지는 `RelayEngine`(스레드 1개, `Selector`)이 받는다.

```
앱(커널 TCP) ⇄ TUN ⇄ TcpRelay(앱 쪽 TCP 종단, 사용자 공간) ⇄ protect()된 SocketChannel ⇄ 실제 서버
```

- 앱의 SYN을 받으면 **서버 쪽 연결이 성립한 뒤에** SYN-ACK를 보낸다. 서버가 거절하면 앱은 RST를 받아 직접 연결할 때처럼 "연결 거부"를 본다.
- MSS만 협상한다(윈도 스케일·SACK 없음). 앱 쪽 수신 창을 지키고, 순서가 어긋난 세그먼트는 보관했다가 빈 곳이 메워지면 이어 붙이며, 손실은 중복 ACK·타이머로 한 세그먼트씩 재전송한다. 제로 윈도 탐침에 응답하고 창이 열리면 갱신을 보낸다. 반쯤 닫힘(FIN)을 양쪽 모두 지원한다.
- **분할.** 연결의 첫 바이트가 TLS 핸드셰이크 레코드이면 레코드가 다 모일 때까지(최대 16 KiB, 0.7초) 잡아 두었다가 `ClientHello`에서 서버 이름 위치를 찾아 **2바이트 / 서버 이름 중간 / 나머지**의 세 번에 나눠 쓴다. `TCP_NODELAY`를 켜고 조각 사이에 10 ms를 둔다(붙여 쓰면 커널이 다시 합칠 수 있다). 바이트는 바꾸지 않고, 복호화하지 않으며, TLS가 아니면 그대로 통과시킨다.
- **막는 것.** 터널의 가상 DNS가 아닌 곳으로 가는 평문 DNS(53) — 암호화 DNS 규칙을 우회하는 누출이므로 — 와, 서버 이름이 한 패킷에 그대로 보이는 QUIC(UDP 443). 브라우저는 QUIC이 안 되면 TCP로 되돌아간다. 멀티캐스트·루프백·링크로컬 주소와 ICMP(핑)는 중계하지 않는다. "IPv6 누출 방지"가 켜져 있으면 IPv6는 즉시 거절한다.
- 연결 수 상한 TCP 512 / UDP 256, 연결당 버퍼 상향 64 KiB·하향 128 KiB. 유휴 30분(반쯤 닫힌 연결은 5분) 후 정리한다.
- **실패하면 알린다.** 켜진 상태에서의 자체 점검은 DNS 점검에 더해, 이 앱이 보호 안 된 일반 소켓으로 선택한 DNS 서버의 TLS 포트에 실제로 접속해 인증서·호스트명이 맞는 핸드셰이크를 마쳐야 통과한다(터널→중계→서버 전 구간). 실패하면 "보호 활성화" 대신 오류를 보인다. 소켓을 `protect()`하지 못하면 연결하지 않는다(터널로 되돌아가 루프가 생기는 것보다 낫다).

한계: 필터가 패킷을 모아서 읽거나 IP·SNI 외의 방식으로 막는 통신사에서는 효과가 없다. 모든 통신이 앱을 거쳐 배터리·속도에 영향이 있다.

## 4. "보호 활성화"의 조건

`ActiveProof`는 `SelfCheck`만 만들 수 있고, 상태기계의 `activate(proof)`는 CONNECTING에서만 허용된다. 호출하는 쪽이 점검 없이 ACTIVE로 만들 수 없다.

1. **터널 경로 확인**(`AndroidTunnelVerifier`): 최대 4초 동안 VPN 네트워크의 `LinkProperties.dnsServers`에 가상 DNS가 있는지 기다리고, 엄격한 비공개 DNS(`privateDnsServerName != null`, API 28+)면 거부한다. 이어 `crocodile-check-<hex>.invalid`를 **시스템 리졸버로** 조회해 `forwardedQueries`가 9초 안에 늘어나는지 확인한다.
2. **업스트림 확인**: 실제 DoH/DoT 질의(`resolver.probe()`)가 유효한 응답을 받아야 한다.

둘 중 하나라도 실패하면 오류 메시지와 함께 ERROR가 되고, UI는 "보호 활성화"를 그리지 않는다. 활성 중에도 비공개 DNS 엄격 모드 전환이나 VPN 네트워크 소실을 2초 디바운스로 감시해 오류로 내린다. 시스템이 VPN을 회수(`onRevoke`)하거나 서비스가 예기치 않게 끝나면 "DNS 보호가 중단되었습니다" 알림을 띄운다(실패 시 DNS가 시스템 기본으로 돌아가므로 사용자가 알아야 한다).

상태: DISCONNECTED → PREPARING → CONNECTING → ACTIVE / ERROR. `moveTo()`는 ACTIVE·ERROR로 보내지 못한다(`activate`/`fail`만).

## 5. 업스트림 정책 (엔진 `upstream/`)

- **DNS는 DoH/DoT로만 나간다. 평문으로 폴백하지 않는다.** 모든 서버가 실패하면 SERVFAIL.
- **DoH**: RFC 8484 POST(`application/dns-message`), **HTTP/1.1 keep-alive**(HTTP/2 아님), 응답 길이·Content-Type·chunked 검증.
- **DoT**: RFC 7858, 2바이트 길이 프레이밍, 연결 재사용.
- **TLS**: 1.3/1.2만, `endpointIdentificationAlgorithm = "HTTPS"`(호스트명 검증), SNI, 플랫폼 신뢰 저장소. **인증서 검증을 끄는 코드는 없다.** 호스트명 불일치 시 실패하는 테스트가 있고, 그 한 줄을 지우면 정확히 그 테스트 2개가 실패하는 것을 확인했다(변이 시험).
- 부트스트랩 IP로 직접 접속한다(호스트명을 평문으로 조회하지 않음). 사용자 지정 서버를 호스트명으로 등록하면 부트스트랩 IP가 필요하다.
- 소켓 순서: `Socket()` → `bind(null)` → `service.protect(socket)` → `connect`. `protect`가 실패하면 연결하지 않고 예외를 낸다.
- **서버 풀**: 설정한 순서가 우선순위. 실패한 서버는 후순위로 밀리고(백오프) 영구 제외되지 않는다. 응답시간은 EWMA.
- 내장 서버: Cloudflare(`cloudflare-dns.com`, `one.one.one.one`), Google(`dns.google`), Quad9(`dns.quad9.net`, 필터링), AdGuard(`dns.adguard-dns.com`, 필터링). 공식 문서에서 확인한 주소를 썼으나 **실서버에 연결해 보지는 않았다.**
- 서버 "측정"은 사용자가 누를 때만 해당 서버에 `example.com` 질의를 몇 번 보내 새 연결/재사용 연결 응답시간과 실패 종류를 잰다.

## 6. 차단

- 판정 순서: **허용 → 직접 차단 → 광고 → 추적 → 전달.** 허용 목록에 걸리면 `ALLOWED`.
- 규칙 형식: hosts, 도메인 한 줄, `||example.com^`, `@@||example.com^`(허용). 정확 일치 + 접미사(서브도메인 포함) 집합.
- 응답: `0.0.0.0` / `::` 또는 NXDOMAIN(설정).
- **내장 목록은 아주 작은 샘플이다**(광고 33개·추적 19개 도메인). 실사용 수준의 차단을 하려면 사용자가 https 주소로 목록을 가져와야 한다(설정 → 차단 목록·응답 방식). 광고 목록 가져오기 창에는 추천 목록 2개(AdGuard DNS 필터, StevenBlack hosts)가 있고, 누르면 **주소만 입력**되며 내려받기는 사용자가 가져오기를 눌러야 시작된다. 추천 주소가 지금도 제공되는지는 앱이 확인하지 않는다(실패하면 서버 응답을 그대로 보여 준다). 목록이 없는 동안 화면에 안내 배너를 띄운다.
- **DNS 차단의 한계**: 광고 서버의 주소만 막는다. 유튜브 영상 광고처럼 콘텐츠와 같은 서버에서 오는 광고, 일부 앱 내부 광고는 막지 못한다(앱 화면에도 적어 두었다).
- 목록 가져오기: 사용자가 누를 때만, **보호가 켜진 상태에서만**(목록 서버 주소 조회가 암호화 DNS를 타도록). https만, 리다이렉트 3회 이하(각 단계도 https), 16 MB 상한, userinfo 거부. 내려받은 주소는 저장하지 않는다.
- "최근 차단한 도메인"은 기본 꺼짐. 켜면 **메모리 링 버퍼 50개**에만 두고, 끄거나 연결을 끊으면 지운다.

## 7. 저장과 프라이버시

| 항목 | 저장 |
|---|---|
| 설정, 사용자 지정 서버, 직접 차단·허용 목록 | `SharedPreferences("crocodile_settings")` |
| 가져온 차단 목록 | `filesDir/lists/*.list`(임시 파일 후 rename), 가져온 시각·개수 |
| 통계(요청·차단 수, 응답시간, 서버 상태) | **저장하지 않음.** 보호가 켜진 동안 메모리에만 있음 |
| 질의한 도메인 | **저장·로그하지 않음.** (`EngineLog` 메시지에는 도메인이 들어가지 않음. 단, 최근 차단 목록 기능을 켠 경우의 메모리 보관은 위 §6) |

`allowBackup=false`, `usesCleartextTraffic=false`. 권한: `INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`(Android 13+, 한 번만 요청하고 거부해도 연결은 된다).

## 8. Android 14 포그라운드 서비스

`foregroundServiceType="specialUse"` + `PROPERTY_SPECIAL_USE_FGS_SUBTYPE=vpn_dns_protection`, 시작은 API 34+에서 3인자 `startForeground`. **VPN 앱이 `systemExempted`를 쓸 수 있는지는 검색으로 확인하지 못했다**(`specialUse`는 Play 심사에서 사용 목적 설명이 필요할 수 있다). 기기와 Play 정책 확인이 남아 있다.

## 9. 플랫폼 설계 메모

- minSdk 26. 서비스의 생명주기 작업은 한 스레드에서 직렬화하고, `generation` 카운터로 오래된 연결 시도를 취소하며, `stopSelf(startId)`로 새 시작과의 경합을 피한다.
- 항상 켜진 VPN(`SERVICE_INTERFACE`)으로 시작되는 경로를 처리한다. 앱의 "VPN 자동 연결" 항목은 **구현하지 않아 비활성("준비 중")** 이다. 사용자는 Android 설정의 "상시 VPN"을 쓸 수 있다(미검증).
- 터널 MTU 1500, 블로킹 모드, API 29+에서 `setMetered(false)`.

## 10. 검증 현황

| 항목 | 결과 |
|---|---|
| 순수 JVM 엔진 컴파일 (`-Werror`, Kotlin 2.0.21, JDK 21) + JUnit | **검증됨: 187개 통과** (`tool/test_core.sh`) |
| 접속 우회 중계를 **실제 리눅스 TCP/IP 스택**으로 시험(네트워크 네임스페이스 + TUN, `tool/tests/tun_bridge.c`) | **검증됨**: 소량·1 MiB 에코, 8 MiB 다운로드(서버가 먼저 닫음), 4 MiB 업로드+반쯤 닫힘, 닫힌 포트 거절, 서버 RST 전달, 40개 동시 연결, **패킷 손실 4% 양방향 6가지 패턴**, 앱 수신 창이 닫힌 느린 다운로드, UDP 양방향, 평문 DNS·QUIC 거절 (`RelayKernelTest`; 로컬에선 root/sudo가 없으면 건너뛰고, **CI에서는 root로 실행하며 건너뛰면 실패**하도록 해서 CI 실행 50359268129에서 실제로 돌았다) |
| 서버 이름이 **실제로 여러 TCP 세그먼트로 갈라져** 나가는지 | **검증됨**: 루프백에서 패킷을 직접 관찰해 세그먼트 크기(2바이트·이름 중간·나머지)와 "어느 세그먼트에도 이름 전체가 없음"을 확인, 분할을 끈 대조 시험은 한 세그먼트 (`RelayKernelTest`, AF_PACKET이라 root 필요) |
| 엔진을 Kotlin 언어 1.8 / 1.9 로 컴파일 | **검증됨** (Flutter 템플릿의 Kotlin 버전 차이 대비) |
| 엔진의 JDK 9+ 전용 API 사용(안드로이드에 없음) | **검증됨**: grep 결과 없음 |
| 로컬 TLS 서버 대상 DoH/DoT 통합(정상·호스트명 불일치·타임아웃·변조 응답) | **검증됨** (테스트 내 가짜 서버, 임시 인증서) |
| 가짜 TUN 왕복(UDP/TCP·IPv4/IPv6·TC 재시도) | **검증됨** (`TunnelE2ETest`) |
| Android 계층(`platform/`) 컴파일 | **검증됨**: 실제 Android SDK(compileSdk 36)로 CI에서 디버그 APK·릴리스 AAB가 빌드됨(접속 우회 코드 포함, 실행 50359268129). 로컬 `tool/check_android_layer.sh`는 스텁 기준이라 참고용 |
| 빌드 스크립트의 파일 복사·`minSdk` 패치·서명 블록·재실행·실패 경로 | **검증됨**: 가짜 `flutter`로 시험했고, CI 첫 실행에서 서명 블록(`java.util.Properties`)의 Gradle 컴파일 오류가 드러나 import 방식으로 고쳐 통과(로컬 Gradle 8.14.3으로 재현·수정 확인) |
| Dart 코드 (`flutter analyze`, `flutter test`) | **검증됨**(CI, Flutter 3.50.3): 경고·오류 0개, 정보 21개(`package:flutter/material.dart` 폐기 안내), 테스트 100개 통과(실행 50359268129) |
| 디버그 APK / 릴리스 AAB | **CI에서 빌드됨**(실행 50359268129). 매니페스트(`aapt2`): 패키지 `app.crocodile.crocodile_https`, `CrocodileVpnService` 선언 확인. debug 키 서명이라 Play 업로드 불가 |
| 실기기: VPN DNS 적용, DNS·IPv6 누출, 전환, 비공개 DNS, 상시 VPN, FGS | **미검증** — 절차는 [DEVICE_TEST.md](DEVICE_TEST.md) |
| 실서버(Cloudflare/Google/Quad9/AdGuard) 연결 | **미검증** |
| 접속 우회가 **실제 통신사 필터를 통과하는지**, 실기기에서의 속도·배터리·`protect(SocketChannel.socket())` 동작 | **미검증** — 필터가 있는 망에서만 확인 가능. [DEVICE_TEST.md](DEVICE_TEST.md) 9단계 |

## 11. 알려진 한계

- 접속 우회(§3a)를 켜면 모든 통신이 이 앱을 거친다. 통신 내용은 읽지 않지만, 앱이 멈추면 인터넷이 끊긴다. 그래서 기본은 꺼짐이다.
- IP 주소를 숨기지 않는다. DNS 보호 앱이며 화면에서도 그렇게 주장하지 않는다.
- 자체 DNS 주소를 쓰거나 앱 내부 DoH를 쓰는 앱(브라우저의 보안 DNS 등)은 시스템 DNS를 쓰지 않으므로 이 앱을 거치지 않는다.
- Android의 엄격한 **비공개 DNS**가 켜져 있으면 VPN DNS가 무시된다. 연결 시 감지해 오류로 알린다.
- 내장 차단 목록은 샘플이다. 외부 목록은 사용자가 직접 가져온다.
- 개인정보 처리방침 화면은 **초안**이다. 출시 전에 실제 동작과 대조해야 한다.
