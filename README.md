# Crocodile HTTPS

Android용 DNS 보호 앱. DNS 질의를 DoH(기본) 또는 DoT로 암호화해 전달하고, DNS 기반으로 광고·추적 도메인을 차단한다. UI는 Flutter, VPN/DNS 엔진은 Kotlin(`VpnService`)이다. 기본은 DNS만 다루며, 사용자가 켜는 **접속 우회(실험)** 를 쓰면 모든 연결을 대신 이어 주면서 TLS 첫 패킷을 나눠 보내 서버 이름(SNI) 기반 차단을 피한다. 기본 상태에서는 HTTPS를 복호화하지 않고 통신 내용을 읽거나 바꾸지 않으며, 방문 도메인을 저장하거나 로그에 남기지 않는다. 예외는 사용자가 직접 켜는 **HTTPS 검사(베타)** 하나뿐이다(아래 참고).

- 구조와 검증 현황: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 실기기 시험 절차(명세 10단계): [docs/DEVICE_TEST.md](docs/DEVICE_TEST.md)

## 현재 상태 (솔직하게)

**이 저장소에는 빌드된 APK/AAB 파일이 들어 있지 않다.** 바이너리는 GitHub Actions가 만들어 실행 결과(Artifacts)로 올린다. 소스를 작성한 환경에는 Flutter SDK와 Android SDK가 없어 거기서는 APK를 만들 수 없었고, 가짜 APK도 넣지 않았다.

GitHub Actions(실행 50425783068, 커밋 aecbc89, Flutter 3.50.3)에서 엔진 JUnit 240개, `flutter analyze`(오류·경고 없음, 정보 24개), `flutter test` 184개, 디버그 APK, 릴리스 AAB까지 통과했다. 앱별 설정, 자동 연결, 목록 자동 갱신, 네트워크 로그, 응답 캐시, 속도 개선, 분할 방식 자동 전환이 모두 이 빌드에 들어 있다. CI가 만든 파일은 **debug 키로 서명된 테스트용**이다.

| 영역 | 상태 |
|---|---|
| Kotlin 엔진(DNS, DoH/DoT, 터널, 차단, 캐시, 접속 우회 중계, 설정 직렬화) | **JUnit 240개 통과**(로컬, 리눅스 TCP/IP 스택 위 중계 시험·통신사 필터 모형 시험 포함) |
| Android 계층(VpnService, 브리지, 알림, 저장) | **실제 Android SDK로 컴파일됨**(CI의 디버그 APK·릴리스 AAB 빌드). 동작은 기기에서 확인 전 |
| Flutter UI + 설정·차단·통계·앱별·로그 화면 + 채널 연결 | CI에서 `flutter analyze` 경고·오류 0개(정보 24개), `flutter test` **184개 통과**(화면 겹침 시험 포함) |
| 빌드 스크립트·CI | **실제 빌드 성공**(첫 실행은 서명 블록의 Gradle 컴파일 오류로 실패 → 수정 후 통과) |
| 실기기 동작(DNS 적용, 누출 시험 등) | **미검증** |

빌드가 된다는 것과 앱이 기기에서 제대로 보호한다는 것은 다르다. 후자는 [docs/DEVICE_TEST.md](docs/DEVICE_TEST.md)의 절차로 실기기에서 확인해야 한다.

## APK / AAB 만들기

### A. 내 PC에서 (Linux · macOS · WSL · Git Bash)

필요: Flutter(stable, Dart 3.7 이상), Android SDK(`flutter doctor`의 Android toolchain 항목이 녹색), JDK 17.

```bash
tool/build_android.sh                 # android/ 생성 → 소스 복사 → analyze → test → 디버그 APK + 릴리스 AAB
ls dist/                              # crocodile_https-debug.apk, crocodile_https-release.aab, SHA256SUMS.txt
tool/build_android.sh --install       # 연결된 기기에 디버그 APK 설치(adb)
tool/build_android.sh --help          # 옵션 전체
```

스크립트는 단계마다 실패하면 즉시 멈춘다. `--skip-tests`를 쓰면 analyze/test를 **건너뛴다고 출력**한다.

**릴리스 서명.** 키 없이 빌드한 릴리스 AAB는 debug 키로 서명되어 테스트용이며 Play Store에 올릴 수 없다. 업로드 키를 만들려면:

```bash
tool/build_android.sh --prepare-only  # android/ 만 준비
tool/make_upload_key.sh               # 비밀번호를 직접 입력 → android/upload-keystore.jks, android/key.properties
tool/build_android.sh                 # 이후 릴리스가 이 키로 서명됨
```

키스토어와 `key.properties`는 `.gitignore`에 있다. 커밋하지 말고 키스토어는 따로 백업한다(분실하면 같은 앱의 업데이트를 올릴 수 없다).

### B. Windows PowerShell (bash 없이 직접)

```powershell
flutter create --platforms=android --org app.crocodile --project-name crocodile_https .
# 1) native\android\app\src\main\AndroidManifest.xml  ->  android\app\src\main\AndroidManifest.xml (덮어쓰기)
# 2) native\android\app\src\main\kotlin\*             ->  android\app\src\main\kotlin\        (템플릿 MainActivity.kt 삭제 후 복사)
# 3) native\android\app\src\main\res\*                ->  android\app\src\main\res\
#    android\app\src\main\res\mipmap-*\ic_launcher.png 와 res\values-night 폴더는 삭제
# 4) android\app\build.gradle.kts 에서  minSdk = flutter.minSdkVersion  ->  minSdk = 26
flutter pub get
flutter analyze
flutter test
flutter build apk --debug          # build\app\outputs\flutter-apk\app-debug.apk
flutter build appbundle --release  # build\app\outputs\bundle\release\app-release.aab
```

### C. GitHub Actions

이 폴더를 GitHub 저장소에 올리면 `.github/workflows/build-android.yml`이 엔진 테스트 → Flutter analyze/test → 디버그 APK + 릴리스 AAB 빌드를 실행하고 `crocodile-https-android` 아티팩트로 올린다. CI 산출물은 debug 키로 서명되어 **기기 테스트 전용**이다. (워크플로는 실행해 보지 못했다.)

## 사용 방식

1. 앱을 열고 큰 버튼을 누르면 Android의 VPN 연결 요청이 뜬다(시스템 요청이며 앱이 이 요청을 생략하지 않는다).
2. 연결되면 엔진이 스스로 점검한다(터널이 실제로 DNS를 받는지, 선택한 서버가 실제로 응답하는지). **통과해야만 "보호 활성화"**가 표시된다. 실패하면 이유와 함께 "연결 오류"가 표시된다.
3. 설정에서 DNS 서버(Cloudflare·Google·Quad9·AdGuard 또는 직접 추가), DoH/DoT 우선순위, 광고·추적 차단, 차단 응답 방식, 목록 가져오기, IPv6 누출 방지, 통계·서버 측정을 쓸 수 있다.
4. 아래 항목은 **모두 기본 꺼짐**이다. 필요할 때 켠다(전부 기기 동작은 아직 확인하지 못했다).
   - **접속 우회(실험)**: 모든 연결을 앱이 대신 이어 TLS 첫 패킷을 나눠 보낸다. 막히면 다른 방식(레코드 분할 → 그대로)으로 자동 재시도한다.
   - **앱별 설정**: 선택한 앱만 보호 / 선택한 앱만 제외.
   - **VPN 자동 연결**: 부팅 뒤 자동 연결(VPN 권한이 이미 허용돼 있어야 함).
   - **목록 자동 갱신**: 가져온 차단 목록을 주기적으로 다시 내려받는다.
   - **네트워크 로그**: 연결 이벤트만 기록(방문 사이트 이름 없음). 화면에서 보고, 파일로 저장하고, 삭제할 수 있다.

내장 차단 목록은 **아주 작은 샘플**이다. 실제로 광고를 막으려면 설정 → 차단 목록·응답 방식에서 https 주소의 목록을 가져온다(보호가 켜진 상태에서만 가능).

## 폴더 구조

```
lib/                          Flutter 앱
  core/vpn, core/settings     게이트웨이(채널), 컨트롤러, 모델
  features/home, settings     화면
test/                         Dart 테스트(가짜 게이트웨이는 test/support — 앱에는 포함되지 않음)
native/android/app/src/main/  Kotlin 엔진·플랫폼 계층, 매니페스트, 리소스  (빌드 시 android/ 로 복사)
native/android/app/src/test/  엔진 JUnit 테스트(순수 JVM)
tool/
  build_android.sh            APK/AAB 빌드
  make_upload_key.sh          업로드 키 생성
  test_core.sh                엔진 JUnit 실행 (Kotlin 컴파일러 필요)
  check_android_layer.sh      platform/ 을 스텁으로 타입 검사 (SDK 컴파일의 대체가 아님)
docs/                         아키텍처, 실기기 시험 절차
```

엔진 테스트만 돌리려면(Flutter 불필요): `tool/test_core.sh` — JDK 17+와 Gradle 배포판의 `lib/`(Kotlin 컴파일러·JUnit 포함, `GRADLE_LIB`로 지정)가 필요하다.

## 지키는 규칙

- 네이티브 엔진이 상태의 유일한 진실 공급원이다. UI는 보고받은 상태만 표시하며, 측정값이 없으면 `—`로 표시한다.
- DNS는 DoH/DoT로만 나간다. 모든 서버가 실패해도 평문 DNS로 폴백하지 않고 SERVFAIL로 답한다.
- 인증서·호스트명 검증을 끄지 않는다. 기본 상태에서는 HTTPS를 복호화하지 않는다.
- **HTTPS 검사(베타)** (기본 꺼짐): 사용자가 고른 앱의 HTTPS 연결만 이 기기 안에서 풀어 요청·응답을 보여 준다. 접속 우회와 "선택한 앱만 보호"(앱 1개 이상)가 켜져 있어야 하고, 사용자가 이 기기에서 만든 CA 인증서를 직접 설치해야 한다. 읽은 내용은 메모리에만 있고(최대 200건) 파일·내보내기·전송이 없으며, 쿠키·인증 헤더 값, 주소 뒤의 값, 양식 값은 숨긴다. 실제 서버의 인증서·호스트명은 계속 검증한다. 한계: Android 7+ 앱 대부분은 사용자 인증서를 믿지 않아(브라우저 등 일부만 동작) 실패하면 다음 연결부터 그냥 통과시키고, 인증서 고정·게임·은행·부정행위 방지 앱은 깨지거나 제재될 수 있으며, HTTP/2는 지원하지 않는다(HTTP/1.1만).
- 방문 도메인을 디스크에 저장하거나 로그에 남기지 않는다(사용자가 켠 "최근 차단" 목록은 메모리에만 있다).
- 사용자 동의 없이 데이터를 전송하지 않는다.
- 테스트용 가짜 엔진은 앱에 포함하지 않는다.
