#!/usr/bin/env bash
# Builds Crocodile HTTPS for Android: a debug APK and a release AAB.
#
#   tool/build_android.sh [options]
#
# Needs on PATH: flutter (stable, Dart >= 3.7), a JDK 17, and an installed Android SDK
# (flutter doctor must be green for "Android toolchain").
#
# What it does, in order. Every step must succeed; nothing is skipped silently.
#   1. flutter create --platforms=android      (only when android/ does not exist yet)
#   2. copies the native sources over android/ (manifest, Kotlin, resources; never tests)
#   3. sets minSdk 26 and, if android/key.properties exists, release signing
#   4. flutter pub get, flutter analyze, flutter test
#   5. flutter build apk --debug, flutter build appbundle --release
#   6. copies results into dist/ with SHA-256 sums
#
# Options:
#   --skip-tests     skip flutter analyze / flutter test (build only)
#   --no-aab         do not build the release AAB
#   --release-apk    also build a release APK (signed like the AAB)
#   --install        adb install -r the debug APK on the connected device
#   --prepare-only   do steps 1-3 and stop (to open android/ in Android Studio)
#
# Release signing: create android/key.properties (see tool/make_upload_key.sh). Without it the
# release build is signed with the debug key, which is fine for testing but NOT for Play Store.
set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
ROOT="$(dirname "$(dirname "$SELF")")"
cd "$ROOT"

SKIP_TESTS=0
BUILD_AAB=1
RELEASE_APK=0
INSTALL=0
PREPARE_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --skip-tests) SKIP_TESTS=1 ;;
    --no-aab) BUILD_AAB=0 ;;
    --release-apk) RELEASE_APK=1 ;;
    --install) INSTALL=1 ;;
    --prepare-only) PREPARE_ONLY=1 ;;
    -h|--help) awk 'NR>1 && /^#/ {sub(/^# ?/, ""); print; next} NR>1 {exit}' "$SELF"; exit 0 ;;
    *) echo "알 수 없는 옵션: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '\n== %s\n' "$*"; }
die() { printf '오류: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' 명령을 찾을 수 없습니다. $2"; }

need flutter "Flutter SDK를 설치하고 PATH에 추가하세요 (https://docs.flutter.dev/get-started/install)."

say "environment"
flutter --version
if command -v java >/dev/null 2>&1; then
  java -version 2>&1 | head -n1
else
  echo "(java가 PATH에 없습니다. Flutter가 Android Studio의 JDK를 쓰도록 설정되어 있으면 정상입니다.)"
fi

# --- 1. generate the Android host project -------------------------------------------------------
GUARD_DIR="$(mktemp -d)"
trap 'rm -rf "$GUARD_DIR"' EXIT

if [[ ! -d android ]]; then
  say "flutter create (android only)"
  # `flutter create` must never touch our Dart sources. Keep copies and put back anything it changed.
  cp -R lib "$GUARD_DIR/lib"
  cp -R test "$GUARD_DIR/test"
  cp pubspec.yaml analysis_options.yaml "$GUARD_DIR/"
  flutter create --platforms=android --org app.crocodile --project-name crocodile_https .
  for f in pubspec.yaml analysis_options.yaml; do
    if ! cmp -s "$f" "$GUARD_DIR/$f"; then
      echo "flutter create가 $f 를 바꿨습니다. 원래 파일로 되돌립니다."
      cp "$GUARD_DIR/$f" "$f"
    fi
  done
  if ! diff -rq lib "$GUARD_DIR/lib" >/dev/null || ! diff -rq test "$GUARD_DIR/test" >/dev/null; then
    echo "flutter create가 lib/ 또는 test/ 를 바꿨습니다. 원래 파일로 되돌립니다."
    rm -rf lib test
    cp -R "$GUARD_DIR/lib" lib
    cp -R "$GUARD_DIR/test" test
  fi
else
  say "android/ already exists - reusing it"
fi

[[ -d android/app/src/main ]] || die "android/app/src/main 이 없습니다. flutter create 결과를 확인하세요."

# --- 2. overlay the native sources --------------------------------------------------------------
say "copy native sources into android/"
NATIVE="$ROOT/native/android/app/src/main"
DEST="$ROOT/android/app/src/main"
[[ -f "$NATIVE/AndroidManifest.xml" ]] || die "$NATIVE/AndroidManifest.xml 이 없습니다."

cp "$NATIVE/AndroidManifest.xml" "$DEST/AndroidManifest.xml"

# Kotlin: remove the template's MainActivity first so only ours exists (any package layout).
find "$DEST/kotlin" "$DEST/java" -name 'MainActivity.*' -type f -delete 2>/dev/null || true
mkdir -p "$DEST/kotlin"
cp -R "$NATIVE/kotlin/." "$DEST/kotlin/"

# Resources: ours replace the template's launcher icon and themes so no Flutter logo or stale theme remains.
rm -f "$DEST"/res/mipmap-*/ic_launcher.png
rm -rf "$DEST/res/values-night"
mkdir -p "$DEST/res"
cp -R "$NATIVE/res/." "$DEST/res/"

[[ -f "$DEST/kotlin/app/crocodile/crocodile_https/platform/CrocodileVpnService.kt" ]] \
  || die "VpnService 소스가 복사되지 않았습니다."

# --- 3. Gradle settings -------------------------------------------------------------------------
say "gradle: minSdk 26 and optional release signing"
KTS="android/app/build.gradle.kts"
GROOVY="android/app/build.gradle"

if [[ -f "$KTS" ]]; then
  GRADLE_FILE="$KTS"
elif [[ -f "$GROOVY" ]]; then
  GRADLE_FILE="$GROOVY"
else
  die "android/app/build.gradle(.kts) 를 찾을 수 없습니다."
fi

# The Kotlin sources and the manifest assume this application id / namespace.
grep -Eq 'namespace[[:space:]]*=?[[:space:]]*"app\.crocodile\.crocodile_https"' "$GRADLE_FILE" \
  || die "$GRADLE_FILE 의 namespace 가 app.crocodile.crocodile_https 가 아닙니다. android/ 를 지우고 다시 실행하세요."

MIN26='^[[:space:]]*minSdk(Version)?[[:space:]]*=?[[:space:]]*26[[:space:]]*$'
MINFLUTTER='^[[:space:]]*minSdk(Version)?[[:space:]]*=?[[:space:]]*flutter\.minSdkVersion[[:space:]]*$'
if grep -Eq "$MIN26" "$GRADLE_FILE"; then
  echo "minSdk 26 already set"
elif grep -Eq "$MINFLUTTER" "$GRADLE_FILE"; then
  sed -E -i.bak "/$MINFLUTTER/ s/flutter\.minSdkVersion/26/" "$GRADLE_FILE" && rm -f "$GRADLE_FILE.bak"
  grep -Eq "$MIN26" "$GRADLE_FILE" || die "minSdk 패치에 실패했습니다: $GRADLE_FILE"
  echo "minSdk set to 26"
else
  echo "--- minSdk 관련 줄 ---" >&2
  grep -n 'minSdk' "$GRADLE_FILE" >&2 || true
  die "minSdk 줄을 인식하지 못했습니다. $GRADLE_FILE 에서 minSdk 를 직접 26 으로 설정하세요."
fi

SIGN_MARK="CROCODILE-SIGNING-BEGIN"
if grep -q "$SIGN_MARK" "$GRADLE_FILE"; then
  echo "signing block already present"
elif [[ "$GRADLE_FILE" == "$KTS" ]]; then
  cat >> "$GRADLE_FILE" <<'KTS_BLOCK'

// CROCODILE-SIGNING-BEGIN (added by tool/build_android.sh)
// Release signing from android/key.properties (storeFile, storePassword, keyAlias, keyPassword).
// The file and the keystore are never committed (see .gitignore). Without them the release build
// keeps the template's debug signing, which is not valid for Play Store upload.
// (java.util.Properties is imported at the top of this file by tool/build_android.sh. Writing the
// fully qualified name here does not compile: `java` resolves to the Java plugin extension.)
val crocodileKeyProps = Properties().apply {
    val f = rootProject.file("key.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}
if (crocodileKeyProps.getProperty("storeFile") != null) {
    android {
        signingConfigs {
            create("crocodileRelease") {
                storeFile = rootProject.file(crocodileKeyProps.getProperty("storeFile"))
                storePassword = crocodileKeyProps.getProperty("storePassword")
                keyAlias = crocodileKeyProps.getProperty("keyAlias")
                keyPassword = crocodileKeyProps.getProperty("keyPassword")
            }
        }
        buildTypes {
            getByName("release") {
                signingConfig = signingConfigs.getByName("crocodileRelease")
            }
        }
    }
}
// CROCODILE-SIGNING-END
KTS_BLOCK
  echo "signing block appended"
else
  cat >> "$GRADLE_FILE" <<'GROOVY_BLOCK'

// CROCODILE-SIGNING-BEGIN (added by tool/build_android.sh)
def crocodileKeyProps = new Properties()
def crocodileKeyFile = rootProject.file("key.properties")
if (crocodileKeyFile.exists()) {
    crocodileKeyFile.withInputStream { crocodileKeyProps.load(it) }
}
if (crocodileKeyProps.getProperty("storeFile") != null) {
    android {
        signingConfigs {
            crocodileRelease {
                storeFile rootProject.file(crocodileKeyProps.getProperty("storeFile"))
                storePassword crocodileKeyProps.getProperty("storePassword")
                keyAlias crocodileKeyProps.getProperty("keyAlias")
                keyPassword crocodileKeyProps.getProperty("keyPassword")
            }
        }
        buildTypes {
            release {
                signingConfig signingConfigs.crocodileRelease
            }
        }
    }
}
// CROCODILE-SIGNING-END
GROOVY_BLOCK
  echo "signing block appended"
fi

# A Kotlin script accepts `import` only at the top of the file, so it cannot be part of the block
# appended above. Idempotent: added once, also when an older run left the block without it.
if [[ "$GRADLE_FILE" == "$KTS" ]] && grep -q "$SIGN_MARK" "$GRADLE_FILE" \
   && ! grep -q '^import java\.util\.Properties$' "$GRADLE_FILE"; then
  IMPORT_TMP="$(mktemp)"
  { echo 'import java.util.Properties'; echo; cat "$GRADLE_FILE"; } > "$IMPORT_TMP"
  cat "$IMPORT_TMP" > "$GRADLE_FILE"
  rm -f "$IMPORT_TMP"
  echo "import java.util.Properties added at the top of $GRADLE_FILE"
fi

if [[ -f android/key.properties ]]; then
  SIGNED_WITH="android/key.properties (사용자 키)"
else
  SIGNED_WITH="debug 키 (테스트용 - Play Store 업로드 불가)"
fi

if [[ "$PREPARE_ONLY" == 1 ]]; then
  say "prepared. open android/ in Android Studio, or run this script again without --prepare-only."
  exit 0
fi

# --- 4. dependencies, analysis, tests -----------------------------------------------------------
say "flutter pub get"
flutter pub get

if [[ "$SKIP_TESTS" == 0 ]]; then
  say "flutter analyze"
  # Warnings and errors fail the build; style hints (info) are printed but do not.
  flutter analyze --no-fatal-infos
  say "flutter test"
  flutter test
else
  echo "(--skip-tests: analyze/test were NOT run)"
fi

# --- 5. build -----------------------------------------------------------------------------------
say "flutter build apk --debug"
flutter build apk --debug

if [[ "$BUILD_AAB" == 1 ]]; then
  say "flutter build appbundle --release   (signed with: $SIGNED_WITH)"
  flutter build appbundle --release
fi
if [[ "$RELEASE_APK" == 1 ]]; then
  say "flutter build apk --release   (signed with: $SIGNED_WITH)"
  flutter build apk --release
fi

# --- 6. collect ---------------------------------------------------------------------------------
say "collect into dist/"
rm -rf dist
mkdir -p dist
DEBUG_APK="build/app/outputs/flutter-apk/app-debug.apk"
[[ -s "$DEBUG_APK" ]] || die "디버그 APK가 만들어지지 않았습니다: $DEBUG_APK"
cp "$DEBUG_APK" dist/crocodile_https-debug.apk

if [[ "$BUILD_AAB" == 1 ]]; then
  AAB="build/app/outputs/bundle/release/app-release.aab"
  [[ -s "$AAB" ]] || die "릴리스 AAB가 만들어지지 않았습니다: $AAB"
  cp "$AAB" dist/crocodile_https-release.aab
fi
if [[ "$RELEASE_APK" == 1 ]]; then
  RAPK="build/app/outputs/flutter-apk/app-release.apk"
  [[ -s "$RAPK" ]] || die "릴리스 APK가 만들어지지 않았습니다: $RAPK"
  cp "$RAPK" dist/crocodile_https-release.apk
fi

# Best effort: show what the built APK declares (only when the Android SDK build-tools are installed).
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
AAPT2=""
if [[ -n "$SDK" && -d "$SDK/build-tools" ]]; then
  AAPT2="$(ls -d "$SDK"/build-tools/*/aapt2 2>/dev/null | sort -V | tail -n1 || true)"
fi
if [[ -n "$AAPT2" ]]; then
  say "what the debug APK declares (aapt2)"
  "$AAPT2" dump badging dist/crocodile_https-debug.apk | grep -E "^(package|sdkVersion|targetSdkVersion|uses-permission|application-label:)" || true
  if "$AAPT2" dump xmltree --file AndroidManifest.xml dist/crocodile_https-debug.apk | grep -q 'CrocodileVpnService'; then
    echo "OK: manifest declares CrocodileVpnService"
  else
    die "APK 매니페스트에 CrocodileVpnService가 없습니다."
  fi
else
  echo "(aapt2를 찾지 못해 APK 내용 확인은 건너뜁니다. ANDROID_HOME 을 설정하면 확인합니다.)"
fi

if command -v sha256sum >/dev/null 2>&1; then
  ( cd dist && sha256sum ./* | tee SHA256SUMS.txt )
else
  ( cd dist && shasum -a 256 ./* | tee SHA256SUMS.txt )
fi

if [[ "$INSTALL" == 1 ]]; then
  need adb "Android SDK platform-tools 를 PATH 에 추가하세요."
  say "adb install"
  adb install -r dist/crocodile_https-debug.apk
fi

say "done"
ls -l dist
