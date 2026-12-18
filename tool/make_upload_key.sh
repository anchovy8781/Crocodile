#!/usr/bin/env bash
# Creates an upload keystore and android/key.properties for signing the release AAB/APK.
#
#   tool/make_upload_key.sh
#
# Run tool/build_android.sh --prepare-only first so that android/ exists.
#
# - You type the password; it is passed to keytool through an environment variable (not on the
#   command line, so it does not show up in `ps`).
# - Nothing is overwritten: if android/upload-keystore.jks or android/key.properties exists, it stops.
# - Both files are listed in .gitignore. NEVER commit them, and back the keystore up somewhere safe:
#   if you lose it you cannot publish updates to the same Play listing.
set -euo pipefail

ROOT="$(dirname "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)")"
cd "$ROOT"

die() { printf '오류: %s\n' "$*" >&2; exit 1; }
command -v keytool >/dev/null 2>&1 || die "keytool(JDK)을 찾을 수 없습니다."
[[ -d android ]] || die "android/ 가 없습니다. 먼저 tool/build_android.sh --prepare-only 를 실행하세요."

KEYSTORE="android/upload-keystore.jks"
PROPS="android/key.properties"
[[ ! -e "$KEYSTORE" && ! -e "$PROPS" ]] || die "$KEYSTORE 또는 $PROPS 가 이미 있습니다. 덮어쓰지 않습니다."

read -r -s -p "키스토어 비밀번호 (6자 이상): " PW; echo
read -r -s -p "한 번 더 입력: " PW2; echo
[[ "$PW" == "$PW2" ]] || die "비밀번호가 일치하지 않습니다."
[[ ${#PW} -ge 6 ]] || die "비밀번호는 6자 이상이어야 합니다."

export CROCODILE_KEY_PW="$PW"
unset PW PW2
umask 077

# keytool asks for name / organisation interactively.
keytool -genkeypair -v \
  -keystore "$KEYSTORE" -alias upload \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -storepass:env CROCODILE_KEY_PW -keypass:env CROCODILE_KEY_PW

[[ -s "$KEYSTORE" ]] || die "키스토어가 만들어지지 않았습니다."

{
  echo "storeFile=upload-keystore.jks"
  echo "storePassword=$CROCODILE_KEY_PW"
  echo "keyAlias=upload"
  echo "keyPassword=$CROCODILE_KEY_PW"
} > "$PROPS"
chmod 600 "$PROPS" "$KEYSTORE"
unset CROCODILE_KEY_PW

echo
echo "만들었습니다: $KEYSTORE, $PROPS (둘 다 커밋 금지, 키스토어는 따로 백업하세요)"
echo "이제 tool/build_android.sh 가 릴리스를 이 키로 서명합니다."
