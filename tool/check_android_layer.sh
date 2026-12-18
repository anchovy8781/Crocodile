#!/usr/bin/env bash
# Type-checks the Android layer (platform/ + MainActivity) against the hand-written stubs in tool/android-stubs.
# This is a sanity check for typos and Kotlin type errors only; it does NOT use the real Android SDK.
#
# Usage: tool/check_android_layer.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KT="$ROOT/native/android/app/src/main/kotlin"
STUBS="$ROOT/tool/android-stubs"
OUT="${OUT_DIR:-$ROOT/build/android-check}"
rm -rf "$OUT"
mkdir -p "$OUT"

GL="${GRADLE_LIB:-$(ls -d /opt/gradle-*/lib 2>/dev/null | head -n1 || true)}"
find_jar() { ls "$GL"/$1 2>/dev/null | head -n1; }

if [[ -n "$GL" && -d "$GL" ]]; then
  KSTD="$(find_jar 'kotlin-stdlib-2*.jar')"
  KCP="$(find_jar 'kotlin-compiler-embeddable-*.jar'):$KSTD:$(find_jar 'kotlin-script-runtime-*.jar'):$(find_jar 'kotlin-reflect-*.jar'):$(find_jar 'kotlin-daemon-embeddable-*.jar'):$(find_jar 'kotlinx-coroutines-core-jvm-*.jar'):$(find_jar 'trove4j-*.jar'):$(find_jar 'annotations-*.jar')"
  kc() { java -cp "${KOTLINC_CP:-$KCP}" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect "$@"; }
  LIBS="$KSTD"
elif command -v kotlinc >/dev/null 2>&1; then
  kc() { kotlinc "$@"; }
  LIBS=""
else
  echo "No Kotlin compiler found. Set GRADLE_LIB or install kotlinc." >&2
  exit 2
fi

echo "== type-check Android layer against stubs"
# Kotlin reads the Java stub sources directly for symbol resolution; no javac step is needed.
LOG="$OUT/compile.log"
if ! kc -cp "$LIBS" -jvm-target 17 -Xjava-source-roots="$STUBS" -d "$OUT/classes" \
    $(find "$KT" -name '*.kt') >"$LOG" 2>&1; then
  grep -v "^Picked up" "$LOG" >&2
  echo "FAILED: Android layer does not type-check" >&2
  exit 1
fi
grep -v "^Picked up" "$LOG" || true
echo "OK: Android layer type-checks against the stubs (not the real SDK)"
