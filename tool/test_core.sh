#!/usr/bin/env bash
# Compiles and tests the pure-JVM engine (no Android SDK required).
#
# Usage:   tool/test_core.sh
#
# Works with any JDK 17+ and a Kotlin compiler. Order of preference:
#   1. KOTLINC_CP  - a classpath that already contains kotlin-compiler-embeddable and its dependencies
#   2. $GRADLE_LIB (default: /opt/gradle-*/lib), which ships kotlin-compiler-embeddable + junit
#   3. kotlinc on PATH
# JUnit 4 + hamcrest-core are taken from JUNIT_JAR / HAMCREST_JAR or from the Gradle lib dir.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_MAIN="$ROOT/native/android/app/src/main/kotlin/app/crocodile/crocodile_https/engine"
SRC_TEST="$ROOT/native/android/app/src/test/kotlin/app/crocodile/crocodile_https/engine"
OUT="${OUT_DIR:-$ROOT/build/core-test}"
rm -rf "$OUT"
mkdir -p "$OUT/main" "$OUT/test" "$OUT/certs"

GL="${GRADLE_LIB:-$(ls -d /opt/gradle-*/lib 2>/dev/null | head -n1 || true)}"

find_jar() { ls "$GL"/$1 2>/dev/null | head -n1; }

if [[ -n "$GL" && -d "$GL" ]]; then
  KSTD="$(find_jar 'kotlin-stdlib-2*.jar')"
  KCP="$(find_jar 'kotlin-compiler-embeddable-*.jar'):$KSTD:$(find_jar 'kotlin-script-runtime-*.jar'):$(find_jar 'kotlin-reflect-*.jar'):$(find_jar 'kotlin-daemon-embeddable-*.jar'):$(find_jar 'kotlinx-coroutines-core-jvm-*.jar'):$(find_jar 'trove4j-*.jar'):$(find_jar 'annotations-*.jar')"
  COROUT="$(find_jar 'kotlinx-coroutines-core-jvm-*.jar')"
  JUNIT="${JUNIT_JAR:-$(find_jar 'junit-4*.jar')}"
  HAMCREST="${HAMCREST_JAR:-$(find_jar 'hamcrest-core-*.jar')}"
  kc() { java -cp "${KOTLINC_CP:-$KCP}" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect "$@"; }
  LIBS="$KSTD:$COROUT"
elif command -v kotlinc >/dev/null 2>&1; then
  kc() { kotlinc "$@"; }
  JUNIT="${JUNIT_JAR:?set JUNIT_JAR}"
  HAMCREST="${HAMCREST_JAR:?set HAMCREST_JAR}"
  LIBS=""
else
  echo "No Kotlin compiler found. Set GRADLE_LIB or install kotlinc." >&2
  exit 2
fi

echo "== compile main"
kc -cp "$LIBS" -jvm-target 17 -Werror -d "$OUT/main" $(find "$SRC_MAIN" -name '*.kt')

# Test-only TLS material, regenerated on every run. It is never shipped.
echo "== generate throwaway test certificate"
keytool -genkeypair -alias doh -keyalg EC -groupname secp256r1 \
  -dname "CN=doh.test" -ext "SAN=dns:doh.test,dns:localhost,ip:127.0.0.1" \
  -validity 30 -keystore "$OUT/certs/server.p12" -storetype PKCS12 \
  -storepass crocodile-test -keypass crocodile-test >/dev/null 2>&1

echo "== compile tests"
kc -cp "$OUT/main:$LIBS:$JUNIT" -Xfriend-paths="$OUT/main" -jvm-target 17 -d "$OUT/test" $(find "$SRC_TEST" -name '*.kt')

# Helper for the tests that run against the real Linux TCP/IP stack (TUN device in a network namespace).
# It is only built when gcc exists; without it (or without root/sudo, /dev/net/tun) those tests are skipped.
TUN_BRIDGE=""
if command -v gcc >/dev/null 2>&1; then
  echo "== build TUN test helper"
  gcc -O2 -Wall -Wextra -o "$OUT/tun_bridge" "$ROOT/tool/tests/tun_bridge.c" && TUN_BRIDGE="$OUT/tun_bridge"
fi

CLASSES=$(cd "$OUT/test" && find . -name '*Test.class' | sed 's|^\./||; s|\.class$||; s|/|.|g' | sort | tr '\n' ' ')
CLASSES="${TEST_CLASSES:-$CLASSES}"   # TEST_CLASSES="a.b.FooTest c.d.BarTest" runs only those
echo "== run: $CLASSES"
java -Dcrocodile.test.keystore="$OUT/certs/server.p12" -Dcrocodile.test.keystore.password=crocodile-test \
  -Dcrocodile.test.tunbridge="$TUN_BRIDGE" -Dcrocodile.test.kernelclient="$ROOT/tool/tests/kernel_client.py" \
  -Dcrocodile.test.sniffer="$ROOT/tool/tests/sniff_segments.py" \
  -cp "$OUT/main:$OUT/test:$LIBS:$JUNIT:$HAMCREST" org.junit.runner.JUnitCore $CLASSES
