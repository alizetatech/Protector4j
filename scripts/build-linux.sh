#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT/build-linux"
DIST_DIR="$ROOT/dist-linux"
SEED_FILE="$BUILD_DIR/packer-build-seed.txt"

echo "==> [1/7] Locating JDK 17+ and g++ / OpenSSL toolchain..."
if [ -z "${JAVA_HOME:-}" ]; then
  JAVA_BIN="$(readlink -f "$(command -v javac)")"
  JAVA_HOME="$(cd "$(dirname "$JAVA_BIN")/.." && pwd)"
fi
JAVAC="$JAVA_HOME/bin/javac"
JAR="$JAVA_HOME/bin/jar"
JAVA="$JAVA_HOME/bin/java"
JLINK="$JAVA_HOME/bin/jlink"

for tool in "$JAVAC" "$JAR" "$JAVA" "$JLINK" g++ openssl python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "Missing required tool: $tool"; exit 1; }
done

EXISTING_SEED=""
if [ "${1:-}" != "--rotate-keys" ] && [ -f "$SEED_FILE" ]; then
  EXISTING_SEED="$(tr -d '[:space:]' < "$SEED_FILE")"
fi

rm -rf "$BUILD_DIR" "$DIST_DIR"
mkdir -p "$BUILD_DIR" "$DIST_DIR"

echo "==> [2/7] Building Stripped Linux Custom Runtime Image via jlink (dist-linux/runtime)..."
RUNTIME_OUT="$DIST_DIR/runtime"
JLINK_MODULES="java.base,java.desktop,java.instrument,java.compiler,java.smartcardio,java.logging,java.sql,java.xml,java.naming,java.management,java.management.rmi,java.rmi,java.net.http,java.prefs,java.datatransfer,java.scripting,java.security.jgss,java.security.sasl,java.transaction.xa,jdk.unsupported,jdk.crypto.ec,jdk.zipfs,jdk.charsets,jdk.localedata,jdk.httpserver,jdk.management,jdk.naming.dns,jdk.security.auth"
"$JLINK" --add-modules "$JLINK_MODULES" --strip-debug --no-man-pages --no-header-files --compress=2 --output "$RUNTIME_OUT"

BUNDLED_JVM_SO="$RUNTIME_OUT/lib/server/libjvm.so"
[ -f "$BUNDLED_JVM_SO" ] || { echo "libjvm.so not found at $BUNDLED_JVM_SO"; exit 1; }

echo "==> [3/7] Generating White-Box Split Key & SHA-256 Pinned libjvm.so Header..."
SHARE_B_HEX="$(python3 - "$BUNDLED_JVM_SO" "$BUILD_DIR/p4j_build_secrets.h" "$EXISTING_SEED" <<'PYEOF'
import hashlib, secrets, sys

jvm_path, header_path, existing_seed = sys.argv[1], sys.argv[2], sys.argv[3]
if len(existing_seed) == 64:
    share_b = bytes.fromhex(existing_seed)
else:
    share_b = secrets.token_bytes(32)

s1 = secrets.token_bytes(32)
s2 = secrets.token_bytes(32)
s3 = secrets.token_bytes(32)
m0 = secrets.token_bytes(32)

s0 = bytearray(32)
for i in range(32):
    b = (s2[i] + s3[i]) & 0xFF
    t = share_b[i] ^ b
    a = ((t >> 3) | ((t << 5) & 0xFF)) & 0xFF
    s0[i] = a ^ s1[i]

with open(jvm_path, "rb") as f:
    jvm_hash = hashlib.sha256(f.read()).digest()

m1 = bytes(jvm_hash[i] ^ m0[i] for i in range(32))

def fmt(arr):
    return ", ".join(f"0x{b:02X}u" for b in arr)

with open(header_path, "w", encoding="ascii") as out:
    out.write(f"""#pragma once
#include <cstdint>

namespace p4j {{
namespace detail {{

constexpr bool JVM_PIN_ACTIVE = true;

constexpr uint8_t EMBED_S0[32] = {{ {fmt(s0)} }};
constexpr uint8_t EMBED_S1[32] = {{ {fmt(s1)} }};
constexpr uint8_t EMBED_S2[32] = {{ {fmt(s2)} }};
constexpr uint8_t EMBED_S3[32] = {{ {fmt(s3)} }};

constexpr uint8_t JVM_HASH_M0[32] = {{ {fmt(m0)} }};
constexpr uint8_t JVM_HASH_M1[32] = {{ {fmt(m1)} }};

}} // namespace detail
}} // namespace p4j
""")

print(share_b.hex(), end="")
PYEOF
)"
printf "%s" "$SHARE_B_HEX" > "$SEED_FILE"

echo "==> [4/7] Compiling P4J Runtime SDK & Packer CLI..."
SDK_CLASSES="$BUILD_DIR/sdk-classes"
PACKER_CLASSES="$BUILD_DIR/packer-classes"
mkdir -p "$SDK_CLASSES" "$PACKER_CLASSES"
find "$ROOT/sdk/src" -name "*.java" > "$BUILD_DIR/sdk.sources"
"$JAVAC" --release 17 -d "$SDK_CLASSES" @"$BUILD_DIR/sdk.sources"
"$JAR" --create --file "$DIST_DIR/p4j-sdk.jar" -C "$SDK_CLASSES" .

find "$ROOT/packer/src" -name "*.java" > "$BUILD_DIR/packer.sources"
"$JAVAC" --release 17 -d "$PACKER_CLASSES" @"$BUILD_DIR/packer.sources"
"$JAR" --create --file "$BUILD_DIR/p4j-packer.jar" --main-class io.p4j.packer.P4JPacker -C "$PACKER_CLASSES" .

echo "==> [5/7] Compiling Hardened Linux C++17 Engine (libp4j_core.so & p4j-launcher)..."
g++ -std=c++17 -O2 -Wall -Wextra -fPIC -shared -fvisibility=hidden \
  -I"$ROOT/native/include" -I"$BUILD_DIR" -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" \
  "$ROOT/native/src/p4j_agent.cpp" "$ROOT/native/src/p4j_crypto.cpp" "$ROOT/native/src/p4j_antidebug.cpp" \
  -o "$DIST_DIR/libp4j_core.so" -lcrypto -ldl -lpthread

g++ -std=c++17 -O2 -Wall -Wextra -fPIC \
  -I"$ROOT/native/include" -I"$BUILD_DIR" -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" \
  "$ROOT/native/src/p4j_launcher.cpp" "$ROOT/native/src/p4j_crypto.cpp" "$ROOT/native/src/p4j_antidebug.cpp" \
  -o "$DIST_DIR/p4j-launcher" -lcrypto -ldl -lpthread

echo "==> [6/7] Compiling & Packing Sample App (.p4jx v2)..."
APP_CLASSES="$BUILD_DIR/app-classes"
mkdir -p "$APP_CLASSES"
find "$ROOT/sample-app/src" -name "*.java" > "$BUILD_DIR/app.sources"
"$JAVAC" --release 17 -g -cp "$DIST_DIR/p4j-sdk.jar" -d "$APP_CLASSES" @"$BUILD_DIR/app.sources"
cp -r "$ROOT/sample-app/resources/"* "$APP_CLASSES/"
"$JAR" --create --file "$BUILD_DIR/sample-app.jar" --main-class com.acme.vault.Main -C "$APP_CLASSES" .

"$JAVA" -jar "$BUILD_DIR/p4j-packer.jar" \
  --input "$BUILD_DIR/sample-app.jar" \
  --output "$DIST_DIR/app.p4jx" \
  --embedded-seed "$SHARE_B_HEX" \
  --pin-jvm "$BUNDLED_JVM_SO"

echo "==> [7/7] Creating run.sh launcher..."
cat <<'EOF' > "$DIST_DIR/run.sh"
#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$DIR/p4j-launcher" --archive "$DIR/app.p4jx" -- "$@"
EOF
chmod +x "$DIST_DIR/run.sh" "$DIST_DIR/p4j-launcher"

echo "LINUX BUILD SUCCEEDED! Distribution ready at: $DIST_DIR"
