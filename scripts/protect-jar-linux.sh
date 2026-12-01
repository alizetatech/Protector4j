#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <input.jar> <output_dir> [MainClass]"
  exit 1
fi

INPUT_JAR="$1"
OUTPUT_DIR="$2"
MAIN_CLASS="${3:-}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT/build-linux"
DIST_DIR="$ROOT/dist-linux"
PACKER_JAR="$BUILD_DIR/p4j-packer.jar"
SEED_FILE="$BUILD_DIR/packer-build-seed.txt"

if [ ! -f "$PACKER_JAR" ] || [ ! -f "$SEED_FILE" ] || [ ! -f "$DIST_DIR/runtime/lib/server/libjvm.so" ]; then
  echo "Linux toolchain not built yet. Running scripts/build-linux.sh..."
  bash "$ROOT/scripts/build-linux.sh"
fi

SEED_HEX="$(tr -d '[:space:]' < "$SEED_FILE")"
mkdir -p "$OUTPUT_DIR"

cp "$DIST_DIR/p4j-launcher" "$OUTPUT_DIR/"
cp "$DIST_DIR/libp4j_core.so" "$OUTPUT_DIR/"
cp "$DIST_DIR/p4j-sdk.jar" "$OUTPUT_DIR/"
cp "$DIST_DIR/run.sh" "$OUTPUT_DIR/"
if [ ! -d "$OUTPUT_DIR/runtime" ]; then
  cp -r "$DIST_DIR/runtime" "$OUTPUT_DIR/runtime"
fi
chmod +x "$OUTPUT_DIR/run.sh" "$OUTPUT_DIR/p4j-launcher"

PACK_ARGS=(
  -jar "$PACKER_JAR"
  --input "$INPUT_JAR"
  --output "$OUTPUT_DIR/app.p4jx"
  --embedded-seed "$SEED_HEX"
  --pin-jvm "$OUTPUT_DIR/runtime/lib/server/libjvm.so"
)
if [ -n "$MAIN_CLASS" ]; then
  PACK_ARGS+=(--main-class "$MAIN_CLASS")
fi

java "${PACK_ARGS[@]}"
echo "Protected Linux standalone distribution created at: $OUTPUT_DIR"
echo "Run it via: $OUTPUT_DIR/run.sh"
