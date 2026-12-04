#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT

find "$ROOT_DIR/src" -name '*.java' -print > "$BUILD_DIR/main-sources.txt"
find "$ROOT_DIR/test" -name '*.java' -print > "$BUILD_DIR/test-sources.txt"

javac --release 17 -encoding UTF-8 -d "$BUILD_DIR/classes" \
  @"$BUILD_DIR/main-sources.txt" @"$BUILD_DIR/test-sources.txt"

java -ea -cp "$BUILD_DIR/classes" com.netsec.tcpdump.NetworkAnalysisTest
