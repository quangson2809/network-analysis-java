#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$ROOT_DIR/build/classes"
mkdir -p "$BUILD_DIR"

find "$ROOT_DIR/src" -name '*.java' -print > "$ROOT_DIR/build/sources.txt"
javac --release 17 -encoding UTF-8 -d "$BUILD_DIR" @"$ROOT_DIR/build/sources.txt"
java -Dfile.encoding=UTF-8 -cp "$BUILD_DIR" com.netsec.tcpdump.TcpdumpAnalyzerApp "$@"
