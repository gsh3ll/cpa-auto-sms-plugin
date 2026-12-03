#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

case "$(uname -s)" in
  Darwin) ext=".dylib" ;;
  Linux) ext=".so" ;;
  MINGW*|MSYS*|CYGWIN*) ext=".dll" ;;
  *) echo "unsupported platform: $(uname -s)" >&2; exit 1 ;;
esac

mkdir -p dist
CGO_ENABLED=1 go build -trimpath -buildmode=c-shared -o "dist/cpa-auto-sms${ext}" .
echo "built dist/cpa-auto-sms${ext} ($(go env GOOS)/$(go env GOARCH))"
