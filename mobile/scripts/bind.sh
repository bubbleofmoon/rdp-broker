#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export GOBIN="$PWD/build/tools"
export PATH="$GOBIN:$PATH"
# Both tools are pinned by go.mod. gomobile init would fetch gobind@latest.
mkdir -p "$GOBIN" "$(go env GOPATH)/pkg/gomobile"
go install tool
case "${1:-}" in
 android)
  gomobile bind -target=android/arm64,android/amd64 -androidapi 29 -trimpath \
    -ldflags="-s -w -extldflags=-Wl,-z,max-page-size=16384" \
    -javapkg io.rdpbroker -o build/bridge.aar ./bridge
  test -s build/bridge.aar
  ;;
 ios)
  gomobile bind -target=ios -iosversion=17.0 -trimpath -ldflags="-s -w" \
    -o build/Bridge.xcframework ./bridge
  test -f build/Bridge.xcframework/Info.plist
  ;;
 *) echo 'Usage: sh scripts/bind.sh android|ios' >&2;exit 2 ;;
esac
