#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
case "$1" in ios|mac) ;; *) exit 2 ;; esac
mkdir -p build
url=https://github.com/yonaskolb/XcodeGen/releases/download/2.49.1/xcodegen.zip
sha=85a9fc411a8d0c1679093b9cd56f6cc4d6b360758eb8a0819cc730e10730f63b
if [ ! -f build/generator.zip ]; then
    curl --proto '=https' --retry 3 -fsSL "$url" -o build/generator.zip
fi
printf '%s  %s\n' "$sha" build/generator.zip | shasum -a 256 -c -
unzip -qo build/generator.zip -d build
build/xcodegen/bin/xcodegen generate --spec "$1/project.yml"
