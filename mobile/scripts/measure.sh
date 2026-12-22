#!/bin/sh
# Measurement uses Linux's KiB units for getrusage(RUSAGE_SELF).Maxrss.
set -eu
cd "$(dirname "$0")/.."
test "$(uname -s)" = Linux || exit 2
dir="$(mktemp -d /tmp/broker-rules.XXXXXXXX)"
trap 'rm -f "$dir/measure"; rmdir "$dir"' EXIT
go build -trimpath -o "$dir/measure" scripts/measure.go
printf 'rules\tbuild+first\thit\tmiss\treload\tp99 during reload\tpeak RSS\tsamples\n'
for n in 100 5000 50000; do
    "$dir/measure" "$n"
done
if [ "$#" -eq 1 ]; then "$dir/measure" "$1"; fi
