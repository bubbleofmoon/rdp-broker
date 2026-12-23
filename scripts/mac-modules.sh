#!/bin/sh
# A fresh hosted Mac may have intermittent DNS at startup. Keep normal
# go.sum/module authentication on every attempt, including the last one.
set -eu
for wait in 5 15 0; do
    if go mod download; then
        go mod verify
        git diff --exit-code -- go.mod go.sum
        exit 0
    fi
    if [ "$wait" -eq 0 ]; then exit 1; fi
    sleep "$wait"
done
