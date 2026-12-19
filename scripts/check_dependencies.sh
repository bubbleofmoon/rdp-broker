#!/bin/sh
# Review the selected module versions against published Go advisories.
# No source analysis, silent exceptions, or ignored database failures.
set -efu
go mod tidy -diff
go mod verify

# Query the whole manifest, including platform-specific dependencies. Loading
# a single Go package would miss dependencies used only on other platforms.
manifest="$(go mod edit -json)"
paths="$(printf '%s\n' "$manifest" | jq -er '.Require[].Path')"
selected="$(go list -m -json $paths)"
modules="$(printf '%s\n' "$selected" | jq -er '
  .Replace // . | .Path + "@" + (.Version // error("missing public module version for " + .Path))')"
version="$(go env GOVERSION)"
set -- "stdlib@v${version#go}" "toolchain@v${version#go}" $modules
report="$(go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 -mode=query -format=json "$@")"
printf '%s\n' "$report" | jq -esr --argjson count "$#" '
  if ([.[] | select(.progress)] | length) < $count then error("incomplete advisory query") else . end
  | [.[] | .osv | select(. != null and .withdrawn == null) | .id] | unique
  | if length > 0 then error("Review published advisories: " + join(", "))
    else "Checked \($count) versions against published Go advisories" end'
