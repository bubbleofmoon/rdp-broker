#!/bin/sh
# Run both standalone installers' release verification with local fixtures.
set -eu
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$(cd "$(dirname "$0")/.." && pwd)"
python3 -I "$root/scripts/test_install_commands.py"
python3 -I "$root/scripts/test_release_routes.py"
# The pin is an input to the signed manifest, never derived from it.
printf 'windows application' > "$work/rdp-broker-windows-amd64.exe"
python3 "$root/scripts/stamp_windows_installer.py" "$work" example/project v1.2.3
pin="$(sha256sum "$work/rdp-broker-windows-amd64.exe" | awk '{print $1}')"
grep -Fq "Hash = '$pin'" "$work/install.ps1"
grep -Fq "Repo = 'example/project'" "$work/install.ps1"
grep -Fq "Tag = 'v1.2.3'" "$work/install.ps1"
if grep -Fq '@@BROKER_' "$work/install.ps1" ||
   python3 "$root/scripts/stamp_windows_installer.py" "$work" example/project latest 2>/dev/null ||
   python3 "$root/scripts/stamp_windows_installer.py" "$work" '../project' v1.2.3 2>/dev/null; then
  echo "Invalid Windows installer pin accepted" >&2
  exit 1
fi

mkdir "$work/bin"
cat > "$work/bin/gh" <<'EOF'
#!/bin/sh
set -eu
[ "$#" = 14 ] && [ "$1 $2" = 'attestation verify' ] || exit 2
[ "$4" = --bundle ] && [ "$6" = --repo ] && [ "$7" = example/project ] || exit 2
[ "$8" = --signer-workflow ] && [ "$9" = example/project/.github/workflows/release.yml ] || exit 2
[ "${10}" = --source-ref ] && [ "${11}" = refs/tags/v1.2.3 ] || exit 2
[ "${12}" = --deny-self-hosted-runners ] || exit 2
[ "${13}" = --custom-trusted-root ] && [ -s "${14}" ] || exit 2
[ -z "${RDP_BROKER_LINK:-}${RDP_BROKER_PSK:-}" ] || exit 2
[ "$(sha256sum "$3" | awk '{print $1}')" = "$(cat "$5")" ]
EOF
chmod 0700 "$work/bin/gh"
export PATH="$work/bin:$PATH"
export RDP_BROKER_LINK=fixture RDP_BROKER_PSK=fixture

for role in client server; do
  (
    sed '/^# Begin installer entry point/,$d' "$root/contrib/install/install-$role.sh" > "$work/helpers"
    . "$work/helpers"
    # Only the root ownership precondition is unavailable in this user fixture.
    validate_root_install_binary() { [ "$1" = "$work/bin/gh" ] || die "unexpected gh path"; }
    REPO=example/project
    TAG=v1.2.3
    GOOS=linux
    ASSET="rdp-broker-linux-amd64"
    BASE_URL="https://github.com/$REPO/releases/download/$TAG"
    printf 'test binary' > "$work/$ASSET"
    digest="$(sha256_file "$work/$ASSET")"
    fetch_url() {
      case "$1" in
        "$BASE_URL/SHA256SUMS.txt")
          [ "$3:$4" = 1048576:20 ] || die "unexpected manifest limits"
          printf '%s  %s\n' "$digest" "$ASSET" > "$2"
          if [ "$scenario" = duplicate ]; then printf '%s  *./%s\n' "$digest" "$ASSET" >> "$2"; fi
          ;;
        "$BASE_URL/SHA256SUMS.txt.sigstore.json")
          [ "$3:$4" = 1048576:20 ] || die "unexpected bundle limits"
          [ "$scenario" != missing ] || die "missing bundle"
          sha256_file "$TMP_DIR/SHA256SUMS.txt" > "$2"
          if [ "$scenario" = changed ]; then printf 'changed\n' >> "$TMP_DIR/SHA256SUMS.txt"; fi
          ;;
        "$BASE_URL/$ASSET")
          [ "$3:$4" = 134217728:120 ] || die "unexpected asset limits"
          cp "$work/$ASSET" "$2"
          if [ "$scenario" = mismatch ]; then printf 'changed' >> "$2"; fi
          ;;
        *) die "unexpected fixture URL" ;;
      esac
    }
    for scenario in valid missing changed duplicate mismatch; do
      TMP_DIR="$work/$role-$scenario"
      mkdir "$TMP_DIR"
      if (fetch_verified_release "$TMP_DIR/candidate") 2>"$TMP_DIR/log"; then
        [ "$scenario" = valid ] || { echo "$role accepted $scenario" >&2; exit 1; }
        cmp "$work/$ASSET" "$TMP_DIR/candidate"
      else
        case "$scenario" in
          valid) cat "$TMP_DIR/log" >&2; exit 1 ;;
          missing|changed) [ ! -e "$TMP_DIR/candidate" ] ;;
          duplicate) grep -q 'duplicate checksum' "$TMP_DIR/log" ;;
          mismatch) grep -q 'SHA-256 mismatch' "$TMP_DIR/log" ;;
        esac
      fi
    done
  )
done
