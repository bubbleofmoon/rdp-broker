#!/bin/bash
# Disposable hosted runner only. Never install or administer a connected device.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
cd "$(dirname "$0")/.."
sdk="${ANDROID_HOME:?}"
export PATH="$sdk/platform-tools:$sdk/emulator:$sdk/cmdline-tools/latest/bin:$PATH"
export ANDROID_SERIAL=emulator-5580
app=io.github.bubbleofmoon.rdpbroker
work=$(mktemp -d "$RUNNER_TEMP/phone-lab.XXXXXXXX")
chmod 700 "$work"
export ANDROID_AVD_HOME="$work/avds"
mkdir "$ANDROID_AVD_HOME"
image="system-images;android-35;google_apis;x86_64"
test -e /dev/kvm
if [ ! -w /dev/kvm ]; then
    sudo chgrp "$(id -gn)" /dev/kvm
    sudo chmod g+rw /dev/kvm
fi
sdkmanager --install emulator "$image" </dev/null
echo no | avdmanager create avd --name BrokerLab --package "$image" --device pixel_6
go build -trimpath -o "$work/peer" scripts/phone_peer.go
cleanup() {
    set +e
    if [ -n "${avdpid:-}" ]; then kill "$avdpid" 2>/dev/null; fi
    if [ -n "${peerpid:-}" ]; then kill "$peerpid" 2>/dev/null; fi
    if [ -n "${hostpid:-}" ]; then kill "$hostpid" 2>/dev/null; fi
    rm -f "$work/emulator.link" "$work/peer.sock"
}
trap cleanup EXIT
sudo -n unshare --net sh -ec '
  ip link set lo up
  ip addr add 198.18.0.88/32 dev lo
  ip -6 addr add 2001:db8:5::88/128 dev lo
  export GITHUB_ACTIONS=true
  exec setpriv --reuid="$2" --regid="$3" --clear-groups "$1/peer" "$1" isolated
' sh "$work" "$(id -u)" "$(id -g)" &
peerpid=$!
"$work/peer" "$work" host &
hostpid=$!
emulator -avd BrokerLab -port 5580 -no-window -gpu swiftshader_indirect -no-snapshot \
  -no-audio -no-boot-anim -camera-back none -camera-front none -cores 2 -memory 2560 \
  >"$work/emulator.log" 2>&1 &
avdpid=$!
for i in {1..140};do
    if ! kill -0 "$avdpid" 2>/dev/null; then tail -20 "$work/emulator.log";exit 1;fi
    if adb shell getprop sys.boot_completed 2>/dev/null | grep -q 1;then break;fi
    sleep 2
done
adb shell getprop sys.boot_completed | grep -q 1
adb shell getprop ro.boot.qemu | grep -q 1
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb install -t build/rdp-broker-android-debug.apk
adb install -t android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
# A separate notification permission sheet may cover the dashboard after
# VPN consent. Fix that one unrelated runtime permission on the disposable
# API 35 test image. The test still denies and accepts the actual VPN prompt.
adb shell pm grant "$app" android.permission.POST_NOTIFICATIONS
test -s "$work/emulator.link"
kill -0 "$peerpid" "$hostpid"
adb shell -T run-as "$app" sh -c "'mkdir -p files && cat > files/emulator.link'" <"$work/emulator.link"
adb shell run-as "$app" test -s files/emulator.link
adb logcat -c
if ! timeout 150 adb shell am instrument -w -r "$app.test/androidx.test.runner.AndroidJUnitRunner" >"$work/result" ||
   ! grep -Eq 'OK \(1 test\)' "$work/result"; then
    # Only failure classes and source locations from this synthetic emulator
    # belong in public CI. Never dump the link, prefs or an entire device log.
    grep -E 'shortMsg=|AssertionError|\.java:[0-9]+\)|Exception:|^FAILURES' "$work/result" |
        grep -viE 'rdpbroker:|pin=|@10\.' | head -35 || :
    adb logcat -d -v brief AndroidRuntime:E Go:E GoLog:E libc:F DEBUG:F '*:S' |
        grep -E 'Exception|Error|FATAL|fatal|panic:|signal [0-9]|Abort message|\.java:[0-9]+\)|\.go:[0-9]+' |
        grep -viE 'rdpbroker:|pin=|@10\.' | head -55 || :
    exit 1
fi
echo 'PASS Android private preview, consent denial and approval, DNS settings, dual-stack TCP/UDP, background use, manual pause, restart and split routes.'
