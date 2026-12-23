#!/usr/bin/env bash
# run-strace.sh — runs INSIDE android-emulator-runner (emulator booted, adb on PATH).
# Uses Android's wrap.<pkg> property so zygote execs the app under strace (ci/w.sh)
# from instruction 0, capturing the kill/tgkill/tkill that self-terminates
# com.applisto.appcloner. A background poller snapshots /proc/<pid>/maps while the
# app is briefly alive so the strace -i instruction pointers resolve to a .so.
# Self-reports tool availability so one run either answers or says what's missing.
set -x
cd "$GITHUB_WORKSPACE" || exit 1
adb wait-for-device
adb root || true
adb wait-for-device
adb shell 'setenforce 0 2>/dev/null; su 0 setenforce 0 2>/dev/null; true'
echo "=== AVD tool availability ==="
adb shell 'echo ro.debuggable=$(getprop ro.debuggable); echo selinux=$(getenforce); for t in strace auditctl bpftrace busybox; do printf "%s: " "$t"; (command -v "$t" 2>/dev/null || ls -l /system/bin/"$t" 2>/dev/null || echo MISSING); done'

adb install -r -g app.apk || adb install -r app.apk
adb push ci/w.sh /data/local/tmp/w.sh
adb shell chmod 755 /data/local/tmp/w.sh
adb shell 'rm -f /data/local/tmp/ac.strace* /data/local/tmp/ac.maps'
adb shell setprop wrap.com.applisto.appcloner /data/local/tmp/w.sh
echo "wrap prop = $(adb shell getprop wrap.com.applisto.appcloner)"

# snapshot the ephemeral maps while the app is alive (bounded, backgrounded)
timeout 45 adb shell 'for i in $(seq 1 150); do p=$(pidof com.applisto.appcloner 2>/dev/null); [ -n "$p" ] && cat /proc/$p/maps > /data/local/tmp/ac.maps 2>/dev/null; sleep 0.3; done' &
POLL=$!

# launch WITHOUT -W (the app self-restart-loops, so -W never returns -> hang); relaunch a few times
# so the wrapped strace captures at least one full launch->kill. Each launch is timeout-bounded.
for n in 1 2 3; do
  timeout 30 adb shell am start -n com.applisto.appcloner/com.applisto.appcloner.activity.StartActivity >/dev/null 2>&1 || true
  sleep 3
done
sleep 4
kill "$POLL" 2>/dev/null || true

adb pull /data/local/tmp/ac.strace . 2>/dev/null || echo "NO ac.strace (strace absent or wrap.<pkg> not honored)"
adb pull /data/local/tmp/ac.maps . 2>/dev/null || echo "no ac.maps"
echo "=== strace: kill / signal / exit lines ==="
grep -aE 'kill\(|tgkill\(|tkill\(|exit_group\(|--- SIG|\+\+\+' ac.strace 2>/dev/null | tail -120 || echo "(none)"
echo "=== maps: executable .so segments (to resolve -i IPs) ==="
grep -aE 'r-xp .*\.so' ac.maps 2>/dev/null | grep -aiE 'appclon|dexprotect|xunwind|libc\.so|libdp' | tail -60 || echo "(no maps)"
adb logcat -d -v time > full-logcat.txt 2>&1 || true
