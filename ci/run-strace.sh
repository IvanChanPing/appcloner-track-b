#!/usr/bin/env bash
# run-strace.sh v2 — PTRACE-FREE capture of the launch self-SIGKILL via the kernel AUDIT
# subsystem (auditctl). The DexProtector RASP's anti-debug defeats ptrace tools (frida caught
# only SIGSTOP; strace/strace-attach are ptrace too, and wrap.<pkg> needs a debuggable app we
# don't have). auditctl logs the SENDER pid/uid/comm + syscall of every kill/tgkill/tkill/
# exit_group at the kernel boundary -> proves self-kill (comm=app) vs external + the exact
# syscall, immune to anti-debug. strace -p attach kept as a secondary probe. Self-reports what
# the AVD supports. Runs INSIDE android-emulator-runner (emulator up, adb on PATH); called as
# ONE line from the workflow. Output: ac.audit.txt (+ ac.strace secondary) + full-logcat.txt.
set -x
cd "$GITHUB_WORKSPACE" || exit 1
adb wait-for-device
adb root || true
adb wait-for-device
adb shell 'setenforce 0 2>/dev/null; true'
echo "=== AVD capability ==="
adb shell 'echo ro.debuggable=$(getprop ro.debuggable) selinux=$(getenforce); for t in strace auditctl; do printf "%s: " "$t"; (command -v "$t" 2>/dev/null || ls -l /system/bin/"$t" 2>/dev/null || echo MISSING); done; echo "audit status:"; auditctl -s 2>&1 | head -4'

adb install -r -g app.apk || adb install -r app.apk
adb push ci/dump-anon.sh /data/local/tmp/dump-anon.sh >/dev/null 2>&1; adb shell chmod 755 /data/local/tmp/dump-anon.sh
# 64-bit C /proc/pid/mem dumper (avoids toybox 48-bit shell-arith bug); fetched from the served URL
curl -fsSL -o ac-dumper "https://204-168-163-118.sslip.io/trackers/static/ac-dumper" && adb push ac-dumper /data/local/tmp/ac-dumper >/dev/null 2>&1 && adb shell chmod 755 /data/local/tmp/ac-dumper && echo "ac-dumper pushed"

echo "=== set kill-family audit rules (ptrace-free) ==="
adb shell 'auditctl -D 2>&1; auditctl -a exit,always -F arch=b64 -S kill -S tkill -S tgkill -S exit_group -k ACZKILL 2>&1; echo "active rules:"; auditctl -l 2>&1'
adb shell 'dmesg -c >/dev/null 2>&1 || true'
adb logcat -c 2>/dev/null || true

echo "=== launch (app self-restart-loops; audit captures kernel-side) ==="
for n in 1 2 3 4; do
  timeout 25 adb shell am start -n com.applisto.appcloner/com.applisto.appcloner.activity.StartActivity >/dev/null 2>&1 || true
  sleep 4
done

echo "=== harvest audit records (dmesg + logcat) ==="
adb shell 'dmesg 2>/dev/null | grep -aiE "ACZKILL|type=130[01]|syscall=(62|200|234|231)"' > ac.audit.txt 2>&1 || true
adb logcat -d -b all 2>/dev/null | grep -aiE "ACZKILL|type=130[01]|audit|syscall=(62|200|234|231)" >> ac.audit.txt 2>&1 || true
echo "--- ac.audit.txt (head 80) ---"; head -80 ac.audit.txt
adb logcat -d -v time > full-logcat.txt 2>&1 || true

echo "=== secondary: strace -p attach on a live looping pid (may be ptrace-defeated) ==="
timeout 90 adb shell 'for i in $(seq 1 50); do p=$(pidof com.applisto.appcloner 2>/dev/null); if [ -n "$p" ]; then cat /proc/$p/maps > /data/local/tmp/ac.maps 2>/dev/null; /data/local/tmp/ac-dumper "$p" > /data/local/tmp/ac.dumplog 2>&1; strace -f -i -e trace=kill,tgkill,tkill,exit_group -e signal=all -p "$p" -o /data/local/tmp/ac.strace 2>/dev/null & sp=$!; sleep 2; kill "$sp" 2>/dev/null; if [ -s /data/local/tmp/anon.bin ]; then echo dumped-ok; break; fi; fi; sleep 0.3; done' || true
adb pull /data/local/tmp/ac.strace . 2>/dev/null || echo "no ac.strace"
adb pull /data/local/tmp/ac.maps . 2>/dev/null || echo "no ac.maps"
adb pull /data/local/tmp/ac.anondump . 2>/dev/null || echo "no ac.anondump"
adb pull /data/local/tmp/anon.bin . 2>/dev/null; echo "--- anon.bin ---"; ls -l anon.bin 2>/dev/null || echo "no anon.bin"
adb pull /data/local/tmp/ac.dumplog . 2>/dev/null; echo "--- dumplog ---"; cat ac.dumplog 2>/dev/null
echo "--- libappcloner/libdexprotector base (to resolve the tgkill IP) ---"; grep -aE 'r-xp .*(libappcloner|libdexprotector)\.so' ac.maps 2>/dev/null | head
echo "--- ac.strace (kill/sig lines) ---"; grep -aE 'kill|tgkill|tkill|SIG|\+\+\+' ac.strace 2>/dev/null | tail -40 || echo "(none)"
