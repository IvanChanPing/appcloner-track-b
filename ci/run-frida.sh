#!/usr/bin/env bash
# run-frida.sh — runs INSIDE the android-emulator-runner (emulator already booted, adb on PATH).
# Installs a version-matched x86_64 frida-server on the rooted AVD, then spawn-gates the app via
# ci/driver.py + ci/hook.js to capture the native backtrace of the SIGKILL. Writes fridaout.txt.
# Called as ONE line from the workflow (so android-emulator-runner's per-line `sh -c` can't split it).
set -x
cd "$GITHUB_WORKSPACE" || exit 1
adb wait-for-device
adb root || true
adb wait-for-device
adb install -r -g app.apk || adb install -r app.apk

pip3 install -q frida frida-tools
FV=$(python3 -c "import frida; print(frida.__version__)")
echo "frida core version = $FV"
curl -fL -o fs.xz "https://github.com/frida/frida/releases/download/${FV}/frida-server-${FV}-android-x86_64.xz"
unxz -f fs.xz
chmod 755 fs
adb push fs /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &"
# wait for frida-server to accept connections (bounded poll, no fixed sleep-to-wait)
for i in $(seq 1 20); do frida-ps -U >/dev/null 2>&1 && break; sleep 1; done
echo "=== frida-ps sanity ==="; frida-ps -U | head || true

echo "=== spawn-gate driver ==="
python3 ci/driver.py ci/hook.js com.applisto.appcloner > fridaout.txt 2>&1 || true
echo "=== fridaout.txt ==="; cat fridaout.txt
adb logcat -d -v time > full-logcat.txt 2>&1 || true
