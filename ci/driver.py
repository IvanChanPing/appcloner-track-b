#!/usr/bin/env python3
# driver.py — frida spawn-gate driver. Spawns com.applisto.appcloner SUSPENDED, loads ci/hook.js,
# resumes, and prints every hook message (kill/tgkill/raise backtraces, xunwind logs, prop reads)
# so the owning .so of the SIGKILL is named. Usage: driver.py <hook.js path> [package]
import frida, sys, time, json

hook_path = sys.argv[1] if len(sys.argv) > 1 else 'ci/hook.js'
pkg = sys.argv[2] if len(sys.argv) > 2 else 'com.applisto.appcloner'

dev = frida.get_usb_device(timeout=20)
print('DEVICE', dev)
pid = dev.spawn([pkg])
print('SPAWNED', pkg, 'pid', pid)
session = dev.attach(pid)
with open(hook_path) as f:
    src = f.read()
script = session.create_script(src)

def on_message(message, data):
    print('MSG ' + json.dumps(message, default=str), flush=True)

script.on('message', on_message)
script.load()
dev.resume(pid)
print('RESUMED', flush=True)
# let the launch + self-kill happen; hooks fire via send()
for _ in range(20):
    time.sleep(1)
try:
    dev.kill(pid)
except Exception:
    pass
print('DONE', flush=True)
