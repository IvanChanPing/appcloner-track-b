#!/system/bin/sh
# w.sh — zygote wrap.<pkg> wrapper. Android execs this with the app's app_process
# command line as "$@" BEFORE the app runs, so strace sees every syscall from
# instruction 0 (no race, no ptrace-of-ours). Traces the kill-family + signals,
# -i prints the instruction pointer of each syscall so we can map it to the .so
# via /proc/pid/maps. Output: /data/local/tmp/ac.strace.
S=/system/bin/strace
[ -x "$S" ] || S=strace
exec "$S" -f -i -e trace=kill,tgkill,tkill,exit_group -e signal=all -s 128 \
  -o /data/local/tmp/ac.strace "$@"
