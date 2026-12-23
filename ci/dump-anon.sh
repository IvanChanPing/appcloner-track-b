#!/system/bin/sh
# dump-anon.sh — dump the big executable-anonymous region (the app's decrypted OLLVM engine,
# [anon:...], ~20MB r-xp) around the known tgkill offset 0xb4daa3, from a live pid, via
# /proc/pid/mem. Writes a 384KB window to /data/local/tmp/ac.anondump so we can disassemble the
# self-kill tgkill(pid,pid,SIGKILL) + the tamper-gate above it (confirm mechanism, find the check).
# Called from run-strace.sh's strace-attach loop with the live pid as $1. mksh/sh arithmetic.
p="$1"
region=""; regend=""
while IFS= read -r line; do
  case "$line" in
    *" r-xp "*"00:00 0"*)
      range="${line%% *}"
      s="0x${range%-*}"; e="0x${range#*-}"
      sz=$(( e - s ))
      if [ "$sz" -gt 16000000 ]; then region="$s"; regend="$e"; break; fi
      ;;
  esac
done < "/proc/$p/maps"
if [ -z "$region" ]; then echo "NO-ANON-REGION"; exit 1; fi
off=$(( region + 0xb4daa3 - 0x30000 ))
blk=$(( off / 4096 ))
winstart=$(( blk * 4096 ))
dd if="/proc/$p/mem" bs=4096 skip="$blk" count=192 of=/data/local/tmp/ac.anondump 2>/dev/null
printf 'DUMPED region=0x%x end=0x%x winstart=0x%x tgkill_vma=0x%x size=%s\n' \
  "$region" "$regend" "$winstart" "$(( region + 0xb4daa3 ))" "$(wc -c < /data/local/tmp/ac.anondump 2>/dev/null)"
