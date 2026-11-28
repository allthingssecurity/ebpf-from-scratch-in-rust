#!/bin/sh
# The flaky test: how often it fails, what strace sees, and a diff of a
# passing and a failing run recorded with ndrec.
cd "$(dirname "$0")"
B=$PWD/../target/release
echo "--- 50 runs"
for i in $(seq 50); do $B/flaky; done | cut -d" " -f1 | sort | uniq -c
echo "--- strace: system calls made by one run (counts)"
strace -f -c -o /tmp/flaky.strace $B/flaky >/dev/null
awk 'NR>2 && $NF !~ /^-|total|syscall/ {print $NF}' /tmp/flaky.strace | sort | tr '\n' ' '
echo
echo "clock_gettime in strace: $(grep -c clock_gettime /tmp/flaky.strace)"
echo "--- recording until we have one PASS and one FAIL"
rm -f /tmp/rec-pass.txt /tmp/rec-fail.txt
for i in $(seq 60); do
  if sudo $B/ndrec /tmp/rec.txt -- $B/flaky >/tmp/res.txt 2>/tmp/ndrec.err; then
    :
  fi
  case $(cut -d" " -f1 /tmp/res.txt) in
    PASS) [ -f /tmp/rec-pass.txt ] || { cp /tmp/rec.txt /tmp/rec-pass.txt;
          echo "pass run: $(cat /tmp/res.txt); $(cat /tmp/ndrec.err)"; } ;;
    FAIL) [ -f /tmp/rec-fail.txt ] || { cp /tmp/rec.txt /tmp/rec-fail.txt;
          echo "fail run: $(cat /tmp/res.txt); $(cat /tmp/ndrec.err)"; } ;;
  esac
  [ -f /tmp/rec-pass.txt ] && [ -f /tmp/rec-fail.txt ] && break
done
echo "--- passing run"
cat /tmp/rec-pass.txt
echo "--- diff passing failing"
# diff exits 1 when the runs differ, which is what we want to see.
diff /tmp/rec-pass.txt /tmp/rec-fail.txt || true
