#!/bin/bash
# Automated checks for systrace. Run with: make test
cd "$(dirname "$0")" || exit 1
fail=0
pass() { echo "PASS  $1"; }
bad()  { echo "FAIL  $1"; fail=1; }

echo "hello from systrace" > hello.txt
echo "top secret" > secret.txt

# 1. Basic trace: the program still works and we see its syscalls
./systrace -o trace.out cat hello.txt | cat > stdout.out   # stdout is a pipe, so cat uses write()
grep -q "hello from systrace" stdout.out && pass "program output unchanged" || bad "program output unchanged"
grep -q 'openat(.*"hello.txt"' trace.out && pass "openat shows the file name" || bad "openat shows the file name"
grep -q 'write(1, "hello from systrace' trace.out && pass "write shows the buffer" || bad "write shows the buffer"
grep -q '+++ exited with 0 +++' trace.out && pass "exit status reported" || bad "exit status reported"

# 2. Filter
./systrace -e openat,write -o trace.out cat hello.txt > /dev/null
if grep -q 'openat(' trace.out && ! grep -q 'mmap(' trace.out; then pass "-e filter works"; else bad "-e filter works"; fi

# 3. Summary mode
./systrace -c -o trace.out ls > /dev/null
grep -q "% time" trace.out && grep -q "total" trace.out && pass "-c summary table printed" || bad "-c summary table printed"

# 4. Deny mode
./systrace --deny openat=secret.txt -o trace.out cat secret.txt > stdout.out 2> stderr.out
rc=$?
[ "$rc" -ne 0 ] && pass "denied program exits with an error" || bad "denied program exits with an error"
grep -q "Operation not permitted" stderr.out && pass "program reports EPERM" || bad "program reports EPERM"
grep -q "denied by systrace" trace.out && pass "trace marks the denied call" || bad "trace marks the denied call"
./systrace --deny openat=secret.txt -o trace.out cat hello.txt > stdout.out 2>/dev/null
grep -q "hello from systrace" stdout.out && pass "other files still open" || bad "other files still open"

# 5. Process tree: fork + exec are followed
./systrace -e execve -o trace.out sh -c 'ls > /dev/null; echo done' > /dev/null
grep -q '\[pid' trace.out && grep -q 'execve("/usr/bin/ls\|execve("/bin/ls' trace.out && pass "child processes are traced" || bad "child processes are traced"

# 6. Exit code is passed through
./systrace -o trace.out sh -c 'exit 7' > /dev/null
[ "$?" -eq 7 ] && pass "exit code passed through" || bad "exit code passed through"

# 7. Compare with real strace (only if installed): same syscall names in the same order
if command -v strace > /dev/null; then
  ./systrace -o trace.out cat hello.txt > /dev/null
  strace -o real.out cat hello.txt > /dev/null
  sed -E 's/^\[pid +[0-9]+\] //; s/\(.*//' trace.out | grep -E '^[a-z_0-9]+$' > mine.names
  sed -E 's/^\[pid +[0-9]+\] //; s/\(.*//' real.out  | grep -E '^[a-z_0-9]+$' > real.names
  if diff -q mine.names real.names > /dev/null; then
    pass "syscall sequence matches real strace"
  else
    echo "INFO  sequence differs from strace (small differences are normal); first diffs:"
    diff mine.names real.names | head -8
  fi
fi

rm -f trace.out stdout.out stderr.out real.out mine.names real.names
[ "$fail" -eq 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
exit "$fail"
