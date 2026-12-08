#!/bin/bash
# Live demo for the presentation. Press Enter to move to the next step.
cd "$(dirname "$0")" || exit 1
[ -x ./systrace ] || make || exit 1

echo "hello from systrace" > hello.txt
echo "top secret" > secret.txt

step() { echo; echo "=============================================================="; echo "  $1"; echo "=============================================================="; echo "\$ $2"; read -r -p "[Enter to run] " _; }

step "DEMO 1: trace a simple 'cat' (every request it makes to the kernel)" \
     "./systrace -e openat,read,write,close cat hello.txt | cat"
./systrace -e openat,read,write,close cat hello.txt | cat

step "DEMO 2: where does 'ls' spend its time in the kernel?" \
     "./systrace -c ls > /dev/null"
./systrace -c ls > /dev/null

step "DEMO 3: block a system call and watch the program react" \
     "./systrace -e openat --deny openat=secret.txt cat secret.txt"
./systrace -e openat --deny openat=secret.txt cat secret.txt

step "BONUS: it follows child processes too (a shell starting 'ls')" \
     "./systrace -e execve,vfork,clone,clone3,fork sh -c 'ls > /dev/null; echo done'"
./systrace -e execve,vfork,clone,clone3,fork sh -c 'ls > /dev/null; echo done'

echo; echo "Demo finished."
