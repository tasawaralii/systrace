# SysTrace

A small system call tracer written in C directly on top of Linux `ptrace`.
It runs a program, intercepts every system call it makes, and prints the call,
its arguments, its result and how long it took. No `strace`, no tracing library.

Linux x86-64 only.

## Build and test

    make          # builds ./systrace
    make test     # 13 automated checks, including a comparison with real strace
    ./demo.sh     # the live demo for the presentation (press Enter between steps)

## Usage

    ./systrace [-c] [-e a,b] [-o file] [--deny name[=substring]] command [args...]

| Option | Meaning |
| --- | --- |
| (none) | Print every system call: `name(args) = result <seconds>` (to stderr) |
| `-c` | Print only a summary table: calls, errors and time per syscall |
| `-e a,b` | Only print the listed syscalls, e.g. `-e openat,read,write` |
| `-o file` | Write the trace to a file instead of stderr |
| `--deny name` | Block that syscall completely |
| `--deny name=text` | Block it only when its path argument contains `text` |

## Examples

    ./systrace cat hello.txt
    ./systrace -e openat,read,write,close cat hello.txt | cat
    ./systrace -c ls > /dev/null
    ./systrace -e openat --deny openat=secret.txt cat secret.txt
    ./systrace -e execve,vfork,clone sh -c 'ls > /dev/null; echo done'

Measure tracing overhead (every syscall stops the program twice):

    time ls -R /usr > /dev/null
    time ./systrace -c -o /dev/null ls -R /usr > /dev/null

## How it works

1. `fork()`. The child calls `ptrace(PTRACE_TRACEME)`, stops itself, then `execv()`s the target.
2. The parent sets options (`PTRACE_SETOPTIONS`) so forks, clones and execs are followed automatically.
3. Loop: `ptrace(PTRACE_SYSCALL)` resumes the child until its next syscall; `waitpid()` returns when the kernel stops it.
4. At the stop, `PTRACE_GET_SYSCALL_INFO` says whether it is an **entry** or an **exit**.
5. Entry: read registers with `PTRACE_GETREGS`. On x86-64 the syscall number is `orig_rax` and the arguments are `rdi, rsi, rdx, r10, r8, r9`. Strings and buffers are read from the child's memory with `PTRACE_PEEKDATA`.
6. Exit: the return value is in `rax`. Print one line and record the time between entry and exit.
7. **Deny:** at entry, change `orig_rax` to -1 (an invalid syscall, so the kernel skips it); at exit, set `rax` to `-EPERM`. The program believes the OS refused.

## Notes for running it

- Needs a real Linux machine or VM. WSL2 works. WSL1 does not support ptrace properly.
- In Docker, add `--cap-add=SYS_PTRACE`. On systems with `ptrace_scope` locked down, tracing a program you start yourself still works.
- Only the common syscalls have names and decoded arguments; others print as `syscall_N` with hex arguments.
