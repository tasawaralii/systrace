/*
 * systrace.c - a small system call tracer built directly on ptrace().
 *
 * Linux x86-64 only. No strace, no tracing library.
 *
 *   ./systrace [-c] [-e a,b] [-o file] [--deny name[=substring]] command [args...]
 *
 *   (default)  print every system call: name(args) = result <seconds>
 *   -c         print only a summary table at the end (calls, errors, time)
 *   -e a,b     only print the listed syscalls (e.g. -e openat,read,write)
 *   -o file    write the trace to a file instead of stderr
 *   --deny N   block syscall N (e.g. openat). With =substring, only block
 *              when its path argument contains that substring.
 *              The program sees "Operation not permitted" (EPERM).
 *
 * How it works (the one-paragraph version):
 *   The child asks to be traced (PTRACE_TRACEME) and exec()s the target.
 *   The parent then loops: PTRACE_SYSCALL resumes the child until its next
 *   syscall stop; the kernel stops it once at syscall ENTRY and once at
 *   syscall EXIT. At entry we read the registers (syscall number and
 *   arguments); at exit we read the return value. To deny a call we change
 *   the syscall number to -1 at entry (kernel skips it) and set the return
 *   value to -EPERM at exit.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>

#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL (1 << 20)
#endif

#define MAX_NR 512
#define ARGBUF 1024

/* ---------- syscall table: number, name, argument format ---------------
 * Format letters, one per argument:
 *   d int   l long   x hex   p pointer   s string (read from the tracee)
 *   b buffer (length is the NEXT argument)
 */
typedef struct {
    int nr;
    const char *name;
    const char *fmt;
    int rethex; /* print the return value in hex (pointers) */
} SysInfo;

static const SysInfo sys_table[] = {
    {SYS_read, "read", "dpl", 0},
    {SYS_write, "write", "dbl", 0},
    {SYS_open, "open", "sxx", 0},
    {SYS_close, "close", "d", 0},
    {SYS_stat, "stat", "sp", 0},
    {SYS_fstat, "fstat", "dp", 0},
    {SYS_lstat, "lstat", "sp", 0},
    {SYS_lseek, "lseek", "dld", 0},
    {SYS_mmap, "mmap", "pxxxdx", 1},
    {SYS_mprotect, "mprotect", "plx", 0},
    {SYS_munmap, "munmap", "pl", 0},
    {SYS_brk, "brk", "p", 1},
    {SYS_rt_sigaction, "rt_sigaction", "dppl", 0},
    {SYS_rt_sigprocmask, "rt_sigprocmask", "dppl", 0},
    {SYS_ioctl, "ioctl", "dxx", 0},
    {SYS_pread64, "pread64", "dpll", 0},
    {SYS_access, "access", "sx", 0},
    {SYS_dup, "dup", "d", 0},
    {SYS_dup2, "dup2", "dd", 0},
    {SYS_nanosleep, "nanosleep", "pp", 0},
    {SYS_getpid, "getpid", "", 0},
    {SYS_socket, "socket", "ddd", 0},
    {SYS_connect, "connect", "dpd", 0},
    {SYS_clone, "clone", "xxppx", 0},
    {SYS_fork, "fork", "", 0},
    {SYS_vfork, "vfork", "", 0},
    {SYS_execve, "execve", "spp", 0},
    {SYS_exit, "exit", "d", 0},
    {SYS_wait4, "wait4", "dpxp", 0},
    {SYS_kill, "kill", "dd", 0},
    {SYS_uname, "uname", "p", 0},
    {SYS_fcntl, "fcntl", "dxx", 0},
    {SYS_getcwd, "getcwd", "pl", 0},
    {SYS_chdir, "chdir", "s", 0},
    {SYS_mkdir, "mkdir", "sx", 0},
    {SYS_unlink, "unlink", "s", 0},
    {SYS_readlink, "readlink", "spl", 0},
    {SYS_getuid, "getuid", "", 0},
    {SYS_getgid, "getgid", "", 0},
    {SYS_geteuid, "geteuid", "", 0},
    {SYS_getegid, "getegid", "", 0},
    {SYS_getppid, "getppid", "", 0},
    {SYS_arch_prctl, "arch_prctl", "xx", 0},
    {SYS_gettid, "gettid", "", 0},
    {SYS_futex, "futex", "pdxppx", 0},
    {SYS_getdents64, "getdents64", "dpl", 0},
    {SYS_set_tid_address, "set_tid_address", "p", 0},
    {SYS_exit_group, "exit_group", "d", 0},
    {SYS_openat, "openat", "dsxx", 0},
    {SYS_newfstatat, "newfstatat", "dspx", 0},
    {SYS_readlinkat, "readlinkat", "dspl", 0},
    {SYS_faccessat, "faccessat", "dsx", 0},
    {SYS_set_robust_list, "set_robust_list", "pl", 0},
    {SYS_pipe2, "pipe2", "px", 0},
    {SYS_prlimit64, "prlimit64", "dxpp", 0},
    {SYS_getrandom, "getrandom", "plx", 0},
    {SYS_statx, "statx", "dsxxp", 0},
    {SYS_rseq, "rseq", "pxxx", 0},
    {SYS_fadvise64, "fadvise64", "dllx", 0},
    {SYS_statfs, "statfs", "sp", 0},
    {SYS_fstatfs, "fstatfs", "dp", 0},
    {SYS_sched_getaffinity, "sched_getaffinity", "dlp", 0},
    {SYS_getpgrp, "getpgrp", "", 0},
    {SYS_sysinfo, "sysinfo", "p", 0},
    {SYS_poll, "poll", "pxd", 0},
    {SYS_sigaltstack, "sigaltstack", "pp", 0},
    {SYS_madvise, "madvise", "plx", 0},
#ifdef SYS_clone3
    {SYS_clone3, "clone3", "pl", 0},
#endif
#ifdef SYS_faccessat2
    {SYS_faccessat2, "faccessat2", "dsxx", 0},
#endif
};
#define NTABLE ((int)(sizeof(sys_table) / sizeof(sys_table[0])))

static const SysInfo *lookup_nr(long nr)
{
    for (int i = 0; i < NTABLE; i++)
        if (sys_table[i].nr == nr)
            return &sys_table[i];
    return NULL;
}

static const SysInfo *lookup_name(const char *name)
{
    for (int i = 0; i < NTABLE; i++)
        if (strcmp(sys_table[i].name, name) == 0)
            return &sys_table[i];
    return NULL;
}

static const struct {
    int e;
    const char *n;
} errtab[] = {
    {EPERM, "EPERM"},   {ENOENT, "ENOENT"}, {ESRCH, "ESRCH"},   {EINTR, "EINTR"},
    {EIO, "EIO"},       {ENOEXEC, "ENOEXEC"}, {EBADF, "EBADF"}, {ECHILD, "ECHILD"},
    {EAGAIN, "EAGAIN"}, {ENOMEM, "ENOMEM"}, {EACCES, "EACCES"}, {EFAULT, "EFAULT"},
    {EEXIST, "EEXIST"}, {ENOTDIR, "ENOTDIR"}, {EISDIR, "EISDIR"}, {EINVAL, "EINVAL"},
    {EMFILE, "EMFILE"}, {ENOTTY, "ENOTTY"}, {ENOSYS, "ENOSYS"}, {ERANGE, "ERANGE"},
    {ENOSPC, "ENOSPC"}, {EPIPE, "EPIPE"},
};

static const char *errname(int e)
{
    for (size_t i = 0; i < sizeof(errtab) / sizeof(errtab[0]); i++)
        if (errtab[i].e == e)
            return errtab[i].n;
    return "E???";
}

/* ---------- per-process state ------------------------------------------ */
typedef struct Tracee {
    pid_t pid;
    int started;    /* saw its first (SIGSTOP) stop */
    int in_syscall; /* between entry and exit */
    int denied;     /* we cancelled this call at entry */
    long nr;
    int rethex;
    char name[40];
    const char *fmt;
    struct timespec t_enter;
    char args[ARGBUF];
    struct Tracee *next;
} Tracee;

static Tracee *tracees = NULL;
static int ntracees = 0;
static pid_t root_pid = 0;
static int multi = 0; /* more than one process seen: prefix lines with [pid] */

static FILE *out;
static int opt_summary = 0;
static char opt_filter[256] = ""; /* -e a,b,c : only print these syscalls */

static int in_filter(const char *name)
{
    if (!opt_filter[0])
        return 1;
    char needle[64], hay[300];
    snprintf(needle, sizeof needle, ",%s,", name);
    snprintf(hay, sizeof hay, ",%s,", opt_filter);
    return strstr(hay, needle) != NULL;
}

static struct {
    int active;
    long nr;
    char sub[256];
} deny = {0, -1, ""};

static struct {
    long calls;
    long errors;
    double total;
} stats[MAX_NR];

static Tracee *find_tracee(pid_t pid)
{
    for (Tracee *t = tracees; t; t = t->next)
        if (t->pid == pid)
            return t;
    return NULL;
}

static Tracee *get_tracee(pid_t pid)
{
    Tracee *t = find_tracee(pid);
    if (t)
        return t;
    t = calloc(1, sizeof(*t));
    if (!t) {
        perror("calloc");
        exit(1);
    }
    t->pid = pid;
    t->next = tracees;
    tracees = t;
    ntracees++;
    if (pid != root_pid)
        multi = 1;
    return t;
}

static void remove_tracee(Tracee *t)
{
    for (Tracee **p = &tracees; *p; p = &(*p)->next) {
        if (*p == t) {
            *p = t->next;
            free(t);
            ntracees--;
            return;
        }
    }
}

/* ---------- small helpers ---------------------------------------------- */
static void app(char *buf, size_t cap, const char *fmt, ...)
{
    size_t len = strlen(buf);
    if (len >= cap - 1)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf + len, cap - len, fmt, ap);
    va_end(ap);
}

static void app_escaped(char *buf, size_t cap, const unsigned char *s, size_t n)
{
    app(buf, cap, "\"");
    for (size_t i = 0; i < n; i++) {
        unsigned char c = s[i];
        switch (c) {
        case '\n': app(buf, cap, "\\n"); break;
        case '\t': app(buf, cap, "\\t"); break;
        case '\r': app(buf, cap, "\\r"); break;
        case '"':  app(buf, cap, "\\\""); break;
        case '\\': app(buf, cap, "\\\\"); break;
        default:
            if (c >= 32 && c < 127)
                app(buf, cap, "%c", c);
            else
                app(buf, cap, "\\x%02x", c);
        }
    }
    app(buf, cap, "\"");
}

/* Copy len bytes out of the tracee's memory, one machine word at a time. */
static size_t read_mem(pid_t pid, unsigned long addr, unsigned char *dst, size_t len)
{
    size_t got = 0;
    while (got < len) {
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + got), NULL);
        if (errno)
            break;
        size_t chunk = len - got < sizeof w ? len - got : sizeof w;
        memcpy(dst + got, &w, chunk);
        got += chunk;
    }
    return got;
}

/* Read a NUL-terminated string (up to max bytes). Returns length, or -1 if
 * the pointer is unreadable. *truncated is set when no NUL was found. */
static long read_cstr(pid_t pid, unsigned long addr, char *dst, size_t max, int *truncated)
{
    size_t n = 0;
    *truncated = 0;
    while (n < max) {
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + n), NULL);
        if (errno)
            return n == 0 ? -1 : (long)n;
        char *p = (char *)&w;
        for (size_t i = 0; i < sizeof w && n < max; i++) {
            if (!p[i])
                return (long)n;
            dst[n++] = p[i];
        }
    }
    *truncated = 1;
    return (long)n;
}

static double elapsed(struct timespec a, struct timespec b)
{
    return (double)(b.tv_sec - a.tv_sec) + (double)(b.tv_nsec - a.tv_nsec) / 1e9;
}

static void set_call_info(Tracee *st, const unsigned long a_nr_dummy)
{
    (void)a_nr_dummy;
    const SysInfo *si = lookup_nr(st->nr);
    if (si) {
        snprintf(st->name, sizeof st->name, "%s", si->name);
        st->fmt = si->fmt;
        st->rethex = si->rethex;
    } else {
        snprintf(st->name, sizeof st->name, "syscall_%ld", st->nr);
        st->fmt = "xxx";
        st->rethex = 0;
    }
}

static void build_args(Tracee *st, const unsigned long a[6])
{
    st->args[0] = 0;
    for (int i = 0; st->fmt[i] && i < 6; i++) {
        if (i)
            app(st->args, ARGBUF, ", ");
        switch (st->fmt[i]) {
        case 'd': app(st->args, ARGBUF, "%d", (int)a[i]); break;
        case 'l': app(st->args, ARGBUF, "%ld", (long)a[i]); break;
        case 'x': app(st->args, ARGBUF, "0x%lx", a[i]); break;
        case 'p':
            if (a[i])
                app(st->args, ARGBUF, "0x%lx", a[i]);
            else
                app(st->args, ARGBUF, "NULL");
            break;
        case 's': {
            char buf[65];
            int trunc;
            long n = read_cstr(st->pid, a[i], buf, 64, &trunc);
            if (n < 0) {
                app(st->args, ARGBUF, "0x%lx", a[i]);
            } else {
                app_escaped(st->args, ARGBUF, (unsigned char *)buf, (size_t)n);
                if (trunc)
                    app(st->args, ARGBUF, "...");
            }
            break;
        }
        case 'b': {
            unsigned char buf[32];
            size_t want = a[i + 1] < sizeof buf ? (size_t)a[i + 1] : sizeof buf;
            size_t got = read_mem(st->pid, a[i], buf, want);
            app_escaped(st->args, ARGBUF, buf, got);
            if (a[i + 1] > sizeof buf)
                app(st->args, ARGBUF, "...");
            break;
        }
        default: app(st->args, ARGBUF, "?"); break;
        }
    }
}

static int deny_matches(Tracee *st, const unsigned long a[6])
{
    if (deny.sub[0] == 0)
        return 1;
    for (int i = 0; st->fmt[i] && i < 6; i++) {
        if (st->fmt[i] == 's') {
            char buf[257];
            int trunc;
            long n = read_cstr(st->pid, a[i], buf, 256, &trunc);
            if (n < 0)
                return 0;
            buf[n] = 0;
            return strstr(buf, deny.sub) != NULL;
        }
    }
    return 0;
}

static void record(long nr, double dt, int failed)
{
    if (nr >= 0 && nr < MAX_NR) {
        stats[nr].calls++;
        stats[nr].total += dt;
        if (failed)
            stats[nr].errors++;
    }
}

static void print_line(Tracee *st, const char *ret, double dt, int has_time)
{
    if (opt_summary || !in_filter(st->name))
        return;
    if (multi)
        fprintf(out, "[pid %d] ", st->pid);
    fprintf(out, "%s(%s) = %s", st->name, st->args, ret);
    if (has_time)
        fprintf(out, " <%.6f>", dt);
    fputc('\n', out);
}

/* Ask the kernel whether this stop is a syscall ENTRY or EXIT, instead of
 * guessing by toggling (a new child's first stop can be either). */
#ifndef PTRACE_GET_SYSCALL_INFO
#define PTRACE_GET_SYSCALL_INFO 0x420e
#endif
static int syscall_stop_kind(Tracee *st)
{
    unsigned char info[128];
    memset(info, 0, sizeof info);
    if (ptrace(PTRACE_GET_SYSCALL_INFO, st->pid, (void *)sizeof info, info) < 0)
        return st->in_syscall ? 2 : 1; /* old kernel: fall back to toggling */
    if (info[0] == 1)                  /* PTRACE_SYSCALL_INFO_ENTRY */
        return 1;
    if (info[0] == 2) /* PTRACE_SYSCALL_INFO_EXIT */
        return 2;
    return st->in_syscall ? 2 : 1;
}

/* ---------- the heart: what to do at each syscall stop ----------------- */
static void on_syscall_stop(Tracee *st)
{
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, st->pid, NULL, &regs) < 0)
        return;

    if (syscall_stop_kind(st) == 1) {
        /* ---- ENTRY: syscall number and arguments are in registers ---- */
        st->in_syscall = 1;
        st->denied = 0;
        st->nr = (long)regs.orig_rax;
        clock_gettime(CLOCK_MONOTONIC, &st->t_enter);
        unsigned long a[6] = {regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9};
        set_call_info(st, 0);
        build_args(st, a);

        if (st->nr == SYS_exit_group || st->nr == SYS_exit) {
            /* these never return, so there is no exit stop to wait for */
            record(st->nr, 0.0, 0);
            print_line(st, "?", 0.0, 0);
            st->in_syscall = 0;
            return;
        }

        if (deny.active && st->nr == deny.nr && deny_matches(st, a)) {
            /* number -1 is invalid: the kernel skips the call entirely */
            regs.orig_rax = (unsigned long long)-1LL;
            ptrace(PTRACE_SETREGS, st->pid, NULL, &regs);
            st->denied = 1;
        }
    } else {
        /* ---- EXIT: the return value is in rax ---- */
        if (!st->in_syscall) /* a new child's return from fork/clone: no entry seen */
            return;
        st->in_syscall = 0;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        double dt = elapsed(st->t_enter, now);
        long ret = (long)regs.rax;

        if (st->denied) {
            ret = -EPERM; /* make the program believe the OS said no */
            regs.rax = (unsigned long long)ret;
            ptrace(PTRACE_SETREGS, st->pid, NULL, &regs);
        }

        int failed = ret < 0 && ret >= -4095;
        record(st->nr, dt, failed);

        char rs[160];
        if (failed)
            snprintf(rs, sizeof rs, "-1 %s (%s)%s", errname((int)-ret), strerror((int)-ret),
                     st->denied ? " [denied by systrace]" : "");
        else if (st->rethex)
            snprintf(rs, sizeof rs, "0x%lx", (unsigned long)ret);
        else
            snprintf(rs, sizeof rs, "%ld", ret);
        print_line(st, rs, dt, 1);
    }
}

/* ---------- summary table (like strace -c) ----------------------------- */
static void print_summary(void)
{
    int idx[MAX_NR], n = 0;
    double sum = 0;
    long calls = 0, errs = 0;
    for (int nr = 0; nr < MAX_NR; nr++) {
        if (stats[nr].calls > 0) {
            idx[n++] = nr;
            sum += stats[nr].total;
            calls += stats[nr].calls;
            errs += stats[nr].errors;
        }
    }
    for (int i = 1; i < n; i++) { /* sort by total time, biggest first */
        int k = idx[i], j = i - 1;
        while (j >= 0 && stats[idx[j]].total < stats[k].total) {
            idx[j + 1] = idx[j];
            j--;
        }
        idx[j + 1] = k;
    }
    fprintf(out, "\n%6s %11s %11s %9s %9s %s\n", "% time", "seconds", "usecs/call", "calls",
            "errors", "syscall");
    fprintf(out, "------ ----------- ----------- --------- --------- ----------------\n");
    for (int i = 0; i < n; i++) {
        int nr = idx[i];
        const SysInfo *si = lookup_nr(nr);
        char nm[40];
        if (si)
            snprintf(nm, sizeof nm, "%s", si->name);
        else
            snprintf(nm, sizeof nm, "syscall_%d", nr);
        double pct = sum > 0 ? 100.0 * stats[nr].total / sum : 0.0;
        double us = stats[nr].total / (double)stats[nr].calls * 1e6;
        fprintf(out, "%6.2f %11.6f %11.0f %9ld %9ld %s\n", pct, stats[nr].total, us,
                stats[nr].calls, stats[nr].errors, nm);
    }
    fprintf(out, "------ ----------- ----------- --------- --------- ----------------\n");
    fprintf(out, "%6.2f %11.6f %11s %9ld %9ld total\n", 100.0, sum, "", calls, errs);
}

/* Find the program on PATH ourselves, before tracing starts, so the trace
 * shows one clean execve instead of one failed attempt per PATH directory. */
static char *resolve_command(const char *cmd)
{
    if (strchr(cmd, '/'))
        return strdup(cmd);
    const char *path = getenv("PATH");
    if (!path)
        path = "/usr/local/bin:/usr/bin:/bin";
    char *copy = strdup(path);
    char *save = NULL;
    for (char *dir = strtok_r(copy, ":", &save); dir; dir = strtok_r(NULL, ":", &save)) {
        char buf[4096];
        snprintf(buf, sizeof buf, "%s/%s", *dir ? dir : ".", cmd);
        if (access(buf, X_OK) == 0) {
            free(copy);
            return strdup(buf);
        }
    }
    free(copy);
    return strdup(cmd);
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s [-c] [-e a,b] [-o file] [--deny name[=substring]] command [args...]\n"
            "  -c                 summary table only\n"
            "  -e a,b             only print these syscalls (e.g. -e openat,read,write)\n"
            "  -o file            write the trace to a file\n"
            "  --deny name[=sub]  block a syscall (optionally only when its path contains sub)\n",
            prog);
    exit(2);
}

static void parse_deny(const char *spec)
{
    char name[64];
    const char *eq = strchr(spec, '=');
    size_t nlen = eq ? (size_t)(eq - spec) : strlen(spec);
    if (nlen == 0 || nlen >= sizeof name) {
        fprintf(stderr, "systrace: bad --deny spec '%s'\n", spec);
        exit(2);
    }
    memcpy(name, spec, nlen);
    name[nlen] = 0;
    const SysInfo *si = lookup_name(name);
    if (!si) {
        fprintf(stderr, "systrace: unknown syscall '%s' for --deny\n", name);
        exit(2);
    }
    deny.active = 1;
    deny.nr = si->nr;
    if (eq)
        snprintf(deny.sub, sizeof deny.sub, "%s", eq + 1);
}

int main(int argc, char **argv)
{
    out = stderr;
    int i = 1;
    for (; i < argc; i++) {
        if (!strcmp(argv[i], "-c")) {
            opt_summary = 1;
        } else if (!strcmp(argv[i], "-o") && i + 1 < argc) {
            out = fopen(argv[++i], "w");
            if (!out) {
                perror("systrace: -o");
                return 2;
            }
        } else if (!strcmp(argv[i], "-e") && i + 1 < argc) {
            snprintf(opt_filter, sizeof opt_filter, "%s", argv[++i]);
        } else if (!strcmp(argv[i], "--deny") && i + 1 < argc) {
            parse_deny(argv[++i]);
        } else if (!strcmp(argv[i], "--")) {
            i++;
            break;
        } else if (argv[i][0] == '-') {
            usage(argv[0]);
        } else {
            break;
        }
    }
    if (i >= argc)
        usage(argv[0]);

    char *program = resolve_command(argv[i]);
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }
    if (child == 0) {
        /* CHILD: ask to be traced, stop so the parent can set options, run target */
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("ptrace(TRACEME)");
            _exit(126);
        }
        raise(SIGSTOP);
        execv(program, &argv[i]);
        perror(argv[i]);
        _exit(127);
    }

    /* PARENT (the tracer) */
    root_pid = child;
    int status;
    if (waitpid(child, &status, 0) < 0 || !WIFSTOPPED(status)) {
        fprintf(stderr, "systrace: child did not stop as expected\n");
        return 1;
    }
    long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
                PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)opts) < 0) {
        perror("ptrace(SETOPTIONS)");
        return 1;
    }
    Tracee *root = get_tracee(child);
    root->started = 1;
    ptrace(PTRACE_SYSCALL, child, NULL, NULL);

    int exit_code = 0;
    while (ntracees > 0) {
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            Tracee *st = find_tracee(pid);
            if (pid == root_pid) {
                if (WIFEXITED(status)) {
                    exit_code = WEXITSTATUS(status);
                    if (!opt_summary)
                        fprintf(out, "+++ exited with %d +++\n", exit_code);
                } else {
                    exit_code = 128 + WTERMSIG(status);
                    if (!opt_summary)
                        fprintf(out, "+++ killed by %s +++\n", strsignal(WTERMSIG(status)));
                }
            }
            if (st)
                remove_tracee(st);
            continue;
        }
        if (!WIFSTOPPED(status))
            continue;

        Tracee *st = get_tracee(pid);
        int sig = WSTOPSIG(status);
        int event = status >> 16;
        int inject = 0;

        if (sig == (SIGTRAP | 0x80)) {
            on_syscall_stop(st);
        } else if (event) {
            /* fork/clone/exec event: nothing to print, new children attach
             * automatically and report their own first stop */
        } else if (sig == SIGSTOP && !st->started) {
            /* the automatic SIGSTOP every newly traced child starts with:
             * swallow it instead of delivering it to the program */
            st->started = 1;
        } else if (sig == SIGTRAP) {
            /* plain trap, not ours to deliver */
        } else {
            if (!opt_summary) {
                if (multi)
                    fprintf(out, "[pid %d] ", pid);
                fprintf(out, "--- %s (%s) ---\n", sigabbrev_np(sig) ? sigabbrev_np(sig) : "SIG???",
                        strsignal(sig));
            }
            inject = sig; /* pass the signal on to the program */
        }
        ptrace(PTRACE_SYSCALL, pid, NULL, (void *)(long)inject);
    }

    if (opt_summary)
        print_summary();
    if (out != stderr)
        fclose(out);
    return exit_code;
}
