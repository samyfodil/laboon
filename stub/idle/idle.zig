// The init of an idle run (internal/sandbox/spawn.go): pid 1 of a run that
// starts no program of its own. It takes no signal, leaves its orphans to be
// reaped as they exit (SIGCHLD ignored), and forks each program the supervisor
// asks it to run. The supervisor answers lc_spawn with the next program's size,
// then fills a buffer of that size with it; the fork that follows is that
// program's process, which the supervisor gives its descriptors, credentials
// and session. The child resets what it inherited from here, enters the
// program's directory and execs it, trying each candidate path as execvp
// does, or reports the step that failed (lc_spawn_failed) and exits 127.
//
// The buffer holds four pointers -- the directory (0 for none), then the
// null-terminated candidate paths, argv and envp -- followed by what they
// point to.

const builtin = @import("builtin");

const x86 = builtin.cpu.arch == .x86_64;

const SYS = if (x86) struct {
    const mmap = 9;
    const munmap = 11;
    const rt_sigaction = 13;
    const rt_sigprocmask = 14;
    const clone = 56;
    const execve = 59;
    const chdir = 80;
    const exit_group = 231;
} else struct {
    const mmap = 222;
    const munmap = 215;
    const rt_sigaction = 134;
    const rt_sigprocmask = 135;
    const clone = 220;
    const execve = 221;
    const chdir = 49;
    const exit_group = 94;
};

const lc_spawn = 0x4c430050;
const lc_spawn_failed = 0x4c430051;

const SIGCHLD = 17;
const SIG_SETMASK = 2;
const CLONE_PARENT = 0x8000;
const ENOENT = 2;
const EACCES = 13;
const ENOTDIR = 20;

const step_dir = 1;
const step_exec = 2;

inline fn sys(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) u64 {
    if (x86) return asm volatile ("syscall"
        : [ret] "={rax}" (-> u64),
        : [n] "{rax}" (n),
          [a] "{rdi}" (a),
          [b] "{rsi}" (b),
          [c] "{rdx}" (c),
          [d] "{r10}" (d),
          [e] "{r8}" (e),
          [f] "{r9}" (f),
        : "rcx", "r11", "memory"
    );
    return asm volatile ("svc #0"
        : [ret] "={x0}" (-> u64),
        : [n] "{x8}" (n),
          [a] "{x0}" (a),
          [b] "{x1}" (b),
          [c] "{x2}" (c),
          [d] "{x3}" (d),
          [e] "{x4}" (e),
          [f] "{x5}" (f),
        : "memory"
    );
}

inline fn failed(r: u64) bool {
    return r > ~@as(u64, 4095);
}

pub export fn _start() callconv(.Naked) noreturn {
    if (x86) asm volatile (
        \\ xor %%rbp, %%rbp
        \\ and $-16, %%rsp
        \\ call idle_main
        \\ hlt
    ) else asm volatile (
        \\ mov x29, xzr
        \\ mov x30, xzr
        \\ mov x0, sp
        \\ and x0, x0, #-16
        \\ mov sp, x0
        \\ bl idle_main
        \\ brk #0
    );
}

export fn idle_main() noreturn {
    const all: u64 = ~@as(u64, 0);
    _ = sys(SYS.rt_sigprocmask, SIG_SETMASK, @intFromPtr(&all), 0, 8, 0, 0);
    const ignore = [4]u64{ 1, 0, 0, 0 };
    _ = sys(SYS.rt_sigaction, SIGCHLD, @intFromPtr(&ignore), 0, 8, 0, 0);
    var buf: u64 = 0;
    var size: u64 = 0;
    var err: u64 = 0;
    while (true) {
        const r = sys(lc_spawn, buf, size, err, 0, 0, 0);
        err = 0;
        if (failed(r)) continue;
        if (r > 0) {
            if (size != 0) _ = sys(SYS.munmap, buf, size, 0, 0, 0, 0);
            size = (r + 4095) & ~@as(u64, 4095);
            buf = sys(SYS.mmap, 0, size, 3, 0x22, ~@as(u64, 0), 0);
            if (failed(buf)) {
                err = 0 -% buf;
                buf = 0;
                size = 0;
            }
            continue;
        }
        const pid = sys(SYS.clone, CLONE_PARENT | SIGCHLD, 0, 0, 0, 0, 0);
        if (pid == 0) child(buf);
        if (failed(pid)) err = 0 -% pid;
        _ = sys(SYS.munmap, buf, size, 0, 0, 0, 0);
        buf = 0;
        size = 0;
    }
}

fn child(buf: u64) noreturn {
    const none: u64 = 0;
    _ = sys(SYS.rt_sigprocmask, SIG_SETMASK, @intFromPtr(&none), 0, 8, 0, 0);
    const default = [4]u64{ 0, 0, 0, 0 };
    _ = sys(SYS.rt_sigaction, SIGCHLD, @intFromPtr(&default), 0, 8, 0, 0);
    const h: [*]const u64 = @ptrFromInt(buf);
    if (h[0] != 0) {
        const r = sys(SYS.chdir, h[0], 0, 0, 0, 0, 0);
        if (failed(r)) fail(step_dir, 0 -% r);
    }
    const paths: [*]const u64 = @ptrFromInt(h[1]);
    var denied = false;
    var i: usize = 0;
    while (paths[i] != 0) : (i += 1) {
        const e = 0 -% sys(SYS.execve, paths[i], h[2], h[3], 0, 0, 0);
        switch (e) {
            ENOENT, ENOTDIR => {},
            EACCES => denied = true,
            else => fail(step_exec, e),
        }
    }
    fail(step_exec, if (denied) EACCES else ENOENT);
}

fn fail(step: u64, e: u64) noreturn {
    _ = sys(lc_spawn_failed, step, e, 0, 0, 0, 0);
    while (true) _ = sys(SYS.exit_group, 127, 0, 0, 0, 0, 0);
}
