// rt.zig — the libSystem the Rosetta-hosted runtime links against.
//
// The Rosetta host runs a non-PIE arm64 guest inside an x86-64 process: only
// an x86-64 image may lower __PAGEZERO, and inside that (translated) process
// arm64 code mapped with MAP_TRANSLATED_ALLOW_EXECUTE runs natively. The stub
// built from rosetta_root.zig is that arm64 code. The process has only the
// x86-64 libSystem, so every libc and Mach call the stub makes is defined
// here, on raw BSD syscalls (svc #0x80, x16 = number) and Mach traps
// (x16 = -trap), with MIG messages built by hand where the call is a kernel
// RPC. The launcher (rlaunch.zig) maps this image, and the supervisor moves
// the launcher's thread into arm64 state at rt_entry.
//
// Threads are created with thread_create_running and keep their control
// block behind tpidrro_el0 (thread_set_tsd_base), as libpthread's TSD: slot
// 0 is the block, slot 1 the thread's thread-local block, and
// pthread_key_create hands out the rest. Zig's thread-locals are Mach-O TLV
// descriptors; rt_entry points their thunks at rt_tlv_get.

const std = @import("std");

const abi = @import("rtabi.zig");
const Box = abi.Box;
const PX_SANDBOX = abi.PX_SANDBOX;
const PX_MONO = abi.PX_MONO;

const MAP_TRANSLATED_ALLOW_EXECUTE: c_int = 0x20000;
const MAP_JIT: c_int = 0x800;

// ---- raw calls -------------------------------------------------------------

pub inline fn sys(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) i64 {
    var r1: u64 = undefined;
    const r = asm volatile ("svc #0x80\n b.cc 1f\n neg x0, x0\n 1:"
        : [ret] "={x0}" (-> i64),
          [r1] "={x1}" (r1),
        : [nr] "{x16}" (nr),
          [a0] "{x0}" (a0),
          [a1] "{x1}" (a1),
          [a2] "{x2}" (a2),
          [a3] "{x3}" (a3),
          [a4] "{x4}" (a4),
          [a5] "{x5}" (a5),
        : "memory", "cc"
    );
    return r;
}

inline fn sys2(nr: u64, a0: u64, a1: u64, a2: u64) [2]i64 {
    var r1: i64 = undefined;
    const r = asm volatile ("svc #0x80\n b.cc 1f\n neg x0, x0\n 1:"
        : [ret] "={x0}" (-> i64),
          [r1] "={x1}" (r1),
        : [nr] "{x16}" (nr),
          [a0] "{x0}" (a0),
          [a1] "{x1}" (a1),
          [a2] "{x2}" (a2),
        : "memory", "cc"
    );
    return .{ r, r1 };
}

pub inline fn trap(nr: i64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) i64 {
    return asm volatile ("svc #0x80"
        : [ret] "={x0}" (-> i64),
        : [nr] "{x16}" (nr),
          [a0] "{x0}" (a0),
          [a1] "{x1}" (a1),
          [a2] "{x2}" (a2),
          [a3] "{x3}" (a3),
          [a4] "{x4}" (a4),
          [a5] "{x5}" (a5),
          [a6] "{x6}" (a6),
        : "memory", "cc", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15"
    );
}

fn u(v: anytype) u64 {
    return switch (@typeInfo(@TypeOf(v))) {
        .Pointer => @intFromPtr(v),
        .Optional => if (v) |p| @intFromPtr(p) else 0,
        .Int, .ComptimeInt => @bitCast(@as(i64, @intCast(v))),
        else => @compileError("u"),
    };
}

fn ret(r: i64) c_int {
    if (r < 0) {
        __error().* = @intCast(-r);
        return -1;
    }
    return @intCast(r);
}

fn retl(r: i64) isize {
    if (r < 0) {
        __error().* = @intCast(-r);
        return -1;
    }
    return @intCast(r);
}

const SYS_exit = 1;
const SYS_read = 3;
const SYS_write = 4;
const SYS_open = 5;
const SYS_close = 6;
const SYS_unlink = 10;
const SYS_getpid = 20;
const SYS_kill = 37;
const SYS_getppid = 39;
const SYS_pipe = 42;
const SYS_sigaction = 46;
const SYS_sigaltstack = 53;
const SYS_munmap = 73;
const SYS_mprotect = 74;
const SYS_madvise = 75;
const SYS_mincore = 78;
const SYS_fcntl = 92;
const SYS_gettimeofday = 116;
const SYS_pread = 153;
const SYS_pwrite = 154;
const SYS_sigreturn = 184;
const SYS_getrlimit = 194;
const SYS_setrlimit = 195;
const SYS_mmap = 197;
const SYS_lseek = 199;
const SYS_ftruncate = 201;
const SYS_sysctlbyname = 274;
const SYS___pthread_kill = 328;
const SYS___pthread_sigmask = 329;
const SYS___sigwait = 330;
const SYS_bsdthread_terminate = 361;
const SYS_thread_selfid = 372;
const SYS_fileport_makeport = 430;
const SYS_fileport_makefd = 431;
const SYS_ulock_wait = 515;
const SYS_ulock_wake = 516;
const SYS_getentropy = 500;
const SYS_ulock_wait2 = 544;

const T_mach_vm_deallocate = -12;
const T_mach_vm_protect = -14;
const T_mach_vm_map = -15;
const T_mach_port_allocate = -16;
const T_mach_port_deallocate = -18;
const T_mach_port_mod_refs = -19;
const T_mach_port_insert_right = -21;
const T_mach_reply_port = -26;
const T_thread_self = -27;
const T_task_self = -28;
const T_mach_msg = -31;
const T_semaphore_wait = -36;
const T_swtch_pri = -59;

// ---- threads ---------------------------------------------------------------

const NSLOT = 256;
const KEY_FIRST = 16;
const SLOT_TLV = 1;

const Tcb = extern struct {
    tsd: [NSLOT]usize,
    errno: c_int,
    port: u32,
    join: u32,
    tid: u64,
    map_lo: u64,
    map_len: u64,
    start: ?*const fn (?*anyopaque) callconv(.C) ?*anyopaque,
    arg: ?*anyopaque,
};

inline fn tsdBase() [*]usize {
    return asm volatile ("mrs %[o], tpidrro_el0"
        : [o] "=r" (-> [*]usize),
    );
}

inline fn self() *Tcb {
    return @ptrFromInt(tsdBase()[0]);
}

fn setTsd(base: u64) void {
    _ = sys(0x80000000, base, 0, 0, 2, 0, 0); // platform call 2: thread_set_tsd_base
}

var g_task: u32 = 0;
var g_next_key: usize = KEY_FIRST;
var g_tlv = struct { data: u64 = 0, init: u64 = 0, total: u64 = 0 }{};

const STACK_DEFAULT: u64 = 8 << 20;
const PAGE: u64 = 0x4000;

fn roundUp(v: u64) u64 {
    return (v + PAGE - 1) & ~(PAGE - 1);
}

// newTcb maps a thread's stack, control block and thread-local block as one
// region: [stack | tcb | tlv].
fn newTcb(stack: u64) ?*Tcb {
    const tcb_len = roundUp(@sizeOf(Tcb) + g_tlv.total + 64);
    const len = roundUp(stack) + tcb_len;
    const r = sys(SYS_mmap, 0, len, 3, 0x1002, @bitCast(@as(i64, -1)), 0);
    if (r < 0) return null;
    const lo: u64 = @bitCast(r);
    const t: *Tcb = @ptrFromInt(lo + roundUp(stack));
    t.map_lo = lo;
    t.map_len = len;
    t.tsd[0] = @intFromPtr(t);
    if (g_tlv.total != 0) {
        const blk = (@intFromPtr(t) + @sizeOf(Tcb) + 63) & ~@as(u64, 63);
        const dst: [*]u8 = @ptrFromInt(blk);
        const src: [*]const u8 = @ptrFromInt(g_tlv.data);
        var i: usize = 0;
        while (i < g_tlv.init) : (i += 1) dst[i] = src[i];
        t.tsd[SLOT_TLV] = blk;
    }
    return t;
}

fn bindThread(t: *Tcb) void {
    setTsd(@intFromPtr(&t.tsd));
    t.port = @intCast(trap(T_thread_self, 0, 0, 0, 0, 0, 0, 0));
    t.tid = @bitCast(sys(SYS_thread_selfid, 0, 0, 0, 0, 0, 0));
}

// rt_tlv_get is every thread-local descriptor's thunk: x0 = {thunk, key, offset},
// returns the variable's address in this thread's block. It keeps every
// register but x0, as dyld's tlv_get_addr does.
export fn rt_tlv_get() callconv(.Naked) void {
    asm volatile (
        \\ ldr x0, [x0, #16]
        \\ str x1, [sp, #-16]!
        \\ mrs x1, tpidrro_el0
        \\ ldr x1, [x1, #8]
        \\ add x0, x0, x1
        \\ ldr x1, [sp], #16
        \\ ret
    );
}

const MachHeader = extern struct { magic: u32, cpu: i32, sub: i32, ftype: u32, ncmds: u32, sizeofcmds: u32, flags: u32, rsv: u32 };
const SegCmd = extern struct { cmd: u32, size: u32, name: [16]u8, vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64, maxprot: i32, initprot: i32, nsects: u32, flags: u32 };
const Sect = extern struct { name: [16]u8, seg: [16]u8, addr: u64, size: u64, off: u32, @"align": u32, reloff: u32, nreloc: u32, flags: u32, r1: u32, r2: u32, r3: u32 };
extern const _mh_execute_header: MachHeader;

fn nameIs(n: [16]u8, s: []const u8) bool {
    var i: usize = 0;
    while (i < 16) : (i += 1) {
        const c: u8 = if (i < s.len) s[i] else 0;
        if (n[i] != c) return false;
        if (c == 0) return true;
    }
    return true;
}

// setupTlv finds the image's thread-local sections and points each
// descriptor at rt_tlv_get.
fn setupTlv() void {
    const h = &_mh_execute_header;
    var p: u64 = @intFromPtr(h) + @sizeOf(MachHeader);
    var vars: ?*const Sect = null;
    var data: ?*const Sect = null;
    var bss: ?*const Sect = null;
    var i: u32 = 0;
    while (i < h.ncmds) : (i += 1) {
        const seg: *const SegCmd = @ptrFromInt(p);
        if (seg.cmd == 0x19) {
            const sects: [*]const Sect = @ptrFromInt(p + @sizeOf(SegCmd));
            var k: u32 = 0;
            while (k < seg.nsects) : (k += 1) {
                const s = &sects[k];
                if (nameIs(s.name, "__thread_vars")) vars = s;
                if (nameIs(s.name, "__thread_data")) data = s;
                if (nameIs(s.name, "__thread_bss")) bss = s;
            }
        }
        p += seg.size;
    }
    const v = vars orelse return;
    var lo: u64 = ~@as(u64, 0);
    var hi: u64 = 0;
    if (data) |d| {
        lo = d.addr;
        hi = d.addr + d.size;
        g_tlv.init = d.size;
    }
    if (bss) |b| {
        lo = @min(lo, b.addr);
        hi = @max(hi, b.addr + b.size);
    }
    if (hi == 0) return;
    g_tlv.data = lo;
    if (data == null) g_tlv.init = 0;
    g_tlv.total = hi - lo;
    const d: [*]u64 = @ptrFromInt(v.addr);
    var n: usize = 0;
    while (n < v.size / 24) : (n += 1) d[n * 3] = @intFromPtr(&rt_tlv_get);
}

extern fn main(argc: c_int, argv: [*][*:0]u8, envp: [*:null]?[*:0]u8) c_int;
export var environ: [*:null]?[*:0]u8 = undefined;
export var bootstrap_port: u32 = 0;
var g_box: *Box = undefined;

// The supervisor's test hooks, from rt_entry. HOOK_THREAD_ENDS has
// pthread_create return only once the guest thread it started has ended.
const HOOK_THREAD_ENDS: u64 = 1;
var g_hooks: u64 = 0;
var g_thread_ends = false;

// rt_entry is where the supervisor starts the launcher's thread, in arm64
// state: x0 = the box, x1 = the test hooks, sp = the box's stack.
export fn rt_entry(box: *Box, hooks: u64) callconv(.C) noreturn {
    g_box = box;
    g_hooks = hooks;
    setupTlv();
    g_task = @intCast(trap(T_task_self, 0, 0, 0, 0, 0, 0, 0));
    const t = newTcb(0) orelse sysExit(120);
    bindThread(t);
    environ = @ptrFromInt(box.envp);
    calibrateMono();
    _ = task_get_special_port(g_task, 4, &bootstrap_port);
    const argv: [*][*:0]u8 = @ptrFromInt(box.argv);
    sysExit(@intCast(main(@intCast(box.argc), argv, environ) & 0xff));
}

fn sysExit(code: c_int) noreturn {
    _ = sys(SYS_exit, @bitCast(@as(i64, code)), 0, 0, 0, 0, 0);
    unreachable;
}

fn threadMain(t: *Tcb) callconv(.C) noreturn {
    bindThread(t);
    const r = t.start.?(t.arg);
    pthread_exit(r);
}

export fn pthread_create(out: *usize, attr: ?*const PthreadAttr, start: *const fn (?*anyopaque) callconv(.C) ?*anyopaque, arg: ?*anyopaque) c_int {
    var stack = STACK_DEFAULT;
    if (attr) |a| {
        if (a.magic == ATTR_MAGIC and a.stack != 0) stack = a.stack;
    }
    const t = newTcb(stack) orelse return 11; // EAGAIN
    t.start = start;
    t.arg = arg;
    const join = if (g_thread_ends) semaphoreCreate() else 0;
    t.join = join;
    var st = std.mem.zeroes([34]u64);
    st[0] = @intFromPtr(t);
    st[31] = (@intFromPtr(t) - 64) & ~@as(u64, 15);
    st[32] = @intFromPtr(&threadMain);
    const port = threadCreateRunning(&st) orelse {
        _ = sys(SYS_munmap, t.map_lo, t.map_len, 0, 0, 0, 0);
        if (join != 0) semaphoreDestroy(join);
        return 11;
    };
    if (join != 0) {
        while (trap(T_semaphore_wait, join, 0, 0, 0, 0, 0, 0) == KERN_ABORTED) {}
        semaphoreDestroy(join);
    }
    // The thread names its own port (bindThread), and it may have ended and
    // unmapped t already.
    _ = mach_port_deallocate(g_task, port);
    out.* = @intFromPtr(t);
    return 0;
}

export fn pthread_exit(v: ?*anyopaque) noreturn {
    _ = v;
    const t = self();
    _ = sys(SYS_bsdthread_terminate, t.map_lo, t.map_len, t.port, t.join, 0, 0);
    unreachable;
}

export fn pthread_detach(t: usize) c_int {
    _ = t;
    return 0;
}

export fn pthread_self() usize {
    return tsdBase()[0];
}

export fn pthread_mach_thread_np(t: usize) u32 {
    const p: *Tcb = @ptrFromInt(t);
    return @atomicLoad(u32, &p.port, .acquire);
}

export fn pthread_threadid_np(t: usize, id: *u64) c_int {
    const p: *Tcb = if (t == 0) self() else @ptrFromInt(t);
    var v = @atomicLoad(u64, &p.tid, .acquire);
    while (v == 0) : (v = @atomicLoad(u64, &p.tid, .acquire)) {
        // The new thread publishes its id first thing; it is already running.
        _ = trap(T_swtch_pri, 0, 0, 0, 0, 0, 0, 0);
    }
    id.* = v;
    return 0;
}

export fn pthread_key_create(key: *c_ulong, destructor: ?*const anyopaque) c_int {
    _ = destructor;
    const k = @atomicRmw(usize, &g_next_key, .Add, 1, .seq_cst);
    if (k >= NSLOT) return 35; // EAGAIN
    key.* = k;
    return 0;
}

export fn pthread_getspecific(key: c_ulong) ?*anyopaque {
    return @ptrFromInt(tsdBase()[key]);
}

export fn pthread_setspecific(key: c_ulong, v: ?*const anyopaque) c_int {
    tsdBase()[key] = @intFromPtr(v);
    return 0;
}

export fn pthread_sigmask(how: c_int, set: ?*const u32, old: ?*u32) c_int {
    const r = sys(SYS___pthread_sigmask, u(how), u(set), u(old), 0, 0, 0);
    return if (r < 0) @intCast(-r) else 0;
}

export fn sigwait(set: *const u32, sig: *c_int) c_int {
    const r = sys(SYS___sigwait, u(set), u(sig), 0, 0, 0, 0);
    return if (r < 0) @intCast(-r) else 0;
}

export fn pthread_kill(t: usize, sig: c_int) c_int {
    const r = sys(SYS___pthread_kill, pthread_mach_thread_np(t), u(sig), 0, 0, 0, 0);
    return if (r < 0) @intCast(-r) else 0;
}

export fn pthread_cpu_number_np(cpu: *usize) c_int {
    const v = asm volatile ("mrs %[o], tpidr_el0"
        : [o] "=r" (-> u64),
    );
    cpu.* = v & 0xfff;
    return 0;
}

export fn pthread_jit_write_protect_np(enabled: c_int) void {
    _ = enabled;
}

const ATTR_MAGIC: u64 = 0x5254_4154;
const PthreadAttr = extern struct { magic: u64, stack: u64, rest: [6]u64 };

export fn pthread_attr_init(a: *PthreadAttr) c_int {
    a.magic = ATTR_MAGIC;
    a.stack = 0;
    return 0;
}
export fn pthread_attr_destroy(a: *PthreadAttr) c_int {
    a.magic = 0;
    return 0;
}
export fn pthread_attr_setstacksize(a: *PthreadAttr, n: usize) c_int {
    a.stack = n;
    return 0;
}
export fn pthread_attr_setguardsize(a: *PthreadAttr, n: usize) c_int {
    _ = a;
    _ = n;
    return 0;
}
export fn pthread_join(t: usize, v: ?*?*anyopaque) c_int {
    _ = t;
    _ = v;
    return 45; // ENOTSUP: nothing in the stub joins
}

export fn sched_yield() c_int {
    _ = trap(T_swtch_pri, 0, 0, 0, 0, 0, 0, 0);
    return 0;
}

// os_unfair_lock: 0 free, else the owner's port; contended waiters park on
// the word with ulock (UL_UNFAIR_LOCK).
export fn os_unfair_lock_lock(l: *u32) void {
    const me = self().port;
    while (true) {
        const cur = @cmpxchgWeak(u32, l, 0, me, .acquire, .monotonic) orelse return;
        if (cur != 0) _ = sys(SYS_ulock_wait, 2 | 0x01000000, @intFromPtr(l), cur, 0, 0, 0);
    }
}
export fn os_unfair_lock_unlock(l: *u32) void {
    @atomicStore(u32, l, 0, .release);
    _ = sys(SYS_ulock_wake, 2 | 0x01000000, @intFromPtr(l), 0, 0, 0, 0);
}
export fn os_unfair_lock_trylock(l: *u32) bool {
    return @cmpxchgStrong(u32, l, 0, self().port, .acquire, .monotonic) == null;
}

// ---- signals ---------------------------------------------------------------

const DwSigaction = extern struct { handler: usize, mask: u32, flags: c_int };
const KSigaction = extern struct { handler: usize, tramp: usize, mask: u32, flags: c_int };

// sigtramp is what the kernel enters for a signal: x0 the handler, x1 the
// frame style, x2 the signal, x3 the siginfo, x4 the ucontext, x5 the token
// sigreturn checks.
fn sigtramp(handler: usize, style: u64, sig: c_int, info: usize, uc: usize, token: u64) callconv(.C) noreturn {
    const f: *const fn (c_int, usize, usize) callconv(.C) void = @ptrFromInt(handler);
    f(sig, info, uc);
    _ = sys(SYS_sigreturn, uc, style, token, 0, 0, 0);
    sysExit(121);
}

export fn sigaction(sig: c_int, act: ?*const DwSigaction, old: ?*DwSigaction) c_int {
    var k: KSigaction = undefined;
    var kp: u64 = 0;
    if (act) |a| {
        k = .{ .handler = a.handler, .tramp = @intFromPtr(&sigtramp), .mask = a.mask, .flags = a.flags };
        kp = @intFromPtr(&k);
    }
    return ret(sys(SYS_sigaction, u(sig), kp, u(old), 0, 0, 0));
}

export fn signal(sig: c_int, handler: usize) usize {
    var old: DwSigaction = undefined;
    const a = DwSigaction{ .handler = handler, .mask = 0, .flags = 0 };
    if (sigaction(sig, &a, &old) != 0) return @bitCast(@as(isize, -1));
    return old.handler;
}

export fn sigaltstack(ss: ?*const anyopaque, old: ?*anyopaque) c_int {
    return ret(sys(SYS_sigaltstack, u(ss), u(old), 0, 0, 0, 0));
}

export fn sigprocmask(how: c_int, set: ?*const u32, old: ?*u32) c_int {
    return ret(sys(48, u(how), u(set), u(old), 0, 0, 0));
}

export fn abort() noreturn {
    _ = sys(SYS_kill, @bitCast(sys(SYS_getpid, 0, 0, 0, 0, 0, 0)), 6, 1, 0, 0, 0);
    sysExit(134);
}

// ---- files and processes ---------------------------------------------------

export fn __error() *c_int {
    return &self().errno;
}

export fn _exit(code: c_int) noreturn {
    sysExit(code);
}
export fn exit(code: c_int) noreturn {
    sysExit(code);
}

export fn write(fd: c_int, buf: [*]const u8, n: usize) isize {
    return retl(sys(SYS_write, u(fd), @intFromPtr(buf), n, 0, 0, 0));
}
export fn read(fd: c_int, buf: [*]u8, n: usize) isize {
    return retl(sys(SYS_read, u(fd), @intFromPtr(buf), n, 0, 0, 0));
}
export fn pread(fd: c_int, buf: [*]u8, n: usize, off: i64) isize {
    return retl(sys(SYS_pread, u(fd), @intFromPtr(buf), n, @bitCast(off), 0, 0));
}
export fn pwrite(fd: c_int, buf: [*]const u8, n: usize, off: i64) isize {
    return retl(sys(SYS_pwrite, u(fd), @intFromPtr(buf), n, @bitCast(off), 0, 0));
}
export fn open(path: [*:0]const u8, flags: c_int, ...) c_int {
    var ap = @cVaStart();
    defer @cVaEnd(&ap);
    const mode: c_int = if (flags & 0x200 != 0) @cVaArg(&ap, c_int) else 0; // O_CREAT
    return ret(sys(SYS_open, @intFromPtr(path), u(flags), u(mode), 0, 0, 0));
}
export fn close(fd: c_int) c_int {
    return ret(sys(SYS_close, u(fd), 0, 0, 0, 0, 0));
}
comptime {
    @export(close, .{ .name = "close$NOCANCEL" });
}
export fn openat(dirfd: c_int, path: [*:0]const u8, flags: c_int, ...) c_int {
    var ap = @cVaStart();
    defer @cVaEnd(&ap);
    const mode: c_int = if (flags & 0x200 != 0) @cVaArg(&ap, c_int) else 0;
    return ret(sys(463, u(dirfd), @intFromPtr(path), u(flags), u(mode), 0, 0));
}
export fn fstat(fd: c_int, st: *anyopaque) c_int {
    return ret(sys(339, u(fd), @intFromPtr(st), 0, 0, 0, 0)); // SYS_fstat64
}
export fn unlink(path: [*:0]const u8) c_int {
    return ret(sys(SYS_unlink, @intFromPtr(path), 0, 0, 0, 0, 0));
}
export fn fcntl(fd: c_int, cmd: c_int, ...) c_int {
    var ap = @cVaStart();
    defer @cVaEnd(&ap);
    const arg = @cVaArg(&ap, u64);
    return ret(sys(SYS_fcntl, u(fd), u(cmd), arg, 0, 0, 0));
}
export fn ftruncate(fd: c_int, len: i64) c_int {
    return ret(sys(SYS_ftruncate, u(fd), @bitCast(len), 0, 0, 0, 0));
}
export fn lseek(fd: c_int, off: i64, whence: c_int) i64 {
    return retl(sys(SYS_lseek, u(fd), @bitCast(off), u(whence), 0, 0, 0));
}
export fn pipe(fds: *[2]c_int) c_int {
    const r = sys2(SYS_pipe, 0, 0, 0);
    if (r[0] < 0) return ret(r[0]);
    fds.* = .{ @intCast(r[0]), @intCast(r[1]) };
    return 0;
}
export fn getpid() c_int {
    return @intCast(sys(SYS_getpid, 0, 0, 0, 0, 0, 0));
}
export fn getppid() c_int {
    return @intCast(sys(SYS_getppid, 0, 0, 0, 0, 0, 0));
}
export fn kill(pid: c_int, sig: c_int) c_int {
    return ret(sys(SYS_kill, u(pid), u(sig), 1, 0, 0, 0));
}
export fn getrlimit(res: c_int, rl: *[2]u64) c_int {
    return ret(sys(SYS_getrlimit, u(res), @intFromPtr(rl), 0, 0, 0, 0));
}
export fn setrlimit(res: c_int, rl: *const [2]u64) c_int {
    return ret(sys(SYS_setrlimit, u(res), @intFromPtr(rl), 0, 0, 0, 0));
}
export fn getentropy(buf: [*]u8, n: usize) c_int {
    return ret(sys(SYS_getentropy, @intFromPtr(buf), n, 0, 0, 0, 0));
}
export fn arc4random_buf(buf: [*]u8, n: usize) void {
    var off: usize = 0;
    while (off < n) {
        const k = @min(n - off, 256);
        if (getentropy(buf + off, k) != 0) sysExit(122);
        off += k;
    }
}
export fn arc4random_uniform(bound: u32) u32 {
    if (bound < 2) return 0;
    var v: u32 = 0;
    arc4random_buf(@ptrCast(&v), 4);
    return v % bound;
}
export fn sysctlbyname(name: [*:0]const u8, old: ?*anyopaque, oldlen: ?*usize, new: ?*anyopaque, newlen: usize) c_int {
    var n: usize = 0;
    while (name[n] != 0) n += 1;
    return ret(sys(SYS_sysctlbyname, @intFromPtr(name), n, u(old), u(oldlen), u(new), newlen));
}
export fn fileport_makeport(fd: c_int, port: *u32) c_int {
    return ret(sys(SYS_fileport_makeport, u(fd), @intFromPtr(port), 0, 0, 0, 0));
}
export fn fileport_makefd(port: u32) c_int {
    return ret(sys(SYS_fileport_makefd, port, 0, 0, 0, 0, 0));
}
export fn __ulock_wait(op: u32, addr: *anyopaque, value: u64, timeout_us: u32) c_int {
    return ret(sys(SYS_ulock_wait, op, @intFromPtr(addr), value, timeout_us, 0, 0));
}
export fn __ulock_wait2(op: u32, addr: *anyopaque, value: u64, timeout_ns: u64, value2: u64) c_int {
    return ret(sys(SYS_ulock_wait2, op, @intFromPtr(addr), value, timeout_ns, value2, 0));
}
export fn __ulock_wake(op: u32, addr: *anyopaque, wake_value: u64) c_int {
    return ret(sys(SYS_ulock_wake, op, @intFromPtr(addr), wake_value, 0, 0, 0));
}

// os_sync_*: libSystem's are __ulock_wait2/__ulock_wake with
// UL_COMPARE_AND_WAIT(_SHARED) and the 64-bit flag for an 8-byte word.
const UL_COMPARE_AND_WAIT: u32 = 1;
const UL_COMPARE_AND_WAIT_SHARED: u32 = 3;
const UL_COMPARE_AND_WAIT64: u32 = 5;
const UL_COMPARE_AND_WAIT64_SHARED: u32 = 6;
const ULF_WAKE_ALL: u32 = 0x100;
const ULF_NO_ERRNO: u32 = 0x01000000;
const OS_SYNC_SHARED: u32 = 1;

fn ulOp(size: usize, flags: u32) u32 {
    const shared = flags & OS_SYNC_SHARED != 0;
    return if (size == 8)
        (if (shared) UL_COMPARE_AND_WAIT64_SHARED else UL_COMPARE_AND_WAIT64)
    else if (shared) UL_COMPARE_AND_WAIT_SHARED else UL_COMPARE_AND_WAIT;
}

fn syncWait(addr: *anyopaque, value: u64, size: usize, flags: u32, timeout_ns: u64) callconv(.C) c_int {
    const r = sys(SYS_ulock_wait2, ulOp(size, flags), @intFromPtr(addr), value, timeout_ns, 0, 0);
    return ret(r);
}
fn osSyncWait(addr: *anyopaque, value: u64, size: usize, flags: u32) callconv(.C) c_int {
    return syncWait(addr, value, size, flags, 0);
}
fn osSyncWaitTimeout(addr: *anyopaque, value: u64, size: usize, flags: u32, clockid: u32, timeout_ns: u64) callconv(.C) c_int {
    _ = clockid;
    return syncWait(addr, value, size, flags, if (timeout_ns == 0) 1 else timeout_ns);
}
fn osSyncWakeAny(addr: *anyopaque, size: usize, flags: u32) callconv(.C) c_int {
    return ret(sys(SYS_ulock_wake, ulOp(size, flags), @intFromPtr(addr), 0, 0, 0, 0));
}
fn osSyncWakeAll(addr: *anyopaque, size: usize, flags: u32) callconv(.C) c_int {
    return ret(sys(SYS_ulock_wake, ulOp(size, flags) | ULF_WAKE_ALL, @intFromPtr(addr), 0, 0, 0, 0));
}

export fn dlopen(path: [*:0]const u8, mode: c_int) ?*anyopaque {
    _ = path;
    _ = mode;
    return null;
}

export fn dlsym(handle: ?*anyopaque, name: [*:0]const u8) ?*anyopaque {
    _ = handle;
    const s = std.mem.span(name);
    const table = .{
        .{ "os_sync_wait_on_address", &osSyncWait },
        .{ "os_sync_wait_on_address_with_timeout", &osSyncWaitTimeout },
        .{ "os_sync_wake_by_address_any", &osSyncWakeAny },
        .{ "os_sync_wake_by_address_all", &osSyncWakeAll },
        .{ "_sigtramp", &sigtramp },
    };
    inline for (table) |e| {
        if (std.mem.eql(u8, s, e[0])) return @constCast(@ptrCast(e[1]));
    }
    return null;
}

export fn _dyld_get_shared_cache_range(length: *usize) ?*const anyopaque {
    length.* = 0;
    return @ptrFromInt(0x10);
}

export fn getsegmentdata(mh: *const MachHeader, name: [*:0]const u8, size: *u64) ?[*]u8 {
    var p: u64 = @intFromPtr(mh) + @sizeOf(MachHeader);
    var i: u32 = 0;
    while (i < mh.ncmds) : (i += 1) {
        const seg: *const SegCmd = @ptrFromInt(p);
        if (seg.cmd == 0x19 and nameIs(seg.name, std.mem.span(name))) {
            size.* = seg.vmsize;
            return @ptrFromInt(seg.vmaddr);
        }
        p += seg.size;
    }
    return null;
}

// clock_gettime: the realtime clock from gettimeofday, the others from the
// counter mach_absolute_time reads, at the frequency cntfrq_el0 gives (a
// translated task sees it count nanoseconds), moved onto Darwin's clock when
// the runtime starts. CLOCK_MONOTONIC is Darwin's continuous clock, which
// also counts system sleep: a sleep after the start is not counted here.
const Timespec = extern struct { sec: i64, nsec: i64 };

// g_mono_off moves the counter's time onto Darwin's CLOCK_MONOTONIC, which
// the supervisor reads: the translated task's counter has an offset of its
// own. calibrateMono reads both, the launcher's thread reading Darwin's.
var g_mono_off: u64 = 0;

fn calibrateMono() void {
    const a = counterNs();
    const d: u64 = @bitCast(proxyCall(PX_MONO, .{ 0, 0, 0, 0, 0, 0 }));
    const b = counterNs();
    g_mono_off = d -% (a + (b - a) / 2);
}

fn monoNs() u64 {
    return counterNs() +% g_mono_off;
}

fn counterNs() u64 {
    const t = asm volatile ("isb\n mrs %[o], cntvct_el0"
        : [o] "=r" (-> u64),
    );
    const f = asm volatile ("mrs %[o], cntfrq_el0"
        : [o] "=r" (-> u64),
    );
    return t / f * 1_000_000_000 + t % f * 1_000_000_000 / f;
}

export fn clock_gettime(clk: c_int, ts: *Timespec) c_int {
    switch (clk) {
        0 => {
            var tv: [2]i64 = .{ 0, 0 };
            const r = sys2(SYS_gettimeofday, @intFromPtr(&tv), 0, 0);
            if (r[0] < 0) return ret(r[0]);
            if (r[0] != 0) tv = .{ r[0], r[1] };
            ts.* = .{ .sec = tv[0], .nsec = tv[1] * 1000 };
        },
        4, 5, 6, 8, 9 => {
            const ns = monoNs();
            ts.* = .{ .sec = @intCast(ns / 1_000_000_000), .nsec = @intCast(ns % 1_000_000_000) };
        },
        else => {
            __error().* = 22;
            return -1;
        },
    }
    return 0;
}

export fn clock_gettime_nsec_np(clk: c_int) u64 {
    var ts: Timespec = undefined;
    if (clock_gettime(clk, &ts) != 0) return 0;
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

export fn nanosleep(req: *const Timespec, rem: ?*Timespec) c_int {
    _ = rem;
    var w: u32 = 0;
    const ns: u64 = @as(u64, @intCast(req.sec)) * 1_000_000_000 + @as(u64, @intCast(req.nsec));
    if (ns == 0) return 0;
    _ = sys(SYS_ulock_wait2, UL_COMPARE_AND_WAIT, @intFromPtr(&w), 0, ns, 0, 0);
    return 0;
}

// ---- memory ----------------------------------------------------------------

// mmap: every mapping may be made executable, which in a translated process
// only a mapping made with MAP_TRANSLATED_ALLOW_EXECUTE can be.
export fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) ?*anyopaque {
    const r = sys(SYS_mmap, u(addr), len, u(prot), u((flags & ~MAP_JIT) | MAP_TRANSLATED_ALLOW_EXECUTE), u(fd), @bitCast(off));
    if (r < 0) {
        __error().* = @intCast(-r);
        return @ptrFromInt(std.math.maxInt(usize));
    }
    return @ptrFromInt(@as(u64, @bitCast(r)));
}
export fn munmap(addr: *anyopaque, len: usize) c_int {
    return ret(sys(SYS_munmap, @intFromPtr(addr), len, 0, 0, 0, 0));
}
export fn mprotect(addr: *anyopaque, len: usize, prot: c_int) c_int {
    return ret(sys(SYS_mprotect, @intFromPtr(addr), len, u(prot), 0, 0, 0));
}
export fn madvise(addr: *anyopaque, len: usize, advice: c_int) c_int {
    return ret(sys(SYS_madvise, @intFromPtr(addr), len, u(advice), 0, 0, 0));
}
export fn mincore(addr: *anyopaque, len: usize, vec: [*]u8) c_int {
    return ret(sys(SYS_mincore, @intFromPtr(addr), len, @intFromPtr(vec), 0, 0, 0));
}

export fn sys_icache_invalidate(start: *anyopaque, len: usize) void {
    var a = @intFromPtr(start) & ~@as(u64, 63);
    const end = @intFromPtr(start) + len;
    while (a < end) : (a += 64) asm volatile ("dc cvau, %[a]"
        :
        : [a] "r" (a),
        : "memory"
    );
    asm volatile ("dsb ish");
    a = @intFromPtr(start) & ~@as(u64, 63);
    while (a < end) : (a += 64) asm volatile ("ic ivau, %[a]"
        :
        : [a] "r" (a),
        : "memory"
    );
    asm volatile ("dsb ish\n isb");
}
export fn sys_dcache_flush(start: *anyopaque, len: usize) void {
    var a = @intFromPtr(start) & ~@as(u64, 63);
    const end = @intFromPtr(start) + len;
    while (a < end) : (a += 64) asm volatile ("dc civac, %[a]"
        :
        : [a] "r" (a),
        : "memory"
    );
    asm volatile ("dsb ish");
}

// malloc: each block is its own mapping; the two words before a block hold
// the mapping's length and start.
fn alloc(n: usize, alignment: usize) ?*anyopaque {
    const a = @max(alignment, 16);
    const len = roundUp(n + a + 16);
    const r = sys(SYS_mmap, 0, len, 3, 0x1002, @bitCast(@as(i64, -1)), 0);
    if (r < 0) return null;
    const base: u64 = @bitCast(r);
    const p = (base + 16 + a - 1) & ~@as(u64, a - 1);
    const h: [*]u64 = @ptrFromInt(p - 16);
    h[0] = len;
    h[1] = base;
    return @ptrFromInt(p);
}
export fn malloc(n: usize) ?*anyopaque {
    return alloc(n, 16);
}
export fn calloc(n: usize, m: usize) ?*anyopaque {
    return alloc(n * m, 16);
}
export fn posix_memalign(out: *?*anyopaque, alignment: usize, n: usize) c_int {
    out.* = alloc(n, alignment) orelse return 12;
    return 0;
}
export fn free(p: ?*anyopaque) void {
    const h: [*]u64 = @ptrFromInt(@intFromPtr(p orelse return) - 16);
    _ = sys(SYS_munmap, h[1], h[0], 0, 0, 0, 0);
}
export fn malloc_size(p: ?*const anyopaque) usize {
    const h: [*]const u64 = @ptrFromInt(@intFromPtr(p orelse return 0) - 16);
    return h[0] - (@intFromPtr(p) - h[1]);
}
export fn realloc(p: ?*anyopaque, n: usize) ?*anyopaque {
    const old = malloc_size(p);
    if (p != null and n <= old) return p;
    const q = malloc(n) orelse return null;
    if (p) |src| {
        _ = memcpy(@ptrCast(q), @ptrCast(src), old);
        free(src);
    }
    return q;
}

export fn memcpy(dst: [*]u8, src: [*]const u8, n: usize) [*]u8 {
    asm volatile (
        \\ mov x9, %[d]
        \\ mov x10, %[s]
        \\ mov x11, %[n]
        \\ 1: cmp x11, #16
        \\ b.lo 2f
        \\ ldp x12, x13, [x10], #16
        \\ stp x12, x13, [x9], #16
        \\ sub x11, x11, #16
        \\ b 1b
        \\ 2: cbz x11, 3f
        \\ ldrb w12, [x10], #1
        \\ strb w12, [x9], #1
        \\ sub x11, x11, #1
        \\ b 2b
        \\ 3:
        :
        : [d] "r" (dst),
          [s] "r" (src),
          [n] "r" (n),
        : "x9", "x10", "x11", "x12", "x13", "memory", "cc"
    );
    return dst;
}
export fn memmove(dst: [*]u8, src: [*]const u8, n: usize) [*]u8 {
    if (@intFromPtr(dst) <= @intFromPtr(src) or @intFromPtr(dst) >= @intFromPtr(src) + n) return memcpy(dst, src, n);
    asm volatile (
        \\ add x9, %[d], %[n]
        \\ add x10, %[s], %[n]
        \\ mov x11, %[n]
        \\ 1: cbz x11, 2f
        \\ ldrb w12, [x10, #-1]!
        \\ strb w12, [x9, #-1]!
        \\ sub x11, x11, #1
        \\ b 1b
        \\ 2:
        :
        : [d] "r" (dst),
          [s] "r" (src),
          [n] "r" (n),
        : "x9", "x10", "x11", "x12", "memory", "cc"
    );
    return dst;
}
export fn memset(dst: [*]u8, c: c_int, n: usize) [*]u8 {
    asm volatile (
        \\ mov x9, %[d]
        \\ mov x11, %[n]
        \\ 1: cbz x11, 2f
        \\ strb %[c:w], [x9], #1
        \\ sub x11, x11, #1
        \\ b 1b
        \\ 2:
        :
        : [d] "r" (dst),
          [c] "r" (c),
          [n] "r" (n),
        : "x9", "x11", "memory", "cc"
    );
    return dst;
}
// bzero has its own loop: LLVM turns a memset of zero into a call to bzero.
export fn bzero(dst: [*]u8, n: usize) void {
    asm volatile (
        \\ mov x9, %[d]
        \\ mov x11, %[n]
        \\ 1: cbz x11, 2f
        \\ strb wzr, [x9], #1
        \\ sub x11, x11, #1
        \\ b 1b
        \\ 2:
        :
        : [d] "r" (dst),
          [n] "r" (n),
        : "x9", "x11", "memory", "cc"
    );
}
export fn memcmp(a: [*]const u8, b: [*]const u8, n: usize) c_int {
    var i: usize = 0;
    while (i < n) : (i += 1) {
        if (a[i] != b[i]) return @as(c_int, a[i]) - @as(c_int, b[i]);
    }
    return 0;
}
export fn strlen(s: [*:0]const u8) usize {
    var n: usize = 0;
    while (s[n] != 0) n += 1;
    return n;
}

// ---- Mach ------------------------------------------------------------------

export fn mach_task_self() u32 {
    return g_task;
}
export fn mach_thread_self() u32 {
    return @intCast(trap(T_thread_self, 0, 0, 0, 0, 0, 0, 0));
}
export fn mach_reply_port() u32 {
    return @intCast(trap(T_mach_reply_port, 0, 0, 0, 0, 0, 0, 0));
}
export fn mach_msg(msg: *anyopaque, option: c_int, send_size: u32, rcv_size: u32, rcv_name: u32, timeout: u32, notify: u32) c_int {
    return @intCast(trap(T_mach_msg, @intFromPtr(msg), u(option), send_size, rcv_size, rcv_name, timeout, notify));
}
export fn mach_port_allocate(task: u32, right: u32, name: *u32) c_int {
    return @intCast(trap(T_mach_port_allocate, task, right, @intFromPtr(name), 0, 0, 0, 0));
}
export fn mach_port_deallocate(task: u32, name: u32) c_int {
    return @intCast(trap(T_mach_port_deallocate, task, name, 0, 0, 0, 0, 0));
}
export fn mach_port_mod_refs(task: u32, name: u32, right: u32, delta: i32) c_int {
    return @intCast(trap(T_mach_port_mod_refs, task, name, right, @bitCast(@as(i64, delta)), 0, 0, 0));
}
export fn mach_port_insert_right(task: u32, name: u32, poly: u32, poly_type: u32) c_int {
    return @intCast(trap(T_mach_port_insert_right, task, name, poly, poly_type, 0, 0, 0));
}
export fn mach_vm_deallocate(task: u32, addr: u64, size: u64) c_int {
    return @intCast(trap(T_mach_vm_deallocate, task, addr, size, 0, 0, 0, 0));
}
export fn vm_deallocate(task: u32, addr: u64, size: u64) c_int {
    return mach_vm_deallocate(task, addr, size);
}
export fn mach_vm_protect(task: u32, addr: u64, size: u64, set_max: c_int, prot: c_int) c_int {
    return @intCast(trap(T_mach_vm_protect, task, addr, size, u(set_max), u(prot), 0, 0));
}

// MIG: a request is a header, port descriptors when complex, NDR, then the
// arguments packed at 4-byte alignment; the reply mirrors it with a return
// code after the NDR (or alone, in a simple error reply).
const Mig = struct {
    buf: [1024]u8 align(8) = undefined,
    n: usize = 0,
    ports: u32 = 0,

    fn begin(m: *Mig, remote: u32, id: i32, nports: u32) void {
        m.ports = nports;
        m.n = 24;
        @memset(m.buf[0..64], 0);
        m.put32(0, 19 | (21 << 8) | (if (nports != 0) @as(u32, 0x80000000) else 0));
        m.put32(8, remote);
        m.put32(20, @bitCast(id));
        if (nports != 0) {
            m.put32(24, nports);
            m.n = 28;
        }
    }
    fn port(m: *Mig, name: u32, disposition: u8) void {
        m.put32(m.n, name);
        m.put32(m.n + 4, 0);
        m.put32(m.n + 8, @as(u32, disposition) << 16);
        m.n += 12;
    }
    fn ndr(m: *Mig) void {
        const v = [8]u8{ 0, 0, 0, 0, 1, 0, 0, 0 };
        @memcpy(m.buf[m.n .. m.n + 8], &v);
        m.n += 8;
    }
    fn arg32(m: *Mig, v: u32) void {
        m.put32(m.n, v);
        m.n += 4;
    }
    fn arg64(m: *Mig, v: u64) void {
        m.put32(m.n, @truncate(v));
        m.put32(m.n + 4, @truncate(v >> 32));
        m.n += 8;
    }
    fn put32(m: *Mig, off: usize, v: u32) void {
        std.mem.writeInt(u32, m.buf[off..][0..4], v, .little);
    }
    fn get32(m: *Mig, off: usize) u32 {
        return std.mem.readInt(u32, m.buf[off..][0..4], .little);
    }
    fn get64(m: *Mig, off: usize) u64 {
        return std.mem.readInt(u64, m.buf[off..][0..8], .little);
    }
    // call sends the request and receives the reply; the return is a kernel
    // return code, the reply's own when it carries one.
    fn call(m: *Mig) c_int {
        const reply: u32 = mach_reply_port();
        defer _ = mach_port_mod_refs(g_task, reply, 1, -1);
        m.put32(4, @intCast(m.n));
        m.put32(12, reply);
        const r = mach_msg(&m.buf, 3, @intCast(m.n), m.buf.len, reply, 0, 0);
        if (r != 0) return r;
        if (m.complex()) return 0;
        return @bitCast(m.get32(32));
    }
    fn complex(m: *Mig) bool {
        return m.get32(0) & 0x80000000 != 0;
    }
};

export fn task_get_special_port(task: u32, which: c_int, port_out: *u32) c_int {
    var m = Mig{};
    m.begin(task, 3409, 0);
    m.ndr();
    m.arg32(@bitCast(which));
    const r = m.call();
    if (r != 0) return r;
    if (!m.complex()) return @bitCast(m.get32(32));
    port_out.* = m.get32(28);
    return 0;
}

export fn task_set_special_port(task: u32, which: c_int, p: u32) c_int {
    var m = Mig{};
    m.begin(task, 3410, 1);
    m.port(p, 19);
    m.ndr();
    m.arg32(@bitCast(which));
    return m.call();
}

const KERN_ABORTED = 14;

fn semaphoreCreate() u32 {
    var m = Mig{};
    m.begin(g_task, 3418, 0);
    m.ndr();
    m.arg32(0); // SYNC_POLICY_FIFO
    m.arg32(0);
    if (m.call() != 0 or !m.complex()) return 0;
    return m.get32(28);
}

fn semaphoreDestroy(sem: u32) void {
    var m = Mig{};
    m.begin(g_task, 3419, 1);
    m.port(sem, 17); // MACH_MSG_TYPE_MOVE_SEND
    _ = m.call();
}

// threadCreateRunning starts a thread of this task in the given arm64 state
// (x0..x28, fp, lr, sp, pc, cpsr) and returns its port.
fn threadCreateRunning(st: *const [34]u64) ?u32 {
    var m = Mig{};
    m.begin(g_task, 3412, 0);
    m.ndr();
    m.arg32(6); // ARM_THREAD_STATE64
    m.arg32(68);
    const words: [*]const u32 = @ptrCast(st);
    var i: usize = 0;
    while (i < 68) : (i += 1) m.arg32(words[i]);
    if (m.call() != 0 or !m.complex()) return null;
    return m.get32(28);
}

export fn thread_info(t: u32, flavor: c_int, info: [*]u32, count: *c_uint) c_int {
    var m = Mig{};
    m.begin(t, 3612, 0);
    m.ndr();
    m.arg32(@bitCast(flavor));
    m.arg32(count.*);
    const r = m.call();
    if (r != 0) return r;
    const n = @min(m.get32(36), count.*);
    var i: usize = 0;
    while (i < n) : (i += 1) info[i] = m.get32(40 + 4 * i);
    count.* = n;
    return 0;
}

export fn thread_get_register_pointer_values(t: u32, sp: *usize, len: *usize, regs: [*]usize) c_int {
    var m = Mig{};
    m.begin(t, 3603, 0);
    m.ndr();
    m.arg32(6);
    m.arg32(68);
    const r = m.call();
    if (r != 0) return r;
    sp.* = m.get64(40 + 31 * 8);
    const n = @min(len.*, 31);
    var i: usize = 0;
    while (i < n) : (i += 1) regs[i] = m.get64(40 + 8 * i);
    len.* = n;
    return 0;
}

export fn task_threads(task: u32, list: *[*]u32, count: *c_uint) c_int {
    var m = Mig{};
    m.begin(task, 3402, 0);
    const r = m.call();
    if (r != 0) return r;
    if (!m.complex()) return @bitCast(m.get32(32));
    list.* = @ptrFromInt(m.get64(28));
    count.* = m.get32(28 + 16 + 8);
    return 0;
}

export fn mach_vm_region(task: u32, addr: *u64, size: *u64, flavor: c_int, info: [*]u32, count: *c_uint, obj: *u32) c_int {
    var m = Mig{};
    m.begin(task, 4816, 0);
    m.ndr();
    m.arg64(addr.*);
    m.arg32(@bitCast(flavor));
    m.arg32(count.*);
    const r = m.call();
    if (r != 0) return r;
    if (!m.complex()) return @bitCast(m.get32(32));
    obj.* = m.get32(28);
    addr.* = m.get64(48);
    size.* = m.get64(56);
    const n = @min(m.get32(64), count.*);
    var i: usize = 0;
    while (i < n) : (i += 1) info[i] = m.get32(68 + 4 * i);
    count.* = n;
    return 0;
}

export fn mach_vm_read_overwrite(task: u32, addr: u64, size: u64, data: u64, out: *u64) c_int {
    var m = Mig{};
    m.begin(task, 4808, 0);
    m.ndr();
    m.arg64(addr);
    m.arg64(size);
    m.arg64(data);
    const r = m.call();
    if (r != 0) return r;
    out.* = m.get64(36);
    return 0;
}

export fn mach_vm_remap(task: u32, dst: *u64, size: u64, mask: u64, flags: c_int, src_task: u32, src: u64, copy: c_int, cur: *c_int, max: *c_int, inherit: u32) c_int {
    var m = Mig{};
    m.begin(task, 4813, 1);
    m.port(src_task, 19);
    m.ndr();
    m.arg64(dst.*);
    m.arg64(size);
    m.arg64(mask);
    m.arg32(@bitCast(flags));
    m.arg64(src);
    m.arg32(@bitCast(copy));
    m.arg32(inherit);
    const r = m.call();
    if (r != 0) return r;
    dst.* = m.get64(36);
    cur.* = @bitCast(m.get32(44));
    max.* = @bitCast(m.get32(48));
    return 0;
}

export fn mach_vm_map(task: u32, addr: *u64, size: u64, mask: u64, flags: c_int, object: u32, offset: u64, copy: c_int, cur: c_int, max: c_int, inherit: u32) c_int {
    var m = Mig{};
    m.begin(task, 4811, 1);
    m.port(object, 19);
    m.ndr();
    m.arg64(addr.*);
    m.arg64(size);
    m.arg64(mask);
    m.arg32(@bitCast(flags));
    m.arg64(offset);
    m.arg32(@bitCast(copy));
    m.arg32(@bitCast(cur));
    m.arg32(@bitCast(max));
    m.arg32(inherit);
    const r = m.call();
    if (r != 0) return r;
    addr.* = m.get64(36);
    return 0;
}

export fn mach_make_memory_entry_64(task: u32, size: *u64, offset: u64, permission: c_int, entry: *u32, parent: u32) c_int {
    var m = Mig{};
    m.begin(task, 4817, 1);
    m.port(parent, 19);
    m.ndr();
    m.arg64(size.*);
    m.arg64(offset);
    m.arg32(@bitCast(permission));
    const r = m.call();
    if (r != 0) return r;
    if (!m.complex()) return @bitCast(m.get32(32));
    entry.* = m.get32(28);
    size.* = m.get64(48);
    return 0;
}

// ---- the launcher's x86-64 thread ------------------------------------------

var g_proxy_lock: u32 = 0;

fn proxyCall(op: u32, a: [6]u64) i64 {
    os_unfair_lock_lock(&g_proxy_lock);
    defer os_unfair_lock_unlock(&g_proxy_lock);
    const p = &g_box.proxy;
    p.op = op;
    p.a = a;
    @atomicStore(u32, &p.state, 1, .release);
    _ = sys(SYS_ulock_wake, UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, @intFromPtr(&p.state), 0, 0, 0, 0);
    while (true) {
        const s = @atomicLoad(u32, &p.state, .acquire);
        if (s == 2) break;
        _ = sys(SYS_ulock_wait, UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, @intFromPtr(&p.state), s, 0, 0, 0);
    }
    const r = p.ret;
    @atomicStore(u32, &p.state, 0, .release);
    return r;
}

// sandbox has the launcher's thread apply the Seatbelt profile (sbcache.zig),
// which needs libsandbox. The stub's own threads all run by then, so the
// threads made after it are the guest's, which the test hooks apply to.
pub fn sandbox(profile: [*:0]const u8, chan_path: [*:0]const u8) bool {
    const ok = proxyCall(PX_SANDBOX, .{ @intFromPtr(profile), @intFromPtr(chan_path), 0, 0, 0, 0 }) == 1;
    g_thread_ends = g_hooks & HOOK_THREAD_ENDS != 0;
    return ok;
}
