// rlaunch.zig — the x86-64 launcher of the Rosetta-hosted runtime.
//
// An arm64 process always has a 4 GiB __PAGEZERO, so a non-PIE arm64 guest
// linked low cannot be mapped in the native stub. This x86-64 process, patched
// like the x86-64 stub (sandbox patchStub: a small __PAGEZERO and a reserve
// over the rest of the low 4 GiB), runs under Rosetta, and arm64 code mapped
// with MAP_TRANSLATED_ALLOW_EXECUTE runs natively inside it. The launcher
// maps the runtime (the arm64 stub built for this, rt.zig) at its linked
// address, fills the handoff box, starts the thread that makes the runtime's
// x86-64 libSystem calls, and executes ud2. The supervisor, holding the
// task's EXC_BAD_INSTRUCTION port, then sets the thread's arm64 state to
// rt_entry; from there this process runs only arm64 code. It watches the
// lifeline first (life.zig), as a native stub does, since its start waits on
// the supervisor.

const std = @import("std");
const sbcache = @import("sbcache.zig");
const rt = @import("rtabi.zig");

const image = @embedFile("rt-arm64.img");

const MAP_TRANSLATED_ALLOW_EXECUTE: c_int = 0x20000;
const STACK: u64 = 8 << 20;

extern "c" fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) isize;
extern "c" fn mprotect(addr: *anyopaque, len: usize, prot: c_int) c_int;
extern "c" fn _exit(code: c_int) noreturn;
extern "c" fn pthread_sigmask(how: c_int, set: ?*const u32, old: ?*u32) c_int;
extern "c" fn __ulock_wait(op: u32, addr: *anyopaque, value: u64, timeout_us: u32) c_int;
extern "c" fn __ulock_wake(op: u32, addr: *anyopaque, wake_value: u64) c_int;
extern "c" fn clock_gettime_nsec_np(clock: c_int) u64;
extern "c" fn read(fd: c_int, buf: [*]u8, n: usize) isize;
extern "c" fn kill(pid: c_int, sig: c_int) c_int;
extern "c" var environ: [*:null]?[*:0]u8;

fn mapAt(addr: u64, len: u64, prot: c_int) void {
    const r = mmap(@ptrFromInt(addr), len, prot, 0x1002 | MAP_TRANSLATED_ALLOW_EXECUTE, -1, 0);
    if (r != @as(isize, @bitCast(addr))) _exit(125);
}

fn pageUp(v: u64) u64 {
    return (v + 0xfff) & ~@as(u64, 0xfff);
}

pub fn main() void {
    const w = std.Thread.spawn(.{ .stack_size = 64 << 10 }, lifeline, .{}) catch _exit(125);
    w.detach();
    const h = std.mem.bytesToValue(rt.Header, image[0..@sizeOf(rt.Header)]);
    if (h.magic != rt.MAGIC) _exit(125);
    var k: usize = 0;
    while (k < h.nseg) : (k += 1) {
        const at = @sizeOf(rt.Header) + k * @sizeOf(rt.Seg);
        const s = std.mem.bytesToValue(rt.Seg, image[at..][0..@sizeOf(rt.Seg)]);
        mapAt(s.vmaddr, pageUp(s.vmsize), 3);
        const dst: [*]u8 = @ptrFromInt(s.vmaddr);
        @memcpy(dst[0..s.filesize], image[s.off..][0..s.filesize]);
        if (mprotect(dst, pageUp(s.vmsize), @intCast(s.prot)) != 0) _exit(125);
    }

    mapAt(rt.BOX, rt.BOX_LEN + STACK, 3);
    const box: *rt.Box = @ptrFromInt(rt.BOX);
    const argv = std.os.argv;
    box.* = .{
        .magic = rt.BOX_MAGIC,
        .entry = h.entry,
        .sp = rt.BOX + rt.BOX_LEN + STACK - 64,
        .argc = argv.len,
        .argv = @intFromPtr(argv.ptr),
        .envp = @intFromPtr(environ),
        .proxy = std.mem.zeroes(rt.Proxy),
    };

    const t = std.Thread.spawn(.{ .stack_size = 1 << 20 }, proxy, .{box}) catch _exit(125);
    t.detach();
    asm volatile ("ud2");
    unreachable;
}

// lifeline exits the process and its group once the supervisor is gone,
// as life.zig does for a native stub. Signals stay off this thread, as off the
// proxy's: the runtime's handlers expect arm64 code.
fn lifeline() void {
    const all: u32 = ~@as(u32, 0);
    _ = pthread_sigmask(1, &all, null);
    var b: [1]u8 = undefined;
    while (true) {
        const r = read(4, &b, 1);
        if (r == 0) {
            _ = kill(0, 9);
            _exit(137);
        }
        if (r > 0 or std.c._errno().* != @intFromEnum(std.posix.E.INTR)) return;
    }
}

// proxy makes the runtime's calls that need the x86-64 libSystem.
fn proxy(box: *rt.Box) void {
    const all: u32 = ~@as(u32, 0);
    _ = pthread_sigmask(1, &all, null);
    const p = &box.proxy;
    while (true) {
        const s = @atomicLoad(u32, &p.state, .acquire);
        if (s != 1) {
            _ = __ulock_wait(1 | 0x01000000, &p.state, s, 0);
            continue;
        }
        p.ret = switch (p.op) {
            rt.PX_SANDBOX => @intFromBool(sbcache.apply(@ptrFromInt(p.a[0]), @ptrFromInt(p.a[1]), ".rsb")),
            rt.PX_MONO => @bitCast(clock_gettime_nsec_np(6)),
            else => -1,
        };
        @atomicStore(u32, &p.state, 2, .release);
        _ = __ulock_wake(1 | 0x01000000, &p.state, 0);
    }
}
