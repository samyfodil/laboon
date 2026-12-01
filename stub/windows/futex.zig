// futex.zig — the Linux futex, served in the Windows stub. Every guest thread
// of one process shares this address space, so a futex word is an ordinary
// in-process address (M3 is single-process; shared cross-process futexes come
// with fork in M4). Each waiter parks in an alertable wait on its own auto-reset
// event (sig.park), so a signal APC can break it; a waker sets the events of the
// threads parked on the address (sig.futexWake). WaitOnAddress is not used: a
// cross-process APC cannot break it (probes §6). A waiter keeps its bitset,
// and a requeue moves waiters to the second word without waking them.

const std = @import("std");
const sig = @import("sig.zig");
const stub = @import("stub.zig");

// LC_FUTEX hands a futex call on shared memory to the supervisor, which keys
// its waiters by the view's section and offset across processes. It takes the
// call's arguments, and the scratch holds the key and offset of uaddr, then of
// uaddr2 (key 0 when uaddr2 is not shared memory).
const LC_FUTEX: u64 = 0x4c430026;

const EAGAIN: i64 = 11;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;
const ETIMEDOUT: i64 = 110;
const ERESTARTSYS: i64 = 512;

const FUTEX_WAIT = 0;
const FUTEX_WAKE = 1;
const FUTEX_REQUEUE = 3;
const FUTEX_CMP_REQUEUE = 4;
const FUTEX_WAKE_OP = 5;
const FUTEX_WAIT_BITSET = 9;
const FUTEX_WAKE_BITSET = 10;
const FUTEX_PRIVATE_FLAG = 128;
const FUTEX_CLOCK_REALTIME = 256;
const FUTEX_BITSET_ANY: u32 = 0xffffffff;

fn neg(e: i64) u64 {
    return @bitCast(-e);
}

fn word(addr: u64) *u32 {
    return @ptrFromInt(addr);
}

// wait blocks while *addr == val. timeout is a guest timespec: relative for
// FUTEX_WAIT, an absolute deadline on the op's clock for FUTEX_WAIT_BITSET. A
// signal with a handler ends the wait with ERESTARTSYS; one without is acted on
// and the wait goes on to the same deadline.
fn wait(addr: u64, val: u32, timeout: u64, absolute: bool, mask: u32) u64 {
    if (addr & 3 != 0) return neg(EINVAL);
    _ = stub.mem.lazyTouch(addr, false);
    if ((stub.arch.guestLoad32(addr) orelse return neg(EFAULT)) != val) return neg(EAGAIN);
    var deadline: i64 = 0;
    if (timeout != 0) {
        const ts = sig.get([2]i64, timeout) orelse return neg(EFAULT);
        var ns = ts[0] *| std.time.ns_per_s +| ts[1];
        if (absolute) ns -|= sig.nowNs();
        if (ns <= 0) return neg(ETIMEDOUT);
        deadline = sig.nowNs() +| ns;
    }
    sig.beginFutexWait(addr, mask);
    defer sig.endFutexWait();
    while (true) {
        const key = sig.futexKey();
        if (key == 0) return 0; // a wake took this thread off the queue
        if (sig.interrupted() and sig.settle()) return neg(ERESTARTSYS);
        // A word unmapped meanwhile reads as unchanged: the waiter stays
        // queued, as Linux's does, until a wake or the deadline. One requeued
        // waits for a wake of its new word.
        if (key == addr and (stub.arch.guestLoad32(addr) orelse val) != val) return 0;
        if (deadline != 0 and sig.nowNs() >= deadline) return neg(ETIMEDOUT);
        sig.park(deadline);
    }
}

// wakeOp implements FUTEX_WAKE_OP: apply the encoded op to *uaddr2, wake n on
// uaddr, and wake n2 on uaddr2 if the old *uaddr2 passes the compare.
fn wakeOp(uaddr: u64, n: u32, n2: u32, uaddr2: u64, enc: u32, shared: bool) u64 {
    const op = (enc >> 28) & 7;
    const cmp = (enc >> 24) & 15;
    var oparg: u32 = (enc >> 12) & 0xfff;
    const cmparg: i32 = @intCast(enc & 0xfff);
    if ((enc >> 31) != 0) oparg = @as(u32, 1) << @intCast(oparg & 31);
    if (uaddr2 & 3 != 0) return neg(EINVAL);
    _ = stub.mem.lazyTouch(uaddr2, true);
    if (stub.arch.guestLoad32(uaddr2) == null) return neg(EFAULT);
    const p = word(uaddr2);
    var old = @atomicLoad(u32, p, .seq_cst);
    while (true) {
        const new = switch (op) {
            0 => oparg,
            1 => old +% oparg,
            2 => old | oparg,
            3 => old & ~oparg,
            4 => old ^ oparg,
            else => return neg(ENOSYS),
        };
        old = @cmpxchgWeak(u32, p, old, new, .seq_cst, .seq_cst) orelse break;
    }
    var woke = wakeAny(uaddr, wakeCount(n), shared);
    const o: i32 = @bitCast(old);
    const hit = switch (cmp) {
        0 => o == cmparg,
        1 => o != cmparg,
        2 => o < cmparg,
        3 => o <= cmparg,
        4 => o > cmparg,
        5 => o >= cmparg,
        else => return neg(ENOSYS),
    };
    if (hit) woke += wakeAny(uaddr2, wakeCount(n2), shared);
    return woke;
}

// wakeAny wakes up to n waiters on addr, the supervisor's for a shared call
// on shared memory.
fn wakeAny(addr: u64, n: u32, shared: bool) u64 {
    const k = (if (shared) stub.mem.sharedKey(addr) else null) orelse return sig.futexWake(addr, n, FUTEX_BITSET_ANY);
    const r = toSupervisor(.{ addr, FUTEX_WAKE, n, 0, 0, 0 }, k, null);
    return if (@as(i64, @bitCast(r)) < 0) 0 else r;
}

fn toSupervisor(a: [6]u64, k: [2]u64, k2: ?[2]u64) u64 {
    const sc: [*]u64 = @ptrFromInt(@intFromPtr(stub.slot()) + stub.SCRATCH_OFF);
    sc[0] = k[0];
    sc[1] = k[1];
    sc[2] = if (k2) |x| x[0] else 0;
    sc[3] = if (k2) |x| x[1] else 0;
    return stub.request(LC_FUTEX, a);
}

// wakeCount is how many a wake of n takes at most: Linux's wake takes one
// before it compares, so 0 or a negative count takes one.
fn wakeCount(n: u32) u32 {
    return if (@as(i32, @bitCast(n)) < 1) 1 else n;
}

fn requeue(uaddr: u64, n: u32, m: u32, uaddr2: u64) u64 {
    if (@as(i32, @bitCast(n)) < 0 or @as(i32, @bitCast(m)) < 0 or uaddr2 & 3 != 0) return neg(EINVAL);
    if (uaddr2 == 0) return neg(EFAULT);
    return sig.futexRequeue(uaddr, n, uaddr2, m);
}

// handle serves futex(uaddr, op, val, timeout|val2, uaddr2, val3).
pub fn handle(a: [6]u64) u64 {
    const uaddr = a[0];
    const op: u32 = @truncate(a[1]);
    const val: u32 = @truncate(a[2]);
    const val2: u32 = @truncate(a[3]);
    const bits: u32 = @truncate(a[5]);
    const shared = op & FUTEX_PRIVATE_FLAG == 0;
    const cmd = op & ~@as(u32, FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    if (shared and cmd != FUTEX_WAKE_OP) {
        if (stub.mem.sharedKey(uaddr)) |k| {
            const two = cmd == FUTEX_REQUEUE or cmd == FUTEX_CMP_REQUEUE;
            return toSupervisor(a, k, if (two) stub.mem.sharedKey(a[4]) else null);
        }
    }
    return switch (cmd) {
        FUTEX_WAIT => wait(uaddr, val, a[3], false, FUTEX_BITSET_ANY),
        FUTEX_WAIT_BITSET => if (bits == 0) neg(EINVAL) else wait(uaddr, val, a[3], true, bits),
        FUTEX_WAKE => sig.futexWake(uaddr, wakeCount(val), FUTEX_BITSET_ANY),
        FUTEX_WAKE_BITSET => if (bits == 0) neg(EINVAL) else sig.futexWake(uaddr, wakeCount(val), bits),
        FUTEX_REQUEUE => requeue(uaddr, val, val2, a[4]),
        FUTEX_CMP_REQUEUE => if ((stub.arch.guestLoad32(uaddr) orelse return neg(EFAULT)) != bits)
            neg(EAGAIN)
        else
            requeue(uaddr, val, val2, a[4]),
        FUTEX_WAKE_OP => wakeOp(uaddr, val, val2, a[4], @truncate(a[5]), shared),
        else => neg(ENOSYS),
    };
}
