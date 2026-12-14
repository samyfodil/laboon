// The VMA flags Linux keeps on a mapping that change without a new mapping,
// for the stubs that own the guest's address space (macOS, its VM, Windows):
// mlock's VM_LOCKED and VM_LOCKONFAULT and the madvise advice's VM_DONTCOPY,
// VM_WIPEONFORK, VM_DONTDUMP, VM_HUGEPAGE, VM_NOHUGEPAGE, VM_MERGEABLE,
// VM_SEQ_READ and VM_RAND_READ (mm/mlock.c, mm/madvise.c), and NOACCOUNT, the
// inverse of VM_ACCOUNT: a mapping the guest has not been able to write since
// it was made, which the memory cap does not count (accountable_mapping,
// mprotect_fixup). They are kept as
// sorted runs of the address space with any flag set, beside the stub's own
// record of the mappings, which /proc/<pid>/maps splits where the flags
// change, as Linux splits a VMA, and joins where they agree again, as it
// merges. A new mapping takes only mlockall(MCL_FUTURE)'s flags (def) and its
// own, an unmapped range loses its flags, mremap carries them, and a fork
// child keeps them but the locks and the MADV_DONTFORK ranges. This is
// sandbox/vmlock_linux.go's model, the Linux supervisor's, kept in the
// stub's memory so a fork child has its parent's. The caller holds its memory
// lock around every call.
//
// The table is fixed: a change that would take it past MAXR runs fails as
// Linux fails one past vm.max_map_count (ENOMEM), and an unmap that would
// split a run then drops the run's upper part.

const std = @import("std");

// The flags, as a MapEnt's attr carries them from bit 16 (sandbox vmf*).
pub const LOCKED: u64 = 1;
pub const ONFAULT: u64 = 2;
pub const DONTCOPY: u64 = 4;
pub const WIPE: u64 = 8;
pub const DONTDUMP: u64 = 16;
pub const HUGE: u64 = 32;
pub const NOHUGE: u64 = 64;
pub const MERGE: u64 = 128;
pub const SEQ: u64 = 256;
pub const RAND: u64 = 512;
pub const NOACCOUNT: u64 = 1024;
pub const LOCKS: u64 = LOCKED | ONFAULT;
pub const SHIFT = 16;

pub const MAXR = 4096;

pub const Run = extern struct { lo: u64, hi: u64, f: u64 };

pub const Table = extern struct { n: u64, def: u64, r: [MAXR]Run };

pub var t: Table = .{ .n = 0, .def = 0, .r = undefined };

var scratch: [MAXR]Run = undefined;

// A mapping of the stub's record, as its maps listing gives it: a MapEnt's
// fields (stub/macos/mem.zig, stub/windows/mem.zig, stub/macos/vmm.zig).
pub const Ent = extern struct { lo: u64, hi: u64, off: u64, aux: u64, attr: u64 };

// The kinds a MapEnt's attr carries in bits 8-15 that matter here.
const K_FILE: u64 = 2;
const K_SHM: u64 = 3;
const K_MAIN: u64 = 5;
const K_INTERP: u64 = 6;
const K_VDSO: u64 = 8;

fn kind(e: Ent) u64 {
    return e.attr >> 8 & 0xff;
}

fn shared(e: Ent) bool {
    return e.attr & 8 != 0 or kind(e) == K_SHM;
}

fn filed(e: Ent) bool {
    const k = kind(e);
    return k == K_FILE or k == K_SHM or k == K_MAIN or k == K_INTERP;
}

pub fn reset() void {
    t.n = 0;
    t.def = 0;
}

pub fn save(buf: anytype) bool {
    buf.appendSlice(std.mem.asBytes(&t.n)) catch return false;
    buf.appendSlice(std.mem.asBytes(&t.def)) catch return false;
    buf.appendSlice(std.mem.sliceAsBytes(t.r[0..@intCast(t.n)])) catch return false;
    return true;
}

pub fn load(b: *[]const u8) bool {
    if (b.len < 16) return false;
    const n = std.mem.readInt(u64, b.*[0..8], .little);
    const def = std.mem.readInt(u64, b.*[8..16], .little);
    if (n > MAXR) return false;
    const l: usize = @intCast(n * @sizeOf(Run));
    if (b.len < 16 + l) return false;
    @memcpy(std.mem.sliceAsBytes(t.r[0..@intCast(n)]), b.*[16 .. 16 + l]);
    t.n = n;
    t.def = def;
    b.* = b.*[16 + l ..];
    return true;
}

// first is the index of the first run that ends above a.
fn first(a: u64) usize {
    var lo: usize = 0;
    var hi: usize = @intCast(t.n);
    while (lo < hi) {
        const m = (lo + hi) / 2;
        if (t.r[m].hi > a) hi = m else lo = m + 1;
    }
    return lo;
}

// at is the flags at address a.
pub fn at(a: u64) u64 {
    const i = first(a);
    return if (i < t.n and t.r[i].lo <= a) t.r[i].f else 0;
}

// edge is where the flags next change after a, at most hi.
pub fn edge(a: u64, hi: u64) u64 {
    const i = first(a);
    if (i == t.n) return hi;
    return @min(hi, if (t.r[i].lo <= a) t.r[i].hi else t.r[i].lo);
}

// put replaces runs [i, j) with s (a prefix of scratch), joining s's ends
// to the runs beside them when their flags agree. The caller checked there
// is room.
fn put(i_in: usize, j_in: usize, s: []Run) void {
    var i = i_in;
    var j = j_in;
    const n: usize = @intCast(t.n);
    if (s.len > 0 and i > 0 and t.r[i - 1].hi == s[0].lo and t.r[i - 1].f == s[0].f) {
        s[0].lo = t.r[i - 1].lo;
        i -= 1;
    }
    if (s.len > 0 and j < n and t.r[j].lo == s[s.len - 1].hi and t.r[j].f == s[s.len - 1].f) {
        s[s.len - 1].hi = t.r[j].hi;
        j += 1;
    }
    const tail = n - j;
    if (i + s.len > j) {
        std.mem.copyBackwards(Run, t.r[i + s.len .. i + s.len + tail], t.r[j .. j + tail]);
    } else {
        std.mem.copyForwards(Run, t.r[i + s.len .. i + s.len + tail], t.r[j .. j + tail]);
    }
    @memcpy(t.r[i .. i + s.len], s);
    t.n = i + s.len + tail;
}

// set gives [lo, hi) the flags (f &^ clear) | add, false (and no change)
// when the table has no room.
pub fn set(lo: u64, hi: u64, clear: u64, add: u64) bool {
    if (lo >= hi) return true;
    const i = first(lo);
    var j = i;
    var n: usize = 0;
    // The runs the range touches, and what is left of them outside it.
    var a = lo;
    if (i < t.n and t.r[i].lo < lo) {
        scratch[0] = .{ .lo = t.r[i].lo, .hi = lo, .f = t.r[i].f };
        n = 1;
    }
    while (a < hi) {
        var end = hi;
        var f: u64 = 0;
        if (j < t.n and t.r[j].lo <= a) {
            end = @min(t.r[j].hi, hi);
            f = t.r[j].f;
        } else if (j < t.n) end = @min(t.r[j].lo, hi);
        const nf = (f & ~clear) | add;
        if (nf != 0) {
            if (n > 0 and scratch[n - 1].hi == a and scratch[n - 1].f == nf) {
                scratch[n - 1].hi = end;
            } else {
                if (n == MAXR) return false;
                scratch[n] = .{ .lo = a, .hi = end, .f = nf };
                n += 1;
            }
        }
        a = end;
        if (j < t.n and t.r[j].hi <= a) j += 1;
    }
    if (j < t.n and t.r[j].lo < hi) {
        const r = Run{ .lo = hi, .hi = t.r[j].hi, .f = t.r[j].f };
        if (n > 0 and scratch[n - 1].hi == hi and scratch[n - 1].f == r.f) {
            scratch[n - 1].hi = r.hi;
        } else {
            if (n == MAXR) return false;
            scratch[n] = r;
            n += 1;
        }
        j += 1;
    }
    if (@as(usize, @intCast(t.n)) - (j - i) + n > MAXR) return false;
    put(i, j, scratch[0..n]);
    return true;
}

// cut forgets the flags of [lo, hi), unmapped or mapped over.
pub fn cut(lo: u64, hi: u64) void {
    if (set(lo, hi, ~@as(u64, 0), 0)) return;
    // No room to split a run across both ends: drop its upper part.
    const i = first(lo);
    if (i < t.n and t.r[i].lo < lo) t.r[i].hi = lo;
    _ = set(lo, hi, ~@as(u64, 0), 0);
}

// mapped gives the new mapping [lo, hi) mlockall(MCL_FUTURE)'s flags and f.
pub fn mapped(lo: u64, hi: u64, f: u64) bool {
    cut(lo, hi);
    return set(lo, hi, 0, f | t.def);
}

// locked is the bytes of [lo, hi) mapped locked.
pub fn locked(lo: u64, hi: u64) u64 {
    return bytes(lo, hi, LOCKED);
}

// unaccounted is the bytes of [lo, hi) the memory cap does not count.
pub fn unaccounted(lo: u64, hi: u64) u64 {
    return bytes(lo, hi, NOACCOUNT);
}

fn bytes(lo: u64, hi: u64, f: u64) u64 {
    var n: u64 = 0;
    var i = first(lo);
    while (i < t.n and t.r[i].lo < hi) : (i += 1) {
        if (t.r[i].f & f != 0) n += @min(t.r[i].hi, hi) - @max(t.r[i].lo, lo);
    }
    return n;
}

fn up(x: u64, page: u64) u64 {
    return (x +% page -% 1) & ~(page - 1);
}

// remap carries the flags through an mremap of [old, old+old_len) that made
// [r, r+new_len), as move_vma does: shrunk or grown in place, the new part
// as the rest; moved, or copied (no old size, or MREMAP_DONTUNMAP, which
// takes the lock off the old place).
pub fn remap(old: u64, old_len_in: u64, new_len_in: u64, flags: u64, r: u64, page: u64) void {
    const old_len = up(old_len_in, page);
    const new_len = up(new_len_in, page);
    const f = at(old);
    if (r == old and old_len != 0) {
        if (new_len < old_len) cut(old + new_len, old + old_len) else _ = set(old + old_len, old + new_len, ~@as(u64, 0), at(old + old_len - 1));
        return;
    }
    if (old_len != 0 and flags & 4 == 0) cut(old, old + old_len);
    if (flags & 4 != 0) _ = set(old, old + old_len, LOCKS, 0);
    cut(r, r + new_len);
    _ = set(r, r + new_len, 0, f);
}

// compact takes flags drop off every run and the runs with any of gone
// out, joining what comes to agree.
fn compact(drop: u64, gone: u64) void {
    var w: usize = 0;
    for (t.r[0..@intCast(t.n)]) |run| {
        var r = run;
        if (r.f & gone != 0) continue;
        r.f &= ~drop;
        if (r.f == 0) continue;
        if (w > 0 and t.r[w - 1].hi == r.lo and t.r[w - 1].f == r.f) {
            t.r[w - 1].hi = r.hi;
        } else {
            t.r[w] = r;
            w += 1;
        }
    }
    t.n = w;
}

// forked is a fork child's table from its parent's: no lock, no MADV_DONTFORK
// range, and no mlockall(MCL_FUTURE) (dup_mmap, mm_init).
pub fn forked() void {
    compact(LOCKS, DONTCOPY);
    t.def = 0;
}

// Linux's errnos, negated as a syscall returns them.
const ENOMEM: i64 = -12;
const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const EAGAIN: i64 = -11;

// advise applies madvise advice that changes a mapping's flags to [lo, hi),
// whose mappings es lists in address order, as madvise_walk_vmas: each
// mapped part in turn, ENOMEM after them all when the range had a hole, or
// the first mapping that refuses the advice's errno, those before it
// changed. It is null for any other advice.
pub fn advise(es: []const Ent, lo: u64, hi: u64, advice: u64) ?i64 {
    var clear: u64 = 0;
    var add: u64 = 0;
    switch (advice) {
        0 => clear = SEQ | RAND, // NORMAL
        1 => { // RANDOM
            clear = SEQ;
            add = RAND;
        },
        2 => { // SEQUENTIAL
            clear = RAND;
            add = SEQ;
        },
        10 => add = DONTCOPY,
        11 => clear = DONTCOPY,
        12 => add = MERGE,
        13 => clear = MERGE,
        14 => { // HUGEPAGE
            clear = NOHUGE;
            add = HUGE;
        },
        15 => {
            clear = HUGE;
            add = NOHUGE;
        },
        16 => add = DONTDUMP,
        17 => clear = DONTDUMP,
        18 => add = WIPE,
        19 => clear = WIPE,
        else => return null,
    }
    var hole = false;
    var a = lo;
    for (es) |e| {
        if (e.hi <= a) continue;
        if (e.lo >= hi) break;
        if (e.lo > a) hole = true;
        const s = @max(e.lo, a);
        const end = @min(e.hi, hi);
        // WIPEONFORK takes only private anonymous memory; DODUMP no special
        // mapping; KSM no shared one, which it passes over.
        if (advice == 18 and (filed(e) or shared(e))) return EINVAL;
        if (advice == 17 and kind(e) == K_VDSO) return EINVAL;
        if (!(advice == 12 and (shared(e) or kind(e) == K_VDSO))) {
            if (!set(s, end, clear, add)) return ENOMEM;
        }
        a = end;
    }
    if (a < hi) hole = true;
    return if (hole) ENOMEM else 0;
}

// lockRange gives [lo, lo+len) the lock flags f, as apply_vma_lock_flags:
// ENOMEM from a start not mapped and at the first hole, the mappings before
// it changed. The vDSO takes no lock (VM_SPECIAL).
pub fn lockRange(es: []const Ent, lo: u64, len: u64, f: u64) i64 {
    const hi = lo +% len;
    if (hi < lo) return EINVAL;
    var a = lo;
    for (es) |e| {
        if (e.hi <= a) continue;
        if (a >= hi) break;
        if (e.lo > a) return ENOMEM;
        const end = @min(e.hi, hi);
        if (kind(e) != K_VDSO and !set(a, end, LOCKS, f)) return ENOMEM;
        a = end;
    }
    return if (a < hi) ENOMEM else 0;
}

// A limit is what the supervisor says the caller may lock (lcMemlock): its
// RLIMIT_MEMLOCK in bytes, UNLIMITED with CAP_IPC_LOCK (or no limit), and
// EPERM with neither (can_do_mlock).
pub const UNLIMITED: i64 = std.math.maxInt(i64);
const NOLIMIT: u64 = std.math.maxInt(u64);

// mlock is do_mlock for [start, start+len) with lock flags f, under limit
// (lcMemlock's answer) in pages of page bytes.
pub fn mlock(es: []const Ent, start: u64, len: u64, f: u64, limit: i64, page: u64) i64 {
    if (limit < 0) return limit;
    const lo = start & ~(page - 1);
    const n = up(len +% (start & (page - 1)), page);
    const lim: u64 = @bitCast(limit);
    if (limit != UNLIMITED) {
        var pages = n / page + locked(0, NOLIMIT) / page;
        if (pages > lim / page) pages -= locked(lo, lo +% n) / page;
        if (pages > lim / page) return ENOMEM;
    }
    return lockRange(es, lo, n, f);
}

// munlock is munlock's lockRange.
pub fn munlock(es: []const Ent, start: u64, len: u64, page: u64) i64 {
    const lo = start & ~(page - 1);
    return lockRange(es, lo, up(len +% (start & (page - 1)), page), 0);
}

// mlockall applies mlockall(flags) to the mappings es lists, all of them;
// MCL_CURRENT asks for them all to fit limit.
pub fn mlockall(es: []const Ent, flags: u64, limit: i64, page: u64) i64 {
    if (flags == 0 or flags & ~@as(u64, 7) != 0 or flags == 4) return EINVAL;
    if (limit < 0) return limit;
    const lim: u64 = @bitCast(limit);
    if (flags & 1 != 0 and limit != UNLIMITED) {
        var total: u64 = 0;
        for (es) |e| total += e.hi - e.lo;
        if (total / page > lim / page) return ENOMEM;
    }
    const f: u64 = LOCKED | (if (flags & 4 != 0) ONFAULT else 0);
    t.def = if (flags & 2 != 0) f else 0;
    if (flags & 1 != 0) {
        for (es) |e| {
            if (kind(e) != K_VDSO and !set(e.lo, e.hi, LOCKS, f)) return ENOMEM;
        }
    }
    return 0;
}

pub fn munlockall() void {
    t.def = 0;
    compact(LOCKS, 0);
}

// mapLock is the lock flags a new mapping of n bytes takes, with MAP_LOCKED
// (explicit) or mlockall(MCL_FUTURE)'s, as do_mmap checks them against
// limit: EPERM for MAP_LOCKED where nothing may be locked, EAGAIN past it
// (mlock_future_ok). needLimit tells the caller whether to ask for limit.
pub fn needLimit(explicit: bool) bool {
    return explicit or t.def & LOCKED != 0;
}

pub fn mapLock(explicit: bool, n: u64, limit: i64, page: u64) i64 {
    const f = t.def | (if (explicit) LOCKED else 0);
    if (f & LOCKED == 0) return @intCast(f);
    if (limit < 0) return if (explicit) EPERM else EAGAIN;
    if (!fits(n, limit, page)) return EAGAIN;
    return @intCast(f);
}

// fits is mlock_future_ok: whether n more locked bytes stay within limit.
pub fn fits(n: u64, limit: i64, page: u64) bool {
    if (limit < 0) return false;
    const lim: u64 = @bitCast(limit);
    if (limit == UNLIMITED) return true;
    return up(n, page) / page + locked(0, NOLIMIT) / page <= lim / page;
}

// Ent with flags is e as the maps listing gives it with its run's flags.
pub fn flagged(e: Ent, f: u64) Ent {
    var r = e;
    r.attr = (e.attr & 0xffff) | f << SHIFT;
    return r;
}
