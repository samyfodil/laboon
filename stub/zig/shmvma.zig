// SysV attachments' mappings as Linux keeps their VMAs (shm_open,
// shm_close), for the stubs that map attachments themselves (macOS, its VM,
// Windows): each mapping of an attachment counts in shm_nattch; a partial
// munmap, a mapping over part of it or an mprotect of part splits one, which
// never merges back; mremap moves one or, with MREMAP_DONTUNMAP or no old
// size, copies it; and shmdt takes only those of the attachment that lie
// where the segment mapped from its address would have them. This is
// sandbox/shm_linux.go's model, the Linux stub's, kept in the stub's own
// memory so a fork child has its parent's. The caller holds its memory lock
// around every call, and reports each attachment's count that changed
// (next) to the supervisor once it has let the lock go.
//
// The tables are fixed: past MAXV mappings a split is not recorded (the
// count then stays lower than Linux's), and an attachment past MAXA is
// refused (room), as Linux refuses one past vm.max_map_count.

const std = @import("std");

pub const MAXV = 1024;
pub const MAXA = 256;

const PROT = 7;
const MREMAP_DONTUNMAP = 4;

pub const Vma = extern struct { lo: u64, hi: u64, off: u64, prot: u64, c: u64 };

// At is an attachment: its cookie, its segment's size in the stub's pages,
// its mappings, and how many of them the supervisor was last told of.
pub const At = extern struct { c: u64, size: u64, parts: u64, told: u64 };

pub const Table = extern struct {
    nv: u64,
    na: u64,
    v: [MAXV]Vma,
    a: [MAXA]At,
};

pub var t: Table = .{ .nv = 0, .na = 0, .v = undefined, .a = undefined };

// scratch is remap's and detach's working list, under the caller's lock
// (off the stub's small thread stacks).
var scratch: [MAXV]Vma = undefined;

// save appends the table's entries to buf (a std.ArrayList(u8)) for a fork
// child, which load takes from the front of b.
pub fn save(buf: anytype) bool {
    buf.appendSlice(std.mem.asBytes(&t.nv)) catch return false;
    buf.appendSlice(std.mem.asBytes(&t.na)) catch return false;
    buf.appendSlice(std.mem.sliceAsBytes(t.v[0..@intCast(t.nv)])) catch return false;
    buf.appendSlice(std.mem.sliceAsBytes(t.a[0..@intCast(t.na)])) catch return false;
    return true;
}

pub fn load(b: *[]const u8) bool {
    if (b.len < 16) return false;
    const nv = std.mem.readInt(u64, b.*[0..8], .little);
    const na = std.mem.readInt(u64, b.*[8..16], .little);
    if (nv > MAXV or na > MAXA) return false;
    const lv: usize = @intCast(nv * @sizeOf(Vma));
    const la: usize = @intCast(na * @sizeOf(At));
    if (b.len < 16 + lv + la) return false;
    @memcpy(std.mem.sliceAsBytes(t.v[0..@intCast(nv)]), b.*[16 .. 16 + lv]);
    @memcpy(std.mem.sliceAsBytes(t.a[0..@intCast(na)]), b.*[16 + lv .. 16 + lv + la]);
    t.nv = nv;
    t.na = na;
    b.* = b.*[16 + lv + la ..];
    return true;
}

pub fn reset() void {
    t.nv = 0;
    t.na = 0;
}

// room is whether one more attachment fits, with its mapping.
pub fn room() bool {
    return t.na < MAXA and t.nv < MAXV;
}

fn vs() []Vma {
    return t.v[0..@intCast(t.nv)];
}

// first is the index of the first mapping that ends above a.
fn first(a: u64) usize {
    var lo: usize = 0;
    var hi: usize = @intCast(t.nv);
    while (lo < hi) {
        const m = (lo + hi) / 2;
        if (t.v[m].hi > a) hi = m else lo = m + 1;
    }
    return lo;
}

fn insertAt(i: usize, v: Vma) bool {
    if (t.nv == MAXV) return false;
    var k: usize = @intCast(t.nv);
    while (k > i) : (k -= 1) t.v[k] = t.v[k - 1];
    t.v[i] = v;
    t.nv += 1;
    return true;
}

fn add(v: Vma) bool {
    var i: usize = 0;
    while (i < t.nv and t.v[i].lo < v.lo) i += 1;
    return insertAt(i, v);
}

fn del(i: usize, j: usize) void {
    const n: usize = @intCast(t.nv);
    var k = i;
    while (k + (j - i) < n) : (k += 1) t.v[k] = t.v[k + (j - i)];
    t.nv -= j - i;
}

fn at(c: u64) ?*At {
    for (t.a[0..@intCast(t.na)]) |*e| {
        if (e.c == c) return e;
    }
    return null;
}

fn open(c: u64) void {
    if (at(c)) |e| e.parts += 1;
}

fn close(c: u64) void {
    if (at(c)) |e| e.parts -= 1;
}

// attach records attachment c of a segment of size bytes, mapped at
// [lo, hi) with prot. The caller made room first.
pub fn attach(lo: u64, hi: u64, prot: u64, c: u64, size: u64) void {
    if (!room()) return;
    t.a[@intCast(t.na)] = .{ .c = c, .size = size, .parts = 1, .told = 1 };
    t.na += 1;
    _ = add(.{ .lo = lo, .hi = hi, .off = 0, .prot = prot & PROT, .c = c });
}

// split splits the mapping across a, if one is, as __split_vma does: the
// new part opens.
fn split(a: u64) void {
    const i = first(a);
    if (i == t.nv or t.v[i].lo >= a) return;
    var r = t.v[i];
    r.off += a - r.lo;
    r.lo = a;
    if (t.nv == MAXV) return;
    t.v[i].hi = a;
    _ = insertAt(i + 1, r);
    open(r.c);
}

// cut forgets the mappings in [lo, hi), unmapped or mapped over.
pub fn cut(lo: u64, hi: u64) void {
    if (t.nv == 0 or lo >= hi) return;
    split(lo);
    split(hi);
    const i = first(lo);
    var j = i;
    while (j < t.nv and t.v[j].lo < hi) : (j += 1) close(t.v[j].c);
    del(i, j);
}

// protect records the mappings in [lo, hi) protected with prot: one whose
// protection changes splits at the range's ends, as in mprotect_fixup.
pub fn protect(lo: u64, hi: u64, prot_in: u64) void {
    if (t.nv == 0 or lo >= hi) return;
    const prot = prot_in & PROT;
    for ([2]u64{ lo, hi }) |a| {
        const i = first(a);
        if (i < t.nv and t.v[i].lo < a and t.v[i].prot != prot) split(a);
    }
    var i = first(lo);
    while (i < t.nv and t.v[i].lo < hi) : (i += 1) t.v[i].prot = prot;
}

fn up(x: u64, page: u64) u64 {
    return (x + page - 1) & ~(page - 1);
}

// remap carries the mappings through an mremap of [old, old+old_len) that
// made [r, r+new_len), as Linux's does a VMA: shrunk or grown in place, or
// moved, a moved part opening at its new place before it closes at its old
// one, or copied (MREMAP_DONTUNMAP, or no old size), replacing what was at
// the new place.
pub fn remap(old: u64, old_len_in: u64, new_len_in: u64, flags: u64, r: u64, page: u64) void {
    if (t.nv == 0) return;
    var old_len = up(old_len_in, page);
    const new_len = up(new_len_in, page);
    if (r == old and old_len != 0) {
        if (new_len < old_len) {
            cut(old + new_len, old + old_len);
        } else if (new_len > old_len) {
            const i = first(old + old_len - 1);
            if (i < t.nv and t.v[i].lo <= old and t.v[i].hi == old + old_len) t.v[i].hi = old + new_len;
        }
        return;
    }
    cut(r, r + new_len);
    if (old_len == 0) {
        const i = first(old);
        if (i < t.nv and t.v[i].lo <= old) {
            const v = t.v[i];
            if (add(.{ .lo = r, .hi = r + new_len, .off = v.off + (old - v.lo), .prot = v.prot, .c = v.c })) open(v.c);
        }
        return;
    }
    const keep = flags & MREMAP_DONTUNMAP != 0;
    if (!keep) {
        if (new_len < old_len) {
            cut(old + new_len, old + old_len);
            old_len = new_len;
        }
        split(old);
        split(old + old_len);
    }
    const moved = &scratch;
    var nm: usize = 0;
    const i = first(old);
    var j = i;
    while (j < t.nv and t.v[j].lo < old + old_len) : (j += 1) {
        var v = t.v[j];
        if (v.lo < old) {
            v.off += old - v.lo;
            v.lo = old;
        }
        v.hi = @min(v.hi, old + old_len);
        moved[nm] = v;
        nm += 1;
    }
    if (!keep) del(i, j);
    for (moved[0..nm], 0..) |mv, k| {
        var v = mv;
        v.lo = v.lo - old + r;
        v.hi = v.hi - old + r;
        if (k == nm - 1 and v.hi == r + old_len) v.hi = r + @max(new_len, old_len);
        if (add(v)) open(v.c);
        if (!keep) close(v.c);
    }
}

// detach is shmdt's choice of what to unmap for addr: the first mapping at
// or above addr that lies where the segment mapped from addr would have it,
// and the same attachment's others that do and end within the segment's
// size of addr. It returns their ranges (lo, hi), null if there is none;
// they stay good until the next call.
pub fn detach(addr: u64) ?[]const Vma {
    var i: usize = 0;
    while (i < t.nv and !(t.v[i].lo >= addr and t.v[i].lo -% addr == t.v[i].off)) i += 1;
    if (i == t.nv) return null;
    const c = t.v[i].c;
    const e = at(c) orelse return null;
    const end = addr + e.size;
    var n: usize = 0;
    for (vs()[i..], 0..) |v, k| {
        if (k > 0 and v.hi > end) break;
        if (v.c != c or v.lo -% addr != v.off) continue;
        scratch[n] = v;
        n += 1;
    }
    return scratch[0..n];
}

// next is an attachment whose count of mappings changed since the
// supervisor last heard, with that count, now told; one with none left is
// forgotten.
pub fn next() ?[2]u64 {
    var i: usize = 0;
    while (i < t.na) : (i += 1) {
        const e = t.a[i];
        if (e.parts == e.told) continue;
        t.a[i].told = e.parts;
        if (e.parts == 0) {
            t.a[i] = t.a[@intCast(t.na - 1)];
            t.na -= 1;
        }
        return .{ e.c, e.parts };
    }
    return null;
}
