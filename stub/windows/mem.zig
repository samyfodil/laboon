// Guest memory, owned by the stub: mmap, munmap, mprotect, mremap, msync,
// madvise and brk are served here without a supervisor round trip, except for the file
// contents of a file mapping.
//
// The mmap areas are placeholder reservations (NtAllocateVirtualMemoryEx with
// MEM_RESERVE_PLACEHOLDER), split and replaced at 4 KiB granularity: one made
// at start, one for each mapping asked for at an address outside them that the
// host has nothing at, as Linux maps any free address it is asked for (a JVM
// tries hint after hint for its class space), and one wherever the host has
// room for a mapping none of them has room for. Every part of an
// area is a region: a free placeholder, an anonymous allocation that replaced
// one, or a section view that replaced one. Adjacent free placeholders of an
// area are coalesced before a span is carved out of them; those of two areas
// cannot be. The stub places mappings as Linux does: the first area lies
// right below the supervisor's images, under the mmap base it drew, and
// mappings go top-down below it (bottom-up from it in the legacy layout). On
// arm64 one of half a branch's reach or more leaves a free page above it,
// which no mapping fills: the stub resumes the guest by a branch from a page
// within 128 MiB of the resume pc (stubPage), and a large reservation packed
// among others (a JVM's heap and code cache) would leave the code in it out
// of every free page's reach.
//
// - Anonymous memory is committed when it is mapped, except PROT_NONE, which
//   is only reserved until mprotect gives it access.
// - A private file mapping is anonymous memory the supervisor fills from the
//   file; a shared one is a view of a section the supervisor makes for the
//   file and duplicates into this process. A non-host file's mappings, shared
//   and private, are views of its backing filled on demand (see "lazy
//   mappings" below). A view cannot be partly unmapped,
//   so a partial munmap unmaps it whole and maps the surviving pieces again.
// - A shared file mapping may run past the end of the file, as on Linux: the
//   view holds the pages the file reaches into, and the rest is an eof region,
//   reserved, where an access raises SIGBUS until the file grows to reach it
//   (eofGrow). Windows refuses to cut a file a view maps: the supervisor has
//   every process let its views of the file go first (detachFile), to map
//   them again as far as the file then reaches when they are touched.
// - An executable private file mapping is the same, except that the
//   supervisor rewrites the code it copies in and writes its trampolines and
//   %fs islands to a second region in branch range, which lives as long as
//   some part of the code does.
// - Anonymous private memory may be executable, writable and executable at
//   once, or flipped between the two by mprotect, as a JIT (V8) needs. It is
//   executable only once its syscall sites are traps, a page at a time (see
//   "code made executable at run time" below).
// - brk grows by committing pages of a reservation the supervisor made right
//   after the image (REP_START args 4 and 5).
// - A shared mapping may be executable too, as on Linux, but its traps cannot
//   go into its section, which its other views, other processes and the file
//   see. A page of one runs as a shadow ("hot", see "code in shared memory"
//   below): a view of a one-page section of its own, holding a copy of the
//   page, rewritten, while every writable view of that memory in the process
//   is frozen read-only, and in the run's other processes too, through the
//   supervisor (sandbox/codereg.go).
const std = @import("std");
const shmvma = @import("shmvma");
const vmflags = @import("vmflags");
const win = std.os.windows;
const root = @import("root");
const ool = @import("ool.zig");
const blocks = @import("blocks.zig");

const NTSTATUS = i32;
const HANDLE = usize;
const SELF = root.SELF;

extern "ntdll" fn NtAllocateVirtualMemoryEx(proc: HANDLE, base: *usize, size: *usize, typ: u32, prot: u32, params: ?*anyopaque, n: u32) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtAllocateVirtualMemory(proc: HANDLE, base: *usize, zero_bits: usize, size: *usize, typ: u32, prot: u32) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtFreeVirtualMemory(proc: HANDLE, base: *usize, size: *usize, typ: u32) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtProtectVirtualMemory(proc: HANDLE, base: *usize, size: *usize, prot: u32, old: *u32) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtMapViewOfSectionEx(sec: HANDLE, proc: HANDLE, base: *usize, off: ?*i64, size: *usize, typ: u32, prot: u32, params: ?*anyopaque, n: u32) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtUnmapViewOfSectionEx(proc: HANDLE, base: usize, flags: u32) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtClose(h: HANDLE) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtCreateEvent(h: *HANDLE, access: u32, attr: ?*anyopaque, typ: u32, initial: u8) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtSetEvent(h: HANDLE, prev: ?*i32) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtWaitForSingleObject(h: HANDLE, alertable: u8, timeout: ?*const i64) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtQueryVirtualMemory(proc: HANDLE, base: usize, class: u32, info: *MemInfo, len: usize, ret: ?*usize) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtFlushVirtualMemory(proc: HANDLE, base: *usize, size: *usize, iosb: *[2]usize) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtFlushInstructionCache(proc: HANDLE, base: usize, size: usize) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtCreateSection(sec: *HANDLE, access: u32, attrs: ?*anyopaque, size: ?*i64, prot: u32, attr: u32, file: HANDLE) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn NtQueryInformationFile(file: HANDLE, iosb: *[2]usize, info: *anyopaque, len: u32, class: u32) callconv(win.WINAPI) NTSTATUS;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_DECOMMIT: u32 = 0x4000;
const MEM_REPLACE_PLACEHOLDER: u32 = 0x4000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_RESERVE_PLACEHOLDER: u32 = 0x40000;
const MEM_PRESERVE_PLACEHOLDER: u32 = 0x2;
const MEM_COALESCE_PLACEHOLDERS: u32 = 0x1;

const PAGE: u64 = 0x1000;
const AREA_SIZE: usize = 1 << 40;
const MAXREG = 8192;

// Linux mmap/mremap/madvise bits.
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_TYPE: u64 = 0xf;
const MAP_FIXED: u64 = 0x10;
const MAP_ANON: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x100000;
const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;
const MADV_DONTNEED: u64 = 4;
const MAP_LOCKED: u64 = 0x2000;

const EAGAIN: u64 = 11;
const ENOMEM: u64 = 12;
const EACCES: u64 = 13;
const EFAULT: u64 = 14;
const ENOEXEC: u64 = 8;
const EEXIST: u64 = 17;
const EINVAL: u64 = 22;

// The supervisor's side of a file mapping (sandbox/mem_windows.go): fill
// private anonymous memory from a file, or make a section for a shared one.
pub const LC_MAP_FILL: u64 = 0x4c430020;
// -> 0, or -EACCES when the run refuses writable+executable memory.
const LC_RWX: u64 = 0x4c430030;
pub const LC_MAP_SECTION: u64 = 0x4c430021;
// Or'd into a file mapping's name in the reply: the file is on a noexec mount.
const NAME_NOEXEC: u64 = 1 << 62;
// map_noexec is whether the file the mmap being served maps is on a noexec
// mount (takeNoexec), for serve to mark the mapping with.
var map_noexec = false;
// An executable file mapping: the trampoline bytes its rewrite needs, then
// the rewritten fill (fd, off, len, addr, tramp, tramp len).
pub const LC_CODE_SIZE: u64 = 0x4c430023;
pub const LC_MAP_CODE: u64 = 0x4c430024;
// (pc) -> the length of the x86-64 instruction there | where its RIP-relative
// displacement starts << 8 (0: none); 0 when it decodes as none.
const LC_INSN: u64 = 0x4c43002c;
// Shared code across processes (sandbox/codereg_windows.go): (key, off) of a
// page of memory to hold (run as a hot page), or to have cooled where others
// run it; (key) of a file mapped shared and executable.
pub const LC_HOT: u64 = 0x4c43002f;
pub const LC_COOL: u64 = 0x4c430032;
const LC_CODEFILE: u64 = 0x4c430033;
const LC_SYNCBACKING: u64 = 0x4c430036; // (key): msync of a non-host file's MAP_SHARED mapping; write its backing back to the file
const LC_DROPBACKING: u64 = 0x4c430037; // (key): a MAP_SHARED mapping of a non-host file is unmapped; release its backing
const LC_DROPNAME: u64 = 0x4c43003a; // (name): no mapping of that file is left; let go of the file its mappings held
// SysV shmat: (shmid, shmflg) -> duplicated section handle | pages << 32; args[0] the
// futex key. LC_SHMATTACHED (shmid) -> attachment cookie; LC_SHMGONE (cookie)
// when a segment's last mapping is dropped.
const LC_SHMAT: u64 = 0x4c430003;
const LC_SHMATTACHED: u64 = 0x4c430004;
const LC_SHMGONE: u64 = 0x4c430005;

// How far a patched site may be from its trampoline: rel32 on x86-64, B on
// arm64.
const REACH: u64 = switch (@import("builtin").cpu.arch) {
    .aarch64 => (1 << 27) - PAGE,
    else => (1 << 31) - PAGE,
};

const Kind = enum(u8) { free, anon, view, eof };

const Region = struct {
    lo: u64,
    hi: u64,
    kind: Kind,
    prot: u64, // Linux PROT_* of an anon or view region
    sec: HANDLE, // a view's section, kept to map surviving pieces again
    key: u64 = 0, // a view's identity for shared futexes (the supervisor's)
    off: u64, // a view's file offset at lo
    size: u64 = 0, // a view's section size: no view of it reaches past
    code: bool = false, // rewritten file code: may be made executable
    tramp: u64 = 0, // code: the lo of its trampoline region, 0 if none
    tramp2: u64 = 0, // code: a second one, for code wider than a branch reaches
    is_tramp: bool = false,
    pinned: bool = false, // the stub's own (stubPage): the guest never unmaps or changes it
    file: bool = false, // a view of a file, not of shared anonymous memory
    name: u64 = 0, // a file mapping's id in /proc/<pid>/maps (the supervisor's), its file offset at lo in off
    shm: u64 = 0, // a SysV attachment cookie, for shmdt and exit accounting
    hot: bool = false, // a shadow of a view's page (anon, its view's fields kept): see "code in shared memory"
    vdso: bool = false, // the guest's vDSO (mapVdso)
    image: bool = false, // of a program image the supervisor placed (adoptImages): not a placeholder, never unmapped
    cow: bool = false, // image: a copy-on-write view of a saved image, which takes the write-copy protections
    written: bool = false, // code: the guest made it writable since it was rewritten, so it runs only once rewritten again
    mkind: u8 = 0, // image: what /proc/<pid>/maps lists it as (sandbox/lx_procgen.go), 0 for nothing
    fh: HANDLE = 0, // a shared file mapping's (view or eof) file, for what past its end it grows to reach, and its views to map again (detachFile)
    wmax: bool = false, // a view (or eof) the guest may make writable: its section is, and so was the descriptor it was mapped through
    lazy: u8 = 0, // LAZY_SH or LAZY_PRIV: a view (or eof) of a non-host file's backing, filled on demand (see "lazy mappings")
    dirtied: bool = false, // LAZY_PRIV: a page holds its own copy, which mapping the view again would lose
    paged: bool = false, // a lazy shared view made executable (protect): while writable, the supervisor holds its pages writable (holdPaged)
    stack: bool = false, // anon: a thread ran its code with its stack here, so its pages stay writable when they run (rewritePage)
    noexec: bool = false, // a file mapping of a file on a noexec mount: mprotect may not make it executable (Linux's VM_MAYEXEC clear)
    stk: bool = false, // anon: of the main stack, or guard pages it grows over (adoptStack)
};

var regs: [MAXREG]Region = undefined;
var nreg: usize = 0;
// The areas, sorted: each one host reservation, tiled by its regions. Every
// area but the first goes once nothing is mapped in it (sweepAreas).
const Area = struct { lo: u64, hi: u64 };
var area_tab: [MAXREG]Area = undefined;
var nareas: usize = 0;
var first_area: u64 = 0;
var brk_base: u64 = 0;
var brk_limit: u64 = 0;
var brk_cur: u64 = 0;
var legacy = false;

// Near-pools keep the stub an executable page within branch range of every
// place the guest runs code, so it can always resume the guest or land a
// run-time island there (stubPage) even where the guest's own mappings (a
// JVM's code cache and libraries) have taken every other page in a branch's
// reach. A region becomes executable only after it is placed, while there is
// still free space beside it; a pool is staked then (ensurePool) and pinned,
// so later mappings cannot crowd it out. Its pages commit as they are handed
// out. arm64 only: x86-64's branch reaches the whole guest, so it never
// starves. The surface a pool squats is the same a stubPage page squats, just
// reserved ahead of need; a guest MAP_FIXED onto one fails as it does onto a
// stubPage page, which no real layout does (pools sit in the gaps beside
// mappings, not in a range the guest reserved).
const POOL_PAGES: u64 = 4;
const POOL_BYTES = POOL_PAGES * PAGE;
const MAXPOOL = 1024;
const Pool = struct { base: u64 = 0, used: u64 = 0 };
var pools: [MAXPOOL]Pool = undefined;
var npool: usize = 0;

fn neg(e: u64) u64 {
    return @bitCast(-@as(i64, @intCast(e)));
}

fn up(v: u64) u64 {
    return (v + PAGE - 1) & ~(PAGE - 1);
}

fn winProt(p: u64) u32 {
    const x = p & PROT_EXEC != 0;
    const w = p & PROT_WRITE != 0;
    const r = p & PROT_READ != 0;
    if (x) return if (w) 0x40 else if (r) 0x20 else 0x10;
    if (w) return 0x04;
    if (r) return 0x02;
    return 0x01;
}

// hostProt is the host protection of guest protection p on anonymous region
// i: p's own, but for code made executable at run time, which the host maps
// without execute until its pages are rewritten (wxFault).
fn hostProt(i: usize, p: u64) u32 {
    return winProt(if (ownCode(i, p)) p & ~PROT_EXEC else p);
}

// ownCode reports whether region i, with protection p, is anonymous memory
// the guest makes executable itself: not rewritten file code (unless the
// guest has made it writable since), a trampoline area or the stub's own page.
fn ownCode(i: usize, p: u64) bool {
    const r = regs[i];
    return r.kind == .anon and p & PROT_EXEC != 0 and (!r.code or r.written) and !r.is_tramp and !r.pinned;
}

// cowProt is protection w as a copy-on-write view takes it: a write makes the
// page's private copy.
fn cowProt(w: u32) u32 {
    return switch (w) {
        0x04 => 0x08,
        0x40 => 0x80,
        else => w,
    };
}

// hostProtAt is hostProt as region i's memory takes it.
fn hostProtAt(i: usize, p: u64) u32 {
    const w = hostProt(i, p);
    return if (regs[i].cow) cowProt(w) else w;
}

const IMG_CODE: u64 = 1 << 8;
const IMG_TRAMP: u64 = 2 << 8;
const IMG_COW: u64 = 4 << 8;

// adoptImages takes the program images the supervisor placed into the table,
// from the regions the start reply left in the scratch (count, then lo, hi,
// attr, off, tramp, tramp2 each; sandbox/imgregions_windows.go), so the
// guest changes their protection as any mapping's.
pub fn adoptImages() bool {
    const sc: [*]const u64 = @ptrCast(@alignCast(root.scratch()));
    const n = sc[0];
    if (n > (root.SLOT_SIZE - root.SCRATCH_OFF - 8) / 48) return false;
    var k: usize = 0;
    while (k < n) : (k += 1) {
        const e = sc[1 + 6 * k ..][0..6];
        const attr = e[2];
        if (e[0] >= e[1] or e[0] & (PAGE - 1) != 0 or e[1] & (PAGE - 1) != 0) return false;
        var i: usize = 0;
        while (i < nreg and regs[i].lo < e[0]) : (i += 1) {}
        if ((i < nreg and regs[i].lo < e[1]) or (i > 0 and regs[i - 1].hi > e[0])) return false;
        if (!insertAt(i, .{
            .lo = e[0],
            .hi = e[1],
            .kind = .anon,
            .prot = attr & 7,
            .sec = 0,
            .off = e[3],
            .code = attr & IMG_CODE != 0,
            .tramp = e[4],
            .tramp2 = e[5],
            .is_tramp = attr & IMG_TRAMP != 0,
            .image = true,
            .cow = attr & IMG_COW != 0,
            .mkind = @truncate(attr >> 16),
        })) return false;
    }
    return true;
}

// emulated reports whether region i is such memory now.
fn emulated(i: usize) bool {
    return ownCode(i, regs[i].prot);
}

fn viewProt(p: u64) u32 {
    return if (p & PROT_WRITE != 0) 0x04 else if (p & PROT_READ != 0) 0x02 else 0x01;
}

// init sets up the break between base and limit, and the first area at edge:
// below it, or above it when edge's low bit asks for the legacy layout.
pub fn init(base: u64, limit: u64, edge: u64) void {
    legacy = edge & 1 != 0;
    var b: usize = 0;
    var s: usize = AREA_SIZE;
    if (firstArea(edge & ~@as(u64, 1))) |a| {
        b = a[0];
        s = a[1] - a[0];
    }
    if (NtAllocateVirtualMemoryEx(SELF, &b, &s, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01, null, 0) < 0) {
        b = 0;
        s = AREA_SIZE;
        if (NtAllocateVirtualMemoryEx(SELF, &b, &s, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01, null, 0) < 0) root.die(0xE0000010);
    }
    area_tab[0] = .{ .lo = b, .hi = b + s };
    nareas = 1;
    first_area = b;
    regs[0] = .{ .lo = b, .hi = b + s, .kind = .free, .prot = 0, .sec = 0, .off = 0 };
    nreg = 1;
    brk_base = base;
    brk_cur = base;
    brk_limit = limit;
}

const MEM_FREE_STATE: u32 = 0x10000;
const AREA_MIN: u64 = 1 << 30;

// firstArea is the span of the first area: the top of the free run of the
// host's address space nearest below edge, or the bottom of the one above it
// when legacy, at least AREA_MIN and at most AREA_SIZE long. A query reports a
// free run from the page asked about up, so the walk goes up.
fn firstArea(edge: u64) ?[2]u64 {
    var best: ?[2]u64 = null;
    var a: u64 = GRAN;
    while (a < 1 << 47) {
        var mi: MemInfo = undefined;
        if (NtQueryVirtualMemory(SELF, a, 0, &mi, @sizeOf(MemInfo), null) < 0) break;
        const end = mi.base + mi.size;
        a = end;
        if (mi.state != MEM_FREE_STATE) continue;
        var lo = (mi.base + GRAN - 1) & ~(GRAN - 1);
        var hi = end & ~(GRAN - 1);
        if (legacy) {
            lo = @max(lo, edge);
            if (hi > lo and hi - lo >= AREA_MIN) return .{ lo, @min(hi, lo + AREA_SIZE) };
        } else {
            hi = @min(hi, edge & ~(GRAN - 1));
            if (hi > lo and hi - lo >= AREA_MIN) best = .{ @max(lo, hi -| AREA_SIZE), hi };
            if (end >= edge) break;
        }
    }
    return best;
}

fn insertAt(i: usize, r: Region) bool {
    if (nreg == MAXREG) return false;
    var j = nreg;
    while (j > i) : (j -= 1) regs[j] = regs[j - 1];
    regs[i] = r;
    nreg += 1;
    return true;
}

fn removeAt(i: usize) void {
    var j = i;
    while (j + 1 < nreg) : (j += 1) regs[j] = regs[j + 1];
    nreg -= 1;
}

// find returns the index of the region holding a, or nreg.
fn find(a: u64) usize {
    var i: usize = 0;
    while (i < nreg) : (i += 1) {
        if (a >= regs[i].lo and a < regs[i].hi) return i;
    }
    return nreg;
}

// region returns the [lo, hi) of the mapping holding addr, for a new thread's
// TEB stack fields. null when addr is outside the guest mmap area.
pub fn region(addr: u64) ?[2]u64 {
    acquire();
    defer releaseLock();
    const i = find(addr);
    if (i == nreg) return null;
    return .{ regs[i].lo, regs[i].hi };
}

// splitAt makes a a region boundary (a lies in the area), splitting the
// region's bookkeeping. The host objects are split by the callers.
fn splitAt(a: u64) bool {
    const i = find(a);
    if (i == nreg or regs[i].lo == a) return true;
    var r = regs[i];
    r.off += a - r.lo;
    r.lo = a;
    if (!insertAt(i + 1, r)) return false;
    regs[i].hi = a;
    return true;
}

// splitFree splits the free placeholder region i at a.
fn splitFree(i: usize, a: u64) bool {
    var b: usize = regs[i].lo;
    var s: usize = a - regs[i].lo;
    if (NtFreeVirtualMemory(SELF, &b, &s, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) < 0) return false;
    return splitAt(a);
}

// carve makes [lo, hi), which must be all free, exactly one placeholder
// region and returns its index.
fn carve(lo: u64, hi: u64) ?usize {
    var i = find(lo);
    if (i == nreg) return null;
    var j = i;
    while (regs[j].hi < hi) : (j += 1) {
        if (j + 1 >= nreg or regs[j + 1].lo != regs[j].hi or regs[j + 1].kind != .free or areaStart(regs[j + 1].lo)) return null;
    }
    if (regs[i].kind != .free) return null;
    if (j > i) {
        var b: usize = regs[i].lo;
        var s: usize = regs[j].hi - regs[i].lo;
        if (NtFreeVirtualMemory(SELF, &b, &s, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS) < 0) return null;
        regs[i].hi = regs[j].hi;
        var k = j;
        while (k > i) : (k -= 1) removeAt(i + 1);
    }
    if (regs[i].lo < lo) {
        if (!splitFree(i, lo)) return null;
        i += 1;
    }
    if (regs[i].hi > hi and !splitFree(i, hi)) return null;
    return i;
}

// freeSpan finds a span of len free bytes aligned to al: the highest, or the
// lowest in the legacy layout.
fn freeSpan(len: u64, al: u64) ?u64 {
    return spanIn(len, al, 0, std.math.maxInt(u64), !legacy);
}

// spanIn finds a span of len free bytes aligned to al within [lim_lo,
// lim_hi): the highest when down, else the lowest.
fn spanIn(len: u64, al: u64, lim_lo: u64, lim_hi: u64, down: bool) ?u64 {
    var best: ?u64 = null;
    var i: usize = 0;
    while (i < nreg) {
        if (regs[i].kind != .free) {
            i += 1;
            continue;
        }
        const a = regs[i].lo;
        var b = regs[i].hi;
        i += 1;
        while (i < nreg and regs[i].kind == .free and regs[i].lo == b and !areaStart(b)) : (i += 1) b = regs[i].hi;
        if (a >= stk_lo and a < stk_top) continue;
        const lo = @max(a, lim_lo);
        const hi = @min(b, lim_hi);
        if (hi <= lo or hi - lo < len) continue;
        if (down) {
            const t = (hi - len) & ~(al - 1);
            if (t >= lo) best = t;
        } else {
            const t = (lo + al - 1) & ~(al - 1);
            if (t + len <= hi) return t;
        }
    }
    return best;
}

// guard is the free page a mapping of len bytes leaves above it: see the top
// of this file.
fn guard(len: u64) u64 {
    return if (@import("builtin").cpu.arch == .aarch64 and len >= REACH / 2) PAGE else 0;
}

// HUGE is a huge page: a page of page table entries' worth.
const HUGE: u64 = PAGE * (PAGE / 8);
const MAP_32BIT: u64 = 0x40;

// low32 finds len free bytes for a MAP_32BIT mapping, between 1 and 2 GiB as
// on x86-64 Linux, making an area of the host's free run there if none has
// room.
fn low32(len: u64) ?u64 {
    const lo32: u64 = 0x4000_0000;
    const hi32: u64 = 0x8000_0000;
    if (spanIn(len, PAGE, lo32, hi32, false)) |a| return a;
    var a = lo32;
    while (a < hi32) {
        var mi: MemInfo = undefined;
        if (NtQueryVirtualMemory(SELF, a, 0, &mi, @sizeOf(MemInfo), null) < 0) return null;
        const end = @min(mi.base + mi.size, hi32) & ~(GRAN - 1);
        const b = (a + GRAN - 1) & ~(GRAN - 1);
        if (mi.state == MEM_FREE_STATE and end > b and end - b >= len and reserveAt(b, end)) return b;
        a = mi.base + mi.size;
    }
    return null;
}

fn allocAnon(i: usize, prot: u64) bool {
    var b: usize = regs[i].lo;
    var s: usize = regs[i].hi - regs[i].lo;
    const typ: u32 = if (prot == 0) MEM_RESERVE | MEM_REPLACE_PLACEHOLDER else MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER;
    regs[i].kind = .anon;
    if (NtAllocateVirtualMemoryEx(SELF, &b, &s, typ, hostProt(i, prot), null, 0) < 0) {
        regs[i] = .{ .lo = regs[i].lo, .hi = regs[i].hi, .kind = .free, .prot = 0, .sec = 0, .off = 0 };
        return false;
    }
    regs[i].prot = prot;
    regs[i].file = false;
    regs[i].name = 0;
    regs[i].noexec = false;
    return true;
}

// mapView maps region i as a view of sec. A view the guest may make writable
// (wmax) is mapped writable and then given prot: Windows lets a view's
// protection rise only to what it was mapped with.
// A lazy view (lz) is copy-on-write for a private mapping and starts with
// every page closed.
fn mapView(i: usize, sec: HANDLE, off: u64, prot: u64, key: u64, size: u64, wmax: bool, lz: u8) bool {
    var b: usize = regs[i].lo;
    var s: usize = @min(regs[i].hi - regs[i].lo, size - off);
    var o: i64 = @intCast(off);
    const cow = lz & LAZY_PRIV != 0;
    const want = if (lz != 0) PAGE_NOACCESS else viewProt(prot);
    const at: u32 = if (cow) PAGE_WRITECOPY else if (wmax) PAGE_READWRITE else viewProt(prot);
    if (NtMapViewOfSectionEx(sec, SELF, &b, &o, &s, MEM_REPLACE_PLACEHOLDER, at, null, 0) < 0) return false;
    if (at != want) {
        var pb = b;
        var ps = s;
        var old: u32 = 0;
        if (NtProtectVirtualMemory(SELF, &pb, &ps, want, &old) < 0) {
            _ = NtUnmapViewOfSectionEx(SELF, b, MEM_PRESERVE_PLACEHOLDER);
            return false;
        }
    }
    regs[i].wmax = wmax;
    regs[i].lazy = lz;
    regs[i].cow = cow;
    regs[i].dirtied = false;
    if (lz != 0) lazy_any.store(true, .monotonic);
    regs[i].kind = .view;
    regs[i].file = false;
    regs[i].name = 0;
    regs[i].noexec = false;
    regs[i].prot = prot;
    regs[i].sec = sec;
    regs[i].key = key;
    regs[i].off = off;
    regs[i].size = size;
    return true;
}

// release turns the part [lo, hi) of region i back into a free placeholder.
fn release(i: usize, lo: u64, hi: u64) bool {
    if (regs[i].image) return false;
    if (regs[i].hot and !cool(i)) return false;
    thawIn(lo, hi);
    // Mapped again, the rest of a lazy view comes back closed: its writable
    // pages are let go, and a private one's own copies kept in memory of its
    // own (snapView).
    if (regs[i].kind == .view and regs[i].lazy != 0) {
        if (regs[i].dirtied and (lo > regs[i].lo or hi < regs[i].hi)) {
            if (!snapView(i)) return false;
        } else downLocked(regs[i].lo, regs[i].hi, .leave);
    }
    const r = regs[i];
    switch (r.kind) {
        .free => return true,
        .anon, .eof => {
            dropOwn(lo, hi, false);
            var b: usize = lo;
            var s: usize = hi - lo;
            if (NtFreeVirtualMemory(SELF, &b, &s, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) < 0) return false;
            if (!splitAt(lo) or !splitAt(hi)) return false;
            const k = find(lo);
            if (regs[k].code) code_freed = true;
            regs[k] = .{ .lo = regs[k].lo, .hi = regs[k].hi, .kind = .free, .prot = 0, .sec = 0, .off = 0 };
            return true;
        },
        .view => {
            if (NtUnmapViewOfSectionEx(SELF, r.lo, MEM_PRESERVE_PLACEHOLDER) < 0) return false;
            regs[i] = .{ .lo = r.lo, .hi = r.hi, .kind = .free, .prot = 0, .sec = 0, .off = 0 };
            var ok = true;
            if (r.lo < lo) {
                if (carve(r.lo, lo)) |k| {
                    ok = mapView(k, r.sec, r.off, r.prot, r.key, r.size, r.wmax, r.lazy) and ok;
                    regs[k].file = r.file;
                    regs[k].name = r.name;
                    regs[k].noexec = r.noexec;
                    regs[k].shm = r.shm;
                    regs[k].fh = r.fh;
                    regs[k].paged = r.paged;
                } else ok = false;
            }
            if (hi < r.hi) {
                if (carve(hi, r.hi)) |k| {
                    ok = mapView(k, r.sec, r.off + (hi - r.lo), r.prot, r.key, r.size, r.wmax, r.lazy) and ok;
                    regs[k].file = r.file;
                    regs[k].name = r.name;
                    regs[k].noexec = r.noexec;
                    regs[k].shm = r.shm;
                    regs[k].fh = r.fh;
                    regs[k].paged = r.paged;
                } else ok = false;
            }
            holdPaged(r, r.prot, 0, lo, hi);
            closeIfUnused(r.sec);
            return ok;
        },
    }
}

// adoptFile keeps fh, the file of a shared mapping with key, unless a region
// holds that file already with the same right to write it (wmax): the one
// handle serves them all, and a reader's handle is read-only.
fn adoptFile(key: u64, fh: HANDLE, wmax: bool) HANDLE {
    if (fh == 0) return 0;
    for (regs[0..nreg]) |r| {
        if (r.fh != 0 and r.key == key and r.wmax == wmax) {
            _ = NtClose(fh);
            return r.fh;
        }
    }
    return fh;
}

fn closeFileIfUnused(fh: HANDLE) void {
    for (regs[0..nreg]) |r| {
        if (r.fh == fh) return;
    }
    _ = NtClose(fh);
}

// fileEnd is the size of file fh.
fn fileEnd(fh: HANDLE) ?u64 {
    var iosb: [2]usize = .{ 0, 0 };
    var info: [24]u8 align(8) = undefined; // FILE_STANDARD_INFORMATION
    if (NtQueryInformationFile(fh, &iosb, &info, info.len, 5) < 0) return null;
    return std.mem.readInt(u64, info[8..16], .little); // EndOfFile
}

// toEof makes free region k the part of shared file mapping r past the end of
// its file, as r's offset at k's lo, where an access raises SIGBUS until the
// file reaches it (eofGrow).
fn toEof(k: usize, r: Region, off: u64) bool {
    if (!allocAnon(k, 0)) return false;
    regs[k].kind = .eof;
    regs[k].prot = r.prot;
    regs[k].file = true;
    regs[k].name = r.name;
    regs[k].noexec = r.noexec;
    regs[k].off = off;
    regs[k].wmax = r.wmax;
    regs[k].key = r.key;
    regs[k].fh = r.fh;
    regs[k].lazy = r.lazy;
    regs[k].cow = r.cow;
    regs[k].paged = r.paged;
    return true;
}

// eofGrow maps the part of eof region i the file now reaches, page in it, as
// a view of a section of the file made afresh; false if the file does not
// reach page.
fn eofGrow(i: usize, page: u64) bool {
    const r = regs[i];
    const end = fileEnd(r.fh) orelse return false;
    if (r.off + (page - r.lo) >= end) return false;
    const hi = @min(r.hi, r.lo + up(end - r.off));
    const size = @min(end, r.off + (hi - r.lo));
    var sec: HANDLE = 0;
    var sz: i64 = @intCast(size);
    var wmax = r.wmax;
    if (NtCreateSection(&sec, 0x7, null, &sz, PAGE_READWRITE, 0x8000000, r.fh) < 0) { // SECTION_QUERY|MAP_WRITE|MAP_READ, SEC_COMMIT
        sz = @intCast(size);
        if (NtCreateSection(&sec, 0x5, null, &sz, PAGE_READONLY, 0x8000000, r.fh) < 0) return false;
        wmax = false;
    }
    if (!release(i, r.lo, hi)) {
        _ = NtClose(sec);
        return false;
    }
    const k = carve(r.lo, hi) orelse {
        _ = NtClose(sec);
        return false;
    };
    if (!mapView(k, sec, r.off, r.prot, r.key, size, wmax, r.lazy)) {
        _ = NtClose(sec);
        _ = toEof(k, r, r.off);
        return false;
    }
    regs[k].file = true;
    regs[k].name = r.name;
    regs[k].noexec = r.noexec;
    regs[k].fh = r.fh;
    regs[k].paged = r.paged;
    holdPaged(regs[k], 0, r.prot, r.lo, hi);
    bornFrozen(k);
    return true;
}

// holdPaged has the supervisor hold the pages of [lo, hi) of paged view r
// writable, or let them go, as its protection goes from was to now.
fn holdPaged(r: Region, was: u64, now: u64, lo: u64, hi: u64) void {
    if (!r.paged or lo >= hi) return;
    const w0 = was & PROT_WRITE != 0;
    const w1 = now & PROT_WRITE != 0;
    if (w0 == w1) return;
    _ = root.request(LC_PAGER, .{ r.key, r.off + (lo - r.lo), if (w1) PG_HOLD else PG_LET, hi - lo, 0, 0 });
}

// detachFile lets the views of the file with key go, for the supervisor to
// cut it (Windows refuses to while a view maps it): each becomes the part
// past the file's end, to map again as far as the file then reaches when it
// is touched (eofGrow).
fn detachFile(key: u64) void {
    var i: usize = 0;
    while (i < nreg) : (i += 1) {
        if (regs[i].key != key or regs[i].fh == 0) continue;
        if (regs[i].hot and !cool(i)) continue;
        if (regs[i].kind != .view) continue;
        const r = regs[i];
        if (!release(i, r.lo, r.hi)) continue;
        if (carve(r.lo, r.hi)) |k| _ = toEof(k, r, r.off);
    }
}

fn closeIfUnused(sec: HANDLE) void {
    var i: usize = 0;
    while (i < nreg) : (i += 1) {
        if (regs[i].kind == .view and regs[i].sec == sec) return;
    }
    _ = NtClose(sec);
}

var code_freed = false;

// unmapRange frees whatever is mapped in [lo, hi) of the areas, and the
// trampoline regions no code refers to any more.
fn unmapRange(lo: u64, hi: u64) bool {
    var a = lo;
    var ok = true;
    while (a < hi) {
        var i: usize = 0;
        while (i < nreg and regs[i].hi <= a) : (i += 1) {}
        if (i == nreg or regs[i].lo >= hi) break;
        const s = @max(a, regs[i].lo);
        const end = @min(hi, regs[i].hi);
        if (regs[i].pinned or regs[i].image) {
            a = end;
            continue;
        }
        // Once the last of a file's views and past-the-end regions is gone,
        // tell the supervisor so it releases the backing those mappings held
        // (a non-backing key is ignored there).
        const drop = (regs[i].kind == .view or regs[i].kind == .eof) and regs[i].file;
        const key = regs[i].key;
        const fh = regs[i].fh;
        const name = regs[i].name;
        if (!release(i, s, end)) {
            ok = false;
            break;
        }
        if (drop and !fileMapped(key)) _ = root.request(LC_DROPBACKING, .{ key, 0, 0, 0, 0, 0 });
        nameGone(name);
        if (fh != 0) closeFileIfUnused(fh);
        a = end;
    }
    if (code_freed) sweepTramps();
    return ok;
}

// nameGone tells the supervisor once no region maps the file name names any
// more, so it lets go of the file, as a Linux VMA's last reference does.
fn nameGone(name: u64) void {
    if (name == 0) return;
    for (regs[0..nreg]) |r| {
        if (r.kind != .free and r.name == name) return;
    }
    _ = root.request(LC_DROPNAME, .{ name, 0, 0, 0, 0, 0 });
}

fn sweepTramps() void {
    code_freed = false;
    var i: usize = 0;
    while (i < nreg) : (i += 1) {
        if (!regs[i].is_tramp) continue;
        const t = regs[i].lo;
        var used = false;
        for (regs[0..nreg]) |r| {
            if (r.code and (r.tramp == t or r.tramp2 == t)) {
                used = true;
                break;
            }
        }
        if (!used) _ = release(i, t, regs[i].hi);
    }
}

// nearSpan finds len free bytes in branch range of all of [lo, hi), as close
// to it as there is room.
fn nearSpan(lo: u64, hi: u64, len: u64) ?u64 {
    return spanWithin(lo, hi, len, REACH);
}

// spanWithin finds len free bytes within reach of all of [lo, hi), as close
// to it as there is room.
fn spanWithin(lo: u64, hi: u64, len: u64, reach: u64) ?u64 {
    var best: ?u64 = null;
    var dist: u64 = reach;
    var i: usize = 0;
    while (i < nreg) {
        if (regs[i].kind != .free) {
            i += 1;
            continue;
        }
        const a = regs[i].lo;
        var b = regs[i].hi;
        i += 1;
        while (i < nreg and regs[i].kind == .free and regs[i].lo == b and !areaStart(b)) : (i += 1) b = regs[i].hi;
        if (b - a < len or (a >= stk_lo and a < stk_top)) continue;
        const t = if (b <= lo) b - len else if (a >= hi) a else continue;
        const span = @max(hi, t + len) - @min(lo, t);
        if (span < dist) {
            dist = span;
            best = t;
        }
    }
    return best;
}

// mark records [lo, hi) as rewritten code with trampolines at tramp.
fn mark(lo: u64, hi: u64, tramp: u64, tramp2: u64) void {
    if (!splitAt(lo) or !splitAt(hi)) return;
    var i = find(lo);
    while (i < nreg and regs[i].lo < hi) : (i += 1) {
        regs[i].code = true;
        regs[i].written = false;
        regs[i].tramp = tramp;
        regs[i].tramp2 = tramp2;
    }
}

// allMapped reports whether [lo, hi) is all memory a JIT may make
// executable: private (rewritten file code, trampolines, anonymous memory)
// or shared views.
fn allMapped(lo: u64, hi: u64) bool {
    var a = lo;
    while (a < hi) {
        const i = find(a);
        if (i == nreg or (regs[i].kind != .anon and regs[i].kind != .view)) return false;
        a = regs[i].hi;
    }
    return true;
}

// mapCode fills the anonymous region [lo, lo+len) with the rewritten code of
// a file mapping and makes it executable. Its trampolines go in branch range
// of it: in one area, or, for code wider than a branch reaches, in one for
// each half, each with room for all of them (need, when the caller sized
// them already). With no room in range, every site takes the trap path.
fn mapCode(lo: u64, len: u64, prot: u64, fd: u64, off: u64, sized: ?u64) u64 {
    const need = sized orelse root.request(LC_CODE_SIZE, .{ fd, off, len, lo, 0, 0 });
    if (need == neg(ENOEXEC)) return mapData(lo, len, prot, fd, off);
    if (@as(i64, @bitCast(need)) < 0) {
        _ = unmapRange(lo, lo + len);
        return need;
    }
    const tlen = up(need);
    var areas = [2]u64{ 0, 0 };
    var n: usize = 0;
    if (tlen != 0) {
        const halves: u64 = if (len + tlen <= REACH) 1 else 2;
        var h: u64 = 0;
        while (h < halves) : (h += 1) {
            const c = nearSpan(lo + len * h / halves, lo + len * (h + 1) / halves, tlen) orelse continue;
            const k = carve(c, c + tlen) orelse continue;
            if (!allocAnon(k, PROT_READ | PROT_WRITE)) continue;
            regs[k].is_tramp = true;
            areas[n] = c;
            n += 1;
        }
    }
    const sc: [*]u64 = @ptrFromInt(@intFromPtr(root.scratch()));
    for (areas[0..n], 0..) |c, i| {
        sc[2 * i] = c;
        sc[2 * i + 1] = tlen;
    }
    const r = root.request(LC_MAP_CODE, .{ fd, off, len, lo, n, 0 });
    takeNoexec();
    if (@as(i64, @bitCast(r)) < 0) {
        _ = unmapRange(lo, lo + len);
        for (areas[0..n]) |c| _ = unmapRange(c, c + tlen);
        return r;
    }
    nameRange(lo, lo + len, root.slot().args[5], off);
    for (areas[0..n]) |c| _ = protect(c, c + tlen, PROT_READ | PROT_EXEC);
    mark(lo, lo + len, areas[0], areas[1]); // rewritten already: executable as it is
    _ = protect(lo, lo + len, prot);
    if (prot & PROT_EXEC != 0) ensurePool(lo, lo + len);
    return lo;
}

// mapData fills the private region [lo, lo+len), mapped writable, with the
// file's bytes and gives it prot. A file that is not an image of ours is data
// even when mapped executable: like a JIT's code it runs only once rewritten
// (wxFault).
// A non-host file's mapping not made executable is lazy instead: the
// supervisor answers the section of its backing, which a copy-on-write view
// maps in the memory's place.
fn mapData(lo: u64, len: u64, prot: u64, fd: u64, off: u64) u64 {
    const r = root.request(LC_MAP_FILL, .{ fd, off, len, lo, @intFromBool(prot & PROT_EXEC == 0), 0 });
    takeNoexec();
    if (@as(i64, @bitCast(r)) < 0) {
        _ = unmapRange(lo, lo + len);
        return r;
    }
    if (root.slot().args[4] != 0) {
        const i = find(lo);
        if (!release(i, lo, lo + len)) {
            if (r != 0) _ = NtClose(r);
            nameGone(root.slot().args[5]);
            return neg(ENOMEM);
        }
        return mapSectionAt(carve(lo, lo + len).?, lo, len, prot, r, off, false, LAZY_PRIV);
    }
    nameRange(lo, lo + len, root.slot().args[5], off);
    if (prot != PROT_READ | PROT_WRITE) _ = protect(lo, lo + len, prot);
    return lo;
}

// takeNoexec takes the noexec mark off the name in a file mapping's reply.
fn takeNoexec() void {
    const s = root.slot();
    map_noexec = s.args[5] & NAME_NOEXEC != 0;
    s.args[5] &= ~NAME_NOEXEC;
}

// markNoexec marks the regions of [lo, hi) as mapping a file on a noexec
// mount.
fn markNoexec(lo: u64, hi: u64) void {
    var i = find(lo);
    while (i < nreg and regs[i].lo < hi) : (i += 1) regs[i].noexec = true;
}

// anyNoexec reports whether a region in [lo, hi) maps a file on a noexec
// mount.
fn anyNoexec(lo: u64, hi: u64) bool {
    var i = find(lo);
    while (i < nreg and regs[i].lo < hi) : (i += 1) {
        if (regs[i].noexec) return true;
    }
    return false;
}

// nameRange lists the regions of [lo, hi) in /proc/<pid>/maps as file
// mapping name from file offset off.
fn nameRange(lo: u64, hi: u64, name: u64, off: u64) void {
    var i = find(lo);
    while (i < nreg and regs[i].lo < hi) : (i += 1) {
        regs[i].name = name;
        regs[i].off = off + (regs[i].lo - lo);
    }
}

// inArea reports whether all of [lo, hi) lies in the areas.
fn inArea(lo: u64, hi: u64) bool {
    if (lo >= hi) return false;
    var i = find(lo);
    if (i == nreg) return false;
    while (regs[i].hi < hi) : (i += 1) {
        if (i + 1 == nreg or regs[i + 1].lo != regs[i].hi) return false;
    }
    return true;
}

// areaAt is the index of the first area starting at or above a.
fn areaAt(a: u64) usize {
    var lo: usize = 0;
    var hi: usize = nareas;
    while (lo < hi) {
        const m = (lo + hi) / 2;
        if (area_tab[m].lo < a) lo = m + 1 else hi = m;
    }
    return lo;
}

fn areaStart(a: u64) bool {
    const k = areaAt(a);
    return k < nareas and area_tab[k].lo == a;
}

// addArea records a new area; its callers make room first.
fn addArea(lo: u64, hi: u64) void {
    const k = areaAt(lo);
    var j = nareas;
    while (j > k) : (j -= 1) area_tab[j] = area_tab[j - 1];
    area_tab[k] = .{ .lo = lo, .hi = hi };
    nareas += 1;
}

// sweepAreas releases each area but the first and the stack's that nothing
// is mapped in, as a new one is made: a program that maps at hint after
// hint (V8 places each heap page at a random one) leaves as many areas as it
// holds mappings there, not one for every mapping it ever made.
fn sweepAreas() void {
    var k: usize = 0;
    var i: usize = 0;
    while (k < nareas) {
        const a = area_tab[k];
        while (i < nreg and regs[i].hi <= a.lo) : (i += 1) {}
        var j = i;
        while (j < nreg and regs[j].lo < a.hi and regs[j].kind == .free) : (j += 1) {}
        if (a.lo == first_area or (a.lo >= stk_lo and a.lo < stk_top) or (j < nreg and regs[j].lo < a.hi) or !releaseArea(a, j - i)) {
            k += 1;
            continue;
        }
        var n = j - i;
        while (n > 0) : (n -= 1) removeAt(i);
        var m = k;
        while (m + 1 < nareas) : (m += 1) area_tab[m] = area_tab[m + 1];
        nareas -= 1;
    }
}

// releaseArea gives area a, its n free placeholders coalesced, back to the host.
fn releaseArea(a: Area, n: usize) bool {
    var b: usize = a.lo;
    var s: usize = a.hi - a.lo;
    if (n > 1 and NtFreeVirtualMemory(SELF, &b, &s, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS) < 0) return false;
    b = a.lo;
    s = 0;
    return NtFreeVirtualMemory(SELF, &b, &s, MEM_RELEASE) >= 0;
}

// A reservation's granularity.
const GRAN: u64 = 0x10000;

// reserveAt makes an area of [lo, hi) when the host has nothing there and no
// area reaches into it.
fn reserveAt(lo: u64, hi: u64) bool {
    const b0 = lo & ~(GRAN - 1);
    const e0 = (hi +% (GRAN - 1)) & ~(GRAN - 1);
    if (lo >= hi or e0 < hi) return false;
    sweepAreas();
    if (nareas == area_tab.len) return false;
    for (regs[0..nreg]) |r| {
        if (r.lo < e0 and b0 < r.hi) return false;
    }
    var b: usize = b0;
    var s: usize = e0 - b0;
    if (NtAllocateVirtualMemoryEx(SELF, &b, &s, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01, null, 0) < 0) return false;
    var i: usize = 0;
    while (i < nreg and regs[i].lo < b0) : (i += 1) {}
    if (!insertAt(i, .{ .lo = b0, .hi = e0, .kind = .free, .prot = 0, .sec = 0, .off = 0 })) {
        b = b0;
        s = 0;
        _ = NtFreeVirtualMemory(SELF, &b, &s, MEM_RELEASE);
        return false;
    }
    addArea(b0, e0);
    return true;
}

fn anyMapped(lo: u64, hi: u64) bool {
    const v = if (stackGuarded(lo, hi)) stackFrom() else 0;
    var i: usize = 0;
    while (i < nreg) : (i += 1) {
        const from = if (regs[i].stk) @max(regs[i].lo, v) else regs[i].lo;
        if (regs[i].kind != .free and from < hi and lo < regs[i].hi) return true;
    }
    return false;
}

// rwx_state caches the supervisor's answer to LC_RWX: 0 not asked yet, 1
// allowed, 2 refused.
var rwx_state = std.atomic.Value(u8).init(0);

fn rwxAllowed() bool {
    switch (rwx_state.load(.monotonic)) {
        1 => return true,
        2 => return false,
        else => {},
    }
    const ok = @as(i64, @bitCast(root.request(LC_RWX, .{ 0, 0, 0, 0, 0, 0 }))) >= 0;
    rwx_state.store(if (ok) 1 else 2, .monotonic);
    return ok;
}

// newArea makes an area of at least len bytes wherever the host has room, for a
// mapping no area has room for (MariaDB reserves 8 TiB for its buffer pool's
// largest size), and returns its start.
fn newArea(len: u64) ?u64 {
    sweepAreas();
    if (nareas == area_tab.len) return null;
    var b: usize = 0;
    var s: usize = (len + GRAN - 1) & ~(GRAN - 1);
    if (s < len or NtAllocateVirtualMemoryEx(SELF, &b, &s, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01, null, 0) < 0) return null;
    var i: usize = 0;
    while (i < nreg and regs[i].lo < b) : (i += 1) {}
    if (!insertAt(i, .{ .lo = b, .hi = b + s, .kind = .free, .prot = 0, .sec = 0, .off = 0 })) {
        s = 0;
        _ = NtFreeVirtualMemory(SELF, &b, &s, MEM_RELEASE);
        return null;
    }
    addArea(b, b + s);
    return b;
}

// hinted returns the hint addr when nothing is mapped in [addr, addr+len):
// Linux places a mapping at its hint then.
fn hinted(addr: u64, len: u64) ?u64 {
    if (addr == 0) return null;
    const hi = addr +% len;
    if (stackGuarded(addr, hi) and hi > stackFrom() -| GUARD_GAP) return null;
    if (inArea(addr, hi)) return if (anyMapped(addr, hi)) null else addr;
    return if (reserveAt(addr, hi)) addr else null;
}

fn mmap(hint: u64, len0: u64, prot: u64, flags: u64, fd: u64, off: u64) u64 {
    const fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
    if (len0 == 0 or off & (PAGE - 1) != 0 or (fixed and hint & (PAGE - 1) != 0)) return neg(EINVAL);
    const addr = hint & ~(PAGE - 1);
    if (prot & 6 == 6 and !rwxAllowed()) return neg(EACCES);
    const len = up(len0);
    if (len < len0) return neg(ENOMEM);
    const typ = flags & MAP_TYPE;
    if (typ != MAP_SHARED and typ != MAP_PRIVATE and typ != 3) return neg(EINVAL);
    const anon = flags & MAP_ANON != 0;
    // Private file code is rewritten as it is copied in; anonymous code, and
    // a shared mapping's, run only once rewritten (wxFault).
    var code = prot & PROT_EXEC != 0 and !anon and typ == MAP_PRIVATE;
    var sized: ?u64 = null;
    if (code and !fixed) {
        const need = root.request(LC_CODE_SIZE, .{ fd, off, len, 0, 0, 0 });
        if (need == neg(ENOEXEC)) {
            code = false;
        } else if (@as(i64, @bitCast(need)) < 0) {
            return need;
        } else {
            sized = need;
        }
    }
    var lo: u64 = 0;
    if (fixed) {
        lo = addr;
        if (!inArea(lo, lo + len) and !reserveAt(lo, lo + len)) return neg(ENOMEM);
        if (anyMapped(lo, lo + len)) {
            if (flags & MAP_FIXED == 0) return neg(EEXIST);
            if (!unmapRange(lo, lo + len)) return neg(ENOMEM);
        }
    } else if (sized) |need| {
        // Code wider than a branch reaches takes a trampoline area on each
        // side (mapCode): leave room for both.
        const pad: u64 = if (len + up(need) <= REACH) 0 else up(need);
        const span = len + 2 * pad + guard(len);
        lo = hinted(addr, len) orelse (freeSpan(span, PAGE) orelse newArea(span) orelse return neg(ENOMEM)) + pad;
    } else if (flags & MAP_32BIT != 0 and @import("builtin").cpu.arch == .x86_64) {
        lo = low32(len) orelse return neg(ENOMEM);
    } else {
        // A private anonymous mapping a whole number of huge pages long is
        // huge-page aligned, as Linux places it for transparent huge pages.
        const al: u64 = if (anon and typ == MAP_PRIVATE and len % HUGE == 0) HUGE else PAGE;
        const g = guard(len);
        lo = hinted(addr, len) orelse freeSpan(len + g, al) orelse newArea(len + g) orelse return neg(ENOMEM);
    }
    dropGuards(lo, lo + len);
    const i = carve(lo, lo + len) orelse return neg(ENOMEM);
    // Shared anonymous memory is a view of a section the supervisor makes,
    // so it stays shared with a fork child.
    if (typ == MAP_PRIVATE or (anon and typ != MAP_SHARED)) {
        const p = if (anon) prot else PROT_READ | PROT_WRITE;
        if (!allocAnon(i, p)) return neg(ENOMEM);
        if (code) return mapCode(lo, len, prot, fd, off, sized);
        if (!anon) return mapData(lo, len, prot, fd, off);
        if (prot & PROT_EXEC != 0) ensurePool(lo, lo + len);
        return lo;
    }
    const r = root.request(LC_MAP_SECTION, .{ if (anon) ~@as(u64, 0) else fd, if (anon) 0 else off, len, prot, 0, 0 });
    takeNoexec();
    if (@as(i64, @bitCast(r)) < 0) {
        if (root.slot().args[2] != 0) _ = NtClose(root.slot().args[2]);
        _ = release(i, lo, lo + len);
        return r;
    }
    const lz: u8 = if (root.slot().args[4] != 0) LAZY_SH else 0;
    const key = root.slot().args[0];
    const m = mapSectionAt(i, lo, len, prot, r, if (anon) 0 else off, anon, lz);
    // What the supervisor holds for the file's views here goes with the last
    // of them: one that did not take may have been the only one.
    if (!anon and @as(i64, @bitCast(m)) < 0 and !fileMapped(key)) _ = root.request(LC_DROPBACKING, .{ key, 0, 0, 0, 0, 0 });
    // A lazy view mapped executable runs as shared code does, filled first
    // (protect).
    if (lz != 0 and prot & PROT_EXEC != 0 and @as(i64, @bitCast(m)) >= 0 and !protect(lo, lo + len, prot)) {
        _ = unmapRange(lo, lo + len);
        return neg(ENOMEM);
    }
    return m;
}

// mapSectionAt maps free region i, [lo, lo+len), as the view of section r
// (0: none of the file is in range) from voff the supervisor's reply named
// (key, size, file and wmax in args[0..3], the name in args[5]), the part
// past the section's end a past-the-end region.
fn mapSectionAt(i: usize, lo: u64, len: u64, prot: u64, r: u64, voff: u64, anon: bool, lz: u8) u64 {
    const key = root.slot().args[0];
    const size = root.slot().args[1];
    const wmax = root.slot().args[3] != 0;
    const name = if (anon) 0 else root.slot().args[5];
    const fh = adoptFile(key, root.slot().args[2], wmax);
    const vlen = @min(len, up(size -| voff));
    if (vlen < len) {
        if (vlen != 0 and !splitFree(i, lo + vlen)) {
            _ = NtClose(r);
            nameGone(name);
            return neg(ENOMEM);
        }
        const t = if (vlen != 0) i + 1 else i;
        if (!allocAnon(t, 0)) {
            if (r != 0) _ = NtClose(r);
            nameGone(name);
            return neg(ENOMEM);
        }
        regs[t].kind = .eof;
        regs[t].prot = prot;
        regs[t].file = true;
        regs[t].name = name;
        regs[t].off = voff + vlen;
        regs[t].wmax = wmax;
        regs[t].key = key;
        regs[t].fh = fh;
        regs[t].lazy = lz;
        regs[t].cow = lz & LAZY_PRIV != 0;
    }
    if (r == 0) return lo; // none of the file is in range
    if (!mapView(i, r, voff, prot, key, size, wmax, lz)) {
        _ = NtClose(r);
        _ = unmapRange(lo, lo + len);
        nameGone(name);
        return neg(EACCES);
    }
    regs[i].file = !anon;
    regs[i].name = name;
    regs[i].fh = fh;
    bornFrozen(i);
    root.ensureService(); // a shared view: the registry may owe this process a freeze
    return lo;
}

fn protect(lo: u64, hi: u64, prot: u64) bool {
    stopPages(lo, hi);
    var a = lo;
    while (a < hi) {
        const i = find(a);
        if (i == nreg or regs[i].kind == .free) return false;
        const end = @min(hi, regs[i].hi);
        if (regs[i].pinned) {
            a = end;
            continue;
        }
        if (regs[i].kind == .eof) {
            if (!splitAt(a) or !splitAt(end)) return false;
            regs[find(a)].prot = prot;
            a = end;
            continue;
        }
        if (regs[i].code and !regs[i].written and prot & PROT_WRITE != 0) {
            // Rewritten code the guest may write runs, from now on, only once
            // rewritten again, as code made executable at run time does: its
            // trampolines stay, for the sites it keeps.
            if (!splitAt(a) or !splitAt(end)) return false;
            regs[find(a)].written = true;
            continue;
        }
        var b: usize = a;
        var s: usize = end - a;
        var old: u32 = 0;
        if (regs[i].kind == .anon and prot != 0 and !regs[i].image) {
            if (NtAllocateVirtualMemory(SELF, &b, 0, &s, MEM_COMMIT, hostProt(i, prot)) < 0) return false;
            b = a;
            s = end - a;
        }
        if (regs[i].kind == .view) {
            // A lazy private view made executable, or one with copies of
            // its own changed in part, turns into memory of its own first.
            const part = a != regs[i].lo or end != regs[i].hi;
            if (regs[i].lazy & LAZY_PRIV != 0 and (prot & PROT_EXEC != 0 or (regs[i].dirtied and part))) {
                if (!snapView(i)) return false;
                continue;
            }
            // A lazy view's pages close, to open at prot on their next touch.
            const lz = regs[i].lazy;
            if (lz != 0) downLocked(regs[i].lo, regs[i].hi, if (part) .leave else .close);
            // A view keeps one record (it is unmapped whole): a change to
            // part of it maps that part as a view of its own.
            var k = i;
            if (part) {
                const r = regs[i];
                const m = splitView(i, a, end) orelse return false;
                if (!mapPiece(m, r, r.off + (a - r.lo))) return false;
                refreeze(r.lo, r.hi);
                k = m;
            }
            if (lz != 0 and prot & PROT_EXEC == 0) {
                regs[k].prot = prot;
                a = end;
                continue;
            }
            if (lz != 0) {
                // A lazy shared view made executable is filled, held
                // writable while it may be written, and mapped as any view
                // from now on: its code runs as shared code does.
                if (@as(i64, @bitCast(root.request(LC_PAGER, .{ regs[k].key, regs[k].off, PG_FILL, end - a, 0, 0 }))) < 0) return false;
                regs[k].lazy = 0;
                regs[k].paged = true;
                holdPaged(regs[k], 0, prot, a, end);
            } else holdPaged(regs[k], regs[k].prot, prot, a, end);
            b = a;
            s = end - a;
            if (NtProtectVirtualMemory(SELF, &b, &s, viewProt(prot), &old) < 0) return false;
            regs[k].prot = prot;
            refreeze(a, end);
            bornFrozen(k);
            // A file mapped executable: the supervisor's writes to it reach
            // the shadows of its pages.
            if (prot & PROT_EXEC != 0 and regs[k].file) _ = root.request(LC_CODEFILE, .{ regs[k].key, 0, 0, 0, 0, 0 });
            a = end;
            continue;
        }
        const st = NtProtectVirtualMemory(SELF, &b, &s, if (regs[i].kind == .anon) hostProtAt(i, prot) else winProt(prot), &old);
        if (st < 0 and prot != 0) return false;
        if (!splitAt(a) or !splitAt(end)) return false;
        regs[find(a)].prot = prot;
        a = end;
    }
    return true;
}

fn mprotect(addr: u64, len0: u64, prot: u64) u64 {
    if (addr & (PAGE - 1) != 0) return neg(EINVAL);
    const hi = addr + up(len0);
    if (hi == addr) return 0;
    if (prot & 6 == 6 and !rwxAllowed()) return neg(EACCES);
    if (prot & PROT_EXEC != 0 and !(inArea(addr, hi) and allMapped(addr, hi))) return neg(EACCES);
    if (prot & PROT_EXEC != 0 and anyNoexec(addr, hi)) return neg(EACCES);
    if (prot & PROT_WRITE != 0 and !viewsWritable(addr, hi)) return neg(EACCES);
    if (!inArea(addr, hi)) {
        // The image and the stack, which the supervisor allocated.
        var b: usize = addr;
        var s: usize = hi - addr;
        var old: u32 = 0;
        return if (NtProtectVirtualMemory(SELF, &b, &s, winProt(prot), &old) < 0) neg(ENOMEM) else 0;
    }
    if (!protect(addr, hi, prot)) return neg(ENOMEM);
    if (prot & PROT_EXEC != 0) ensurePool(addr, hi);
    return 0;
}

// viewsWritable reports whether every shared mapping in [lo, hi) may be made
// writable: one of a section or descriptor that is not writable may not.
fn viewsWritable(lo: u64, hi: u64) bool {
    var a = lo;
    while (a < hi) {
        const i = find(a);
        if (i == nreg or regs[i].kind == .free) return true;
        if ((regs[i].kind == .view or regs[i].kind == .eof) and !regs[i].wmax and !regs[i].cow) return false;
        a = regs[i].hi;
    }
    return true;
}

fn munmap(addr: u64, len0: u64) u64 {
    if (addr & (PAGE - 1) != 0 or len0 == 0) return neg(EINVAL);
    return if (unmapRange(addr, addr + up(len0))) 0 else neg(EINVAL);
}

fn mremap(old: u64, oldlen0: u64, newlen0: u64, flags: u64, newaddr: u64) u64 {
    if (old & (PAGE - 1) != 0 or newlen0 == 0) return neg(EINVAL);
    if (flags & ~(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0) return neg(EINVAL);
    if (flags & MREMAP_DONTUNMAP != 0 and (flags & MREMAP_MAYMOVE == 0 or oldlen0 != newlen0)) return neg(EINVAL);
    const oldlen = up(oldlen0);
    const newlen = up(newlen0);
    if (oldlen == 0) return aliasView(old, newlen, flags, newaddr);
    // An old range that is not all mapped is EFAULT, as Linux's vma lookup.
    if (!inArea(old, old + oldlen)) return neg(EFAULT);
    coolIn(old, old + oldlen);
    const i = find(old);
    if (i == nreg or regs[i].kind == .free) return neg(EFAULT);
    if ((regs[i].kind == .view or regs[i].kind == .eof) and !regs[i].image) return moveView(old, oldlen, newlen, flags, newaddr);
    if (regs[i].kind != .anon or regs[i].image) return neg(EINVAL);
    if (regs[i].vdso) return moveVdso(i, old, oldlen, newlen, flags, newaddr);
    const prot = regs[i].prot;
    const name = regs[i].name;
    const nx = regs[i].noexec;
    const off = regs[i].off + (old - regs[i].lo);
    // The range may span regions (a mapping grown in place is two): all
    // anonymous, alike, and not code, whose sites branch to fixed trampolines.
    var j = i;
    while (true) : (j += 1) {
        const r = regs[j];
        if (r.kind == .free) return neg(EFAULT);
        if (r.kind != .anon or r.prot != prot or r.name != name or r.vdso or r.code or r.is_tramp or r.pinned or r.hot) return neg(EINVAL);
        if (r.hi >= old + oldlen) break;
        if (j + 1 == nreg or regs[j + 1].lo != r.hi) return neg(EINVAL);
    }
    if (flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) == 0) {
        if (newlen <= oldlen) {
            if (newlen < oldlen and !unmapRange(old + newlen, old + oldlen)) return neg(ENOMEM);
            return old;
        }
        if (inArea(old + oldlen, old + newlen) and !anyMapped(old + oldlen, old + newlen)) {
            if (carve(old + oldlen, old + newlen)) |k| {
                if (allocAnon(k, prot)) {
                    if (name != 0) nameRange(old + oldlen, old + newlen, name, off + oldlen);
                    if (nx) markNoexec(old + oldlen, old + newlen);
                    return old;
                }
            }
        }
        if (flags & MREMAP_MAYMOVE == 0) return neg(ENOMEM);
    } else if (flags & MREMAP_FIXED != 0 and (flags & MREMAP_MAYMOVE == 0 or newaddr & (PAGE - 1) != 0)) return neg(EINVAL);
    var dst: u64 = undefined;
    if (flags & MREMAP_FIXED != 0) {
        dst = mmap(newaddr, newlen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, 0, 0);
    } else {
        dst = mmap(0, newlen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, 0, 0);
    }
    if (@as(i64, @bitCast(dst)) < 0) return dst;
    stopPages(old, old + oldlen); // their traps stay behind
    if (prot & PROT_READ == 0) _ = protect(old, old + oldlen, PROT_READ);
    const n = @min(oldlen, newlen);
    @memcpy(@as([*]u8, @ptrFromInt(dst))[0..n], @as([*]const u8, @ptrFromInt(old))[0..n]);
    if (name != 0) nameRange(dst, dst + newlen, name, off);
    if (nx) markNoexec(dst, dst + newlen);
    // MREMAP_DONTUNMAP leaves the old range mapped, empty.
    if (flags & MREMAP_DONTUNMAP != 0) {
        _ = mmap(old, oldlen, prot, MAP_PRIVATE | MAP_ANON | MAP_FIXED, 0, 0);
    } else _ = unmapRange(old, old + oldlen);
    if (prot != PROT_READ | PROT_WRITE) _ = protect(dst, dst + newlen, prot);
    return dst;
}

// moveView is mremap of a file's or shared memory's mapping, [old,
// old+oldlen) of views of it and the part past the file's end: the same file
// mapped from the same offset in the new place, a growth reaching further
// into it, in place when the pages after it are free. A private one's pages
// holding their own copies carry them (carryCopies).
fn moveView(old: u64, oldlen: u64, newlen: u64, flags: u64, newaddr: u64) u64 {
    const i = find(old);
    const r = regs[i];
    const off = r.off + (old - r.lo);
    var sec: HANDLE = 0;
    var size: u64 = 0;
    var a = old;
    while (a < old + oldlen) {
        const j = find(a);
        if (j == nreg) return neg(EFAULT);
        const q = regs[j];
        if ((q.kind != .view and q.kind != .eof) or q.image or q.key != r.key or q.prot != r.prot or q.lazy != r.lazy or q.file != r.file or q.off + (a - q.lo) != off + (a - old))
            return neg(EINVAL);
        if (q.kind == .view and q.size > size) {
            sec = q.sec;
            size = q.size;
        }
        a = q.hi;
    }
    if (flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) == 0) {
        if (newlen <= oldlen) {
            if (newlen < oldlen and !unmapRange(old + newlen, old + oldlen)) return neg(ENOMEM);
            return old;
        }
        if (inArea(old + oldlen, old + newlen) and !anyMapped(old + oldlen, old + newlen)) {
            if (carve(old + oldlen, old + newlen)) |k| {
                if (placeView(k, old + oldlen, newlen - oldlen, sec, size, off + oldlen, &r)) return old;
                _ = unmapRange(old + oldlen, old + newlen);
            }
        }
        if (flags & MREMAP_MAYMOVE == 0) return neg(ENOMEM);
    } else if (flags & MREMAP_FIXED != 0 and (flags & MREMAP_MAYMOVE == 0 or newaddr & (PAGE - 1) != 0)) return neg(EINVAL);
    var lo: u64 = undefined;
    if (flags & MREMAP_FIXED != 0) {
        if (newaddr < old + oldlen and old < newaddr + newlen) return neg(EINVAL);
        lo = newaddr;
        if (!inArea(lo, lo + newlen) and !reserveAt(lo, lo + newlen)) return neg(ENOMEM);
        if (anyMapped(lo, lo + newlen) and !unmapRange(lo, lo + newlen)) return neg(ENOMEM);
    } else {
        lo = freeSpan(newlen + guard(newlen), PAGE) orelse newArea(newlen + guard(newlen)) orelse return neg(ENOMEM);
    }
    const k = carve(lo, lo + newlen) orelse return neg(ENOMEM);
    if (!placeView(k, lo, newlen, sec, size, off, &r) or (r.lazy & LAZY_PRIV != 0 and !carryCopies(old, @min(oldlen, newlen), lo))) {
        _ = unmapRange(lo, lo + newlen);
        return neg(ENOMEM);
    }
    // MREMAP_DONTUNMAP leaves the old range mapped: a shared one as it is,
    // a private one showing the file again, its own copies gone with the
    // move.
    if (flags & MREMAP_DONTUNMAP == 0 or r.lazy & LAZY_PRIV != 0) {
        _ = unmapRange(old, old + oldlen);
        if (flags & MREMAP_DONTUNMAP != 0) {
            const k2 = carve(old, old + oldlen) orelse return lo;
            _ = placeView(k2, old, oldlen, sec, size, off, &r);
        }
    }
    return lo;
}

// carryCopies gives the pages of the private view at dst the copies of
// their own the pages of [old, old+n) hold.
fn carryCopies(old: u64, n: u64, dst: u64) bool {
    var a = old;
    while (a < old + n) : (a += PAGE) {
        const i = find(a);
        if (i == nreg or regs[i].kind != .view or !regs[i].dirtied or !ownCopy(a)) continue;
        const hp = lazyProt(a) orelse continue;
        if (!lets(hp, false)) continue;
        const d = a - old + dst;
        if (!setProt(d, PAGE_READWRITE)) return false;
        @memcpy(@as([*]u8, @ptrFromInt(d))[0..PAGE], @as([*]const u8, @ptrFromInt(a))[0..PAGE]);
        if (hp != PAGE_READWRITE and !setProt(d, hp)) return false;
        regs[find(d)].dirtied = true;
    }
    return true;
}

// ownCopy reports whether the view page at a holds a copy of its own, not
// the section's page: the working set's Shared bit is clear.
fn ownCopy(a: u64) bool {
    var ws = [2]usize{ a, 0 };
    if (NtQueryVirtualMemory(SELF, 0, 4, @ptrCast(&ws), @sizeOf(@TypeOf(ws)), null) < 0) return true;
    return ws[1] & (1 << 15) == 0;
}

// placeView makes free region k, [lo, lo+len), a view of section sec (size
// bytes, 0: none) from voff with the fields of r's mapping, the part past
// the section's end a past-the-end region.
fn placeView(k: usize, lo: u64, len: u64, sec: HANDLE, size: u64, voff: u64, r: *const Region) bool {
    const vlen = if (sec == 0) 0 else @min(len, up(size -| voff));
    if (vlen < len) {
        if (vlen != 0 and !splitFree(k, lo + vlen)) return false;
        if (!toEof(if (vlen != 0) k + 1 else k, r.*, voff + vlen)) return false;
    }
    if (vlen == 0) return true;
    if (!mapView(k, sec, voff, r.prot, r.key, size, r.wmax, r.lazy)) return false;
    regs[k].file = r.file;
    regs[k].name = r.name;
    regs[k].noexec = r.noexec;
    regs[k].fh = r.fh;
    regs[k].shm = r.shm;
    regs[k].paged = r.paged;
    holdPaged(regs[k], 0, r.prot, lo, lo + vlen);
    bornFrozen(k);
    return true;
}

// moveVdso moves the vDSO, as Linux lets CRIU do, whole and to its own size:
// a fresh copy at newaddr, rewritten for where it is, so it still runs.
fn moveVdso(i: usize, old: u64, oldlen: u64, newlen: u64, flags: u64, newaddr: u64) u64 {
    if (regs[i].lo != old or regs[i].hi != old + oldlen or newlen != oldlen) return neg(EINVAL);
    if (flags & MREMAP_FIXED == 0) return old;
    if (flags & MREMAP_MAYMOVE == 0 or newaddr & (PAGE - 1) != 0) return neg(EINVAL);
    if (newaddr < old + oldlen and old < newaddr + newlen) return neg(EINVAL);
    const dst = mmap(newaddr, newlen, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, VDSO_FD, 0);
    if (@as(i64, @bitCast(dst)) < 0) return dst;
    markVdso(dst, dst + newlen);
    _ = unmapRange(old, old + oldlen);
    return dst;
}

// VDSO_FD names the vDSO to the supervisor's code mapping (sandbox vdsoFD),
// which fills it from its image; a guest fd, an int, never is.
const VDSO_FD: u64 = 1 << 32;

// mapVdso maps the guest's vDSO, which fits a page, and returns where, or 0.
pub fn mapVdso() u64 {
    acquire();
    defer releaseLock();
    const lo = mmap(0, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, VDSO_FD, 0);
    if (@as(i64, @bitCast(lo)) < 0) return 0;
    markVdso(lo, lo + PAGE);
    return lo;
}

fn markVdso(lo: u64, hi: u64) void {
    if (!splitAt(lo) or !splitAt(hi)) return;
    var i = find(lo);
    while (i < nreg and regs[i].lo < hi) : (i += 1) regs[i].vdso = true;
}

// aliasView maps the shared memory at old a second time, newlen bytes of it
// from there, as mremap with no old size does (Linux takes it only of shared
// memory, and only to move): a view of the same section, where the caller
// asks or anywhere.
fn aliasView(old: u64, newlen: u64, flags: u64, newaddr: u64) u64 {
    if (flags & MREMAP_MAYMOVE == 0) return neg(EINVAL);
    const i = find(old);
    if (i == nreg or (regs[i].kind != .view and !regs[i].hot) or regs[i].cow) return neg(EINVAL);
    const r = regs[i];
    var lo: u64 = undefined;
    if (flags & MREMAP_FIXED != 0) {
        if (newaddr & (PAGE - 1) != 0) return neg(EINVAL);
        lo = newaddr;
        if (!inArea(lo, lo + newlen) and !reserveAt(lo, lo + newlen)) return neg(ENOMEM);
        if (anyMapped(lo, lo + newlen) and !unmapRange(lo, lo + newlen)) return neg(ENOMEM);
    } else {
        lo = freeSpan(newlen + guard(newlen), PAGE) orelse newArea(newlen + guard(newlen)) orelse return neg(ENOMEM);
    }
    const k = carve(lo, lo + newlen) orelse return neg(ENOMEM);
    if (!mapView(k, r.sec, r.off + (old - r.lo), r.prot, r.key, r.size, r.wmax, r.lazy)) {
        _ = release(k, lo, lo + newlen);
        return neg(ENOMEM);
    }
    regs[k].file = r.file;
    regs[k].name = r.name;
    regs[k].noexec = r.noexec;
    regs[k].shm = r.shm;
    bornFrozen(k);
    return lo;
}

fn madvise(addr: u64, len0: u64, advice: u64) u64 {
    if (addr & (PAGE - 1) != 0) return neg(EINVAL);
    switch (advice) {
        // NORMAL RANDOM SEQUENTIAL DONTFORK DOFORK MERGEABLE UNMERGEABLE
        // HUGEPAGE NOHUGEPAGE DONTDUMP DODUMP WIPEONFORK KEEPONFORK: a
        // mapping's flags.
        0, 1, 2, 10...19 => {
            const n = len0 +% PAGE -% 1 & ~(PAGE - 1);
            if (n < len0 or addr +% n < addr) return neg(EINVAL);
            if (n == 0) return 0;
            return @bitCast(vmflags.advise(ents(), addr, addr + n, advice).?);
        },
        MADV_DONTNEED => {},
        else => return 0,
    }
    discard(addr, addr + up(len0));
    return 0;
}

// discard gives the private anonymous memory of [addr, hi) fresh pages.
fn discard(addr: u64, hi: u64) void {
    var a = addr;
    while (a < hi) {
        const i = find(a);
        if (i == nreg) break;
        const end = @min(hi, regs[i].hi);
        if (regs[i].kind == .anon and regs[i].prot != 0 and !regs[i].code and !regs[i].is_tramp and !regs[i].pinned and !regs[i].hot and !regs[i].image) {
            // Linux refills dropped anonymous pages with zeros; code made
            // executable at run time runs only once rewritten again.
            dropOwn(a, end, false);
            var b: usize = a;
            var s: usize = end - a;
            _ = NtFreeVirtualMemory(SELF, &b, &s, MEM_DECOMMIT);
            b = a;
            s = end - a;
            _ = NtAllocateVirtualMemory(SELF, &b, 0, &s, MEM_COMMIT, hostProt(i, regs[i].prot));
        }
        a = end;
    }
}

// msync writes a shared mapping's dirty pages to its file. As on Linux, an
// unmapped page in the range is ENOMEM, and MS_SYNC has the supervisor write
// the part of a non-host file's backing the range maps back to the file (a
// non-backing key is ignored there); MS_ASYNC and MS_INVALIDATE have nothing
// more to do, every mapping of a file sharing its pages.
fn msync(addr: u64, len0: u64, flags: u64) u64 {
    const MS_ASYNC: u64 = 1;
    const MS_INVALIDATE: u64 = 2;
    const MS_SYNC: u64 = 4;
    if (addr & (PAGE - 1) != 0 or flags & ~(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0) return neg(EINVAL);
    if (flags & MS_ASYNC != 0 and flags & MS_SYNC != 0) return neg(EINVAL);
    const hi = addr + up(len0);
    var res: u64 = 0;
    var a = addr;
    while (a < hi) {
        const i = find(a);
        if (i == nreg) break;
        if (regs[i].kind == .free) return neg(ENOMEM);
        const end = @min(hi, regs[i].hi);
        if (regs[i].kind == .view) {
            // A lazy shared view's written pages are read-only again before
            // the write-back, so a store after it marks them dirty again.
            if (regs[i].lazy & LAZY_SH != 0 and flags & MS_SYNC != 0) downLocked(a, end, .ro);
            var b: usize = a;
            var s: usize = end - a;
            var iosb: [2]usize = .{ 0, 0 };
            _ = NtFlushVirtualMemory(SELF, &b, &s, &iosb);
            if (regs[i].file and flags & MS_SYNC != 0) {
                const foff = regs[i].off + (a - regs[i].lo);
                // The write-back has the other processes' stubs re-arm their
                // views of the file (lazyRange), which takes their locks.
                const key = regs[i].key;
                releaseLock();
                const r = root.request(LC_SYNCBACKING, .{ key, foff, foff + (end - a), 0, 0, 0 });
                acquire();
                if (r > ~@as(u64, 4095) and res == 0) res = r;
            }
        }
        a = end;
    }
    return res;
}

// fileMapped reports whether some view or past-the-end region of the file with
// key is still mapped.
fn fileMapped(key: u64) bool {
    for (regs[0..nreg]) |r| {
        if (r.file and r.key == key and (r.kind == .view or r.kind == .eof)) return true;
    }
    return false;
}

fn brk(want: u64) u64 {
    if (want < brk_base or want > brk_limit) return brk_cur;
    const have = up(brk_cur);
    const need = up(want);
    var b: usize = undefined;
    var s: usize = undefined;
    if (need > have) {
        b = have;
        s = need - have;
        if (NtAllocateVirtualMemory(SELF, &b, 0, &s, MEM_COMMIT, 0x04) < 0) return brk_cur;
    } else if (need < have) {
        b = need;
        s = have - need;
        _ = NtFreeVirtualMemory(SELF, &b, &s, MEM_DECOMMIT);
    }
    brk_cur = want;
    return want;
}

// stubPage commits a page of the areas with prot, in branch range of addr, for
// the stub itself: for an addr deep inside them, where the host has nothing
// free in range. The guest never unmaps or changes it.
pub fn stubPage(addr: u64, prot: u32) ?u64 {
    return stubPageWithin(addr, prot, REACH);
}

// stubPageAny is stubPage's page, from anywhere in the areas.
pub fn stubPageAny(prot: u32) ?u64 {
    return stubPageWithin(0, prot, std.math.maxInt(u64));
}

fn stubPageWithin(addr: u64, prot: u32, reach: u64) ?u64 {
    acquire();
    defer releaseLock();
    if (spanWithin(addr, addr + 4, PAGE, reach)) |c| {
        if (carve(c, c + PAGE)) |k| {
            var b: usize = c;
            var s: usize = PAGE;
            if (NtAllocateVirtualMemoryEx(SELF, &b, &s, MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, prot, null, 0) >= 0) {
                regs[k].kind = .anon;
                regs[k].prot = PROT_READ | PROT_WRITE | PROT_EXEC;
                regs[k].pinned = true;
                return c;
            }
        }
    }
    // Nothing free in range: hand out a page of a pool staked earlier, beside
    // the executable region holding addr (ensurePool).
    return poolPage(addr, prot, reach);
}

// poolPage commits and returns a page of a pool within reach of addr.
fn poolPage(addr: u64, prot: u32, reach: u64) ?u64 {
    const r: i64 = if (reach > std.math.maxInt(i64)) std.math.maxInt(i64) else @intCast(reach);
    for (pools[0..npool]) |*p| {
        if (p.used + PAGE > POOL_BYTES) continue;
        const page = p.base + p.used;
        const d: i64 = @bitCast(page -% addr);
        if (d < -r or d > r) continue;
        var b: usize = page;
        var s: usize = PAGE;
        if (NtAllocateVirtualMemory(SELF, &b, 0, &s, MEM_COMMIT, prot) < 0) continue;
        p.used += PAGE;
        return page;
    }
    return null;
}

// ensurePool makes sure a pool with a free page is within branch range of all
// of [lo, hi), staking one in the free space beside it if there is none. The
// caller holds the memory lock; arm64 only.
fn ensurePool(lo: u64, hi: u64) void {
    if (@import("builtin").cpu.arch != .aarch64) return;
    var a = lo;
    while (a < hi) : (a += REACH / 2) ensurePoolAt(a);
    ensurePoolAt(hi - 1);
}

fn poolReaches(base: u64, addr: u64) bool {
    const d0: i64 = @bitCast(base -% addr);
    const d1: i64 = @bitCast((base + POOL_BYTES) -% addr);
    const r: i64 = @intCast(REACH);
    return d0 >= -r and d0 <= r and d1 >= -r and d1 <= r;
}

fn ensurePoolAt(addr: u64) void {
    for (pools[0..npool]) |p| {
        if (p.used + PAGE <= POOL_BYTES and poolReaches(p.base, addr)) return;
    }
    if (npool == MAXPOOL) return;
    const c = spanWithin(addr, addr + 1, POOL_BYTES, REACH) orelse return;
    const k = carve(c, c + POOL_BYTES) orelse return;
    if (!allocAnon(k, 0)) return; // reserved, uncommitted; poolPage commits as needed
    regs[k].pinned = true;
    pools[npool] = .{ .base = c, .used = 0 };
    npool += 1;
}

// pastEof reports whether a faulting access at addr (of Windows' kind: 0
// read, 1 write, 8 execute) lies past the end of the file a shared mapping
// holds, with a protection that allows it: Linux raises SIGBUS there, not
// SIGSEGV.
pub fn pastEof(addr: u64, access: u64) bool {
    const bus = blocks.mine().lazy_bus;
    if (bus != 0 and bus == addr & ~(PAGE - 1)) return true;
    acquire();
    defer releaseLock();
    const i = find(addr);
    if (i == nreg or regs[i].kind != .eof) return false;
    return regs[i].prot & accessProt(access) != 0;
}

// accessProt is the protection an access of Windows' kind (0 read, 1 write,
// 8 execute) needs.
fn accessProt(access: u64) u64 {
    return switch (access) {
        1 => PROT_WRITE,
        8 => PROT_EXEC,
        else => PROT_READ,
    };
}

// sharedKey names the futex word at addr for the supervisor when it lies in a
// shared view: the view's key and the word's offset in its section.
pub fn sharedKey(addr: u64) ?[2]u64 {
    acquire();
    defer releaseLock();
    const i = find(addr);
    if (i == nreg or (regs[i].kind != .view and !regs[i].hot) or regs[i].key == 0) return null;
    return .{ regs[i].key, regs[i].off + (addr - regs[i].lo) };
}

// MapEnt is one guest mapping for /proc/<pid>/maps, as the darwin stub
// reports it: attr packs the Linux protection (bits 0-2), MAP_SHARED (bit 3)
// and the kind (bits 8+: 1 anonymous, 2 file, 4 heap). The supervisor adds
// the images and the main stack, which it placed.
pub const MapEnt = extern struct { lo: u64, hi: u64, off: u64, aux: u64, attr: u64 };

// maps writes the mappings that end above from, in address order, each split
// where its VMA flags change (vmflags.zig) and carrying them, as up to cap
// entries into out, and sets next to where the following call resumes (0
// when done). Besides the regions, they are the heap and the main stack.
pub fn maps(out: [*]MapEnt, cap: usize, from: u64, next: *u64) u64 {
    acquire();
    defer releaseLock();
    return mapsLocked(out, cap, from, next, true);
}

fn mapsLocked(out: [*]MapEnt, cap: usize, from: u64, next: *u64, split: bool) u64 {
    next.* = 0;
    var l = Lister{ .out = out, .cap = cap, .from = from, .next = next, .split = split };
    var xs: [33]MapEnt = undefined;
    var nx: usize = 0;
    if (brk_cur > brk_base) {
        xs[0] = .{ .lo = brk_base, .hi = up(brk_cur), .off = 0, .aux = 0, .attr = 4 << 8 | PROT_READ | PROT_WRITE };
        nx = 1;
    }
    if (stackSpan()) |st| {
        xs[nx] = .{ .lo = st[0], .hi = st[1], .off = 0, .aux = 0, .attr = 7 << 8 | stk_prot };
        nx += 1;
    }
    std.sort.insertion(MapEnt, xs[0..nx], {}, entLess);
    var x: usize = 0;
    for (regs[0..nreg]) |r| {
        if (r.kind == .free or r.pinned or r.stk) continue;
        if (r.image and r.mkind == 0) continue;
        while (x < nx and xs[x].lo < r.lo) : (x += 1) {
            if (!l.put(xs[x])) return l.n;
        }
        const e: MapEnt = if (r.image) .{ .lo = r.lo, .hi = r.hi, .off = r.off, .aux = 0, .attr = @as(u64, r.mkind) << 8 | (r.prot & 7) } else blk: {
            const view = r.kind == .view or r.kind == .eof or r.hot;
            const shared: u64 = if (view and !r.cow and (r.prot & PROT_WRITE != 0 or !r.file)) 8 else 0;
            const kind: u64 = if (r.vdso) 8 else if (r.file or r.name != 0) 2 else 1;
            break :blk .{ .lo = r.lo, .hi = r.hi, .off = if (view or r.name != 0) r.off else 0, .aux = r.name, .attr = kind << 8 | shared | (r.prot & 7) };
        };
        if (!l.put(e)) return l.n;
    }
    while (x < nx) : (x += 1) {
        if (!l.put(xs[x])) return l.n;
    }
    return l.n;
}

fn entLess(_: void, a: MapEnt, b: MapEnt) bool {
    return a.lo < b.lo;
}

// Lister writes maps' entries, those that end above from.
const Lister = struct {
    out: [*]MapEnt,
    cap: usize,
    from: u64,
    next: *u64,
    split: bool,
    n: usize = 0,

    // put writes e, split where its flags change when l.split; false once
    // out is full.
    fn put(l: *Lister, e: MapEnt) bool {
        const k = e.attr >> 8;
        const filed = k == 2 or k == 5 or k == 6;
        var a = e.lo;
        while (a < e.hi) {
            const b = if (l.split) vmflags.edge(a, e.hi) else e.hi;
            if (b > l.from) {
                if (l.n == l.cap) {
                    l.next.* = a;
                    return false;
                }
                var p = e;
                p.lo = a;
                p.hi = b;
                if (filed) p.off = e.off + (a - e.lo);
                if (l.split) p.attr |= vmflags.at(a) << vmflags.SHIFT;
                l.out[l.n] = p;
                l.n += 1;
            }
            a = b;
        }
        return true;
    }
};

// linuxProt is the Linux PROT_* form of a host page protection.
fn linuxProt(p: u32) u64 {
    return switch (p & 0xff) {
        0x02 => PROT_READ,
        0x04, 0x08 => PROT_READ | PROT_WRITE,
        0x10 => PROT_EXEC,
        0x20 => PROT_READ | PROT_EXEC,
        0x40, 0x80 => PROT_READ | PROT_WRITE | PROT_EXEC,
        else => 0,
    };
}

// ---- the main stack ----------------------------------------------------------
//
// The main stack is as Linux sets it up (setup_arg_pages) and grows it
// (expand_stack): the supervisor commits its first pages at the top of an
// area of its own (sandbox's allocStack), and below them guard pages as far
// as RLIMIT_STACK reaches. A touch of one, by the guest or the stub, opens
// it: the host grows a thread's stack so within the range its TEB gives
// (DeallocationStack up), and the fault handler opens any other
// (stackFault). The stack reaches down to its lowest open page. The guard
// pages are kept to the limit as it is now (setStackLimit), and out of
// stack_guard_gap above an accessible mapping below (restack); the rest of
// the area is free for the guest to map in, but by a hint: mmap leaves the
// gap and the stack alone, and goes elsewhere unasked. The area starts at
// STACK_AREA and extends down where the host has room: to the limit, up to
// STACK_EAGER; past that, unlimited too, as the stack reaches the area's
// bottom or a fault lands below it with nothing mapped between (stackMore).

pub const LC_STACK_LIMIT: u64 = 0x4c430042; // () -> RLIMIT_STACK's soft limit in bytes (sandbox/stacklimit_stub.go)
const STACK_AREA: u64 = 128 << 20; // sandbox's stackArea
const STACK_EAGER: u64 = 1 << 30;
const GUARD_GAP: u64 = 256 * PAGE;
// The dispatch margin: committed, writable host scratch kept just below the
// stack's lowest growable page. Windows on arm64 builds an exception frame
// below the faulting sp and fast-fails if sp is off the TEB stack or nothing is
// mapped below it, so a guest that drops sp to its stack's limit in one step
// (CRuby reserve_stack's VLA) and faults there has no backing for the frame and
// dies raw. Kept small: it is below RLIMIT_STACK (host scratch, not guest
// stack), and a guest access further below still lands in the unmapped area, a
// SIGSEGV as Linux requires. Four pages hold the kernel's exception frame plus
// this handler's own frames.
const STACK_MARGIN: u64 = 4 * PAGE;
var stk_lo: u64 = 0;
var stk_top: u64 = 0;
var stk_prot: u64 = PROT_READ | PROT_WRITE;
var stk_rlim: u64 = 8 << 20;
var stk_teb: u64 = 0; // the main thread's TEB, whose DeallocationStack bounds the host's growing
var stk_marg_lo: u64 = 0; // the dispatch margin below the stack, when set
var stk_marg_hi: u64 = 0;

// adoptStack takes the stack's area, which ends at top, into the table, the
// stack executable when x, and gives the main thread's TEB at teb the
// stack's range.
pub fn adoptStack(top: u64, x: bool, teb: u64) bool {
    var mi: MemInfo = undefined;
    if (NtQueryVirtualMemory(SELF, top - 1, 0, &mi, @sizeOf(MemInfo), null) < 0) return false;
    const v = mi.alloc_base;
    var floor = v;
    if (NtQueryVirtualMemory(SELF, v - 1, 0, &mi, @sizeOf(MemInfo), null) >= 0 and mi.state == MEM_COMMIT_STATE and mi.protect & PAGE_GUARD != 0) floor = mi.alloc_base;
    stk_lo = top - STACK_AREA;
    stk_top = top;
    if (x) stk_prot |= PROT_EXEC;
    stk_teb = teb;
    var i: usize = 0;
    while (i < nreg and regs[i].lo < stk_lo) : (i += 1) {}
    if (stk_lo < floor) {
        if (!insertAt(i, .{ .lo = stk_lo, .hi = floor, .kind = .free, .prot = 0, .sec = 0, .off = 0 })) return false;
        i += 1;
    }
    if (floor < v) {
        if (!insertAt(i, .{ .lo = floor, .hi = v, .kind = .anon, .prot = stk_prot, .sec = 0, .off = 0, .stk = true })) return false;
        i += 1;
    }
    if (!insertAt(i, .{ .lo = v, .hi = top, .kind = .anon, .prot = stk_prot, .sec = 0, .off = 0, .stk = true })) return false;
    addArea(stk_lo, top);
    stk_rlim = root.request(LC_STACK_LIMIT, .{ 0, 0, 0, 0, 0, 0 });
    tebSet(0x08, top);
    tebSet(0x10, v);
    tebSet(0x1478, floor);
    restack();
    return true;
}

fn tebSet(off: u64, v: u64) void {
    if (stk_teb != 0) @as(*volatile u64, @ptrFromInt(stk_teb + off)).* = v;
}

// stackFrom is the stack's lowest open page: its bottom. The lock is held.
fn stackFrom() u64 {
    var a = stk_lo;
    while (a < stk_top) {
        const i = find(a);
        if (i == nreg) return stk_top;
        if (!regs[i].stk) {
            a = regs[i].hi;
            continue;
        }
        var mi: MemInfo = undefined;
        if (NtQueryVirtualMemory(SELF, a, 0, &mi, @sizeOf(MemInfo), null) < 0) return stk_top;
        if (mi.state == MEM_COMMIT_STATE and mi.protect & PAGE_GUARD == 0) return a;
        a = @min(mi.base + mi.size, regs[i].hi);
    }
    return stk_top;
}

// stackSpan is the stack, from its bottom up through the regions of it
// above; null when it is gone. The lock is held.
noinline fn stackSpan() ?[2]u64 {
    if (stk_top == 0) return null;
    const lo = stackFrom();
    var hi = lo;
    while (hi < stk_top) {
        const i = find(hi);
        if (i == nreg or !regs[i].stk) break;
        hi = regs[i].hi;
    }
    return if (hi > lo) .{ lo, hi } else null;
}

// stackGuarded reports whether [lo, hi) holds guard pages below the stack,
// which a mapping there takes over. The lock is held.
fn stackGuarded(lo: u64, hi: u64) bool {
    return stk_top != 0 and lo < stk_top and hi > stk_lo;
}

// dropGuards gives the guard pages below the stack in [lo, hi) back to the
// area. The lock is held.
fn dropGuards(lo: u64, hi: u64) void {
    if (!stackGuarded(lo, hi)) return;
    const end = @min(hi, stackFrom());
    var a = @max(lo, stk_lo);
    while (a < end) {
        const i = find(a);
        if (i == nreg) return;
        const e = @min(regs[i].hi, end);
        if (regs[i].stk) _ = release(i, a, e);
        a = e;
    }
}

// nearStack reports whether a change to [lo, hi) may move how low the stack
// may grow.
fn nearStack(lo: u64, hi: u64) bool {
    return stk_top != 0 and lo < stk_top and hi > stk_lo -| GUARD_GAP;
}

// restack keeps the guard pages below the stack to how low it may grow now
// (acct_stack_growth, and expand_downwards' stack_guard_gap). The lock is
// held.
fn restack() void {
    if (stk_top == 0) return;
    dropMargin();
    const v = stackFrom();
    // arm64 keeps room below the limit for the dispatch margin (see addMargin);
    // x86-64 has no margin, so it extends to the limit exactly.
    const marg: u64 = if (@import("builtin").cpu.arch == .aarch64) STACK_MARGIN else 0;
    if (stk_rlim <= STACK_EAGER and limitFloor() -| marg < stk_lo) extendStack(limitFloor() -| marg);
    var floor = @max(stk_lo, limitFloor());
    for (regs[0..nreg]) |r| {
        if (r.kind == .free or r.stk or r.hi > v) continue;
        floor = @max(floor, if (r.prot & 7 != 0) r.hi +| GUARD_GAP else r.hi);
    }
    floor = @min(floor, v);
    var a = stk_lo;
    while (a < floor) {
        const i = find(a);
        if (i == nreg) break;
        const e = @min(regs[i].hi, floor);
        if (regs[i].stk) _ = release(i, a, e);
        a = e;
    }
    a = floor;
    while (a < v) {
        const i = find(a);
        if (i == nreg) break;
        const e = @min(regs[i].hi, v);
        if (regs[i].kind == .free) {
            if (carve(a, e)) |k| {
                if (allocAnon(k, stk_prot)) {
                    regs[k].stk = true;
                    var b: usize = a;
                    var n: usize = e - a;
                    var old: u32 = 0;
                    _ = NtProtectVirtualMemory(SELF, &b, &n, 0x04 | PAGE_GUARD, &old);
                }
            }
        }
        a = e;
    }
    tebSet(0x1478, addMargin(floor));
}

// dropMargin gives the dispatch margin below the stack back to the area. It is
// not a stk region, so restack's own release loop leaves it. The lock is held.
fn dropMargin() void {
    if (stk_marg_hi == 0) return;
    var a = stk_marg_lo;
    while (a < stk_marg_hi) {
        const i = find(a);
        if (i == nreg) break;
        const e = @min(regs[i].hi, stk_marg_hi);
        if (regs[i].kind != .free) _ = release(i, a, e);
        a = e;
    }
    stk_marg_lo = 0;
    stk_marg_hi = 0;
}

// addMargin commits a small writable margin just below floor, within the area
// where it is free, and returns the stack's DeallocationStack: the margin's
// base when it took, else floor. Windows on arm64 builds an exception frame
// below the faulting sp and fast-fails if that sp is off the TEB stack or has
// nothing mapped below it; a guest that drops sp to its stack's limit in one
// step (CRuby reserve_stack) and faults there needs this backing for the fault
// to reach the handler at all. It is below RLIMIT_STACK, so it is host scratch
// for fault delivery, not guest stack: kept small so a guest access below the
// limit still lands in the unmapped area (SIGSEGV), as Linux requires.
fn addMargin(floor: u64) u64 {
    // arm64 only: x86-64 builds the exception frame fine with sp at the stack's
    // limit, so it needs no margin and keeps the limit exact.
    if (@import("builtin").cpu.arch != .aarch64) return floor;
    // Only when the stack can still grow down to its limit (floor is the limit,
    // not raised by a mapping below nor clamped to an over-limit stack): there
    // the guest's sp can sit at the limit and fault (reserve_stack). Otherwise
    // a fault near the bottom comes with sp high up, which dispatches anyway, and
    // a margin would wrongly open memory the limit forbids.
    if (floor != limitFloor() or floor <= stk_lo) return floor;
    const want = @max(stk_lo, floor -| STACK_MARGIN);
    if (want >= floor) return floor;
    const i = find(want);
    if (i >= nreg or regs[i].kind != .free or regs[i].hi < floor) return floor;
    const k = carve(want, floor) orelse return floor;
    if (!allocAnon(k, PROT_READ | PROT_WRITE)) return floor;
    regs[k].stk = false;
    stk_marg_lo = want;
    stk_marg_hi = floor;
    return want;
}

// setStackLimit keeps the guard pages to RLIMIT_STACK, now v: the
// supervisor's word as one of the guest's calls returns (REP_STACK) or, to a
// process with shared memory, at once (serveCode's codeStack).
pub fn setStackLimit(v: u64) u64 {
    acquire();
    defer releaseLock();
    stk_rlim = v;
    restack();
    return 0;
}

// limitFloor is how far down the limit lets the stack reach. The lock is held.
fn limitFloor() u64 {
    return stk_top -| (stk_rlim & ~(PAGE - 1));
}

// extendStack extends the stack's area down to lo, at the host's allocation
// granularity, where the host has nothing. The lock is held.
fn extendStack(lo: u64) void {
    var b: usize = lo & ~@as(u64, 0xffff);
    if (b >= stk_lo) return;
    b = (freeFrom(b) + 0xffff) & ~@as(u64, 0xffff);
    if (b >= stk_lo) return;
    var s: usize = stk_lo - b;
    if (NtAllocateVirtualMemoryEx(SELF, &b, &s, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01, null, 0) < 0) return;
    var i: usize = 0;
    while (i < nreg and regs[i].lo < stk_lo) : (i += 1) {}
    if (!insertAt(i, .{ .lo = b, .hi = b + s, .kind = .free, .prot = 0, .sec = 0, .off = 0 })) {
        var fb: usize = b;
        var fs: usize = 0;
        _ = NtFreeVirtualMemory(SELF, &fb, &fs, MEM_RELEASE);
        return;
    }
    addArea(b, b + s);
    stk_lo = b;
}

// stackMore extends the area below a stack past STACK_EAGER or unlimited, by
// STACK_AREA or down to the page at to when lower, within the limit, and
// reports whether it did. The lock is held.
fn stackMore(to: u64) bool {
    if (stk_top == 0 or stk_rlim <= STACK_EAGER or to < limitFloor()) return false;
    const was = stk_lo;
    extendStack(@max(limitFloor(), @min(to, stk_lo -| STACK_AREA)));
    if (stk_lo == was) return false;
    restack();
    return true;
}

// bareBelow reports whether nothing is mapped from page up to the stack: a
// fault there is the stack's to grow over. The lock is held.
fn bareBelow(page: u64) bool {
    return page < stk_lo and freeFrom(page) == page;
}

// freeFrom is the lowest address from lo up from which the host has nothing
// up to the stack's area, which it is when there is none.
fn freeFrom(lo: u64) u64 {
    var a = lo;
    while (a < stk_lo) {
        var mi: MemInfo = undefined;
        if (NtQueryVirtualMemory(SELF, a, 0, &mi, @sizeOf(MemInfo), null) < 0) return stk_lo;
        const end = mi.base + mi.size;
        if (mi.state == MEM_FREE_STATE and end >= stk_lo) return a;
        a = end;
    }
    return stk_lo;
}

// stackFault handles exception code at rec's address on the stack, raised
// by guest code when guest: a guard page below it touched, which the host
// opened already but for a thread whose TEB does not hold the stack's
// range; the bottom of its area reached; or, past it, an access with nothing
// mapped between. It reports whether the access may run again.
pub fn stackFault(code: u32, rec: *const win.EXCEPTION_RECORD, guest: bool) bool {
    const STATUS_GUARD_PAGE_VIOLATION: u32 = 0x80000001;
    const STATUS_STACK_OVERFLOW: u32 = 0xC00000FD;
    const STATUS_ACCESS_VIOLATION: u32 = 0xC0000005;
    if (code == STATUS_ACCESS_VIOLATION) {
        if (!guest or rec.NumberParameters < 2 or stk_top == 0) return false;
        const a = rec.ExceptionInformation[1];
        if (a >= @atomicLoad(u64, &stk_lo, .monotonic)) return false;
        acquire();
        defer releaseLock();
        return bareBelow(a & ~(PAGE - 1)) and stackMore(a & ~(PAGE - 1));
    }
    if (code != STATUS_GUARD_PAGE_VIOLATION and code != STATUS_STACK_OVERFLOW) return false;
    if (rec.NumberParameters < 2) return code == STATUS_STACK_OVERFLOW;
    const a = rec.ExceptionInformation[1];
    if (stk_top == 0 or a < stk_lo or a >= stk_top) return false;
    if (code == STATUS_STACK_OVERFLOW and guest) {
        acquire();
        defer releaseLock();
        _ = stackMore(stk_lo);
    }
    return true;
}

// mappedAt reports whether the guest has a mapping at a, for a fault there:
// SEGV_ACCERR if so, else SEGV_MAPERR. It reads the table unlocked, as the
// faulting thread may hold the lock.
pub fn mappedAt(a: u64) bool {
    var mi: MemInfo = undefined;
    if (NtQueryVirtualMemory(SELF, a, 0, &mi, @sizeOf(MemInfo), null) < 0) return false;
    if (mi.state == MEM_COMMIT_STATE) return true;
    if (mi.state == MEM_FREE_STATE) return false;
    const i = find(a);
    return i < nreg and regs[i].kind != .free;
}

// ---- locked memory and the flags madvise sets, kept as vmflags.zig keeps
// them under the lock. What the caller may lock is the supervisor's to say
// (LC_MEMLOCK). Committed memory has its backing already, so locking faults
// nothing in.

const LC_MEMLOCK: u64 = 0x4c430041; // () -> RLIMIT_MEMLOCK bytes the caller may lock, vmflags.UNLIMITED, or -EPERM

var ent_buf: [MAXREG + 64]MapEnt = undefined;

// ents lists every mapping in address order. lock held.
fn ents() []const vmflags.Ent {
    var next: u64 = 0;
    const n = mapsLocked(&ent_buf, ent_buf.len, 0, &next, false);
    return @ptrCast(ent_buf[0..n]);
}

fn memlock() i64 {
    return @bitCast(root.request(LC_MEMLOCK, .{ 0, 0, 0, 0, 0, 0 }));
}

fn lockCall(nr: u64, a: [6]u64) u64 {
    if (nr == NR.mlock2 and a[2] & ~@as(u64, 1) != 0) return neg(EINVAL);
    const limit: i64 = if (nr == NR.munlock or nr == NR.munlockall) 0 else memlock();
    acquire();
    defer releaseLock();
    const r: i64 = switch (nr) {
        NR.mlock => vmflags.mlock(ents(), a[0], a[1], vmflags.LOCKED, limit, PAGE),
        NR.mlock2 => vmflags.mlock(ents(), a[0], a[1], vmflags.LOCKED | (if (a[2] != 0) vmflags.ONFAULT else 0), limit, PAGE),
        NR.munlock => vmflags.munlock(ents(), a[0], a[1], PAGE),
        NR.mlockall => vmflags.mlockall(ents(), a[0], limit, PAGE),
        else => blk: {
            vmflags.munlockall();
            break :blk 0;
        },
    };
    return @bitCast(r);
}

// prelock checks what a call that maps memory may lock, as do_mmap does
// MAP_LOCKED and mlockall(MCL_FUTURE)'s lock (mlock_future_ok), brk its
// growth and mremap a locked mapping's (vma_to_resize), and sets lk to the
// lock flags a new mapping takes. Non-null is the call's answer.
fn prelock(nr: u64, a: [6]u64, lk: *u64) ?u64 {
    if (nr != NR.mmap and nr != NR.brk and nr != NR.mremap) return null;
    acquire();
    const def = vmflags.t.def;
    const f = if (nr == NR.mremap) vmflags.at(a[0]) else 0;
    const cur = brk_cur;
    releaseLock();
    const explicit = nr == NR.mmap and a[3] & MAP_LOCKED != 0;
    var grow: u64 = 0;
    if (nr == NR.mmap) {
        if (!explicit and def & vmflags.LOCKED == 0) return null;
    } else if (nr == NR.brk) {
        if (def & vmflags.LOCKED == 0 or a[0] < brk_base or a[0] > brk_limit) return null;
        grow = up(a[0]) -| up(cur);
    } else {
        if (f & vmflags.LOCKED == 0) return null;
        grow = (a[2] +% PAGE -% 1 & ~(PAGE - 1)) -| up(a[1]);
    }
    if (nr != NR.mmap and grow == 0) return null;
    const limit = memlock();
    acquire();
    defer releaseLock();
    if (nr == NR.mmap) {
        const r = vmflags.mapLock(explicit, a[1], limit, PAGE);
        if (r < 0) return @bitCast(r);
        lk.* = @intCast(r);
    } else if (!vmflags.fits(grow, limit, PAGE)) return if (nr == NR.brk) brk_cur else neg(EAGAIN);
    return null;
}

// forkDone takes a fork child's MADV_DONTFORK ranges away and gives its
// MADV_WIPEONFORK ranges fresh memory, as dup_mmap does, once it has checked
// in; the rest of its flags it keeps, but the locks.
pub fn forkDone() void {
    acquire();
    defer releaseLock();
    var i: usize = 0;
    while (i < vmflags.t.n) : (i += 1) {
        const r = vmflags.t.r[i];
        if (r.f & vmflags.DONTCOPY != 0) {
            _ = unmapRange(r.lo, r.hi);
        } else if (r.f & vmflags.WIPE != 0) discard(r.lo, r.hi);
    }
    vmflags.forked();
}

// lockAll and unlockAll hold the region table across a fork, so the child's
// copy is not caught mid-update by another thread. The hot pages cool first:
// the child shares their memory, not a copy of their shadows.
pub fn lockAll() void {
    acquire();
    registered.n = 0; // the child shares the memory: what is held is held anew, the child told
    var i: usize = 0;
    while (i < nreg) : (i += 1) {
        if (regs[i].hot) _ = cool(i);
    }
}

pub fn unlockAll() void {
    releaseLock();
}

// iovLen sums the lengths of the cnt iovecs at iov, for a write the stub
// serves itself. It reads them under the lock, so no munmap pulls them away,
// and only from readable guest memory; null leaves the call to the
// supervisor, which reports the fault. As on Linux, a length past ssize_t is
// EINVAL and the total stops at MAX_RW_COUNT.
pub const MAX_RW_COUNT: u64 = 0x7ffff000;

pub fn iovLen(iov: u64, cnt: u64) ?u64 {
    if (cnt > 1024) return neg(EINVAL);
    const n = cnt * 16;
    if (n == 0) return 0;
    acquire();
    defer releaseLock();
    if (!readable(iov, n)) return null;
    const v: [*]const u64 = @ptrFromInt(iov);
    var total: u64 = 0;
    var i: usize = 0;
    while (i < cnt) : (i += 1) {
        const len = v[2 * i + 1];
        if (len > std.math.maxInt(i64)) return neg(EINVAL);
        total += @min(len, MAX_RW_COUNT - total);
    }
    return total;
}

// ---- lazy mappings ----------------------------------------------------------
//
// A non-host file's mappings are views of its backing (sandbox/pager.go),
// whose pages the supervisor fills from the file on demand. A page's host
// protection is its state: no access is closed, read-only open, the guest's
// protection full. The first touch of a closed page asks the supervisor
// (LC_PAGER) to fill the file's window around it and opens the pages that then
// hold the file's bytes. A shared writable view's page opens read-only, so its
// first store asks again, for the supervisor to hold the page dirty; msync
// re-arms it. A private view is copy-on-write: until its first store to a page
// it sees the file's changes, as Linux's page cache does, and the store takes
// the page's own copy. Such a view is never mapped again while a page holds
// its own copy (dirtied): it turns into memory of its own first (snapView).
// The supervisor's copies stop at a closed page and have it opened
// (REP_LAZYFIND, REP_LAZYOPEN); a page wholly past the end of the file faults
// SIGBUS.
pub const LC_PAGER: u64 = 0x4c430040; // (key, file offset, op, length) -> PG_BUS, or the ready run around the offset
const LAZY_SH: u8 = 1;
const LAZY_PRIV: u8 = 2;
const PG_READ: u64 = 0; // fill the page's window
const PG_WRITE: u64 = 1; // fill it and hold the page writable
const PG_FILL: u64 = 2; // fill [offset, offset+length)
const PG_LET: u64 = 3; // [offset, offset+length) is held writable no longer
const PG_HOLD: u64 = 4; // hold [offset, offset+length) writable
const PG_NONE: u64 = 5; // no call: a private page open for reading takes its copy
const PG_BUS: u64 = 1 << 62;
const PG_OPEN: u64 = 6; // no call: the page lets the access already
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_WRITECOPY: u32 = 0x08;

var lazy_any = std.atomic.Value(bool).init(false);

pub const LazyV = enum { none, handled, bus };

const Ask = struct { page: u64, key: u64, off: u64, op: u64 };

// lets reports whether host protection hp lets a read, or a write.
fn lets(hp: u32, write: bool) bool {
    return switch (hp) {
        0x04, 0x08, 0x40, 0x80 => true,
        0x02, 0x20 => !write,
        else => false,
    };
}

// hostLets reports whether every page of [lo, hi) lets the access on the
// host. The lock is held.
fn hostLets(lo: u64, hi: u64, write: bool) bool {
    var a = lo & ~(PAGE - 1);
    while (a < hi) {
        var mi: MemInfo = undefined;
        if (NtQueryVirtualMemory(SELF, a, 0, &mi, @sizeOf(MemInfo), null) < 0 or mi.state != MEM_COMMIT_STATE) return false;
        const r = lazyRun(a, hi) orelse return false;
        if (!lets(r.hp, write)) return false;
        a = r.hi;
    }
    return true;
}

// A lazy page frozen for a hot one (Frozen) has the state it thaws to in its
// record, and only there: the lazy paths read and change it through lazyRun
// and lazySet.

const LazyRun = struct { hi: u64, hp: u32 };

// lazyRun is the run of pages from a up to at most end in a's state. The
// lock is held.
fn lazyRun(a: u64, end: u64) ?LazyRun {
    var mi: MemInfo = undefined;
    if (NtQueryVirtualMemory(SELF, a, 0, &mi, @sizeOf(MemInfo), null) < 0) return null;
    var hi = @min(end, mi.base + mi.size);
    for (frozen[0..nfrozen]) |f| {
        if (f.raw == 0 or f.page < a or f.page >= hi) continue;
        if (f.page == a) return .{ .hi = a + PAGE, .hp = f.raw };
        hi = f.page;
    }
    return .{ .hi = hi, .hp = mi.protect & 0xff };
}

fn lazyProt(page: u64) ?u32 {
    if (frozenAt(page)) |f| {
        if (frozen[f].raw != 0) return frozen[f].raw;
    }
    return pageProt(page);
}

// lazySet gives the lazy pages of [lo, hi) host protection hp: a frozen
// one keeps it to thaw to, and a page opened for writing over memory a hot
// page runs freezes. The lock is held.
fn lazySet(lo: u64, hi: u64, hp: u32) void {
    var a = lo;
    while (a < hi) {
        if (frozenAt(a)) |f| {
            if (frozen[f].raw != 0) {
                frozen[f].raw = hp;
                _ = setProt(a, if (lets(hp, true)) PAGE_READONLY else hp);
                a += PAGE;
                continue;
            }
        }
        var b = a + PAGE;
        while (b < hi and frozenAt(b) == null) b += PAGE;
        var pb: usize = a;
        var ps: usize = b - a;
        var old: u32 = 0;
        _ = NtProtectVirtualMemory(SELF, &pb, &ps, hp, &old);
        a = b;
    }
    if (!lets(hp, true)) return;
    const k = find(lo);
    if (k != nreg and regs[k].kind == .view and regs[k].lazy & LAZY_SH != 0) bornFrozen(k);
}

// askLocked is what an access at addr (a store if write) waits on: null when
// addr is in no lazy view or its protection refuses the access. The lock is
// held.
fn askLocked(addr: u64, write: bool) ?Ask {
    const i = find(addr);
    if (i == nreg or regs[i].lazy == 0 or regs[i].kind != .view) return null;
    const need: u64 = if (write) PROT_WRITE else PROT_READ;
    if (regs[i].prot & need == 0) return null;
    const page = addr & ~(PAGE - 1);
    const hp = lazyProt(page) orelse return null;
    if (lets(hp, write)) return .{ .page = page, .key = 0, .off = 0, .op = PG_OPEN };
    const shared = regs[i].lazy & LAZY_SH != 0;
    const op = if (write and shared) PG_WRITE else if (write and hp != PAGE_NOACCESS) PG_NONE else PG_READ;
    return .{ .page = page, .key = regs[i].key, .off = regs[i].off + (page - regs[i].lo), .op = op };
}

// lazyFault serves a guest fault at addr of Windows' kind (0 read, 1 write,
// 8 execute) on a lazy view; a fault to raise SIGBUS is noted for pastEof.
pub fn lazyFault(addr: u64, kind: u64) LazyV {
    blocks.mine().lazy_bus = 0;
    if (kind == 8) return .none;
    const v = lazyTouch(addr, kind == 1);
    if (v == .bus) blocks.mine().lazy_bus = addr & ~(PAGE - 1);
    return v;
}

// lazyTouch opens the lazy page at addr for an access (a store if write),
// having the supervisor fill it: handled once it lets the access, bus when
// the page lies wholly past the end of the file, none when addr is no lazy
// page the access may touch. The lock is not held: the supervisor's fill may
// wait on a truncate that has this process's views closed.
pub fn lazyTouch(addr: u64, write: bool) LazyV {
    if (!lazy_any.load(.monotonic)) return .none;
    const k = blk: {
        acquire();
        defer releaseLock();
        const k = askLocked(addr, write) orelse break :blk null;
        // A store to a page frozen for a hot one cools it first (wxFault).
        if (k.op == PG_OPEN and write and frozenAt(k.page) != null) break :blk null;
        break :blk k;
    } orelse return .none;
    if (k.op == PG_OPEN) return .handled;
    var res: u64 = 0;
    if (k.op != PG_NONE) {
        res = root.request(LC_PAGER, .{ k.key, k.off, k.op, PAGE, 0, 0 });
        if (res & PG_BUS != 0) return .bus;
    }
    acquire();
    defer releaseLock();
    applyLocked(k, res, write);
    return .handled;
}

// applyLocked opens the pages the supervisor's answer res to k made ready,
// and for a store the page itself: writable for a shared view, its own copy
// for a private one. A view mapped there since is left be: the access faults
// and asks again. The lock is held.
fn applyLocked(k: Ask, res: u64, write: bool) void {
    const i = find(k.page);
    if (i == nreg or regs[i].lazy == 0 or regs[i].kind != .view or regs[i].key != k.key or regs[i].off + (k.page - regs[i].lo) != k.off) return;
    const lo = @max(regs[i].lo, k.page -| (res & 0xffffffff));
    const hi = @min(regs[i].hi, k.page + (res >> 32 & 0x3fffffff));
    var a = lo;
    while (a < hi) {
        const r = lazyRun(a, hi) orelse return;
        if (r.hp == PAGE_NOACCESS) lazySet(a, r.hi, PAGE_READONLY);
        a = r.hi;
    }
    if (!write) return;
    if (regs[i].lazy & LAZY_SH != 0) {
        // Another thread held it meanwhile: this hold is one too many.
        if (lets(lazyProt(k.page) orelse return, true)) {
            _ = root.request(LC_PAGER, .{ k.key, k.off, PG_LET, PAGE, 0, 0 });
            return;
        }
        lazySet(k.page, k.page + PAGE, viewProt(regs[i].prot));
        return;
    }
    const hp = pageProt(k.page) orelse return;
    if (hp == PAGE_READONLY) {
        _ = setProt(k.page, viewProt(regs[i].prot));
        regs[i].dirtied = true;
    }
}

// lazyFind answers the supervisor's copy of [args[0], +args[1]) (a store
// when args[2]) that stopped at a lazy page: 2 with the first page it waits
// on in args[2..5] (its address, key, file offset, and op | page size << 8),
// else 0.
pub fn lazyFind(ch: *root.Chan) u64 {
    const lo = ch.args[0];
    const end = lo +| ch.args[1];
    const write = ch.args[2] != 0;
    acquire();
    defer releaseLock();
    var p = lo;
    while (p < end) {
        const i = find(p);
        if (i == nreg) {
            p = (p & ~(PAGE - 1)) + PAGE;
            continue;
        }
        if (regs[i].lazy == 0 or regs[i].kind != .view) {
            p = regs[i].hi;
            continue;
        }
        const k = askLocked(p, write) orelse {
            p = regs[i].hi;
            continue;
        };
        if (k.op == PG_OPEN) {
            var mi: MemInfo = undefined;
            if (NtQueryVirtualMemory(SELF, k.page, 0, &mi, @sizeOf(MemInfo), null) < 0) return 0;
            p = mi.base + mi.size;
            continue;
        }
        ch.args[2] = k.page;
        ch.args[3] = k.key;
        ch.args[4] = k.off;
        ch.args[5] = k.op | PAGE << 8;
        return 2;
    }
    return 0;
}

// lazyOpen opens what the supervisor filled for a lazyFind: page args[0],
// its answer args[1], a store if args[2], of key args[3] at args[4].
pub fn lazyOpen(ch: *root.Chan) u64 {
    const a = ch.args;
    const op = if (a[2] != 0) PG_WRITE else PG_READ;
    acquire();
    defer releaseLock();
    applyLocked(.{ .page = a[0], .key = a[3], .off = a[4], .op = op }, a[1], a[2] != 0);
    return 0;
}

const Down = enum { leave, ro, close };

// downLocked lets go of the writable pages the lazy shared views in [lo, hi)
// hold, telling the supervisor, and makes them read-only (ro: msync re-arms
// them), or closes every page (close), or leaves them be (leave: they are
// about to go). A private view's own copies stay, closed or not. The lock is
// held.
fn downLocked(lo: u64, hi: u64, to: Down) void {
    var j: usize = 0;
    while (j < nreg) : (j += 1) {
        const r = regs[j];
        if (r.lazy == 0 or r.kind != .view or r.hi <= lo or r.lo >= hi) continue;
        var a = @max(lo, r.lo);
        const end = @min(hi, r.hi);
        while (a < end) {
            const run = lazyRun(a, end) orelse break;
            const b = run.hi;
            const hp = run.hp;
            const w = lets(hp, true);
            if (r.lazy & LAZY_SH != 0 and w) _ = root.request(LC_PAGER, .{ r.key, r.off + (a - r.lo), PG_LET, b - a, 0, 0 });
            const np: ?u32 = switch (to) {
                .leave => null,
                .ro => if (w and r.lazy & LAZY_SH != 0) PAGE_READONLY else null,
                .close => if (hp != PAGE_NOACCESS) PAGE_NOACCESS else null,
            };
            if (np) |x| lazySet(a, b, x);
            a = b;
        }
    }
}

// lazyRange serves the supervisor's codeLazy (sandbox/pager_stub.go) on file
// range [lo, hi) of the views of the file with key. how 0 closes the lazy
// pages there, to be read again on their next touch, unless a view runs the
// range or maps it without the pager: it answers 1 and closes nothing. how 1
// makes the writable pages of the shared ones read-only, the supervisor
// having let them go (another process's msync). how 2 closes every page from
// lo on, after a truncate cut the file there: a touch of one faults SIGBUS,
// and a private copy there is gone, as on Linux. The lock is held.
fn lazyRange(key: u64, lo: u64, hi: u64, how: u64) u64 {
    if (how == 0) {
        for (regs[0..nreg]) |r| {
            if ((r.kind != .view and !r.hot) or !r.file or r.key != key) continue;
            if (r.lazy != 0 and r.prot & PROT_EXEC == 0 and !r.hot) continue;
            if (r.off < hi and r.off + (r.hi - r.lo) > lo) return 1;
        }
    }
    const from = up(lo);
    for (regs[0..nreg]) |r| {
        if (r.lazy == 0 or r.kind != .view or r.key != key) continue;
        const vend = r.off + (r.hi - r.lo);
        if (from >= vend or hi <= r.off) continue;
        var a = r.lo + (@max(from, r.off) - r.off);
        const end = r.lo + (@min(hi, vend) - r.off);
        while (a < end) {
            const run = lazyRun(a, end) orelse break;
            const b = run.hi;
            const hp = run.hp;
            const np: ?u32 = if (how == 1)
                (if (r.lazy & LAZY_SH != 0 and lets(hp, true)) PAGE_READONLY else null)
            else if (hp != PAGE_NOACCESS) PAGE_NOACCESS else null;
            if (np) |x| lazySet(a, b, x);
            a = b;
        }
    }
    return 0;
}

// snapView turns lazy private view i into anonymous memory holding what it
// shows: the file's bytes where it has no copy of its own, filled first, and
// its own copies. The lock is held.
fn snapView(i: usize) bool {
    const r = regs[i];
    const len = r.hi - r.lo;
    if (@as(i64, @bitCast(root.request(LC_PAGER, .{ r.key, r.off, PG_FILL, len, 0, 0 }))) < 0) return false;
    var b: usize = r.lo;
    var s: usize = len;
    var old: u32 = 0;
    if (NtProtectVirtualMemory(SELF, &b, &s, PAGE_READONLY, &old) < 0) return false;
    var t: usize = 0;
    var ts: usize = len;
    if (NtAllocateVirtualMemory(SELF, &t, 0, &ts, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) < 0) return false;
    defer {
        var z: usize = 0;
        _ = NtFreeVirtualMemory(SELF, &t, &z, MEM_RELEASE);
    }
    const tmp: [*]u8 = @ptrFromInt(t);
    @memcpy(tmp[0..len], @as([*]const u8, @ptrFromInt(r.lo))[0..len]);
    if (NtUnmapViewOfSectionEx(SELF, r.lo, MEM_PRESERVE_PLACEHOLDER) < 0) return false;
    regs[i] = .{ .lo = r.lo, .hi = r.hi, .kind = .free, .prot = 0, .sec = 0, .off = 0 };
    closeIfUnused(r.sec);
    if (r.fh != 0) closeFileIfUnused(r.fh);
    if (!fileMapped(r.key)) _ = root.request(LC_DROPBACKING, .{ r.key, 0, 0, 0, 0, 0 });
    if (!allocAnon(i, PROT_READ | PROT_WRITE)) {
        nameGone(r.name);
        return false;
    }
    regs[i].name = r.name;
    regs[i].noexec = r.noexec;
    regs[i].off = r.off;
    @memcpy(@as([*]u8, @ptrFromInt(r.lo))[0..len], tmp[0..len]);
    if (r.prot != PROT_READ | PROT_WRITE) {
        b = r.lo;
        s = len;
        _ = NtProtectVirtualMemory(SELF, &b, &s, hostProt(i, r.prot), &old);
        regs[i].prot = r.prot;
    }
    return true;
}

// ---- code made executable at run time -------------------------------------
//
// Anonymous memory the guest maps or protects executable -- a JIT's code, a
// loader's -- runs only once its syscall sites are traps, as file code runs
// only rewritten: the host keeps it unexecutable (hostProt), and an
// instruction fetch from one of its pages faults into wxFault, which freezes
// the page, has the supervisor find its sites (LC_ANON_SITES: descent from
// where the thread was about to run and from where other pages' code branches
// in, and a sweep), turns each into a trap and makes the page executable. A
// write to a page made executable faults and makes it writable again, so what
// is written there runs only once rewritten. A page whose own code writes into
// it can never run so -- no one protection both runs that instruction and lets
// it write -- so it becomes writable and executable at once, unrewritten:
// self-modifying code, which gets the RWX it asked for.
//
// A page of a stack (a region a thread ran code in with its stack there: an
// executable stack's trampolines) and a page whose code moves the stack
// somewhere new (ANON_STACK) stay writable too, their traps kept: a stack
// there would leave the kernel no room for the frame of the next fault, and
// the process would be ended instead. A syscall written into one later meets
// the backstop (instrcb.zig).
const LC_ANON_SITES: u64 = 0x4c430029; // (page, pc) -> n | ANON_STACK; the n u32 site offsets in the slot scratch, then a u32 count and the u64 pages to rewrite again
const ANON_STACK: u64 = 1 << 32;
const LC_IS_TRAP: u64 = 0x4c43002b; // (pc) -> 1 if a trap there is the rewriter's
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

// Verdict is what a fault wxFault looked at needs: nothing more (handled,
// the access runs again), the same but noted, a store that may lose to a
// thread running its page (retry, ool.tried), the store in st run out of line
// (step), the hold in st kept by the run out of line the store is part of
// (attach), or none of its business.
pub const Verdict = enum { none, handled, retry, step, attach, hot, cool, wait, fail };

fn done(ok: bool) Verdict {
    return if (ok) .handled else .none;
}

// wxFault serves a fault at addr of the given kind (0 a read, 8 an
// instruction fetch, 1 a write), from an instruction at pc, on memory this
// file runs code from: code made executable at run time, and shared code
// (its views frozen, its hot pages). What it sees, it sees under one hold of
// the lock, so another thread's change cannot slip between two looks; and a
// fault the host's protection allows by then is one a change made meanwhile,
// which runs again (a view mapped again in pieces, a page made to run).
pub fn wxFault(addr: u64, kind: u64, pc: u64, st: *Step) Verdict {
    acquire();
    defer releaseLock();
    const page = addr & ~(PAGE - 1);
    // Past the end of a shared mapping's file, which may have grown since.
    const e = find(addr);
    if (e != nreg and regs[e].kind == .eof and regs[e].fh != 0 and regs[e].prot & accessProt(kind) != 0 and eofGrow(e, page)) return .handled;
    if (kind == 1) {
        if (frozenAt(page)) |f| {
            if (remote(frozen[f].key, frozen[f].soff)) return ask(.cool, frozen[f].key, frozen[f].soff, st);
            return writeHeld(frozen[f].key, frozen[f].soff, addr, pc, st);
        }
    }
    if (kind == 8 and find(addr) != nreg) _ = trampArea(page, true);
    const i = find(addr);
    if (i != nreg and (kind == 8 or kind == 1)) {
        if (kind == 8 and regs[i].kind == .view and regs[i].prot & PROT_EXEC != 0) {
            const soff = regs[i].off + (page - regs[i].lo);
            if (stopped or heldMem(regs[i].key, soff)) {
                st.gen = @atomicLoad(u32, &wake_gen, .acquire);
                return .wait;
            }
            if (!alone() and !registered.has(.{ .key = regs[i].key, .soff = soff })) return ask(.hot, regs[i].key, soff, st);
            return done(heat(i, page, pc));
        }
        if (regs[i].hot) {
            if (kind == 1 and regs[i].prot & PROT_WRITE != 0) {
                // In another process too, the page cools first. From its own
                // code it cannot run in place (see "code in shared memory").
                if (remote(regs[i].key, regs[i].off)) return ask(.cool, regs[i].key, regs[i].off, st);
                if (pc & ~(PAGE - 1) == page and !st.from_slot) return selfStore(i, pc, st);
                return writeHeld(regs[i].key, regs[i].off, addr, pc, st);
            }
        } else if (emulated(i)) {
            const host = pageProt(page) orelse return .none;
            const exec = host & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY) != 0;
            if (kind == 8) {
                if (exec) return .handled;
                if (heldMem(0, page)) {
                    st.gen = @atomicLoad(u32, &wake_gen, .acquire);
                    return .wait;
                }
                if (st.sp >= regs[i].lo and st.sp < regs[i].hi) regs[i].stack = true;
                return done(rewritePage(page, pc));
            }
            if (regs[i].prot & PROT_WRITE == 0) return .none;
            if (!exec) return .handled; // made writable meanwhile
            if (pc & ~(PAGE - 1) == page and !st.from_slot) return ownStore(i, page, addr, pc, st);
            if (!stopPage(page, winProt(regs[i].prot & ~PROT_EXEC))) return .none;
            return storeHeld(0, page, addr, pc, st);
        }
    }
    const p = pageProt(page) orelse return .none;
    const now = switch (kind) {
        0 => p == 0x02 or p == 0x04 or p == 0x08 or p == 0x20 or p == 0x40 or p == 0x80,
        1 => p == 0x04 or p == 0x08 or p == 0x40 or p == 0x80,
        8 => p == 0x10 or p == 0x20 or p == 0x40 or p == 0x80,
        else => false,
    };
    return done(now);
}

// ---- code in shared memory --------------------------------------------------
//
// A page of a view the guest made executable runs as a shadow ("hot"): a view
// of a one-page section of its own, holding a copy of the page, rewritten as
// code made executable at run time is. The copy is made while every writable
// view of the same memory (its section key and offset) in the process is
// frozen read-only, and is mapped in the page's place read-only and whole,
// its traps written through a second view of it, so no store lands in it. A
// write through a frozen view, or into the hot page, cools it: the page maps
// its view again, without execute, the frozen views thaw, and the next
// instruction fetch takes a fresh copy. Splitting a view around a page maps
// it again in pieces: a thread touching it meanwhile faults, and once the
// lock is free its access is retried (transient).

// A writable view page frozen read-only for a hot page of its memory: the
// section's key and the offset in it, and the guest's protection of it. A
// lazy shared view's page freezes only while open for writing, and keeps in
// raw the host protection it thaws to, which the lazy paths change as they
// open and close it (lazySet), so a store still faults and cools the hot
// page first.
const Frozen = struct { page: u64, key: u64, soff: u64, prot: u64, raw: u32 = 0 };
const MAXFROZEN = 1024;
var frozen: [MAXFROZEN]Frozen = undefined;
var nfrozen: usize = 0;

fn frozenAt(page: u64) ?usize {
    for (frozen[0..nfrozen], 0..) |f, k| {
        if (f.page == page) return k;
    }
    return null;
}

// mapPiece maps k, a free placeholder region, as the part of view r from its
// section offset off.
fn mapPiece(k: usize, r: Region, off: u64) bool {
    if (!mapView(k, r.sec, off, r.prot, r.key, r.size, r.wmax, r.lazy)) return false;
    regs[k].file = r.file;
    regs[k].name = r.name;
    regs[k].noexec = r.noexec;
    regs[k].shm = r.shm;
    regs[k].fh = r.fh;
    regs[k].paged = r.paged;
    bornFrozen(k);
    return true;
}

// bornFrozen freezes the pages of view region k, writable, whose memory a
// hot page runs.
fn bornFrozen(k: usize) void {
    const r = regs[k];
    if (r.kind != .view or r.prot & PROT_WRITE == 0 or r.lazy & LAZY_PRIV != 0) return;
    for (regs[0..nreg]) |h| {
        if (h.hot and h.key == r.key) freezeIn(k, h.off);
    }
    for (remote_hot.items[0..remote_hot.n]) |p| {
        if (p.key == r.key) freezeIn(k, p.soff);
    }
}

// freezeIn freezes the page of view region k that maps section offset soff,
// if it has one.
fn freezeIn(k: usize, soff: u64) void {
    const r = regs[k];
    if (soff < r.off or soff >= r.off + (r.hi - r.lo)) return;
    freezePage(k, r.lo + (soff - r.off), soff);
}

// freezePage freezes page v of view region k, which maps section offset
// soff. A lazy view's page not open for writing is left be: it freezes as it
// opens (lazySet).
fn freezePage(k: usize, v: u64, soff: u64) void {
    const r = regs[k];
    if (frozenAt(v) != null or nfrozen == MAXFROZEN) return;
    var raw: u32 = 0;
    if (r.lazy != 0) {
        raw = pageProt(v) orelse return;
        if (!lets(raw, true)) return;
    }
    if (!setProt(v, PAGE_READONLY)) return;
    frozen[nfrozen] = .{ .page = v, .key = r.key, .soff = soff, .prot = r.prot, .raw = raw };
    nfrozen += 1;
}

// thawProt is the host protection frozen page f thaws to.
fn thawProt(f: Frozen) u32 {
    return if (f.raw != 0) f.raw else viewProt(f.prot);
}

// splitView unmaps view region i and maps it again, but for [lo, hi), which
// it leaves a free placeholder region and returns the index of. The pieces
// keep its section, offsets and protection.
fn splitView(i: usize, lo: u64, hi: u64) ?usize {
    const r = regs[i];
    if (NtUnmapViewOfSectionEx(SELF, r.lo, MEM_PRESERVE_PLACEHOLDER) < 0) return null;
    regs[i] = .{ .lo = r.lo, .hi = r.hi, .kind = .free, .prot = 0, .sec = 0, .off = 0 };
    var ok = true;
    if (r.lo < lo) {
        if (carve(r.lo, lo)) |k| ok = mapPiece(k, r, r.off) and ok else ok = false;
    }
    if (hi < r.hi) {
        if (carve(hi, r.hi)) |k| ok = mapPiece(k, r, r.off + (hi - r.lo)) and ok else ok = false;
    }
    const m = carve(lo, hi) orelse return null;
    return if (ok) m else null;
}

// refreeze makes the frozen pages of [lo, hi), mapped again, read-only again.
// A lazy view's page mapped again comes back closed, and thaws so.
fn refreeze(lo: u64, hi: u64) void {
    for (frozen[0..nfrozen]) |*f| {
        if (f.page < lo or f.page >= hi) continue;
        if (f.raw != 0) {
            if (pageProt(f.page)) |hp| {
                if (hp == PAGE_NOACCESS) f.raw = PAGE_NOACCESS;
            }
            continue;
        }
        _ = setProt(f.page, PAGE_READONLY);
    }
}

// freezeViews freezes every writable view page of memory (key, soff) but
// except.
fn freezeViews(key: u64, soff: u64, except: u64) void {
    for (regs[0..nreg], 0..) |r, k| {
        if (r.kind != .view or r.key != key or r.prot & PROT_WRITE == 0 or r.lazy & LAZY_PRIV != 0) continue;
        if (soff < r.off or soff >= r.off + (r.hi - r.lo)) continue;
        const v = r.lo + (soff - r.off);
        if (v == except) continue;
        freezePage(k, v, soff);
    }
}

// thawKey gives the views frozen for memory (key, soff) their protection back.
fn thawKey(key: u64, soff: u64) void {
    var k: usize = 0;
    while (k < nfrozen) {
        const f = frozen[k];
        if (f.key == key and f.soff == soff) {
            _ = setProt(f.page, thawProt(f));
            nfrozen -= 1;
            frozen[k] = frozen[nfrozen];
        } else k += 1;
    }
}

// thawIn gives the frozen pages of [lo, hi) their protection back, before
// they change or go.
fn thawIn(lo: u64, hi: u64) void {
    var k: usize = 0;
    while (k < nfrozen) {
        const f = frozen[k];
        if (f.page >= lo and f.page < hi) {
            _ = setProt(f.page, thawProt(f));
            nfrozen -= 1;
            frozen[k] = frozen[nfrozen];
        } else k += 1;
    }
}

// thaw cools the hot pages of memory (key, soff) and thaws the views frozen
// for them, for a write.
fn thaw(key: u64, soff: u64) bool {
    var ok = true;
    var i: usize = 0;
    while (i < nreg) : (i += 1) {
        if (regs[i].hot and regs[i].key == key and regs[i].off == soff) ok = cool(i) and ok;
    }
    thawKey(key, soff);
    return ok;
}

// coolIn cools the hot pages of [lo, hi), before they change or go.
fn coolIn(lo: u64, hi: u64) void {
    var i: usize = 0;
    while (i < nreg) : (i += 1) {
        if (regs[i].hot and regs[i].lo < hi and regs[i].hi > lo) _ = cool(i);
    }
}

// Step is how a store a hot page's own code makes into it runs out of line
// (ool.zig), the guest's code at start: arm64 instructions, or an x86-64
// one's bytes and where its RIP-relative displacement starts.
pub const Step = struct {
    code: [ool.MAX * 4]u8 = undefined,
    n: u32 = 0,
    at: u32 = 0,
    start: u64 = 0,
    // .hot, .cool: the page of memory the registry is asked about, and
    // the freezes served when asked (cooled); .wait: what wakes it.
    key: u64 = 0,
    soff: u64 = 0,
    gen: u32 = 0,
    hold: u64 = 0, // .step, .attach: the hold on the memory while it runs (holds)
    again: bool = false, // .step: the access may run again in place instead
    call: bool = false, // .step: the store is a near call's push (ool.runCall)
    rs: u5 = 0, // .fail: the store exclusive's status register, which takes 1
    from_slot: bool = false, // in: the access is the thread's run out of line
    sp: u64 = 0, // in: the thread's stack pointer
    lost: bool = false, // in: the store ran again in place and lost (ool.lost)
};

// selfStore readies the write hot region i's own code at pc makes into it
// to run out of line: the page cools, and st holds the store. The lock is
// held.
fn selfStore(i: usize, pc: u64, st: *Step) Verdict {
    const key = regs[i].key;
    const soff = regs[i].off;
    st.start = pc;
    switch (@import("builtin").cpu.arch) {
        .aarch64 => {
            const w = @as(*const u32, @ptrFromInt(pc)).*;
            if (ool.storeExclusive(w)) {
                // Its monitor is lost to the fault: it fails, as the
                // architecture lets one fail at any time, and its window is
                // learned, its load exclusive trapped from the next heat on.
                learnExcl(i, pc, w);
                st.rs = ool.statusReg(w);
                _ = cool(i);
                return .fail;
            }
            std.mem.writeInt(u32, st.code[0..4], w, .little);
            st.n = 1;
        },
        else => if (!storeAt(pc, st)) return .none,
    }
    if (!cool(i)) return .none;
    st.hold = hold(key, soff);
    return .step;
}

// writeHeld readies a write at pc into memory (key, soff) at addr, which
// runs as a hot page or a view of which is frozen for one, from code
// elsewhere: the memory cools and the store runs again in place (retry). One
// that lost to a thread that ran the memory again before it landed runs out
// of line, the memory held (st), so none can before it lands: a store
// exclusive, whose monitor the fault lost, with its window from its load
// exclusive, when that runs the same again (ool.rerunnable). A store already
// run out of line keeps the hold until its run ends (attach); the stub's own,
// and one that cannot run out of line, runs again in place. The lock is held.
fn writeHeld(key: u64, soff: u64, addr: u64, pc: u64, st: *Step) Verdict {
    if (!thaw(key, soff)) return .none;
    return storeHeld(key, soff, addr, pc, st);
}

// storeHeld runs the write at pc into memory (key, soff), out of execution
// now, out of line and held (writeHeld). Code made executable at run time is
// held by its address (key 0).
fn storeHeld(key: u64, soff: u64, addr: u64, pc: u64, st: *Step) Verdict {
    if (root.ownCode(pc)) return .handled;
    if (st.from_slot) {
        st.hold = hold(key, soff);
        return .attach;
    }
    if (!st.lost) return .retry;
    if (!outOfLine(addr, pc, st)) return .handled;
    st.hold = hold(key, soff);
    st.again = true;
    return .step;
}

// ownStore readies the write code made executable at run time makes into its
// own page, from pc, to run out of line: the page stops running, and the next
// fetch from it waits for the store and has the page rewritten again, so what
// the store wrote runs only once its syscalls are trapped. A store exclusive,
// whose loop would lose its monitor to every other thread's stop of the page,
// and a store that cannot run out of line run in place, the page writable and
// executable, where a syscall written later meets the backstop (instrcb.zig).
// The lock is held.
fn ownStore(i: usize, page: u64, addr: u64, pc: u64, st: *Step) Verdict {
    const exclusive = @import("builtin").cpu.arch == .aarch64 and ool.storeExclusive(@as(*const u32, @ptrFromInt(pc)).*);
    if (exclusive or !outOfLine(addr, pc, st)) return done(setProt(page, PAGE_EXECUTE_READWRITE));
    if (!stopPage(page, winProt(regs[i].prot & ~PROT_EXEC))) return .none;
    st.hold = hold(0, page);
    st.again = false;
    return .step;
}

// outOfLine puts the store at pc, into addr, in st to run out of line: on
// arm64 a store exclusive with its window from its load exclusive, when that
// runs the same again (ool.rerunnable), its memory touched first, as a fault
// in the window would lose the monitor again. It reports whether it can.
fn outOfLine(addr: u64, pc: u64, st: *Step) bool {
    st.start = pc;
    switch (@import("builtin").cpu.arch) {
        .aarch64 => {
            const w = @as(*const u32, @ptrFromInt(pc)).*;
            if (ool.storeExclusive(w)) {
                const cp = pc & ~(PAGE - 1);
                const n = ool.window(@ptrFromInt(cp), cp, pc, w) orelse return false;
                const words: [*]u32 = @ptrCast(@alignCast(&st.code));
                @memcpy(words[0..n], @as([*]const u32, @ptrFromInt(pc - 4 * (n - 1)))[0..n]);
                if (!ool.rerunnable(words[0..n])) return false;
                st.n = n;
                st.start = pc - 4 * (n - 1);
                touch(addr);
            } else {
                std.mem.writeInt(u32, st.code[0..4], w, .little);
                st.n = 1;
            }
        },
        else => if (!storeAt(pc, st)) return false,
    }
    return true;
}

// storeAt puts the x86-64 instruction at pc in st, to run out of line, and
// reports whether it can: a near call runs as its push (call), as no copy of
// it pushes where it was.
fn storeAt(pc: u64, st: *Step) bool {
    const d = insnAt(pc) orelse return false;
    const code = @as([*]const u8, @ptrFromInt(pc))[0..d.n];
    st.call = ool.nearCall(code);
    if (!st.call and !ool.relocatable(code)) return false;
    @memcpy(st.code[0..d.n], code);
    st.n = d.n;
    st.at = d.at;
    return true;
}

// The x86-64 instructions decoded (LC_INSN), by where they ran: an
// instruction's bytes decide its length and where its displacement starts,
// so one that holds the same bytes decodes the same. The lock guards it.
const Insn = struct { pc: u64 = 0, n: u8 = 0, at: u8 = 0, b: [15]u8 = undefined };
var insns: [64]Insn = [_]Insn{.{}} ** 64;

fn insnAt(pc: u64) ?struct { n: u32, at: u32 } {
    const e = &insns[(pc ^ pc >> 6) % insns.len];
    const at: [*]const u8 = @ptrFromInt(pc);
    if (e.pc == pc and std.mem.eql(u8, e.b[0..e.n], at[0..e.n])) return .{ .n = e.n, .at = e.at };
    const r = root.request(LC_INSN, .{ pc, 0, 0, 0, 0, 0 });
    const n: u8 = @truncate(r & 0xff);
    if (n == 0 or n > 15) return null;
    const a: u8 = @truncate((r >> 8) & 0xff);
    if (pc % PAGE + n <= PAGE) { // read back from its page alone
        e.* = .{ .pc = pc, .n = n, .at = a };
        @memcpy(e.b[0..n], at[0..n]);
    }
    return .{ .n = n, .at = a };
}

var heat_buf: [PAGE]u8 = undefined; // the lock guards these
var heat_traps: [PAGE / 2]u32 = undefined;
var heat_xtraps: [64]u32 = undefined;

// heat makes page, of view region i that the guest made executable, run as a
// shadow, entered at pc.
fn heat(i: usize, page: u64, pc: u64) bool {
    const r = regs[i];
    const soff = r.off + (page - r.lo);
    // No store reaches the memory through this view while it is copied. A
    // view frozen for another hot page of it is frozen no more: it runs.
    if (!setProt(page, PAGE_READONLY)) return false;
    if (frozenAt(page)) |f| {
        nfrozen -= 1;
        frozen[f] = frozen[nfrozen];
    }
    freezeViews(r.key, soff, page);
    @memcpy(&heat_buf, @as([*]const u8, @ptrFromInt(page))[0..PAGE]);
    var sec: HANDLE = 0;
    var size: i64 = PAGE;
    if (NtCreateSection(&sec, 0xf001f, null, &size, PAGE_EXECUTE_READWRITE, 0x8000000, 0) < 0) return false; // SECTION_ALL_ACCESS, SEC_COMMIT
    defer _ = NtClose(sec);
    // The copy, analyzed and with its traps, is made through a view of its
    // own, and only then takes the page's place, executable.
    var aside: usize = 0;
    var vs: usize = PAGE;
    if (NtMapViewOfSectionEx(sec, SELF, &aside, null, &vs, 0, PAGE_READWRITE, null, 0) < 0) return false;
    defer _ = NtUnmapViewOfSectionEx(SELF, aside, 0);
    @memcpy(@as([*]u8, @ptrFromInt(aside))[0..PAGE], &heat_buf);
    const ta = trampArea(page, false);
    const aa = areaArgs(ta);
    const rr = root.request(LC_ANON_SITES, .{ page, pc, aside, aa[0], aa[1], 0 });
    if (@as(i64, @bitCast(rr)) < 0) return false;
    const nsites: usize = @intCast(rr & (ANON_STACK - 1));
    const sc: [*]const u32 = @ptrFromInt(@intFromPtr(root.scratch()));
    var nt: usize = 0;
    for (sc[0..nsites]) |off| {
        if (!trapAside(aside, page, off)) continue;
        heat_traps[nt] = off;
        nt += 1;
    }
    if (ta) |a| _ = applyStolen(a, page, aside, sc, nsites, null);
    const nx = placeExcl(aside, r.key, soff);
    // An island page the traps took (jitSiteWord) may have moved the view's
    // index in the table.
    const m = splitView(find(page), page, page + PAGE) orelse {
        dropOwn(page, page + PAGE, false);
        return false;
    };
    var b: usize = page;
    var s: usize = PAGE;
    var o: i64 = 0;
    if (NtMapViewOfSectionEx(sec, SELF, &b, &o, &s, MEM_REPLACE_PLACEHOLDER, PAGE_EXECUTE_READ, null, 0) < 0) {
        _ = mapPiece(m, r, soff);
        dropOwn(page, page + PAGE, false);
        return false;
    }
    regs[m] = r;
    regs[m].lo = page;
    regs[m].hi = page + PAGE;
    regs[m].off = soff;
    regs[m].kind = .anon;
    regs[m].hot = true;
    refreeze(r.lo, r.hi);
    for (heat_traps[0..nt]) |off| {
        if (!addOwn(page + off)) {
            _ = cool(m);
            return false;
        }
        @atomicStore(u64, &trap_cache[cacheSlot(page + off)], page + off, .release);
    }
    for (heat_xtraps[0..nx]) |off| xtraps.add(.{ .key = page + off, .soff = 0 });
    _ = NtFlushInstructionCache(SELF, page, PAGE);
    stopMore(sc, nsites, page);
    return true;
}

// trapAside turns the syscall at off in a page held aside, to run at page,
// into the stub's way in (on arm64 its island, see jitSiteWord), if it is one,
// and reports whether it did.
fn trapAside(aside: u64, page: u64, off: u32) bool {
    switch (@import("builtin").cpu.arch) {
        .aarch64 => {
            if (off % 4 != 0 or off + 4 > PAGE) return false;
            const w: [*]u32 = @ptrFromInt(aside + off);
            if (w[0] != 0xd4000001) return false;
            w[0] = root.arch.jitSiteWord(page + off, if (off >= 4) (w - 1)[0] else null);
        },
        else => {
            if (off + 2 > PAGE) return false;
            const b: [*]u8 = @ptrFromInt(aside + off);
            if (b[0] != 0x0f or b[1] != 0x05) return false;
            b[1] = 0x0b;
        },
    }
    return true;
}

// stopMore stops the pages a sites reply at sc names after its r sites, but
// page: they ran, and have a new entry to be analyzed with the next time they
// run.
fn stopMore(sc: [*]const u32, r: usize, page: u64) void {
    const more = sc[r];
    const pages: [*]align(4) const u64 = @ptrCast(@alignCast(&sc[r + 1]));
    for (pages[0..more]) |q| {
        if (q == page) continue;
        const k = find(q);
        if (k == nreg or !emulated(k)) continue;
        const host = pageProt(q) orelse continue;
        if (host == PAGE_EXECUTE_READ) _ = stopPage(q, winProt(regs[k].prot & ~PROT_EXEC));
    }
}

// cool takes hot region m out of execution: its page maps its view again,
// without execute, and the views frozen for it thaw.
fn cool(m: usize) bool {
    const r = regs[m];
    if (!r.hot) return true;
    dropOwn(r.lo, r.hi, false);
    dropXtraps(r.lo, r.hi);
    if (NtUnmapViewOfSectionEx(SELF, r.lo, MEM_PRESERVE_PLACEHOLDER) < 0) return false;
    regs[m] = .{ .lo = r.lo, .hi = r.hi, .kind = .free, .prot = 0, .sec = 0, .off = 0 };
    if (!mapPiece(m, r, r.off)) return false;
    refreeze(r.lo, r.hi);
    thawKey(r.key, r.off);
    return true;
}

// unshade cools the hot pages and thaws the frozen ones of [a, a+n), for a
// write the stub makes, and reports whether it could: one frozen for memory
// another process runs needs the supervisor. The lock is held.
fn unshade(a: u64, n: u64) bool {
    var page = a & ~(PAGE - 1);
    while (page < a + n) : (page += PAGE) {
        const i = find(page);
        const f = frozenAt(page);
        const key = if (f) |k| frozen[k].key else if (i != nreg and regs[i].hot) regs[i].key else continue;
        const soff = if (f) |k| frozen[k].soff else regs[i].off;
        if (remote(key, soff) or !thaw(key, soff)) return false;
    }
    return true;
}

// ---- exclusive windows (arm64) ---------------------------------------------------
//
// A store exclusive from a hot page's own code into it cannot run alone: its
// monitor is lost to the fault. Its window, from the load exclusive that
// opens it, runs out of line instead, the page held cool meanwhile (holds), so
// the load and the store reach the same memory, a thread that would run the
// page waiting. The first time, the store fails and the window is learned
// (excl), its load exclusive trapped (XTRAP) in every shadow of the page from
// then on.

pub const XTRAP: u32 = 0x5e; // udf #0x5e
pub const Excl = struct { key: u64, soff: u64, at: u32, n: u32, ldx: u32 };
const MAXEXCL = 256;
var excl: [MAXEXCL]Excl = undefined;
var nexcl: usize = 0;
var xtraps: PageSet = .{}; // the trapped load exclusives in hot pages, by address (key)

// learnExcl records the window store exclusive w at pc, of hot region i,
// closes: from the nearest load exclusive before it on the page that takes
// the same base, size and pairing.
fn learnExcl(i: usize, pc: u64, w: u32) void {
    const page = pc & ~(PAGE - 1);
    var at = pc;
    var n: u32 = 1;
    while (at > page and n < ool.MAX) {
        at -= 4;
        n += 1;
        const l = @as(*const u32, @ptrFromInt(at)).*;
        if (!ool.loadExclusive(l)) continue;
        if (!ool.pairOf(l, w)) return;
        const e = Excl{ .key = regs[i].key, .soff = regs[i].off, .at = @intCast(at - page), .n = n, .ldx = l };
        for (excl[0..nexcl]) |x| {
            if (x.key == e.key and x.soff == e.soff and x.at == e.at) return;
        }
        if (nexcl == MAXEXCL) return;
        excl[nexcl] = e;
        nexcl += 1;
        return;
    }
}

// placeExcl traps, in a page of memory (key, soff) held aside for a heat,
// the load exclusives of the windows learned for it, and returns how many;
// their offsets are in heat_xtraps.
fn placeExcl(aside: u64, key: u64, soff: u64) usize {
    if (@import("builtin").cpu.arch != .aarch64) return 0;
    var n: usize = 0;
    for (excl[0..nexcl]) |e| {
        if (e.key != key or e.soff != soff or n == heat_xtraps.len) continue;
        const w: *u32 = @ptrFromInt(aside + e.at);
        if (w.* != e.ldx) continue;
        w.* = XTRAP;
        heat_xtraps[n] = e.at;
        n += 1;
    }
    return n;
}

fn dropXtraps(lo: u64, hi: u64) void {
    var k: usize = 0;
    while (k < xtraps.n) {
        if (xtraps.items[k].key >= lo and xtraps.items[k].key < hi) {
            xtraps.n -= 1;
            xtraps.items[k] = xtraps.items[xtraps.n];
        } else k += 1;
    }
}

// exclTrap serves the trapped load exclusive at pc (an XTRAP, or one taken
// back since), the thread's registers xr and sp: its page cools and is
// held, and its window runs out of line from the load exclusive (st).
pub fn exclTrap(pc: u64, xr: []const u64, sp: u64, st: *Step) Verdict {
    acquire();
    defer releaseLock();
    const page = pc & ~(PAGE - 1);
    const i = find(page);
    if (!xtraps.has(.{ .key = pc, .soff = 0 })) {
        // Cooled since it was fetched: it runs anew.
        return if (i != nreg and ool.loadExclusive(@as(*const u32, @ptrFromInt(pc)).*)) .handled else .none;
    }
    if (i == nreg or !regs[i].hot) return .none;
    const key = regs[i].key;
    const soff = regs[i].off;
    const e = for (excl[0..nexcl]) |x| {
        if (x.key == regs[i].key and x.soff == regs[i].off and x.at == pc - page) break x;
    } else return .none;
    const w: [*]const u32 = @ptrFromInt(pc);
    const words: [*]u32 = @ptrCast(@alignCast(&st.code));
    words[0] = e.ldx;
    st.n = 1;
    while (st.n < e.n and pc + 4 * st.n < page + PAGE) : (st.n += 1) words[st.n] = w[st.n];
    st.start = pc;
    if (!cool(i)) return .none;
    const rn = (e.ldx >> 5) & 31;
    touch(if (rn == 31) sp else xr[rn]);
    st.hold = hold(key, soff);
    return .step;
}

// touch has the memory at a, if the guest may write it, mapped writable
// before the window runs: a fault inside it would lose its monitor, the
// pages just mapped again taking one on their first write.
fn touch(a: u64) void {
    const j = find(a);
    if (j == nreg or regs[j].hot or regs[j].prot & PROT_WRITE == 0 or frozenAt(a & ~(PAGE - 1)) != null) return;
    _ = @atomicRmw(u8, @as(*u8, @ptrFromInt(a)), .Add, 0, .monotonic);
}

// ---- holds ---------------------------------------------------------------------
//
// Memory a store or an exclusive window runs out of line on is held cool
// until the run ends: no thread heats a page of it, or runs it rewritten,
// meanwhile (it waits), nor does another process (its freeze waits,
// serveCode), so what runs lands. A thread holds nothing while it waits on
// another, or on the registry. A hold is named by its place + 1; 0 is none.

const Hold = struct { key: u64 = 0, soff: u64 = 0, used: bool = false };
var holds: [64]Hold = [_]Hold{.{}} ** 64;

fn hold(key: u64, soff: u64) u64 {
    for (&holds, 0..) |*h, k| {
        if (h.used) continue;
        h.* = .{ .key = key, .soff = soff, .used = true };
        return k + 1;
    }
    return 0;
}

fn heldMem(key: u64, soff: u64) bool {
    for (holds) |h| {
        if (h.used and h.key == key and h.soff == soff) return true;
    }
    return false;
}

// letGo ends hold id.
pub fn letGo(id: u64) void {
    if (id == 0) return;
    acquire();
    defer releaseLock();
    holds[id - 1].used = false;
    wake();
}

// ---- shared code across processes ---------------------------------------------
//
// Through the supervisor's registry (sandbox/codereg.go): memory another
// process runs as a hot page, whose writable views here stay frozen, a write
// through one having it cooled there first (LC_COOL); the pages this process
// holds there (LC_HOT); how many freezes the service thread has served, for a
// cool's thaw to know none came since it asked; and whether the host is about
// to stop the process, which then heats nothing. The service thread
// (thread.zig) serves the registry's requests (serveCode). No thread waits on
// the registry holding the lock.

const MemPage = struct { key: u64, soff: u64 };

// PageSet is a set of pages of memory, grown as it fills. The lock guards it.
const PageSet = struct {
    items: [*]MemPage = undefined,
    n: usize = 0,
    cap: usize = 0,

    fn has(s: *const PageSet, p: MemPage) bool {
        for (s.items[0..s.n]) |q| {
            if (q.key == p.key and q.soff == p.soff) return true;
        }
        return false;
    }

    fn add(s: *PageSet, p: MemPage) void {
        if (s.has(p)) return;
        if (s.n == s.cap) {
            const c = @max(s.cap * 2, PAGE / @sizeOf(MemPage));
            var b: usize = 0;
            var z: usize = c * @sizeOf(MemPage);
            if (NtAllocateVirtualMemory(SELF, &b, 0, &z, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) < 0) return;
            const fresh: [*]MemPage = @ptrFromInt(b);
            @memcpy(fresh[0..s.n], s.items[0..s.n]);
            if (s.cap > 0) {
                var o: usize = @intFromPtr(s.items);
                var zz: usize = 0;
                _ = NtFreeVirtualMemory(SELF, &o, &zz, MEM_RELEASE);
            }
            s.items = fresh;
            s.cap = c;
        }
        s.items[s.n] = p;
        s.n += 1;
    }

    fn remove(s: *PageSet, p: MemPage) void {
        for (s.items[0..s.n], 0..) |q, k| {
            if (q.key == p.key and q.soff == p.soff) {
                s.n -= 1;
                s.items[k] = s.items[s.n];
                return;
            }
        }
    }
};

var remote_hot: PageSet = .{};
var registered: PageSet = .{};
var freezes: u32 = 0;
var stopped = false;
var wake_gen: u32 = 0;

extern "ntdll" fn RtlWaitOnAddress(addr: *const anyopaque, cmp: *const anyopaque, size: usize, timeout: ?*const i64) callconv(win.WINAPI) NTSTATUS;
extern "ntdll" fn RtlWakeAddressAll(addr: *const anyopaque) callconv(win.WINAPI) void;

// alone reports whether this process is the run's only one: none other can
// map its memory.
fn alone() bool {
    return root.sigRunProcs() <= 1;
}

// remote reports whether memory (key, soff) is, for all this process knows,
// run as a hot page in another.
fn remote(key: u64, soff: u64) bool {
    return remote_hot.has(.{ .key = key, .soff = soff }) and !alone();
}

fn ask(v: Verdict, key: u64, soff: u64, st: *Step) Verdict {
    st.key = key;
    st.soff = soff;
    st.gen = freezes;
    return v;
}

// holding records that the registry has made this process a holder of
// (key, soff): its pages of that memory may run.
pub fn holding(key: u64, soff: u64) void {
    acquire();
    defer releaseLock();
    registered.add(.{ .key = key, .soff = soff });
}

// cooled follows the registry's cool of (key, soff), asked when freezes stood
// at gen: the page is cool everywhere else, so it cools here and its views
// thaw, unless a freeze has come since, when the write faults and asks again.
pub fn cooled(key: u64, soff: u64, gen: u32) void {
    acquire();
    defer releaseLock();
    cooledLocked(key, soff, gen);
}

fn cooledLocked(key: u64, soff: u64, gen: u32) void {
    if (freezes != gen) return;
    _ = thaw(key, soff);
    remote_hot.remove(.{ .key = key, .soff = soff });
}

// settle does what a fault's verdict v asks of the thread, the lock not held,
// before the access runs again: has the registry hold or cool a page, or
// waits for a stop to end.
pub fn settle(v: Verdict, st: *const Step) void {
    switch (v) {
        .hot => {
            _ = root.request(LC_HOT, .{ st.key, st.soff, 0, 0, 0, 0 });
            holding(st.key, st.soff);
        },
        .cool => {
            _ = root.request(LC_COOL, .{ st.key, st.soff, 0, 0, 0, 0 });
            cooled(st.key, st.soff, st.gen);
        },
        .wait => waitGen(st.gen),
        else => {},
    }
}

// waitGen waits for what keeps a page from running since gen to end.
pub fn waitGen(gen: u32) void {
    while (@atomicLoad(u32, &wake_gen, .acquire) == gen) _ = RtlWaitOnAddress(&wake_gen, &gen, 4, null);
}

fn wake() void {
    _ = @atomicRmw(u32, &wake_gen, .Add, 1, .release);
    RtlWakeAddressAll(&wake_gen);
}

// serveCode serves the registry's request on ch, the service thread's slot
// (sandbox/codereg_windows.go's repCode): args[0] the op, its body after.
pub fn serveCode(ch: *root.Chan) u64 {
    acquire();
    defer releaseLock();
    const a = ch.args;
    switch (a[0]) {
        0 => { // codeFreeze, once what is held of it lands
            while (heldMem(a[1], a[2])) {
                const gen = @atomicLoad(u32, &wake_gen, .acquire);
                releaseLock();
                waitGen(gen);
                acquire();
            }
            freezeRemote(a[1], a[2]);
        },
        1 => { // codeCool
            registered.remove(.{ .key = a[1], .soff = a[2] });
            _ = thaw(a[1], a[2]);
        },
        2 => { // codeCoolFile
            var i: usize = 0;
            while (i < nreg) : (i += 1) {
                if (regs[i].hot and regs[i].key == a[1]) _ = cool(i);
            }
        },
        3 => { // codeStop
            stopped = true;
            registered.n = 0;
            var i: usize = 0;
            while (i < nreg) : (i += 1) {
                if (regs[i].hot) _ = cool(i);
            }
        },
        4 => { // codeGo
            stopped = false;
            wake();
        },
        5 => detachFile(a[1]), // codeDetachFile
        6 => return lazyRange(a[1], a[2], a[3], a[4]), // codeLazy
        7 => _ = setStackLimit(a[1]), // codeStack
        else => {},
    }
    return 0;
}

// heldIn freezes the n pages of memory at at, which other processes ran as
// this one joined the registry.
pub fn heldIn(at: u64, n: u64) void {
    acquire();
    defer releaseLock();
    const pages: [*]const [2]u64 = @ptrFromInt(at);
    for (pages[0..n]) |p| freezeRemote(p[0], p[1]);
}

// freezeRemote freezes this process's writable views of memory (key, soff),
// which another process runs. The lock is held.
fn freezeRemote(key: u64, soff: u64) void {
    freezes +%= 1;
    remote_hot.add(.{ .key = key, .soff = soff });
    freezeViews(key, soff, 0);
}

// stopPage takes a page of code made executable at run time out of
// execution, with its syscalls back where its traps were, and gives it host
// protection prot. The lock is held.
fn stopPage(page: u64, prot: u32) bool {
    const i = find(page);
    if (i != nreg and regs[i].hot) return cool(i); // its copy goes, traps and all
    const traps = ownIn(page, page + PAGE);
    if (traps and !setProt(page, PAGE_READWRITE)) return false;
    untrapPage(page);
    return (traps and prot == PAGE_READWRITE) or setProt(page, prot);
}

// ownIn reports whether the stub has traps or trampoline jumps in [lo, hi).
// The lock is held.
fn ownIn(lo: u64, hi: u64) bool {
    for (own[0..nown]) |t| {
        if (t >= lo and t < hi) return true;
    }
    for (stolen[0..nstolen]) |*s| {
        if (s.at >= lo and s.at < hi) return true;
    }
    return false;
}

// stopPages stops the pages of [lo, hi) that run, before their protection
// changes or their bytes move. The lock is held.
fn stopPages(lo: u64, hi: u64) void {
    coolIn(lo, hi);
    var page = lo & ~(PAGE - 1);
    while (page < hi) : (page += PAGE) {
        const i = find(page);
        if (i == nreg or !emulated(i)) continue;
        const host = pageProt(page) orelse continue;
        if (host & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY) == 0) continue;
        _ = stopPage(page, winProt(regs[i].prot & ~PROT_EXEC));
    }
}

// The traps of code made executable at run time are the stub's own, in own
// (it puts them back with no call: a page may stop while the stub serves the
// supervisor); the rewriter's, in file code, the supervisor knows. trap_cache
// holds traps found to be either, by a hash of their address.
var trap_cache: [4096]u64 = [_]u64{0} ** 4096;
var own: [*]u64 = undefined;
var nown: usize = 0;
var capown: usize = 0;

fn cacheSlot(pc: u64) usize {
    return @intCast((pc *% 0x9e3779b97f4a7c15) >> 52);
}

// isTrap reports whether a trap instruction at pc is one the rewriter or the
// stub placed for a syscall; any other is the guest's own.
pub fn isTrap(pc: u64) bool {
    if (@atomicLoad(u64, &trap_cache[cacheSlot(pc)], .acquire) == pc) return true;
    acquire();
    const mine = for (own[0..nown]) |t| {
        if (t == pc) break true;
    } else false;
    releaseLock();
    if (!mine and root.request(LC_IS_TRAP, .{ pc, 0, 0, 0, 0, 0 }) != 1) return false;
    @atomicStore(u64, &trap_cache[cacheSlot(pc)], pc, .release);
    return true;
}

// forgetTraps drops what trap_cache knows of [lo, hi), whose code changed.
fn forgetTraps(lo: u64, hi: u64) void {
    for (&trap_cache) |*e| {
        const v = @atomicLoad(u64, e, .monotonic);
        if (v >= lo and v < hi) @atomicStore(u64, e, 0, .monotonic);
    }
}

// ownTrap records a trap the stub placed outside the guest's memory.
pub fn ownTrap(pc: u64) bool {
    acquire();
    defer releaseLock();
    return addOwn(pc);
}

// addOwn records a trap the stub placed. The lock is held.
fn addOwn(pc: u64) bool {
    if (nown == capown) {
        const n = @max(capown * 2, PAGE / 8);
        var b: usize = 0;
        var s: usize = n * 8;
        if (NtAllocateVirtualMemory(SELF, &b, 0, &s, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) < 0) return false;
        const fresh: [*]u64 = @ptrFromInt(b);
        @memcpy(fresh[0..nown], own[0..nown]);
        if (capown > 0) {
            var o: usize = @intFromPtr(own);
            var z: usize = 0;
            _ = NtFreeVirtualMemory(SELF, &o, &z, MEM_RELEASE);
        }
        own = fresh;
        capown = n;
    }
    own[nown] = pc;
    nown += 1;
    return true;
}

// dropOwn forgets the stub's traps in [lo, hi), and the instructions it
// replaced with jumps to trampolines there, putting the syscalls and the
// instructions back when untrap (the page is writable). The lock is held.
fn dropOwn(lo: u64, hi: u64, untrap: bool) void {
    forgetTraps(lo, hi);
    var k: usize = 0;
    while (k < nown) {
        const t = own[k];
        if (t >= lo and t < hi) {
            if (untrap) untrapSite(t & ~(PAGE - 1), @intCast(t & (PAGE - 1)));
            nown -= 1;
            own[k] = own[nown];
        } else k += 1;
    }
    k = 0;
    while (k < nstolen) {
        const s = &stolen[k];
        if (s.at >= lo and s.at < hi) {
            const d: [*]u8 = @ptrFromInt(s.at);
            if (untrap and std.mem.eql(u8, d[0..s.len], s.new[0..s.len])) @memcpy(d[0..s.len], s.orig[0..s.len]);
            nstolen -= 1;
            stolen[k] = stolen[nstolen];
        } else k += 1;
    }
}

// ---- trampolines for code made executable at run time (x86-64) -------------
//
// A syscall in such code whose run before it can move takes a trampoline, as
// one in file code does, rather than only its trap: Windows dispatches an
// exception on the guest's stack, into the red zone below rsp that Linux
// leaves alone across a syscall. The supervisor writes a page's trampolines
// into an area of the stub's in reach of it and says which instructions to
// replace with jumps to them (sandbox/anoncode_windows_amd64.go); the stub
// keeps what they were, to put back when the page stops.

const STOLEN_MAX = 16;
const Stolen = struct { at: u64, len: usize, orig: [STOLEN_MAX]u8, new: [STOLEN_MAX]u8 };
var stolen: [*]Stolen = undefined;
var nstolen: usize = 0;
var capstolen: usize = 0;

const TArea = struct { base: u64 = 0, used: u64 = 0 };
var tareas = [_]TArea{.{}} ** 64;
const TRAMP_ROOM: u64 = 512; // the least an area offers a page

// trampArea is an area in reach of page with room for its trampolines, or
// null (arm64 needs none: its islands are the stub's, see jitSiteWord). Only
// with alloc does it make one, which changes the region table: wxFault asks
// so before it looks a region up. The lock is held.
fn trampArea(page: u64, alloc: bool) ?*TArea {
    if (@import("builtin").cpu.arch != .x86_64) return null;
    for (&tareas) |*a| {
        if (a.base == 0) {
            if (!alloc) return null;
            a.base = stubPage(page, PAGE_EXECUTE_READWRITE) orelse return null;
            return a;
        }
        const d = if (a.base > page) a.base - page else page - a.base;
        if (PAGE - a.used >= TRAMP_ROOM and d + PAGE < REACH) return a;
    }
    return null;
}

fn areaArgs(a: ?*TArea) [2]u64 {
    const t = a orelse return .{ 0, 0 };
    return .{ t.base + t.used, PAGE - t.used };
}

// applyStolen puts the replacements the supervisor sent after a sites reply
// of r sites at sc into dst, the page at page or its copy held aside, and img
// when given, and takes the area's bytes its trampolines used. The lock is
// held.
fn applyStolen(a: *TArea, page: u64, dst: u64, sc: [*]const u32, r: usize, img: ?*[PAGE]u8) bool {
    const b: [*]const u8 = @ptrCast(sc);
    const at = 4 * (r + 1) + 8 * @as(usize, sc[r]);
    if (at + 8 > root.SLOT_SIZE - 128) return false;
    const n = std.mem.readInt(u32, b[at..][0..4], .little);
    a.used = @min(PAGE, (a.used + std.mem.readInt(u32, b[at + 4 ..][0..4], .little) + 15) & ~@as(u64, 15));
    var any = false;
    var p = at + 8;
    var k: u32 = 0;
    while (k < n and p + 4 + STOLEN_MAX <= root.SLOT_SIZE - 128) : (k += 1) {
        const off = std.mem.readInt(u16, b[p..][0..2], .little);
        const len = std.mem.readInt(u16, b[p + 2 ..][0..2], .little);
        const new = b[p + 4 ..][0..STOLEN_MAX];
        p += 4 + STOLEN_MAX;
        if (len > STOLEN_MAX or @as(u64, off) + len > PAGE) continue;
        const d: [*]u8 = @ptrFromInt(dst + off);
        var s = Stolen{ .at = page + off, .len = len, .orig = undefined, .new = undefined };
        @memcpy(s.orig[0..len], d[0..len]);
        @memcpy(s.new[0..len], new[0..len]);
        if (!addStolen(s)) continue;
        @memcpy(d[0..len], new[0..len]);
        if (img) |m| @memcpy(m[off..][0..len], new[0..len]);
        any = true;
    }
    return any;
}

fn addStolen(s: Stolen) bool {
    if (nstolen == capstolen) {
        const n = @max(capstolen * 2, PAGE / @sizeOf(Stolen));
        var b: usize = 0;
        var sz: usize = n * @sizeOf(Stolen);
        if (NtAllocateVirtualMemory(SELF, &b, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) < 0) return false;
        const fresh: [*]Stolen = @ptrFromInt(b);
        @memcpy(fresh[0..nstolen], stolen[0..nstolen]);
        if (capstolen > 0) {
            var o: usize = @intFromPtr(stolen);
            var z: usize = 0;
            _ = NtFreeVirtualMemory(SELF, &o, &z, MEM_RELEASE);
        }
        stolen = fresh;
        capstolen = n;
    }
    stolen[nstolen] = s;
    nstolen += 1;
    return true;
}

// untrapPage puts the syscalls of the writable page back where the stub's
// traps are. The lock is held.
fn untrapPage(page: u64) void {
    dropOwn(page, page + PAGE, true);
}

fn untrapSite(page: u64, off: u32) void {
    switch (@import("builtin").cpu.arch) {
        .aarch64 => {
            if (off % 4 != 0 or off + 4 > PAGE) return;
            const w: *u32 = @ptrFromInt(page + off);
            const cur = @atomicLoad(u32, w, .seq_cst);
            if (cur == 0 or root.arch.isJitBranch(page + off, cur)) _ = @cmpxchgStrong(u32, w, cur, 0xd4000001, .seq_cst, .seq_cst);
        },
        else => {
            if (off + 2 > PAGE) return;
            const b: [*]u8 = @ptrFromInt(page + off);
            if (b[0] == 0x0f) _ = @cmpxchgStrong(u8, &b[1], 0x0b, 0x05, .seq_cst, .seq_cst);
        },
    }
}

// makeWritable makes the executable pages of code made executable at run time
// in [a, a+n) writable again, for the supervisor to write into, and reports
// whether all of the range is memory the guest may write.
pub fn makeWritable(a: u64, n: u64, ch: *root.Chan) u64 {
    acquire();
    defer releaseLock();
    // The supervisor has had memory another process runs cooled there, as
    // the last answer asked: the page thaws here too.
    if (ch.args[3] != 0) cooledLocked(ch.args[3], ch.args[4], @truncate(ch.args[5]));
    if (!accessible(a, n, true)) return 1;
    var page = a & ~(PAGE - 1);
    while (page < a + n) : (page += PAGE) {
        const i = find(page);
        const f = frozenAt(page);
        const key = if (f) |k| frozen[k].key else if (i != nreg and regs[i].hot) regs[i].key else continue;
        const soff = if (f) |k| frozen[k].soff else regs[i].off;
        if (remote(key, soff)) {
            ch.args = .{ key, soff, freezes, 0, 0, 0 };
            return 2;
        }
        _ = thaw(key, soff);
    }
    return @intFromBool(!unexecute(a, n));
}

// unexecute makes the pages of code made executable at run time in [a, a+n)
// that are executable writable again (the guest may write them: accessible
// said so), so a write lands without a fault and runs only once rewritten.
// The lock is held.
fn unexecute(a: u64, n: u64) bool {
    var page = a & ~(PAGE - 1);
    while (page < a + n) : (page += PAGE) {
        const i = find(page);
        if (i == nreg or !emulated(i)) continue;
        const host = pageProt(page) orelse return false;
        if (host == PAGE_EXECUTE_READ and !stopPage(page, winProt(regs[i].prot & ~PROT_EXEC))) return false;
    }
    return true;
}

// rewritePage makes page, of an emulated region, executable with its syscall
// sites traps, and stops the executable pages the analysis found more entries
// of, to be analyzed again when they next run. The page is read-only while
// its sites are found, so a write meanwhile faults and waits; one landing in
// the moment it is writable for the patches changes what was analyzed, which
// the comparison after catches: its traps are taken back and it is done
// again. A stack's page stays writable throughout, without the comparison:
// the fault's own frames may be on it, and it stays writable after, where a
// syscall written meanwhile meets the backstop as one written later does.
// The lock is held.
// snap is a page being rewritten as analyzed, then as patched (the lock
// guards it).
var snap: [PAGE]u8 = undefined;

fn rewritePage(page: u64, pc: u64) bool {
    const j = find(page);
    if (j == nreg or !emulated(j)) return false;
    const stack = regs[j].stack;
    const prot = regs[j].prot; // j may move as trapSite takes island pages
    while (true) {
        if (!stack and !setProt(page, PAGE_READONLY)) return false;
        const src: [*]const u8 = @ptrFromInt(page);
        @memcpy(&snap, src[0..PAGE]);
        const ta = trampArea(page, false);
        const aa = areaArgs(ta);
        const rr = root.request(LC_ANON_SITES, .{ page, pc, 0, aa[0], aa[1], 0 });
        if (@as(i64, @bitCast(rr)) < 0) {
            _ = setProt(page, winProt(prot & ~PROT_EXEC));
            return false;
        }
        const r: usize = @intCast(rr & (ANON_STACK - 1));
        const sc: [*]const u32 = @ptrFromInt(@intFromPtr(root.scratch()));
        if (r == 0 and !stack and rr & ANON_STACK == 0) {
            // Read-only throughout, it holds what was analyzed.
            if (!setProt(page, PAGE_EXECUTE_READ)) return false;
            _ = NtFlushInstructionCache(SELF, page, PAGE);
            stopMore(sc, r, page);
            return true;
        }
        if (!stack and !setProt(page, PAGE_READWRITE)) return false;
        var any = false;
        for (sc[0..r]) |off| any = trapSite(page, off, &snap) or any;
        if (ta) |a| any = applyStolen(a, page, page, sc, r, &snap) or any;
        if (!setProt(page, if (rr & ANON_STACK != 0 or stack) PAGE_EXECUTE_READWRITE else PAGE_EXECUTE_READ)) return false;
        if (stack or std.mem.eql(u8, snap[0..], src[0..PAGE])) {
            _ = NtFlushInstructionCache(SELF, page, PAGE);
            stopMore(sc, r, page);
            return true;
        }
        _ = setProt(page, PAGE_READWRITE);
        if (any) dropOwn(page, page + PAGE, true);
    }
}

// trapSite turns the syscall at off in page into the stub's way in (on arm64
// its island, see jitSiteWord; a trap otherwise), if it is still the syscall,
// makes img what the page then holds, and reports whether it did.
fn trapSite(page: u64, off: u32, img: *[PAGE]u8) bool {
    switch (@import("builtin").cpu.arch) {
        .aarch64 => {
            if (off % 4 != 0 or off + 4 > PAGE) return false;
            const w: *u32 = @ptrFromInt(page + off);
            const to = root.arch.jitSiteWord(page + off, if (off >= 4) std.mem.readInt(u32, img[off - 4 ..][0..4], .little) else null);
            if (!addOwn(page + off)) return false;
            if (@cmpxchgStrong(u32, w, 0xd4000001, to, .seq_cst, .seq_cst) != null) {
                nown -= 1;
                return false;
            }
            std.mem.writeInt(u32, img[off..][0..4], to, .little);
        },
        else => {
            if (off + 2 > PAGE) return false; // a syscall across the page's end is left for the next page to own
            const b: [*]u8 = @ptrFromInt(page + off);
            if (b[0] != 0x0f or !addOwn(page + off)) return false;
            if (@cmpxchgStrong(u8, &b[1], 0x05, 0x0b, .seq_cst, .seq_cst) != null) {
                nown -= 1;
                return false;
            }
            img[off + 1] = 0x0b;
        },
    }
    @atomicStore(u64, &trap_cache[cacheSlot(page + off)], page + off, .release);
    return true;
}

// pageProt is the host protection of page, or null when it is not committed.
fn pageProt(page: u64) ?u32 {
    var mi: MemInfo = undefined;
    if (NtQueryVirtualMemory(SELF, page, 0, &mi, @sizeOf(MemInfo), null) < 0 or mi.state != MEM_COMMIT_STATE) return null;
    return mi.protect & 0xff;
}

fn setProt(page: u64, prot: u32) bool {
    var b: usize = page;
    var s: usize = PAGE;
    var old: u32 = 0;
    const i = find(page);
    return NtProtectVirtualMemory(SELF, &b, &s, if (i != nreg and regs[i].cow) cowProt(prot) else prot, &old) >= 0;
}

// readable reports whether [a, a+n) is readable guest memory: one region
// mapped with PROT_READ, or the heap below the break. The lock is held.
fn readable(a: u64, n: u64) bool {
    const end, const o = @addWithOverflow(a, n);
    if (o != 0) return false;
    if (a >= brk_base and end <= brk_cur) return true;
    const i = find(a);
    if (i == nreg) return false;
    const r = regs[i];
    return r.kind != .free and r.kind != .eof and r.prot & PROT_READ != 0 and end <= r.hi and (r.lazy == 0 or hostLets(a, end, false));
}

// copyGuest copies n bytes between guest memory at a and the stub's buffer
// buf, into the guest when poke. It holds the lock, so no munmap or mprotect
// changes the range under the copy, and copies only when all of it is
// committed guest memory that allows the access; false leaves the copy to the
// supervisor, which reports the bad address.
pub fn copyGuest(a: u64, buf: usize, n: u64, poke: bool) bool {
    if (n == 0) return true;
    acquire();
    defer releaseLock();
    if (!accessible(a, n, poke)) return false;
    if (poke and !unshade(a, n)) return false; // left to the supervisor (makeWritable)
    if (poke and !unexecute(a, n)) return false; // a write the stub makes never faults
    const g: [*]u8 = @ptrFromInt(a);
    const b: [*]u8 = @ptrFromInt(buf);
    if (poke) @memcpy(g[0..n], b[0..n]) else @memcpy(b[0..n], g[0..n]);
    return true;
}

// load64 reads the guest's u64 at addr, or null when it is not committed
// guest memory that allows reading.
pub fn load64(addr: u64) ?u64 {
    acquire();
    defer releaseLock();
    if (!accessible(addr, 8, false)) return null;
    return std.mem.readInt(u64, @as(*const [8]u8, @ptrFromInt(addr)), .little);
}

// load32 reads the aligned guest word at addr in one load (a futex word), or
// null when it is not committed guest memory that allows reading.
pub fn load32(addr: u64) ?u32 {
    acquire();
    defer releaseLock();
    if (!accessible(addr, 4, false)) return null;
    return @atomicLoad(u32, @as(*const u32, @ptrFromInt(addr)), .seq_cst);
}

const MemInfo = extern struct {
    base: usize,
    alloc_base: usize,
    alloc_protect: u32,
    partition: u16,
    _pad: u16,
    size: usize,
    state: u32,
    protect: u32,
    typ: u32,
    _pad2: u32,
};

const MEM_COMMIT_STATE: u32 = 0x1000;
const PAGE_GUARD: u32 = 0x100;

// accessible reports whether [a, a+n) may be read, or written when write:
// the heap below the break, regions of the mmap area by their Linux
// protection, and anything else (the image, the stack) by what Windows says
// of its pages. The lock is held.
fn accessible(a: u64, n: u64, write: bool) bool {
    const end, const o = @addWithOverflow(a, n);
    if (o != 0) return false;
    const need: u64 = if (write) PROT_WRITE else PROT_READ;
    var p = a;
    while (p < end) {
        if (p >= brk_base and p < brk_cur) {
            p = brk_cur;
            continue;
        }
        const i = find(p);
        if (i != nreg) {
            if (regs[i].kind == .free or regs[i].kind == .eof or regs[i].prot & need == 0) return false;
            if (regs[i].lazy != 0 and !hostLets(p, @min(end, regs[i].hi), write)) return false;
            p = regs[i].hi;
            continue;
        }
        var mi: MemInfo = undefined;
        if (NtQueryVirtualMemory(SELF, p, 0, &mi, @sizeOf(MemInfo), null) < 0) return false;
        if (mi.state != MEM_COMMIT_STATE or mi.protect & PAGE_GUARD != 0) return false;
        const ok = switch (mi.protect & 0xff) {
            0x04, 0x08, 0x40, 0x80 => true,
            0x02, 0x20 => !write,
            else => false,
        };
        if (!ok) return false;
        p = mi.base + mi.size;
    }
    return true;
}

// The lock guards the region table: 0 free, 1 held, 2 held with a thread
// asleep on lock_ev (auto-reset, made by the first to sleep). A thread that
// finds it held spins a little, then sleeps: spinning on, a crowd of threads
// (thousands exiting, each unmapping its stack) would keep a preempted holder
// off the processors. The lock is the thread's again when it holds it
// already: a copy into guest memory, under the lock, can fault into wxFault
// on the same thread.
var lock: u32 = 0;
var lock_ev: HANDLE = 0;
var lock_owner: u32 = 0;
var lock_depth: u32 = 0;

fn acquire() void {
    const me: u32 = @truncate(root.arch.tebLoad(0x48)); // the thread id
    if (@atomicLoad(u32, &lock_owner, .monotonic) == me) {
        lock_depth += 1;
        return;
    }
    if (!tryLock()) {
        // The event is in place before the lock says a thread sleeps, so the
        // holder that sees it saying so finds the event to set.
        const ev = lockEvent();
        while (@atomicRmw(u32, &lock, .Xchg, 2, .acq_rel) != 0) {
            if (ev != 0) _ = NtWaitForSingleObject(ev, 0, null) else std.atomic.spinLoopHint();
        }
    }
    @atomicStore(u32, &lock_owner, me, .monotonic);
    lock_depth = 1;
}

fn tryLock() bool {
    var i: u32 = 0;
    while (i < 100) : (i += 1) {
        if (@atomicLoad(u32, &lock, .monotonic) == 0 and @cmpxchgWeak(u32, &lock, 0, 1, .acquire, .monotonic) == null) return true;
        std.atomic.spinLoopHint();
    }
    return false;
}

fn lockEvent() HANDLE {
    const ev = @atomicLoad(HANDLE, &lock_ev, .acquire);
    if (ev != 0) return ev;
    var h: HANDLE = 0;
    if (NtCreateEvent(&h, 0x1f0003, null, 1, 0) < 0) return 0; // EVENT_ALL_ACCESS, SynchronizationEvent
    if (@cmpxchgStrong(HANDLE, &lock_ev, 0, h, .acq_rel, .acquire)) |won| {
        _ = NtClose(h);
        return won;
    }
    return h;
}

fn releaseLock() void {
    lock_depth -= 1;
    if (lock_depth != 0) return;
    @atomicStore(u32, &lock_owner, 0, .monotonic);
    if (@atomicRmw(u32, &lock, .Xchg, 0, .acq_rel) == 2) {
        const ev = @atomicLoad(HANDLE, &lock_ev, .acquire);
        if (ev != 0) _ = NtSetEvent(ev, null);
    }
}

// cloned gives a fork child, whose only thread holds the lock (lockAll), the
// lock as its own: the parent's sleepers and its event are not the child's.
pub fn cloned() void {
    lock_ev = 0;
    @atomicStore(u32, &lock, 1, .release);
    lock_owner = @truncate(root.arch.tebLoad(0x48));
}

// The memory syscalls' numbers: x86-64's own, or asm-generic on arm64.
const NR = switch (@import("builtin").cpu.arch) {
    .aarch64 => .{ .mmap = 222, .mprotect = 226, .munmap = 215, .brk = 214, .mremap = 216, .msync = 227, .madvise = 233, .shmat = 196, .shmdt = 197, .mlock = 228, .munlock = 229, .mlockall = 230, .munlockall = 231, .mlock2 = 284, .setrlimit = 164, .prlimit64 = 261 },
    else => .{ .mmap = 9, .mprotect = 10, .munmap = 11, .brk = 12, .mremap = 25, .msync = 26, .madvise = 28, .shmat = 30, .shmdt = 67, .mlock = 149, .munlock = 150, .mlockall = 151, .munlockall = 152, .mlock2 = 325, .setrlimit = 160, .prlimit64 = 302 },
};

// The reads the supervisor serves into guest memory, and the size of the
// struct epoll_event they fill (packed on x86-64). arm64 has no epoll_wait.
const RD = switch (@import("builtin").cpu.arch) {
    .aarch64 => .{ .read = 63, .pread64 = 67, .readv = 65, .preadv = 69, .preadv2 = 286, .epoll_wait = ~@as(u64, 0), .epoll_pwait = 22, .epoll_pwait2 = 441, .event = 16 },
    else => .{ .read = 0, .pread64 = 17, .readv = 19, .preadv = 295, .preadv2 = 327, .epoll_wait = 232, .epoll_pwait = 281, .epoll_pwait2 = 441, .event = 12 },
};

// A read the supervisor serves stops where the guest's buffer stops being
// writable, as Linux's copy does, but the supervisor cannot see this
// process's memory: outPrefix measures it at the call's entry, for the
// request's ret. Each slot (thread) keeps the writable span it last found,
// good while wgen stands; what can take write access away bumps it once done
// (wroteMaps): munmap, mprotect, mremap, a fixed mapping, brk, SysV attach
// and detach.
pub const OUT_TAG: u64 = 2 << 62;
pub const Span = struct { lo: u64 = 0, hi: u64 = 0, gen: u64 = std.math.maxInt(u64) };
var wgen: u64 = 0;

fn wroteMaps() void {
    _ = @atomicRmw(u64, &wgen, .Add, 1, .release);
}

// outPrefix is OUT_TAG with how much of guest syscall nr's output vector the
// guest can write from its start, for a read the supervisor serves into guest
// memory; 0 for any other call, or one the supervisor fails before reading.
pub fn outPrefix(nr: u64, a: [6]u64) u64 {
    const p = if (nr == RD.read or nr == RD.pread64)
        writablePrefix(a[1], @min(a[2], MAX_RW_COUNT))
    else if (nr == RD.readv or nr == RD.preadv or nr == RD.preadv2)
        vecPrefix(a[1], a[2]) orelse return 0
    else if (nr == RD.epoll_wait or nr == RD.epoll_pwait or nr == RD.epoll_pwait2) blk: {
        const m: i32 = @bitCast(@as(u32, @truncate(a[2])));
        if (m <= 0) return 0;
        break :blk writablePrefix(a[1], @as(u64, @intCast(m)) * RD.event);
    } else return 0;
    return OUT_TAG | p;
}

// vecPrefix is how much of the cnt iovecs at iov the guest can write from the
// start, or null when the vector itself is bad.
fn vecPrefix(iov: u64, cnt: u64) ?u64 {
    if (cnt > 1024) return null;
    var v: [16][2]u64 = undefined;
    var total: u64 = 0;
    var i: u64 = 0;
    while (i < cnt) : (i += v.len) {
        const k: u64 = @min(cnt - i, v.len);
        if (!copyGuest(iov + i * 16, @intFromPtr(&v), k * 16, false)) return null;
        for (v[0..k]) |x| {
            if (x[1] > std.math.maxInt(i64)) return null;
            const l = @min(x[1], MAX_RW_COUNT - total);
            if (l == 0) continue;
            const p = writablePrefix(x[0], l);
            total += p;
            if (p < l or total == MAX_RW_COUNT) return total;
        }
    }
    return total;
}

// writablePrefix is how much of [a, a+n) the guest can write from its start:
// the heap below the break, regions of the mmap area by their Linux
// protection, and anything else (the image, the stack) by what Windows says
// of its pages.
fn writablePrefix(a: u64, n: u64) u64 {
    const end = a +| n;
    const s = &blocks.mine().wspan;
    const g = @atomicLoad(u64, &wgen, .acquire);
    if (g == s.gen and a >= s.lo and end <= s.hi) return n;
    acquire();
    defer releaseLock();
    var p = a;
    var lo = a;
    while (p < end) {
        var from = p;
        var to: u64 = undefined;
        const i = find(p);
        if (p >= brk_base and p < brk_cur) {
            from, to = .{ brk_base, brk_cur };
        } else if (i != nreg) {
            const r = &regs[i];
            if (r.kind == .free or r.kind == .eof or r.prot & PROT_WRITE == 0) break;
            from, to = .{ r.lo, r.hi };
        } else {
            var mi: MemInfo = undefined;
            if (NtQueryVirtualMemory(SELF, p, 0, &mi, @sizeOf(MemInfo), null) < 0) break;
            if (mi.state != MEM_COMMIT_STATE or mi.protect & PAGE_GUARD != 0) break;
            switch (mi.protect & 0xff) {
                0x04, 0x08, 0x40, 0x80 => {},
                else => break,
            }
            from, to = .{ mi.base, mi.base + mi.size };
        }
        if (p == a) lo = from;
        p = to;
    }
    if (p > a) s.* = .{ .lo = lo, .hi = p, .gen = g };
    return @min(p, end) - a;
}

// serve answers the memory syscalls; null for any other.
pub fn serve(nr: u64, a: [6]u64) ?u64 {
    switch (nr) {
        NR.mlock, NR.munlock, NR.mlock2, NR.mlockall, NR.munlockall => return lockCall(nr, a),
        NR.mmap, NR.mprotect, NR.munmap, NR.brk, NR.mremap, NR.msync, NR.madvise, NR.shmat, NR.shmdt => {},
        else => return null,
    }
    var lk: u64 = 0;
    if (prelock(nr, a, &lk)) |e| return e;
    acquire();
    const brk_was = up(brk_cur);
    const r = serveLocked(nr, a);
    if (@as(i64, @bitCast(r)) >= 0) switch (nr) {
        NR.mmap => {
            if (a[3] & MAP_FIXED != 0) shmvma.cut(r, r + up(a[1]));
            _ = vmflags.mapped(r, r + up(a[1]), lk);
        },
        NR.munmap => {
            shmvma.cut(a[0], a[0] +% up(a[1]));
            vmflags.cut(a[0], a[0] +% up(a[1]));
        },
        NR.mprotect => shmvma.protect(a[0], a[0] +% up(a[1]), a[2]),
        NR.mremap => {
            shmvma.remap(a[0], a[1], a[2], a[3], r, PAGE);
            vmflags.remap(a[0], a[1], a[2], a[3], r, PAGE);
        },
        NR.brk => if (up(brk_cur) > brk_was) {
            _ = vmflags.mapped(brk_was, up(brk_cur), 0);
        } else if (up(brk_cur) < brk_was) vmflags.cut(up(brk_cur), brk_was),
        else => {},
    };
    if (@as(i64, @bitCast(r)) >= 0) switch (nr) {
        NR.mmap, NR.shmat => if (nearStack(r, r +% up(a[1]))) restack(),
        NR.munmap, NR.shmdt => if (nearStack(a[0], a[0] +% up(a[1])) or nr == NR.shmdt) restack(),
        NR.mremap => if (nearStack(a[0], a[0] +% up(a[1])) or nearStack(r, r +% up(a[2]))) restack(),
        else => {},
    };
    switch (nr) {
        NR.mprotect, NR.munmap, NR.brk, NR.mremap, NR.shmat, NR.shmdt => wroteMaps(),
        NR.mmap => if (a[3] & MAP_FIXED != 0) wroteMaps(),
        else => {},
    }
    releaseLock();
    shmTell();
    return r;
}

// shmTell tells the supervisor each attachment's count of mappings that
// changed (shmvma), the lock let go.
fn shmTell() void {
    while (true) {
        acquire();
        const x = shmvma.next();
        releaseLock();
        const e = x orelse return;
        _ = root.request(LC_SHMGONE, .{ e[0], e[1], 0, 0, 0, 0 });
    }
}

fn serveLocked(nr: u64, a: [6]u64) u64 {
    return switch (nr) {
        NR.mmap => blk: {
            map_noexec = false;
            const r = mmap(a[0], a[1], a[2], a[3], a[4] & 0xffffffff, a[5]);
            if (map_noexec and @as(i64, @bitCast(r)) >= 0) markNoexec(r, r + up(a[1]));
            break :blk r;
        },
        NR.mprotect => mprotect(a[0], a[1], a[2]),
        NR.munmap => munmap(a[0], a[1]),
        NR.brk => brk(a[0]),
        NR.mremap => mremap(a[0], a[1], a[2], a[3], a[4]),
        NR.msync => msync(a[0], a[1], a[2]),
        NR.madvise => madvise(a[0], a[1], a[2]),
        NR.shmat => shmat(a[0], a[1], a[2]),
        NR.shmdt => shmdt(a[0]),
        else => unreachable,
    };
}

// shmat attaches a SysV segment: the supervisor makes a section for it, the
// stub maps it into the guest address space and records the attachment cookie
// so shmdt can drop every piece.
fn shmat(shmid: u64, addr_in: u64, flg: u64) u64 {
    const SHM_RDONLY: u64 = 0o10000;
    const SHM_RND: u64 = 0o20000;
    const SHM_REMAP: u64 = 0o40000;
    const SHM_EXEC: u64 = 0o100000;
    if (flg & SHM_EXEC != 0 and flg & SHM_RDONLY == 0 and !rwxAllowed()) return neg(EACCES);
    if (!shmvma.room()) return neg(ENOMEM);
    var addr = addr_in;
    if (addr != 0) {
        if (flg & SHM_RND != 0) {
            addr &= ~(PAGE - 1);
        } else if (addr & (PAGE - 1) != 0) return neg(EINVAL);
    }
    const k = root.request(LC_SHMAT, .{ shmid, flg, 0, 0, 0, 0 });
    if (@as(i64, @bitCast(k)) < 0) return k;
    const sec: HANDLE = @intCast(k & 0xffffffff);
    const key = root.slot().args[0];
    const n = (k >> 32) * PAGE;
    var prot: u64 = if (flg & SHM_RDONLY != 0) PROT_READ else PROT_READ | PROT_WRITE;
    if (flg & SHM_EXEC != 0) prot |= PROT_EXEC;
    var lo: u64 = 0;
    if (addr != 0) {
        lo = addr;
        if (!inArea(lo, lo + n) and !reserveAt(lo, lo + n)) {
            _ = NtClose(sec);
            return neg(ENOMEM);
        }
        if (anyMapped(lo, lo + n)) {
            if (flg & SHM_REMAP == 0 or !unmapRange(lo, lo + n)) {
                _ = NtClose(sec);
                return neg(EINVAL);
            }
        }
    } else {
        lo = freeSpan(n, PAGE) orelse newArea(n) orelse {
            _ = NtClose(sec);
            return neg(ENOMEM);
        };
    }
    const i = carve(lo, lo + n) orelse {
        _ = NtClose(sec);
        return neg(ENOMEM);
    };
    if (!mapView(i, sec, 0, prot, key, n, flg & SHM_RDONLY == 0, 0)) {
        _ = NtClose(sec);
        return neg(EACCES);
    }
    regs[i].file = true;
    bornFrozen(i);
    root.ensureService(); // a shared view: the registry may owe this process a freeze
    const c = root.request(LC_SHMATTACHED, .{ shmid, 0, 0, 0, 0, 0 });
    if (@as(i64, @bitCast(c)) < 0) {
        _ = release(i, lo, lo + n);
        return c;
    }
    regs[find(lo)].shm = c;
    shmvma.cut(lo, lo + n);
    shmvma.attach(lo, lo + n, prot, c, n);
    _ = vmflags.mapped(lo, lo + n, 0);
    return lo;
}

// shmdt unmaps the mappings of an attachment that shmvma.detach picks for
// addr, as Linux's does.
fn shmdt(addr: u64) u64 {
    const rs = shmvma.detach(addr) orelse return neg(EINVAL);
    for (rs) |e| _ = unmapRange(e.lo, e.hi);
    for (rs) |e| vmflags.cut(e.lo, e.hi);
    for (rs) |e| shmvma.cut(e.lo, e.hi);
    return 0;
}
