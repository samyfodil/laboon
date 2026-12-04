// reloc.zig — build tool: turn the Rosetta-hosted runtime's Mach-O (an arm64
// PIE linked at 0x100000000) into the flat image rlaunch.zig maps, relocated
// to BASE. It applies the rebase opcodes and moves every segment and section
// address by the slide. The runtime defines every libc symbol it calls
// (rt.zig), so the only binds left are the thread-local descriptors' thunk
// (rt_entry repoints them) and dyld_stub_binder (no lazy stub remains); any
// other is a missing definition, and the build fails naming it.
//
//   zig run reloc.zig -- in.macho out.img

const std = @import("std");

const abi = @import("rtabi.zig");
const BASE = abi.BASE;
const Header = abi.Header;
const Seg = abi.Seg;
const MAGIC = abi.MAGIC;
const LINKED: u64 = 0x1_0000_0000;

const SegCmd = extern struct { cmd: u32, size: u32, name: [16]u8, vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64, maxprot: i32, initprot: i32, nsects: u32, flags: u32 };
const Sect = extern struct { name: [16]u8, seg: [16]u8, addr: u64, size: u64, off: u32, @"align": u32, reloff: u32, nreloc: u32, flags: u32, r1: u32, r2: u32, r3: u32 };

fn uleb(b: []const u8, i: *usize) u64 {
    var v: u64 = 0;
    var s: u6 = 0;
    while (true) {
        const c = b[i.*];
        i.* += 1;
        v |= @as(u64, c & 0x7f) << s;
        if (c & 0x80 == 0) return v;
        s += 7;
    }
}

fn name(n: *const [16]u8) []const u8 {
    return std.mem.sliceTo(n, 0);
}

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    const a = arena.allocator();
    const args = try std.process.argsAlloc(a);
    const in = try std.fs.cwd().readFileAlloc(a, args[1], 64 << 20);
    const b = try a.dupe(u8, in);
    const slide = BASE - LINKED;

    var segs = std.ArrayList(*align(1) SegCmd).init(a);
    var rebase: [2]u32 = .{ 0, 0 };
    var binds: [3][2]u32 = .{ .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 } };
    var entryoff: u64 = 0;
    const ncmds = std.mem.readInt(u32, b[16..20], .little);
    var off: usize = 32;
    var i: u32 = 0;
    while (i < ncmds) : (i += 1) {
        const cmd = std.mem.readInt(u32, b[off..][0..4], .little);
        const size = std.mem.readInt(u32, b[off + 4 ..][0..4], .little);
        switch (cmd) {
            0x19 => try segs.append(@ptrCast(b[off..].ptr)),
            0x80000022 => {
                const w = std.mem.bytesAsSlice(u32, b[off + 8 .. off + 48]);
                rebase = .{ w[0], w[1] };
                binds = .{ .{ w[2], w[3] }, .{ w[4], w[5] }, .{ w[6], w[7] } };
            },
            0x80000028 => entryoff = std.mem.readInt(u64, b[off + 8 ..][0..8], .little),
            else => {},
        }
        off += size;
    }

    // Rebases: each names a pointer in a segment's file bytes.
    {
        const r = b[rebase[0] .. rebase[0] + rebase[1]];
        var p: usize = 0;
        var seg: usize = 0;
        var addr: u64 = 0;
        while (p < r.len) {
            const op = r[p] & 0xf0;
            const imm = r[p] & 0x0f;
            p += 1;
            switch (op) {
                0x00 => break,
                0x10 => {},
                0x20 => {
                    seg = imm;
                    addr = uleb(r, &p);
                },
                0x30 => addr += uleb(r, &p),
                0x40 => addr += @as(u64, imm) * 8,
                0x50, 0x60, 0x70, 0x80 => {
                    const times: u64 = switch (op) {
                        0x50 => imm,
                        0x60, 0x80 => uleb(r, &p),
                        else => 1,
                    };
                    const skip: u64 = switch (op) {
                        0x70 => uleb(r, &p),
                        0x80 => uleb(r, &p),
                        else => 0,
                    };
                    var k: u64 = 0;
                    while (k < times) : (k += 1) {
                        const s = segs.items[seg];
                        const fo = s.fileoff + addr;
                        const v = std.mem.readInt(u64, b[fo..][0..8], .little);
                        std.mem.writeInt(u64, b[fo..][0..8], v + slide, .little);
                        addr += 8 + skip;
                    }
                },
                else => return error.BadRebase,
            }
        }
    }

    // Binds: only the two the runtime does without.
    for (binds) |bd| {
        const r = b[bd[0] .. bd[0] + bd[1]];
        var p: usize = 0;
        while (p < r.len) {
            const op = r[p] & 0xf0;
            p += 1;
            switch (op) {
                0x40 => {
                    const s = std.mem.sliceTo(r[p..], 0);
                    p += s.len + 1;
                    if (!std.mem.eql(u8, s, "__tlv_bootstrap") and !std.mem.eql(u8, s, "dyld_stub_binder")) {
                        std.debug.print("reloc: unresolved symbol {s}\n", .{s});
                        return error.Unresolved;
                    }
                },
                0x20, 0x70, 0x80, 0xa0 => _ = uleb(r, &p),
                0x60 => _ = uleb(r, &p),
                0xc0 => {
                    _ = uleb(r, &p);
                    _ = uleb(r, &p);
                },
                else => {},
            }
        }
    }

    // The entry: rt_entry (the link's --entry), an offset into __TEXT.
    var entry: u64 = 0;
    for (segs.items) |s| {
        if (std.mem.eql(u8, name(&s.name), "__TEXT")) entry = s.vmaddr + entryoff + slide;
    }
    if (entry == 0) return error.NoEntry;

    var out = std.ArrayList(u8).init(a);
    var list = std.ArrayList(Seg).init(a);
    var data_off: u64 = 0;
    for (segs.items) |s| {
        const nm = name(&s.name);
        if (std.mem.eql(u8, nm, "__PAGEZERO") or std.mem.eql(u8, nm, "__LINKEDIT")) continue;
        try list.append(.{ .vmaddr = s.vmaddr + slide, .vmsize = s.vmsize, .off = data_off, .filesize = s.filesize, .prot = @intCast(s.initprot) });
        data_off += s.filesize;
    }
    // Move the header's addresses last: the rebases above read the old ones.
    for (segs.items) |s| {
        if (std.mem.eql(u8, name(&s.name), "__PAGEZERO")) continue;
        s.vmaddr += slide;
        const sects: [*]align(1) Sect = @ptrCast(@as([*]u8, @ptrCast(s)) + @sizeOf(SegCmd));
        var k: u32 = 0;
        while (k < s.nsects) : (k += 1) sects[k].addr += slide;
    }
    const hdr_len = @sizeOf(Header) + list.items.len * @sizeOf(Seg);
    try out.appendSlice(std.mem.asBytes(&Header{ .magic = MAGIC, .entry = entry, .nseg = list.items.len }));
    for (list.items) |*s| {
        s.off += hdr_len;
        try out.appendSlice(std.mem.asBytes(s));
    }
    for (segs.items) |s| {
        const nm = name(&s.name);
        if (std.mem.eql(u8, nm, "__PAGEZERO") or std.mem.eql(u8, nm, "__LINKEDIT")) continue;
        try out.appendSlice(b[s.fileoff .. s.fileoff + s.filesize]);
    }
    try std.fs.cwd().writeFile(.{ .sub_path = args[2], .data = out.items });
}
