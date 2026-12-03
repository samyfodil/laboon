// rtabi.zig — what the Rosetta-hosted runtime (rt.zig), its launcher
// (rlaunch.zig) and its image builder (reloc.zig) share. The supervisor knows
// BOX too (internal/sandbox/rosetta_darwin.go).

// BASE is where the runtime image is linked to run.
pub const BASE: u64 = 0x7_0000_0000;

// The image: Header, then nseg Seg records, then the segments' bytes.
pub const Header = extern struct { magic: u64, entry: u64, nseg: u64 };
pub const Seg = extern struct { vmaddr: u64, vmsize: u64, off: u64, filesize: u64, prot: u64 };
pub const MAGIC: u64 = 0x474d_4952_5452;

// BOX is the launcher's handoff page; the runtime's main stack lies above it.
pub const BOX: u64 = 0x6_f000_0000;
pub const BOX_LEN: u64 = 0x4000;
pub const BOX_MAGIC: u64 = 0x524f5345_54544121;
pub const Box = extern struct {
    magic: u64,
    entry: u64, // rt_entry
    sp: u64, // the main thread's stack top
    argc: u64,
    argv: u64,
    envp: u64,
    proxy: Proxy,
};

// Proxy is the mailbox of the launcher's x86-64 thread, which makes the calls
// that need the x86-64 libSystem (libsandbox, the commpage's clocks).
pub const Proxy = extern struct {
    state: u32, // 0 idle, 1 asked, 2 answered
    op: u32,
    a: [6]u64,
    ret: i64,
};
pub const PX_SANDBOX: u32 = 1;
pub const PX_MONO: u32 = 2; // Darwin's CLOCK_MONOTONIC, in ns
