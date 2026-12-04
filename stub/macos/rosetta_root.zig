// rosetta_root.zig — the root of the Rosetta-hosted runtime: the arm64 stub
// (stub.zig) on rt.zig's libSystem, for rlaunch.zig to map into an x86-64
// process. tstate.rosetta keys off rosetta_runtime.
pub usingnamespace @import("stub.zig");
pub const rosetta_runtime = true;

comptime {
    _ = @import("rt.zig");
}
