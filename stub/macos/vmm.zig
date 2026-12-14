// vmm.zig — the HVF backend's VM monitor: run an unmodified Linux guest inside a
// Hypervisor.framework VM and surface each `svc` as a syscall for laboon's
// existing supervisor to service (see BACKEND.md). This is the Zig form of the
// proven C spikes (../hvf/hvspike5.c). run() surfaces each `svc`; serveSyscall()
// posts it over the existing channel and handles REP_PEEK/REP_POKE against the
// VM's RAM. Phase 2b: REP_HOST/fork/clone in the VM model, the stub-local fast
// paths, and the HVF stub main that drives this with chan.exchange.
//
// Register/sysreg values are from <Hypervisor/hv_vcpu_types.h>.

const std = @import("std");
const shmvma = @import("shmvma");
const vmflags = @import("vmflags");
const smaps = @import("smaps.zig");
const chan = @import("chan.zig"); // the shared-memory channel ABI, reused as-is
const fdlink = @import("fdlink.zig");

const hv_return_t = c_int;
const HV_SUCCESS: hv_return_t = 0;

// hv_vcpu_exit_t: a 4-byte reason, 4 pad, then the exception triple.
const VcpuExit = extern struct {
    reason: u32,
    exception: extern struct {
        syndrome: u64, // ESR of the trapping exception
        virtual_address: u64,
        physical_address: u64, // the faulting IPA (stage-2 faults)
    },
};
const EXIT_EXCEPTION: u32 = 1;

// General registers (enum order: X0=0..X30=30, then PC, FPCR, FPSR, CPSR).
const REG_X0: u32 = 0;
const REG_PC: u32 = 31;
const REG_FPCR: u32 = 32;
const REG_FPSR: u32 = 33;
const REG_CPSR: u32 = 34;
const SIMD_Q0: u32 = 0; // hv_simd_fp_reg_t enum: Q0..Q31 = 0..31
const Simd16 = @Vector(16, u8); // hv_simd_fp_uchar16_t

// System registers (explicit values from the header).
const SR_SCTLR_EL1: u32 = 0xc080;
const SR_CPACR_EL1: u32 = 0xc082;
const SR_TTBR0_EL1: u32 = 0xc100;
const SR_TCR_EL1: u32 = 0xc102;
const SR_SPSR_EL1: u32 = 0xc200;
const SR_ELR_EL1: u32 = 0xc201;
const SR_ESR_EL1: u32 = 0xc290;
const SR_FAR_EL1: u32 = 0xc300;
const SR_MAIR_EL1: u32 = 0xc510;
const SR_VBAR_EL1: u32 = 0xc600;
const SR_SP_EL1: u32 = 0xe208;

const MEM_READ: u64 = 1;
const MEM_WRITE: u64 = 2;
const MEM_EXEC: u64 = 4;

extern "c" fn hv_vm_create(config: ?*anyopaque) hv_return_t;
extern "c" fn hv_vm_destroy() hv_return_t;
extern "c" fn hv_vm_map(addr: *anyopaque, ipa: u64, size: usize, flags: u64) hv_return_t;
extern "c" fn hv_vcpu_create(vcpu: *u64, exit: **VcpuExit, config: ?*anyopaque) hv_return_t;
extern "c" fn hv_vcpu_destroy(vcpu: u64) hv_return_t;
extern "c" fn hv_vcpu_run(vcpu: u64) hv_return_t;
extern "c" fn hv_vcpus_exit(vcpus: [*]const u64, count: u32) hv_return_t;
extern "c" fn hv_vcpu_set_reg(vcpu: u64, reg: u32, value: u64) hv_return_t;
extern "c" fn hv_vcpu_get_reg(vcpu: u64, reg: u32, value: *u64) hv_return_t;
extern "c" fn hv_vcpu_set_sys_reg(vcpu: u64, reg: u32, value: u64) hv_return_t;
extern "c" fn hv_vcpu_set_trap_debug_exceptions(vcpu: u64, value: bool) hv_return_t;
extern "c" fn hv_vcpu_get_sys_reg(vcpu: u64, reg: u32, value: *u64) hv_return_t;
extern "c" fn hv_vcpu_get_simd_fp_reg(vcpu: u64, reg: u32, value: *Simd16) hv_return_t;
extern "c" fn hv_vcpu_set_simd_fp_reg(vcpu: u64, reg: u32, value: Simd16) hv_return_t;

// Control region near the top of the FIRST GiB (identity-mapped), out of the way
// of the guest binary (low), its brk heap (grows up) and its mmap/stack (grow
// down). 4 KiB granule: L0 -> L1 -> L2 -> 512 L3 tables (2 MiB, L3_BASE) that map
// the first GiB as pages, so mprotect can enforce per-page permissions there;
// L1[1..32] then block-map [1 GiB, 32 GiB) for the extended mmap window (init).
const L3_BASE: u64 = 0x3FC0_0000; // 512 L3 tables, 4 KiB each = 2 MiB (0..1 GiB)
const L2_IPA: u64 = 0x3FE0_0000;
const L1_IPA: u64 = 0x3FE0_1000;
const L0_IPA: u64 = 0x3FE0_2000;
const VBAR: u64 = 0x3FE1_0000;
const TLBI_TRAMP: u64 = VBAR + 0x800; // tlbi; dsb; isb; hvc -- run to flush the guest TLB
const IC_TRAMP: u64 = VBAR + 0x880; // dsb; ic ialluis; dsb; isb; hvc -- run to drop stale guest instructions
// rt_sigreturn restorer trampoline (`mov x8, #139; svc #0`). A signal handler
// with no SA_RESTORER returns (ret to x30) to the kernel's VDSO sigreturn
// trampoline; we have no VDSO, so deliverSignal points x30 here instead. Go and
// arm64 musl rely on this (they do not set sa_restorer).
const SIG_RESTORER: u64 = VBAR + 0x900;

// Page-descriptor flags: valid page, AttrIndx0 (Normal WB), AP=RW-EL1, inner-
// shareable, access flag. Protection variants toggle AP (RO) and PXN/UXN (XN).
const PAGE_RWX: u64 = 0x3 | (3 << 8) | (1 << 10);
const PTE_RO: u64 = 2 << 6; // AP=10: read-only at EL1
const PTE_XN: u64 = (1 << 53) | (1 << 54); // PXN|UXN: execute-never

// MMAP_TOP: where small anonymous mmaps bump down from through the first GiB
// until the stub sets the top below the stack's gap (hvf_stub.zig mmapTop).
pub const MMAP_TOP: u64 = 0x3FB0_0000;

// MMAP_MIN is Linux's mmap_min_addr: nothing is mapped below it, so a null
// pointer's access faults (Go's nil checks rely on it, and its arm64
// executables are linked right above it).
const MMAP_MIN: u64 = 0x10000;

// Extended mmap window [1 GiB, 32 GiB): large mappings that no longer fit the
// first-GiB arena live here, bumping down from EXT_TOP. It is mapped by 1 GiB
// block descriptors in L1[1..32] (init), so it needs no per-page tables.
const EXT_BASE: u64 = 0x4000_0000; // 1 GiB -- end of the first-GiB arena
pub const EXT_TOP: u64 = 0x8_0000_0000; // 32 GiB == RAM_LEN (hvf_stub.zig)
// A dynamically-linked guest's interpreter (ld.so) loads at or above here, in
// the extended window -- above the first-GiB arena (main ELF, brk, small mmaps,
// stack and page tables all live below 1 GiB). Guest mmaps bump down from the
// window's top and are floored above the loaded interpreter (see g_ext_floor).
pub const INTERP_BASE: u64 = EXT_BASE;
// 1 GiB block descriptor: valid block (bits[1:0]=01) vs the 0x3 of a table/page,
// same Normal-WB / AP=RW-EL1 / inner-shareable / access-flag attributes as PAGE_RWX.
const BLOCK_RWX: u64 = 0x1 | (3 << 8) | (1 << 10);

// Linux/arm64 memory syscalls the VM services locally (the guest's address space
// is the VM RAM, already mapped RWX), plus the MAP_ANONYMOUS flag.
const NR_PREAD64: u64 = 67;
const NR_BRK: u64 = 214;
const NR_MUNMAP: u64 = 215;
const NR_MMAP: u64 = 222;
const NR_WRITE: u64 = 64;
const NR_WRITEV: u64 = 66;
const NR_SENDTO: u64 = 206;
const NR_SENDMSG: u64 = 211;
const NR_SENDMMSG: u64 = 269;
const LC_SIGRAISE: u64 = 0x4c430015;
const EPIPE: i64 = 32;
const SIGPIPE: u64 = 13;

// epipeRaises reports whether sc, failing with EPIPE, raises SIGPIPE: a write,
// or a send without MSG_NOSIGNAL.
fn epipeRaises(sc: Syscall) bool {
    const MSG_NOSIGNAL: u64 = 0x4000;
    return switch (sc.nr) {
        NR_WRITE, NR_WRITEV => true,
        NR_SENDTO, NR_SENDMMSG => sc.args[3] & MSG_NOSIGNAL == 0,
        NR_SENDMSG => sc.args[2] & MSG_NOSIGNAL == 0,
        else => false,
    };
}
const NR_MPROTECT: u64 = 226;
const NR_MADVISE: u64 = 233;
const NR_MLOCK: u64 = 228;
const NR_MUNLOCK: u64 = 229;
const NR_MLOCKALL: u64 = 230;
const NR_MUNLOCKALL: u64 = 231;
const NR_MLOCK2: u64 = 284;
const LC_MEMLOCK: u64 = 0x4c430041; // () -> RLIMIT_MEMLOCK bytes the caller may lock, vmflags.UNLIMITED, or -EPERM
const MADV_DONTNEED: u64 = 4;
const MADV_FREE: u64 = 8;
const MADV_REMOVE: u64 = 9;
const MADV_DONTNEED_LOCKED: u64 = 24;
const MAP_ANON: u64 = 0x20;
const MAP_FIXED: u64 = 0x10;
const MAP_LOCKED: u64 = 0x2000;
const MAP_FIXED_NOREPLACE: u64 = 0x100000;
const MAP_SHARED: u64 = 0x1;
const MAP_TYPE: u64 = 0xf;
const PROT_WRITE: u64 = 2;
const PROT_READ: u64 = 1;
const PROT_EXEC: u64 = 4;
const NR_PWRITE64: u64 = 68;
const NR_MREMAP: u64 = 216;
const NR_MSYNC: u64 = 227;
const NR_MINCORE: u64 = 232;
const NR_MEMBARRIER: u64 = 283;
const NR_RT_SIGPENDING: u64 = 136;
const MS_ASYNC: u64 = 1;
const MS_INVALIDATE: u64 = 2;
const MS_SYNC: u64 = 4;
const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;
const EPERM: u64 = 1;
const ENOMEM: u64 = 12;
const EINVAL: u64 = 22;
const EEXIST: u64 = 17;
const EFAULT: u64 = 14;
const EACCES: u64 = 13;
const EBADF: u64 = 9;

// Linux/arm64 clock, sleep and randomness syscalls the VM serves locally against
// the Darwin host (they touch only this process). The native stub does the same
// in local.zig, but via @ptrFromInt on the guest VA, which is wrong here -- the
// guest timespec/buffer lives at v.ram + VA. Without these the HVF stub forwarded
// them to the supervisor, which has no handler and returns ENOSYS; a Go runtime
// then spun forever calling clock_gettime+nanosleep (e.g. the `go` tool).
const NR_NANOSLEEP: u64 = 101;
const NR_CLOCK_GETTIME: u64 = 113;
const NR_CLOCK_GETRES: u64 = 114;
const NR_CLOCK_NANOSLEEP: u64 = 115;
const NR_SCHED_YIELD: u64 = 124;
const NR_GETTIMEOFDAY: u64 = 169;
const NR_GETRANDOM: u64 = 278;
const NR_RESTART_SYSCALL: u64 = 128;

// The rest of a relative sleep a signal cut short (monotonic ns), which
// restart_syscall resumes on this vcpu thread (Linux's restart block); 0 for
// none.
threadlocal var restart_deadline: i64 = 0;
threadlocal var restart_rem: u64 = 0;

// Darwin clock ids (for clock_gettime).
const DW_CLOCK_REALTIME: c_int = 0;
const DW_CLOCK_MONOTONIC_RAW: c_int = 4;
const DW_CLOCK_MONOTONIC: c_int = 6;

const Timespec = extern struct { sec: i64, nsec: i64 };
extern "c" fn clock_gettime(clk: c_int, ts: *Timespec) c_int;
extern "c" fn nanosleep(req: *const Timespec, rem: ?*Timespec) c_int;
extern "c" fn getentropy(buf: [*]u8, len: usize) c_int;
extern "c" fn sched_yield() c_int;

// darwinClock maps a Linux clockid the VM reads itself; the CPU-time clocks
// are the supervisor's, as in local.zig.
fn darwinClock(id: u64) ?c_int {
    return switch (id) {
        0, 5, 8, 11 => DW_CLOCK_REALTIME, // REALTIME, _COARSE, _ALARM, TAI
        1, 6, 7, 9 => DW_CLOCK_MONOTONIC, // MONOTONIC, _COARSE, BOOTTIME, _ALARM
        4 => DW_CLOCK_MONOTONIC_RAW,
        else => null,
    };
}

fn monoNs() i64 {
    var ts: Timespec = undefined;
    _ = clock_gettime(DW_CLOCK_MONOTONIC, &ts);
    return ts.sec * 1_000_000_000 + ts.nsec;
}

fn readTs(ram: [*]u8, addr: u64) Timespec {
    return @as(*align(1) const Timespec, @ptrFromInt(@intFromPtr(ram) + addr)).*;
}
fn writeTs(ram: [*]u8, addr: u64, ts: Timespec) void {
    @as(*align(1) Timespec, @ptrFromInt(@intFromPtr(ram) + addr)).* = ts;
}

pub const Error = error{ VmCreate, Map, VcpuCreate, Run };

// Syscall is what run() surfaces on each guest `svc`: the Linux syscall number
// and its six argument registers. The caller services it (phase 2: over the
// channel to the supervisor) and calls resume() with the result.
pub const Syscall = struct {
    nr: u64,
    args: [6]u64,
    elr: u64, // PC to resume at (after the svc)
    spsr: u64,
};

pub const Exit = union(enum) {
    syscall: Syscall,
    fault: Fault, // a real guest exception
    done: void, // guest ran off / brk
    signal: void, // a signal waits for the thread, which ran guest code
};

pub const Vmm = struct {
    ram: [*]u8,
    ram_len: usize,
    vcpu: u64 = 0,
    exit: *VcpuExit = undefined,

    // init creates the VM and maps `ram` (caller-owned, page-aligned, zeroed)
    // at IPA 0, then writes the flat identity stage-1 tables and the hvc-stub
    // exception vector into it. A MAP_SHARED ram lets the supervisor peek/poke
    // guest memory directly (phase 2).
    pub fn init(ram: [*]u8, ram_len: usize) Error!Vmm {
        ram_base = @intFromPtr(ram);
        if (hv_vm_create(null) != HV_SUCCESS) return error.VmCreate;
        var v = Vmm{ .ram = ram, .ram_len = ram_len };
        // L0[0] -> L1 -> L2 -> 512 L3 tables; each L3 maps 512 identity 4 KiB
        // pages (RWX), so mprotect can change per-page permissions later.
        v.put64(L0_IPA, L1_IPA | 0x3);
        v.put64(L1_IPA, L2_IPA | 0x3);
        for (0..512) |k| v.put64(L2_IPA + k * 8, (L3_BASE + k * 0x1000) | 0x3);
        for (0..512) |k| {
            const tbl = L3_BASE + k * 0x1000;
            for (0..512) |j| v.put64(tbl + j * 8, (k * 0x200000 + j * 0x1000) | PAGE_RWX);
        }
        for (0..MMAP_MIN / 0x1000) |j| v.put64(L3_BASE + j * 8, 0);
        // Extend the stage-1 map to [1 GiB, 32 GiB) with 1 GiB block descriptors
        // in L1[1..32] -- one per gigabyte, no extra tables. The extended mmap
        // window lives here; it is RWX (mprotect is enforced only in the first
        // GiB, where the guest's code and the page tables sit).
        for (1..32) |g| v.put64(L1_IPA + g * 8, (@as(u64, g) * EXT_BASE) | BLOCK_RWX);
        // Sync-from-current-EL/SPx vector (VBAR+0x200): `hvc #1; b .`. Not
        // hvc #0: the hypervisor serves an hvc #0 whose x0 reads as an SMCCC
        // function itself (answering -1, NOT_SUPPORTED) and never exits, and
        // x0 here is the guest's syscall argument.
        v.put32(VBAR + 0x200, 0xD4000022);
        v.put32(VBAR + 0x204, 0x14000000);
        // TLB-flush trampoline: tlbi vmalle1; dsb ish; isb; hvc #1.
        v.put32(TLBI_TRAMP + 0, 0xD508871F);
        v.put32(TLBI_TRAMP + 4, 0xD5033B9F);
        v.put32(TLBI_TRAMP + 8, 0xD5033FDF);
        v.put32(TLBI_TRAMP + 12, 0xD4000022);
        // Instruction-cache trampoline: dsb ish; ic ialluis; dsb ish; isb; hvc #1.
        v.put32(IC_TRAMP + 0, 0xD5033B9F);
        v.put32(IC_TRAMP + 4, 0xD508711F);
        v.put32(IC_TRAMP + 8, 0xD5033B9F);
        v.put32(IC_TRAMP + 12, 0xD5033FDF);
        v.put32(IC_TRAMP + 16, 0xD4000022);
        // rt_sigreturn restorer: mov x8, #139 (0x8b); svc #0.
        v.put32(SIG_RESTORER + 0, 0xD2801168);
        v.put32(SIG_RESTORER + 4, 0xD4000001);
        if (hv_vm_map(@ptrCast(ram), 0, ram_len, MEM_READ | MEM_WRITE | MEM_EXEC) != HV_SUCCESS)
            return error.Map;
        if (hv_vcpu_create(&v.vcpu, &v.exit, null) != HV_SUCCESS) return error.VcpuCreate;
        return v;
    }

    pub fn deinit(v: *Vmm) void {
        _ = hv_vcpu_destroy(v.vcpu);
        _ = hv_vm_destroy();
    }

    fn put64(v: *Vmm, ipa: u64, val: u64) void {
        @as(*u64, @ptrCast(@alignCast(v.ram + ipa))).* = val;
    }
    fn put32(v: *Vmm, ipa: u64, val: u32) void {
        @as(*u32, @ptrCast(@alignCast(v.ram + ipa))).* = val;
    }

    // loadSegment copies a guest PT_LOAD into RAM at its vaddr (identity IPA).
    pub fn loadSegment(v: *Vmm, vaddr: u64, bytes: []const u8) void {
        @memcpy((v.ram + vaddr)[0..bytes.len], bytes);
    }

    // start sets the MMU up and places the vcpu at the guest entry with the
    // prepared stack pointer (the initial argv/envp/auxv stack is built by the
    // caller in RAM; sp points at argc). EL1h, FP/SIMD enabled, caches off.
    pub fn start(v: *Vmm, entry: u64, sp: u64) void {
        const tcr: u64 = 16 | (1 << 8) | (1 << 10) | (3 << 12) | (1 << 23) | (@as(u64, 2) << 32);
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_MAIR_EL1, 0xFF);
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_TCR_EL1, tcr);
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_TTBR0_EL1, L0_IPA);
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_VBAR_EL1, VBAR);
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_SP_EL1, sp);
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_CPACR_EL1, 0x300000); // FPEN=0b11
        var sctlr: u64 = 0;
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SCTLR_EL1, &sctlr);
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_SCTLR_EL1, sctlr | 0x1005); // MMU + D-cache + I-cache (atomics/exclusives need cacheable memory; Apple Silicon keeps the vcpu coherent with the host)
        _ = hv_vcpu_set_reg(v.vcpu, REG_PC, entry);
        _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, 0x3c5); // EL1h, DAIF masked
        // Enter as the kernel does at exec: x0 is the dynamic linker's fini
        // pointer, which glibc's _start registers as an exit callback when it is
        // nonzero; a stale value there makes glibc call garbage at process exit
        // (musl ignores it). A fresh vcpu starts zeroed, but make the invariant
        // explicit, as the non-HVF stub does (stub.zig enterGuest).
        _ = hv_vcpu_set_reg(v.vcpu, REG_X0, 0);
    }

    // enableStep arms arm64 software single-step: MDSCR_EL1.SS, PSTATE.SS for the
    // next instruction, and trap debug exceptions to the host. The guest executes
    // one instruction, then takes a Software Step exception that run() surfaces.
    pub fn enableStep(v: *Vmm) void {
        const SR_MDSCR_EL1 = 0x8012;
        var mdscr: u64 = 0;
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_MDSCR_EL1, &mdscr);
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_MDSCR_EL1, mdscr | 1);
        var cpsr: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_CPSR, &cpsr);
        _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, cpsr | (1 << 21)); // PSTATE.SS
        _ = hv_vcpu_set_trap_debug_exceptions(v.vcpu, true);
    }

    pub fn disableStep(v: *Vmm) void {
        const SR_MDSCR_EL1 = 0x8012;
        var mdscr: u64 = 0;
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_MDSCR_EL1, &mdscr);
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_MDSCR_EL1, mdscr & ~@as(u64, 1));
        _ = hv_vcpu_set_trap_debug_exceptions(v.vcpu, false);
    }

    // stepStop reports the SIGTRAP stop after a single-stepped instruction: it
    // disarms stepping, publishes the guest registers at the new pc, and posts
    // LC_STEP_STOP for the supervisor's ptrace step stop.
    pub fn stepStop(v: *Vmm, ch: *chan.Chan, pc: u64, exchange: ExchangeFn) void {
        v.disableStep();
        var x0: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_X0, &x0);
        var cpsr: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_CPSR, &cpsr);
        v.publishTraceCtx(ch, x0, pc, cpsr);
        ch.kind = chan.MSG_SYSCALL;
        ch.nr = LC_STEP_STOP;
        ch.args = .{ pc, 0, 0, 0, 0, 0 };
        v.served(ch, exchange);
        var rx0 = x0;
        var rpc = pc;
        var rps = cpsr;
        v.applyTraceEdits(ch, &rx0, &rpc, &rps);
        _ = hv_vcpu_set_reg(v.vcpu, REG_X0, rx0);
        _ = hv_vcpu_set_reg(v.vcpu, REG_PC, rpc);
        _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, rps);
    }

    // run executes the guest until the next event: a syscall (from the hvc
    // stub), a real fault, or the guest ending.
    // A signal for the thread stops it: the run publishes its vcpu before it
    // looks for one, so a kick that comes after the look finds the vcpu to
    // stop (kickRunning).
    pub fn run(v: *Vmm, ch: *chan.Chan) Error!Exit {
        const run_at = &g_running[slotIndex(ch)];
        _ = @atomicRmw(usize, &g_running_hi, .Max, slotIndex(ch) + 1, .seq_cst);
        while (true) {
            @atomicStore(u64, run_at, v.vcpu + 1, .seq_cst);
            if (deliverable(sigThreadRec(ch)) != 0 and !v.inVector()) {
                @atomicStore(u64, run_at, 0, .seq_cst);
                return .signal;
            }
            const r = hv_vcpu_run(v.vcpu);
            @atomicStore(u64, run_at, 0, .seq_cst);
            if (r != HV_SUCCESS) return error.Run;
            if (v.exit.reason == EXIT_EXCEPTION) break;
        }
        if (ec(v.exit.exception.syndrome) != 0x16) {
            var pc: u64 = 0;
            const e = ec(v.exit.exception.syndrome);
            if (e == 0x20 or e == 0x24) { // the guest runs at EL1: a lower-EL abort is stage 2's
                _ = hv_vcpu_get_reg(v.vcpu, REG_PC, &pc);
                return Exit{ .fault = .{ .ec = e, .iss = iss(v.exit.exception.syndrome), .far = v.exit.exception.virtual_address, .pc = pc, .s2 = true } };
            }
            var far: u64 = 0;
            _ = hv_vcpu_get_reg(v.vcpu, REG_PC, &pc);
            _ = hv_vcpu_get_sys_reg(v.vcpu, SR_FAR_EL1, &far);
            return Exit{ .fault = .{ .ec = ec(v.exit.exception.syndrome), .iss = iss(v.exit.exception.syndrome), .far = far, .pc = pc } };
        }
        return v.vectored();
    }

    // inVector reports whether the vcpu is in the VM's own vector page, on
    // its way to the hvc that ends an exception: a signal waits for the
    // syscall's end there, which looks for it.
    fn inVector(v: *Vmm) bool {
        var pc: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_PC, &pc);
        return pc >= VBAR and pc < SIG_RESTORER;
    }

    // deliverAsync takes the signals waiting for a thread stopped in guest
    // code, onto the context it was stopped in.
    pub fn deliverAsync(v: *Vmm, ch: *chan.Chan, exchange: ExchangeFn) void {
        var x0: u64 = 0;
        var pc: u64 = 0;
        var pstate: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_X0, &x0);
        _ = hv_vcpu_get_reg(v.vcpu, REG_PC, &pc);
        _ = hv_vcpu_get_reg(v.vcpu, REG_CPSR, &pstate);
        _ = v.deliverPending(ch, (ch.stdio & STDIO_TRACED) != 0, null, &x0, &pc, pstate, exchange);
    }

    // vectored is the exception the guest took to its vector, whose hvc
    // stopped the run: a syscall, or a fault of the guest's own.
    fn vectored(v: *Vmm) Exit {
        var esr: u64 = 0;
        var elr: u64 = 0;
        var spsr: u64 = 0;
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_ESR_EL1, &esr);
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_ELR_EL1, &elr);
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SPSR_EL1, &spsr);
        if (ec(esr) != 0x15) { // not an SVC: a real exception took the guest's own vector
            var far: u64 = 0;
            _ = hv_vcpu_get_sys_reg(v.vcpu, SR_FAR_EL1, &far);
            return Exit{ .fault = .{ .ec = ec(esr), .iss = iss(esr), .far = far, .pc = elr } }; // pc = ELR_EL1: the faulting instruction
        }
        var sc = Syscall{ .nr = 0, .args = undefined, .elr = elr, .spsr = spsr };
        var x8: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_X0 + 8, &x8);
        sc.nr = x8;
        for (0..6) |i| {
            var a: u64 = 0;
            _ = hv_vcpu_get_reg(v.vcpu, REG_X0 + @as(u32, @intCast(i)), &a);
            sc.args[i] = a;
        }
        return Exit{ .syscall = sc };
    }

    // resume continues the guest after a serviced syscall (resume is a Zig keyword): x0 = ret, PC/CPSR
    // restored from the exception's saved ELR/SPSR.
    pub fn resumeGuest(v: *Vmm, sc: Syscall, ret: u64) void {
        _ = hv_vcpu_set_reg(v.vcpu, REG_X0, ret);
        _ = hv_vcpu_set_reg(v.vcpu, REG_PC, sc.elr);
        _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, sc.spsr);
    }

    // dispatchSyscall runs one guest syscall (shared by the main and thread run
    // loops). Untraced (the common case) it is just handleLocal-or-serveSyscall
    // then resumeGuest. Traced, it publishes the guest registers for the stop,
    // reports a locally-served syscall to the supervisor so its stops still fire,
    // and applies a tracer's register edits before resuming.
    pub fn dispatchSyscall(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) void {
        const traced = (ch.stdio & STDIO_TRACED) != 0;
        if (traced) v.publishTrace(ch, sc);
        const ret = if (v.handleLocal(ch, sc, exchange)) |r|
            (if (traced) v.traceLocalStop(ch, sc, r, exchange) else r)
        else
            v.serveSyscall(ch, sc, exchange);
        v.finish(ch, sc, ret, exchange);
    }

    // filtered posts sc for the verdict of its process's seccomp filters, when
    // it has any, and completes the call with their result when they decided
    // it; false to serve it.
    pub fn filtered(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) bool {
        if (ch.stdio & STDIO_SECCOMP == 0) return false;
        ch.kind = chan.MSG_SECCOMP;
        ch.nr = sc.nr;
        ch.guest_rip = sc.elr;
        for (0..6) |i| ch.args[i] = sc.args[i];
        v.served(ch, exchange);
        if (ch.args[0] == 0) return false;
        v.finish(ch, sc, ch.ret, exchange);
        return true;
    }

    // finish resumes the guest past syscall sc with result ret.
    fn finish(v: *Vmm, ch: *chan.Chan, sc: Syscall, ret: u64, exchange: ExchangeFn) void {
        const traced = (ch.stdio & STDIO_TRACED) != 0;
        // One resume context: the syscall result and the resume pc/pstate, then
        // any tracer SETREGS edits (x1..x30/sp go straight to the vcpu), then any
        // pending signals (a delivered handler vectors the vcpu itself).
        var x0 = ret;
        var pc = sc.elr;
        var pstate = sc.spsr;
        if (traced) v.applyTraceEdits(ch, &x0, &pc, &pstate);
        // A write to a pipe or socket no one reads raises SIGPIPE, as on Linux.
        if (@as(i64, @bitCast(x0)) == -EPIPE and epipeRaises(sc)) {
            ch.kind = chan.MSG_SYSCALL;
            ch.nr = LC_SIGRAISE;
            ch.args = .{ SIGPIPE, 0, 0, 0, 0, 0 }; // SI_USER
            v.served(ch, exchange);
        }
        if (v.deliverPending(ch, traced, sc, &x0, &pc, pstate, exchange)) return;
        _ = hv_vcpu_set_reg(v.vcpu, REG_X0, x0);
        _ = hv_vcpu_set_reg(v.vcpu, REG_PC, pc);
        _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, pstate);
    }

    // traceFrame is the thread's published register image in its signal area.
    fn traceFrame(v: *Vmm, ch: *chan.Chan) usize {
        _ = v;
        const slot = (@intFromPtr(ch) - @intFromPtr(g_chan_base)) / chan.SLOT_SIZE;
        return @intFromPtr(g_chan_base) + TRACE_AREA_OFF + slot * TRACE_SIG_STRIDE + TRACE_REGS_OFF;
    }

    // publishTrace writes the guest registers at a syscall stop: x0..x30, the
    // guest sp, the resume pc and NZCV, for the supervisor's stop and GETREGS.
    fn publishTrace(v: *Vmm, ch: *chan.Chan, sc: Syscall) void {
        const f = v.traceFrame(ch);
        putU64(f, 0, 1); // kind: syscall frame
        putU64(f, 8, 0); // dirty: no tracer edits yet
        for (0..31) |i| {
            var x: u64 = 0;
            _ = hv_vcpu_get_reg(v.vcpu, REG_X0 + @as(u32, @intCast(i)), &x);
            putU64(f, 16 + i * 8, x);
        }
        var sp: u64 = 0;
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SP_EL1, &sp);
        putU64(f, 16 + 31 * 8, sp);
        putU64(f, 16 + 32 * 8, sc.elr);
        putU64(f, 16 + 33 * 8, sc.spsr & 0xf0000000);
    }

    // traceLocalStop reports a syscall already served in the VM, so the tracer
    // observes it; the supervisor runs the entry+exit stops and may edit the
    // result (returned) or the registers (applied by applyTraceEdits).
    fn traceLocalStop(v: *Vmm, ch: *chan.Chan, sc: Syscall, r: u64, exchange: ExchangeFn) u64 {
        ch.kind = chan.MSG_TRACE_LOCAL;
        ch.nr = sc.nr;
        ch.guest_rip = sc.elr -% 4; // the svc site is one instruction before the resume pc
        for (0..6) |i| ch.args[i] = sc.args[i];
        ch.ret = r;
        v.served(ch, exchange);
        return ch.ret;
    }

    // applyTraceEdits applies a tracer's SETREGS edits from the trace frame: x1..x30
    // and sp go straight to the vcpu; the caller-visible x0/pc/pstate come back
    // through the out-params. No-op when the frame is not dirty.
    fn applyTraceEdits(v: *Vmm, ch: *chan.Chan, x0: *u64, pc: *u64, pstate: *u64) void {
        const f = v.traceFrame(ch);
        if (getU64(f, 8) == 0) return;
        for (1..31) |i| _ = hv_vcpu_set_reg(v.vcpu, REG_X0 + @as(u32, @intCast(i)), getU64(f, 16 + i * 8));
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_SP_EL1, getU64(f, 16 + 31 * 8));
        x0.* = getU64(f, 16);
        pc.* = getU64(f, 16 + 32 * 8);
        pstate.* = (pstate.* & ~@as(u64, 0xf0000000)) | (getU64(f, 16 + 33 * 8) & 0xf0000000);
    }

    // publishTraceCtx publishes the resumable context (x0/pc/pstate explicit,
    // x1..x30/sp from the vcpu) before a signal stop, so a tracer's GETREGS there
    // reads the post-syscall state rather than the syscall-entry registers.
    fn publishTraceCtx(v: *Vmm, ch: *chan.Chan, x0: u64, pc: u64, pstate: u64) void {
        const f = v.traceFrame(ch);
        putU64(f, 0, 1);
        putU64(f, 8, 0);
        putU64(f, 16, x0);
        for (1..31) |i| {
            var r: u64 = 0;
            _ = hv_vcpu_get_reg(v.vcpu, REG_X0 + @as(u32, @intCast(i)), &r);
            putU64(f, 16 + i * 8, r);
        }
        var sp: u64 = 0;
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SP_EL1, &sp);
        putU64(f, 16 + 31 * 8, sp);
        putU64(f, 16 + 32 * 8, pc);
        putU64(f, 16 + 33 * 8, pstate & 0xf0000000);
    }

    // execStop runs the ptrace exec-event stop for a traced respawn: the fresh
    // stub, which has just loaded the new image, hands the supervisor the new
    // entry and sp so it can publish the exec frame and stop the tracee before
    // the new program's first instruction.
    pub fn execStop(v: *Vmm, ch: *chan.Chan, entry: u64, sp: u64, exchange: ExchangeFn) void {
        ch.kind = chan.MSG_SYSCALL;
        ch.nr = LC_EXEC_STOP;
        ch.args = .{ entry, sp, 0, 0, 0, 0 };
        v.served(ch, exchange);
    }

    // setBrk records the guest's initial break (the page-aligned end of its
    // loaded segments). The heap is process-wide (shared by every vcpu thread),
    // so it lives in guarded globals, not the per-thread Vmm.
    pub fn setBrk(v: *Vmm, data_end: u64) void {
        _ = v;
        g_brk_start = data_end;
        g_brk_cur = data_end;
    }

    // vmProtect enforces mprotect: it rewrites the guest's L3 page descriptors
    // for [addr, addr+len) and flushes this vcpu's TLB. PROT_NONE clears the
    // entry (any access faults); otherwise AP/XN follow read/write/exec. Pages at
    // or above the table region are left alone. (A multithreaded guest's sibling
    // vcpus flush their own TLBs on their next exit; mprotect is rarely racing.)
    fn vmProtect(v: *Vmm, addr: u64, len: u64, prot: u64) u64 {
        setPtes(v, addr, len, prot);
        v.flushTlb();
        return 0;
    }

    // flushTlb makes the guest invalidate its own TLB after the stub rewrites a
    // page table (arm64 HVF has no host-side flush -- hv_vcpu_invalidate_tlb is
    // the x86 entry). It points the vcpu at a one-shot trampoline (tlbi vmalle1;
    // dsb; isb; hvc) and runs it, then the caller resumes the guest normally.
    fn flushTlb(v: *Vmm) void {
        v.runTramp(TLBI_TRAMP, 16);
    }

    // syncCode has the guest drop the instructions it holds, after the stub
    // writes guest memory for a tracer, which may be code the guest has run:
    // as with the TLB, the host cannot do it for the guest.
    fn syncCode(v: *Vmm) void {
        v.runTramp(IC_TRAMP, 20);
    }

    // runTramp runs the trampoline at at, n bytes ending in its hvc, on the
    // vcpu, then puts the guest's pc back for the caller to resume it.
    fn runTramp(v: *Vmm, at: u64, n: u64) void {
        var pc: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_PC, &pc);
        _ = hv_vcpu_set_reg(v.vcpu, REG_PC, at);
        // It exits back here at its hvc. A kick may cancel the run before the
        // trampoline ends: it goes on from where it stood.
        while (hv_vcpu_run(v.vcpu) == HV_SUCCESS and v.exit.reason != EXIT_EXCEPTION) {
            var cur: u64 = 0;
            _ = hv_vcpu_get_reg(v.vcpu, REG_PC, &cur);
            if (cur == at + n) break;
        }
        _ = hv_vcpu_set_reg(v.vcpu, REG_PC, pc);
    }

    // handleLocal services the syscalls the VM owns itself: memory (the guest's
    // address space IS the RAM, already mapped RWX, so these only partition it --
    // anonymous mmap bumps the region down, brk moves the break up, mprotect is a
    // no-op and munmap is not reclaimed; a file-backed mmap forwards) and futex
    // (guest threads share this process's RAM, so a futex word is an ordinary
    // address Darwin's os_sync waits/wakes on). Returns the result, or null to
    // forward the syscall to the supervisor.
    pub fn handleLocal(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) ?u64 {
        if (overCap(growth(sc))) {
            if (sc.nr == NR_BRK) {
                heapLock();
                defer heapUnlock();
                return g_brk_cur;
            }
            return neg(ENOMEM);
        }
        if (!lazyArgs(v, ch, sc, exchange)) return neg(EFAULT);
        switch (sc.nr) {
            NR_MLOCK, NR_MUNLOCK, NR_MLOCK2, NR_MLOCKALL, NR_MUNLOCKALL => return lockCall(v, ch, sc, exchange),
            NR_MADVISE => switch (sc.args[2]) {
                0, 1, 2, 10...19 => return adviseFlags(sc.args[0], sc.args[1], sc.args[2]),
                else => {},
            },
            else => {},
        }
        var lk: u64 = 0;
        var brk_was: u64 = 0;
        switch (sc.nr) {
            NR_MMAP, NR_MREMAP, NR_BRK => {
                if (prelock(v, ch, sc, &lk, exchange)) |e| return e;
                heapLock();
                brk_was = pageUp(g_brk_cur);
                heapUnlock();
            },
            else => {},
        }
        var noexec = false;
        if (sc.nr == NR_MMAP and sc.args[3] & MAP_ANON == 0) {
            // An executable mapping of a file on a noexec mount is EPERM, and
            // mprotect may not make one of it executable later.
            const k = v.serveSyscall(ch, .{ .nr = LC_MMAPFD, .args = .{ sc.args[4], 0, 0, 0, 2, @intFromBool(sc.args[2] & PROT_EXEC != 0) }, .elr = sc.elr, .spsr = sc.spsr }, exchange);
            if (isErrU(k)) return k;
            noexec = k & NOEXEC != 0;
        }
        const r = v.handleMem(ch, sc, exchange);
        if (noexec) if (r) |a| if (!isErrU(a)) markNoexec(a, a + ((sc.args[1] + 0xfff) & ~@as(u64, 0xfff)));
        if (r) |x| if (!isErrU(x)) {
            const a = sc.args;
            g_shm_mu.lock();
            switch (sc.nr) {
                NR_MMAP => if (a[3] & MAP_FIXED != 0) shmvma.cut(x, x + pageUp(a[1])),
                NR_MUNMAP => shmvma.cut(a[0], a[0] +% pageUp(a[1])),
                NR_MPROTECT => shmvma.protect(a[0], a[0] +% pageUp(a[1]), a[2]),
                NR_MREMAP => shmvma.remap(a[0], a[1], a[2], a[3], x, GP),
                else => {},
            }
            g_shm_mu.unlock();
            switch (sc.nr) {
                NR_MMAP, NR_MUNMAP, NR_MPROTECT, NR_MREMAP, NR_BRK => {
                    g_maps_lock.lock();
                    defer g_maps_lock.unlock();
                    switch (sc.nr) {
                        NR_MMAP => _ = vmflags.mapped(x, x + pageUp(a[1]), lk | if (a[2] & PROT_WRITE == 0) vmflags.NOACCOUNT else 0),
                        NR_MPROTECT => if (a[2] & PROT_WRITE != 0) {
                            _ = vmflags.set(a[0], a[0] +% pageUp(a[1]), vmflags.NOACCOUNT, 0);
                        },
                        NR_MUNMAP => vmflags.cut(a[0], a[0] +% pageUp(a[1])),
                        NR_MREMAP => vmflags.remap(a[0], a[1], a[2], a[3], x, GP),
                        else => if (pageUp(x) > brk_was) {
                            _ = vmflags.mapped(brk_was, pageUp(x), 0);
                        } else if (pageUp(x) < brk_was) vmflags.cut(pageUp(x), brk_was),
                    }
                },
                else => {},
            }
        };
        switch (sc.nr) {
            NR_MMAP, NR_MUNMAP, NR_MPROTECT, NR_MREMAP, NR_SHMAT, NR_SHMDT => shmTell(v, ch, exchange),
            else => {},
        }
        switch (sc.nr) {
            NR_MMAP, NR_MUNMAP, NR_MPROTECT, NR_MREMAP, NR_BRK, NR_SHMAT, NR_SHMDT => publishMem(),
            else => {},
        }
        return r;
    }

    fn handleMem(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) ?u64 {
        switch (sc.nr) {
            NR_MMAP => {
                const len = (sc.args[1] + 0xfff) & ~@as(u64, 0xfff);
                if (len == 0) return neg(ENOMEM);
                if (sc.args[3] & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0) {
                    // The guest demands a specific address -- a Go/Rust runtime
                    // committing a range it reserved earlier (that reservation came
                    // from our bump allocator, so it already lies in the window).
                    // The whole [0, 32 GiB) is mapped and zeroed, so committing is
                    // just handing the address back; mmap(MAP_FIXED) requires
                    // p == addr, which a bump allocation would violate.
                    // MAP_FIXED_NOREPLACE takes the address only while nothing
                    // there is mapped.
                    const addr = sc.args[0];
                    if (addr & 0xfff != 0) return neg(EINVAL);
                    if (addr < MMAP_MIN) return neg(EPERM);
                    if (addr + len > EXT_TOP) return neg(ENOMEM);
                    if (sc.args[3] & MAP_FIXED == 0 and anyMapped(addr, addr + len)) return neg(EEXIST);
                    lazyUnmap(v, ch, addr, addr + len, exchange);
                    lazyCede(v, ch, addr, addr + len, exchange);
                    if (inStackGap(addr, addr + len)) _ = v.vmProtect(addr, len, 7);
                    if (sc.args[3] & MAP_ANON == 0) if (fixedFile(v, ch, sc, addr, len, exchange)) |r| return r;
                    if (sc.args[3] & MAP_ANON == 0) {
                        // Recorded before the fill: the supervisor's writes reach
                        // only mapped guest memory (guestMapped).
                        addMap(addr, addr + len, sc.args[2], M_FILE, mapShared(sc.args[3]), sc.args[5], mapName(v, ch, sc, sc.args[4], exchange));
                        const pr = Syscall{ .nr = NR_PREAD64, .args = .{ sc.args[4], addr, sc.args[1], sc.args[5], 0, 0 }, .elr = sc.elr, .spsr = sc.spsr };
                        _ = v.serveSyscall(ch, pr, exchange);
                        vmaRecord(addr, sc.args[1], sc.args[4], sc.args[5], fileWb(sc.args[2], sc.args[3]));
                    } else addMap(addr, addr + len, sc.args[2], M_ANON, mapShared(sc.args[3]), 0, 0);
                    return addr;
                }
                const file = sc.args[3] & MAP_ANON == 0;
                const region = bump(len, if (file) sc.args[5] & (HP - 1) else null) orelse return neg(ENOMEM);
                if (file) if (lazyMap(v, ch, sc, region, len, false, exchange)) |r| return r;
                if (file) {
                    // File-backed: fill the region from the file with a pread64 to
                    // the supervisor (the tail past EOF stays zero). offset is
                    // page-aligned per the guest; a short read zero-fills the rest.
                    addMap(region, region + len, sc.args[2], M_FILE, mapShared(sc.args[3]), sc.args[5], mapName(v, ch, sc, sc.args[4], exchange));
                    const pr = Syscall{ .nr = NR_PREAD64, .args = .{ sc.args[4], region, sc.args[1], sc.args[5], 0, 0 }, .elr = sc.elr, .spsr = sc.spsr };
                    _ = v.serveSyscall(ch, pr, exchange);
                    vmaRecord(region, sc.args[1], sc.args[4], sc.args[5], fileWb(sc.args[2], sc.args[3]));
                } else addMap(region, region + len, sc.args[2], M_ANON, mapShared(sc.args[3]), 0, 0);
                return region;
            },
            NR_MUNMAP => {
                // The RAM is never reclaimed (bump allocator), but a writable
                // MAP_SHARED file mapping must be written back to the file first,
                // or the guest's writes (e.g. the linker's output) are lost.
                const lo = sc.args[0] & ~@as(u64, 0xfff);
                const hi = (sc.args[0] +% sc.args[1] +% 0xfff) & ~@as(u64, 0xfff);
                if (hi > lo) {
                    lazyUnmap(v, ch, lo, hi, exchange);
                    vmaWriteBack(v, ch, lo, hi, true, sc, exchange);
                }
                dropMaps(lo, hi);
                return 0;
            },
            NR_MSYNC => {
                const addr = sc.args[0];
                const flags = sc.args[2];
                if (addr & 0xfff != 0) return neg(EINVAL);
                if (flags & ~(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0) return neg(EINVAL);
                if (flags & MS_ASYNC != 0 and flags & MS_SYNC != 0) return neg(EINVAL);
                if (sc.args[1] == 0) return 0;
                const hi = (addr +% sc.args[1] +% 0xfff) & ~@as(u64, 0xfff);
                lazySync(v, ch, addr, hi, exchange);
                vmaWriteBack(v, ch, addr, hi, false, sc, exchange); // keep the mapping; MS_INVALIDATE is a no-op
                return 0;
            },
            NR_MPROTECT => {
                if (sc.args[2] & PROT_EXEC != 0 and anyNoexec(sc.args[0] & ~@as(u64, 0xfff), (sc.args[0] +% sc.args[1] +% 0xfff) & ~@as(u64, 0xfff))) return neg(EACCES);
                const lr = lazyProtect(v, ch, sc.args[0] & ~@as(u64, 0xfff), (sc.args[0] +% sc.args[1] +% 0xfff) & ~@as(u64, 0xfff), sc.args[2], exchange);
                if (lr != 0) return lr;
                protectMaps(sc.args[0] & ~@as(u64, 0xfff), (sc.args[0] +% sc.args[1] +% 0xfff) & ~@as(u64, 0xfff), sc.args[2]);
                return v.vmProtect(sc.args[0], sc.args[1], sc.args[2]);
            },
            // madvise: on Linux, MADV_DONTNEED/FREE/REMOVE on private anonymous
            // memory makes the range read back as zero. Go's scavenger relies on
            // this -- it advises freed heap spans away and later reuses the same
            // addresses expecting zeros (default madvdontneed), so if the advice is
            // a no-op the reused span keeps stale pointers and the GC trips on a bad
            // pointer, while nothing is ever released and the guest runs out of
            // memory. The guest heap is the bump-allocated identity RAM (private
            // anonymous), so give those advices their Linux meaning by zeroing the
            // range; any other advice is a hint and succeeds as a no-op. The native
            // stub does the same in mem.zig (discard).
            NR_MADVISE => switch (sc.args[2]) {
                MADV_DONTNEED, MADV_FREE, MADV_REMOVE, MADV_DONTNEED_LOCKED => {
                    const addr = sc.args[0];
                    if (addr & 0xfff != 0) return neg(EINVAL);
                    if (addr >= v.ram_len or sc.args[1] == 0) return 0;
                    const end = @min((addr +% sc.args[1] +% 0xfff) & ~@as(u64, 0xfff), v.ram_len);
                    discard(v, ch, addr, end, sc, exchange);
                    return 0;
                },
                else => return 0,
            },
            NR_MREMAP => return mremap(v, ch, sc, exchange),
            NR_SHMAT => return shmat(v, ch, sc, exchange),
            NR_SHMDT => return shmdt(v, ch, sc.args[0], exchange),
            NR_MINCORE => {
                const addr = sc.args[0];
                if (addr & 0xfff != 0) return neg(EINVAL);
                const n = (sc.args[1] +% 0xfff) & ~@as(u64, 0xfff);
                if (n == 0) return 0;
                if (!guestMapped(addr, n, v.ram_len)) return neg(ENOMEM);
                const pages: usize = @intCast(n >> 12);
                if (sc.args[2] +% pages > v.ram_len) return neg(EFAULT);
                const vec: [*]u8 = @ptrFromInt(@intFromPtr(v.ram) + sc.args[2]);
                for (0..pages) |i| vec[i] = 1; // identity VM RAM: every page resident
                return 0;
            },
            NR_MEMBARRIER => return membarrier(sc.args[0], sc.args[1]),
            NR_RT_SIGPENDING => {
                if (sc.args[1] > 8) return neg(EINVAL);
                const thr = sigThreadRec(ch);
                const prc = sigProcRec(thr.proc);
                const pend = (@atomicLoad(u64, &thr.pending, .monotonic) | @atomicLoad(u64, &prc.pending, .monotonic)) & @atomicLoad(u64, &thr.mask, .monotonic);
                const n: usize = @intCast(sc.args[1]);
                const b = std.mem.toBytes(pend);
                @memcpy(@as([*]u8, @ptrFromInt(@intFromPtr(v.ram) + sc.args[0]))[0..n], b[0..n]);
                return 0;
            },
            // rt_sigaction records the handler so a fault can be delivered to it
            // (see deliverFault). sigaltstack records the signal stack so a handler
            // with SA_ONSTACK runs on it (deliverSignal); Go requires its gsignal
            // stack for every handler. rt_sigreturn is handled in the run loop (it
            // restores, it does not return a value).
            NR_SIGALTSTACK => return sysSigaltstack(v, ch, sc.args[0], sc.args[1]),
            NR_RT_SIGPROCMASK => {
                // Track the blocked mask in the shared signal-area thread record
                // (how: 0=SIG_BLOCK, 1=SIG_UNBLOCK, else SIG_SETMASK), so the
                // pending check and the supervisor see the same mask.
                const thr = sigThreadRec(ch);
                const base = @intFromPtr(v.ram);
                const old = @atomicLoad(u64, &thr.mask, .monotonic);
                if (sc.args[2] != 0) putU64(base, sc.args[2], old);
                if (sc.args[1] != 0) {
                    const set = getU64(base, sc.args[1]);
                    const nm = switch (sc.args[0]) {
                        0 => old | set,
                        1 => old & ~set,
                        else => set,
                    } & ~(sigBit(SIGKILL) | sigBit(SIGSTOP));
                    @atomicStore(u64, &thr.mask, nm, .release);
                }
                return 0;
            },
            NR_BRK => {
                heapLock();
                defer heapUnlock();
                const want = sc.args[0];
                if (want >= g_brk_start and want < g_mmap_cur) g_brk_cur = want;
                return g_brk_cur;
            },
            NR_FUTEX, NR_FUTEX_TIME64 => return futexOp(v, ch, sc),
            NR_CLOCK_GETTIME => {
                const clk = darwinClock(sc.args[0]) orelse return null;
                var ts: Timespec = undefined;
                if (clock_gettime(clk, &ts) != 0) return neg(EFAULT);
                writeTs(v.ram, sc.args[1], ts);
                return 0;
            },
            NR_CLOCK_GETRES => {
                _ = darwinClock(sc.args[0]) orelse return null;
                if (sc.args[1] != 0) writeTs(v.ram, sc.args[1], .{ .sec = 0, .nsec = 1 });
                return 0;
            },
            NR_GETTIMEOFDAY => {
                if (sc.args[0] != 0) {
                    var ts: Timespec = undefined;
                    _ = clock_gettime(DW_CLOCK_REALTIME, &ts);
                    const tv: *align(1) [2]i64 = @ptrFromInt(@intFromPtr(v.ram) + sc.args[0]);
                    tv.* = .{ ts.sec, @divTrunc(ts.nsec, 1000) }; // {tv_sec, tv_usec}
                }
                if (sc.args[1] != 0) (@as(*align(1) [2]i32, @ptrFromInt(@intFromPtr(v.ram) + sc.args[1]))).* = .{ 0, 0 };
                return 0;
            },
            NR_NANOSLEEP => return v.doSleep(DW_CLOCK_MONOTONIC, false, sc.args[0], sc.args[1]),
            NR_CLOCK_NANOSLEEP => {
                const clk = darwinClock(sc.args[0]) orelse return neg(EINVAL);
                return v.doSleep(clk, sc.args[1] & 1 != 0, sc.args[2], sc.args[3]); // bit0 = TIMER_ABSTIME
            },
            NR_SCHED_YIELD => {
                _ = sched_yield();
                return 0;
            },
            NR_RESTART_SYSCALL => {
                const d = restart_deadline;
                if (d == 0) return null; // not a sleep's: the supervisor's
                restart_deadline = 0;
                return v.sleepTo(d, restart_rem, false);
            },
            NR_GETRANDOM => {
                const buf: [*]u8 = @ptrFromInt(@intFromPtr(v.ram) + sc.args[0]);
                var off: usize = 0;
                const len: usize = @intCast(sc.args[1]);
                while (off < len) {
                    const n = @min(len - off, 256); // getentropy serves at most 256 bytes
                    if (getentropy(buf + off, n) != 0) return neg(EFAULT);
                    off += n;
                }
                return sc.args[1];
            },
            else => return null,
        }
    }

    // doSleep serves nanosleep / clock_nanosleep: it blocks the vcpu thread for
    // the guest timespec at `req` (relative, or until an absolute time on `clk`).
    fn doSleep(v: *Vmm, clk: c_int, absolute: bool, req: u64, rem: u64) u64 {
        var want = readTs(v.ram, req);
        if (want.sec < 0 or want.nsec < 0 or want.nsec >= 1_000_000_000) return neg(EINVAL);
        if (absolute) {
            var now: Timespec = undefined;
            _ = clock_gettime(clk, &now);
            var dsec = want.sec - now.sec;
            var dnsec = want.nsec - now.nsec;
            if (dnsec < 0) {
                dnsec += 1_000_000_000;
                dsec -= 1;
            }
            if (dsec < 0 or (dsec == 0 and dnsec <= 0)) return 0;
            want = .{ .sec = dsec, .nsec = dnsec };
        } else if (want.sec == 0 and want.nsec == 0) return 0;
        return v.sleepTo(monoNs() +| (want.sec *| 1_000_000_000 +| want.nsec), rem, absolute);
    }

    // sleepTo blocks the vcpu thread until deadline (monotonic ns). A Darwin
    // nanosleep does the waiting and a kick cuts it short: then a relative sleep
    // reports the time left in rem and returns ERESTART_RESTARTBLOCK, keeping
    // the rest for restart_syscall, and an absolute one ERESTARTNOHAND.
    // deliverPending restarts it unless a handler runs (EINTR), as Linux's
    // hrtimer_nanosleep, so a signal ignored or stopping the process lets the
    // sleep go on.
    fn sleepTo(v: *Vmm, deadline: i64, rem: u64, absolute: bool) u64 {
        const left = deadline - monoNs();
        if (left <= 0) return 0;
        const want = Timespec{ .sec = @divTrunc(left, 1_000_000_000), .nsec = @rem(left, 1_000_000_000) };
        if (nanosleep(&want, null) == 0) return 0;
        if (absolute) return @bitCast(ERESTARTNOHAND);
        if (rem != 0) {
            const l = @max(deadline - monoNs(), 0);
            writeTs(v.ram, rem, .{ .sec = @divTrunc(l, 1_000_000_000), .nsec = @rem(l, 1_000_000_000) });
        }
        restart_deadline = deadline;
        restart_rem = rem;
        return @bitCast(ERESTART_RESTARTBLOCK);
    }

    // mem returns the guest's RAM, so the caller (and the supervisor, once RAM
    // is MAP_SHARED) can read/write syscall buffers at their guest vaddr.
    pub fn mem(v: *Vmm) []u8 {
        return v.ram[0..v.ram_len];
    }

    // serveSyscall posts the guest syscall over the channel to the supervisor
    // and runs the reply loop to REP_RESULT, mirroring the native stub's
    // serveReplies -- but REP_PEEK/REP_POKE read and write guest memory in the
    // VM's RAM (identity-mapped at its vaddr) rather than the stub's own address
    // space. `exchange` is chan.exchange, passed in so this module need not pull
    // the stub's thread-end machinery. Phase 2b: REP_HOST guest-memory ops map
    // via hv_vm_map/protect; REP_FORK/CLONE/EXEC get VM-model implementations.
    // endThread ends this thread at the supervisor's REP_THREAD_END: it posts
    // THREAD_GONE as the slot's last message, frees its vcpu, and ends the OS
    // thread. Without the notice a vfork parent (held in vforkHold) never
    // resumes, so a Go os/exec hung.
    fn endThread(v: *Vmm, ch: *chan.Chan) noreturn {
        ch.kind = chan.MSG_SYSCALL;
        ch.nr = NR_THREAD_GONE;
        ch.args[0] = 0;
        chan.postReq(ch);
        _ = hv_vcpu_destroy(v.vcpu);
        pthread_exit(null);
    }

    // die reports that sig's default action ends the process. A CLONE_VM
    // child process is a thread of its parent's stub: only it ends.
    fn die(v: *Vmm, ch: *chan.Chan, sig: u32, exchange: ExchangeFn) noreturn {
        ch.kind = chan.MSG_SYSCALL;
        ch.nr = LC_SIGDIE;
        ch.args = .{ sig, 0, 0, 0, 0, 0 };
        v.served(ch, exchange);
        if (ch.kind == chan.REP_THREAD_END) v.endThread(ch);
        _exit(@intCast(128 + sig));
    }

    pub fn serveSyscall(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: *const fn (*chan.Chan) void) u64 {
        ch.kind = chan.MSG_SYSCALL;
        ch.nr = sc.nr;
        ch.guest_rip = sc.elr;
        ch.ret = 0; // untagged: the supervisor may write all of an output buffer (see outPrefix in mem.zig)
        for (0..6) |i| ch.args[i] = sc.args[i];
        while (true) {
            exchange(ch);
            if (v.serveRequest(ch)) continue;
            switch (ch.kind) {
                chan.REP_CLONE => return spawnThread(v, ch, sc, exchange),
                chan.REP_FORK => return forkSpawn(v, ch, sc, exchange),
                // A CLONE_VM (vfork) child is exec'ing: the supervisor is
                // ending this thread so it can respawn a fresh stub for the new
                // program on this slot.
                chan.REP_THREAD_END => v.endThread(ch),
                else => return ch.ret, // REP_RESULT (REP_EXEC: phase 2b)
            }
        }
    }

    // serveRequest serves one supervisor request made while it holds a call --
    // a memory copy (a tracer's, while the call is stopped), a host call, the
    // mappings -- leaving the answer in ch; false for anything else.
    fn serveRequest(v: *Vmm, ch: *chan.Chan) bool {
        switch (ch.kind) {
            // A range not all mapped faults: ret 1, nothing copied.
            chan.REP_PEEK => {
                ch.ret = @intFromBool(!guestMapped(ch.args[0], ch.args[1], v.ram_len));
                if (ch.ret == 0) ch.ret = lazyRet(ch, false, false) orelse 0;
                if (ch.ret == 0) {
                    const n: usize = @intCast(ch.args[1]);
                    @memcpy(window(ch)[0..n], (v.ram + @as(usize, @intCast(ch.args[0])))[0..n]);
                }
            },
            // The VM's RAM takes the write whatever the guest's page protection,
            // as ptrace's does (REP_FORCEPOKE).
            chan.REP_POKE, chan.REP_FORCEPOKE => {
                ch.ret = @intFromBool(!guestMapped(ch.args[0], ch.args[1], v.ram_len));
                if (ch.ret == 0) ch.ret = lazyRet(ch, true, ch.kind == chan.REP_FORCEPOKE) orelse 0;
                if (ch.ret == 0) {
                    const n: usize = @intCast(ch.args[1]);
                    @memcpy((v.ram + @as(usize, @intCast(ch.args[0])))[0..n], window(ch)[0..n]);
                    if (ch.kind == chan.REP_FORCEPOKE) v.syncCode();
                }
            },
            // Perform a Darwin syscall the supervisor delegated. Pointer args
            // are guest VAs living at v.ram + VA in the stub, so they are
            // translated (the native stub shares the guest's address space and
            // skips this). dwExit ends the process here.
            chan.REP_HOST => ch.ret = v.hostCall(ch.nr, ch.args),
            chan.REP_LAZYFIND => ch.ret = if (lazyRet(ch, ch.args[2] != 0, false) == 2) 2 else 0,
            chan.REP_LAZYOPEN => ch.ret = @intFromBool(!lazyApply(v, ch.args[0], ch.args[3], ch.args[1], ch.args[2] != 0)),
            chan.REP_FDSYNC => ch.ret = fdlink.sync(@ptrCast(@alignCast(@as([*]u8, @ptrCast(ch)) + chan.SCRATCH_OFF)), ch.args[0], ch.args[1], ch.args[2]),
            chan.REP_MAPS => {
                const sc_base: [*]MapEnt = @ptrFromInt(@intFromPtr(ch) + chan.SCRATCH_OFF);
                ch.ret = listMaps(sc_base, (chan.SLOT_SIZE - chan.SCRATCH_OFF) / @sizeOf(MapEnt), ch.args[0], &ch.args[1]);
            },
            chan.REP_SMAPS => {
                const sc_base: [*]smaps.SmapEnt = @ptrFromInt(@intFromPtr(ch) + chan.SCRATCH_OFF);
                ch.ret = smaps.with(sc_base, (chan.SLOT_SIZE - chan.SCRATCH_OFF) / @sizeOf(smaps.SmapEnt), ch.args[0], &ch.args[1], listMapsAs, ram_base, 0x1000, true);
            },
            else => return false,
        }
        ch.kind = chan.MSG_HOSTRET;
        return true;
    }

    // served exchanges the message posted in ch and serves the supervisor's
    // requests until its answer: a call it holds in a ptrace stop has the
    // tracer read and write this VM's memory through it.
    pub fn served(v: *Vmm, ch: *chan.Chan, exchange: ExchangeFn) void {
        while (true) {
            exchange(ch);
            if (!v.serveRequest(ch)) return;
        }
    }

    // hostCall performs a Darwin syscall the supervisor delegated (REP_HOST),
    // translating guest-VA pointer args to their stub address (v.ram + VA). Only
    // the stdio ops that carry buffers need translation; dwExit and register-only
    // calls pass straight through. writev/readv translate the iovec array and
    // each entry's base into a stub-stack copy (capped; stdio uses few vectors).
    fn hostCall(v: *Vmm, nr: u64, args: [6]u64) u64 {
        const base = @intFromPtr(v.ram);
        const a = args;
        switch (nr) {
            DW_WRITE, DW_READ => return svc6(nr, a[0], a[1] +% base, a[2], a[3], a[4], a[5]),
            DW_WRITEV, DW_READV => {
                var tmp: [16]Iovec = undefined;
                const n = @min(@as(usize, @intCast(a[2])), tmp.len);
                const src: [*]const Iovec = @ptrCast(@alignCast(v.ram + @as(usize, @intCast(a[1]))));
                for (0..n) |i| tmp[i] = .{ .base = src[i].base +% base, .len = src[i].len };
                return svc6(nr, a[0], @intFromPtr(&tmp), n, a[3], a[4], a[5]);
            },
            else => return svc6(nr, a[0], a[1], a[2], a[3], a[4], a[5]),
        }
    }

    // threadRunLoop is a guest thread's syscall loop (its own vcpu, slot and
    // ctid). Memory/futex stay local; SYS_exit ends the thread (clears the ctid
    // and wakes its joiner); exit_group and a fault end it too.
    pub fn threadRunLoop(v: *Vmm, ch: *chan.Chan, exchange: ExchangeFn, ctid: u64) void {
        publishHostTid(ch);
        while (true) {
            if (ch.stdio & STDIO_SINGLESTEP != 0) v.enableStep(); // ptrace single-step
            const ev = v.run(ch) catch return;
            switch (ev) {
                .signal => v.deliverAsync(ch, exchange),
                .syscall => |sc| {
                    if (v.filtered(ch, sc, exchange)) continue;
                    if (sc.nr == NR_EXIT) return v.threadExit(ch, ctid, sc.args[0]);
                    var s = sc;
                    if (s.nr == NR_SET_TID_ADDRESS) s.nr = NR_GETTID;
                    if (s.nr == NR_RT_SIGRETURN) {
                        v.sigreturn(ch);
                        continue;
                    }
                    v.dispatchSyscall(ch, s, exchange);
                },
                .fault => |fl| {
                    if (fl.ec == 0x32 or fl.ec == 0x33) { // a software-step exception
                        v.stepStop(ch, fl.pc, exchange);
                    } else if (!v.deliverFault(ch, fl, exchange)) return;
                },
                .done => return,
            }
        }
    }

    // threadExit does the kernel's CLONE_CHILD_CLEARTID duty (clear the tid word
    // and wake a joiner futex-waiting on it), then posts THREAD_GONE so the
    // supervisor frees the slot. The OS thread returns to threadEntry after.
    pub fn threadExit(v: *Vmm, ch: *chan.Chan, ctid: u64, code: u64) void {
        if (ctid != 0) {
            const w: *u32 = @ptrFromInt(@intFromPtr(v.ram) + ctid);
            @atomicStore(u32, w, 0, .seq_cst);
            _ = futexWake(v.ram, ctid, std.math.maxInt(u32), FUTEX_ANY);
        }
        ch.kind = chan.MSG_SYSCALL;
        ch.nr = NR_THREAD_GONE;
        ch.args[0] = code;
        chan.postReq(ch);
    }

    // deliverFault raises the signal Linux sends for a synchronous guest
    // exception (arm64's fault tables): an abort is SIGSEGV (SEGV_ACCERR for a
    // permission fault, SEGV_MAPERR otherwise) or, misaligned, SIGBUS; an
    // undefined instruction SIGILL, a brk SIGTRAP, a misaligned pc or sp SIGBUS.
    // As force_sig_fault does, the supervisor (LC_SIGFAULT) runs any ptrace
    // signal-delivery stop and resets the action to the default when the signal
    // is blocked or ignored. A handler gets it and the caller resumes there;
    // without one the process ends of it (LC_SIGDIE). False for an exception
    // with no signal.
    pub fn deliverFault(v: *Vmm, ch: *chan.Chan, fl: Fault, exchange: ExchangeFn) bool {
        if (fl.s2 and lazyFault(v, ch, fl, exchange)) return true;
        if (!fl.s2 and holeFault(v, ch, fl, exchange)) return true;
        if (!fl.s2 and stackFault(v, ch, fl, exchange)) return true;
        var sp: u64 = 0;
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SP_EL1, &sp);
        const fsc = fl.iss & 0x3f;
        const s: struct { sig: u32, code: i32, addr: u64 } = switch (fl.ec) {
            0x20, 0x21, 0x24, 0x25 => if (fsc == 0x21)
                .{ .sig = SIGBUS, .code = BUS_ADRALN, .addr = fl.far }
            else if (fsc & 0x3c == 0x0c)
                .{ .sig = SIGSEGV, .code = SEGV_ACCERR, .addr = fl.far }
            else
                .{ .sig = SIGSEGV, .code = SEGV_MAPERR, .addr = fl.far },
            0x00, 0x0e => .{ .sig = SIGILL, .code = ILL_ILLOPC, .addr = fl.pc },
            0x3c => .{ .sig = SIGTRAP, .code = TRAP_BRKPT, .addr = fl.pc },
            0x22 => .{ .sig = SIGBUS, .code = BUS_ADRALN, .addr = fl.pc },
            0x26 => .{ .sig = SIGBUS, .code = BUS_ADRALN, .addr = sp },
            else => return false,
        };
        return v.raise(ch, s.sig, s.code, s.addr, fl, exchange);
    }

    // raise delivers signal sig0 (code, addr) for the fault fl.
    fn raise(v: *Vmm, ch: *chan.Chan, sig0: u32, code: i32, addr: u64, fl: Fault, exchange: ExchangeFn) bool {
        const s: struct { sig: u32, code: i32, addr: u64 } = .{ .sig = sig0, .code = code, .addr = addr };
        var pstate: u64 = 0;
        if (fl.s2) {
            _ = hv_vcpu_get_reg(v.vcpu, REG_CPSR, &pstate);
        } else _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SPSR_EL1, &pstate); // the faulting pstate, not the handler's
        var x0: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_X0, &x0);
        const thr = sigThreadRec(ch);
        const mask = @atomicLoad(u64, &thr.mask, .monotonic);
        if (ch.stdio & STDIO_TRACED != 0) v.publishTraceCtx(ch, x0, fl.pc, pstate);
        ch.kind = chan.MSG_SYSCALL;
        ch.nr = LC_SIGFAULT;
        ch.args = .{ s.sig, @intFromBool(mask & sigBit(s.sig) != 0), s.addr, @as(u32, @bitCast(s.code)), fl.pc, 0 };
        v.served(ch, exchange);
        const sig: u32 = @truncate(ch.ret);
        if (sig == 0) {
            // A tracer discarded it: the instruction runs again, from the
            // vector's hvc back to where the guest took the fault, with the
            // registers the tracer set.
            var pc: u64 = 0;
            _ = hv_vcpu_get_reg(v.vcpu, REG_PC, &pc);
            if (!fl.s2 and pc == VBAR + 0x204) {
                var rx0 = x0;
                var rpc = fl.pc;
                var rps = pstate;
                if (ch.stdio & STDIO_TRACED != 0) v.applyTraceEdits(ch, &rx0, &rpc, &rps);
                _ = hv_vcpu_set_reg(v.vcpu, REG_X0, rx0);
                _ = hv_vcpu_set_reg(v.vcpu, REG_PC, rpc);
                _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, rps);
            }
            return true;
        }
        const act = sigReply(ch).act;
        if (classify(sig, act) != .handler) v.die(ch, sig, exchange);
        const info = Info{ .signo = @intCast(sig), .err = 0, .code = s.code, .pad = 0, .a = s.addr, .b = 0 };
        v.deliverSignal(ch, sig, &info, x0, fl.pc, pstate, act, mask);
        return true;
    }

    // deliverSignal builds the Linux arm64 rt_sigframe for `signo` onto the given
    // resume context (ctx_x0 in x0, ctx_pc/ctx_pstate the interrupted pc/pstate;
    // x1..x30 and sp are the vcpu's own) and points the vcpu at the handler, as
    // the kernel's setup_rt_frame does. prev_mask goes in uc_sigmask (sigreturn
    // restores it), the handler runs with prev_mask | act.mask | signo blocked
    // (unless SA_NODEFER), and siginfo is copied from info.
    fn deliverSignal(v: *Vmm, ch: *chan.Chan, signo: u32, info: *const Info, ctx_x0: u64, ctx_pc: u64, ctx_pstate: u64, act: Act, prev_mask: u64) void {
        var x: [31]u64 = undefined;
        for (0..31) |i| {
            var r: u64 = 0;
            _ = hv_vcpu_get_reg(v.vcpu, REG_X0 + @as(u32, @intCast(i)), &r);
            x[i] = r;
        }
        x[0] = ctx_x0;
        var orig_sp: u64 = 0;
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SP_EL1, &orig_sp);
        const base = @intFromPtr(v.ram);
        // A handler with SA_ONSTACK runs on the registered altstack unless we are
        // already on it. Go installs every handler this way (its per-M gsignal
        // stack), and derails if a signal lands on a goroutine stack instead.
        const ast = sigThreadRec(ch);
        var fsp = orig_sp;
        if (act.flags & SA_ONSTACK != 0 and ast.ss_size != 0 and !onAltStack(ast, orig_sp)) {
            fsp = ast.ss_sp + ast.ss_size; // the altstack top (the stack grows down)
            if (ast.ss_flags & SS_AUTODISARM != 0) {
                ast.ss_sp = 0;
                ast.ss_size = 0;
                ast.ss_flags = 0;
            }
        }
        const frame = (fsp - FRAME_SIZE) & ~@as(u64, 15);
        @memset(@as([*]u8, @ptrFromInt(base + frame))[0..@intCast(FRAME_SIZE)], 0);
        putU32(base, frame, signo); // si_signo
        putU32(base, frame + 8, @bitCast(info.code)); // si_code
        putU64(base, frame + 16, info.a); // si_addr / si_pid+uid
        putU64(base, frame + 24, info.b);
        const uc = frame + 128;
        putU64(base, uc + 40, prev_mask); // uc_sigmask: what sigreturn restores
        const mc = uc + UC_MCONTEXT;
        putU64(base, mc, info.a); // fault_address
        for (0..31) |i| putU64(base, mc + 8 + i * 8, x[i]);
        putU64(base, mc + 256, orig_sp); // sigreturn restores the interrupted SP, not the altstack
        putU64(base, mc + 264, ctx_pc);
        putU64(base, mc + 272, ctx_pstate);
        const rsv = mc + SC_RESERVED;
        putU32(base, rsv, FPSIMD_MAGIC);
        putU32(base, rsv + 4, FPSIMD_SIZE);
        var fpsr: u64 = 0;
        var fpcr: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_FPSR, &fpsr);
        _ = hv_vcpu_get_reg(v.vcpu, REG_FPCR, &fpcr);
        putU32(base, rsv + 8, @truncate(fpsr));
        putU32(base, rsv + 12, @truncate(fpcr));
        for (0..32) |i| {
            var q: Simd16 = undefined;
            _ = hv_vcpu_get_simd_fp_reg(v.vcpu, SIMD_Q0 + @as(u32, @intCast(i)), &q);
            @as(*Simd16, @ptrFromInt(base + rsv + 16 + i * 16)).* = q;
        }
        // Block the signal (and act.mask) while the handler runs; sigreturn
        // restores prev_mask. SIGKILL/SIGSTOP can never be blocked.
        const thr = sigThreadRec(ch);
        var nm = prev_mask | act.mask;
        if (act.flags & SA_NODEFER == 0) nm |= sigBit(signo);
        nm &= ~(sigBit(SIGKILL) | sigBit(SIGSTOP));
        @atomicStore(u64, &thr.mask, nm, .release);
        _ = hv_vcpu_set_reg(v.vcpu, REG_X0, signo);
        _ = hv_vcpu_set_reg(v.vcpu, REG_X0 + 1, frame); // x1 = &siginfo
        _ = hv_vcpu_set_reg(v.vcpu, REG_X0 + 2, uc); // x2 = &ucontext
        _ = hv_vcpu_set_reg(v.vcpu, REG_X0 + 30, if (act.flags & SA_RESTORER != 0) act.restorer else SIG_RESTORER);
        _ = hv_vcpu_set_reg(v.vcpu, REG_PC, act.handler);
        _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, 0x3c5); // EL1h, DAIF masked (the guest's normal pstate)
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_SP_EL1, frame);
    }

    // sigreturn restores the vcpu from the rt_sigframe at the guest sp (the
    // rt_sigreturn syscall), including the mask the handler ran under.
    pub fn sigreturn(v: *Vmm, ch: *chan.Chan) void {
        var sp: u64 = 0;
        _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SP_EL1, &sp);
        const base = @intFromPtr(v.ram);
        const uc = sp + 128;
        const mc = uc + UC_MCONTEXT;
        for (0..31) |i| _ = hv_vcpu_set_reg(v.vcpu, REG_X0 + @as(u32, @intCast(i)), getU64(base, mc + 8 + i * 8));
        _ = hv_vcpu_set_sys_reg(v.vcpu, SR_SP_EL1, getU64(base, mc + 256));
        _ = hv_vcpu_set_reg(v.vcpu, REG_PC, getU64(base, mc + 264));
        _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, getU64(base, mc + 272));
        const rsv = mc + SC_RESERVED; // restore FPSIMD (fpsr, fpcr, q0..q31)
        _ = hv_vcpu_set_reg(v.vcpu, REG_FPSR, getU32(base, rsv + 8));
        _ = hv_vcpu_set_reg(v.vcpu, REG_FPCR, getU32(base, rsv + 12));
        for (0..32) |i| {
            const q = @as(*const Simd16, @ptrFromInt(base + rsv + 16 + i * 16)).*;
            _ = hv_vcpu_set_simd_fp_reg(v.vcpu, SIMD_Q0 + @as(u32, @intCast(i)), q);
        }
        @atomicStore(u64, &sigThreadRec(ch).mask, getU64(base, uc + 40), .release);
    }

    // restart re-executes the svc with the original args; ERESTART_RESTARTBLOCK
    // as restart_syscall, which goes on from the call's restart block.
    fn restart(v: *Vmm, sc: Syscall, x0: *u64, pc: *u64) void {
        if (@as(i64, @bitCast(x0.*)) == ERESTART_RESTARTBLOCK) _ = hv_vcpu_set_reg(v.vcpu, REG_X0 + 8, NR_RESTART_SYSCALL);
        x0.* = sc.args[0];
        pc.* = sc.elr - 4;
    }

    // deliverPending takes any signals that became deliverable during the syscall
    // just served: for each, LC_SIGTAKE dequeues it (the supervisor runs a ptrace
    // signal-stop and returns the siginfo + action), then it is ignored, stopped
    // (LC_SIGSTOP), terminated (LC_SIGDIE), or delivered to a handler onto the
    // post-syscall context (x0 = ret). Returns true if it vectored the vcpu into a
    // handler, so the caller must not resume the syscall normally.
    pub fn deliverPending(v: *Vmm, ch: *chan.Chan, traced: bool, sc_in: ?Syscall, x0: *u64, pc: *u64, pstate: u64, exchange: ExchangeFn) bool {
        // A blocking syscall interrupted by a signal comes back as -ERESTART*; it
        // is never exposed. With a handler, SA_RESTART (or ERESTARTNOINTR) restarts
        // by re-executing the svc (pc-4, original args), otherwise the syscall sees
        // -EINTR; with no handler it just restarts. Without a syscall (sc_in null:
        // the thread was stopped in guest code) x0 is the guest's own.
        const restartable = sc_in != null and isRestart(@bitCast(x0.*));
        const sc = sc_in orelse Syscall{ .nr = 0, .args = .{ 0, 0, 0, 0, 0, 0 }, .elr = pc.*, .spsr = pstate };
        const thr = sigThreadRec(ch);
        // A call under a temporary mask (pselect, ppoll, epoll_pwait): the
        // mask stays in force for the handlers of the signals that interrupted
        // it, whose frames restore the real one; otherwise the real one is
        // back at once.
        var real: ?u64 = null;
        if (@atomicLoad(u32, &thr.saved, .acquire) != 0) {
            @atomicStore(u32, &thr.saved, 0, .release);
            if (@as(i64, @bitCast(x0.*)) == -@as(i64, EINTR) or restartable) {
                real = @atomicLoad(u64, &thr.saved_mask, .monotonic);
            } else {
                @atomicStore(u64, &thr.mask, @atomicLoad(u64, &thr.saved_mask, .monotonic), .release);
            }
        }
        while (true) {
            const proc = sigProcRec(thr.proc);
            const mask = @atomicLoad(u64, &thr.mask, .monotonic);
            if ((@atomicLoad(u64, &thr.pending, .monotonic) | @atomicLoad(u64, &proc.pending, .monotonic)) & ~mask == 0) {
                if (real) |m| @atomicStore(u64, &thr.mask, m, .release);
                if (restartable) v.restart(sc, x0, pc);
                return false;
            }
            // A traced thread publishes the resumable context so the ptrace
            // signal-stop inside LC_SIGTAKE and its GETREGS see the post-syscall state.
            if (traced) v.publishTraceCtx(ch, x0.*, pc.*, pstate);
            ch.kind = chan.MSG_SYSCALL;
            ch.nr = LC_SIGTAKE;
            ch.args = .{ ~mask, 0, 0, 0, 0, 0 };
            v.served(ch, exchange);
            const sig: u32 = @truncate(ch.ret);
            if (sig == 0) { // nothing deliverable (or the tracer suppressed it)
                if (real) |m| @atomicStore(u64, &thr.mask, m, .release);
                if (restartable) v.restart(sc, x0, pc);
                return false;
            }
            const reply = sigReply(ch).*;
            switch (classify(sig, reply.act)) {
                .ignore => {},
                .stop => {
                    ch.kind = chan.MSG_SYSCALL;
                    ch.nr = LC_SIGSTOP;
                    ch.args = .{ sig, 0, 0, 0, 0, 0 };
                    v.served(ch, exchange);
                },
                .term => v.die(ch, sig, exchange),
                .handler => {
                    var hx0 = x0.*;
                    var hpc = pc.*;
                    if (restartable) {
                        const rv = @as(i64, @bitCast(x0.*));
                        if (rv == ERESTARTNOINTR or (rv == ERESTARTSYS and reply.act.flags & SA_RESTART != 0)) {
                            hx0 = sc.args[0]; // restart: re-execute the svc with the original args
                            hpc = sc.elr - 4;
                        } else {
                            if (rv == ERESTART_RESTARTBLOCK) restart_deadline = 0;
                            hx0 = @bitCast(-@as(i64, @intCast(EINTR))); // a handler ran: -EINTR
                            hpc = sc.elr;
                        }
                    }
                    v.deliverSignal(ch, sig, &reply.info, hx0, hpc, pstate, reply.act, real orelse mask);
                    return true;
                },
            }
        }
    }
};

// Darwin BSD syscall numbers the supervisor delegates to the stub (REP_HOST).
const DW_EXIT: u64 = 1;
const DW_READ: u64 = 3;
const DW_WRITE: u64 = 4;
const DW_READV: u64 = 120;
const DW_WRITEV: u64 = 121;

const Iovec = extern struct { base: u64, len: u64 };

// svc6 issues a Darwin syscall (svc #0x80); on the carry flag Darwin set, it
// negates the positive errno so the guest sees Linux's negative-errno convention.
fn svc6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) u64 {
    return asm volatile (
        \\ mov x16, %[nr]
        \\ svc #0x80
        \\ b.cc 1f
        \\ neg x0, x0
        \\ 1:
        : [ret] "={x0}" (-> u64),
        : [nr] "r" (nr),
          [a0] "{x0}" (a0),
          [a1] "{x1}" (a1),
          [a2] "{x2}" (a2),
          [a3] "{x3}" (a3),
          [a4] "{x4}" (a4),
          [a5] "{x5}" (a5),
        : "x16", "cc", "memory"
    );
}

fn ec(syndrome: u64) u32 {
    return @intCast((syndrome >> 26) & 0x3f);
}

fn iss(syndrome: u64) u32 {
    return @intCast(syndrome & 0x1ffffff);
}

// Fault is a synchronous guest exception: its class and syndrome, the faulting
// address (FAR) and instruction.
pub const Fault = struct { ec: u32, iss: u32, far: u64, pc: u64, s2: bool = false }; // s2: a stage-2 fault, the vcpu at the access

// neg returns a Linux negative-errno result from a positive errno.
fn neg(e: u64) u64 {
    return @bitCast(-@as(i64, @intCast(e)));
}

// The peek/poke window is a dedicated per-slot region past all the slots and the
// signal area, WIN_SIZE bytes each -- NOT the tiny per-slot scratch. The layout
// must match the supervisor (sandbox/chanwin.go) and the native stub (stub.zig).
const SIG_STRIDE: usize = 0x4000;
const WIN_OFF: usize = chan.SLOT_SIZE * chan.MAX_SLOTS + SIG_STRIDE * chan.MAX_SLOTS;
const WIN_SIZE: usize = 256 * 1024;
pub const CHAN_LEN: usize = WIN_OFF + WIN_SIZE * chan.MAX_SLOTS;

// window returns the supervisor's read/write window for a slot (REP_PEEK/POKE).
fn window(ch: *chan.Chan) [*]u8 {
    const idx = (@intFromPtr(ch) - @intFromPtr(g_chan_base)) / chan.SLOT_SIZE;
    return g_chan_base + WIN_OFF + idx * WIN_SIZE;
}

// ---- threads, futex and the guest heap ----------------------------------------

pub const ExchangeFn = *const fn (*chan.Chan) void;

const SR_TPIDR_EL0: u32 = 0xde82;
const NR_EXIT: u64 = 93;
const NR_SET_TID_ADDRESS: u64 = 96;
const NR_GETTID: u64 = 178;
const NR_FUTEX: u64 = 98;
const NR_FUTEX_TIME64: u64 = 422;
const NR_SIGALTSTACK: u64 = 132;
const NR_RT_SIGPROCMASK: u64 = 135;
const NR_RT_SIGRETURN: u64 = 139;
const NR_THREAD_GONE: u64 = 0x1_0000_0002;
const NR_VFORK_WAIT: u64 = 0x1_0000_0001; // stub->supervisor only, not a Linux number
const NR_FORKED: u64 = 0x1_0000_0003; // the child's host pid, right after a fork
const NR_CHILD_STOP: u64 = 0x1_0000_0004; // a traced new thread, before its first instruction
const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_REQUEUE: u64 = 3;
const FUTEX_CMP_REQUEUE: u64 = 4;
const FUTEX_WAKE_OP: u64 = 5;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
const FUTEX_PRIVATE: u64 = 128;
const FUTEX_CLOCK_REALTIME: u64 = 256;
const CLONE_VFORK: u64 = 0x4000;
const CLONE_SETTLS: u64 = 0x80000;
const CLONE_CHILD_CLEARTID: u64 = 0x200000;
const CLONE_PARENT_SETTID: u64 = 0x100000;
const CLONE_CHILD_SETTID: u64 = 0x1000000;

// ptrace: the supervisor sets STDIO_TRACED on a traced thread's channel slot. At
// each syscall a traced thread publishes its guest registers into the shared
// trace frame (so the supervisor's syscall-entry/exit stops and GETREGS see
// them) and, on resume, applies any registers the tracer edited (SETREGS). The
// frame lives in the thread's signal area at a fixed offset, matching the
// supervisor's traceFrame(): base + slotsLen + slot*sigStride + 256, laid out
// as [kind u64][dirty u64][34 regs: x0..x30, sp, pc, pstate].
pub const STDIO_TRACED: u64 = 1 << 63;
pub const STDIO_SINGLESTEP: u64 = 1 << 62; // the supervisor asked for one-instruction step
pub const STDIO_SECCOMP: u64 = 1 << 61; // its process has a seccomp filter: each call is checked first
const TRACE_AREA_OFF: usize = chan.SLOT_SIZE * chan.MAX_SLOTS; // = supervisor slotsLen
const TRACE_SIG_STRIDE: usize = 0x4000; // = supervisor sigStride
const TRACE_REGS_OFF: usize = 256;
const EAGAIN: u64 = 11;
const ENOSYS: u64 = 38;
const ETIMEDOUT: u64 = 110;
const DARWIN_ETIMEDOUT: c_int = 60;

// Signal state and the Linux arm64 rt_sigframe layout (matches sig.zig). Handlers
// are recorded per signal; a fault delivers SIGSEGV onto the guest stack.
const Act = extern struct { handler: u64, flags: u64, restorer: u64, mask: u64 };
const SIGSEGV: u32 = 11;
const SIGILL: u32 = 4;
const SIGTRAP: u32 = 5;
const SIGBUS: u32 = 7;
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
const BUS_ADRALN: i32 = 1;
const BUS_ADRERR: i32 = 2;
const ILL_ILLOPC: i32 = 1;
const TRAP_BRKPT: i32 = 1;
const SA_RESTORER: u64 = 0x04000000;
const SA_ONSTACK: u64 = 0x08000000;
const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
const SS_AUTODISARM: u32 = 1 << 31;
const MINSIGSTKSZ: u64 = 5120;
const FRAME_SIZE: u64 = 128 + 4560;
const UC_MCONTEXT: u64 = 176;
const SC_RESERVED: u64 = 288;
const FPSIMD_MAGIC: u32 = 0x46508001;
const FPSIMD_SIZE: u32 = 528;

// ---- async signals --------------------------------------------------------
// Queued Linux signals (tkill/kill/raise, the ptrace signal-stop) are delivered
// at syscall boundaries, mirroring the native stub (sig.zig): the shared signal
// area holds this thread's pending bits and mask; after a syscall the stub takes
// a deliverable signal with LC_SIGTAKE (the supervisor does any ptrace
// signal-stop and returns the siginfo + action in the slot scratch), then acts:
// ignore, stop (LC_SIGSTOP), terminate (LC_SIGDIE), or run a handler (build the
// rt_sigframe + vector the vcpu). The signal area and scratch layout, and the
// LC_SIG* numbers, match sig.zig / sandbox/lx_signal.go exactly.
const LC_SIGDIE: u64 = 0x4c43_0010;
const LC_SIGSTOP: u64 = 0x4c43_0011;
const LC_SIGTAKE: u64 = 0x4c43_0012;
const LC_SIGFAULT: u64 = 0x4c43_0014;
const LC_EXEC_STOP: u64 = 0x4c43_0018; // a traced respawn: run the ptrace exec-event stop
const LC_MAPNAME: u64 = 0x4c43_0031; // (guest fd) -> the id a mapping of its file is listed by
const LC_STEP_STOP: u64 = 0x4c43_0019; // one instruction stepped: run the SIGTRAP step stop
const SIG_PROC_OFF: usize = 0x1000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SIGKILL: u32 = 9;
const SIGSTOP: u32 = 19;
const EINTR: u64 = 4;
// A blocking syscall interrupted by a signal returns one of these (never exposed
// to the guest): the syscall restarts (re-execute the svc) or sees -EINTR.
const ERESTARTSYS: i64 = -512;
const ERESTARTNOINTR: i64 = -513;
const ERESTARTNOHAND: i64 = -514;
const ERESTART_RESTARTBLOCK: i64 = -516;
fn isRestart(rv: i64) bool {
    return rv == ERESTARTSYS or rv == ERESTARTNOINTR or rv == ERESTARTNOHAND or rv == ERESTART_RESTARTBLOCK;
}

fn sigBit(s: u32) u64 {
    return @as(u64, 1) << @intCast(s - 1);
}

const Info = extern struct { signo: i32, err: i32, code: i32, pad: i32, a: u64, b: u64 };
const SigThread = extern struct {
    _res: u32,
    proc: u32,
    mask: u64,
    pending: u64,
    waitset: u64,
    ss_sp: u64,
    ss_size: u64,
    ss_flags: u32,
    tid: u32,
    tgid: u32,
    saved: u32,
    saved_mask: u64,
    _win: [2]u32,
    host_tid: u64, // the supervisor reads the thread's CPU time by it
};
const SigProc = extern struct { _res: u64, pending: u64, mem: u64 };
const SigReply = extern struct { info: Info, act: Act };

comptime {
    std.debug.assert(@offsetOf(SigThread, "mask") == 8);
    std.debug.assert(@offsetOf(SigThread, "pending") == 16);
    std.debug.assert(@offsetOf(SigProc, "pending") == 8);
    std.debug.assert(@sizeOf(Info) == 32);
}

// g_running holds, per channel slot, the vcpu its thread runs guest code on,
// plus one (0: none). It is zero-fill memory, backed only where a slot was
// used; g_running_hi bounds the slots used here, raised before a run
// publishes its vcpu, so kickRunning's scan follows the threads there were.
var g_running = [_]u64{0} ** chan.MAX_SLOTS;
var g_running_hi: usize = 0;

fn deliverable(thr: *SigThread) u64 {
    const proc = sigProcRec(thr.proc);
    return (@atomicLoad(u64, &thr.pending, .seq_cst) | @atomicLoad(u64, &proc.pending, .seq_cst)) & ~@atomicLoad(u64, &thr.mask, .seq_cst);
}

// kickRunning stops the vcpus running guest code for threads a signal waits
// for, for their run loops to deliver it, and ends their futex waits (the
// supervisor's kick).
pub fn kickRunning() void {
    for (g_running[0..@atomicLoad(usize, &g_running_hi, .seq_cst)], 0..) |*r, i| {
        const thr: *SigThread = @ptrFromInt(@intFromPtr(g_chan_base) + TRACE_AREA_OFF + i * TRACE_SIG_STRIDE);
        if (deliverable(thr) == 0) continue;
        futexKick(i);
        const vc = @atomicLoad(u64, r, .seq_cst);
        if (vc == 0) continue;
        const one = [1]u64{vc - 1};
        _ = hv_vcpus_exit(&one, 1);
    }
}

fn slotIndex(ch: *chan.Chan) usize {
    return (@intFromPtr(ch) - @intFromPtr(g_chan_base)) / chan.SLOT_SIZE;
}
extern "c" fn pthread_threadid_np(thread: usize, id: *u64) c_int;

// publishHostTid records the calling vcpu thread's Darwin id in its signal
// record, for the supervisor's CPU-time clocks.
pub fn publishHostTid(ch: *chan.Chan) void {
    var id: u64 = 0;
    _ = pthread_threadid_np(0, &id);
    @atomicStore(u64, &sigThreadRec(ch).host_tid, id, .release);
}

fn sigThreadRec(ch: *chan.Chan) *SigThread {
    return @ptrFromInt(@intFromPtr(g_chan_base) + TRACE_AREA_OFF + slotIndex(ch) * TRACE_SIG_STRIDE);
}

// onAltStack reports whether sp lies within the thread's registered signal stack.
fn onAltStack(thr: *SigThread, sp: u64) bool {
    return thr.ss_size != 0 and sp > thr.ss_sp and sp - thr.ss_sp <= thr.ss_size;
}

// sysSigaltstack records (ss) and/or reports (oss) the thread's signal stack,
// mirroring the native stub's sysSigaltstack (sig.zig). The Linux arm64 stack_t
// is {ss_sp u64 @0, ss_flags i32 @8, ss_size u64 @16}. deliverSignal consults
// the record for SA_ONSTACK handlers.
fn sysSigaltstack(v: *Vmm, ch: *chan.Chan, ss: u64, oss: u64) u64 {
    const thr = sigThreadRec(ch);
    const base = @intFromPtr(v.ram);
    var sp: u64 = 0;
    _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SP_EL1, &sp);
    const on = onAltStack(thr, sp);
    const old_sp = thr.ss_sp;
    const old_size = thr.ss_size;
    const old_flags: u32 = (if (old_size == 0) SS_DISABLE else if (on) SS_ONSTACK else 0) | thr.ss_flags;
    if (ss != 0) {
        if (on) return neg(EPERM); // cannot change the altstack while running on it
        const nsp = getU64(base, ss);
        const nflags: u32 = getU32(base, ss + 8);
        const nsize = getU64(base, ss + 16);
        const mode = nflags & ~SS_AUTODISARM;
        if (mode != 0 and mode != SS_ONSTACK and mode != SS_DISABLE) return neg(EINVAL);
        if (mode == SS_DISABLE) {
            thr.ss_sp = 0;
            thr.ss_size = 0;
            thr.ss_flags = 0;
        } else {
            if (nsize < MINSIGSTKSZ) return neg(ENOMEM);
            thr.ss_sp = nsp;
            thr.ss_size = nsize;
            thr.ss_flags = nflags & SS_AUTODISARM;
        }
    }
    if (oss != 0) {
        putU64(base, oss, old_sp);
        putU32(base, oss + 8, old_flags);
        putU32(base, oss + 12, 0);
        putU64(base, oss + 16, old_size);
    }
    return 0;
}
fn sigProcRec(proc_slot: u32) *SigProc {
    return @ptrFromInt(@intFromPtr(g_chan_base) + TRACE_AREA_OFF + @as(usize, proc_slot) * TRACE_SIG_STRIDE + SIG_PROC_OFF);
}
fn sigReply(ch: *chan.Chan) *align(1) const SigReply {
    return @ptrFromInt(@intFromPtr(ch) + chan.SCRATCH_OFF);
}

const SigKind = enum { ignore, stop, term, handler };
fn classify(sig: u32, act: Act) SigKind {
    if (act.handler == 1) return .ignore; // SIG_IGN
    if (act.handler != 0) return .handler; // not SIG_DFL
    return switch (sig) {
        17, 23, 28, 18 => .ignore, // SIGCHLD, SIGURG, SIGWINCH, SIGCONT
        19, 20, 21, 22 => .stop, // SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU
        else => .term,
    };
}

fn putU64(base: usize, ga: u64, val: u64) void {
    @as(*u64, @ptrFromInt(base + ga)).* = val;
}
fn putU32(base: usize, ga: u64, val: u32) void {
    @as(*u32, @ptrFromInt(base + ga)).* = val;
}
fn getU64(base: usize, ga: u64) u64 {
    return @as(*const u64, @ptrFromInt(base + ga)).*;
}
fn getU32(base: usize, ga: u64) u32 {
    return @as(*const u32, @ptrFromInt(base + ga)).*;
}

// The guest heap is process-wide (shared by every vcpu thread), under g_heap_lock.
var g_brk_start: u64 = 0;
var g_brk_cur: u64 = 0;
var g_mmap_cur: u64 = MMAP_TOP;
var g_ext_cur: u64 = EXT_TOP; // extended mmap window bump pointer [1 GiB, 32 GiB)
var g_ext_floor: u64 = EXT_BASE; // extended window floor: raised above a loaded interpreter so guest mmaps cannot overrun ld.so

// reserveInterp raises the extended-window floor to just past a loaded
// interpreter, which ends at end, so a large guest mmap bumping down cannot land
// on ld.so. Called once at startup after the interpreter is loaded.
pub fn reserveInterp(end: u64) void {
    g_ext_floor = (end + 0xffff) & ~@as(u64, 0xffff);
}

// setMmapTops places the tops the two mmap regions bump down from: small
// mmaps in the first GiB, large ones in the extended window.
pub fn setMmapTops(first: u64, ext: u64) void {
    g_mmap_cur = first;
    g_ext_cur = ext;
}

// placeVdso copies the guest's vDSO, from the run's shared region in the
// channel at base (sandbox/vdso_darwin.go; the arm64 record comes first),
// into the mmap area and lists it as [vdso]. The VM traps its svc as any, so
// it needs no rewriting. It returns where it went, 0 for nowhere.
pub fn placeVdso(ram: [*]u8, base: [*]const u8) u64 {
    const r = base + TRACE_AREA_OFF + 0x2000 + 0x100;
    const n = std.mem.readInt(u32, r[0..4], .little);
    const at_img = 8 + 4 * 16;
    if (n == 0 or at_img + n > 0xf00) return 0;
    const len = (@as(u64, n) + 0xfff) & ~@as(u64, 0xfff);
    heapLock();
    if (len > g_mmap_cur - g_brk_cur) {
        heapUnlock();
        return 0;
    }
    g_mmap_cur -= len;
    const at = g_mmap_cur;
    heapUnlock();
    @memcpy(ram[@intCast(at)..][0..n], r[at_img..][0..n]);
    addMap(at, at + len, 5, M_VDSO, false, 0, 0);
    return at;
}
// bump takes len bytes of fresh address space. Small mappings bump down
// through the first-GiB arena, between the brk heap (below) and the stack
// (above); anything that no longer fits there goes to the extended window
// [1 GiB, 32 GiB), which bumps down from EXT_TOP. RAM was zeroed and regions
// are never reused. pad: the range starts pad into a 16 KiB host page and the
// host pages it touches are its own, as a file's lazy mapping needs (lazyMap).
fn bump(len: u64, pad: ?u64) ?u64 {
    heapLock();
    defer heapUnlock();
    const span = if (pad) |p| upHP(p + len) + HP else len;
    const tops = [2]struct { cur: *u64, floor: u64 }{ .{ .cur = &g_mmap_cur, .floor = g_brk_cur }, .{ .cur = &g_ext_cur, .floor = g_ext_floor } };
    for (tops) |t| {
        if (span > t.cur.* - t.floor) continue;
        const r = if (pad) |p| rdHP(rdHP(t.cur.*) - p - len) + p else t.cur.* - len;
        t.cur.* = if (pad != null) rdHP(r) else r;
        return r;
    }
    return null;
}

var g_heap_lock: u32 = 0;
var g_chan_base: [*]u8 = undefined; // channel region base, for sibling thread slots

fn heapLock() void {
    while (@cmpxchgWeak(u32, &g_heap_lock, 0, 1, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
}
fn heapUnlock() void {
    @atomicStore(u32, &g_heap_lock, 0, .release);
}

// ---- file-backed VMA tracking + the memory/parity syscalls the native stub
// serves locally (mem.zig / proc.zig). The stub keeps only VM-memory metadata and
// forwards every file byte to the supervisor's vfs (NR_PREAD64 / NR_PWRITE64); it
// never holds a host fd or touches the filesystem. ------------------------------
const gpa = std.heap.c_allocator;

const FileVma = struct {
    lo: u64, // page-aligned start (guest VA == RAM offset)
    hi: u64, // page-aligned end (lookup/containment)
    flen: u64, // exact mapped byte length: write back at most this from lo
    fd: u64, // the guest fd the mapping came from (the supervisor resolves it)
    off: u64, // file offset at lo
    wb: bool, // writable MAP_SHARED: the only write-back candidate
};
const WbJob = struct { va: u64, len: u64, fd: u64, off: u64 };
var g_vmas: std.ArrayListUnmanaged(FileVma) = .{};
var g_vma_lock: u32 = 0;

fn vmaLock() void {
    while (@cmpxchgWeak(u32, &g_vma_lock, 0, 1, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
}
fn vmaUnlock() void {
    @atomicStore(u32, &g_vma_lock, 0, .release);
}

fn fileWb(prot: u64, flags: u64) bool {
    const t = flags & MAP_TYPE;
    return (t == MAP_SHARED or t == 3) and (prot & PROT_WRITE) != 0; // writable MAP_SHARED(_VALIDATE)
}

// ---- the guest's mappings, as /proc/<pid>/maps lists them. Each has its range,
// protection (bits 0-2, Linux's PROT_*), MAP_SHARED (bit 3) and kind (bits 8
// up), and a file's supervisor id and offset at lo: the native stub's
// mem.MapEnt, which the supervisor renders. The RAM behind them is
// identity-mapped and never moves; this is the guest's account of it, kept by
// mmap, munmap, mprotect and mremap. The brk heap is listed from its bounds. --
pub const MapEnt = extern struct { lo: u64, hi: u64, off: u64, aux: u64, attr: u64 };
pub const M_ANON: u64 = 1;
pub const M_FILE: u64 = 2;
pub const M_HEAP: u64 = 4;
pub const M_MAIN: u64 = 5;
pub const M_INTERP: u64 = 6;
pub const M_STACK: u64 = 7;
pub const M_VDSO: u64 = 8;
var g_maps: std.ArrayListUnmanaged(MapEnt) = .{};
var g_maps_lock: std.Thread.Mutex = .{};

fn fileOff(e: MapEnt, at: u64) u64 {
    return if (e.attr >> 8 == M_FILE) e.off + (at - e.lo) else 0;
}

// anyMapped reports whether any of [lo, hi) is in a mapping or the heap.
fn anyMapped(lo: u64, hi: u64) bool {
    if (lo >= hi) return false;
    heapLock();
    const hlo = g_brk_start;
    const hhi = g_brk_cur;
    heapUnlock();
    if (lo < hhi and hlo < hi) return true;
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    for (g_maps.items) |e| {
        if (lo < e.hi and e.lo < hi) return true;
    }
    return false;
}

// guestMapped reports whether every byte of [addr, addr+n) is guest memory:
// in RAM and in a mapping or the heap, whatever its protection (a tracer's
// peek and poke reach any of it, as ptrace's do).
fn guestMapped(addr: u64, n: u64, ram_len: usize) bool {
    const end, const o = @addWithOverflow(addr, n);
    if (o != 0 or end > ram_len) return false;
    heapLock();
    const hlo = g_brk_start;
    const hhi = g_brk_cur;
    heapUnlock();
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    var cur = addr;
    outer: while (cur < end) {
        if (cur >= hlo and cur < hhi) {
            cur = hhi;
            continue;
        }
        for (g_maps.items) |e| {
            if (cur >= e.lo and cur < e.hi) {
                cur = e.hi;
                continue :outer;
            }
        }
        return false;
    }
    return true;
}

// cutMaps takes [lo, hi) out of the table, keeping the parts of the mappings
// it cuts through. g_maps_lock is held.
fn cutMaps(lo: u64, hi: u64) void {
    var i: usize = 0;
    while (i < g_maps.items.len) {
        const e = g_maps.items[i];
        if (e.hi <= lo or e.lo >= hi) {
            i += 1;
            continue;
        }
        _ = g_maps.swapRemove(i);
        if (e.lo < lo) g_maps.append(gpa, .{ .lo = e.lo, .hi = lo, .off = e.off, .aux = e.aux, .attr = e.attr }) catch {};
        if (e.hi > hi) g_maps.append(gpa, .{ .lo = hi, .hi = e.hi, .off = fileOff(e, hi), .aux = e.aux, .attr = e.attr }) catch {};
    }
}

// addMap records a mapping of [lo, hi), in place of any it overlaps.
pub fn addMap(lo: u64, hi: u64, prot: u64, kind: u64, shared: bool, off: u64, aux: u64) void {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    cutMaps(lo, hi);
    g_maps.append(gpa, .{ .lo = lo, .hi = hi, .off = off, .aux = aux, .attr = kind << 8 | @as(u64, @intFromBool(shared)) << 3 | (prot & 7) }) catch {};
}

// A_NOEXEC marks a mapping of a file on a noexec mount, which mprotect may
// not make executable (Linux's VM_MAYEXEC clear).
const A_NOEXEC: u64 = 0x10;

fn markNoexec(lo: u64, hi: u64) void {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    for (g_maps.items) |*e| {
        if (e.lo >= lo and e.hi <= hi and e.attr >> 8 == M_FILE) e.attr |= A_NOEXEC;
    }
}

fn anyNoexec(lo: u64, hi: u64) bool {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    for (g_maps.items) |e| {
        if (e.attr & A_NOEXEC != 0 and e.lo < hi and lo < e.hi) return true;
    }
    return false;
}

fn dropMaps(lo: u64, hi: u64) void {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    cutMaps(lo, hi);
}

// protectMaps gives the mapped parts of [lo, hi) protection prot.
fn protectMaps(lo: u64, hi: u64, prot: u64) void {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    var parts: std.ArrayListUnmanaged(MapEnt) = .{};
    defer parts.deinit(gpa);
    for (g_maps.items) |e| {
        if (e.hi <= lo or e.lo >= hi) continue;
        const a = @max(e.lo, lo);
        parts.append(gpa, .{ .lo = a, .hi = @min(e.hi, hi), .off = fileOff(e, a), .aux = e.aux, .attr = (e.attr & ~@as(u64, 7)) | (prot & 7) }) catch return;
    }
    cutMaps(lo, hi);
    g_maps.appendSlice(gpa, parts.items) catch {};
}

// moveMaps records mremap's move of the mapping at old, [old, old+on), to
// [new, new+nn). keep: the old range stays mapped (MREMAP_DONTUNMAP).
fn moveMaps(old: u64, on: u64, new: u64, nn: u64, keep: bool) void {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    var src: ?MapEnt = null;
    for (g_maps.items) |e| {
        if (e.lo <= old and old < e.hi) {
            src = e;
            break;
        }
    }
    if (!keep) cutMaps(old, old + on);
    const e = src orelse return;
    cutMaps(new, new + nn);
    g_maps.append(gpa, .{ .lo = new, .hi = new + nn, .off = fileOff(e, old), .aux = e.aux, .attr = e.attr }) catch {};
}

fn mapLess(_: void, a: MapEnt, b: MapEnt) bool {
    return a.lo < b.lo;
}

// mapsAll lists every mapping, the heap among them, in address order, or
// null when out of memory. g_maps_lock held; hlo and hhi are the heap's
// bounds (heapBounds).
fn mapsAll(hlo: u64, hhi: u64) ?[]MapEnt {
    const all = gpa.alloc(MapEnt, g_maps.items.len + 1) catch return null;
    @memcpy(all[0..g_maps.items.len], g_maps.items);
    var n = g_maps.items.len;
    if (hhi > hlo) {
        all[n] = .{ .lo = hlo, .hi = hhi, .off = 0, .aux = 0, .attr = M_HEAP << 8 | 3 };
        n += 1;
    }
    std.mem.sort(MapEnt, all[0..n], {}, mapLess);
    return all[0..n];
}

fn heapBounds() [2]u64 {
    heapLock();
    defer heapUnlock();
    return .{ (g_brk_start + 0xfff) & ~@as(u64, 0xfff), (g_brk_cur + 0xfff) & ~@as(u64, 0xfff) };
}

// listMaps writes the mappings at or above from into out in address order, the
// heap among them, each split where its VMA flags change (vmflags.zig) and
// carrying them, at most cap; next is where the next call starts, 0 once all
// are written. It returns how many it wrote.
pub fn listMaps(out: [*]MapEnt, cap: usize, from: u64, next: *u64) u64 {
    next.* = 0;
    const h = heapBounds();
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    const all = mapsAll(h[0], h[1]) orelse return 0;
    defer gpa.free(all);
    var w: usize = 0;
    for (all) |e| {
        var a = e.lo;
        while (a < e.hi) {
            const b = vmflags.edge(a, e.hi);
            if (a >= from) {
                if (w == cap) {
                    next.* = a;
                    return w;
                }
                out[w] = .{ .lo = a, .hi = b, .off = fileOff(e, a), .aux = e.aux, .attr = e.attr | vmflags.at(a) << vmflags.SHIFT };
                w += 1;
            }
            a = b;
        }
    }
    return w;
}

// ---- locked memory and the flags madvise sets, kept as vmflags.zig keeps
// them under g_maps_lock. What the caller may lock is the supervisor's to say
// (LC_MEMLOCK). The VM's RAM is all resident, so locking faults nothing in.

fn memlock(v: *Vmm, ch: *chan.Chan, exchange: ExchangeFn) i64 {
    return @bitCast(lcCall(v, ch, LC_MEMLOCK, .{ 0, 0, 0, 0, 0, 0 }, exchange));
}

fn lockCall(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) u64 {
    const a = sc.args;
    if (sc.nr == NR_MLOCK2 and a[2] & ~@as(u64, 1) != 0) return neg(EINVAL);
    const limit: i64 = if (sc.nr == NR_MUNLOCK or sc.nr == NR_MUNLOCKALL) 0 else memlock(v, ch, exchange);
    const h = heapBounds();
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    const all = mapsAll(h[0], h[1]) orelse return neg(ENOMEM);
    defer gpa.free(all);
    const es: []const vmflags.Ent = @ptrCast(all);
    const r: i64 = switch (sc.nr) {
        NR_MLOCK => vmflags.mlock(es, a[0], a[1], vmflags.LOCKED, limit, GP),
        NR_MLOCK2 => vmflags.mlock(es, a[0], a[1], vmflags.LOCKED | (if (a[2] != 0) vmflags.ONFAULT else 0), limit, GP),
        NR_MUNLOCK => vmflags.munlock(es, a[0], a[1], GP),
        NR_MLOCKALL => vmflags.mlockall(es, a[0], limit, GP),
        else => blk: {
            vmflags.munlockall();
            break :blk 0;
        },
    };
    return @bitCast(r);
}

fn adviseFlags(addr: u64, len: u64, advice: u64) u64 {
    if (addr & (GP - 1) != 0) return neg(EINVAL);
    const n = pageUp(len);
    if (len != 0 and n == 0 or addr +% n < addr) return neg(EINVAL);
    if (n == 0) return 0;
    const h = heapBounds();
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    const all = mapsAll(h[0], h[1]) orelse return neg(ENOMEM);
    defer gpa.free(all);
    return @bitCast(vmflags.advise(@ptrCast(all), addr, addr + n, advice).?);
}

// prelock checks what a call that maps memory may lock, as do_mmap does
// MAP_LOCKED and mlockall(MCL_FUTURE)'s lock (mlock_future_ok), brk its
// growth and mremap a locked mapping's (vma_to_resize), and sets lk to the
// lock flags a new mapping takes. Non-null is the call's answer.
fn prelock(v: *Vmm, ch: *chan.Chan, sc: Syscall, lk: *u64, exchange: ExchangeFn) ?u64 {
    const a = sc.args;
    var grow: u64 = 0;
    switch (sc.nr) {
        NR_MMAP => {},
        NR_BRK => {
            heapLock();
            const cur = g_brk_cur;
            const top = g_mmap_cur;
            heapUnlock();
            if (a[0] <= cur or a[0] >= top) return null;
            grow = pageUp(a[0]) -| pageUp(cur);
        },
        NR_MREMAP => grow = pageUp(a[2]) -| pageUp(a[1]),
        else => return null,
    }
    g_maps_lock.lock();
    const def = vmflags.t.def;
    const f = if (sc.nr == NR_MREMAP) vmflags.at(a[0]) else 0;
    g_maps_lock.unlock();
    const explicit = sc.nr == NR_MMAP and a[3] & MAP_LOCKED != 0;
    switch (sc.nr) {
        NR_MMAP => if (!vmflags.needLimit(explicit)) return null,
        NR_BRK => if (def & vmflags.LOCKED == 0 or grow == 0) return null,
        else => if (f & vmflags.LOCKED == 0 or grow == 0) return null,
    }
    const limit = memlock(v, ch, exchange);
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    switch (sc.nr) {
        NR_MMAP => {
            const r = vmflags.mapLock(explicit, pageUp(a[1]), limit, GP);
            if (r < 0) return @bitCast(r);
            lk.* = @intCast(r);
        },
        NR_BRK => if (!vmflags.fits(grow, limit, GP)) {
            heapLock();
            defer heapUnlock();
            return g_brk_cur;
        },
        else => if (!vmflags.fits(grow, limit, GP)) return neg(EAGAIN),
    }
    return null;
}

fn listMapsAs(out: [*]smaps.MapEnt, cap: usize, from: u64, next: *u64) u64 {
    return listMaps(@ptrCast(out), cap, from, next);
}

// ram_base is where the guest's RAM lies in the stub: a guest address a is at
// ram_base + a.
var ram_base: u64 = 0;

pub fn ramBase() u64 {
    return ram_base;
}

// mapsSnapshot copies the table, for a fork child (adoptMaps).
pub fn mapsSnapshot() []MapEnt {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    return gpa.dupe(MapEnt, g_maps.items) catch &.{};
}

pub fn adoptMaps(es: []const MapEnt) void {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    g_maps.appendSlice(gpa, es) catch {};
}

// mapName has the supervisor name the file behind guest fd for the maps, and
// returns the id the mapping is listed by (0 if it has none).
fn mapName(v: *Vmm, ch: *chan.Chan, sc: Syscall, fd: u64, exchange: ExchangeFn) u64 {
    const r = v.serveSyscall(ch, .{ .nr = LC_MAPNAME, .args = .{ fd, 0, 0, 0, 0, 0 }, .elr = sc.elr, .spsr = sc.spsr }, exchange);
    return if (@as(i64, @bitCast(r)) > 0) r else 0;
}

fn mapShared(flags: u64) bool {
    const t = flags & MAP_TYPE;
    return t == MAP_SHARED or t == 3;
}

fn vmaAtLocked(a: u64) ?FileVma {
    for (g_vmas.items) |e| {
        if (a >= e.lo and a < e.hi) return e;
    }
    return null;
}
fn vmaNextLocked(a: u64, hi: u64) u64 {
    var n = hi;
    for (g_vmas.items) |e| {
        if (e.lo > a and e.lo < n) n = e.lo;
    }
    return n;
}

// vmaTrimLocked removes file-VMA coverage in [lo,hi), splitting/trimming overlaps
// (mirrors mem.zig vmaPunch). Caller holds g_vma_lock.
fn vmaTrimLocked(lo: u64, hi: u64) void {
    var i: usize = 0;
    while (i < g_vmas.items.len) {
        const e = g_vmas.items[i];
        if (e.hi <= lo or e.lo >= hi) {
            i += 1;
            continue;
        }
        if (e.lo < lo) {
            var l = e;
            l.hi = lo;
            l.flen = @min(e.flen, lo - e.lo);
            g_vmas.append(gpa, l) catch {};
        }
        if (e.hi > hi) {
            var r = e;
            r.lo = hi;
            r.off = e.off + (hi - e.lo);
            r.flen = if (e.lo + e.flen > hi) e.lo + e.flen - hi else 0;
            g_vmas.append(gpa, r) catch {};
        }
        _ = g_vmas.swapRemove(i);
    }
}

// vmaRecord notes a file-backed mapping after its pread-fill; prior coverage is
// forgotten (MAP_FIXED replace). No host fd is held -- only metadata.
fn vmaRecord(lo: u64, flen: u64, fd: u64, off: u64, wb: bool) void {
    const hi = (lo +% flen +% 0xfff) & ~@as(u64, 0xfff);
    vmaLock();
    defer vmaUnlock();
    vmaTrimLocked(lo, hi);
    g_vmas.append(gpa, .{ .lo = lo, .hi = hi, .flen = flen, .fd = fd, .off = off, .wb = wb }) catch {};
}

// vmaRelocate moves VMAs fully inside [lo,hi) by (dst-lo); partial overlaps are
// left (rare). Used by mremap.
fn vmaRelocate(lo: u64, hi: u64, dst: u64) void {
    vmaLock();
    defer vmaUnlock();
    const delta = dst -% lo;
    for (g_vmas.items) |*e| {
        if (e.lo >= lo and e.hi <= hi) {
            e.lo +%= delta;
            e.hi +%= delta;
        }
    }
}

// vmaWriteBack forwards the dirty writable-MAP_SHARED portions of [lo,hi) to their
// files, one batched NR_PWRITE64 each (the supervisor owns the fd and does the
// pwrite through the vfs; the stub touches no host fd). remove=true (munmap) trims
// the coverage; false (msync) keeps it. The spinlock is released before any
// serveSyscall so a long forward never stalls sibling vcpu threads.
fn vmaWriteBack(v: *Vmm, ch: *chan.Chan, lo: u64, hi: u64, remove: bool, sc: Syscall, exchange: ExchangeFn) void {
    var jobs: [64]WbJob = undefined;
    var nj: usize = 0;
    vmaLock();
    var i: usize = 0;
    while (i < g_vmas.items.len) {
        const e = g_vmas.items[i];
        if (e.hi <= lo or e.lo >= hi) {
            i += 1;
            continue;
        }
        if (e.wb and nj < jobs.len) {
            const wlo = @max(lo, e.lo);
            const wend = @min(@min(hi, e.hi), e.lo + e.flen);
            if (wend > wlo) {
                jobs[nj] = .{ .va = wlo, .len = wend - wlo, .fd = e.fd, .off = e.off + (wlo - e.lo) };
                nj += 1;
            }
        }
        if (!remove) {
            i += 1;
            continue;
        }
        if (e.lo < lo) {
            var l = e;
            l.hi = lo;
            l.flen = @min(e.flen, lo - e.lo);
            g_vmas.append(gpa, l) catch {};
        }
        if (e.hi > hi) {
            var r = e;
            r.lo = hi;
            r.off = e.off + (hi - e.lo);
            r.flen = if (e.lo + e.flen > hi) e.lo + e.flen - hi else 0;
            g_vmas.append(gpa, r) catch {};
        }
        _ = g_vmas.swapRemove(i);
    }
    vmaUnlock();
    var k: usize = 0;
    while (k < nj) : (k += 1) {
        const pr = Syscall{ .nr = NR_PWRITE64, .args = .{ jobs[k].fd, jobs[k].va, jobs[k].len, jobs[k].off, 0, 0 }, .elr = sc.elr, .spsr = sc.spsr };
        _ = v.serveSyscall(ch, pr, exchange);
    }
}

// ---- lazy mappings of a non-host file. The VM maps the file's one backing
// (sandbox/pager.go) at the mapping's host pages, in place of the RAM there,
// so every mapping of the file and the supervisor's reads and writes of it
// see the same pages, as Linux's page cache gives. A page starts closed
// (stage-2 no access); a touch asks the supervisor (LC_PAGER) to fill its
// window of the backing and opens it, read-only first for a shared mapping
// so its first store holds it dirty, and a private mapping's first store
// copies its page into plain RAM. The host page (16 KiB) is the unit: the
// backing's page, and what stage 2 can protect. A mapping takes host pages
// of its own, at an address that keeps its file offset's place in them. The
// guest's pages past the file's end in the host page holding it fault SIGBUS
// as Linux's do: their stage-1 descriptors are taken away (holes). --
const HP: u64 = 0x4000;
const GP: u64 = 0x1000; // the guest's page
const HOLE: u64 = 1 << 55; // a software bit: a descriptor taken away past the file's end
const NO_EOF: u64 = std.math.maxInt(u64);
const LST_R: u8 = 1; // open for reads
const LST_W: u8 = 2; // a shared page held writable
const LST_COPY: u8 = 4; // a private page copied out of the backing
const LST_LO: u8 = 8; // a filling page's part from its first backing page is copied
const LST_HI: u8 = 0x80; // and its part from its second
const LC_MMAPFD: u64 = 0x4c430001; // (guest fd, shared writable, shared executable, shared, lazy only (2: check only), executable) -> stub fd | kind << 32
const LC_SYNCFILE: u64 = 0x4c430007; // (open-file id, lo, hi): msync of its shared mapping
const LC_UNMAPFILE: u64 = 0x4c430008; // (open-file id): the last mapping of it here is gone
const LC_PAGER: u64 = 0x4c430040; // (open-file id, offset, op, length) -> PG_BUS, or the ready run around the offset
const KIND_LAZY: u64 = 2;
const KIND_LAZY_RO: u64 = 3;
const NOEXEC: u64 = 1 << 40; // LC_MMAPFD or's it in for a file on a noexec mount
const PG_READ: u64 = 0;
const PG_WRITE: u64 = 1;
const PG_FILL: u64 = 2;
const PG_LET: u64 = 3;
const PG_NONE: u64 = 5;
const PG_BUS: u64 = 1 << 62;
const D_MAP_SHARED: c_int = 1;
const D_MAP_PRIVATE: c_int = 2;
const D_MAP_FIXED: c_int = 0x10;
const D_MAP_ANON: c_int = 0x1000;
extern "c" fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) isize;
extern "c" fn hv_vm_unmap(ipa: u64, size: usize) hv_return_t;
extern "c" fn hv_vm_protect(ipa: u64, size: usize, flags: u64) hv_return_t;

const LazyVma = struct {
    lo: u64, // the guest's mapping
    hi: u64,
    hlo: u64, // its host pages, mapping the backing from boff
    hhi: u64,
    boff: u64,
    id: u64,
    sfd: i32,
    shared: bool,
    ro: bool, // the backing through a descriptor not open for writing
    fill: bool, // private RAM copied from the backing on a touch (fillApply)
    st: []u8, // per host page: LST_* | the guest's protection << 4
    eof: u64 = NO_EOF, // the file's end rounded up to a guest page, as last heard
    shm: u64, // a SysV attachment's cookie (shmat), 0 for a file's mapping
};
var g_lazy: std.ArrayListUnmanaged(LazyVma) = .{};
var g_lazy_mu: std.Thread.Mutex = .{};
var g_lazy_any = std.atomic.Value(bool).init(false);

// store: the answer opens the page for the store (a shared page's held
// writable only when op is PG_WRITE).
const LazyAsk = struct { at: u64, id: u64, off: u64, op: u64, store: bool };
const Need = enum { none, fault, bus, ask }; // bus: past the end of the file as last heard; asked again
const Let = struct { id: u64, off: u64, n: u64 };

fn rdHP(a: u64) u64 {
    return a & ~(HP - 1);
}
fn upHP(a: u64) u64 {
    return (a + HP - 1) & ~(HP - 1);
}

// s2Flags is the stage-2 access a page in state st lets the guest have.
fn s2Flags(st: u8) u64 {
    const p: u64 = (st >> 4) & 7;
    if (st & (LST_COPY | LST_W) != 0) return p;
    if (st & LST_R != 0) return p & ~PROT_WRITE;
    return 0;
}

fn setPage(e: *LazyVma, i: usize, st: u8) void {
    e.st[i] = st;
    _ = hv_vm_protect(e.hlo + i * HP, HP, s2Flags(st));
}

// lazyAtLocked is the lazy mapping holding a, else one whose host pages do.
fn lazyAtLocked(a: u64) ?*LazyVma {
    for (g_lazy.items) |*e| {
        if (a >= e.lo and a < e.hi) return e;
    }
    for (g_lazy.items) |*e| {
        if (a >= e.hlo and a < e.hhi) return e;
    }
    return null;
}

// lazyNeedLocked is what an access at a waits on (store: a store; force: whatever the
// protection, as ptrace's).
fn lazyNeedLocked(a: u64, store: bool, force: bool, out: *LazyAsk) Need {
    const e = lazyAtLocked(a) orelse return .none;
    if (a < e.lo or a >= e.hi) return .fault;
    const i: usize = @intCast((a - e.hlo) / HP);
    const st = e.st[i];
    const p: u64 = (st >> 4) & 7;
    if (store and e.shared and (e.ro or (force and p & PROT_WRITE == 0))) return .fault;
    if (!force and p & (if (store) PROT_WRITE else PROT_READ) == 0) return .fault;
    if (e.shm != 0) {
        // A segment's file is whole: its pages open without the pager.
        const want = st | LST_R | (if (store and !e.ro) LST_W else 0);
        if (want != st) setPage(e, i, want);
        return .none;
    }
    out.* = .{ .at = a, .id = e.id, .off = e.boff + i * HP, .op = if (store and e.shared) PG_WRITE else PG_READ, .store = store };
    const past = pastEof(e, a);
    // Past the end only the end is asked for: a store there is asked again,
    // to hold its page, once the end is known to have moved past it.
    if (past and e.shared) {
        out.op = PG_READ;
        out.store = false;
    }
    if (st & (LST_R | LST_W | LST_COPY) == 0) {
        if (e.fill) out.off = fillAt(e, i).a + @as(u64, if (st & LST_LO == 0) 0 else HP);
        return if (past) .bus else .ask;
    }
    if (past) {
        if (e.fill) out.off = rdHP(e.boff + (a - e.hlo));
        return .bus;
    }
    if (!store or st & (LST_W | LST_COPY) != 0) return .none;
    if (!e.shared) out.op = PG_NONE;
    return .ask;
}

// pastEof reports whether a is in a guest page of e past its file's end as
// last heard.
fn pastEof(e: *const LazyVma, a: u64) bool {
    return e.boff + (a - e.hlo) >= e.eof;
}

// lazyBlock is the first page of [addr, addr+n) an access waits on.
fn lazyBlock(addr: u64, n: u64, store: bool, force: bool, out: *LazyAsk) Need {
    if (!g_lazy_any.load(.acquire) or n == 0) return .none;
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    var a = addr;
    while (a < addr +| n) : (a = rdHP(a) + HP) {
        const r = lazyNeedLocked(a, store, force, out);
        if (r != .none) return r;
        const z = @min(rdHP(a) + HP, addr +| n) - 1;
        if (z != a and lazyNeedLocked(z, store, force, out) == .bus) return .bus;
    }
    return .none;
}

// privCopy puts plain RAM holding page i's bytes in its place.
fn privCopy(v: *Vmm, e: *LazyVma, i: usize) void {
    var tmp: [HP]u8 align(16) = undefined;
    @memcpy(&tmp, (v.ram + @as(usize, @intCast(e.hlo + i * HP)))[0..HP]);
    ownPage(v, e, i, &tmp);
}

// ownPage makes page i of e a private copy holding src.
fn ownPage(v: *Vmm, e: *LazyVma, i: usize, src: *const [HP]u8) void {
    const page = e.hlo + i * HP;
    const host = v.ram + @as(usize, @intCast(page));
    _ = hv_vm_unmap(page, HP);
    _ = mmap(host, HP, 3, D_MAP_FIXED | D_MAP_ANON | D_MAP_PRIVATE, -1, 0);
    @memcpy(host[0..HP], src);
    e.st[i] = (e.st[i] & 0x70) | LST_R | LST_COPY;
    _ = hv_vm_map(host, page, HP, s2Flags(e.st[i]));
}

// unCopy maps page i of the backing back in place of its private copy, closed.
fn unCopy(v: *Vmm, e: *LazyVma, i: usize) void {
    const page = e.hlo + i * HP;
    const host = v.ram + @as(usize, @intCast(page));
    _ = hv_vm_unmap(page, HP);
    _ = mmap(host, HP, 3, D_MAP_FIXED | D_MAP_SHARED, e.sfd, @intCast(e.boff + i * HP));
    e.st[i] &= 0x70;
    _ = hv_vm_map(host, page, HP, 0);
}

// restoreRam gives [a, b) back to plain, zeroed RAM.
fn restoreRam(v: *Vmm, a: u64, b: u64) void {
    if (b <= a) return;
    giveRange(v, a, b);
    const host = v.ram + @as(usize, @intCast(a));
    _ = hv_vm_unmap(a, b - a);
    _ = mmap(host, @intCast(b - a), 3, D_MAP_FIXED | D_MAP_ANON | D_MAP_PRIVATE, -1, 0);
    _ = hv_vm_map(host, a, b - a, MEM_READ | MEM_WRITE | MEM_EXEC);
}

// lazyApply opens the pages the supervisor's answer res, for the backing at
// off, made ready around the page at a, and for a store the page itself.
// False: the access to a faults SIGBUS.
fn lazyApply(v: *Vmm, a: u64, off: u64, res: u64, store: bool) bool {
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    const e = lazyAtLocked(a) orelse return res & PG_BUS == 0;
    const i: usize = @intCast((a - e.hlo) / HP);
    if (res & PG_BUS == 0) learnEofLocked(v, e.id, off + (res >> 32 & 0x3fffffff));
    if (e.fill) return fillApply(v, e, i, off, res) and !pastEof(e, a);
    if (res & PG_BUS != 0) return false;
    const page = e.hlo + i * HP;
    var b = @max(e.hlo, page -| (res & 0xffffffff));
    const hi = @min(e.hhi, page + (res >> 32 & 0x3fffffff));
    while (b < hi) {
        var j: usize = @intCast((b - e.hlo) / HP);
        if (e.st[j] & 7 != 0) {
            b += HP;
            continue;
        }
        const k = j;
        const s0 = e.st[k];
        while (j < e.st.len and e.hlo + j * HP < hi and e.st[j] == s0) : (j += 1) e.st[j] |= LST_R;
        _ = hv_vm_protect(e.hlo + k * HP, (j - k) * HP, s2Flags(e.st[k]));
        b = e.hlo + j * HP;
    }
    if (pastEof(e, a)) return false;
    if (!store) return true;
    if (e.shared) {
        if (!e.ro) setPage(e, i, e.st[i] | LST_R | LST_W);
    } else if (e.st[i] & LST_COPY == 0) privCopy(v, e, i);
    return true;
}

// learnEofLocked takes in the pager's answer for open-file id whose ready
// run ends at end: an end inside a host page is the file's, rounded up to a
// guest page; one past what a mapping holds as the end shows it stale.
fn learnEofLocked(v: *Vmm, id: u64, end: u64) void {
    for (g_lazy.items) |*e| {
        if (e.id != id) continue;
        if (end & (HP - 1) != 0) {
            setEofLocked(v, e, end);
        } else if (end > e.eof) setEofLocked(v, e, NO_EOF);
    }
}

// setEofLocked moves e's end of file to eof, and the holes with it.
fn setEofLocked(v: *Vmm, e: *LazyVma, eof: u64) void {
    if (eof == e.eof) return;
    const old = eofPage(e);
    e.eof = eof;
    const now = eofPage(e);
    if (old) |h| holesLocked(v, e, h);
    if (now) |h| if (old == null or old.? != h) holesLocked(v, e, h);
}

// eofPage is e's host page with its end of file inside it, if any: the
// only one with holes.
fn eofPage(e: *const LazyVma) ?u64 {
    if (e.eof == NO_EOF or e.eof <= e.boff) return null;
    const r = e.eof - e.boff;
    if (r & (HP - 1) == 0 or r >= e.hhi - e.hlo) return null;
    return e.hlo + rdHP(r);
}

// holesLocked takes e's guest pages in its host page h past its end of file
// away, and maps the others. A page of private RAM mapped again reads the
// file there anew, as the page Linux reads on its first touch would.
fn holesLocked(v: *Vmm, e: *LazyVma, h: u64) void {
    const j: usize = @intCast((h - e.hlo) / HP);
    const private = e.fill or e.st[j] & LST_COPY != 0;
    const end = if (eofPage(e)) |p| (if (p == h) e.eof else NO_EOF) else NO_EOF;
    var took = false;
    var a = @max(h, e.lo);
    while (a < @min(h + HP, e.hi)) : (a += GP) {
        const fo = e.boff + (a - e.hlo);
        if (fo >= end) {
            took = takePage(v, a) or took;
        } else if (holeAt(v, a)) {
            if (private) copyIn(e.sfd, v.ram + @as(usize, @intCast(a)), 0, GP, fo);
            givePage(v, a);
        }
    }
    // Stage 2 drops what the TLBs hold of the page.
    if (took and s2Flags(e.st[j]) != 0) {
        _ = hv_vm_protect(h, HP, 0);
        _ = hv_vm_protect(h, HP, s2Flags(e.st[j]));
    }
}

// The stage-1 tables that split the extended window's 1 GiB blocks, where a
// lazy mapping's end of file needs 4 KiB pages (l3Make), come from a pool
// above the vector page, counted at POOL_USED; both live in the RAM a fork
// child copies. A split stays: when the pool is spent, a mapping whose end
// falls in a block not split yet faults at the host page there.
const POOL_LO: u64 = VBAR + 0x1000;
const POOL_HI: u64 = EXT_BASE;
const POOL_USED: u64 = L0_IPA + 0x1000;
const BLOCK_2M: u64 = 0x20_0000;

fn ram64(v: *Vmm, ipa: u64) *u64 {
    return @ptrCast(@alignCast(v.ram + @as(usize, @intCast(ipa))));
}

// tableAt is the pool table descriptor d points at, if it is one.
fn tableAt(d: u64) ?u64 {
    if (d & 3 != 3) return null;
    const t = d & 0x0000_ffff_ffff_f000;
    return if (t >= POOL_LO and t < POOL_HI) t else null;
}

// l3 is the stage-1 descriptor of the guest page at va: the page tables map
// 4 KiB pages in the first GiB, and in the 2 MiB blocks of the extended
// window l3Make split.
// setPtes gives the first-GiB pages of [addr, addr+len) protection prot in
// their descriptors, PROT_NONE none at all; the caller flushes the TLB.
fn setPtes(v: *Vmm, addr: u64, len: u64, prot: u64) void {
    var va = @max(addr & ~@as(u64, 0xfff), MMAP_MIN);
    const end = addr +% len;
    while (va < end and va < L3_BASE) : (va += 0x1000) {
        const l3e = L3_BASE + (va >> 21) * 0x1000 + ((va >> 12) & 0x1ff) * 8;
        var desc: u64 = 0;
        if (prot != 0) {
            desc = va | PAGE_RWX;
            if (prot & 2 == 0) desc |= PTE_RO; // no PROT_WRITE -> read-only
            if (prot & 4 == 0) desc |= PTE_XN; // no PROT_EXEC -> execute-never
        }
        const d: *u64 = @ptrCast(@alignCast(v.ram + l3e));
        if (@atomicLoad(u64, d, .monotonic) & HOLE != 0) desc = (desc & ~@as(u64, 1)) | HOLE;
        @atomicStore(u64, d, desc, .release);
    }
}

// ---- the main stack -----------------------------------------------------------
//
// The initial stack is as Linux's setup_arg_pages leaves it; below it, down to
// the top of the mmap area (g_stk_floor), the pages are closed, and a fault
// on one grows the stack down to it (expand_downwards) while the stack then
// stays within RLIMIT_STACK as it is at the fault and no accessible mapping
// lies within STACK_GUARD_GAP below the page (stack_guard_gap).

pub const LC_STACK_LIMIT: u64 = 0x4c430042; // () -> RLIMIT_STACK's soft limit in bytes (sandbox/stacklimit_stub.go)
pub const STACK_EXPAND: u64 = 128 << 10;
const STACK_GUARD_GAP: u64 = 256 * 0x1000;
var g_stk_floor: u64 = 0;
var g_stk_lo: u64 = 0;
var g_stk_hi: u64 = 0;
var g_stk_mu: std.Thread.Mutex = .{};

// stackLimit asks the supervisor for RLIMIT_STACK's soft limit as it is now.
pub fn stackLimit(v: *Vmm, ch: *chan.Chan, exchange: ExchangeFn) u64 {
    ch.kind = chan.MSG_SYSCALL;
    ch.nr = LC_STACK_LIMIT;
    ch.args = .{ 0, 0, 0, 0, 0, 0 };
    v.served(ch, exchange);
    return ch.ret;
}

// setStack lists the initial stack [lo, hi) with protection prot and closes
// the pages from floor up to it, before the guest first runs.
pub fn setStack(v: *Vmm, floor: u64, lo: u64, hi: u64, prot: u64) void {
    g_stk_floor = floor;
    g_stk_lo = lo;
    g_stk_hi = hi;
    setPtes(v, floor, lo - floor, 0);
    addMap(lo, hi, prot, M_STACK, false, 0, 0);
}

// inStackGap reports whether [lo, hi) reaches into the closed pages below
// the stack.
fn inStackGap(lo: u64, hi: u64) bool {
    g_stk_mu.lock();
    defer g_stk_mu.unlock();
    return lo < g_stk_lo and hi > g_stk_floor;
}

// accessibleIn reports whether a mapping with some access lies in [lo, hi).
fn accessibleIn(lo: u64, hi: u64) bool {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    for (g_maps.items) |e| {
        if (e.attr & 7 != 0 and lo < e.hi and e.lo < hi) return true;
    }
    return false;
}

// growStackMap moves the bottom of the stack's lowest mapping from lo down to
// page and returns its protection.
fn growStackMap(page: u64, lo: u64) u64 {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    for (g_maps.items) |*e| {
        if (e.lo == lo and e.attr >> 8 == M_STACK) {
            e.lo = page;
            return e.attr & 7;
        }
    }
    g_maps.append(gpa, .{ .lo = page, .hi = lo, .off = 0, .aux = 0, .attr = M_STACK << 8 | 3 }) catch {};
    return 3;
}

// stackFault grows the stack over the closed page a translation fault fl
// touched, and reports whether the access may run again: also when another
// thread grew it over the page since.
fn stackFault(v: *Vmm, ch: *chan.Chan, fl: Fault, exchange: ExchangeFn) bool {
    switch (fl.ec) {
        0x20, 0x21, 0x24, 0x25 => {},
        else => return false,
    }
    if (fl.iss & 0x3c != 0x04) return false;
    const page = fl.far & ~@as(u64, 0xfff);
    {
        g_stk_mu.lock();
        defer g_stk_mu.unlock();
        if (page < g_stk_floor or page >= g_stk_hi) return false;
    }
    const rlim = stackLimit(v, ch, exchange);
    {
        g_stk_mu.lock();
        defer g_stk_mu.unlock();
        if (page >= g_stk_lo) {
            const d = l3(v, page) orelse return false;
            if (@atomicLoad(u64, d, .monotonic) & 1 == 0) return false;
        } else {
            if (g_stk_hi - page > rlim or accessibleIn(page -| STACK_GUARD_GAP, page)) return false;
            setPtes(v, page, g_stk_lo - page, growStackMap(page, g_stk_lo));
            g_stk_lo = page;
        }
    }
    v.flushTlb();
    var ps: u64 = 0;
    _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SPSR_EL1, &ps);
    _ = hv_vcpu_set_reg(v.vcpu, REG_PC, fl.pc);
    _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, ps);
    return true;
}

fn l3(v: *Vmm, va: u64) ?*u64 {
    if (va < MMAP_MIN) return null;
    if (va < L3_BASE) return ram64(v, L3_BASE + (va >> 21) * 0x1000 + ((va >> 12) & 0x1ff) * 8);
    if (va < EXT_BASE or va >= EXT_TOP) return null;
    const l2 = tableAt(@atomicLoad(u64, ram64(v, L1_IPA + (va >> 30) * 8), .acquire)) orelse return null;
    const t = tableAt(@atomicLoad(u64, ram64(v, l2 + ((va >> 21) & 0x1ff) * 8), .acquire)) orelse return null;
    return ram64(v, t + ((va >> 12) & 0x1ff) * 8);
}

// poolTable takes a page of the pool for a table.
fn poolTable(v: *Vmm) ?u64 {
    const used = ram64(v, POOL_USED);
    const n = used.*;
    if (n >= (POOL_HI - POOL_LO) / 0x1000) return null;
    used.* = n + 1;
    return POOL_LO + n * 0x1000;
}

// l3Make is l3, splitting the extended window's blocks over va into 4 KiB
// pages first: the 1 GiB block into 2 MiB ones, the 2 MiB one into pages,
// each mapping what the block did. g_lazy_mu held.
fn l3Make(v: *Vmm, va: u64) ?*u64 {
    if (l3(v, va)) |d| return d;
    if (va < EXT_BASE or va >= EXT_TOP) return null;
    const l1e = ram64(v, L1_IPA + (va >> 30) * 8);
    const l2 = tableAt(l1e.*) orelse blk: {
        const t = poolTable(v) orelse return null;
        const g = va & ~(EXT_BASE - 1);
        for (0..512) |k| ram64(v, t + k * 8).* = (g + k * BLOCK_2M) | BLOCK_RWX;
        @atomicStore(u64, l1e, t | 0x3, .release);
        break :blk t;
    };
    const t = poolTable(v) orelse return null;
    const b = va & ~(BLOCK_2M - 1);
    for (0..512) |j| ram64(v, t + j * 8).* = (b + j * 0x1000) | PAGE_RWX;
    @atomicStore(u64, ram64(v, l2 + ((va >> 21) & 0x1ff) * 8), t | 0x3, .release);
    return ram64(v, t + ((va >> 12) & 0x1ff) * 8);
}

// takePage makes the guest page at va a hole; true when it was mapped. A
// page mprotect left with no access is a hole too, for its next protection
// to keep (vmProtect).
fn takePage(v: *Vmm, va: u64) bool {
    const d = l3Make(v, va) orelse return false;
    const x = @atomicLoad(u64, d, .monotonic);
    if (x & HOLE != 0) return false;
    @atomicStore(u64, d, (x & ~@as(u64, 1)) | HOLE, .release);
    return x & 1 != 0;
}

fn holeAt(v: *Vmm, va: u64) bool {
    const d = l3(v, va) orelse return false;
    return @atomicLoad(u64, d, .monotonic) & HOLE != 0;
}

// givePage maps the hole at va again, with no access if mprotect left it so.
fn givePage(v: *Vmm, va: u64) void {
    const d = l3(v, va) orelse return;
    const x = @atomicLoad(u64, d, .monotonic);
    if (x & HOLE != 0) @atomicStore(u64, d, if (x == HOLE) 0 else (x & ~HOLE) | 1, .release);
}

fn giveRange(v: *Vmm, lo: u64, hi: u64) void {
    var a = @max(lo & ~(GP - 1), MMAP_MIN);
    while (a < hi and a < EXT_TOP) {
        if (l3(v, a) != null) {
            givePage(v, a);
            a += GP;
        } else a = if (a < EXT_BASE) EXT_BASE else (a & ~(BLOCK_2M - 1)) + BLOCK_2M;
    }
}

// FillAt is where page i of a filling mapping reads the file: the backing
// page a, from where the page starts in it, and split, how far into the page
// its part from the next backing page starts (HP: it has none).
const FillAt = struct { a: u64, split: u64 };

fn fillAt(e: *const LazyVma, i: usize) FillAt {
    const f = e.boff + i * HP;
    return .{ .a = rdHP(f), .split = rdHP(f) + HP - f };
}

// fillApply copies into the closed pages of filling mapping e the parts the
// backing's ready run res, around its page off, holds, and opens each page
// it completes. A page's second backing page past the file's end reads zero;
// its first faults SIGBUS.
fn fillApply(v: *Vmm, e: *LazyVma, i: usize, off: u64, res: u64) bool {
    if (e.st[i] & 7 != 0) return true;
    var code = false;
    if (res & PG_BUS != 0) {
        const w = fillAt(e, i);
        if (e.st[i] & LST_LO == 0 or off != w.a + HP) return false;
        const host = v.ram + @as(usize, @intCast(e.hlo + i * HP));
        @memset(host[@intCast(w.split)..HP], 0);
        code = fillDone(e, i, LST_HI);
    } else {
        const rlo = off -| (res & 0xffffffff);
        const rhi = off + (res >> 32 & 0x3fffffff);
        var j: usize = if (rlo > e.boff) @intCast((rlo - e.boff) / HP) else 0;
        const jhi: usize = if (rhi > e.boff) @min(e.st.len, @as(usize, @intCast((rhi - e.boff + HP - 1) / HP))) else 0;
        while (j < jhi) : (j += 1) {
            const st = e.st[j];
            if (st & 7 != 0) continue;
            const w = fillAt(e, j);
            const host = v.ram + @as(usize, @intCast(e.hlo + j * HP));
            var got: u8 = 0;
            if (st & LST_LO == 0 and w.a >= rlo and w.a < rhi) {
                copyIn(e.sfd, host, 0, w.split, e.boff + j * HP);
                got |= LST_LO;
            }
            if (w.split < HP and st & LST_HI == 0 and w.a + HP >= rlo and w.a + HP < rhi) {
                copyIn(e.sfd, host, w.split, HP - w.split, w.a + HP);
                got |= LST_HI;
            }
            if (got != 0 and fillDone(e, j, got)) code = true;
        }
    }
    if (code) v.syncCode();
    return true;
}

// fillDone records the parts got of filling page j copied, and opens the page
// once it is whole; true when it opened executable.
fn fillDone(e: *LazyVma, j: usize, got: u8) bool {
    const st = e.st[j] | got;
    const need: u8 = if (fillAt(e, j).split == HP) LST_LO else LST_LO | LST_HI;
    if (st & need != need) {
        e.st[j] = st;
        return false;
    }
    setPage(e, j, (st & 0x70) | LST_R | LST_COPY);
    return (st >> 4) & PROT_EXEC != 0;
}

// copyIn reads n bytes of fd at off to host[o..], zero past its end.
fn copyIn(fd: i32, host: [*]u8, o: u64, n: u64, off: u64) void {
    var done: u64 = 0;
    while (done < n) {
        const r = pread(fd, host + @as(usize, @intCast(o + done)), @intCast(n - done), @intCast(off + done));
        if (r <= 0) break;
        done += @intCast(r);
    }
    @memset(host[@intCast(o + done)..@intCast(o + n)], 0);
}

fn lcCall(v: *Vmm, ch: *chan.Chan, nr: u64, args: [6]u64, exchange: ExchangeFn) u64 {
    var pc: u64 = 0;
    var ps: u64 = 0;
    _ = hv_vcpu_get_reg(v.vcpu, REG_PC, &pc);
    _ = hv_vcpu_get_reg(v.vcpu, REG_CPSR, &ps);
    return v.serveSyscall(ch, .{ .nr = nr, .args = args, .elr = pc, .spsr = ps }, exchange);
}

// lazyTouch opens the lazy pages of [addr, addr+n) for the stub's own access
// to them (force: whatever their protection); false when the access faults.
fn lazyTouch(v: *Vmm, ch: *chan.Chan, addr: u64, n: u64, store: bool, force: bool, exchange: ExchangeFn) bool {
    var k: LazyAsk = undefined;
    while (true) {
        switch (lazyBlock(addr, n, store, force, &k)) {
            .none => return true,
            .fault => return false,
            .bus, .ask => {},
        }
        const res = if (k.op == PG_NONE) 0 else lcCall(v, ch, LC_PAGER, .{ k.id, k.off, k.op, HP, 0, 0 }, exchange);
        if (isErrU(res) or !lazyApply(v, k.at, k.off, res, k.store)) return false;
    }
}

fn isErrU(r: u64) bool {
    return r > @as(u64, @bitCast(@as(i64, -4096)));
}

// lazyArgs opens what a call the VM serves itself reads or writes in guest
// memory; false: it faults (EFAULT).
fn lazyArgs(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) bool {
    if (!g_lazy_any.load(.acquire)) return true;
    const a = sc.args;
    const T = struct { p: u64, n: u64, w: bool };
    var t: [3]T = .{ .{ .p = 0, .n = 0, .w = false }, .{ .p = 0, .n = 0, .w = false }, .{ .p = 0, .n = 0, .w = false } };
    switch (sc.nr) {
        NR_CLOCK_GETTIME, NR_CLOCK_GETRES => t[0] = .{ .p = a[1], .n = 16, .w = true },
        NR_GETTIMEOFDAY => {
            t[0] = .{ .p = a[0], .n = 16, .w = true };
            t[1] = .{ .p = a[1], .n = 8, .w = true };
        },
        NR_NANOSLEEP => {
            t[0] = .{ .p = a[0], .n = 16, .w = false };
            t[1] = .{ .p = a[1], .n = 16, .w = true };
        },
        NR_CLOCK_NANOSLEEP => {
            t[0] = .{ .p = a[2], .n = 16, .w = false };
            t[1] = .{ .p = a[3], .n = 16, .w = true };
        },
        NR_FUTEX, NR_FUTEX_TIME64 => {
            t[0] = .{ .p = a[0], .n = 4, .w = true };
            const op = a[1] & 0x7f;
            if (op == 0 or op == 9) t[1] = .{ .p = a[3], .n = 16, .w = false } else t[1] = .{ .p = a[4], .n = 4, .w = true };
        },
        NR_RT_SIGPROCMASK => {
            t[0] = .{ .p = a[1], .n = 8, .w = false };
            t[1] = .{ .p = a[2], .n = 8, .w = true };
        },
        NR_SIGALTSTACK => {
            t[0] = .{ .p = a[0], .n = 24, .w = false };
            t[1] = .{ .p = a[1], .n = 24, .w = true };
        },
        NR_RT_SIGPENDING => t[0] = .{ .p = a[0], .n = 8, .w = true },
        NR_GETRANDOM => t[0] = .{ .p = a[0], .n = a[1], .w = true },
        NR_MINCORE => t[0] = .{ .p = a[2], .n = (a[1] + 0xfff) >> 12, .w = true },
        else => return true,
    }
    for (t) |x| {
        if (x.p != 0 and x.n != 0 and !lazyTouch(v, ch, x.p, x.n, x.w, false, exchange)) return false;
    }
    return true;
}

// lazyMap maps the file of a mmap the supervisor answers is filled on demand
// at region, whose host pages are the mapping's own; null: it is not. fill:
// the pages are private RAM a touch copies the file into, region a host page,
// for a file offset that does not keep its place in the host pages.
fn lazyMap(v: *Vmm, ch: *chan.Chan, sc: Syscall, region: u64, len: u64, fill: bool, exchange: ExchangeFn) ?u64 {
    const prot = sc.args[2];
    const shared = mapShared(sc.args[3]);
    const wsh: u64 = @intFromBool(shared and prot & PROT_WRITE != 0);
    const k = v.serveSyscall(ch, .{ .nr = LC_MMAPFD, .args = .{ sc.args[4], wsh, 0, @intFromBool(shared), 1, 0 }, .elr = sc.elr, .spsr = sc.spsr }, exchange);
    if (isErrU(k)) return k;
    const kind = (k & ~NOEXEC) >> 32;
    if (kind != KIND_LAZY and kind != KIND_LAZY_RO) return null;
    const sfd: i32 = @intCast(k & 0xffffffff);
    const ro = kind == KIND_LAZY_RO;
    const id = fdlink.idOf(sfd) orelse return neg(EBADF);
    const hlo = rdHP(region);
    const hhi = upHP(region + len);
    const r = mapBacking(v, region, len, hlo, hhi, sc.args[5] - (region - hlo), id, sfd, shared, ro, fill, prot, 0);
    if (isErrU(r) and !lazyMapsId(id))
        _ = v.serveSyscall(ch, .{ .nr = LC_UNMAPFILE, .args = .{ id, 0, 0, 0, 0, 0 }, .elr = sc.elr, .spsr = sc.spsr }, exchange);
    if (!isErrU(r)) addMap(region, region + len, prot, M_FILE, shared, sc.args[5], id);
    return r;
}

fn mapBacking(v: *Vmm, region: u64, len: u64, hlo: u64, hhi: u64, boff: u64, id: u64, sfd: i32, shared: bool, ro: bool, fill: bool, prot: u64, shm: u64) u64 {
    if (shared and ro and prot & PROT_WRITE != 0) return neg(EACCES);
    const st = gpa.alloc(u8, @intCast((hhi - hlo) / HP)) catch return neg(ENOMEM);
    @memset(st, @as(u8, @intCast(prot & 7)) << 4);
    const host = v.ram + @as(usize, @intCast(hlo));
    if (fill) {
        if (hv_vm_protect(hlo, hhi - hlo, 0) != HV_SUCCESS) {
            gpa.free(st);
            return neg(ENOMEM);
        }
    } else if (hv_vm_unmap(hlo, hhi - hlo) != HV_SUCCESS) {
        gpa.free(st);
        return neg(ENOMEM);
    } else if (mmap(host, @intCast(hhi - hlo), 3, D_MAP_FIXED | D_MAP_SHARED, sfd, @intCast(boff)) < 0 or
        hv_vm_map(host, hlo, hhi - hlo, 0) != HV_SUCCESS)
    {
        restoreRam(v, hlo, hhi);
        gpa.free(st);
        return neg(ENOMEM);
    }
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    g_lazy.append(gpa, .{ .lo = region, .hi = region + len, .hlo = hlo, .hhi = hhi, .boff = boff, .id = id, .sfd = sfd, .shared = shared, .ro = ro, .fill = fill, .st = st, .shm = shm }) catch {
        restoreRam(v, hlo, hhi);
        gpa.free(st);
        return neg(ENOMEM);
    };
    g_lazy_any.store(true, .release);
    return region;
}

// fixedFile maps the file of a MAP_FIXED mmap at addr lazily: whole, when its
// offset keeps its place in host pages it owns; else the host pages wholly
// inside it are lazy (private RAM a touch copies the file into, for an offset
// that does not keep its place) and the at most two partial ones at its ends
// are read in now. A shared mapping whose offset does not keep its place
// cannot share the backing's 16 KiB host pages; null: it is read in whole.
fn fixedFile(v: *Vmm, ch: *chan.Chan, sc: Syscall, addr: u64, len: u64, exchange: ExchangeFn) ?u64 {
    const end = addr + len;
    const kept = (addr ^ sc.args[5]) & (HP - 1) == 0;
    if (kept and (rdHP(addr) == addr or !anyMapped(rdHP(addr), addr)) and (upHP(end) == end or !anyMapped(end, upHP(end))))
        return lazyMap(v, ch, sc, addr, len, false, exchange);
    const ilo = upHP(addr);
    const ihi = rdHP(end);
    if (ihi <= ilo or (!kept and mapShared(sc.args[3]))) return null;
    var isc = sc;
    isc.args[1] = ihi - ilo;
    isc.args[5] = sc.args[5] + (ilo - addr);
    const r = lazyMap(v, ch, isc, ilo, ihi - ilo, !kept, exchange) orelse return null;
    if (isErrU(r)) return r;
    g_lazy_mu.lock();
    const id = if (lazyAtLocked(ilo)) |e| e.id else 0;
    g_lazy_mu.unlock();
    addMap(addr, end, sc.args[2], M_FILE, mapShared(sc.args[3]), sc.args[5], id);
    readIn(v, ch, sc, addr, addr, ilo, exchange);
    readIn(v, ch, sc, addr, ihi, end, exchange);
    return addr;
}

// readIn reads [lo, hi) of the file mapping sc makes at addr in now.
fn readIn(v: *Vmm, ch: *chan.Chan, sc: Syscall, addr: u64, lo: u64, hi: u64, exchange: ExchangeFn) void {
    if (hi <= lo) return;
    @memset(v.ram[@intCast(lo)..@intCast(hi)], 0);
    const flen = @min(hi, addr + sc.args[1]) -| lo;
    if (flen == 0) return;
    const off = sc.args[5] + (lo - addr);
    const pr = Syscall{ .nr = NR_PREAD64, .args = .{ sc.args[4], lo, flen, off, 0, 0 }, .elr = sc.elr, .spsr = sc.spsr };
    _ = v.serveSyscall(ch, pr, exchange);
    vmaRecord(lo, flen, sc.args[4], off, fileWb(sc.args[2], sc.args[3]));
}

// ---- SysV shared memory. The supervisor owns segments and their accounting
// (sandbox/lx_sysvipc.go); an attachment is a shared lazy mapping of the
// segment's file whose pages open without the pager (lazyNeedLocked), tagged
// with the attachment's cookie, which shmdt finds, a fork child keeps, and
// the supervisor hears of once none of it is mapped (LC_SHMGONE). The file's
// 16 KiB host pages keep their place only at an address on one, and take
// the whole of the last: an address off them, or one whose last host page
// holds another mapping, is EINVAL. --
const NR_SHMAT: u64 = 196;
const NR_SHMDT: u64 = 197;
const LC_SHMAT: u64 = 0x4c430003; // (shmid, shmflg) -> stub fd | guest pages << 32
const LC_SHMATTACHED: u64 = 0x4c430004; // (shmid) -> attachment cookie
const LC_SHMGONE: u64 = 0x4c430005; // (cookie, n): the attachment has n mappings now

// g_shm_mu guards shmvma, the attachments' mappings as Linux counts them.
var g_shm_mu: std.Thread.Mutex = .{};

// shmTell tells the supervisor each attachment's count that changed.
fn shmTell(v: *Vmm, ch: *chan.Chan, exchange: ExchangeFn) void {
    while (true) {
        g_shm_mu.lock();
        const x = shmvma.next();
        g_shm_mu.unlock();
        const e = x orelse return;
        _ = lcCall(v, ch, LC_SHMGONE, .{ e[0], e[1], 0, 0, 0, 0 }, exchange);
    }
}

fn shmat(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) u64 {
    const SHM_RDONLY: u64 = 0o10000;
    const SHM_RND: u64 = 0o20000;
    const SHM_REMAP: u64 = 0o40000;
    const SHM_EXEC: u64 = 0o100000;
    const flg = sc.args[2];
    var addr = sc.args[1];
    if (addr != 0) {
        if (flg & SHM_RND != 0) {
            addr &= ~(GP - 1);
        } else if (addr & (GP - 1) != 0) return neg(EINVAL);
        if (addr & (HP - 1) != 0) return neg(EINVAL);
    } else if (flg & SHM_REMAP != 0) return neg(EINVAL);
    g_shm_mu.lock();
    const room = shmvma.room();
    g_shm_mu.unlock();
    if (!room) return neg(ENOMEM);
    const k = v.serveSyscall(ch, .{ .nr = LC_SHMAT, .args = .{ sc.args[0], flg, 0, 0, 0, 0 }, .elr = sc.elr, .spsr = sc.spsr }, exchange);
    if (isErrU(k)) return k;
    const sfd: i32 = @intCast(k & 0xffffffff);
    const n = (k >> 32) * GP;
    const id = fdlink.idOf(sfd) orelse return neg(EBADF);
    var prot: u64 = if (flg & SHM_RDONLY != 0) PROT_READ else PROT_READ | PROT_WRITE;
    if (flg & SHM_EXEC != 0) prot |= PROT_EXEC;
    var r: u64 = addr;
    if (addr == 0) {
        if (overCap(n)) return neg(ENOMEM);
        r = bump(n, 0) orelse return neg(ENOMEM);
    } else {
        if (addr < MMAP_MIN) return neg(EPERM);
        if (addr +| n > EXT_TOP) return neg(ENOMEM);
        if (anyMapped(addr + n, upHP(addr + n))) return neg(EINVAL);
        if (flg & SHM_REMAP == 0 and anyMapped(addr, addr + n)) return neg(EINVAL);
        if (overCap(n -| mappedIn(addr, addr + n))) return neg(ENOMEM);
        lazyUnmap(v, ch, addr, addr + n, exchange);
        vmaWriteBack(v, ch, addr, addr + n, true, sc, exchange);
        dropMaps(addr, addr + n);
    }
    const c = v.serveSyscall(ch, .{ .nr = LC_SHMATTACHED, .args = .{ sc.args[0], 0, 0, 0, 0, 0 }, .elr = sc.elr, .spsr = sc.spsr }, exchange);
    if (isErrU(c)) return c;
    const m = mapBacking(v, r, n, r, upHP(r + n), 0, id, sfd, true, flg & SHM_RDONLY != 0, false, prot, c);
    if (isErrU(m)) {
        _ = v.serveSyscall(ch, .{ .nr = LC_SHMGONE, .args = .{ c, 0, 0, 0, 0, 0 }, .elr = sc.elr, .spsr = sc.spsr }, exchange);
        return m;
    }
    addMap(r, r + n, prot, M_FILE, true, 0, id);
    g_maps_lock.lock();
    _ = vmflags.mapped(r, r + n, 0);
    g_maps_lock.unlock();
    g_shm_mu.lock();
    shmvma.cut(r, r + n);
    shmvma.attach(r, r + n, prot, c, n);
    g_shm_mu.unlock();
    return r;
}

// shmdt unmaps the mappings of an attachment that shmvma.detach picks for
// addr, as Linux's does.
fn shmdt(v: *Vmm, ch: *chan.Chan, addr: u64, exchange: ExchangeFn) u64 {
    g_shm_mu.lock();
    const rs = shmvma.detach(addr) orelse {
        g_shm_mu.unlock();
        return neg(EINVAL);
    };
    const parts = gpa.dupe(shmvma.Vma, rs) catch {
        g_shm_mu.unlock();
        return neg(ENOMEM);
    };
    defer gpa.free(parts);
    for (parts) |p| shmvma.cut(p.lo, p.hi);
    g_shm_mu.unlock();
    for (parts) |p| {
        lazyUnmap(v, ch, p.lo, p.hi, exchange);
        dropMaps(p.lo, p.hi);
        g_maps_lock.lock();
        vmflags.cut(p.lo, p.hi);
        g_maps_lock.unlock();
    }
    return 0;
}

fn lazyMapsId(id: u64) bool {
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    for (g_lazy.items) |e| {
        if (e.id == id) return true;
    }
    return false;
}

// lazyEnd is where the lazy mapping holding a ends, at most hi; null when a
// is in none.
fn lazyEnd(a: u64, hi: u64) ?u64 {
    if (!g_lazy_any.load(.acquire)) return null;
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    for (g_lazy.items) |e| {
        if (a >= e.hlo and a < e.hhi) return @min(hi, e.hhi);
    }
    return null;
}

// lazyIn reports whether [lo, hi) meets a lazy mapping.
fn lazyIn(lo: u64, hi: u64) bool {
    if (!g_lazy_any.load(.acquire)) return false;
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    for (g_lazy.items) |e| {
        if (e.lo < hi and lo < e.hi) return true;
    }
    return false;
}

fn letLocked(v: *Vmm, ch: *chan.Chan, e: *LazyVma, j: usize, exchange: ExchangeFn) void {
    if (e.shm != 0) return;
    _ = lcCall(v, ch, LC_PAGER, .{ e.id, e.boff + j * HP, PG_LET, HP, 0, 0 }, exchange);
}

// lazyUnmap unmaps the lazy mappings of [lo, hi): their host pages no part
// left needs go back to plain RAM, and the supervisor hears of each file
// this process maps no more.
fn lazyUnmap(v: *Vmm, ch: *chan.Chan, lo: u64, hi: u64, exchange: ExchangeFn) void {
    if (!g_lazy_any.load(.acquire)) return;
    while (holeIn(lo, hi)) |h| cede(v, ch, h, lo, hi, exchange);
    var gone: std.ArrayListUnmanaged(u64) = .{};
    defer gone.deinit(gpa);
    g_lazy_mu.lock();
    var i: usize = 0;
    while (i < g_lazy.items.len) {
        const e = g_lazy.items[i];
        const rlo = @max(lo, e.lo);
        const rhi = @min(hi, e.hi);
        const left = rlo > e.lo;
        const right = rhi < e.hi;
        const plo = if (left) upHP(rlo) else e.hlo;
        const phi = if (right) rdHP(rhi) else e.hhi;
        if (rlo >= rhi or plo > phi) {
            i += 1;
            continue;
        }
        var a = plo;
        while (a < phi) : (a += HP) {
            const j: usize = @intCast((a - e.hlo) / HP);
            if (e.st[j] & LST_W != 0) letLocked(v, ch, &g_lazy.items[i], j, exchange);
        }
        restoreRam(v, plo, phi);
        if (left) {
            if (gpa.dupe(u8, e.st[0..@intCast((plo - e.hlo) / HP)])) |st| {
                g_lazy.append(gpa, .{ .lo = e.lo, .hi = rlo, .hlo = e.hlo, .hhi = plo, .boff = e.boff, .id = e.id, .sfd = e.sfd, .shared = e.shared, .ro = e.ro, .fill = e.fill, .st = st, .eof = e.eof, .shm = e.shm }) catch gpa.free(st);
            } else |_| {}
        }
        if (right) {
            if (gpa.dupe(u8, e.st[@intCast((phi - e.hlo) / HP)..])) |st| {
                g_lazy.append(gpa, .{ .lo = rhi, .hi = e.hi, .hlo = phi, .hhi = e.hhi, .boff = e.boff + (phi - e.hlo), .id = e.id, .sfd = e.sfd, .shared = e.shared, .ro = e.ro, .fill = e.fill, .st = st, .eof = e.eof, .shm = e.shm }) catch gpa.free(st);
            } else |_| {}
        }
        if (!left and !right) gone.append(gpa, e.id) catch {};
        gpa.free(e.st);
        _ = g_lazy.swapRemove(i);
    }
    var n: usize = 0;
    for (gone.items) |id| {
        var still = false;
        for (g_lazy.items) |e| still = still or e.id == id;
        if (!still) {
            gone.items[n] = id;
            n += 1;
        }
    }
    g_lazy_any.store(g_lazy.items.len != 0, .release);
    g_lazy_mu.unlock();
    for (gone.items[0..n]) |id| _ = lcCall(v, ch, LC_UNMAPFILE, .{ id, 0, 0, 0, 0, 0 }, exchange);
}

// holeIn is the host page of a lazy mapping that [lo, hi) cuts a hole in,
// leaving its mapping on both sides of the hole there.
fn holeIn(lo: u64, hi: u64) ?u64 {
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    for (g_lazy.items) |e| {
        const rlo = @max(lo, e.lo);
        const rhi = @min(hi, e.hi);
        if (rlo < rhi and rlo > e.lo and rhi < e.hi and upHP(rlo) > rdHP(rhi)) return rdHP(rlo);
    }
    return null;
}

// lazyCede gives the host pages at the ends of [lo, hi) that lazy mappings
// beside it hold back to plain RAM: a mapping is about to take [lo, hi).
fn lazyCede(v: *Vmm, ch: *chan.Chan, lo: u64, hi: u64, exchange: ExchangeFn) void {
    if (!g_lazy_any.load(.acquire) or hi <= lo) return;
    for ([2]u64{ rdHP(lo), rdHP(hi - 1) }) |h| {
        g_lazy_mu.lock();
        const held = lazyAtLocked(h) != null;
        g_lazy_mu.unlock();
        if (held) cede(v, ch, h, lo, hi, exchange);
    }
}

// cede makes host page h plain RAM holding what the lazy mappings there show
// the guest, but zero over [xlo, xhi), and takes it out of them.
fn cede(v: *Vmm, ch: *chan.Chan, h: u64, xlo: u64, xhi: u64, exchange: ExchangeFn) void {
    const R = [2]u64;
    var parts: [8]R = undefined;
    var np: usize = 0;
    g_lazy_mu.lock();
    for (g_lazy.items) |e| {
        if (h < e.hlo or h >= e.hhi) continue;
        const glo = @max(e.lo, h);
        const ghi = @min(e.hi, h + HP);
        for ([2]R{ .{ glo, @min(ghi, xlo) }, .{ @max(glo, xhi), ghi } }) |r| {
            if (r[0] < r[1] and np < parts.len) {
                parts[np] = r;
                np += 1;
            }
        }
    }
    g_lazy_mu.unlock();
    for (parts[0..np]) |r| _ = lazyTouch(v, ch, r[0], r[1] - r[0], false, true, exchange);
    var tmp: [HP]u8 align(16) = [_]u8{0} ** HP;
    const host = v.ram + @as(usize, @intCast(h));
    var gone: [8]u64 = undefined;
    var ng: usize = 0;
    g_lazy_mu.lock();
    for (parts[0..np]) |r| {
        const e = lazyAtLocked(r[0]) orelse continue;
        if (e.st[@intCast((h - e.hlo) / HP)] & 7 == 0) continue;
        const o: usize = @intCast(r[0] - h);
        const n: usize = @intCast(r[1] - r[0]);
        @memcpy(tmp[o .. o + n], host[o .. o + n]);
    }
    var i: usize = 0;
    while (i < g_lazy.items.len) {
        const e = g_lazy.items[i];
        if (h < e.hlo or h >= e.hhi) {
            i += 1;
            continue;
        }
        const j: usize = @intCast((h - e.hlo) / HP);
        if (e.st[j] & LST_W != 0) letLocked(v, ch, &g_lazy.items[i], j, exchange);
        if (h > e.hlo and e.lo < h) {
            if (gpa.dupe(u8, e.st[0..j])) |st| {
                g_lazy.append(gpa, .{ .lo = e.lo, .hi = @min(e.hi, h), .hlo = e.hlo, .hhi = h, .boff = e.boff, .id = e.id, .sfd = e.sfd, .shared = e.shared, .ro = e.ro, .fill = e.fill, .st = st, .eof = e.eof, .shm = e.shm }) catch gpa.free(st);
            } else |_| {}
        }
        if (h + HP < e.hhi and e.hi > h + HP) {
            if (gpa.dupe(u8, e.st[j + 1 ..])) |st| {
                g_lazy.append(gpa, .{ .lo = @max(e.lo, h + HP), .hi = e.hi, .hlo = h + HP, .hhi = e.hhi, .boff = e.boff + (h + HP - e.hlo), .id = e.id, .sfd = e.sfd, .shared = e.shared, .ro = e.ro, .fill = e.fill, .st = st, .eof = e.eof, .shm = e.shm }) catch gpa.free(st);
            } else |_| {}
        }
        if (ng < gone.len) {
            gone[ng] = e.id;
            ng += 1;
        }
        gpa.free(e.st);
        _ = g_lazy.swapRemove(i);
    }
    giveRange(v, h, h + HP);
    _ = hv_vm_unmap(h, HP);
    _ = mmap(host, HP, 3, D_MAP_FIXED | D_MAP_ANON | D_MAP_PRIVATE, -1, 0);
    @memcpy(host[0..HP], &tmp);
    _ = hv_vm_map(host, h, HP, MEM_READ | MEM_WRITE | MEM_EXEC);
    var n: usize = 0;
    for (gone[0..ng]) |id| {
        var still = false;
        for (g_lazy.items) |e| still = still or e.id == id;
        if (!still) {
            gone[n] = id;
            n += 1;
        }
    }
    g_lazy_any.store(g_lazy.items.len != 0, .release);
    g_lazy_mu.unlock();
    for (gone[0..n]) |id| _ = lcCall(v, ch, LC_UNMAPFILE, .{ id, 0, 0, 0, 0, 0 }, exchange);
}

// lazySync is msync over [lo, hi): the shared lazy pages held writable are
// let go and made read-only, so a later store holds its page again, and the
// backing's range is written back to the file.
fn lazySync(v: *Vmm, ch: *chan.Chan, lo: u64, hi: u64, exchange: ExchangeFn) void {
    if (!g_lazy_any.load(.acquire)) return;
    const R = struct { id: u64, lo: u64, hi: u64 };
    var rs: std.ArrayListUnmanaged(R) = .{};
    defer rs.deinit(gpa);
    g_lazy_mu.lock();
    for (g_lazy.items) |*e| {
        if (!e.shared or e.shm != 0 or e.hi <= lo or e.lo >= hi) continue;
        const a0 = rdHP(@max(lo, e.lo));
        const a1 = upHP(@min(hi, e.hi));
        var a = a0;
        while (a < a1) : (a += HP) {
            const j: usize = @intCast((a - e.hlo) / HP);
            if (e.st[j] & LST_W == 0) continue;
            letLocked(v, ch, e, j, exchange);
            setPage(e, j, e.st[j] & ~LST_W);
        }
        rs.append(gpa, .{ .id = e.id, .lo = e.boff + (a0 - e.hlo), .hi = e.boff + (a1 - e.hlo) }) catch {};
    }
    g_lazy_mu.unlock();
    for (rs.items) |r| _ = lcCall(v, ch, LC_SYNCFILE, .{ r.id, r.lo, r.hi, 0, 0, 0 }, exchange);
}

// lazyProtect gives the lazy pages of [lo, hi) protection prot: a shared
// page held writable that loses write is let go. A shared mapping of the
// backing through a descriptor not open for writing refuses write.
fn lazyProtect(v: *Vmm, ch: *chan.Chan, lo: u64, hi: u64, prot: u64, exchange: ExchangeFn) u64 {
    if (!g_lazy_any.load(.acquire)) return 0;
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    for (g_lazy.items) |e| {
        if (e.shared and e.ro and prot & PROT_WRITE != 0 and e.lo < hi and lo < e.hi) return neg(EACCES);
    }
    for (g_lazy.items) |*e| {
        if (e.hi <= lo or e.lo >= hi) continue;
        var a = rdHP(@max(lo, e.lo));
        while (a < upHP(@min(hi, e.hi))) : (a += HP) {
            const j: usize = @intCast((a - e.hlo) / HP);
            var st = (e.st[j] & ~@as(u8, 0x70)) | @as(u8, @intCast(prot & 7)) << 4;
            if (st & LST_W != 0 and prot & PROT_WRITE == 0) {
                letLocked(v, ch, e, j, exchange);
                st &= ~LST_W;
            }
            setPage(e, j, st);
        }
    }
    return 0;
}

// lazyDiscard gives MADV_DONTNEED its meaning on lazy mappings: a private
// page's copy is dropped, the file's bytes read again; a shared page keeps
// its bytes, which are the file's.
fn lazyDiscard(v: *Vmm, lo: u64, hi: u64) void {
    if (!g_lazy_any.load(.acquire)) return;
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    for (g_lazy.items) |*e| {
        if (e.shared or e.hi <= lo or e.lo >= hi) continue;
        var a = upHP(@max(lo, e.lo));
        while (a + HP <= @min(hi, e.hi)) : (a += HP) {
            const j: usize = @intCast((a - e.hlo) / HP);
            if (e.fill) {
                if (e.st[j] & 7 != 0) setPage(e, j, e.st[j] & 0x70);
            } else if (e.st[j] & LST_COPY != 0) unCopy(v, e, j);
        }
    }
}

// lazyBacked reports whether a is in a lazy page the backing holds (not a
// private copy): a fork child maps the backing there, not a copy.
fn lazyBacked(a: u64) bool {
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    const e = lazyAtLocked(a) orelse return false;
    return !e.fill and e.st[@intCast((a - e.hlo) / HP)] & LST_COPY == 0;
}

// LazyRec is a lazy mapping as a fork child takes it, its page states after.
pub const LazyRec = extern struct { lo: u64, hi: u64, hlo: u64, hhi: u64, boff: u64, id: u64, sfd: i32, flags: u32, eof: u64, shm: u64 };

// lazyList writes the lazy mappings for a fork child to fd.
fn lazyList(fd: c_int, off: *i64) bool {
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    var n: u64 = g_lazy.items.len;
    if (!pwriteAll(fd, @ptrCast(&n), 8, off.*)) return false;
    off.* += 8;
    for (g_lazy.items) |e| {
        const r = LazyRec{ .lo = e.lo, .hi = e.hi, .hlo = e.hlo, .hhi = e.hhi, .boff = e.boff, .id = e.id, .sfd = e.sfd, .flags = @as(u32, @intFromBool(e.shared)) | @as(u32, @intFromBool(e.ro)) << 1 | @as(u32, @intFromBool(e.fill)) << 2, .eof = e.eof, .shm = e.shm };
        if (!pwriteAll(fd, @ptrCast(&r), @sizeOf(LazyRec), off.*) or !pwriteAll(fd, e.st.ptr, e.st.len, off.* + @sizeOf(LazyRec))) return false;
        off.* += @intCast(@sizeOf(LazyRec) + e.st.len);
    }
    return true;
}

// shmList writes the attachments' mappings for a fork child to fd, at off.
fn shmList(fd: c_int, off: i64) bool {
    g_shm_mu.lock();
    defer g_shm_mu.unlock();
    return pwriteAll(fd, @ptrCast(&shmvma.t), @sizeOf(shmvma.Table), off);
}

// adoptLazy takes a fork parent's lazy mapping r, st its page states, in a
// fork child, whose RAM holds the parent's private copies: the rest maps the
// backing (on the fd the child inherited) again, closed, so the child's
// touches open them as the parent's did, coherent with it.
pub fn adoptLazy(v: *Vmm, r: LazyRec, st: []const u8) bool {
    const own = gpa.dupe(u8, st) catch return false;
    const e = LazyVma{ .lo = r.lo, .hi = r.hi, .hlo = r.hlo, .hhi = r.hhi, .boff = r.boff, .id = r.id, .sfd = r.sfd, .shared = r.flags & 1 != 0, .ro = r.flags & 2 != 0, .fill = r.flags & 4 != 0, .st = own, .eof = r.eof, .shm = r.shm };
    var j: usize = 0;
    while (j < own.len) {
        const page = e.hlo + j * HP;
        if (e.fill or own[j] & LST_COPY != 0) {
            _ = hv_vm_protect(page, HP, s2Flags(own[j]));
            j += 1;
            continue;
        }
        var k = j;
        while (k < own.len and own[k] & LST_COPY == 0) : (k += 1) own[k] &= 0x70;
        const lo = page;
        const n = (k - j) * HP;
        const host = v.ram + @as(usize, @intCast(lo));
        if (hv_vm_unmap(lo, n) != HV_SUCCESS or
            mmap(host, @intCast(n), 3, D_MAP_FIXED | D_MAP_SHARED, e.sfd, @intCast(e.boff + j * HP)) < 0 or
            hv_vm_map(host, lo, n, 0) != HV_SUCCESS) return false;
        j = k;
    }
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    g_lazy.append(gpa, e) catch return false;
    g_lazy_any.store(true, .release);
    return true;
}

const Touch = enum { open, none, maperr, accerr, bus };

// lazyTouchAt serves the guest's touch of a in a lazy mapping: it opens the
// page, or says the signal Linux would raise; none: a is in no lazy mapping.
fn lazyTouchAt(v: *Vmm, ch: *chan.Chan, a: u64, exec: bool, store: bool, exchange: ExchangeFn) Touch {
    if (!g_lazy_any.load(.acquire)) return .none;
    var k: LazyAsk = undefined;
    g_lazy_mu.lock();
    const e = lazyAtLocked(a) orelse {
        g_lazy_mu.unlock();
        return .none;
    };
    const p: u64 = (e.st[@intCast((a - e.hlo) / HP)] >> 4) & 7;
    const need: u64 = if (exec) 4 else if (store) PROT_WRITE else 1;
    if (a < e.lo or a >= e.hi) {
        g_lazy_mu.unlock();
        return .maperr;
    }
    const r = if (p & need == 0) Need.fault else lazyNeedLocked(a, store, false, &k);
    g_lazy_mu.unlock();
    switch (r) {
        .none => return .open,
        .fault => return .accerr,
        .bus, .ask => {},
    }
    const res = if (k.op == PG_NONE) 0 else lcCall(v, ch, LC_PAGER, .{ k.id, k.off, k.op, HP, 0, 0 }, exchange);
    if (isErrU(res) or !lazyApply(v, a, k.off, res, k.store)) return .bus;
    if (exec) v.syncCode();
    return .open;
}

// lazyFault serves a stage-2 fault: a touch of a lazy page opens it, or
// faults the signal Linux would. False: the address is in no lazy mapping.
fn lazyFault(v: *Vmm, ch: *chan.Chan, fl: Fault, exchange: ExchangeFn) bool {
    const exec = fl.ec == 0x20;
    const store = !exec and (fl.iss >> 6) & 1 != 0;
    return switch (lazyTouchAt(v, ch, fl.far, exec, store, exchange)) {
        .none => false,
        .open => true,
        .maperr => v.raise(ch, SIGSEGV, SEGV_MAPERR, fl.far, fl, exchange),
        .accerr => v.raise(ch, SIGSEGV, SEGV_ACCERR, fl.far, fl, exchange),
        .bus => v.raise(ch, SIGBUS, BUS_ADRERR, fl.far, fl, exchange),
    };
}

// holeFault serves the guest's own translation fault on a hole: the pager,
// asked again, may find the file grown there, and the access runs again;
// else it faults the signal Linux would. A TLB conflict, a block split into
// pages (l3Make) still held by the TLB, runs again on a flushed TLB. False:
// neither.
fn holeFault(v: *Vmm, ch: *chan.Chan, fl: Fault, exchange: ExchangeFn) bool {
    const exec = switch (fl.ec) {
        0x20, 0x21 => true,
        0x24, 0x25 => false,
        else => return false,
    };
    if (fl.iss & 0x3f == 0x30) {
        v.flushTlb();
    } else {
        if (fl.iss & 0x3c != 0x04 or !holeAt(v, fl.far)) return false;
        const store = !exec and (fl.iss >> 6) & 1 != 0;
        switch (lazyTouchAt(v, ch, fl.far, exec, store, exchange)) {
            .none => givePage(v, fl.far),
            .open => {},
            .maperr => return v.raise(ch, SIGSEGV, SEGV_MAPERR, fl.far, fl, exchange),
            .accerr => return v.raise(ch, SIGSEGV, SEGV_ACCERR, fl.far, fl, exchange),
            .bus => return v.raise(ch, SIGBUS, BUS_ADRERR, fl.far, fl, exchange),
        }
    }
    var ps: u64 = 0;
    _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SPSR_EL1, &ps);
    _ = hv_vcpu_set_reg(v.vcpu, REG_PC, fl.pc);
    _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, ps);
    return true;
}

// lazyRet answers a copy of [args[0], +args[1]) that meets a lazy page: 2,
// with what it waits on in args[2..5] (the address, open-file id, backing
// offset, op | page size << 8), 1 when it faults; null: neither.
fn lazyRet(ch: *chan.Chan, store: bool, force: bool) ?u64 {
    var k: LazyAsk = undefined;
    switch (lazyBlock(ch.args[0], ch.args[1], store, force, &k)) {
        .none => return null,
        .fault => return 1,
        .bus, .ask => {},
    }
    ch.args[2] = k.at;
    ch.args[3] = k.id;
    ch.args[4] = k.off;
    ch.args[5] = k.op | HP << 8;
    return 2;
}

// serveLazy serves the supervisor's request on [lo, hi) of the backing
// mapped through open-file id (sandbox/pager_stub.go): how 0 closes the
// pages there, 1 makes the writable shared ones read-only, 2 closes every
// page from lo on, private copies too, lo being the file's new end.
pub fn serveLazy(id: u64, lo: u64, hi: u64, how: u64) u64 {
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    var v = Vmm{ .ram = @ptrFromInt(ram_base), .ram_len = 0 };
    const from = upHP(lo);
    for (g_lazy.items) |*e| {
        if (how == 2 and e.id == id) setEofLocked(&v, e, (lo + GP - 1) & ~(GP - 1));
        const vend = e.boff + (e.hhi - e.hlo);
        if (e.id != id or from >= vend or hi <= e.boff) continue;
        var o = @max(from, e.boff);
        while (o < @min(hi, vend)) : (o += HP) {
            const j: usize = @intCast((o - e.boff) / HP);
            const st = e.st[j];
            if (e.fill) {
                if (how == 2) setPage(e, j, st & 0x70);
                continue;
            }
            switch (how) {
                1 => if (st & LST_W != 0) setPage(e, j, st & ~LST_W),
                2 => if (st & LST_COPY != 0) unCopy(&v, e, j) else if (st & 7 != 0) setPage(e, j, st & 0x70),
                else => if (st & 7 != 0 and st & LST_COPY == 0) setPage(e, j, st & 0x70),
            }
        }
    }
    return 0;
}

// discard gives MADV_DONTNEED/FREE/REMOVE their Linux meaning without corrupting
// file mappings: anonymous -> zero (Go's scavenger needs this); private/read-only
// file -> restore from the file (forwarded pread); writable MAP_SHARED -> leave
// intact (live in RAM, written back only at msync/munmap). Mirrors mem.zig discard.
fn discard(v: *Vmm, ch: *chan.Chan, lo: u64, hi: u64, sc: Syscall, exchange: ExchangeFn) void {
    lazyDiscard(v, lo, hi);
    var a = lo;
    while (a < hi) {
        if (lazyEnd(a, hi)) |end| {
            a = end;
            continue;
        }
        vmaLock();
        const hit = vmaAtLocked(a);
        const seg_hi = if (hit) |e| @min(hi, e.hi) else vmaNextLocked(a, hi);
        vmaUnlock();
        if (hit) |e| {
            if (!e.wb) { // private or read-only shared file: restore the file bytes
                @memset(v.ram[@intCast(a)..@intCast(seg_hi)], 0);
                const flen_here = if (e.lo + e.flen > a) @min(seg_hi - a, e.lo + e.flen - a) else 0;
                if (flen_here > 0) {
                    const pr = Syscall{ .nr = NR_PREAD64, .args = .{ e.fd, a, flen_here, e.off + (a - e.lo), 0, 0 }, .elr = sc.elr, .spsr = sc.spsr };
                    _ = v.serveSyscall(ch, pr, exchange);
                }
            } // writable MAP_SHARED: leave as-is
        } else {
            @memset(v.ram[@intCast(a)..@intCast(seg_hi)], 0); // anonymous
        }
        a = seg_hi;
    }
}

// mremap moves/grows a mapping within VM RAM: copy the bytes, move the file-VMA
// coverage. Shrink/same is in place; growing needs MAYMOVE (the bump model can't
// guarantee the bytes above a mapping are free). Flag checks mirror mem.zig remap.
fn mremap(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) u64 {
    const old = sc.args[0];
    const old_len = sc.args[1];
    const new_len = sc.args[2];
    const flags = sc.args[3];
    const new_addr = sc.args[4];
    if (old & 0xfff != 0) return neg(EINVAL);
    if (flags & ~(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0) return neg(EINVAL);
    if (flags & MREMAP_FIXED != 0 and flags & MREMAP_MAYMOVE == 0) return neg(EINVAL);
    if (flags & MREMAP_DONTUNMAP != 0 and (flags & MREMAP_MAYMOVE == 0 or old_len != new_len)) return neg(EINVAL);
    const on = (old_len +% 0xfff) & ~@as(u64, 0xfff);
    const nn = (new_len +% 0xfff) & ~@as(u64, 0xfff);
    if (nn == 0) return neg(EINVAL);
    if (on == 0) return alias(v, ch, old, nn, flags, new_addr, sc, exchange);
    const keep = flags & MREMAP_DONTUNMAP != 0;
    if (nn <= on and flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) == 0) {
        if (nn < on) {
            lazyUnmap(v, ch, old + nn, old + on, exchange);
            vmaWriteBack(v, ch, old + nn, old + on, true, sc, exchange); // flush+trim the tail
            dropMaps(old + nn, old + on);
        }
        return old;
    }
    var dst: u64 = undefined;
    if (flags & MREMAP_FIXED != 0) {
        if (new_addr & 0xfff != 0) return neg(EINVAL);
        if (new_addr +% nn > EXT_TOP) return neg(ENOMEM);
        if (new_addr < old + on and old < new_addr + nn) return neg(EINVAL); // overlap
        if (lazyIn(old, old + @min(on, nn))) {
            if (lazyCheck(old, @min(on, nn), new_addr, nn)) |err| return err;
        }
        lazyUnmap(v, ch, new_addr, new_addr + nn, exchange);
        lazyCede(v, ch, new_addr, new_addr + nn, exchange);
        vmaWriteBack(v, ch, new_addr, new_addr + nn, true, sc, exchange); // clobber target: flush+forget
        dst = new_addr;
    } else {
        if (flags & MREMAP_MAYMOVE == 0) return neg(ENOMEM);
        dst = bump(nn, if (lazyIn(old, old + on)) old & (HP - 1) else null) orelse return neg(ENOMEM);
    }
    if (lazyIn(old, old + @min(on, nn))) return lazyRemap(v, ch, old, on, dst, nn, keep, exchange);
    const n = @min(on, nn);
    @memcpy(v.ram[@intCast(dst)..@intCast(dst + n)], v.ram[@intCast(old)..@intCast(old + n)]);
    if (nn > n) @memset(v.ram[@intCast(dst + n)..@intCast(dst + nn)], 0);
    vmaRelocate(old, old + on, dst);
    moveMaps(old, on, dst, nn, keep);
    return dst;
}

// alias is mremap with no old size: a second mapping, at a new place, of the
// shared memory [old, old+nn) maps (EINVAL for any other).
fn alias(v: *Vmm, ch: *chan.Chan, old: u64, nn: u64, flags: u64, new_addr: u64, sc: Syscall, exchange: ExchangeFn) u64 {
    if (flags & MREMAP_MAYMOVE == 0) return neg(ENOMEM);
    if (!lazyShared(old, old + nn)) return neg(EINVAL);
    var dst: u64 = undefined;
    if (flags & MREMAP_FIXED != 0) {
        if (new_addr & 0xfff != 0) return neg(EINVAL);
        if (new_addr +% nn > EXT_TOP) return neg(ENOMEM);
        if (new_addr < old + nn and old < new_addr + nn) return neg(EINVAL);
        if (lazyCheck(old, nn, new_addr, nn)) |err| return err;
        lazyUnmap(v, ch, new_addr, new_addr + nn, exchange);
        lazyCede(v, ch, new_addr, new_addr + nn, exchange);
        vmaWriteBack(v, ch, new_addr, new_addr + nn, true, sc, exchange);
        dst = new_addr;
    } else dst = bump(nn, old & (HP - 1)) orelse return neg(ENOMEM);
    return lazyRemap(v, ch, old, nn, dst, nn, true, exchange);
}

// lazyShared reports whether shared lazy mappings cover all of [lo, hi).
fn lazyShared(lo: u64, hi: u64) bool {
    if (!g_lazy_any.load(.acquire)) return false;
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    var a = lo;
    outer: while (a < hi) {
        for (g_lazy.items) |e| {
            if (e.shared and e.lo <= a and a < e.hi) {
                a = e.hi;
                continue :outer;
            }
        }
        return false;
    }
    return true;
}

// lazyEofAt gives the lazy mapping at a the end of file a move carries.
fn lazyEofAt(v: *Vmm, a: u64, eof: u64) void {
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    if (lazyAtLocked(a)) |d| setEofLocked(v, d, eof);
}

// LazyPart is the part [lo, hi) of a lazy mapping a move carries, a copy of
// its record and states, and the end dhi it takes at the destination.
const LazyPart = struct { e: LazyVma, lo: u64, hi: u64, dhi: u64 = 0, kept: bool = false };

// lazyParts copies the parts of the lazy mappings in [lo, hi), in address
// order; null when out of memory. lazyFree frees them.
fn lazyParts(lo: u64, hi: u64) ?std.ArrayListUnmanaged(LazyPart) {
    var ps: std.ArrayListUnmanaged(LazyPart) = .{};
    g_lazy_mu.lock();
    defer g_lazy_mu.unlock();
    for (g_lazy.items) |e| {
        if (e.hi <= lo or e.lo >= hi) continue;
        var c = e;
        c.st = gpa.dupe(u8, e.st) catch {
            lazyFree(&ps);
            return null;
        };
        ps.append(gpa, .{ .e = c, .lo = @max(lo, e.lo), .hi = @min(hi, e.hi) }) catch {
            gpa.free(c.st);
            lazyFree(&ps);
            return null;
        };
    }
    std.mem.sort(LazyPart, ps.items, {}, struct {
        fn less(_: void, a: LazyPart, b: LazyPart) bool {
            return a.lo < b.lo;
        }
    }.less);
    return ps;
}

fn lazyFree(ps: *std.ArrayListUnmanaged(LazyPart)) void {
    for (ps.items) |p| gpa.free(p.e.st);
    ps.deinit(gpa);
}

// lazyPlan decides where each part of a move of [old, old+m), m of the old
// length on, to [dst, dst+nn) goes: the last part, when it ends where the
// range does, takes a growth too, as its file goes on; a part keeps the
// backing's host pages (kept) when its file offset is in step with dst and the 16 KiB
// pages at its ends hold nothing else. A shared part must keep them; ENOMEM
// when it cannot, as 16 KiB host pages cannot hold it coherently elsewhere.
fn lazyPlan(ps: []LazyPart, old: u64, on: u64, dst: u64, nn: u64) ?u64 {
    const delta = dst -% old;
    for (ps) |*p| {
        const dlo = p.lo +% delta;
        p.dhi = if (nn > on and p.hi == old + on) dst + nn else p.hi +% delta;
        p.kept = (dlo -% (p.e.boff + (p.lo - p.e.hlo))) & (HP - 1) == 0 and
            !mappedBeside(rdHP(dlo), dlo, old, on, dst, nn) and
            !mappedBeside(p.dhi, upHP(p.dhi), old, on, dst, nn);
        if (p.e.shared and !p.kept) return neg(ENOMEM);
    }
    return null;
}

// mappedBeside reports whether [lo, hi) has a mapping outside the ranges a
// move of [old, old+on) to [dst, dst+nn) takes or leaves.
fn mappedBeside(lo: u64, hi: u64, old: u64, on: u64, dst: u64, nn: u64) bool {
    var a = lo;
    while (a < hi) {
        if (a >= old and a < old + on) {
            a = old + on;
        } else if (a >= dst and a < dst + nn) {
            a = dst + nn;
        } else {
            var b = hi;
            if (old > a) b = @min(b, old);
            if (dst > a) b = @min(b, dst);
            if (anyMapped(a, b)) return true;
            a = b;
        }
    }
    return false;
}

// lazyCheck fails a move of [old, old+m) to [dst, dst+nn) that lazyPlan
// refuses, before anything at dst is touched.
fn lazyCheck(old: u64, m: u64, dst: u64, nn: u64) ?u64 {
    var ps = lazyParts(old, old + m) orelse return neg(ENOMEM);
    defer lazyFree(&ps);
    return lazyPlan(ps.items, old, m, dst, nn);
}

// lazyRemap is mremap's move of [old, old+on), which meets lazy mappings, to
// the free range [dst, dst+nn). Each lazy part keeps its file and offset at
// dst: in the backing's host pages when lazyPlan keeps them, a private copy
// carrying its bytes; else, private, filled on a touch in the host pages
// wholly inside it, those holding a copy and its two ends carrying the bytes
// now. A destination whose host pages meet the old range's moves through a
// fresh range first. keep: MREMAP_DONTUNMAP, the old range stays, private
// pages reading the file again.
fn lazyRemap(v: *Vmm, ch: *chan.Chan, old: u64, on: u64, dst: u64, nn: u64, keep: bool, exchange: ExchangeFn) u64 {
    const m = @min(on, nn);
    if (rdHP(dst) < upHP(old + on) and rdHP(old) < upHP(dst + nn)) {
        const s = bump(on, old & (HP - 1)) orelse return neg(ENOMEM);
        const r = lazyRemap(v, ch, old, on, s, on, keep, exchange);
        if (isErrU(r)) return r;
        return lazyRemap(v, ch, s, on, dst, nn, false, exchange);
    }
    var ps = lazyParts(old, old + m) orelse return neg(ENOMEM);
    defer lazyFree(&ps);
    if (lazyPlan(ps.items, old, on, dst, nn)) |err| return err;
    const prot = mapProt(old);
    const delta = dst -% old;
    for (ps.items) |*p| {
        const dlo = p.lo +% delta;
        const foff = p.e.boff + (p.lo - p.e.hlo);
        if (p.kept) {
            const hlo = rdHP(dlo);
            const r = mapBacking(v, dlo, p.dhi - dlo, hlo, upHP(p.dhi), foff - (dlo - hlo), p.e.id, p.e.sfd, p.e.shared, p.e.ro, false, prot, p.e.shm);
            if (isErrU(r)) return r;
            lazyEofAt(v, dlo, p.e.eof);
            if (p.e.shared) continue;
            g_lazy_mu.lock();
            defer g_lazy_mu.unlock();
            const d = lazyAtLocked(dlo) orelse continue;
            for (0..d.st.len) |j| {
                const a = d.hlo + j * HP -% delta;
                if (a < p.e.hlo or a >= p.e.hhi or p.e.st[@intCast((a - p.e.hlo) / HP)] & LST_COPY == 0) continue;
                ownPage(v, d, j, (v.ram + @as(usize, @intCast(a)))[0..HP]);
            }
            continue;
        }
        const ilo = upHP(dlo);
        const ihi = rdHP(p.dhi);
        if (ihi <= ilo) {
            carry(v, ch, p, delta, dlo, p.dhi, exchange);
            continue;
        }
        carry(v, ch, p, delta, dlo, ilo, exchange);
        carry(v, ch, p, delta, ihi, p.dhi, exchange);
        var j: u64 = ilo;
        while (j < ihi) : (j += HP) {
            if (holdsCopy(p, j -% delta, j -% delta + HP)) carry(v, ch, p, delta, j, j + HP, exchange);
        }
        const r = mapBacking(v, ilo, ihi - ilo, ilo, ihi, foff + (ilo - dlo), p.e.id, p.e.sfd, false, p.e.ro, true, prot, 0);
        if (isErrU(r)) return r;
        lazyEofAt(v, ilo, p.e.eof);
        g_lazy_mu.lock();
        defer g_lazy_mu.unlock();
        const d = lazyAtLocked(ilo) orelse continue;
        j = ilo;
        while (j < ihi) : (j += HP) {
            const i: usize = @intCast((j - ilo) / HP);
            if (holdsCopy(p, j -% delta, j -% delta + HP)) setPage(d, i, (d.st[i] & 0x70) | LST_R | LST_COPY);
        }
    }
    var a = old;
    for (ps.items) |p| {
        if (p.lo > a) @memcpy(v.ram[@intCast(a +% delta)..@intCast(p.lo +% delta)], v.ram[@intCast(a)..@intCast(p.lo)]);
        a = p.hi;
    }
    if (old + m > a) @memcpy(v.ram[@intCast(a +% delta)..@intCast(old + m +% delta)], v.ram[@intCast(a)..@intCast(old + m)]);
    const tail = if (ps.items.len != 0 and ps.items[ps.items.len - 1].dhi == dst + nn) dst + nn else dst + m;
    if (dst + nn > tail) @memset(v.ram[@intCast(tail)..@intCast(dst + nn)], 0);
    if (keep) lazyDiscard(v, old, old + on) else lazyUnmap(v, ch, old, old + on, exchange);
    vmaRelocate(old, old + on, dst);
    moveMaps(old, on, dst, nn, keep);
    return dst;
}

// holdsCopy reports whether part p holds a private copy of any of [lo, hi).
fn holdsCopy(p: *const LazyPart, lo: u64, hi: u64) bool {
    var a = rdHP(@max(lo, p.lo));
    while (a < @min(hi, p.hi)) : (a += HP) {
        if (p.e.st[@intCast((a - p.e.hlo) / HP)] & LST_COPY != 0) return true;
    }
    return false;
}

// carry writes into RAM at [lo, hi) of a move's destination what part p,
// delta below, shows there: its bytes where it has them, its file's past its
// end (a growth), zero where either faults.
fn carry(v: *Vmm, ch: *chan.Chan, p: *const LazyPart, delta: u64, lo: u64, hi: u64, exchange: ExchangeFn) void {
    var a = lo;
    while (a < hi) {
        const src = a -% delta;
        const host = v.ram + @as(usize, @intCast(a));
        if (src < p.hi) {
            const n = @min(hi - a, @min(p.hi, rdHP(src) + HP) - src);
            if (lazyTouch(v, ch, src, n, false, true, exchange)) {
                @memcpy(host[0..@intCast(n)], (v.ram + @as(usize, @intCast(src)))[0..@intCast(n)]);
            } else @memset(host[0..@intCast(n)], 0);
            a += n;
            continue;
        }
        const off = p.e.boff + (src - p.e.hlo);
        const n = @min(hi - a, rdHP(off) + HP - off);
        const res = lcCall(v, ch, LC_PAGER, .{ p.e.id, rdHP(off), PG_READ, HP, 0, 0 }, exchange);
        if (isErrU(res) or res & PG_BUS != 0) @memset(host[0..@intCast(n)], 0) else copyIn(p.e.sfd, host, 0, n, off);
        a += n;
    }
}

// mapProt is the protection of the mapping holding a.
fn mapProt(a: u64) u64 {
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    for (g_maps.items) |e| {
        if (a >= e.lo and a < e.hi) return e.attr & 7;
    }
    return 0;
}

// ---- memory cap: each stub process publishes what its guest has mapped into
// its leader slot's Proc record, and a call that would take the run's total past
// the cap fails, as the native stub does (mem.zig).
var g_acct: usize = 0;

// account makes ch's slot the one this process publishes its total in: its
// image's, or its fork child's.
pub fn account(ch: *chan.Chan) void {
    g_acct = slotIndex(ch);
    publishMem();
}

fn runMemCap() u64 {
    return @atomicLoad(u64, @as(*const u64, @ptrFromInt(@intFromPtr(g_chan_base) + TRACE_AREA_OFF + 0x2000 + 8)), .acquire);
}

// runMemUsed is the run's sum of what its processes have mapped (sigRunOff +
// 16), which publishMem keeps by adding what it changes.
fn runMemUsed() *u64 {
    return @ptrFromInt(@intFromPtr(g_chan_base) + TRACE_AREA_OFF + 0x2000 + 16);
}

fn publishMem() void {
    if (runMemCap() == 0) return;
    const n = mappedIn(0, std.math.maxInt(u64));
    const old = @atomicRmw(u64, &sigProcRec(@intCast(g_acct)).mem, .Xchg, n, .acq_rel);
    _ = @atomicRmw(u64, runMemUsed(), .Add, n -% old, .acq_rel);
}

// othersMem is what every other stub process of the run has mapped: the run's
// sum (sandbox/lx_signal.go sigRunMemUsed) less this one's record.
fn othersMem() u64 {
    return @atomicLoad(u64, runMemUsed(), .acquire) -| @atomicLoad(u64, &sigProcRec(@intCast(g_acct)).mem, .acquire);
}

fn pageUp(n: u64) u64 {
    return (n +| 0xfff) & ~@as(u64, 0xfff);
}

// growth is how much more a call asks to map, at most.
fn growth(sc: Syscall) u64 {
    if (runMemCap() == 0) return 0;
    switch (sc.nr) {
        NR_MMAP => {
            const n = pageUp(sc.args[1]);
            if (sc.args[2] & PROT_WRITE == 0) return 0;
            if (sc.args[3] & MAP_FIXED == 0) return n;
            const lo = sc.args[0] & ~@as(u64, 0xfff);
            return n -| mappedIn(lo, lo +| n);
        },
        NR_MPROTECT => {
            if (sc.args[2] & PROT_WRITE == 0) return 0;
            g_maps_lock.lock();
            defer g_maps_lock.unlock();
            return vmflags.unaccounted(sc.args[0], sc.args[0] +| pageUp(sc.args[1]));
        },
        NR_MREMAP => {
            g_maps_lock.lock();
            const na = vmflags.at(sc.args[0]) & vmflags.NOACCOUNT != 0;
            g_maps_lock.unlock();
            if (na) return 0;
            return if (sc.args[3] & MREMAP_DONTUNMAP != 0) pageUp(sc.args[2]) else pageUp(sc.args[2]) -| pageUp(sc.args[1]);
        },
        NR_BRK => {
            heapLock();
            defer heapUnlock();
            return if (sc.args[0] > g_brk_cur) pageUp(sc.args[0]) -| pageUp(g_brk_cur) else 0;
        },
        else => return 0,
    }
}

fn overCap(more: u64) bool {
    if (more == 0) return false;
    const cap = runMemCap();
    if (cap == 0) return false;
    return mappedIn(0, std.math.maxInt(u64)) +| more +| othersMem() > cap;
}

// mappedIn is how much of [lo, hi) the memory cap counts: the union of the
// guest's mappings and its heap there, each byte counted once, but for what
// it has never been able to write (vmflags.NOACCOUNT, mem.zig's cap).
fn mappedIn(lo: u64, hi: u64) u64 {
    heapLock();
    const hlo = g_brk_start & ~@as(u64, 0xfff);
    const hhi = pageUp(g_brk_cur);
    heapUnlock();
    g_maps_lock.lock();
    defer g_maps_lock.unlock();
    const all = gpa.alloc(MapEnt, g_maps.items.len + 1) catch return 0;
    defer gpa.free(all);
    @memcpy(all[0..g_maps.items.len], g_maps.items);
    var n = g_maps.items.len;
    if (hhi > hlo) {
        all[n] = .{ .lo = hlo, .hi = hhi, .off = 0, .aux = 0, .attr = 0 };
        n += 1;
    }
    std.mem.sort(MapEnt, all[0..n], {}, mapLess);
    var total: u64 = 0;
    var cur = lo;
    for (all[0..n]) |e| {
        const a = @max(e.lo, cur);
        const b = @min(e.hi, hi);
        if (b > a) {
            total += b - a;
            cur = b;
        }
    }
    return total -| vmflags.unaccounted(lo, hi);
}

// ---- membarrier (ported from proc.zig): reading each other vcpu thread's
// registers forces it off its core -- a full memory barrier + context sync, the
// Apple-Silicon trick (the guest threads are real OS threads here). ---------------
const mach_port_t = c_uint;
extern "c" fn mach_task_self() mach_port_t;
extern "c" fn mach_thread_self() mach_port_t;
extern "c" fn task_threads(task: mach_port_t, list: *[*]mach_port_t, count: *c_uint) c_int;
extern "c" fn thread_get_register_pointer_values(t: mach_port_t, sp: *usize, len: *usize, regs: [*]usize) c_int;
extern "c" fn mach_port_deallocate(task: mach_port_t, name: mach_port_t) c_int;
extern "c" fn vm_deallocate(task: mach_port_t, addr: usize, size: usize) c_int;

const MB_QUERY: u64 = 0;
const MB_GLOBAL: u64 = 1;
const MB_PRIVATE_EXPEDITED: u64 = 8;
const MB_REGISTER_PRIVATE_EXPEDITED: u64 = 16;
const MB_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 32;
const MB_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 64;
const MB_SUPPORTED: u64 = MB_GLOBAL | MB_PRIVATE_EXPEDITED | MB_REGISTER_PRIVATE_EXPEDITED |
    MB_PRIVATE_EXPEDITED_SYNC_CORE | MB_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE;
var mb_registered: u64 = 0;

fn barrierAllThreads() bool {
    asm volatile ("dmb ish" ::: "memory");
    const task = mach_task_self();
    var list: [*]mach_port_t = undefined;
    var count: c_uint = 0;
    if (task_threads(task, &list, &count) != 0) return false;
    const self = mach_thread_self();
    var regs: [128]usize = undefined;
    var i: usize = 0;
    while (i < count) : (i += 1) {
        if (list[i] != self) {
            var sp: usize = 0;
            var n: usize = regs.len;
            _ = thread_get_register_pointer_values(list[i], &sp, &n, &regs);
        }
        _ = mach_port_deallocate(task, list[i]);
    }
    _ = mach_port_deallocate(task, self);
    _ = vm_deallocate(task, @intFromPtr(list), count * @sizeOf(mach_port_t));
    asm volatile ("dmb ish" ::: "memory");
    return true;
}

fn membarrier(cmd: u64, flags: u64) u64 {
    if (flags != 0) return neg(EINVAL);
    switch (cmd) {
        MB_QUERY => return MB_SUPPORTED,
        MB_GLOBAL => {
            if (!barrierAllThreads()) return neg(EINVAL);
            return 0;
        },
        MB_REGISTER_PRIVATE_EXPEDITED, MB_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE => {
            _ = @atomicRmw(u64, &mb_registered, .Or, cmd, .seq_cst);
            return 0;
        },
        MB_PRIVATE_EXPEDITED, MB_PRIVATE_EXPEDITED_SYNC_CORE => {
            if (@atomicLoad(u64, &mb_registered, .seq_cst) & (cmd << 1) == 0) return neg(EPERM);
            if (!barrierAllThreads()) return neg(EINVAL);
            return 0;
        },
        else => return neg(EINVAL),
    }
}

extern "c" fn pthread_create(t: *usize, attr: ?*anyopaque, f: *const fn (?*anyopaque) callconv(.C) ?*anyopaque, arg: ?*anyopaque) c_int;
extern "c" fn pthread_detach(t: usize) c_int;
extern "c" fn pthread_exit(value: ?*anyopaque) noreturn;
extern "c" fn malloc(n: usize) ?*anyopaque;
extern "c" fn free(p: ?*anyopaque) void;

// Guest futexes (and the CLONE_CHILD_CLEARTID join wake) are queued here, as
// Linux queues them and as the native stub does (futex.zig): a waiter checks
// the guest's word and joins its bucket's queue under the bucket lock, which a
// waker takes too, and sleeps on its own entry, a word on its stack that only
// host threads write. A wake takes up to n of the waiters queued then, oldest
// first, and returns how many; requeue moves waiters to another word without
// waking them, and a bitset wake passes over waiters it shares no bit with.
// Every guest thread shares one VM (one process), so buckets key on the host
// address of the guest word. A signal for a waiting thread ends its wait: the
// kicker marks its entry (FUTEX_KICKED) and wakes it (kickRunning).
const FutexWaiter = struct {
    word: u64 = 0, // the key it waits on, FUTEX_KICKED or-ed in; 0 once taken off
    mask: u32 = 0,
    prev: ?*FutexWaiter = null,
    next: ?*FutexWaiter = null,
};

const FutexBucket = struct {
    lock: std.Thread.Mutex = .{},
    head: ?*FutexWaiter = null,
    tail: ?*FutexWaiter = null,

    fn push(b: *FutexBucket, w: *FutexWaiter) void {
        w.prev = b.tail;
        w.next = null;
        if (b.tail) |t| t.next = w else b.head = w;
        b.tail = w;
    }

    fn unlink(b: *FutexBucket, w: *FutexWaiter) void {
        if (w.prev) |p| p.next = w.next else b.head = w.next;
        if (w.next) |n| n.prev = w.prev else b.tail = w.prev;
    }
};

var g_futex = [_]FutexBucket{.{}} ** 256;
const FUTEX_KICKED: u64 = 2;
const FUTEX_ANY: u32 = 0xffffffff;
const UL_COMPARE_AND_WAIT64: u32 = 5;
const ULF_WAKE_ALL: u32 = 0x100;
const ULF_NO_ERRNO: u32 = 0x01000000;
extern "c" fn __ulock_wait2(op: u32, addr: *anyopaque, value: u64, timeout_ns: u64, value2: u64) c_int;
extern "c" fn __ulock_wake(op: u32, addr: *anyopaque, wake_value: u64) c_int;

// g_futex_wait holds, per channel slot, the entry its thread waits on (0:
// none), set and cleared under g_futex_wait_mu, which the kicker holds while
// it marks the entry, so it never touches one whose wait has ended.
var g_futex_wait = [_]u64{0} ** chan.MAX_SLOTS;
var g_futex_wait_mu: std.Thread.Mutex = .{};

fn futexBucket(key: u64) *FutexBucket {
    return &g_futex[@intCast(((key >> 2) *% 0x9E3779B97F4A7C15) >> 56)];
}

fn futexLock2(a: u64, b: u64) void {
    const x = futexBucket(a);
    const y = futexBucket(b);
    if (x == y) return x.lock.lock();
    if (@intFromPtr(x) < @intFromPtr(y)) {
        x.lock.lock();
        y.lock.lock();
    } else {
        y.lock.lock();
        x.lock.lock();
    }
}

fn futexUnlock2(a: u64, b: u64) void {
    const x = futexBucket(a);
    const y = futexBucket(b);
    x.lock.unlock();
    if (x != y) y.lock.unlock();
}

// futexTake takes up to n waiters on key whose bitset meets mask off its
// bucket's queue, oldest first, and wakes them; it returns how many. The
// bucket lock is held, which a waiter needs to leave the queue, so an entry
// lives until its turn here; once its word is 0 its thread may return, so its
// next is read first and the wake is the last touch.
fn futexTake(key: u64, n: u32, mask: u32) u32 {
    const b = futexBucket(key);
    var woke: u32 = 0;
    var it = b.head;
    while (it) |w| {
        if (woke >= n) break;
        it = w.next;
        if (@atomicLoad(u64, &w.word, .seq_cst) & ~FUTEX_KICKED != key or w.mask & mask == 0) continue;
        b.unlink(w);
        @atomicStore(u64, &w.word, 0, .seq_cst);
        _ = __ulock_wake(UL_COMPARE_AND_WAIT64 | ULF_NO_ERRNO, &w.word, 0);
        woke += 1;
    }
    return woke;
}

// futexCount is how many waiters a wake of val takes: Linux takes the count
// as a signed int and wakes one for any count below one.
fn futexCount(val: u32) u32 {
    return if (@as(i32, @bitCast(val)) < 1) 1 else val;
}

// futexWake wakes up to n waiters on the guest word at ram+addr and returns
// how many it woke.
fn futexWake(ram: [*]u8, addr: u64, n: u32, mask: u32) u32 {
    const key = @intFromPtr(ram) + addr;
    const b = futexBucket(key);
    b.lock.lock();
    defer b.lock.unlock();
    return futexTake(key, n, mask);
}

// futexWait blocks while the guest word at v.ram+addr equals val, queued until
// a wake takes it off, until deadline (monotonic ns), or until a signal it can
// take is pending (ERESTARTSYS).
fn futexWait(v: *Vmm, ch: *chan.Chan, addr: u64, val: u32, deadline: ?i64, mask: u32) u64 {
    const key = @intFromPtr(v.ram) + addr;
    var me = FutexWaiter{ .mask = mask };
    const b = futexBucket(key);
    b.lock.lock();
    if (@atomicLoad(u32, @as(*const u32, @ptrFromInt(key)), .seq_cst) != val) {
        b.lock.unlock();
        return neg(EAGAIN);
    }
    @atomicStore(u64, &me.word, key, .seq_cst);
    b.push(&me);
    b.lock.unlock();
    const slot = slotIndex(ch);
    g_futex_wait_mu.lock();
    g_futex_wait[slot] = @intFromPtr(&me.word);
    g_futex_wait_mu.unlock();
    defer {
        g_futex_wait_mu.lock();
        g_futex_wait[slot] = 0;
        g_futex_wait_mu.unlock();
    }
    const thr = sigThreadRec(ch);
    while (true) {
        const cur = @atomicLoad(u64, &me.word, .seq_cst);
        if (cur & ~FUTEX_KICKED == 0) return 0;
        if (deliverable(thr) != 0) return futexLeave(&me, @bitCast(ERESTARTSYS));
        var ns: u64 = 0;
        if (deadline) |d| {
            const left = d - monoNs();
            if (left <= 0) return futexLeave(&me, neg(ETIMEDOUT));
            ns = @intCast(@min(left, 3600 * 1_000_000_000));
        }
        _ = __ulock_wait2(UL_COMPARE_AND_WAIT64 | ULF_NO_ERRNO, &me.word, cur, ns, 0);
    }
}

// futexLeave takes me off its queue and returns ret, or 0 if a wake took it
// off first: that wake counted it.
fn futexLeave(me: *FutexWaiter, ret: u64) u64 {
    while (true) {
        const cur = @atomicLoad(u64, &me.word, .seq_cst) & ~FUTEX_KICKED;
        if (cur == 0) return 0;
        const b = futexBucket(cur);
        b.lock.lock();
        defer b.lock.unlock();
        if (@atomicLoad(u64, &me.word, .seq_cst) & ~FUTEX_KICKED == cur) { // not requeued meanwhile
            b.unlink(me);
            @atomicStore(u64, &me.word, 0, .seq_cst);
            return ret;
        }
    }
}

// futexKick ends the futex wait of slot i's thread, if it waits: a signal for
// it is pending.
fn futexKick(i: usize) void {
    g_futex_wait_mu.lock();
    defer g_futex_wait_mu.unlock();
    const w = g_futex_wait[i];
    if (w == 0) return;
    const p: *u64 = @ptrFromInt(w);
    _ = @atomicRmw(u64, p, .Or, FUTEX_KICKED, .seq_cst);
    _ = __ulock_wake(UL_COMPARE_AND_WAIT64 | ULF_WAKE_ALL | ULF_NO_ERRNO, p, 0);
}

// initThreads records the channel base (sibling slots live at base + slotOff);
// call once after chan.init.
pub fn initThreads(chan_base: [*]u8) bool {
    g_chan_base = chan_base;
    return true;
}

// futexOp serves the futex operations on guest words (at v.ram + addr).
fn futexOp(v: *Vmm, ch: *chan.Chan, sc: Syscall) u64 {
    const op = sc.args[1] & ~@as(u64, FUTEX_PRIVATE | FUTEX_CLOCK_REALTIME);
    const uaddr = sc.args[0];
    const val: u32 = @truncate(sc.args[2]);
    const val2: u32 = @truncate(sc.args[3]);
    const val3: u32 = @truncate(sc.args[5]);
    if (!wordOk(v, uaddr)) return neg(EFAULT);
    switch (op) {
        FUTEX_WAIT, FUTEX_WAIT_BITSET => {
            const mask = if (op == FUTEX_WAIT_BITSET) val3 else FUTEX_ANY;
            if (mask == 0) return neg(EINVAL);
            if (sc.args[3] == 0) return futexWait(v, ch, uaddr, val, null, mask);
            if (sc.args[3] > v.ram_len -| 16) return neg(EFAULT);
            const d = futexDeadline(readTs(v.ram, sc.args[3]), op == FUTEX_WAIT_BITSET, sc.args[1] & FUTEX_CLOCK_REALTIME != 0) orelse return neg(EINVAL);
            return futexWait(v, ch, uaddr, val, d, mask);
        },
        FUTEX_WAKE, FUTEX_WAKE_BITSET => {
            const mask = if (op == FUTEX_WAKE_BITSET) val3 else FUTEX_ANY;
            if (mask == 0) return neg(EINVAL);
            return futexWake(v.ram, uaddr, futexCount(val), mask);
        },
        FUTEX_REQUEUE, FUTEX_CMP_REQUEUE => {
            const uaddr2 = sc.args[4];
            if (!wordOk(v, uaddr2)) return neg(EFAULT);
            if (@as(i32, @bitCast(val)) < 0 or @as(i32, @bitCast(val2)) < 0) return neg(EINVAL);
            const k1 = @intFromPtr(v.ram) + uaddr;
            const k2 = @intFromPtr(v.ram) + uaddr2;
            futexLock2(k1, k2);
            defer futexUnlock2(k1, k2);
            if (op == FUTEX_CMP_REQUEUE and @atomicLoad(u32, guestWord(v, uaddr), .seq_cst) != val3) return neg(EAGAIN);
            const woke = futexTake(k1, val, FUTEX_ANY);
            const from = futexBucket(k1);
            const to = futexBucket(k2);
            var moved: u32 = 0;
            var it = from.head;
            while (it) |w| {
                if (moved >= val2) break;
                it = w.next;
                if (@atomicLoad(u64, &w.word, .seq_cst) & ~FUTEX_KICKED != k1) continue;
                from.unlink(w);
                @atomicStore(u64, &w.word, k2, .seq_cst);
                to.push(w);
                moved += 1;
            }
            return woke + moved;
        },
        FUTEX_WAKE_OP => {
            const uaddr2 = sc.args[4];
            if (!wordOk(v, uaddr2)) return neg(EFAULT);
            const k1 = @intFromPtr(v.ram) + uaddr;
            const k2 = @intFromPtr(v.ram) + uaddr2;
            futexLock2(k1, k2);
            defer futexUnlock2(k1, k2);
            const old = wakeOpApply(guestWord(v, uaddr2), val3) orelse return neg(ENOSYS);
            var woke = futexTake(k1, futexCount(val), FUTEX_ANY);
            if (wakeOpCmp(old, val3)) woke += futexTake(k2, futexCount(val2), FUTEX_ANY);
            return woke;
        },
        else => return neg(ENOSYS),
    }
}

// wordOk reports whether a futex word at guest address a is aligned and in RAM.
fn wordOk(v: *Vmm, a: u64) bool {
    return a & 3 == 0 and a <= v.ram_len -| 4;
}

fn guestWord(v: *Vmm, a: u64) *u32 {
    return @ptrFromInt(@intFromPtr(v.ram) + a);
}

// futexDeadline is the monotonic moment (ns) a futex timeout t ends: relative
// for FUTEX_WAIT, absolute for FUTEX_WAIT_BITSET on the monotonic clock, or
// the realtime one with FUTEX_CLOCK_REALTIME. Null for a malformed timespec.
fn futexDeadline(t: Timespec, absolute: bool, realtime: bool) ?i64 {
    if (t.sec < 0 or t.nsec < 0 or t.nsec >= 1_000_000_000) return null;
    const tn = t.sec *| 1_000_000_000 +| t.nsec;
    if (!absolute) return monoNs() +| tn;
    if (!realtime) return tn;
    var rt: Timespec = undefined;
    _ = clock_gettime(DW_CLOCK_REALTIME, &rt);
    return monoNs() +| (tn -| (rt.sec *| 1_000_000_000 +| rt.nsec));
}

// wakeOpApply applies FUTEX_WAKE_OP's operation to w atomically and returns the
// word's old value, null for an unknown operation.
fn wakeOpApply(w: *u32, enc: u32) ?u32 {
    var oparg: u32 = @bitCast(@as(i32, @bitCast(enc << 8)) >> 20);
    if (enc & (8 << 28) != 0) oparg = @as(u32, 1) << @intCast(oparg & 31);
    var old = @atomicLoad(u32, w, .monotonic);
    while (true) {
        const new = switch ((enc >> 28) & 7) {
            0 => oparg, // FUTEX_OP_SET
            1 => old +% oparg, // FUTEX_OP_ADD
            2 => old | oparg, // FUTEX_OP_OR
            3 => old & ~oparg, // FUTEX_OP_ANDN
            4 => old ^ oparg, // FUTEX_OP_XOR
            else => return null,
        };
        old = @cmpxchgWeak(u32, w, old, new, .seq_cst, .monotonic) orelse return old;
    }
}

// wakeOpCmp is FUTEX_WAKE_OP's comparison of the old value.
fn wakeOpCmp(old: u32, enc: u32) bool {
    const o: i32 = @bitCast(old);
    const arg: i32 = @as(i32, @bitCast(enc << 20)) >> 20;
    return switch ((enc >> 24) & 15) {
        0 => o == arg,
        1 => o != arg,
        2 => o < arg,
        3 => o <= arg,
        4 => o > arg,
        5 => o >= arg,
        else => false,
    };
}

// ThreadArg bootstraps a new guest thread's OS thread.
const ThreadArg = struct {
    ram: [*]u8,
    ram_len: usize,
    slot: *chan.Chan,
    exchange: ExchangeFn,
    ctid: u64,
    regs: ForkRegs, // the context the child starts in
};

// threadEntry runs on the new OS thread: it creates this thread's own vcpu in the
// shared VM, sets it up at the clone return, and runs the thread's syscall loop.
fn threadEntry(p: ?*anyopaque) callconv(.C) ?*anyopaque {
    const a: *ThreadArg = @ptrCast(@alignCast(p.?));
    var child = Vmm{ .ram = a.ram, .ram_len = a.ram_len };
    if (hv_vcpu_create(&child.vcpu, &child.exit, null) != HV_SUCCESS) {
        // Out of host vcpus (the limit is system-wide, not the per-VM
        // hv_vm_get_max_vcpu_count). clone() already handed the guest this
        // thread's tid, so run the kernel's thread-exit duties anyway -- clear
        // the CLONE_CHILD_CLEARTID word, wake a joiner, and post THREAD_GONE so
        // the supervisor frees the slot -- instead of looping on a null vcpu.
        // Otherwise the guest blocks forever joining a thread that never ran, is
        // then SIGKILLed, and the abrupt kill can leak this stub.
        child.threadExit(a.slot, a.ctid, 0);
        free(p);
        return null;
    }
    startForked(&child, &a.regs, false); // a thread of the parent's stub: it shares the live heap globals, so do not rewrite them
    // A traced new thread takes the stop an auto-attached tracee starts with
    // before its first instruction.
    if (a.slot.stdio & STDIO_TRACED != 0)
        _ = child.serveSyscall(a.slot, .{ .nr = NR_CHILD_STOP, .args = .{ 0, 0, 0, 0, 0, 0 }, .elr = 0, .spsr = 0 }, a.exchange);
    child.threadRunLoop(a.slot, a.exchange, a.ctid);
    _ = hv_vcpu_destroy(child.vcpu);
    free(p);
    return null;
}

// putTid stores tid at guest address addr, when that lies in the guest's memory.
fn putTid(v: *Vmm, addr: u64, tid: u64) void {
    if (addr == 0 or addr > v.ram_len - 4) return;
    @as(*align(1) u32, @ptrFromInt(@intFromPtr(v.ram) + addr)).* = @truncate(tid);
}

// spawnThread is the parent's REP_CLONE handler: it starts the OS thread the
// supervisor allocated a slot/tid for, and returns the tid as clone's result.
fn spawnThread(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) u64 {
    const tid = ch.ret;
    const flags = ch.args[1];
    // As on Linux, the child starts with all of the parent's registers but x0
    // (0), on the stack clone was given (the parent's own when 0: a vfork child
    // runs on it while the parent is held) and, with CLONE_SETTLS, its tls.
    // glibc keeps the function it calls in the child in x10 across clone, and
    // returns from its vfork through x30.
    const a: *ThreadArg = @ptrCast(@alignCast(malloc(@sizeOf(ThreadArg)) orelse return neg(EAGAIN)));
    a.* = .{
        .ram = v.ram,
        .ram_len = v.ram_len,
        .slot = @ptrCast(@alignCast(g_chan_base + @as(usize, @intCast(ch.args[0])))),
        .exchange = exchange,
        .ctid = if (flags & CLONE_CHILD_CLEARTID != 0) ch.args[5] else 0,
        .regs = undefined,
    };
    saveForkRegs(v, sc, &a.regs);
    if (ch.args[2] != 0) a.regs.sp = ch.args[2];
    if (flags & CLONE_SETTLS != 0) a.regs.tpidr = ch.args[4];
    // The new tid goes where the clone asked before either side runs on, as
    // the kernel stores it (both in the one VM memory); musl learns a thread's
    // own tid only from CLONE_PARENT_SETTID. An address outside the guest's
    // memory is skipped, as the kernel ignores a failed store there.
    if (flags & CLONE_PARENT_SETTID != 0) putTid(v, ch.args[3], tid);
    if (flags & CLONE_CHILD_SETTID != 0) putTid(v, ch.args[5], tid);
    const traced = ch.stdio & STDIO_TRACED != 0; // as the supervisor saw it when it replied
    var t: usize = 0;
    if (pthread_create(&t, null, threadEntry, a) != 0) {
        free(a);
        if (flags & CLONE_VFORK != 0) {
            _ = vforkWait(v, ch, sc, exchange);
        } else if (traced) {
            _ = reportForked(v, ch, sc, 0, exchange);
        }
        return neg(EAGAIN);
    }
    _ = pthread_detach(t);
    // A vfork (CLONE_VFORK) parent must be suspended until the child execs or
    // exits: parent and child share one stack, so letting the parent run on
    // concurrently corrupts it.
    if (flags & CLONE_VFORK != 0) return vforkWait(v, ch, sc, exchange);
    // A traced caller reports the started thread, for its tracer's clone event
    // and the call's exit stop.
    if (traced) return reportForked(v, ch, sc, tid, exchange);
    return tid;
}

// ---- fork -----------------------------------------------------------------
// A forked child must run in its own VM -- Hypervisor.framework is not fork-safe
// (hv_vm_create in a fork() child returns HV_BUSY forever) -- so a fork cannot
// share this process. Instead the parent snapshots its used guest RAM into a
// fresh file and posix_spawns a new stub (a new task, where hv_vm_create works)
// that maps the snapshot and resumes at the fork return.
extern "c" fn open(path: [*:0]const u8, flags: c_int, ...) c_int;
extern "c" fn close(fd: c_int) c_int;
extern "c" fn ftruncate(fd: c_int, len: i64) c_int;
extern "c" fn pwrite(fd: c_int, buf: [*]const u8, n: usize, off: i64) isize;
extern "c" fn pread(fd: c_int, buf: [*]u8, n: usize, off: i64) isize;
extern "c" fn write(fd: c_int, buf: [*]const u8, n: usize) isize;
extern "c" fn getpid() c_int;
extern "c" fn _exit(code: c_int) noreturn;
extern "c" fn _NSGetExecutablePath(buf: [*]u8, size: *u32) c_int;
extern "c" fn pthread_sigmask(how: c_int, set: ?*const u32, old: ?*u32) c_int;
const SIG_BLOCK: c_int = 1;
const SIG_SETMASK: c_int = 3;
extern "c" fn posix_spawn_file_actions_init(fa: *?*anyopaque) c_int;
extern "c" fn posix_spawn_file_actions_destroy(fa: *?*anyopaque) c_int;
extern "c" fn posix_spawn_file_actions_adddup2(fa: *?*anyopaque, fd: c_int, to: c_int) c_int;
extern "c" fn posix_spawn_file_actions_addclose(fa: *?*anyopaque, fd: c_int) c_int;
extern "c" fn posix_spawn(pid: *c_int, path: [*:0]const u8, fa: ?*anyopaque, attr: ?*anyopaque, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) c_int;
extern "c" var environ: [*:null]?[*:0]u8;

const O_RDWR_V: c_int = 2;
const O_CREAT_V: c_int = 0x0200;
const O_TRUNC_V: c_int = 0x0400;

// g_chan_path is the channel file path; a forked child is spawned with it so it
// maps the same channel. Set by the stub's main before the run loop.
pub var g_chan_path: [*:0]const u8 = undefined;

// ForkRegs is the parent's vcpu state handed to a forked child, which reloads it
// (with x0 = 0) to resume exactly at the fork return.
pub const ForkRegs = extern struct {
    x: [31]u64, // x0..x30
    sp: u64, // SP_EL1
    pc: u64, // resume PC (parent's ELR_EL1)
    pstate: u64, // SPSR_EL1
    tpidr: u64, // TPIDR_EL0
    fpcr: u64,
    fpsr: u64,
    brk_start: u64, // g_brk_start (brk floor)
    brk_cur: u64, // g_brk_cur (heap top)
    mmap_cur: u64, // g_mmap_cur (mmap bump pointer)
    ext_cur: u64, // g_ext_cur (extended mmap window bump pointer)
    ext_floor: u64, // g_ext_floor (extended window floor, past the interpreter)
    stk: [3]u64, // g_stk_floor, g_stk_lo, g_stk_hi
    q: [32]Simd16, // q0..q31
};

// initForked attaches a VM to a forked child's RAM, which already holds the
// parent's page tables, exception vector and TLB trampoline (copied with the
// memory), so it only maps the RAM and creates the vcpu.
pub fn initForked(ram: [*]u8, ram_len: usize) Error!Vmm {
    ram_base = @intFromPtr(ram);
    if (hv_vm_create(null) != HV_SUCCESS) return error.VmCreate;
    var v = Vmm{ .ram = ram, .ram_len = ram_len };
    if (hv_vm_map(@ptrCast(ram), 0, ram_len, MEM_READ | MEM_WRITE | MEM_EXEC) != HV_SUCCESS)
        return error.Map;
    if (hv_vcpu_create(&v.vcpu, &v.exit, null) != HV_SUCCESS) return error.VcpuCreate;
    return v;
}

// saveForkRegs captures the parent's vcpu state at the fork syscall.
fn saveForkRegs(v: *Vmm, sc: Syscall, r: *ForkRegs) void {
    for (0..31) |i| {
        var x: u64 = 0;
        _ = hv_vcpu_get_reg(v.vcpu, REG_X0 + @as(u32, @intCast(i)), &x);
        r.x[i] = x;
    }
    var sp: u64 = 0;
    _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SP_EL1, &sp);
    r.sp = sp;
    r.pc = sc.elr; // resume after the svc
    r.pstate = sc.spsr; // the guest's pstate at the trap
    var tp: u64 = 0;
    _ = hv_vcpu_get_sys_reg(v.vcpu, SR_TPIDR_EL0, &tp);
    r.tpidr = tp;
    var fpcr: u64 = 0;
    _ = hv_vcpu_get_reg(v.vcpu, REG_FPCR, &fpcr);
    r.fpcr = fpcr;
    var fpsr: u64 = 0;
    _ = hv_vcpu_get_reg(v.vcpu, REG_FPSR, &fpsr);
    r.fpsr = fpsr;
    r.brk_start = g_brk_start;
    r.brk_cur = g_brk_cur;
    r.mmap_cur = g_mmap_cur;
    r.ext_cur = g_ext_cur;
    r.ext_floor = g_ext_floor;
    g_stk_mu.lock();
    r.stk = .{ g_stk_floor, g_stk_lo, g_stk_hi };
    g_stk_mu.unlock();
    for (0..32) |i| {
        var q: Simd16 = undefined;
        _ = hv_vcpu_get_simd_fp_reg(v.vcpu, SIMD_Q0 + @as(u32, @intCast(i)), &q);
        r.q[i] = q;
    }
}

// startForked sets a forked child's vcpu to resume where the parent's fork
// returned, with the parent's registers and x0 = 0 (same MMU/EL1 state as
// start(); the page tables already live in the copied RAM).
pub fn startForked(v: *Vmm, r: *const ForkRegs, set_heap: bool) void {
    // A forked child is a fresh process whose heap globals start at their
    // defaults, so it adopts the parent's snapshot (set_heap). A vfork child
    // runs as a thread inside the parent's stub and shares these same live
    // globals, so it must not write the snapshot back: the snapshot was taken
    // before hv_vcpu_create, another of the parent's threads may have mmap'd or
    // moved brk since, and restoring the older values rolls the bump allocator
    // backward and hands one guest address out twice -- overlapping heap that
    // surfaces as a GC bad pointer in the parent.
    if (set_heap) {
        g_brk_start = r.brk_start;
        g_brk_cur = r.brk_cur;
        g_mmap_cur = r.mmap_cur;
        g_ext_cur = r.ext_cur;
        g_ext_floor = r.ext_floor;
        g_stk_floor, g_stk_lo, g_stk_hi = r.stk;
    }
    const tcr: u64 = 16 | (1 << 8) | (1 << 10) | (3 << 12) | (1 << 23) | (@as(u64, 2) << 32);
    _ = hv_vcpu_set_sys_reg(v.vcpu, SR_MAIR_EL1, 0xFF);
    _ = hv_vcpu_set_sys_reg(v.vcpu, SR_TCR_EL1, tcr);
    _ = hv_vcpu_set_sys_reg(v.vcpu, SR_TTBR0_EL1, L0_IPA);
    _ = hv_vcpu_set_sys_reg(v.vcpu, SR_VBAR_EL1, VBAR);
    _ = hv_vcpu_set_sys_reg(v.vcpu, SR_SP_EL1, r.sp);
    _ = hv_vcpu_set_sys_reg(v.vcpu, SR_CPACR_EL1, 0x300000);
    _ = hv_vcpu_set_sys_reg(v.vcpu, SR_TPIDR_EL0, r.tpidr);
    var sctlr: u64 = 0;
    _ = hv_vcpu_get_sys_reg(v.vcpu, SR_SCTLR_EL1, &sctlr);
    _ = hv_vcpu_set_sys_reg(v.vcpu, SR_SCTLR_EL1, sctlr | 0x1005);
    _ = hv_vcpu_set_reg(v.vcpu, REG_X0, 0);
    for (1..31) |i| _ = hv_vcpu_set_reg(v.vcpu, REG_X0 + @as(u32, @intCast(i)), r.x[i]);
    _ = hv_vcpu_set_reg(v.vcpu, REG_PC, r.pc);
    _ = hv_vcpu_set_reg(v.vcpu, REG_CPSR, r.pstate);
    _ = hv_vcpu_set_reg(v.vcpu, REG_FPCR, r.fpcr);
    _ = hv_vcpu_set_reg(v.vcpu, REG_FPSR, r.fpsr);
    for (0..32) |i| _ = hv_vcpu_set_simd_fp_reg(v.vcpu, SIMD_Q0 + @as(u32, @intCast(i)), r.q[i]);
}

// copyRam writes guest RAM [lo, hi) into the snapshot file at the same offset.
fn copyRam(v: *Vmm, fd: c_int, lo: u64, hi: u64) bool {
    if (hi <= lo) return true;
    return pwriteAll(fd, v.ram + @as(usize, @intCast(lo)), @intCast(hi - lo), @intCast(lo));
}

// copyMapped is copyRam over a mapping, but its pages a lazy mapping's
// backing holds, which the child maps itself.
fn copyMapped(v: *Vmm, fd: c_int, lo: u64, hi: u64) bool {
    if (!lazyIn(lo, hi)) return copyRam(v, fd, lo, hi);
    var a = lo;
    while (a < hi) {
        const b = @min(hi, rdHP(a) + HP);
        if (!lazyBacked(a) and !copyRam(v, fd, a, b)) return false;
        a = b;
    }
    return true;
}

// forkMaps is es without the parts vt marks MADV_DONTFORK, or null when out
// of memory.
fn forkMaps(es: []const MapEnt, vt: *const vmflags.Table) ?[]MapEnt {
    var out: std.ArrayListUnmanaged(MapEnt) = .{};
    for (es) |e| {
        var a = e.lo;
        for (vt.r[0..@intCast(vt.n)]) |r| {
            if (r.hi <= a or r.f & vmflags.DONTCOPY == 0) continue;
            if (r.lo >= e.hi) break;
            if (r.lo > a) out.append(gpa, .{ .lo = a, .hi = r.lo, .off = fileOff(e, a), .aux = e.aux, .attr = e.attr }) catch {
                out.deinit(gpa);
                return null;
            };
            a = @min(r.hi, e.hi);
        }
        if (a < e.hi) out.append(gpa, .{ .lo = a, .hi = e.hi, .off = fileOff(e, a), .aux = e.aux, .attr = e.attr }) catch {
            out.deinit(gpa);
            return null;
        };
    }
    return out.toOwnedSlice(gpa) catch null;
}

fn zeroRam(fd: c_int, lo: u64, hi: u64) bool {
    const z = [_]u8{0} ** 0x4000;
    var a = lo;
    while (a < hi) {
        const n = @min(hi - a, z.len);
        if (!pwriteAll(fd, &z, @intCast(n), @intCast(a))) return false;
        a += n;
    }
    return true;
}

fn pwriteAll(fd: c_int, buf: [*]const u8, n: usize, off: i64) bool {
    var done: usize = 0;
    while (done < n) {
        const w = pwrite(fd, buf + done, n - done, off + @as(i64, @intCast(done)));
        if (w <= 0) return false;
        done += @intCast(w);
    }
    return true;
}

// reportForked reports the child a fork (its host pid) or a traced clone (its
// tid; 0: none) made and returns the supervisor's answer, the call's result as
// a tracer may have left it; the reply loop serves the tracer's memory requests
// while the call is stopped.
fn reportForked(v: *Vmm, ch: *chan.Chan, sc: Syscall, pid: u64, exchange: ExchangeFn) u64 {
    return v.serveSyscall(ch, .{ .nr = NR_FORKED, .args = .{ pid, 0, 0, 0, 0, 0 }, .elr = sc.elr, .spsr = sc.spsr }, exchange);
}

// vforkWait holds a CLONE_VFORK parent until the supervisor reports the child
// has exec'd or exited, and returns its answer (the call's result).
fn vforkWait(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) u64 {
    return v.serveSyscall(ch, .{ .nr = NR_VFORK_WAIT, .args = .{ 0, 0, 0, 0, 0, 0 }, .elr = sc.elr, .spsr = sc.spsr }, exchange);
}

// forkFailed retires the slot the supervisor set up for a child forkSpawn did
// not make and reports none, as the native stub does (stub.zig lcFork), so the
// supervisor lets go of the child it made ready.
fn forkFailed(v: *Vmm, ch: *chan.Chan, sc: Syscall, child_off: u64, flags: u64, exchange: ExchangeFn) u64 {
    const cc: *chan.Chan = @ptrCast(@alignCast(g_chan_base + @as(usize, @intCast(child_off))));
    cc.kind = chan.MSG_SYSCALL;
    cc.nr = NR_EXIT;
    chan.postReq(cc);
    _ = reportForked(v, ch, sc, 0, exchange);
    if (flags & CLONE_VFORK != 0) _ = vforkWait(v, ch, sc, exchange);
    return neg(EAGAIN);
}

// forkSpawn is the parent's REP_FORK handler. It snapshots the used guest RAM --
// every mapping, the heap, and the page tables and vectors above the stack, the
// rest being sparse zero -- into a fresh file by reading the parent's own mmap
// (coherent with the guest's vcpu writes, so the snapshot is current), saves the
// parent's registers, and
// posix_spawns a fresh stub for the child, which maps the snapshot and resumes
// at the fork return. The child adopts the supervisor-allocated slot and
// announces itself; the parent reports the child's pid and, for vfork, holds
// until the child execs or exits.
fn forkSpawn(v: *Vmm, ch: *chan.Chan, sc: Syscall, exchange: ExchangeFn) u64 {
    const child_off = ch.args[0];
    const flags = ch.args[1];
    const tls = ch.args[4];
    const ctid = ch.args[5];
    const gpid = ch.ret;
    const pid: c_int = getpid();

    var vram_buf: [64]u8 = undefined;
    var regs_buf: [64]u8 = undefined;
    const vram_path = std.fmt.bufPrintZ(&vram_buf, "/tmp/lc-fork-{d}-{d}-r", .{ pid, gpid }) catch return forkFailed(v, ch, sc, child_off, flags, exchange);
    const regs_path = std.fmt.bufPrintZ(&regs_buf, "/tmp/lc-fork-{d}-{d}-s", .{ pid, gpid }) catch return forkFailed(v, ch, sc, child_off, flags, exchange);

    // 1. Snapshot the used RAM (reading v.ram, coherent with guest writes),
    // MADV_WIPEONFORK ranges fresh; the mappings the child keeps leave
    // MADV_DONTFORK ranges out (dup_mmap).
    const vt = gpa.create(vmflags.Table) catch return forkFailed(v, ch, sc, child_off, flags, exchange);
    defer gpa.destroy(vt);
    g_maps_lock.lock();
    vt.* = vmflags.t;
    g_maps_lock.unlock();
    const all = mapsSnapshot();
    defer gpa.free(all);
    const maps = forkMaps(all, vt) orelse return forkFailed(v, ch, sc, child_off, flags, exchange);
    defer gpa.free(maps);
    const cfd = open(vram_path.ptr, O_RDWR_V | O_CREAT_V | O_TRUNC_V, @as(c_int, 0o600));
    if (cfd < 0) return forkFailed(v, ch, sc, child_off, flags, exchange);
    var copied = ftruncate(cfd, @intCast(v.ram_len)) == 0 and
        copyRam(v, cfd, g_brk_start, g_brk_cur) and
        copyRam(v, cfd, L3_BASE, EXT_BASE);
    for (maps) |e| copied = copied and copyMapped(v, cfd, e.lo, e.hi);
    for (vt.r[0..@intCast(vt.n)]) |r| {
        if (r.f & vmflags.WIPE != 0) copied = copied and zeroRam(cfd, r.lo, r.hi);
    }
    _ = close(cfd);
    if (!copied) return forkFailed(v, ch, sc, child_off, flags, exchange);

    // 2. Save the parent's registers.
    var regs: ForkRegs = undefined;
    saveForkRegs(v, sc, &regs);
    const rfd = open(regs_path.ptr, O_RDWR_V | O_CREAT_V | O_TRUNC_V, @as(c_int, 0o600));
    if (rfd < 0) return forkFailed(v, ch, sc, child_off, flags, exchange);
    _ = write(rfd, @ptrCast(&regs), @sizeOf(ForkRegs));
    // and the mappings, for the child's /proc/self/maps.
    const count: u64 = maps.len;
    var ok = pwriteAll(rfd, @ptrCast(&count), 8, @sizeOf(ForkRegs)) and
        pwriteAll(rfd, @ptrCast(maps.ptr), maps.len * @sizeOf(MapEnt), @sizeOf(ForkRegs) + 8);
    // and the files it inherits on the same fds, and its lazy mappings.
    var off: i64 = @intCast(@sizeOf(ForkRegs) + 8 + maps.len * @sizeOf(MapEnt));
    var files = std.ArrayList(fdlink.ForkEnt).init(gpa);
    defer files.deinit();
    const listed = fdlink.forkList(&files);
    const nf: u64 = files.items.len;
    ok = ok and listed and pwriteAll(rfd, @ptrCast(&nf), 8, off) and
        pwriteAll(rfd, @ptrCast(files.items.ptr), files.items.len * @sizeOf(fdlink.ForkEnt), off + 8);
    fdlink.forkListEnd();
    off += @intCast(8 + files.items.len * @sizeOf(fdlink.ForkEnt));
    ok = ok and lazyList(rfd, &off) and shmList(rfd, off) and
        pwriteAll(rfd, @ptrCast(vt), @sizeOf(vmflags.Table), off + @sizeOf(shmvma.Table));
    _ = close(rfd);
    if (!ok) return forkFailed(v, ch, sc, child_off, flags, exchange);

    // 3. posix_spawn a fresh stub (new task -> HVF works) for the child.
    var self_buf: [1024]u8 = undefined;
    var self_size: u32 = self_buf.len;
    if (_NSGetExecutablePath(&self_buf, &self_size) != 0) return forkFailed(v, ch, sc, child_off, flags, exchange);
    var mk_buf: [160]u8 = undefined;
    const marker = std.fmt.bufPrintZ(&mk_buf, "lc-fork@{x}@{x}@{x}@{x}@{x}", .{ child_off, flags, tls, ctid, gpid }) catch return forkFailed(v, ch, sc, child_off, flags, exchange);
    const self_z: [*:0]const u8 = @ptrCast(&self_buf);
    var argv = [_]?[*:0]const u8{ marker.ptr, g_chan_path, vram_path.ptr, regs_path.ptr, null };
    // The child starts with kicks (SIGUSR1) blocked, as it inherits this
    // thread's mask: one sent before it installs its handler would end it.
    var kick: u32 = 1 << (30 - 1);
    var old_mask: u32 = 0;
    _ = pthread_sigmask(SIG_BLOCK, &kick, &old_mask);
    // The child's own pairing with the supervisor, sent ahead (OP_LINK),
    // is its fd 3.
    var fa: ?*anyopaque = null;
    const link = fdlink.link;
    fdlink.link = -1;
    if (link >= 0 and (posix_spawn_file_actions_init(&fa) != 0 or
        posix_spawn_file_actions_adddup2(&fa, link, 3) != 0 or
        posix_spawn_file_actions_addclose(&fa, link) != 0))
    {
        _ = close(link);
        _ = pthread_sigmask(SIG_SETMASK, &old_mask, null);
        return forkFailed(v, ch, sc, child_off, flags, exchange);
    }
    var cpid: c_int = 0;
    const spawned = posix_spawn(&cpid, self_z, if (link >= 0) @ptrCast(&fa) else null, null, @ptrCast(&argv), environ);
    if (link >= 0) {
        _ = posix_spawn_file_actions_destroy(&fa);
        _ = close(link);
    }
    _ = pthread_sigmask(SIG_SETMASK, &old_mask, null);
    if (spawned != 0) return forkFailed(v, ch, sc, child_off, flags, exchange);

    // 4. Report the child's pid; hold for vfork.
    const cc: *chan.Chan = @ptrCast(@alignCast(g_chan_base + @as(usize, @intCast(child_off))));
    @atomicStore(u64, &cc.rip, @intCast(cpid), .release);
    const r = reportForked(v, ch, sc, @intCast(cpid), exchange);
    if (flags & CLONE_VFORK != 0) return vforkWait(v, ch, sc, exchange);
    return r;
}
