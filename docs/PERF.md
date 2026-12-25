# Performance

We rewrite only syscall instructions; all other guest code runs at full native
speed (no DBT, no instrumentation). So slowdown is a function of syscall
density plus a fixed per-process startup, not a flat multiplier.

## Measured (Linux build, real workloads)

| workload                              | native  | sandbox | slowdown |
|---------------------------------------|---------|---------|----------|
| CPU-bound (0.64s compute loop)        | 0.637 s | 0.644 s | 1.01x    |
| mixed, typical                        | --      | --      | ~1.2-2x  |
| I/O-bound (64 MB via 4 KB reads + sum)| 0.032 s | 0.146 s | 4.6x     |
| syscall storm (2M getppid)            | 0.178 s | 0.627 s | 3.5x     |
| startup (noop static process)         | --      | 18 ms   | fixed    |

Per-syscall overhead: ~224 ns for a trivial emulated syscall (getppid), ~6 us
for a 4 KB file read (channel + cross-process data copy), and ~native for hot
stdio (served in the stub on the held fd, no round trip).

## Rule of thumb

slowdown ~= 1 + (18 ms startup + syscalls x per-syscall-overhead) / native_time

- CPU-heavy / long-running: ~1.0-1.2x (CPU native, startup amortized).
- Mixed average process: ~1.2-2x.
- I/O-heavy (small reads/writes): ~2-5x (each syscall copies data across the
  process boundary; in-stub fast paths cut this).
- Short-lived (<10 ms): dominated by the ~18 ms startup.
- Pathological syscall storm: ~3.5x ceiling.

This is the same overhead class as gVisor (syscall-interception sandbox):
near-native CPU, ~2x syscall-heavy, higher on I/O.

## macOS

The macOS port is the same overhead class: the shared-memory channel spin
round-trip measures ~90 ns on an M4 (vs a ~90 ns native getppid), the
Mach-exception path (~5.5 us) is a rare backstop not the hot path, and hot I/O
stays in the stub. See macos/README.md for the primitive measurements.

## vs Docker Desktop (macOS)

On macOS (and Windows) Docker runs containers inside a Linux VM; laboon uses no
VM -- the guest runs on the host CPU and the supervisor serves its syscalls in
the host process. Measured on an Apple M4 (macOS 26.5), warm (Docker Desktop's
VM already running, images pre-pulled), median end-to-end wall-clock:

| warm workload                          | Docker Desktop | laboon | speedup |
|----------------------------------------|----------------|--------|---------|
| start a container (`alpine` `echo hi`) | 187 ms         | 12 ms  | 15x     |
| start a Node process (`node -e 0`)     | 200 ms         | 129 ms | 1.5x    |
| CPU loop (`node`, 1e8 adds)            | 559 ms         | 525 ms | ~1x     |

Startup is the win: laboon has no VM to cross and no container to
create/start/remove, so per-task isolation is near-instant -- what an agent
spinning up many short tasks needs. CPU-bound work ties, because Docker
Desktop's VM also runs ARM code near-native on Apple Silicon. The numbers are
macOS; Docker Desktop on Windows is the same VM-based architecture (not yet
measured here). Method: `docker run --rm <img> <cmd>` vs `laboon -image <img>
<cmd>`, 15 iterations each (6 for the CPU loop), median.

## vs Linux sandboxes (real builds)

Agent sandboxes mostly run builds and test suites -- stat/open/mmap-heavy, not
CPU-bound. The fair comparison is against another *syscall-interception*
sandbox, not namespace-only runtimes: runc, crun and bubblewrap set up
namespaces once and then the host kernel runs every guest syscall directly, so
they sit at native throughput and measure nothing about interception cost. The
real peer is **gVisor** (Google's `runsc`), which, like laboon, interposes on
every guest syscall. We also evaluated **microsoft/litebox**, the other
syscall-*rewriting* sandbox, but v0.1.0 cannot run these toolchains yet: its tar
loader rejects standard rootfs archives, and it aborts on unimplemented calls
such as `madvise(MADV_NOHUGEPAGE)` from the Go runtime. It runs only
purpose-built static microbenchmarks, so it is not in the table.

Each build is offline -- dependencies baked into the image, network out of the
measurement -- and the same image runs under every runtime. Measured on an idle
24-core x86-64 host (Linux 6.8), median of 3 warm runs after one warm-up:

| warm build (median wall)             | native | gVisor | Docker Sandboxes | laboon | laboon/native | laboon/gVisor |
|--------------------------------------|--------|--------|------------------|--------|---------------|---------------|
| C, `make -j24` (zstd 1.5.6)          | 10.5 s | 29.1 s | 12.2 s           | 21.5 s | 2.1x          | 0.74x         |
| Rust, `cargo build --release`        | 11.4 s | 31.0 s | 14.2 s           | 27.2 s | 2.4x          | 0.88x         |
| Go, `go build -a std`                |  3.8 s |  6.7 s |  6.5 s           |  6.0 s | 1.6x          | 0.89x         |
| Node, `npm ci` (87 packages)         | 0.66 s | 1.31 s |  2.9 s           | 1.69 s | 2.6x          | 1.29x         |
| Python, `pip install psutil` (C ext) | 0.38 s | 0.50 s |  4.1 s           | 3.68 s | 9.7x          | 7.4x          |

The `gVisor` column is its default ptrace-based (`systrap`) platform; its KVM
platform is faster on the long compiles and slower on the short workloads and
does not change laboon's standing.

**Docker Sandboxes** (`sbx`) is a different kind of sandbox: a microVM with a
real guest kernel, so it does not intercept syscalls at all -- the guest's calls
run natively in its own kernel. Its column is the mirror image of laboon's. On
the long compiles the build runs at near-native speed and it beats both gVisor
and laboon outright (C 12.2 s, Rust 14.2 s), paying only a fixed ~2-3 s
microVM-boot tax per task. But that same fixed tax dominates the short
workloads: it is the *slowest* of the four on `npm ci` (2.9 s) and on pip
(4.1 s) -- slower there than laboon, whose near-zero startup costs less than a VM
boot even on laboon's weakest workload. The two trade places exactly where their
architectures differ: a real kernel wins raw build throughput, no VM wins
per-task startup.

Read the right-hand column: **against its real peer, laboon beats gVisor on the
three long compiles** -- C, Rust and Go -- is within ~1.3x on npm, and trails
only on pip. laboon's cost tracks the syscall *mix*, not a flat multiplier:

| build                | guest syscalls | dominated by                               |
|----------------------|----------------|--------------------------------------------|
| C `make -j24`        | 3.33 M         | mmap + munmap (gcc/ld), 94% of all calls   |
| Rust `cargo build`   | 2.27 M         | futex 1.32 M, then mmap / munmap / lseek   |
| Go `build -a std`    | 0.61 M         | nanosleep / fcntl / futex (Go runtime)     |
| Node `npm ci`        | 0.03 M         | futex / statx / mmap / unlinkat            |
| pip psutil           | 0.10 M         | readlinkat / newfstatat / openat (imports) |

That mix explains the table. Calls laboon serves in the stub with no supervisor
round-trip -- `futex`, `nanosleep` -- barely move the needle even in the
millions: cargo issues 1.3 M futexes and still beats gVisor. `mmap`/`munmap`
(3.1 M of them in the C compile) laboon already serves about as fast as gVisor.
The outlier is **path resolution** -- `readlinkat`, `newfstatat`, `openat`,
`statx` -- each resolving through the vfs Namespace in the supervisor; pip is
short (<1 s) and almost entirely these, with nothing to amortize the per-call
cost against.

### Memory footprint

Wall-clock is only half the cost of packing sandboxes onto a box; the other half
is RAM. Peak resident memory to run each build (median of 3), measured per
runtime as cgroup-v2 `memory.peak` over the whole process tree for native, gVisor
and laboon, and as the microVM shim's peak RSS (`VmHWM`) for Docker Sandboxes,
whose guest runs in a separate VMM process:

| build (peak RAM)     | native  | gVisor  | laboon   | Docker Sandboxes |
|----------------------|---------|---------|----------|------------------|
| C `make -j24`        | 936 MiB | 972 MiB |  964 MiB | 1910 MiB         |
| Rust `cargo build`   | 780 MiB | 907 MiB | 1814 MiB | 2595 MiB         |
| Go `build -a std`    | 863 MiB | 926 MiB |  982 MiB | 2010 MiB         |
| Node `npm ci`        | 103 MiB | 125 MiB |  138 MiB | 1202 MiB         |
| Python `pip psutil`  |  42 MiB |  66 MiB |  141 MiB | 1204 MiB         |

The split is architectural. gVisor and laboon share the host kernel, so each adds
only a sandbox supervisor on top of the build's own memory: gVisor's sentry is
the leanest (tens of MiB over native), and laboon is close on most builds -- its
Go supervisor sets a ~140 MiB floor (visible on the tiny pip and npm rows) and it
runs heavier on the mmap-churning Rust build (~2x native). Docker Sandboxes runs
a real guest kernel in a microVM, so it pays a ~1.2 GiB floor on *every* sandbox
-- it needs more RAM for a trivial pip install (1.2 GiB) than laboon does for the
whole Rust compile. For an agent packing many small, isolated sandboxes onto one
host that floor is the binding limit: ~100 microVMs fill a 128 GiB box, where
laboon's pip footprint leaves room for several hundred.

### Cutting path-resolution overhead

Path resolution was the class with the most headroom, so we attacked it inside
the supervisor, leaving the data-plane split intact: every guest syscall still
round-trips and the vfs Namespace stays the single filesystem chokepoint.

- **Prefix-resume cache.** Distinct leaves under a shared directory prefix --
  every interpreter `import` walks the same `site-packages` path -- had each
  re-walked that prefix component by component against the backing filesystem.
  The Namespace now resumes a resolution from the longest already-resolved
  ancestor, validated by the existing per-directory generation stamps: 8x fewer
  overlay layer-lookups per resolve in a 300-sibling micro-test.
- **ELF-analysis memo.** The rewriter re-parsed a runtime-mapped library's
  symbol tables on every mapping, even when the on-disk site plan already hit.
  Memoizing that analysis by file identity cut total supervisor allocations
  ~24% -- the symbol-parsing subtree alone from ~25% of allocations to ~3% --
  relieving GC pressure a short build otherwise pays in full.
- **Overlay marker-probe cache.** Resolving through a merged overlay directory
  probes the upper layer for a per-child whiteout and a per-directory opaque
  marker; on a pip build those two `lstat`s dominated. Caching each probe per
  directory generation cut pip's host `newfstatat` ~72% (104k -> 29k) and total
  host filesystem syscalls ~51%, a ~5% pip wall-clock improvement.

Together these cut pip's supervisor-side filesystem traffic roughly in half. pip
stays several times gVisor, though, and the residual is structural: the psutil C
extension's own `cc1` compile is irreducible guest CPU, and the rest is the
per-syscall round-trip the design requires -- which a sub-second,
import-and-compile-heavy workload has almost nothing to amortize against.
CPU-bound or long-running work, where the time is computation not syscalls,
stays near native (the CPU-loop row above).

laboon's standing win is elsewhere: per-task *startup* with no VM or container
lifecycle to cross (see the Docker Desktop table) -- the profile an agent
spinning up many short, isolated tasks wants.

Method: one image per workload, dependencies pre-baked (offline build); `native`
= chroot into the image, gVisor via `runsc run` on an OCI bundle, laboon via
`laboon -image`, Docker Sandboxes via `sbx run` on the same image loaded as a
sandbox template (`sbx template load`); identical `/bin/sh -c` command and
environment across runtimes; one fresh instance per run, so each runtime's own
startup is included (sbx's microVM boot as much as `runsc run` and `laboon
-image`); 1 warm-up + 3 measured runs, median, on an otherwise idle host. laboon
ran unprivileged and the others as root; build wall-time is privilege-independent.
sbx's shell agent requires `bash`, which the Go, Node and Rust images (bare
`*-alpine`) lack, so those three ran a variant with `bash` added -- same
toolchain, same build command; laboon and gVisor ran the images as-is. Peak
memory is cgroup-v2 `memory.peak` over the process tree for native, gVisor and
laboon (gVisor with `--ignore-cgroups` so its sentry and gofer are accounted),
and the `docker-docklet` VMM's peak RSS for Docker Sandboxes.
The build matrix was taken before the path-resolution work above; the
syscall-count and wall-clock deltas for that work are measured separately as
noted. Numbers are warm (images and page cache populated); cold first-run cost
is dominated by image unpack, for which the startup figures above apply.

## Levers

In-stub fast paths for more syscalls (not just stdio), request batching, spin
tuning, and cutting startup (mostly the one-time rewrite of static libc, which
the on-disk plan cache already amortizes across runs).
