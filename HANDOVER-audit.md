# Design audit (wf/vfs-kind-dev)

Base: wf/vfs-complete 33fa770 plus the device commits on wf/vfs-kind-dev.
Scope: non-test `internal/sandbox/*.go`. Greps: `\bd\.f\b`, `hostFd(`,
`os.Open/OpenFile/Stat/Lstat/ReadFile/CreateTemp/MkdirTemp`, `unix.Open*`,
`unix.Fstat*/Fchmod*/Fchown*/Futime*/Ftruncate`, `windows.CreateFile`,
`hostfs.FileStat/StatOf/FstatOf`, type assertions or switches on concrete
backends (`hostfs.`, `memfs.`, `tmpfs.`, overlay types).

Result: no type switch on a concrete backend remains. No handler opens a host
device any more (the memory devices are `devOps`, terminals are the guest's
own ptys). The remaining hits fall in the classes below. Class L is NOT an
exception: it is the legacy tail of each handler (`d.ops == nil`) that the
phase B kinds still on host descriptors run through, and it goes away kind by
kind (HANDOVER-fileops.md, "Phase B, per kind").

| Class | Where (file: count of `d.f` / other hits) | Verdict |
|---|---|---|
| K sockets (a kind's own implementation) | net_unix.go 13, vlo_unix.go 13 (+11 hostFd), lx_vnet.go 7 (+10 hostFd), seqpacket_unix.go 2, msg_unix.go 2 (+Fstat 207/625 on SCM_RIGHTS fds), sockopt_unix.go 2, sockio_windows.go 2, vmcast_unix.go, net_windows.go 312 CreateFile | inside the socket kind; host sockets are the WithNet exception, AF_UNIX binds are BindSocket/ReachSocket (unixpath_linux.go Openat2, unixpath_darwin.go Lstat/Remove, net_unix.go 91/102/171 private bind dir) |
| K terminals | tty_unix.go 3 hostFd, termios_unix.go 2, console_unix.go 5 hostFd, console_windows.go 74 CreateFile, stdio_linux.go 25 StatOf | inside the pty / console kind (laboon-owned ptys; the caller's host terminal only under WithHostTerminal) |
| K eventfd/timerfd/signalfd/epoll/pipes | eventfd_unix.go 2, pipe_darwin.go 3 hostFd, epoll_darwin.go 1, fdpoll_unix.go 4 (+Fstat 55), fdpoll_linux.go, poll_darwin.go, host_*.go (readNonblock, hostPipe), stdinfeed_unix.go | the readiness pipes and host pipes of kinds not yet on ops: moves into kind-event / kind-io; the poller's Fstat goes once every kind polls through ops.poll (decision 2a) |
| M Mapper / bridge objects | mmap_linux.go 2 (+Ftruncate 652/750 memfd bridge, Fstat 846/978, 718 readonly reopen of the shared backing), mem_darwin.go 4 (+CreateTemp 234/278), mem_windows.go 2 (+GetFileInformationByHandle 212, CreateTemp 284), shm_linux.go, sharedback.go 309, lx_sysvipc.go 313, mem_linux.go 296 | exception: objects mapped into the stub (shared backings, SysV shm, the darwin materialized copy) and the Mapper callback's fd |
| C stub channel / hop / loader | run_linux.go 68 Ftruncate (channel), run_darwin.go (channel file, Seatbelt profile, exec image copies 1113/1170/1180), exec_darwin.go 171/178 (the private host copy fexecHost made), lx_elf.go 36/41/205 (rewrite-site analysis of the loader's image copy), load_linux.go 86/116, fork_darwin.go, pool_darwin.go 181, stubproc_windows.go 82-100, imgcache_windows.go, imgstore.go, codereg_darwin.go 179, fault_*.go hostFd, signal_unix.go, host_linux.go | exception: stub channel, hop descriptors, loader images, image cache |
| H host information (no guest object) | hostinfo_linux.go (host /proc/stat, meminfo, loadavg, per-pid stat/status/schedstat of the run's own stub processes), mem_linux.go 363/456/486, vma_linux.go 423, smaps_linux.go, mmap_linux.go 387/391 (stub's maps/pagemap), ptracemem_linux.go 33 (stub /proc/pid/mem), exec_linux.go 188 auxv, linuxcommon.go 83 | supervisor reading its own host process state, never a guest path |
| T run temp dirs | tmp.go 33, lx_fs.go 228 (upper dir), lx_mount.go 369, lx_procfs.go 846-854 (the run's empty directory behind a synthetic directory description), lx_fs.go 426 | supervisor-owned scratch under the run's temp dir |
| S stdio | stdio_unix.go 77, stdio_windows.go 54/131 (the null device / pipes the run gives the stub as its stdio), stdio_unix.go 188, stdiofd_unix.go 2 hostFd, lx_procfs.go reopen of stub stdio (dupMode / reopenMode of the caller's own handle) | exception: the stub's stdio handles (stub channel class) and the caller's stdio objects |
| O O_PATH pins | opath_linux.go 21/62/117 (procfd reopen of the pin), lx_exec.go 281 | inside the O_PATH kind; becomes its own ops type (phase B) |
| B bpf prog | lx_bpf.go 46 opens host /dev/null as the prog fd's placeholder | open: give the bpf prog an ops type with no host fd (anon inode) |
| L legacy handler tails | lx_fs.go 18, lx_fsio.go 14, regfile.go 7, hostfile.go 7 (+FileStat 144), lx_procfs.go 7 (fileInfo 478, reopen 705, fdTarget 1172/1259), lx_fsx.go 5, lx_fslock.go 1 (memfd lock key), lx_procgen.go 3 (fdinfo), lx_fdref.go 2 (release), lx_exec.go, fileops.go 2 (regOps setFlags fallback), run_darwin.go 134/137, mem_darwin.go 194, run_windows.go 479/483, lx_overlay.go 106, lx_fs.go 2375 | not exceptions: the `ops == nil` paths for kinds still holding a host fd (pipes, sockets, event kinds, memfd/O_TMPFILE anonDesc, O_PATH, stub stdio). Each disappears when its kind gets an ops type |

Counts after this branch (non-test internal/sandbox): `d.f` 150, `hostFd(` 86,
host device opens 0 (was 4: /dev/null, /dev/tty, /dev/urandom, hostDevOpen).

Open from the audit:
1. bpf prog placeholder (class B).
2. memfd / O_TMPFILE still `f`+`hf` (HANDOVER-fileops.md item 1).
3. Class L shrinks only as phase B kinds land; the legacyOps boundary
   (`ops == nil`) stays until the last kind moves.
