# wf/vfs4-kinds adversarial review (4th run)

Reviewed wf/vfs-complete...wf/vfs4-kinds, round 8 (b0d3d98..ffed09b) in
depth, and checked the done criteria myself. HANDOVER-kinds.md still holds
the track state and the next steps.

## Fixed (each with a regression test written first)

- b4ed569 epoll: the loop/depth check and the add it allowed were two steps.
  Two threads adding each of two epolls to the other deadlocked the
  supervisor: each held its own ep.mu and polled the other (children). Before
  the change of locking, the add could also close a loop. The check and the
  insert now run under `epNestMu` (eventops.go), as Linux's epnested_mutex.
  Test: kinds.c `nestLoopRace()` (pthreads, 3000 rounds). It passed natively
  (unshare -Ur), and before the fix it hung TestKinds on linux/amd64.
- 0dc048d xattr: the E2BIG check for a value over 64 KiB was in the
  linux/windows entry (`noXattrCall`) only. On darwin, pipes, sockets and
  anonymous inodes answered EPERM or EOPNOTSUPP. The check now lives in
  `noXattr`. Test: kinds.c `xattrs()` E2BIG and flags EINVAL. It passed
  natively and failed on darwin/arm64 before the fix.

## Criteria (checked at 0dc048d)

1. ops == nil: `opsFor` (fileops.go:202) runs at both table install points
   (lx_fs.go:819 add, :831 installAt) and for the /proc reopen of an unheld
   object (lx_procfs.go:632). It panics for an open file of no kind. Dup and
   fork copy descriptions that are already installed. The one exception is
   O_PATH, which keeps nil ops on this branch. wf/vfs4-handles gives it
   `opathOps` (opathops.go), so after the merge every remaining
   `d.ops == nil` check becomes an O_PATH check.
2. The grep `\bd\.f\b|hostFd\(` over non-test internal/sandbox gives the
   same files that HANDOVER-kinds.md classifies. A wider grep found these
   other hits, all in the loader, the shared backings, the pager and Windows
   exec images (AGENTS.md exceptions):
   - `x.f`: load_linux.go, lx_execsrc.go, sharedback.go, pager.go,
     mem_*.go, run_windows.go, proc_windows.go
   - raw `unix.*` fd calls in lx_*.go: only lx_vnet.go and lx_portpub.go,
     which serve WithNet
3. epoll.go and fdpoll.go read no kind field except `d.ep`, and only for
   epoll's own nesting and EPOLLEXCLUSIVE checks.
4. Gates at 0dc048d:
   - linux/amd64: the full ./internal/sandbox suite passes (75.9 s).
   - go vet passes on all six targets, and gofmt is clean.
   - darwin/arm64: the targeted set has 63 PASS and 0 FAIL.
   - windows/amd64 and windows/arm64: the targeted run.ps1 set has 57 PASS
     and 0 FAIL on each VM (scratchpad/rv/wx2.out, wa2.out).

Scripts are in scratchpad/rv (copies of r8 pointed at this worktree and at
the wfv4-kinds-rev directories). The Mac directory ~/wfv4-kinds-rev is
removed.

## Reviewed, no defect found

- splice from and into pipes (lx_fsio.go spliceOnce): the O_NONBLOCK rule
  matches do_splice; pipe-to-pipe gives EPIPE even at the input's end of
  file, as splice_pipe_to_pipe does (ipipe_prep, then opipe_prep).
- closeHost: every kind that holds d.f closes it on release (hostStream,
  special, device, shm, pipe, sock, dir).
- inotify fdinfo: the ino and dev come from the resolved path without
  following the last component (Resolve followLast=false), so
  IN_DONT_FOLLOW watches the link itself.
- Lock order of nested epolls (send, poll and epollCtl polling a child
  while holding the parent's mu) always goes parent then child. Since the
  fix, no loop can form, so no cycle of mutexes can either.
