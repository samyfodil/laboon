# Final integration (wf/vfs-complete)

## Done

- Merged with --no-ff onto 33fa770: wf/vfs-kind-io (95760d0, clean),
  wf/vfs-kind-event (a4d5abf, conflict in lx_fs.go writeFile: both sides
  dropped their kind's legacy branch, all dropped), wf/vfs-kind-dev (82ce31d,
  conflicts in lx_fs.go plainHost (dropped `d.full`, devOps serves /dev/full)
  and lx_fslock.go: lockKey/flock/fcntlLock accept `d.held() || d.ops != nil`;
  lockKey keys a supervisor device by its guest node first, then any other
  ops kind by the inode its ops.stat reports (the shared anon inode)).
- legacyOps (`ops == nil`) kept: procfs/sysfs `d.mem`, tty/pty, memfd and
  O_TMPFILE, O_PATH, stub stdio and the bpf prog still have no ops type.
- go build ./... and go vet for six GOOS/GOARCH (./... ./cmd/laboon/...) after
  each merge: clean except the existing mem_windows.go unsafe.Pointer warning.
- Guests restaged at 82ce31d: scratchpad/g3x64 (complete), scratchpad/g3a64
  (musl+go at 82ce31d; glibc = g2a64 plus the six changed glibc guests from
  the arm64 VM; memdev is a zig musl static-PIE build until the VM's glibc
  build in ~/wfv-final/gb finishes: then rsync -rlc it over g3a64 and write
  STAGED.glibc).

## Gates

- linux/amd64: go test ./... ./cmd/laboon/... rc=0, sandbox 79.5 s
  (scratchpad/final-linux-all.log). Container sweep 14/14, work 14/14,
  load 5/5 (scratchpad/fin/sweep.log).
- darwin/arm64: 303 pass, 3 fail; darwin/amd64 (Rosetta, x64 guests):
  301 pass, 3 fail. Both: TestMmapLazyPrivate, TestMmapLazySigbus,
  TestMmapLazyFork, deterministic when rerun alone.
- windows/arm64: 273 pass, 3 fail (the same three TestMmapLazy*).
- windows/amd64: 277 pass; the same three TestMmapLazy* plus TestSysVIPC
  ("SEM_UNDO reverted at exit") in the full run; TestSysVIPC alone 5/5 pass.
- linux/arm64 (TCG VM, go test ./... ./cmd/laboon/...): still running at
  handover, log ~/wfv-final/la64-all.log on the VM (a64ssh.sh).
- Logs: scratchpad/fin/{da64,dx64,wa64,wx64}.log.

## Open failures

1. TestMmapLazy{Private,Sigbus,Fork} fail on darwin (both arches) and Windows:
   the tests came with wf/vfs-pager, whose darwin/Windows port is not done
   (HANDOVER-pager.md steps 1-2: the eager sharedBacking copies a private
   mapping at mmap time, gives no SIGBUS past EOF, and a fork child's shared
   store is not seen). Not merge breakage; needs the pager port.
   RESOLVED on wf/vfs4-pager (607ca7d): all TestMmapLazy* pass on darwin
   (both arches), windows (both arches), linux/arm64 and linux/amd64.
2. windows/amd64 TestSysVIPC SEM_UNDO-at-exit (flake, full run only): a race present on main
   8d8c784 too. proc_windows.go reaps a child with fs.childDone (the
   parent's wait returns) before child.mp.undoSems applies its SEM_UNDO
   adjustments; Linux runs exit_sem in do_exit before exit_notify. Fix: settle
   detachAll/undoSems before childDone, add a deterministic test.

## Next steps

- Finish the arm64 glibc restage, rerun the remaining suites, the sweeps on
  other platforms if the Docker Hub budget allows.
- Remote dirs left: staged guests only (mac:~/wfv-final/{ga64,gx64},
  C:\Users\samy\wfv-final\g on both Windows VMs); arm64 VM ~/wfv-final still
  holds the running linux/arm64 suite (src, gb, logs): remove src when done.
