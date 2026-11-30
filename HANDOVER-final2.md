# Final integration, round 2 (wf/vfs-complete)

Round 1 (HANDOVER-final1.md, now deleted) merged the four tracks and left
two Windows failures. This round fixed them, ran the whole corpus on six
platforms and the container sweeps, and reran the design audit.

## Done

- d16ef93, hostfs: Windows reaches a held directory by its file id.
  - `idRooted` (filesystems/hostfs/idrel.go) is a HostFS that takes an
    identity path. A WinFS identity path is `<root>\|<hex file id>\<rel>`.
    `|` is a character no host name holds, and guest names escape it.
    `WinFS.at` sees the mark and `atID` opens the directory with
    OpenFileById for that one call, on the volume of the layer anchor.
    The walk below it is the usual NtCreateFile with OBJ_DONT_REPARSE.
    The call refuses a directory that is delete-pending.
  - A path-bound HostNode reaches its object by identity when it is a
    held directory (`relOf`), or when it was found below one (`via`,
    which children inherit). Its path `p` is kept as the name hint.
    Lookup, Create, Link, Remove, Rename, ReadDir, StatFS, Stat, SetAttr,
    Readlink, Open, BindSocket and ReachSocket use it. `npath`/`cpath`
    build the host path. ReachSocket gives Winsock the socket's current
    DOS path (`dosPath`).
  - A Windows directory description (`dirHandle` -> `HostNode.Open`) is
    an `idDir`. It keeps no host handle; each Stat, SetAttr or StatFS
    reopens the directory by id, or, once laboon removed it, uses the
    pin its hold took.
  - Probe change: testdata/cwdident.c `outside-fd` now covers directory
    descriptions only. Its O_PATH and read-description checks moved to
    the new mode `outside-file`, run by TestFileFollowsOutsideRename in
    internal/sandbox/cwdident_unix_test.go (darwin, linux). NTFS refuses
    to rename a directory above any open file or directory, whatever its
    share mode, even with POSIX rename semantics. I checked this on the
    x64 VM with MoveFileEx and with FileRenameInformationEx
    POSIX|REPLACE. So that host rename cannot happen on Windows, for any
    program.
  - Checked natively on Linux: cwdident outside, outside-fd and
    outside-file, 0 fails each.
- 02d0a04, hostfs: a held Windows directory that another program destroyed
  stats as unlinked. TestRootRemovedOutside failed on windows/arm64 with
  EINVAL after d16ef93: OpenFileById of an id that is gone returns
  ERROR_INVALID_PARAMETER.
  - `atID` now maps that error to ENOENT.
  - `heldPins.seen` records a held directory's attributes on each Stat.
    `HostNode.Hold` stats once at hold time to record them.
  - `heldPins.lost` answers those attributes with nlink 0. HostNode.Stat
    and idDir.Stat use it.
- fda5da8, overlayfs: `deepCopyUp` stops at a directory that is in no
  layer below the top (`topOnly`). A lookup searches only the layers its
  directory is in, so nothing below such a directory can be in a lower
  layer. Before this, every rename of a directory listed its whole
  subtree, so renaming a directory in a loop was quadratic.
  TestCwdSwapRace on windows/arm64 went from 47 s to 38 s.
- b0b65f7, rewrite: the x86 classifier marks OUTS, MOVS, CMPS, LODS and
  XLAT under %fs as %fs-relative (their memory operand is implicit, with
  no ModRM). In 64-bit mode a cs, ss, ds or es override no longer cancels
  an earlier %fs. TestX86DecodeMatchesDisasm failed on linux/arm64: the
  VM's toolchain built an amd64 program holding `64 ac` (fs lodsb).
  TestX86FsImplicit checks every one-byte opcode under %fs against
  x86asm.
- c5244b1, namespace: a walk that read a directory's version while a change
  to it was under way is not cached.
  - Before, a change bumped the version before and after the host change.
    Walks on both sides of the host change read the middle version.
    heldFast then took two of them as passing through the same directory,
    so a walk from a held directory could answer with the object at its
    old path.
  - TestCwdSwapRace (new on this branch) failed about one run in four
    under load: 9/32 runs on linux/amd64, 5/32 on darwin/arm64. The 5/32
    darwin result was also at 02d0a04, so it was not caused by fda5da8.
  - The overlay and OwnedDir now report `core.ChangingGen` while a change
    is under way, and `walkState.lookIn` marks such a walk uncacheable.
  - After the fix: 32/32 runs pass on linux/amd64 and 32/32 on
    darwin/arm64.
  - New tests: TestDirGenWhileChanging (overlayfs) and
    TestResolveCacheSkipsChanging (namespace). Both fail without the fix.
- HANDOVER-handles.md steps 1-2 and HANDOVER-handles-rev.md items 1-2 are
  marked DONE.

## Gates

Logs are in scratchpad/f2: linux-all3.log, sw3-*.log, la64-all.log. The
remote run dirs were removed at cleanup, so the results are copied here.

At c5244b1 (HEAD before this file):
- linux/amd64: `go test ./... ./cmd/laboon/...` passes (16 packages).
  Sweeps: container 14/14, work 14/14, load 5/5.
- linux/arm64 (VM, TCG): `go test ./... ./cmd/laboon/...` passes
  (internal/sandbox 6837 s).
- darwin/arm64: core, hostfs, overlayfs, namespace and sandbox pass
  (sandbox 340 PASS, 0 FAIL). TestCwdSwapRace passes 32/32 in 4 parallel
  runs. The 9-image sweep subset passes 9/9.
- darwin/amd64 (Rosetta): the same five packages pass (sandbox 337 PASS).
- windows/arm64: the same five packages pass, with TestCwdSwapRace and
  TestHandleCountStable each run alone.
- windows/amd64: the same five packages and internal/rewrite pass (sandbox
  309 PASS, 0 FAIL; TestCwdSwapRace 797 s and TestHandleCountStable 2936 s,
  each run alone).
  - Sweeps: container 14/14, load 5/5, work 13/14.
  - The work-sweep miss was dotnet's image pull. MCR reset the HTTP/2
    stream ("stream error ... CANCEL; received from peer") twice on fresh
    pulls.
  - main's laboon.exe (8d8c784) then finished the pull into the same
    cache, and HEAD then ran `dotnet --version` (8.0.428). oci is
    unchanged against main, so this is the VM's network path.

At b0b65f7, internal/rewrite also passes on all six targets.

Every package not in the five above is unchanged since fda5da8. At
fda5da8:
- darwin/arm64 and darwin/amd64 passed all 16 packages.
- windows/arm64 passed all 16.
- windows/amd64 passed all 16, except that TestHandleCountStable was
  stopped for the HEAD run.

Vet is clean on all six targets at every commit.

## Windows x64 timing

The x64 VM's host (homelab .11) runs at load 14-15 on 4 cores, and Defender
scans every file created. TestHandleCountStable alone takes about 50
minutes there, and TestCwdSwapRace 10-13. Together they exceed the suite's
70-minute timeout. wallx.ps1 therefore runs the sandbox binary three times:
once with -test.skip for those two tests, then each of them alone, with 90
minutes. Every test still runs.

## Open failures

None. The dotnet pull reset on windows/amd64 is network-side (see above).

## Design audit (non-test internal/sandbox)

- `\bd\.f\b` 91, `hostFd(` 80, HostFd 0, host device opens 0.
- The files are the same classes as in round 1:
  - kinds: hoststream*, kindpoll_*, pipe_*, lx_pipe, sock*, seqpacket,
    msg, vmcast, kernelio, device, console
  - sockets under WithNet: lx_vnet
  - the Mapper callback: mmap_linux, mem_darwin
  - the stub channel, hop and fault: host_*, fault_*, signal_unix,
    stdio*, stdinfeed
  - SysV and shm backings: lx_sysvipc, shmback_windows
- Host path and stat calls fall in the round-1 classes: host info, run temp
  dirs, loader images and cache, Mapper and bridge objects, stdio, socket
  binds, kinds, and StatOf of a vfs FileInfo.
- What remains outside AGENTS.md's exceptions is only what the track
  handovers already name:
  - cwd, root and O_PATH still keep path hints that Locate re-checks
    (handles-rev 3-4). On Windows these hints now serve only names
    (getcwd, /proc links, ".."), since the operations go by identity.
  - procfs and union directory handles (kinds).

## Remaining handovers

- HANDOVER-handles.md and HANDOVER-handles-rev.md:
  - path hints (Walk root as a Loc)
  - the path-only pt of a stacked mount
  - the darwin check-then-act window for special files
  - darwin nlink of a directory removed outside laboon
  - overlay outside renames
- HANDOVER-kinds.md and HANDOVER-kinds-rev.md:
  - directory listing through the opened directory
  - scm_fds
  - host-pipe peek on darwin and Windows
  - F_SETPIPE_SZ on Windows
  - TFD_TIMER_CANCEL_ON_SET
  - opening a 0444 /proc file O_WRONLY
  - the TestEpollClose flake
- HANDOVER-pager.md and HANDOVER-pager-rev.md:
  - the HVF eager pread of an incongruent MAP_FIXED mapping
  - darwin and Windows give ENODEV for a shared exec mmap of a non-host
    file
  - HVF fault cost, SIGBUS granularity, FUTEX_WAKE count and mremap
  - Windows x64 items
- Carried from exec (round 1):
  - memfd mmap ignores seals
  - a FIFO on memfs or tmpfs fails EINVAL on unix
  - Windows codeImage reads d.vf
  - TestReadOnlyMountFifo is unix-only

## Next steps

1. The track items above, in each handover's order.
2. Windows: a held regular file (an O_PATH, a read description) still keeps
   a host handle, so the host cannot rename a directory above it. NTFS
   imposes this; only a file kept by identity until laboon itself removes
   it would lift it for O_PATH. That is a decision for the user.
3. Windows walks from a held directory still Locate it on each walk
   (namespace walkFrom), for the names. Only a namespace-level name tree
   for held nodes would remove that cost (handles-rev 3).

## Notes

- Guests are restaged at d16ef93 into scratchpad/g4x64 and g4a64:
  - glibc is new for x64 here and for arm64 on the VM.
  - musl and go are from 9ed8423, unchanged.
  - No testdata changed after d16ef93.
- Scripts in scratchpad/f2:
  - buildtests: ../f1/buildtests.sh
  - macall.sh, macsweep.sh: Mac runners
  - wallx.ps1: Windows runner with the split sandbox run
  - t.ps1: one test pattern
  - pk.ps1: a few packages
- Use /run/user/1000 for TMPDIR on this machine, never /dev/shm.
- zig is /tmp/zig-linux-x86_64-0.13.0/zig.
- Run Windows tests from an ssh session (WMI-started ones fail to start
  the stub).
- Staged guests left on the test machines:
  - mac:~/wfv4-final1/{ga64,gx64}
  - C:\Users\samy\wfv4-final1\g on both Windows VMs, which holds the round-2
    cwdident and stdiocheck.
  - Every other wfv4-* run dir is removed.
  - Still present and not removed for lack of a go-ahead: mac:~/wfv-final,
    and ~/wfv-final and ~/wfv-integ on the arm64 VM.
- windows/amd64 sweeps: run the scripts/container-*.ps1 with LOCALAPPDATA
  pointed into the run dir, so the image cache stays there (sw.ps1).
