# Handover: wf/vfs4-handles (stage 1, Linux + darwin), after round 3

Branch wf/vfs4-handles, based on wf/vfs-complete 164ff8e.

- Round 1: c58e342 (the handle tree), 4ef81ab (aliased names), 510b637 (FIFO
  identity), 47eb2de (a bind holds its root).
- Round 2: f52c1d7 (a removed directory reports no links), ece14d6 (the cwd
  and root are held and found again by identity).
- Round 3:
  - d969775: fs: a held node keeps reaching its object.
  - 32ad946: sandbox: an O_PATH description holds its object.
  - 6f7aa86: overlayfs: a refused copy-up fails EEXIST on every host.

## How it works now

The handle tree (round 1) and held cwd/root (round 2) are unchanged:
- hostfs handles form a tree of single names (`filesystems/hostfs/handle.go`).
- `procFs.cwd/root` are `dirRef{loc namespace.Loc}`, found again with
  `Namespace.Locate`, which uses `hostfs` `Locate` (`locate_unix.go`).

Round 3, O_PATH:
- An O_PATH `dfile` holds `path namespace.Loc` and `pathRel` (from
  `core.Hold`), set by `pathDesc` (`lx_fsopen.go`). Its ops are `opathOps`
  (`opathops.go`):
  - I/O, ioctl, seek, getdents, truncate, fsync and setattr fail EBADF.
  - fstat runs `statLoc(d.path)`, and fstatfs uses the held FS.
  - epoll_ctl fails EBADF on all three OSes.
- A reopen through /proc/<pid>/fd calls `reopenPath` (`lx_fsopen.go`). It
  dispatches on the node's kind:
  - A regular file opens with `Node.Open` and gets a description from
    `describe`.
  - A directory goes through `dirDesc`, a FIFO through `fifoDesc`, and a
    device through `memDevOf`. A symlink fails ELOOP and a socket ENXIO.
  - `openFifo`, `openDirLoc` and `install` are now thin wrappers over
    `fifoDesc`, `dirDesc` and `describe`.
- Read-only mounts: `roNode.Open` refuses a write, so `roMount` is gone.
  `roNode` now forwards `Hold`.
- `/proc/<pid>/exe`: `exePin` gives an O_PATH description of the exec'd node
  on Linux too. `exePinOf`, `pinPathFD`, `copyUpPin`, `pinOpen`, `pin()` and
  `copyUpPinned` are deleted.
- The "(deleted)" suffix of an fd link and of the exe link is
  `!g.reaches(name, node)`, an identity check.
- `readlinkat(fd, "")` reads the held node.

Round 3, overlayfs (`filesystems/overlayfs/overlay.go`):
- `overlayNode.Hold` registers the node in `f.held` by NodeID.
- `setTop` gives every held node of the same object the copy-up made through
  any node, and holds that copy too. This is Linux's one overlay inode per
  object. A held O_PATH or cwd node therefore follows a rename, which copies
  up.
- `copyUp` checks that `n.p` still resolves to `n.ID()`. If it does not,
  copy-up fails EEXIST (`Errno(17)`).
  - Native Linux overlayfs behaves this way:
    `/tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad/h6/ovt.sh`
    (unshare -rm).
  - After an unlink, a write reopen of a lower file fails EEXIST and a read
    still works. After a rename, a write lands in the renamed file.
  - `testdata/opathro.c` asserts exactly this. Its old anonymous private-copy
    behaviour was not Linux's and is gone.

Round 3, darwin (`handle_darwin.go`):
- Holding a regular file pins it. `pinH` opens it through its checked name,
  O_RDWR else O_RDONLY, refcounted by `pins` and closed on the last unpin.
- `statH` fstats the pin.
- `openH` falls back to a dup of the pin once the name is gone. A write needs
  an O_RDWR pin.
- The `pinner` interface is in `handle.go`.

## Tests added or changed

- `TestOPathIdentity` and `testdata/opathident.c`. In /tmp (the image root's
  writable upper), a guest-mounted tmpfs and a guest bind mount, it checks:
  - rename, then an impostor at the old name;
  - fstat ino, a read reopen and a write reopen;
  - unlink, then nlink 0, a read reopen and the "(deleted)" link.
  - It passes natively: `gcc` + `unshare -rm oi.native <dir>` (dir needs
    `tmp/`).
- `TestOPathReadOnly`: lower1 (in place), lower2 (unlinked, write reopen
  gives EEXIST), lower3 (renamed, write goes to /lower3b).
- `TestHandlesStayWithinBudget` (hostfs): 100k lookup + Hold + open + close +
  release. The handle count and fd count stay bounded.

## Gates (head 6f7aa86)

- vet: clean on 6 targets, apart from the pre-existing mem_windows.go:525.
- linux/amd64, logs in
  `/tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad/h6`:
  - Full `./internal/sandbox` is ok (sb1.log, 104 s, run before 6f7aa86).
    6f7aa86 changes only the errno value. Targeted tests and overlayfs were
    rerun after it.
  - `./filesystems/...` is ok.
- darwin/arm64: hostfs PASS. TestOPath{Exec,Identity,ReadOnly},
  TestFifo{Identity,BlockedOpenSignals,Reuse}, TestCwd{Identity,
  FollowsOutsideRename}, TestChrootConfined, TestProcExe and TestExecve PASS.
  - Full suite: only TestMmapLazy{Private,Sigbus,Fork}, which fail on base
    too, and TestNode, whose testdata/node was not staged.
  - mac:~/wfv4-handles has been removed.
- windows/amd64 (x64 VM, C:\Users\samy\wfv4-handles, script `w.ps1` in h6),
  run before 6f7aa86:
  - Passing: hostfs, TestChrootConfined, TestFifoIdentity and
    TestFifoBlockedOpenSignals.
  - REGRESSIONS against round 2, see step 1: TestOPathExec ("execveat:
    ENOENT") and TestOPathReadOnly.
  - TestOPathIdentity FAILS: Windows has no held nodes.
  - TestCwdIdentity and TestCwdFollowsOutsideRename FAIL as in round 2.
  - TestFifoReuse fails with stub 0x82 after 120 s, as in round 2 (VM load).
  - TestProcExe: the procexe guest is not staged there.
- windows/arm64: not run this round.

## Next steps, in order

1. Windows O_PATH regression (must fix first).
   - Windows HostNodes have `ref == nil`, so `Hold` is a no-op and every op is
     by path. The old `pinOpen` read-only file is gone, so a reopen after
     unlink or rename fails.
   - Fix it in `hostdirfs.go` for `ref == nil` nodes on Windows, the same way
     darwin's pin works. Hold a regular file by opening it read-write, else
     read-only, with delete sharing (the Windows host backend already opens
     that way).
   - Keep the pin in a refcounted struct that the node points to. Nodes are
     shared between overlay clones.
   - `Open`: when the path open fails, or reaches another id, Dup the pin
     (`hostFile.Dup`). `Stat`: fstat the pin.
   - Then TestOPathExec and TestOPathReadOnly pass again. The lower3 case
     also needs the top node made by the copy-up, held in `setTop`, to be
     pinned. TestOPathIdentity still needs nlink 0 for a delete-pending file:
     report 0 when the pin's name is gone.
2. Windows cwd: TestCwdIdentity and TestCwdFollowsOutsideRename. Add a Windows
   `Locate` (GetFinalPathNameByHandle on a held directory handle) and
   handle-held directory nodes. Same open item as round 2.
3. Directory descriptions are path-based:
   - `d.name()` is the start of openat(dirfd), and `readDirNS(d.name())`
     lists by path. Give a directory description a held Loc, as O_PATH now
     has.
   - Make `startDir` use `Locate` and getdents list through `dirNode`. Hold
     `dirNode`: it is not held today, for both O_PATH dirs and `dirDesc`.
   - O_PATH directories still show a plain link in /proc/<pid>/fd (no
     pFdObj), so walks through them keep working.
4. Namespace mountpoints hold nothing: mounts are keyed by path. Hold the
   mountpoint node from Mount to Unmount, minding the per-guest vns copies.
   Test: a mountpoint renamed from outside.
5. Identity-swap race test on the image root's /tmp, cwdident-style. Also
   `chrootRoot()` reads `loc.Path` and should use `now()`, and overlay/bind
   `Locate` forwarding (handover round 2, items 4-6).
6. The fd link shows the name at open time, not the renamed name, which
   Linux's d_path would give (`exeNode` too). A regular file has no Locate;
   showing it needs a name kept up to date on laboon's renames.
7. poll(2) on an O_PATH fd reports always-ready. Linux gives POLLNVAL.
8. Benchmarks were not rerun this round. Round 2's table (StatBindDeep 7-9k
   vs base 37-41k ns, the rest within noise) covers lookups. O_PATH open now
   does one extra `Resolve` and `Hold`.
9. darwin linkAt keeps its check-link-check window (platform limit).

## Decisions

- Linux overlayfs semantics win over the earlier private-copy design: a
  refused copy-up is EEXIST, verified natively.
- A held node is followed by identity: the hostfs handle tree, the overlay
  `held` registry and darwin pins. Paths are kept only as hints.
- O_PATH descriptions use `opathOps`. The scattered `fx.opath` checks in
  handlers were kept: they return the same EBADF and order before the ops
  dispatch.
