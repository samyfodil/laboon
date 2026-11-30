# Handover: wf/vfs4-handles (stage 1), after round 7

Branch wf/vfs4-handles, based on wf/vfs-complete 164ff8e.

- Rounds 1-6 and the review: c58e342 .. ff580d5. These cover the handle tree,
  FIFO identity, held cwd/root, O_PATH holding its node, Windows held pins,
  relative walks from the held node, opens acting on the walk's object,
  Walk.Parent for name changes, the heldFast cache rule and
  TestHandleCountStable. See git log.
- Round 7 (this one):
  - 83c4b6a: a mount holds the directory it is on and follows it.
  - eab21a3: /proc/<pid>/fd links and linkat reach the open object.
  - 43958b9: a walk from a directory fd starts where the directory is now.
  - 1707679 (hostfs, darwin): chmod, utimes and readlink act on the
    object's own descriptor. Unnamed fd-less handles are pruned.
  - 4af4ee9: TestDirFdFollowsOutsideRename split out of
    TestCwdFollowsOutsideRename.

## How it works now (round 7 parts)

Mounts (`internal/sandbox/lx_mount.go`, `lx_fs.go` guestNS,
`internal/namespace/namespace.go` MountOn/held/heldFS/OnMountMoved):
- `dynMount` holds `pt` (the directory it is mounted on, `core.Hold`).
  The hold is released by umount2, dropMntnsMounts and detachMounts.
  `mountOn` is the single mount(2) entry; mountBind, mountOverlay,
  mountPseudo and mountMem all go through it.
- A mount on another mount's root (for example tmpfs over /proc) keeps a
  path-only pt. Each view places its own /proc etc. by path, so the mount
  stacks there.
- guestNS places every mount at `ns.Locate(pt)`. A pt no path reaches has
  been detached. When a view finds a mount elsewhere, it updates the table
  through `relocated`.
- A rename through laboon (`moveMounts`) moves the mounts of every mount
  namespace and the Config.Mounts binds (`fs.binds` is now under dynMu).
- `detachMounts` is called after rmdir, and after a rename over a
  directory. It drops the mounts of any namespace on the removed object and
  the mounts below them, as Linux does.
- umount2 finds the mount whose root the target reaches (identity), not a
  path match.
- Namespace: `MountOn(pt, mfs)` records pt for a filesystem the namespace
  does not own (not the cached root, not OwnedNames), such as a host bind.
  In such a filesystem:
  - the walk checks a held mount point still reaches pt (`stillOn`);
  - a walk that meets pt's object under another name enters the mount
    there (`heldOn`);
  - lookupRest goes stepwise;
  - either case calls OnMountMoved, which bumps dynGen so every view
    relocates.
  Owned filesystems change only through laboon, so moveMounts keeps them
  right.
- /proc/<pid>/fd/N (`fdNode`, lx_procfs.go):
  - A plain symlink only while the name reaches the open object
    (`sameObject`: fstat dev/ino of the description against stat of the
    name).
  - A directory description is found by Locate.
  - Otherwise it is the "(deleted)" pFdObj.
- linkat through /proc/self/fd/N refuses (ENOENT) when the name no longer
  reaches the open object. It never links an impostor.
- relStart (lx_fs.go): a dirfd walk starts at `Locate` of the directory, so
  ".." follows outside renames, as the cwd already did through `now`.
- darwin hostfs (`withObject` in handle_darwin.go, `freadlink` in
  futimens_darwin.go):
  - chmod, utimes and readlink of a non-directory use its pin, or a
    descriptor opened through its checked name and confirmed by sameObject:
    O_RDONLY, then O_EVTONLY; a symlink with O_SYMLINK.
  - FIFOs, sockets and devices are never opened for this (an open releases
    a waiting FIFO opener), and neither is a file that cannot be opened
    (EACCES/EPERM). These still go by name after the check (a
    one-component window).
- `hostHandle.fdless` lets `prune` drop an idle darwin non-directory
  handle (refs 0, no nodes, no kids).

## Gates (head 4af4ee9)

Logs: `/tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad/r7`
(sb2.log, sb3.log: linux; hc-x64.out: windows/amd64 handle count).
- vet on 6 targets: clean, apart from the existing mem_windows.go:525.
- linux/amd64: full ./internal/sandbox ok (100 s); namespace and
  filesystems/... ok.
- Native Linux checks of the new probes: mountfollow ns, outside and bind
  modes (unshare -rm); linkfd; cwdident outside-fd. All pass natively, and
  the sandbox tests fail without the fixes.
- darwin/arm64 (mac:~/wfv4-handles, removed after):
  - hostfs and namespace PASS.
  - Full sandbox suite: only TestMmapLazyPrivate, TestMmapLazySigbus and
    TestMmapLazyFork fail (pager track, pre-existing), plus TestNode (no
    testdata/node in the run dir).
  - Targeted: TestCwd* (TestCwdSwapRace included), TestDirFd*, TestFifo*,
    TestHandleCountStable (25 s), TestLinkProcFd, TestMount* (Follows,
    Move, Dispatch, NamespaceIsolation), TestBindFollowsRename,
    TestOPath*, TestChrootConfined and TestProcExe all PASS.
- windows/arm64 (C:\Users\samy\wfv4-handles; tg.ps1, hn.ps1, hc.ps1):
  - hostfs and namespace PASS.
  - Targeted PASS (list below), and TestHandleCountStable PASS (172 s;
    [207 219], [212 212]).
  - TestDirFdFollowsOutsideRename FAILS (expected, open step 2).
  - TestCwdSwapRace was not run (expected to fail, step 1).
- windows/amd64 (same dir and scripts):
  - hostfs and namespace PASS. Targeted PASS. TestDirFdFollowsOutsideRename
    FAILS (expected).
  - Targeted list: TestChrootConfined, TestUmountSeq, TestCwdIdentity,
    TestCwdFollowsOutsideRename, TestFifo*, TestLinkProcFd,
    TestMountNamespaceIsolation, TestMountBind, TestMountDispatch,
    TestMountFollows*, TestBindFollowsRename, TestMountMove,
    TestMountTmpfs, TestOPath*, TestProcExe.
  - TestHandleCountStable PASS (2184 s on the shared VM; [233 246],
    [240 245]), run from a background ssh session.
  - A process started through WMI (Win32_Process Create) fails "start stub:
    The system cannot find the file specified". Run tests from an ssh
    session (a background ssh for long ones).
- Benchmark (namespace, linux/amd64, interleaved against ff580d5):
  head and ff580d5 are equal within noise.
  - absolute: 468-475 ns (ff580d5: 459-503 ns)
  - relative: 605-620 ns (ff580d5: 593-660 ns)
  - relativeHeld: 676-694 ns (ff580d5: 703-706 ns)
- Grep evidence on Linux/darwin:
  - In hostdirfs.go, every `hp(n.p)` or `hp(path.Join(...))` call is on a
    `ref == nil` or `h == nil` branch. Those branches are taken only by a
    backend that is not a handleHost; LinuxFS and DarwinFS are both
    handleHosts.
  - `grep -rn "pathFD\|roMount" internal/sandbox` finds 0 outside tests.

## Not done (done criteria still open), in order

1. Windows identity creates. A by-path node acts by path. Create relative to
   a directory handle opened transiently by file id (OpenFileById +
   NtCreateFile RootDirectory), without holding it open: NTFS refuses
   renames above an open directory. After that, TestCwdSwapRace can pass on
   Windows.
2. Windows directory descriptions hold a host directory handle open, so a
   host rename of the directory or an ancestor fails (Access denied).
   TestDirFdFollowsOutsideRename fails on both Windows arches for this
   reason. Fix: a directory description keeps its file id and reopens by id
   for each use, the way heldPins treat the cwd.
3. The done criterion "procFs cwd/root and O_PATH hold node references
   only" is not met literally. `dirRef.loc.Path` and `d.name()` are still
   path strings, used as "where last found" hints, re-validated by Locate
   (cwd: `now`; dirfd: relStart) and moved by moveCwds/`moved`. Removing
   them needs every consumer to take the Loc: getcwd, "..", notify,
   retarget and moveCwds.
4. A mount stacked on a dyn mount's root keeps a path-only pt. If the lower
   mount moves by an outside rename, the upper one stays at the old path.
   It should take the lower mount's identity instead. chrootRoot()/Locators
   are unchanged. The overlay follows only renames made through it
   (`moved`), which is its OwnedNames contract.
5. darwin: chmod, utimes and readlink of a FIFO, socket, device, or an
   unopenable file are still check-then-act by name (one-component window).
6. Non-host-backed descriptions (memfs regular files, synthetic files) do
   not hold a node. `sameObject` compares their stat identity.

## Decisions

- Linux overlayfs semantics: a refused copy-up is EEXIST.
- Held objects are followed by identity (hostfs handle tree on
  Linux/darwin, overlay held registry, darwin pins, Windows heldPins).
- A walk begins at the held node, unless the node is PathBound; then it
  begins at the node its path reaches now (Locate).
- Name-changing operations take the directory from their own walk
  (Walk.Parent), never from a second resolution of the path.
- A cached answer stands for a held walk only through version equality of
  the start's directories. Filesystems bump versions before and after a
  name change.
- A mount is identified by its mount point's object. Only mounts on
  filesystems the namespace does not own are checked on each walk; owned
  ones move with laboon's renames.
- Windows never holds a live directory open for the cwd or a mount.
- select on an O_PATH fd reports it ready; poll gives POLLNVAL.
- A /proc fd link or a linkat through it never reaches an object other
  than the open one: when unsure, the result is "(deleted)" or ENOENT.
