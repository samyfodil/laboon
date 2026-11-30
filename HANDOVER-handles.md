# Handover: wf/vfs4-handles (stage 1), after round 6

Branch wf/vfs4-handles, based on wf/vfs-complete 164ff8e.

- Rounds 1-5 and the review: c58e342 .. a4516c7 (handle tree, FIFO identity,
  held cwd/root, O_PATH holds its node, Windows held pins, POLLNVAL for O_PATH,
  mounts stay on their directory, relative walks begin at the held node, an
  open acts on the object its walk found, TestHandleCountStable). Details are
  in git log.
- Round 6 (this one):
  - 28bc36e sandbox: unlink, rename, link and the creates act in the
    directory their walk found.
  - efa0814 namespace: a walk from a held directory answers from the cache
    when that is sound.
  - 7499eef, b95231d: test fixes for darwin (symlink-free root) and Windows
    (the test holds its node, as the Holder contract asks).

## How it works now

Parent walks (`internal/namespace/namespace.go`, `Walk.Parent`,
`Walk.parentLoc`):
- The walk resolves the final name's directory (an ordinary walk, cached for
  plain paths), then looks the name up in it. `Loc.Dir` is that directory
  (in `Loc.FS`), for an existing name and a missing one. A mount point as the
  final name gives the mount's root and no Dir. A final ".", ".." or a
  symlink to follow falls back to the ordinary walk (Dir may be nil).
- A missing name in a removed held directory is ENOENT.
- Sandbox (`lx_fs.go` `walkLoc`/`lookupAt`/`lookupParent`; `lx_fsopen.go`
  `lstatFound`, `dirOf`, `emptyDir`; `lx_dac.go` `dacCreateIn`,
  `dacUnlinkIn`; `lx_fsx.go` `createIn`, `pathArgLoc`):
  unlinkat, renameat2, linkat, mkdirat, symlinkat and mknodat check
  existence, kind, DAC, sticky and emptiness on the walk's nodes and call
  FS.Remove/Rename/RenameExchange/Link/Create on the walk's directory node.
  `dirOf` falls back to resolving `path.Dir` only when the walk gave no Dir.
  `create` takes the setgid group from the directory node.
  linkat with AT_EMPTY_PATH uses an O_PATH description's held node.

Held walk fast path (`heldFast`/`heldHit`/`covers`):
- The cached walk of `start/p` answers a walk of p from the held directory
  when the cached entry of `start` reached the held object (sameLoc) and
  every version stamp of the start entry is in the joined entry at the same
  value. Only the joined entry must be fresh. Only existing objects are
  answered; misses take the walk from the node.
- Soundness needs a change to be invisible to a walk that ran during it:
  the overlay (`changing`) and HostDirFS (`changing`) now bump the
  directories' versions both before and after a name change.
- Not used for PathBound nodes (Windows), chrooted/scoped walks or
  NoSymlinks/NoMagic.

## Gates (head b95231d)

Logs: `/tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad/r5`
(sb1.log, sb2.log linux; winx64.out, winarm-hc.out).
- vet on 6 targets: clean apart from the existing mem_windows.go:525.
- linux/amd64: full ./internal/sandbox ok (sb2.log, 138 s at load 6);
  ./internal/namespace and ./filesystems/... ok.
  - TestCwdSwapRace now also runs mkdirat, unlinkat(AT_REMOVEDIR),
    symlinkat, mknodat, linkat, unlink, renameat and rename against the
    exchanging cwd (testdata/cwdswap.c, passes natively). With the Parent
    walk disabled it fails 14 checks; with it, it passes.
  - New namespace tests: TestWalkParent, TestWalkHeldCached (fails when the
    identity check of the fast path is removed).
- darwin/arm64 (mac:~/wfv4-handles, removed after): hostfs and namespace
  PASS. TestCwd* (incl. TestCwdSwapRace), TestFifo*, TestHandleCountStable,
  TestMountMove, TestOPath*, TestChrootConfined, TestProcExe PASS. Full
  sandbox suite: only TestMmapLazyPrivate/Sigbus/Fork (pre-existing at
  a4516c7, pager track) and TestNode (needs ../../testdata/node in the run
  dir) fail.
- windows/arm64 (C:\Users\samy\wfv4-handles, w.ps1): hostfs and namespace
  PASS. TestChrootConfined, TestCwdIdentity, TestCwdFollowsOutsideRename,
  TestFifo*, TestMountMove, TestOPath*, TestProcExe PASS. TestCwdSwapRace
  FAILS (expected: Windows identity creates, next step 1).
  TestHandleCountStable PASS (152 s; descriptors [198 205], [206 210]).
- windows/amd64 (VM, C:\Users\samy\wfv4-handles, w.ps1; host .11 at load
  about 5): hostfs and namespace PASS. TestChrootConfined, TestCwdIdentity,
  TestCwdFollowsOutsideRename, TestFifo* (TestFifoReuse 9.8 s, so the
  earlier 120 s failure was the overloaded VM), TestMountMove, TestOPath*,
  TestProcExe PASS. TestCwdSwapRace FAILS (expected, 445 s).
  TestHandleCountStable did not finish in 32 min (host .11 at load 9-10,
  another agent's sandbox.test also running); this round stopped its own
  run. It passes on windows/arm64 in 152 s. Next: a cheaper Windows run
  (lower N in testdata/handlecount.c via an argument the test passes on
  every platform, or fewer files kept), then rerun on x64.
- Benchmark (namespace, linux/amd64, load 4-6): `relativeHeld` about
  730-850 ns against 620-670 ns for `relative` (was 2850 ns), same allocs;
  interleaved runs at higher load: 1140 against 1080 ns.

## Not done (done criteria still open), in order

1. Windows identity creates: a by-path node acts by path. Create relative to
   a directory handle opened transiently by file id (OpenFileById +
   NtCreateFile RootDirectory) without holding it open (NTFS refuses renames
   above an open directory). Then TestCwdSwapRace can pass on Windows.
2. Mounts hold no node (`dynMount{at, mfs, ns}` in lx_mount.go, path-keyed;
   `moveMounts` moves only the caller's namespace's and ns 0's):
   - hold the mountpoint node in dynMount (core.Hold, released on umount and
     dropMntnsMounts);
   - on a rename through laboon, move a mount of any namespace whose held
     node is the renamed object or below it (compare by sameLoc at the new
     path), not just the caller's;
   - an outside (host) rename of a bind's ancestor is not seen: no change
     bumps dynGen. Relocate with ns.Locate when building a view, or say
     why not.
   - Config binds are static mounts and never move.
3. /proc/<pid>/fd links of directory descriptions show the name at open
   time; chrootRoot()/Locators; the overlay follows only renames made
   through it (`moved`).
4. Paths reported after a held walk are the held start's path string; when
   the cwd was moved from outside, loc.Path (used by notify, retarget,
   moveCwds, moveMounts) is stale. The node operations are right.
5. darwin: a fd-less non-directory handle is never pruned from `kids`
   (memory only). chmodH/utimesH/readlinkH on a non-directory are
   check-then-act by name in withName (one-component window), like linkAt.
6. windows/amd64 TestHandleCountStable is too slow to finish on the shared
   VM (above).
7. The /proc/<pid>/fd/N source of linkat for a named description still
   resolves `d.name()`.

## Decisions

- Linux overlayfs semantics: a refused copy-up is EEXIST.
- Held objects are followed by identity (hostfs handle tree on Linux/darwin,
  overlay held registry, darwin pins, Windows heldPins).
- A walk begins at the held node, unless the node is PathBound; then at the
  node its path reaches now (Locate).
- Name-changing operations take the directory from their own walk
  (Walk.Parent), never from a second resolution of the path.
- A cached answer stands for a held walk only through version equality of
  the start's directories (no epoch-only check); filesystems bump versions
  before and after a name change.
- Windows never holds a live directory open.
- select on an O_PATH fd reports it ready; poll gives POLLNVAL.
