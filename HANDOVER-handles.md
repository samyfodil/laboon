# Handover: wf/vfs4-handles (stage 1), after round 4

Branch wf/vfs4-handles, based on wf/vfs-complete 164ff8e.

- Round 1: c58e342 (handle tree), 4ef81ab, 510b637 (FIFO identity), 47eb2de.
- Round 2: f52c1d7, ece14d6 (cwd and root held, found again by identity).
- Round 3: d969775, 32ad946 (O_PATH holds its node), 6f7aa86.
- Round 4:
  - 66e0d8d hostfs: a held node reached by path keeps a descriptor of its
    object (Windows O_PATH regression fixed).
  - 583d8db hostfs: a held directory on Windows is found again by its file id
    (Windows cwd).
  - c37f4a0 sandbox: poll reports POLLNVAL for an O_PATH descriptor.
  - e3f2600 sandbox: a mount stays on its directory.

## How it works now

Linux/darwin: unchanged from round 3. hostfs handles form a tree of single
names (`handle.go`); `procFs.cwd/root` are held `dirRef`s found again with
`Namespace.Locate`; O_PATH descriptions hold their node (`opathops.go`).

Windows (`HostNode.ref == nil`, by-path nodes), round 4, in
`filesystems/hostfs/heldpin.go`:
- `HostDirFS.held` (`heldPins`) keeps one pin per held object, keyed by
  NodeID, refcounted. `HostNode.Hold` with `ref == nil` goes there.
- A regular file pin is a descriptor opened through the checked name
  (read-write, else read-only; delete sharing). `Open` falls back to a dup
  of it when the name no longer reaches the object; `Stat` falls back to
  fstat of it (nlink 0 when delete-pending, `unlinkedPin`).
- A directory pin on Windows holds NO descriptor (`holdDirOpen` false): an
  open directory makes NTFS refuse renaming any directory above it (seen:
  "Access is denied" on the host rename in TestCwdFollowsOutsideRename).
  It is kept by identity. `Locate` (`locate_windows.go`) opens it by file id
  (`OpenFileById`, verifies the key) and maps `GetFinalPathNameByHandle`
  below the root's final path.
- `Remove` of a held directory (`heldPins.removeDir`) opens a descriptor of
  it first, so the dead directory stays reachable (delete-pending, outside
  the tree under POSIX delete): stat gives nlink 0, ReadDir lists empty,
  Open dups it. If the removal fails or hit another object, the descriptor
  is dropped again.
- On unix `holdDirOpen` is true and `unlinkedPin` false; this path only
  serves a HostDirFS without a handle host (none on Linux/darwin today).

Poll (round 4): poll(2) gives POLLNVAL for an O_PATH fd
(`fdpoll_unix.go`, `poll_windows.go`); select still reports it ready, as
native Linux 6.8 does (checked: `testdata/opathident.c` run natively).

Mounts (round 4, `lx_fsx.go`, `lx_mount.go`, `namespace.IsMount`):
- rename of a mount point, rename over one and unlink/rmdir of one fail
  EBUSY (checked before ENOTEMPTY, as Linux).
- A rename of a directory above mount(2) mounts the renaming process sees
  moves them to the new path (`moveMounts`, copy-on-write of `dynMounts`,
  `dynGen` bump). `testdata/mountmove.c` passes natively (unshare -rm).

## Gates (head e3f2600 plus this handover)

Logs in `/tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad/h7`.
- vet: clean on 6 targets (`./... ./cmd/laboon/...`), apart from the
  pre-existing mem_windows.go:525.
- linux/amd64: full `./internal/sandbox`, `./internal/namespace`,
  `./filesystems/...` ok at e3f2600's tree (sb2.log, 107 s).
- darwin/arm64 (mac:~/wfv4-handles, removed after): hostfs PASS;
  TestOPath{Exec,Identity,ReadOnly}, TestCwd{Identity,FollowsOutsideRename},
  TestFifo{Identity,BlockedOpenSignals,Reuse}, TestMountMove,
  TestChrootConfined, TestProcExe PASS. Guests built with zig into h7/ga.
- windows/arm64 (VM, C:\Users\samy\wfv4-handles): hostfs PASS and the same
  sandbox list all PASS.
- windows/amd64 (x64 VM, C:\Users\samy\wfv4-handles, `w.ps1`): hostfs PASS,
  the same list PASS except TestFifoReuse (stub status 0x82 after 120 s, as
  in rounds 2 and 3). It passes on windows/arm64; the x64 VM's host .11 ran
  at load 17-19 on 4 cores during the run. Not investigated further.
- Benchmarks (`h7/bench.sh`, base 164ff8e built from `git archive` in
  h7/base, 5 interleaved rounds, load ~10): by min ns/op head is equal or
  faster everywhere (StatBindDeep 7.7k vs 13.1k, StatDirect 697 vs 697,
  StatResolve 4.4k vs 5.0k, HLstatDeep 1.5k vs 1.6k, ResolveStat/absolute
  472 vs 499); averages are noise-dominated (bench.log).

## Not done (done criteria still open)

1. Walks still start from a path string. `dirRef.now()` re-resolves
   `loc.Path` and falls back to `Locate`; `g.lookup` joins cwd path + rel;
   `Walk.Start` is a string. Stage 1 wants `Walk` to start from a held Loc
   (node + FS) so '.', './x', AT_EMPTY_PATH act on the held object with no
   re-resolve window. Design sketch: add `Walk.StartLoc namespace.Loc`; in
   `Walk.Loc` when set and the path is relative, begin the component loop at
   that Loc instead of `ns.resolve(start + "/" + p)` (the walk already
   carries `cur Loc`; ".." from it needs the Loc's path only for mount
   crossing, which `now()` keeps current). The resolve cache keys by path;
   skip the cache for StartLoc walks or key by (node id, rel). Then an
   identity-swap race test (cwdident-style, RENAME_EXCHANGE of the cwd with
   another directory in a loop in the image root's /tmp while another
   thread creates ./f and checks it lands in the held directory by ino) can
   pass; today it would expose the window.
2. Directory descriptions are path-based (`d.name()`, `readDirNS`), not
   held; `startDir` should use the held node.
3. Mounts hold no node: a mount point renamed from OUTSIDE (host) loses its
   mount; mounts of other mount namespaces are not moved by a rename; Config
   binds (`fs.binds`) are not moved either. Holding the mountpoint node in
   `dynMount` and relocating with `Namespace.Locate` would cover the outside
   case.
4. `chrootRoot()` reads `r.path()` without `now()`; overlay/bind do not
   forward `Locate` (a cwd in the image root's /tmp renamed from outside is
   not followed).
5. The /proc fd and exe links show the name at open time, not a later
   rename.
6. darwin linkAt check-link-check window (platform limit); Windows
   TestFifoReuse on the x64 VM (above).

## Decisions

- Linux overlayfs semantics: a refused copy-up is EEXIST (round 3).
- Held objects are followed by identity: hostfs handle tree (Linux/darwin),
  overlay `held` registry, darwin pins, Windows `heldPins` (descriptors for
  files, file ids for directories).
- Windows never holds a live directory open: NTFS would refuse renames of
  every directory above it, which Linux allows.
- select on an O_PATH fd reports it ready, matching native Linux; only poll
  gives POLLNVAL.
