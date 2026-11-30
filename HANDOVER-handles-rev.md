# Handover: review of wf/vfs4-handles (round 4 review)

Reviewed `wf/vfs-complete...wf/vfs4-handles` at 7f99fe0. Review commits on
the branch, each with a failing test first (verified to fail without the fix
and to pass natively where Linux applies):

- 3a5fb8c hostfs Locate finds a held non-directory (through the directory
  laboon found it in, located by descriptor, then a name reaching its id).
  An O_PATH fd link of a file whose directory was renamed outside showed
  "(deleted)"; now the new path. Tests: TestLocateLeafFollowsOutsideRename
  (hostfs), cwdident outside-fd checks.
- af4a698 BindSocket/ReachSocket on a held node used `at()`, a
  multi-component host path from laboon's last-known names (breaks the
  "no multi-component host path" criterion; ENOENT after an outside
  rename). Now bound relative to the directory handle's fd (Linux
  /proc/self/fd/N/name; darwin fchdir to it) and reached through the
  handle (Linux O_PATH fd; darwin checked name in its directory). Test:
  TestSocketFollowsOutsideRename (hostfs, linux+darwin).
- 4ed894b darwin HostNode xattrs opened `hp(n.p)` (multi-component, stale
  after an outside rename). Now through the handle (directory: readable
  fd of its own; others: withObject). Test: TestXattrFollowsOutsideRename
  (hostfs, darwin; fails on 7f99fe0).
- a8684e7 /proc/<pid>/fd of a regular-file description whose directory
  was renamed outside showed "(deleted)" (Linux: new path) and linkat
  through it gave ENOENT. A description now keeps `nfs` (the filesystem
  of vn/sn); `locateOpen` finds any held description's object.
- ca3b857 + 5a71d55 + 3415919 the process ROOT was a path string
  (`chrootRoot()` returned `r.path()` without locating): after an outside
  rename of the chroot dir, absolute names resolved in the impostor at the
  old path. Root now located by its held node each walk (`rootNow`);
  removed root: "/" and "/.." are the dead dir, everything else ENOENT
  (`deadRoot`). Tests: TestRootFollowsOutsideRename, TestRootRemovedOutside
  (testdata/rootident.c, native check under `unshare -r`).
- 62d2020 benchmark regression vs base 164ff8e (the implementer compared
  against ff580d5): overlay CloneNode allocated a new path pointer per
  clone (absolute 7 vs 5 allocs/op, ~8% slower). The clone now shares the
  pointer; allocs equal base, timings within ~2%.
- 2dd550d gofmt of lx_mount.go imports.

## Gates at head

Logs: /tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad/rv4
(sb2.log linux full, fs2.log, wa.out windows/arm64, wx.out windows/amd64).
- vet 6 targets clean except the existing mem_windows.go:525.
- linux/amd64: full ./internal/sandbox ok; filesystems/... and namespace ok.
- darwin/arm64 (mac:~/wfv4-handles-rev, removed after): hostfs, overlayfs
  PASS; targeted (TestCwd*, TestDirFd*, TestRoot*, TestFifo*,
  TestHandleCountStable, TestLinkProcFd, TestMount*, TestBindFollowsRename,
  TestOPath*, TestChroot*, TestProcExe, TestUnix*, TestPivot*) PASS. Full
  suite (at 5a71d55): only TestMmapLazy{Private,Sigbus,Fork} (pager track)
  and TestNode (no testdata/node) fail, as before.
- windows/arm64 (C:\Users\samy\wfv4-handles-rev, kept: rw guests + exes):
  hostfs, namespace PASS; targeted PASS except TestCwdSwapRace and
  TestDirFdFollowsOutsideRename (known Windows items 1-2 below).
- windows/amd64 (same dir and scripts hn.ps1, tg.ps1): hostfs, namespace
  PASS; targeted PASS except the same two. TestCwdSwapRace there also
  reports opens reaching another directory/file (swap identity), not only
  ENOENT creates. Windows exes were built at 3415919 (before the overlay
  clone change). TestHandleCountStable was not rerun on Windows.
- Benchmark (namespace, linux/amd64, -cpu 1, interleaved vs 164ff8e):
  absolute 527-541 vs 520-532 ns, relative 679-708 vs 673-688 ns,
  allocs equal.

## Not done (criteria still open), in order

1. Windows identity creates (HANDOVER-handles.md step 1): TestCwdSwapRace
   fails on both Windows arches.
2. Windows directory descriptions hold a directory handle, so a host
   rename above them is denied: TestDirFdFollowsOutsideRename fails on
   both Windows arches.
3. "procFs cwd/root and O_PATH hold node references only" is not literally
   met: dirRef.loc.Path, d.path.Path and d.name() remain path hints
   re-checked by namespace.Locate (whose first step is a Resolve of the
   hint). Removing them needs a namespace-level parent/name tree for held
   nodes, or Walk taking a root Loc (absolute walks and symlink restarts
   still start from the Walk.Root string, located per walk).
4. Removed root, relative walk: an absolute symlink met by a relative walk
   restarts at the old root path string (deadRoot covers absolute
   arguments only). Same fix as 3 (Walk root as a Loc).
5. darwin reports nlink 2 for a directory removed outside laboon (host
   fstat), for a removed cwd or root alike; Linux reports 0. rootident
   checks identity instead.
6. A regular-file description of a non-Locator filesystem (overlay image
   root) still shows "(deleted)" after an outside rename; the overlay's
   held registry follows only renames made through it.
7. HANDOVER-handles.md items 4-6 (stacked mount path-only pt, darwin
   special-file chmod/utimes/readlink window, non-host descriptions).

## Decisions

- A held object's location is found from its handle (directory: ".."
  chain; non-directory: its directory's location plus a name reaching its
  id), never from laboon's last-known names.
- The process root follows its object like the cwd; a removed root
  answers only itself.
