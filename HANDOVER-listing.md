# Handover: wf/vfs6-listing (directory identity leftovers)

Base 7abf6a6. Worktree /home/samy/Documents/lc-wt/vfs6-listing.

## Done
- getdents lists the opened directory through its held node (`listDir`,
  `d.dirFS.ReadDir(d.dirNode)`); `readDirNS`, `dirID`/`dirIDok`, `dinfo`,
  `memDir`, `inodeMeta.canon` are gone. ".." comes from where the directory
  is now (Locate), else its retargeted name. procfs directories use `dirDesc`;
  a directory reopen (`/proc/self/fd/N`) is a new `dirDesc` of the node.
- overlayfs: an opened directory is `unionDir` (stats as the union, SetAttr
  copies up), so `dirHandle` no longer needs the in-place check; `topDir`
  gives held nodes the top copy it makes (copy-up of a held lower directory by
  a write below it).
- memfs: `Locate` (directories keep their parent and name).
- hostfs: every path-mode open checks the opened object is the node's before
  acting (truncation after the check; append-only through a second checked
  open). darwin: a directory removed outside laboon stats nlink 0
  (F_GETPATH + lstat, `dirgone_darwin.go`).
- Tests: TestDirListFollowsRename, TestDirListFollowsOutsideRename,
  TestDirRemovedOutside (testdata/dirlist.c), hostfs TestOpenActsOnCheckedNode.

## Open
- TestCwdSwapRace hangs on Windows x64 at the base commit too (pre-existing).
- TestHandleCountStable on Windows x64 takes hours while the VM is at 100%
  CPU (several agents' suites); the base build and another branch's build run
  it at the same rate, so it is load, not this change.
- darwin socket connect (`reachSockH`) still connects by a checked name: macOS
  has no descriptor-based connect.

## Results
- linux/amd64 `go test ./...`: all packages ok.
- darwin/arm64 sandbox suite: 361 pass, 0 skip, 0 fail; hostfs ok.
- Windows arm64 sandbox suite: 328 pass, 0 skip, 0 fail; hostfs ok.
- Windows x64 sandbox suite: 331 pass, 0 fail (TestCwdSwapRace excluded as
  above); hostfs ok.

## Logs / staging
Scratchpad /tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad:
gx64 (amd64 guests), ga64v6 (arm64 guests), all*.log (linux), win*-full.txt.
Mac: /Volumes/extend/vfs6-listing. Windows VMs: C:\Users\samy\gaps\vfs6-listing.
