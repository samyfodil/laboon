# Handover: review of wf/vfs4-handles (stage 1)

This is the adversarial review of wf/vfs4-handles at 9d49e62. The track's own
state and design are in HANDOVER-handles.md. That file is still current,
except for the walk fast path, which is gone (see below).

## Commits from the review

- cbbc9a4 sandbox: TestHandleCountStable (testdata/handlecount.c).
  - Each of two rounds runs over 50k opens with creates, renames, unlinks,
    mkdir/rmdir and lookups of 10k kept files, in /tmp (image-root writable
    tree) and /bind (host bind).
  - The test counts the test process's host descriptors after each round
    (hostdesc_{unix,windows}_test.go) and fails if round 2 ends with more
    than 16 above round 1.
- 68f76c3 namespace: `walkFrom` always walks from the held node.
  - The removed fast path accepted the cached resolution of `start+"/"+p`
    when `start` reached the held node. Two lookups are not atomic: a
    directory's version is checked per lookup, and `genOf` is only the
    epoch. A rename in between sent the walk into the sibling directory.
- 6e3a5b2 sandbox: openPath acts on the walked Loc (`found`, `lstatLoc`).
  - This applies to an existing name's open, O_PATH open (always
    `pathDesc`, never a node-less description), directory open, FIFO open
    (`fifoDesc`; `openFifo` is removed), special files and
    `openVirtualDev`. None of these re-resolve gp now.
  - testdata/cwdswap.c also checks that "same" and "sub", opened relative
    to the swapping cwd or dirfd, are the cwd's own objects, by inode.
  - Before the two fixes this failed 27 times on linux/amd64; it now passes.

## Gates (head 6e3a5b2)

- vet on 6 targets: clean, apart from the existing mem_windows.go:525.
- linux/amd64: full ./internal/sandbox ok (107 s, of which
  TestHandleCountStable is about 28 s); ./internal/namespace and
  ./filesystems/... ok.
- darwin/arm64 (mac, dir removed after): hostfs and namespace PASS. These
  sandbox tests PASS: TestChrootConfined, TestCwdIdentity, TestCwdSwapRace,
  TestCwdFollowsOutsideRename, TestFifo*, TestHandleCountStable,
  TestMountMove, TestOPath*, TestProcExe.
- windows/arm64 (C:\Users\samy\wfv4-handles-rev): hostfs PASS. The same
  list PASSES, except TestCwdSwapRace, which was not run (still expected to
  fail on Windows). TestHandleCountStable takes 187 s there.
- windows/amd64 (VM, host .11 at load 13-15; log scratchpad/r4/winx64.log):
  TestChrootConfined, TestCwdIdentity, TestCwdFollowsOutsideRename,
  TestFifoIdentity and TestFifoBlockedOpenSignals PASS.
  - TestFifoReuse FAILED after 120 s. Rounds 2-4 saw the same flake on
    this overloaded VM, but it has not been ruled out as a regression from
    6e3a5b2, which changed the FIFO open path. Rerun it alone with -test.v.
  - TestHandleCountStable was still running after 50 min (sandbox.test pid
    231640, started 11:40 VM time). The review could not stop it; it may
    still be running. It needs a cheaper Windows variant, or a lower N on
    Windows.
  - hostfs, TestMountMove, TestOPath* and TestProcExe have not run on x64
    (they come after it in the list).
- Benchmark (namespace, linux/amd64, load about 6):
  `BenchmarkResolveStat/relativeHeld` is about 2.8 us (1 lookup, 23
  allocs), against about 0.6 us for `relative`. The fast path that hid
  this was unsound. The done criterion "not slower than base" therefore
  fails for walks relative to a held cwd.

## Confirmed and still open

1. These operations still re-resolve the walk's path, and race against a
   cwd exchange: unlinkat, renameat2, linkat, and probably mkdirat,
   symlinkat and mknodat.
   - Probe: scratchpad/r4/cwdswap-ops.c (cwdswap plus those ops). Under
     laboon it gives about 100 failures, the first ones being "linkat l0",
     "unlink l0" and "rename back c0", all ENOENT.
   - Fix: give each its parent directory node from the walk (extend
     `Loc.Dir` to existing final names, plus the dir's FS). Do the
     existence, kind, DAC (dacUnlink/dacCreate/create's setgid) and
     emptiness checks on nodes, and call FS.Remove, Rename, Link and Create
     on that node.
   - Then fold the probe into testdata/cwdswap.c.
2. Performance of held walks (above). A sound fast path needs one atomic
   check, for example the joined path's cached entry validated with the
   same directory versions as the start's entry. Re-checking the epoch is
   not enough.
3. darwin: a fd-less non-directory handle (refs never -1) is never pruned
   from `kids`. Memory grows with every distinct file looked up; host
   descriptors do not, as TestHandleCountStable shows.
4. darwin: chmodH, utimesH and readlinkH on a non-directory are
   check-then-act by name in withName (a one-component window), like
   linkAt.
5. Still open from HANDOVER-handles.md: Windows identity creates
   (TestCwdSwapRace), mounts holding nodes, /proc fd links of directories
   showing the name at open time, chrootRoot/Locators, and the overlay
   following outside renames.

## Done criteria: not met

Item 1 is not met (sandbox ops re-walk paths). Mounts do not hold nodes.
Windows TestCwdSwapRace fails. The benchmark is slower.
