package sandbox

import "testing"

// mlock, munlock, mlock2, mlockall and the madvise advice that change a
// mapping's flags split and merge mappings as Linux's VMAs do, seen in
// /proc/self/maps, smaps (VmFlags, Locked) and status (VmLck); a fork child
// lacks MADV_DONTFORK ranges, reads MADV_WIPEONFORK ones as zero and holds no
// lock; locking counts against RLIMIT_MEMLOCK; mlockall(MCL_FUTURE) locks
// later mappings.
func TestVmaSplit(t *testing.T) { runC(t, "vmasplit.c", "ALL OK") }
