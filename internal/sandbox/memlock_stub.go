//go:build darwin || windows

package sandbox

import "math"

// lcMemlock is a stub asking what its guest may lock: the stubs serve mlock,
// mlockall and MAP_LOCKED themselves (stub/zig/vmflags.zig), against the
// guest's RLIMIT_MEMLOCK in bytes, all of memory (MaxInt64) with
// CAP_IPC_LOCK, and EPERM where it may lock nothing (can_do_mlock).
const lcMemlock = 0x4c430041

func init() {
	regSys(lcMemlock, func(g *dguest, _ [6]uint64) int64 {
		limit, may := g.memlock()
		if !may {
			return sErr(lxEPERM)
		}
		return int64(min(limit, math.MaxInt64))
	})
}
