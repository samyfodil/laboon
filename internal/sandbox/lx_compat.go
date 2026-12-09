//go:build darwin || linux || windows

package sandbox

import "math"

// Advisory and informational calls whose Linux result the supervisor must
// serve on every host, so the same guest program is not served on one OS and
// ENOSYS on another. The macOS and Windows stubs answer the memory ones
// (mlock, mincore) in-guest because they own the address space, asking here
// for what the caller may lock (lcMemlock); on Linux the supervisor serves
// them (vmlock_linux.go).

// Shared asm-generic numbers for these calls. They live here, not in a
// per-OS file, so the cross-platform handlers below (and their Windows and
// macOS counterparts) can name them.
const (
	lxMlock         = 228
	lxMunlock       = 229
	lxMlockall      = 230
	lxMunlockall    = 231
	lxMincore       = 232
	lxMlock2        = 284
	lxGetcpu        = 168
	lxSetRobustList = 99
	lxGetRobustList = 100
	lxMembarrier    = 283

	lxMclCurrent  = 1 // MCL_CURRENT
	lxMclFuture   = 2 // MCL_FUTURE
	lxMclOnfault  = 4 // MCL_ONFAULT
	lxMlockOnfaul = 1 // MLOCK_ONFAULT
)

func init() {
	// getcpu reports the CPU and node the thread runs on, as the vDSO the
	// guest has does.
	regSys(lxGetcpu, func(g *dguest, a [6]uint64) int64 { return g.getcpu(a[0], a[1]) })
}

// memlock is what g may lock (can_do_mlock, mlock's limit): its
// RLIMIT_MEMLOCK in bytes, or all of memory with CAP_IPC_LOCK, and whether it
// may lock at all.
func (g *dguest) memlock() (limit uint64, may bool) {
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	if g.ps.cred.nsCapable(nil, capIpcLock) {
		return math.MaxUint64, true
	}
	limit = g.ps.rlim[rlimitMemlock].cur
	return limit, limit != 0
}
