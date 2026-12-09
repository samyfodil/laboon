//go:build darwin || windows

package sandbox

import "math"

// lcStackLimit is a stub asking its guest's RLIMIT_STACK soft limit in bytes
// (MaxInt64 for none): the stub grows the initial stack down on a fault as
// far as the limit is when it grows, and sizes it and execve's strings by
// the limit at an exec.
const lcStackLimit = 0x4c430042

func init() {
	regSys(lcStackLimit, func(g *dguest, _ [6]uint64) int64 {
		g.dfs.mu.Lock()
		cur := g.ps.rlim[rlimitStack].cur
		g.dfs.mu.Unlock()
		return int64(min(cur, math.MaxInt64))
	})
}

// setStackLimit is a setrlimit of RLIMIT_STACK on g's process, which its
// stub asks for when it needs it.
func (g *dguest) setStackLimit(uint64) {}
