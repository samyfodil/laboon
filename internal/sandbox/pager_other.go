//go:build windows

package sandbox

// pagerFault reports no lazy mapping: these hosts fill a non-host file's
// backing whole when it is first mapped.
func (g *dguest) pagerFault(addr uint64) (bool, int) { return false, 0 }

func (g *dguest) pageInOut(addr, n uint64) {}
