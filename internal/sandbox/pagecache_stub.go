//go:build darwin || windows

package sandbox

import "errors"

// The stubs keep a lazy mapping's page states, and closing a page in every
// stub that maps it is not wired yet: nothing is reclaimed.
const reclaims = false

func (sb *shBacking) closeAcross(ps []int64) {}

func (sb *shBacking) punchLocked(off, n int64) error { return errors.ErrUnsupported }
