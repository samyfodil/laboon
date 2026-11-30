//go:build darwin || linux

package sandbox

import "testing"

// TestFileFollowsOutsideRename is TestCwdFollowsOutsideRename with an O_PATH
// and a read description of o/p/g open across the rename: their links follow
// the file, and a linkat through the read one links it. Windows has no such
// rename to make: NTFS refuses to rename a directory above an open file, to
// any host program.
func TestFileFollowsOutsideRename(t *testing.T) { outsideRename(t, "outside-file") }
