//go:build darwin || linux

package hostfs

import "os"

// nlinkFloor is the least link count a stat reports: the host carries the
// count, and 0 is an object with no name left.
const nlinkFloor = 0

// unlinkedPin is false: an fstat of f carries its link count.
func unlinkedPin(*os.File) bool { return false }

// holdDirOpen is set: a held directory keeps a descriptor of its own.
const holdDirOpen = true
