package sandbox

import "testing"

// Opening a socket or a driverless block device is ENXIO; a FIFO end's and an
// opened directory's fstat are their node's.
func TestSpecialOpen(t *testing.T) { runC(t, "specialopen.c", "SPECIALOPEN-OK") }

// memfd seals hold for write, pwrite, writev and ftruncate; a linked
// O_TMPFILE file keeps its bytes.
func TestMemfdSeals(t *testing.T) { runC(t, "memfdseal.c", "MEMFDSEAL-OK") }
