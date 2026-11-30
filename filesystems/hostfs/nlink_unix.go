//go:build darwin || linux

package hostfs

// nlinkFloor is the least link count a stat reports: the host carries the
// count, and 0 is an object with no name left.
const nlinkFloor = 0
