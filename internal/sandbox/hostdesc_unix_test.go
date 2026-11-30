//go:build linux || darwin

package sandbox

import "os"

// hostDescriptors is the number of descriptors the test process has open.
func hostDescriptors() int {
	ents, err := os.ReadDir("/dev/fd")
	if err != nil {
		return -1
	}
	return len(ents)
}
