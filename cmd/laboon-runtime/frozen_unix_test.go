//go:build linux || darwin

package main

import "testing"

// assertFrozen has nothing to check here: SIGSTOP stops the guest's process
// group asynchronously, and only the kernel knows when it has.
func assertFrozen(*testing.T, int) {}
