package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

// needHvf skips a test whose guest is not a PIE on a Mac without
// Hypervisor.framework, such as a virtual machine that does not nest it.
func needHvf(t *testing.T) {
	t.Helper()
	if v, err := unix.SysctlUint32("kern.hv_support"); err != nil || v == 0 {
		t.Skip("the guest needs Hypervisor.framework, which this host does not offer")
	}
}
