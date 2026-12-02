//go:build !darwin

package sandbox

import "testing"

// needHvf is for macOS, where some guests need Hypervisor.framework.
func needHvf(*testing.T) {}
