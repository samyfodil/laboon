//go:build !darwin

package sandbox

import "testing"

// needHvf is for macOS, where some guests need Hypervisor.framework.
func needHvf(*testing.T) {}

// needLowGuest is for macOS, where some guests need Rosetta or
// Hypervisor.framework.
func needLowGuest(*testing.T) {}

// inHvf is for macOS, where some guests run in Rosetta or the hypervisor.
func inHvf(testing.TB) {}
