//go:build !darwin

package main

import "testing"

// needHvf is for macOS, where a guest that is not a PIE needs
// Hypervisor.framework.
func needHvf(*testing.T) {}
