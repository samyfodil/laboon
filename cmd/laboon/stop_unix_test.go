//go:build linux || darwin

package main

import (
	"os/exec"
	"syscall"
)

func stopGroup(*exec.Cmd) {}

// stop asks laboon to stop as a service manager does.
func stop(cmd *exec.Cmd) error { return cmd.Process.Signal(syscall.SIGTERM) }
