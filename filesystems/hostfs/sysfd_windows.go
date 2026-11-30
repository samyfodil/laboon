//go:build windows

package hostfs

import "os"

func hostFd(f *os.File) int { return int(f.Fd()) }

// Windows nodes reach their objects by walking from an anchor handle and pin
// no descriptor of their own.
func closeHandleFd(int) {}

func nofileLimit() int { return 1 << 14 }
