//go:build windows

package hostfs

import (
	"errors"
	"os"
)

func hostFd(f *os.File) int { return int(f.Fd()) }

// Windows nodes reach their objects by walking from an anchor handle and pin
// no descriptor of their own.
func closeHandleFd(int) {}

func dupHandleFd(*os.File) (int, error) { return -1, errors.ErrUnsupported }

func nofileLimit() int { return 1 << 14 }
