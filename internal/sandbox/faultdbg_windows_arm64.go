//go:build windows && arm64

package sandbox

import "golang.org/x/sys/windows"

// faultDebug does nothing on arm64: Linux keeps no red zone below sp there,
// so the exception frame Windows writes below it corrupts nothing
// (faultdbg_windows_amd64.go).
func faultDebug(windows.Handle, *winStub, *sigRun) error { return nil }
