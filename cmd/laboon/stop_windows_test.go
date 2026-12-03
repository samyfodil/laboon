package main

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// stopGroup starts laboon in a process group of its own, which a console
// control event can be sent to without reaching the test.
func stopGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
}

// stop sends laboon Ctrl+Break, which Go reports as os.Interrupt.
func stop(cmd *exec.Cmd) error {
	return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(cmd.Process.Pid))
}
