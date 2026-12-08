package main

import "golang.org/x/sys/unix"

// procStart reports when process pid started, in microseconds since the
// epoch, and whether it is still running: a zombie is not.
func procStart(pid int) (int64, bool) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || k.Proc.P_pid != int32(pid) || k.Proc.P_stat == 5 { // SZOMB
		return 0, false
	}
	t := k.Proc.P_starttime
	return int64(t.Sec)*1e6 + int64(t.Usec), true
}
