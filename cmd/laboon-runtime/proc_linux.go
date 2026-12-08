package main

import (
	"os"
	"strconv"
	"strings"
)

// procStart reports when process pid started, in clock ticks since boot,
// and whether it is still running: a zombie is not.
func procStart(pid int) (int64, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	// The fields after the parenthesized command name start at the state,
	// field 3; the start time is field 22.
	i := strings.LastIndexByte(string(b), ')')
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 || f[0] == "Z" || f[0] == "X" {
		return 0, false
	}
	born, err := strconv.ParseInt(f[19], 10, 64)
	return born, err == nil
}
