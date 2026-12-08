package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// state is what laboon-runtime persists per container so the create/start/kill/
// delete calls (made as separate processes) share one view.
type state struct {
	OCIVersion   string `json:"ociVersion"`
	ID           string `json:"id"`
	Pid          int    `json:"pid"`                    // the detached monitor's host pid
	MonitorStart int64  `json:"monitorStart,omitempty"` // and its start time, as procStart reports it
	GuestPid     int    `json:"guestPid"`               // the guest's host leader pid, for pause/unpause
	Status       string `json:"status"`
	Bundle       string `json:"bundle"`
	Rootfs       string `json:"rootfs"`
	ExitCode     int    `json:"exitCode"`
	Pipe         string `json:"pipe,omitempty"` // the monitor's control pipe (Windows)
}

// alive reports whether the container's monitor is still running: its pid
// names a live process that started when the monitor did.
func (s *state) alive() bool {
	if s.Pid <= 0 {
		return false
	}
	born, ok := procStart(s.Pid)
	return ok && (s.MonitorStart == 0 || born == s.MonitorStart)
}

func stateDir(root, id string) string { return filepath.Join(root, id) }

func loadState(root, id string) (*state, error) {
	b, err := os.ReadFile(filepath.Join(stateDir(root, id), "state.json"))
	if err != nil {
		return nil, fmt.Errorf("container %q does not exist", id)
	}
	var s state
	return &s, json.Unmarshal(b, &s)
}

// createReq is a parsed create call whose state directory now exists.
type createReq struct {
	id, dir, bundle, rootfs string
	pidFile, consoleSocket  string
}

func parseCreate(root string, args []string) createReq {
	fs := flag.NewFlagSet("create", flag.ExitOnError)
	bundle := fs.String("bundle", ".", "path to the OCI bundle")
	pidFile := fs.String("pid-file", "", "write the monitor pid here")
	consoleSocket := fs.String("console-socket", "", "socket to pass the terminal master to")
	// Flags the containerd shim and runc CLI also pass; accepted and ignored so
	// the runtime is a drop-in.
	fs.Bool("no-pivot", false, "")
	fs.Bool("no-new-keyring", false, "")
	fs.Int("preserve-fds", 0, "")
	fs.Parse(args)
	id := fs.Arg(0)
	if id == "" {
		die(fmt.Errorf("create: no container id"))
	}
	if _, err := os.Stat(stateDir(root, id)); err == nil {
		die(fmt.Errorf("container %q already exists", id))
	}
	abs, err := filepath.Abs(*bundle)
	if err != nil {
		die(err)
	}
	_, rootfs, err := loadSpec(abs)
	if err != nil {
		die(err)
	}
	dir := stateDir(root, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		die(err)
	}
	return createReq{id: id, dir: dir, bundle: abs, rootfs: rootfs, pidFile: *pidFile, consoleSocket: *consoleSocket}
}

func cmdState(root string, args []string) int {
	id := lastArg(args)
	s, err := loadState(root, id)
	if err != nil {
		die(err)
	}
	// A monitor that ended without recording it (killed, say) leaves the
	// container stopped all the same.
	status := s.Status
	switch status {
	case "created", "running", "paused":
		if !s.alive() {
			status = "stopped"
		}
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{
		"ociVersion": s.OCIVersion,
		"id":         s.ID,
		"status":     status,
		"pid":        s.Pid,
		"bundle":     s.Bundle,
	})
	return 0
}

func cmdKill(root string, args []string) int {
	var pos []string // runc kill is `<id> [signal]`, after any flags (--all)
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
		}
	}
	id := ""
	if len(pos) > 0 {
		id = pos[0]
	}
	sig := syscall.SIGTERM
	if len(pos) > 1 {
		if p := parseSignal(pos[1]); p != 0 {
			sig = p
		}
	}
	s, err := loadState(root, id)
	if err != nil {
		die(err)
	}
	if !s.alive() {
		die(fmt.Errorf("container %q is not running", id))
	}
	if err := signalContainer(root, s, sig); err != nil {
		die(err)
	}
	return 0
}

func cmdDelete(root string, args []string) int {
	fs := flag.NewFlagSet("delete", flag.ExitOnError)
	force := fs.Bool("force", false, "kill the container if it is still running")
	fs.Parse(args)
	id := fs.Arg(0)
	s, err := loadState(root, id)
	if err != nil {
		if *force {
			return 0
		}
		die(err)
	}
	if s.alive() {
		if !*force {
			die(fmt.Errorf("container %q is still running", id))
		}
		killContainer(root, s)
	}
	os.RemoveAll(stateDir(root, id))
	return 0
}

// cmdFeatures prints the runtime features document an engine queries.
func cmdFeatures() int {
	json.NewEncoder(os.Stdout).Encode(map[string]any{
		"ociVersionMin": "1.0.0",
		"ociVersionMax": "1.2.0",
		"hooks":         []string{},
		"mountOptions":  []string{"rbind", "bind", "ro", "rw"},
		"annotations":   map[string]string{"org.laboon.runtime": "laboon"},
	})
	return 0
}

// lastArg returns the final non-flag argument (the container id).
func lastArg(args []string) string {
	for i := len(args) - 1; i >= 0; i-- {
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return ""
}
