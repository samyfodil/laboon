//go:build linux || darwin

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/samyfodil/laboon"
)

const defaultStateRoot = "/run/laboon-runtime"

// detachCmd starts cmd in a session of its own, so it outlives the engine's call.
func detachCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// cmdPause and cmdResume freeze and thaw the container by SIGSTOP/SIGCONT on the
// guest's host process group.
func cmdPause(root string, args []string) int {
	s, err := loadState(root, lastArg(args))
	if err != nil {
		die(err)
	}
	if s.GuestPid <= 0 {
		die(fmt.Errorf("container %q has no running process to pause", s.ID))
	}
	if err := syscall.Kill(-s.GuestPid, syscall.SIGSTOP); err != nil {
		die(err)
	}
	s.Status = "paused"
	s.save(root)
	return 0
}

func cmdResume(root string, args []string) int {
	s, err := loadState(root, lastArg(args))
	if err != nil {
		die(err)
	}
	if s.GuestPid <= 0 {
		die(fmt.Errorf("container %q has no process to resume", s.ID))
	}
	if err := syscall.Kill(-s.GuestPid, syscall.SIGCONT); err != nil {
		die(err)
	}
	s.Status = "running"
	s.save(root)
	return 0
}

// save replaces the state file whole, so a concurrent state call never reads
// it half written.
func (s *state) save(root string) error {
	b, _ := json.Marshal(s)
	dir := stateDir(root, s.ID)
	f, err := os.CreateTemp(dir, "state-*.json")
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr == nil {
		werr = os.Rename(f.Name(), filepath.Join(dir, "state.json"))
	}
	if werr != nil {
		os.Remove(f.Name())
	}
	return werr
}

func alive(pid int) bool { return pid > 0 && syscall.Kill(pid, 0) == nil }

// cmdCreate prepares a container and leaves it held at a start barrier: a
// detached monitor process is forked that waits on a fifo until start, then runs
// the workload. The engine then calls start, state, kill and delete.
func cmdCreate(root string, args []string) int {
	c := parseCreate(root, args)
	fifo := filepath.Join(c.dir, "exec.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		die(err)
	}
	s := &state{OCIVersion: "1.0.2", ID: c.id, Status: "creating", Bundle: c.bundle, Rootfs: c.rootfs}
	s.save(root)

	// The container's stdio: a pty slave for a terminal container (the engine
	// gets the master over the console socket), else the stdio the engine gave us
	// (its fifos). The detached monitor inherits it and survives via its session.
	stdin, stdout, stderr := os.Stdin, os.Stdout, os.Stderr
	if c.consoleSocket != "" {
		slave, err := setupConsole(c.consoleSocket)
		if err != nil {
			os.RemoveAll(c.dir)
			die(err)
		}
		stdin, stdout, stderr = slave, slave, slave
	}
	self, _ := os.Executable()
	cmd := exec.Command(self, "__monitor", root, c.id)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	detachCmd(cmd)
	if err := cmd.Start(); err != nil {
		os.RemoveAll(c.dir)
		die(err)
	}
	s.Pid, s.Status = cmd.Process.Pid, "created"
	s.save(root)
	if c.pidFile != "" {
		os.WriteFile(c.pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o644)
	}
	cmd.Process.Release()
	return 0
}

// cmdMonitor is the detached container monitor: it waits on the start fifo, runs
// the workload through laboon, forwards signals to the guest, and records the
// exit. It is re-exec'd by create and is not a user-facing command.
func cmdMonitor(args []string) int {
	if len(args) < 2 {
		return 1
	}
	root, id := args[0], args[1]
	s, err := loadState(root, id)
	if err != nil {
		return 1
	}
	spec, rootfs, err := loadSpec(s.Bundle)
	if err != nil {
		return 1
	}
	// Block until start opens the fifo for writing.
	f, err := os.OpenFile(filepath.Join(stateDir(root, id), "exec.fifo"), os.O_RDONLY, 0)
	if err != nil {
		return 1
	}
	var one [1]byte
	f.Read(one[:])
	f.Close()

	prog, opts := specOptions(spec, rootfs, os.Stdin, os.Stdout, os.Stderr)
	proc, err := laboon.Start(context.Background(), prog, opts...)
	if err != nil {
		s.Status = "stopped"
		s.ExitCode = 1
		s.save(root)
		return 1
	}
	// Record the guest's host leader pid (its own process group) once the stub is
	// up, so pause/unpause can SIGSTOP/SIGCONT it.
	for i := 0; i < 500 && proc.Pid() == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	s.GuestPid = proc.Pid()
	s.Status = "running"
	s.save(root)

	// Forward catchable signals (kill sends them to us) to the guest's init.
	sigc := make(chan os.Signal, 4)
	signal.Notify(sigc, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2)
	go func() {
		for sig := range sigc {
			proc.Signal(sig)
		}
	}()

	code, _ := proc.Wait()
	plans.Sync()
	s.Status, s.ExitCode = "stopped", code
	s.save(root)
	return code // the shim reaps the monitor; its exit status is the container's
}

func cmdStart(root string, args []string) int {
	id := lastArg(args)
	s, err := loadState(root, id)
	if err != nil {
		die(err)
	}
	if s.Status != "created" {
		die(fmt.Errorf("container %q is %s, not created", id, s.Status))
	}
	// Opening the fifo for writing releases the monitor blocked on the read.
	f, err := os.OpenFile(filepath.Join(stateDir(root, id), "exec.fifo"), os.O_WRONLY, 0)
	if err != nil {
		die(err)
	}
	f.Write([]byte{0})
	f.Close()
	return 0
}

// signalContainer sends sig to the monitor, which forwards the catchable ones
// to the guest's init.
func signalContainer(root string, s *state, sig syscall.Signal) error {
	return syscall.Kill(s.Pid, sig)
}

func killContainer(root string, s *state) error {
	return syscall.Kill(s.Pid, syscall.SIGKILL)
}

func parseSignal(s string) syscall.Signal {
	s = strings.TrimPrefix(strings.ToUpper(s), "SIG")
	switch s {
	case "TERM":
		return syscall.SIGTERM
	case "KILL", "9":
		return syscall.SIGKILL
	case "INT", "2":
		return syscall.SIGINT
	case "HUP", "1":
		return syscall.SIGHUP
	case "QUIT", "3":
		return syscall.SIGQUIT
	case "USR1":
		return syscall.SIGUSR1
	case "USR2":
		return syscall.SIGUSR2
	case "15":
		return syscall.SIGTERM
	}
	if n, err := strconv.Atoi(s); err == nil {
		return syscall.Signal(n)
	}
	return 0
}
