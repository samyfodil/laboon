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

// cmdCreate prepares a container and leaves it held at a start barrier: a
// detached monitor process is forked that waits on a fifo until start, then runs
// the workload, and create returns once it waits there. The engine then calls
// start, state, kill and delete.
func cmdCreate(root string, args []string) int {
	c := parseCreate(root, args)
	for _, name := range []string{"exec.fifo", "started.fifo"} {
		if err := syscall.Mkfifo(filepath.Join(c.dir, name), 0o600); err != nil {
			die(err)
		}
	}
	s := &state{OCIVersion: "1.0.2", ID: c.id, Status: "creating", Bundle: c.bundle, Rootfs: c.rootfs}
	s.save(root)
	fail := func(err error) {
		os.RemoveAll(c.dir)
		die(err)
	}

	// The container's stdio: a pty slave for a terminal container (the engine
	// gets the master over the console socket), else the stdio the engine gave us
	// (its fifos). The detached monitor inherits it and survives via its session.
	stdin, stdout, stderr := os.Stdin, os.Stdout, os.Stderr
	if c.consoleSocket != "" {
		slave, err := setupConsole(c.consoleSocket)
		if err != nil {
			fail(err)
		}
		stdin, stdout, stderr = slave, slave, slave
	}
	// The monitor writes a byte to ready (its fd 3) once it waits at the
	// barrier; ready reads EOF instead if it ends first.
	ready, w, err := os.Pipe()
	if err != nil {
		fail(err)
	}
	defer ready.Close()
	self, _ := os.Executable()
	cmd := exec.Command(self, "__monitor", root, c.id)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.ExtraFiles = []*os.File{w}
	detachCmd(cmd)
	err = cmd.Start()
	w.Close()
	if err != nil {
		fail(err)
	}
	// Unreaped, the monitor keeps its pid, so this is its start time.
	born, _ := procStart(cmd.Process.Pid)
	var one [1]byte
	if n, err := ready.Read(one[:]); n != 1 {
		cmd.Wait()
		fail(fmt.Errorf("container %q: the monitor ended before it was ready: %v", c.id, err))
	}
	s.Pid, s.MonitorStart, s.Status = cmd.Process.Pid, born, "created"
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
//
// It holds exec.fifo and started.fifo open for reading and writing from
// before create returns until it is done with them, so start's opens never
// block: start writes a byte to exec.fifo, and the monitor answers on
// started.fifo once it has recorded the guest running, or start reads EOF
// there if the monitor ends first.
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
	dir := stateDir(root, id)
	execf, err := os.OpenFile(filepath.Join(dir, "exec.fifo"), os.O_RDWR, 0)
	if err != nil {
		return 1
	}
	started, err := os.OpenFile(filepath.Join(dir, "started.fifo"), os.O_RDWR, 0)
	if err != nil {
		return 1
	}
	ready := os.NewFile(3, "ready")
	ready.Write([]byte{0})
	ready.Close()
	var one [1]byte
	execf.Read(one[:])
	execf.Close()
	// create has recorded the monitor since it was loaded.
	if s, err = loadState(root, id); err != nil {
		return 1
	}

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
	<-proc.Started()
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
	started.Write([]byte{0})
	started.Close()

	code, _ := proc.Wait()
	plans.Sync()
	s.Status, s.ExitCode = "stopped", code
	s.save(root)
	return code // the shim reaps the monitor; its exit status is the container's
}

// cmdStart releases the monitor and returns once it has recorded the guest
// running.
func cmdStart(root string, args []string) int {
	id := lastArg(args)
	s, err := loadState(root, id)
	if err != nil {
		die(err)
	}
	if s.Status != "created" {
		die(fmt.Errorf("container %q is %s, not created", id, s.Status))
	}
	dir := stateDir(root, id)
	started, err := openFifo(filepath.Join(dir, "started.fifo"), syscall.O_RDONLY)
	if err != nil {
		die(err)
	}
	defer started.Close()
	f, err := openFifo(filepath.Join(dir, "exec.fifo"), syscall.O_WRONLY)
	if err != nil {
		die(fmt.Errorf("container %q is not running", id)) // ENXIO: no monitor reads it
	}
	f.Write([]byte{0})
	f.Close()
	var one [1]byte
	if n, err := started.Read(one[:]); n != 1 {
		die(fmt.Errorf("container %q did not start: %v", id, err))
	}
	return 0
}

// openFifo opens fifo name without waiting for its other end, failing with
// ENXIO for a write end no one reads, and leaves it for blocking I/O.
func openFifo(name string, mode int) (*os.File, error) {
	fd, err := syscall.Open(name, mode|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.SetNonblock(fd, false); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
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
