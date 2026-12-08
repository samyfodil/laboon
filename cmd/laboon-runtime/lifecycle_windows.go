//go:build windows

package main

// On Windows the detached monitor serves its container on a named pipe: start
// releases it from the start barrier, kill has laboon signal the guest's init,
// and pause and resume suspend and resume every thread of the stub processes
// the monitor runs the guest in. Once create has returned, only the monitor
// writes the state file, under the lock its requests hold, until it exits.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/samyfodil/laboon"
	"golang.org/x/sys/windows"
)

var defaultStateRoot = stateRoot()

// stateRoot keeps state under the user's local app data when --root is not
// given, beside the laboon CLI's caches.
func stateRoot() string {
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "laboon", "runtime")
}

// detachCmd starts cmd in a process group of its own and with no console, so
// it outlives the engine's call and no console event of the engine's reaches it.
func detachCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
}

func (s *state) save(root string) error {
	b, _ := json.Marshal(s)
	return os.WriteFile(filepath.Join(stateDir(root, s.ID), "state.json"), b, 0o600)
}

// procStart reports when process pid started, and whether it is still
// running.
func procStart(pid int) (int64, bool) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	if ev, err := windows.WaitForSingleObject(h, 0); err != nil || ev == windows.WAIT_OBJECT_0 {
		return 0, false
	}
	born, err := startTime(h)
	return born, err == nil
}

// cmdCreate prepares a container and leaves it held at a start barrier: a
// detached monitor is started that serves the container's pipe, and create
// returns once it does.
func cmdCreate(root string, args []string) int {
	c := parseCreate(root, args)
	fail := func(err error) {
		os.RemoveAll(c.dir)
		die(err)
	}
	if c.consoleSocket != "" {
		if _, err := setupConsole(c.consoleSocket); err != nil {
			fail(err)
		}
	}
	s := &state{OCIVersion: "1.0.2", ID: c.id, Status: "creating", Bundle: c.bundle, Rootfs: c.rootfs,
		Pipe: `\\.\pipe\laboon-runtime-` + rand.Text()}
	if err := s.save(root); err != nil {
		fail(err)
	}
	self, err := os.Executable()
	if err != nil {
		fail(err)
	}
	// The monitor writes a byte to ready once it serves the pipe; ready reads
	// EOF instead if it ends first.
	ready, w, err := os.Pipe()
	if err != nil {
		fail(err)
	}
	defer ready.Close()
	wh := windows.Handle(w.Fd())
	if err := windows.SetHandleInformation(wh, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		fail(err)
	}
	cmd := exec.Command(self, "__monitor", root, c.id, strconv.FormatUint(uint64(wh), 16))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	detachCmd(cmd)
	cmd.SysProcAttr.AdditionalInheritedHandles = []syscall.Handle{syscall.Handle(wh)}
	err = cmd.Start()
	w.Close()
	if err != nil {
		fail(err)
	}
	// Until Release, the process handle keeps the monitor's pid, so this is
	// its start time.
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

func cmdStart(root string, args []string) int {
	id := lastArg(args)
	s, err := loadState(root, id)
	if err != nil {
		die(err)
	}
	if s.Status != "created" {
		die(fmt.Errorf("container %q is %s, not created", id, s.Status))
	}
	if err := request(s, "start"); err != nil {
		die(err)
	}
	return 0
}

func cmdPause(root string, args []string) int {
	s, err := loadState(root, lastArg(args))
	if err != nil {
		die(err)
	}
	if s.Status != "running" || !s.alive() {
		die(fmt.Errorf("container %q is not running", s.ID))
	}
	if err := request(s, "pause"); err != nil {
		die(err)
	}
	return 0
}

func cmdResume(root string, args []string) int {
	s, err := loadState(root, lastArg(args))
	if err != nil {
		die(err)
	}
	if s.Status != "paused" || !s.alive() {
		die(fmt.Errorf("container %q is not paused", s.ID))
	}
	if err := request(s, "resume"); err != nil {
		die(err)
	}
	return 0
}

// signalContainer ends the container for SIGKILL and otherwise has the monitor
// deliver sig to the guest's init.
func signalContainer(root string, s *state, sig syscall.Signal) error {
	if sig < 0 {
		return errors.New("kill: unknown signal")
	}
	if sig == syscall.SIGKILL {
		return killContainer(root, s)
	}
	return request(s, "signal "+strconv.Itoa(int(sig)))
}

// killContainer terminates the monitor, whose end takes the run's stubs with
// it, and records the container stopped as by SIGKILL unless the monitor got
// to record its own end.
func killContainer(root string, s *state) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(s.Pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := windows.TerminateProcess(h, 128+9); err != nil {
		return err
	}
	windows.WaitForSingleObject(h, windows.INFINITE)
	cur, err := loadState(root, s.ID)
	if err != nil {
		cur = s
	}
	if cur.Status != "stopped" {
		cur.Status, cur.ExitCode = "stopped", 128+9
		return cur.save(root)
	}
	return nil
}

// linuxSignals are the Linux signal numbers by name. kill passes the guest the
// Linux number, which laboon delivers or refuses with EINVAL.
var linuxSignals = map[string]int{
	"HUP": 1, "INT": 2, "QUIT": 3, "ILL": 4, "TRAP": 5, "ABRT": 6, "IOT": 6, "BUS": 7,
	"FPE": 8, "KILL": 9, "USR1": 10, "SEGV": 11, "USR2": 12, "PIPE": 13, "ALRM": 14,
	"TERM": 15, "STKFLT": 16, "CHLD": 17, "CONT": 18, "STOP": 19, "TSTP": 20, "TTIN": 21,
	"TTOU": 22, "URG": 23, "XCPU": 24, "XFSZ": 25, "VTALRM": 26, "PROF": 27, "WINCH": 28,
	"IO": 29, "POLL": 29, "PWR": 30, "SYS": 31,
}

// parseSignal returns the Linux signal s names, or -1 for no signal.
func parseSignal(s string) syscall.Signal {
	s = strings.TrimPrefix(strings.ToUpper(s), "SIG")
	if n, ok := linuxSignals[s]; ok {
		return syscall.Signal(n)
	}
	if n, err := strconv.Atoi(s); err == nil {
		return syscall.Signal(n)
	}
	return -1
}

// A monitor is the detached process create starts: it runs the container's
// guest in-process and serves the requests the other commands make on its pipe.
type monitor struct {
	root, id string
	spec     *Spec
	rootfs   string

	mu   sync.Mutex // held for a request, and for good once the run has ended
	proc *laboon.Process
	held map[uint32]windows.Handle // the threads pause suspended
}

// cmdMonitor serves the container until its guest ends, and exits with the
// guest's status. It is started by create and is not a user-facing command.
func cmdMonitor(args []string) int {
	if len(args) < 3 {
		return 1
	}
	ready, err := strconv.ParseUint(args[2], 16, 64)
	if err != nil {
		return 1
	}
	m := &monitor{root: args[0], id: args[1]}
	s, err := loadState(m.root, m.id)
	if err != nil {
		return 1
	}
	if m.spec, m.rootfs, err = loadSpec(s.Bundle); err != nil {
		return 1
	}
	l, err := listenPipe(s.Pipe)
	if err != nil {
		return 1
	}
	r := os.NewFile(uintptr(ready), "ready")
	r.Write([]byte{0})
	r.Close()
	for {
		h, err := l.accept()
		if err != nil {
			break
		}
		if h != 0 {
			m.serve(h)
		}
	}
	m.mu.Lock()
	m.update(func(s *state) { s.Status, s.ExitCode = "stopped", 1 })
	return 1
}

// update applies f to the state on disk, which create has finished writing by
// the time the monitor serves anything.
func (m *monitor) update(f func(*state)) error {
	s, err := loadState(m.root, m.id)
	if err != nil {
		return err
	}
	f(s)
	return s.save(m.root)
}

// serve answers the request on pipe h: "+" for done, or "-" and why not. A
// request that ends the monitor is answered first.
func (m *monitor) serve(h windows.Handle) {
	defer windows.CloseHandle(h)
	var buf [256]byte
	var n uint32
	if windows.ReadFile(h, buf[:], &n, nil) != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	exit, err := m.do(string(buf[:n]))
	reply := "+"
	if err != nil {
		reply = "-" + err.Error()
	}
	if windows.WriteFile(h, []byte(reply), &n, nil) == nil {
		windows.FlushFileBuffers(h)
	}
	if exit >= 0 {
		os.Exit(exit)
	}
}

// do carries out req and returns the status to exit with after the reply, or
// -1 to go on.
func (m *monitor) do(req string) (int, error) {
	verb, arg, _ := strings.Cut(req, " ")
	switch verb {
	case "start":
		if m.proc != nil {
			return -1, fmt.Errorf("container %q is already started", m.id)
		}
		prog, opts := specOptions(m.spec, m.rootfs, os.Stdin, os.Stdout, os.Stderr)
		proc, err := laboon.Start(context.Background(), prog, opts...)
		if err != nil {
			m.update(func(s *state) { s.Status, s.ExitCode = "stopped", 1 })
			return 1, err
		}
		m.proc = proc
		go m.wait()
		<-proc.Started()
		return -1, m.update(func(s *state) { s.Status = "running" })
	case "signal":
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > 64 {
			return -1, fmt.Errorf("bad signal %q", arg)
		}
		if m.proc == nil {
			// A signal before the guest runs ends the container, as one to
			// a held runc init does.
			m.update(func(s *state) { s.Status, s.ExitCode = "stopped", 128+n })
			return 128 + n, nil
		}
		err = m.proc.Signal(syscall.Signal(n))
		if errors.Is(err, syscall.ESRCH) {
			// The guest has ended, or its run did before it started.
			m.proc.Kill()
			return -1, nil
		}
		if err != nil {
			return -1, fmt.Errorf("signal %d is not supported on Windows: %w", n, err)
		}
		return -1, nil
	case "pause":
		if m.proc == nil {
			return -1, fmt.Errorf("container %q is not running", m.id)
		}
		if m.held == nil {
			held, err := freeze()
			if err != nil {
				return -1, err
			}
			m.held = held
		}
		return -1, m.update(func(s *state) { s.Status = "paused" })
	case "resume":
		thaw(m.held)
		m.held = nil
		return -1, m.update(func(s *state) { s.Status = "running" })
	}
	return -1, fmt.Errorf("unknown request %q", req)
}

// wait records the guest's end and exits with its status, once no request is
// being served.
func (m *monitor) wait() {
	code, _ := m.proc.Wait()
	plans.Sync()
	m.mu.Lock()
	m.update(func(s *state) { s.Status, s.ExitCode = "stopped", code })
	os.Exit(code)
}

// pipeListener serves a named pipe one client at a time, always with an
// instance up that the next client connects to (or waits on), so the pipe
// never reads as gone while the monitor lives.
type pipeListener struct {
	name *uint16
	sa   *windows.SecurityAttributes
	next windows.Handle
}

// listenPipe makes the first instance of the pipe name, which only this user
// (and the system) can open, and fails if the name is already taken.
func listenPipe(name string) (*pipeListener, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	l := &pipeListener{name: p, sa: &windows.SecurityAttributes{SecurityDescriptor: sd}}
	l.sa.Length = uint32(unsafe.Sizeof(*l.sa))
	if l.next, err = l.instance(windows.FILE_FLAG_FIRST_PIPE_INSTANCE); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *pipeListener) instance(flags uint32) (windows.Handle, error) {
	return windows.CreateNamedPipe(l.name, windows.PIPE_ACCESS_DUPLEX|flags,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, l.sa)
}

// accept waits for a client and returns its instance once the next one is
// up; it returns 0 for a client that went away before it was served.
func (l *pipeListener) accept() (windows.Handle, error) {
	h := l.next
	cerr := windows.ConnectNamedPipe(h, nil)
	next, err := l.instance(0)
	if err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	l.next = next
	if cerr != nil && cerr != windows.ERROR_PIPE_CONNECTED {
		windows.CloseHandle(h)
		return 0, nil
	}
	return h, nil
}

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procSuspendThread        = kernel32.NewProc("SuspendThread")
	procGetProcessIdOfThread = kernel32.NewProc("GetProcessIdOfThread")
	procWaitNamedPipeW       = kernel32.NewProc("WaitNamedPipeW")
)

// request sends req to the container's monitor and returns its answer.
func request(s *state, req string) error {
	gone := fmt.Errorf("container %q is not running", s.ID)
	h, err := dialPipe(s.Pipe)
	if err != nil {
		return gone
	}
	defer windows.CloseHandle(h)
	var n uint32
	if windows.WriteFile(h, []byte(req), &n, nil) != nil {
		return gone
	}
	var reply []byte
	var buf [512]byte
	for windows.ReadFile(h, buf[:], &n, nil) == nil {
		reply = append(reply, buf[:n]...)
	}
	switch {
	case len(reply) == 0:
		return gone // the monitor ended before it answered
	case reply[0] == '-':
		return errors.New(string(reply[1:]))
	}
	return nil
}

// dialPipe opens the pipe name, waiting while every instance is taken.
func dialPipe(name string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	for {
		h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err != windows.ERROR_PIPE_BUSY {
			return h, err
		}
		const waitForever = 0xffffffff // NMPWAIT_WAIT_FOREVER
		procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(p)), waitForever)
	}
}

// freeze suspends every thread of the stubs this process runs guests in, and
// keeps at it until a pass finds none it has not suspended, so a stub or
// thread started while it works is caught too. It returns the threads, held
// open, for thaw.
func freeze() (map[uint32]windows.Handle, error) {
	held := map[uint32]windows.Handle{}
	for {
		found, err := freezePass(held)
		if err != nil {
			thaw(held)
			return nil, err
		}
		if !found {
			return held, nil
		}
	}
}

func thaw(held map[uint32]windows.Handle) {
	for _, h := range held {
		windows.ResumeThread(h)
		windows.CloseHandle(h)
	}
}

// freezePass suspends the threads of the stubs that are not in held yet,
// adds them, and reports whether there were any.
func freezePass(held map[uint32]windows.Handle) (bool, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS|windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(snap)
	stubs, err := childProcesses(snap)
	defer func() {
		for _, h := range stubs {
			windows.CloseHandle(h)
		}
	}()
	if err != nil {
		return false, err
	}
	found := false
	te := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err := windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if _, ok := stubs[te.OwnerProcessID]; !ok {
			continue
		}
		if _, ok := held[te.ThreadID]; ok {
			continue
		}
		h, err := suspendThread(te.ThreadID, te.OwnerProcessID)
		if err != nil {
			return found, err
		}
		if h != 0 {
			held[te.ThreadID] = h
			found = true
		}
	}
	return found, nil
}

// childProcesses opens the processes this one started: their parent pid in
// the snapshot is this process's, and they started no earlier than it, which
// a process left by an earlier holder of the pid cannot have. The handles
// keep their pids from naming another process while they are open.
func childProcesses(snap windows.Handle) (map[uint32]windows.Handle, error) {
	self := windows.GetCurrentProcessId()
	born, err := startTime(windows.CurrentProcess())
	if err != nil {
		return nil, err
	}
	kids := map[uint32]windows.Handle{}
	pe := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if pe.ParentProcessID != self || pe.ProcessID == self {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pe.ProcessID)
		if err == windows.ERROR_INVALID_PARAMETER {
			continue // it has exited
		}
		if err != nil {
			return kids, fmt.Errorf("process %d: %w", pe.ProcessID, err)
		}
		if t, err := startTime(h); err != nil || t < born {
			windows.CloseHandle(h)
			continue
		}
		kids[pe.ProcessID] = h
	}
	return kids, nil
}

func startTime(h windows.Handle) (int64, error) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return 0, err
	}
	return created.Nanoseconds(), nil
}

// suspendThread suspends thread tid of process pid and returns it held open,
// or 0 if it has exited or its id now names another process's thread.
func suspendThread(tid, pid uint32) (windows.Handle, error) {
	h, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|windows.THREAD_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, tid)
	if err == windows.ERROR_INVALID_PARAMETER {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("thread %d: %w", tid, err)
	}
	if owner, _, _ := procGetProcessIdOfThread.Call(uintptr(h)); uint32(owner) != pid {
		windows.CloseHandle(h)
		return 0, nil
	}
	if n, _, e := procSuspendThread.Call(uintptr(h)); uint32(n) == 0xffffffff {
		ev, werr := windows.WaitForSingleObject(h, 0)
		windows.CloseHandle(h)
		if werr == nil && ev == windows.WAIT_OBJECT_0 {
			return 0, nil
		}
		return 0, fmt.Errorf("suspend thread %d: %w", tid, e)
	}
	return h, nil
}
