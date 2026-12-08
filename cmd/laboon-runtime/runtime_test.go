package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestMain runs the test binary as laboon-runtime itself when a test starts
// it so, as an engine would run the runtime.
func TestMain(m *testing.M) {
	if os.Getenv("LABOON_RUNTIME_TEST_CLI") != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type rt struct {
	t    *testing.T
	root string
}

func newRuntime(t *testing.T) *rt {
	return &rt{t: t, root: filepath.Join(t.TempDir(), "state")}
}

func (r *rt) cmd(args ...string) *exec.Cmd {
	c := exec.Command(os.Args[0], append([]string{"--root", r.root}, args...)...)
	c.Env = append(os.Environ(), "LABOON_RUNTIME_TEST_CLI=1")
	return c
}

func (r *rt) must(args ...string) {
	r.t.Helper()
	if out, err := r.cmd(args...).CombinedOutput(); err != nil {
		r.t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func (r *rt) fails(args ...string) {
	r.t.Helper()
	if out, err := r.cmd(args...).CombinedOutput(); err == nil {
		r.t.Fatalf("%s succeeded, want an error\n%s", strings.Join(args, " "), out)
	}
}

type ociState struct {
	Status string `json:"status"`
	Pid    int    `json:"pid"`
}

func (r *rt) state(id string) ociState {
	r.t.Helper()
	out, err := r.cmd("state", id).Output()
	if err != nil {
		r.t.Fatalf("state %s: %v", id, err)
	}
	var st ociState
	if err := json.Unmarshal(out, &st); err != nil {
		r.t.Fatalf("state %s: %v: %s", id, err, out)
	}
	return st
}

func (r *rt) wantStatus(id, want string) {
	r.t.Helper()
	if got := r.state(id).Status; got != want {
		r.t.Fatalf("%s is %s, want %s", id, got, want)
	}
}

// awaitStatus waits for id to report want, passing through from on the way.
// Some steps return before the state reads their end: start on Linux and
// macOS returns once the monitor is released, before it records the guest
// running, and a monitor killed there reads as running until it is reaped.
func (r *rt) awaitStatus(id, want, from string) {
	r.t.Helper()
	for {
		switch got := r.state(id).Status; got {
		case want:
			return
		case from:
		default:
			r.t.Fatalf("%s is %s, want %s", id, got, want)
		}
	}
}

func (r *rt) exitCode(id string) int {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.root, id, "state.json"))
	if err != nil {
		r.t.Fatal(err)
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		r.t.Fatal(err)
	}
	return s.ExitCode
}

// container is a created container and the read end of its stdout, which
// reads EOF once the monitor and its guest have both ended.
type container struct {
	id  string
	out *bufio.Reader
}

func (r *rt) create(bundle, id string) *container {
	r.t.Helper()
	pr, pw, err := os.Pipe()
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { pr.Close() })
	c := r.cmd("create", "--bundle", bundle, id)
	// The monitor keeps the stdio create is given: files, not pipes Run
	// would wait to drain.
	c.Stdout, c.Stderr = pw, os.Stderr
	err = c.Run()
	pw.Close()
	if err != nil {
		r.t.Fatalf("create %s: %v", id, err)
	}
	r.t.Cleanup(func() { r.cmd("delete", "--force", id).Run() })
	return &container{id: id, out: bufio.NewReader(pr)}
}

func (c *container) says(t *testing.T, want string) {
	t.Helper()
	if line, err := c.out.ReadString('\n'); line != want+"\n" {
		t.Fatalf("%s said %q, %v; want %q", c.id, line, err, want)
	}
}

func (c *container) ended(t *testing.T) {
	t.Helper()
	if rest, err := io.ReadAll(c.out); err != nil || len(rest) != 0 {
		t.Fatalf("%s: read %q, %v to its end", c.id, rest, err)
	}
}

// startRunning starts c and waits for its guest to say it is up and the state
// to read running.
func (r *rt) startRunning(c *container) {
	r.t.Helper()
	r.wantStatus(c.id, "created")
	r.must("start", c.id)
	c.says(r.t, "ready")
	r.awaitStatus(c.id, "running", "created")
}

// bundle makes an OCI bundle whose process is the trapterm guest, which says
// "ready" and exits 3 on SIGTERM.
func bundle(t *testing.T) string {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs")
	if err := os.MkdirAll(rootfs, 0o755); err != nil {
		t.Fatal(err)
	}
	guest := filepath.Join(rootfs, "trapterm")
	if staged := os.Getenv("LC_GUEST_DIR"); staged != "" {
		b, err := os.ReadFile(filepath.Join(staged, "go-trapterm-exe"))
		if err != nil {
			t.Fatalf("staged guest: %v", err)
		}
		if err := os.WriteFile(guest, b, 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		build := exec.Command("go", "build", "-o", guest, "../../testdata/trapterm")
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
		if b, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build guest: %v\n%s", err, b)
		}
	}
	spec := `{"ociVersion":"1.0.2","process":{"args":["/trapterm"],"env":["PATH=/"],"cwd":"/"},"root":{"path":"rootfs"}}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestLifecycle drives a container through create, start, pause, resume,
// kill and delete as an engine does, checking the state each step leaves.
func TestLifecycle(t *testing.T) {
	r := newRuntime(t)
	c := r.create(bundle(t), "life")
	r.startRunning(c)

	r.must("pause", c.id)
	r.wantStatus(c.id, "paused")
	assertFrozen(t, r.state(c.id).Pid)
	if runtime.GOOS == "windows" {
		r.fails("pause", c.id)
	}
	r.must("resume", c.id)
	r.wantStatus(c.id, "running")
	if runtime.GOOS == "windows" {
		r.fails("resume", c.id)
	}

	// A signal sent while the container is paused reaches the guest once it
	// is resumed.
	r.must("pause", c.id)
	r.must("kill", c.id, "TERM")
	r.must("resume", c.id)
	c.ended(t)
	r.wantStatus(c.id, "stopped")
	if code := r.exitCode(c.id); code != 3 {
		t.Errorf("exit code %d, want 3", code)
	}

	r.fails("start", c.id)
	r.must("delete", c.id)
	r.fails("state", c.id)
}

// TestKill: SIGKILL ends a running container, a running one is deleted only
// by force, and a signal laboon cannot deliver is refused.
func TestKill(t *testing.T) {
	r := newRuntime(t)
	b := bundle(t)

	c := r.create(b, "killed")
	r.startRunning(c)
	r.fails("delete", c.id)
	r.must("kill", c.id, "KILL")
	c.ended(t)
	r.awaitStatus(c.id, "stopped", "running")
	r.fails("kill", c.id, "TERM")
	r.must("delete", c.id)

	f := r.create(b, "forced")
	r.startRunning(f)
	if runtime.GOOS == "windows" {
		r.fails("kill", f.id, "USR1")
		r.wantStatus(f.id, "running")
	}
	r.must("delete", "--force", f.id)
	f.ended(t)
	r.fails("state", f.id)
}
