//go:build linux

package main

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// TestSignalReachesGuest: SIGTERM to laboon reaches the guest's handler, which
// exits 3; a guest that keeps running after it is ended by a second SIGTERM.
func TestSignalReachesGuest(t *testing.T) {
	dir := t.TempDir()
	cli, guest := filepath.Join(dir, "laboon"), filepath.Join(dir, "trapterm")
	if b, err := exec.Command("go", "build", "-o", cli, ".").CombinedOutput(); err != nil {
		t.Fatalf("build laboon: %v\n%s", err, b)
	}
	build := exec.Command("go", "build", "-o", guest, "./testdata/trapterm.go")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build guest: %v\n%s", err, b)
	}
	for _, c := range []struct {
		arg  string
		says []string
		want int
	}{{"exit", []string{"ready"}, 3}, {"hold", []string{"ready", "held"}, 125}} {
		cmd := exec.Command(cli, "-root", dir, "/trapterm", c.arg)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(out)
		// Each SIGTERM is sent once the guest has said it handled the last
		// one, so two are never pending at once and merged.
		for _, want := range c.says {
			if line, err := r.ReadString('\n'); line != want+"\n" {
				cmd.Process.Kill()
				t.Fatalf("%s: guest said %q, %v; want %q", c.arg, line, err, want)
			}
			cmd.Process.Signal(syscall.SIGTERM)
		}
		err = cmd.Wait()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != c.want {
			t.Errorf("%s: laboon ended with %v, want exit %d", c.arg, err, c.want)
		}
	}
}
