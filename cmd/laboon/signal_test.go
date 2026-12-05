package main

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// TestMain runs the test binary as laboon itself when a test starts it so.
func TestMain(m *testing.M) {
	if os.Getenv("LABOON_TEST_CLI") != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestSignalReachesGuest: a stop request to laboon (SIGTERM, or Ctrl+Break on
// Windows) reaches the guest's handler, which exits 3; a guest that keeps
// running after it is ended by a second one, and laboon exits 137 as for a
// killed guest.
func TestSignalReachesGuest(t *testing.T) {
	needHvf(t)
	dir := t.TempDir()
	guest := filepath.Join(dir, "trapterm")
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
	for _, c := range []struct {
		arg  string
		says []string
		want int
	}{{"exit", []string{"ready"}, 3}, {"hold", []string{"ready", "held"}, 137}} {
		cmd := exec.Command(os.Args[0], "-root", dir, "/trapterm", c.arg)
		cmd.Env = append(os.Environ(), "LABOON_TEST_CLI=1")
		stopGroup(cmd)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(out)
		// Each stop is sent once the guest has said it handled the last one,
		// so two are never pending at once and merged.
		for _, want := range c.says {
			if line, err := r.ReadString('\n'); line != want+"\n" {
				cmd.Process.Kill()
				t.Fatalf("%s: guest said %q, %v; want %q", c.arg, line, err, want)
			}
			if err := stop(cmd); err != nil {
				cmd.Process.Kill()
				t.Fatalf("%s: stop: %v", c.arg, err)
			}
		}
		err = cmd.Wait()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != c.want {
			t.Errorf("%s: laboon ended with %v, want exit %d", c.arg, err, c.want)
		}
	}
}
