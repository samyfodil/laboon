package sandbox

import (
	"bufio"
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestChanNotDumped: every stub mapping of the channel memfd is excluded from
// a core dump. The ranges are sparse terabytes and the kernel faults in each
// page of a shared mapping it dumps, so a guest killed with a core-dumping
// signal (the seccomp backstop's SIGSYS) would otherwise fill the host's
// memory before the dump ends.
func TestChanNotDumped(t *testing.T) {
	root, exe := guestRoot(t, "sigwait")
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	ctrl := &Control{}
	done := make(chan error, 1)
	go func() {
		_, err := Run(context.Background(), exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: pw, Control: ctrl})
		pw.Close()
		done <- err
	}()
	buf := make([]byte, len("READY"))
	if _, err := io.ReadFull(pr, buf); err != nil || string(buf) != "READY" {
		t.Fatalf("guest readiness = %q err=%v", buf, err)
	}
	f, err := os.Open("/proc/" + strconv.Itoa(ctrl.Pid()) + "/smaps")
	if err != nil {
		t.Fatal(err)
	}
	var chans, dumped []string
	cur := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		fs := strings.Fields(l)
		switch {
		case len(fs) >= 5 && strings.Contains(fs[0], "-"):
			cur = ""
			if len(fs) >= 6 && strings.HasPrefix(fs[5], "/memfd:lc-chan") {
				cur = fs[0]
				chans = append(chans, cur)
			}
		case cur != "" && strings.HasPrefix(l, "VmFlags:") && !strings.Contains(l+" ", " dd "):
			dumped = append(dumped, cur)
		}
	}
	f.Close()
	if err := ctrl.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, pr)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(chans) == 0 || len(dumped) != 0 {
		t.Fatalf("channel mappings %v, dumpable %v", chans, dumped)
	}
}
