package sandbox

import (
	"bufio"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestExecHostFds checks what an exec holds on the host: its program's stub
// has the pipes the init's stub has and none of the exec's streams, and an
// idle run leaves the supervisor with no more descriptors than it had, however
// many execs ran in it.
func TestExecHostFds(t *testing.T) {
	s := startIdle(t, nil)
	pr, pw := io.Pipe()
	e, err := s.Exec(testCtx(t), ExecConfig{Args: []string{"sh", "-c", "echo up; exec sleep 1000"}, Env: execEnv, Stdin: strings.NewReader(""), Stdout: pw, Stderr: pw})
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(pr)
	if l, err := r.ReadString('\n'); l != "up\n" {
		t.Fatalf("%q, %v", l, err)
	}
	go io.Copy(io.Discard, r)
	defer pw.Close()
	pipes := func(pid int) map[string]bool {
		dir := "/proc/" + strconv.Itoa(pid) + "/fd"
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, d := range ents {
			if l, err := os.Readlink(filepath.Join(dir, d.Name())); err == nil && strings.HasPrefix(l, "pipe:") {
				out[l] = true
			}
		}
		return out
	}
	if init, ex := pipes(s.Pid()), pipes(e.Pid()); e.Pid() == 0 || !maps.Equal(init, ex) {
		t.Fatalf("the init's stub holds pipes %v, the exec's (host pid %d) %v", init, e.Pid(), ex)
	}

	open := func() int {
		runtime.GC()
		ents, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(ents)
	}
	execs := func(n int) {
		s := startIdle(t, nil)
		for range n {
			s.sh(t, "echo out; echo err >&2; cat > /dev/null", func(ec *ExecConfig) { ec.Stdin = strings.NewReader("in") })
		}
		s.close()
	}
	execs(1) // what every run shares stays open: the stub, the plan cache
	n := open()
	execs(20)
	if got := open() - n; got > 0 {
		t.Fatalf("a run of 20 execs left %d more descriptors open", got)
	}
}
